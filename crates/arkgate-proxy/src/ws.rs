//! Incremental, bounded RFC 6455 frame parsing. This module performs no I/O.
//!
//! The contract for the code that drives a [`Parser`]:
//!
//! - Only [`Event::MessageEnd`] means a data message is complete and valid. A
//!   `Frame` event alone is a fragment that may still be refused.
//! - Forward bytes by the range of a `Frame` or `Control` event only.
//!   `MessageEnd` has no range, so a control frame between two fragments is
//!   never sent twice.
//! - After an error the forwardable prefix ends at the `end` of the last event,
//!   not at [`FeedResult::consumed`]. All later input is refused.
//! - `max_controls` limits control frames inside a fragmented message only. The
//!   caller rate-limits those outside a message and enforces the message
//!   deadline: the parser has no clock.
//! - Held bytes are counted by capacity, see [`Parser::held_capacity`]. A
//!   payload in an event has no spare capacity and is the caller's to count.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    FrameTooLarge,
    MessageTooLarge,
    LengthTooLarge,
    NonMinimalLength,
    ReservedBits,
    UnknownOpcode,
    ClientNotMasked,
    FragmentedControl,
    ControlTooLarge,
    UnexpectedContinuation,
    NewDataDuringFragment,
    InvalidUtf8,
    TooManyFragments,
    DataAfterClose,
    InvalidClose,
    TooManyControls,
    TruncatedFrame,
    TruncatedMessage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    Text,
    Binary,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Frame {
        start: u64,
        end: u64,
        fin: bool,
        opcode: u8,
        message: MessageKind,
        payload: Vec<u8>,
    },
    /// The message that the preceding final `Frame` closes is complete and
    /// valid. It has no byte range on purpose: the bytes of a message are the
    /// ranges of its `Frame` events, and the stretch from its first to its last
    /// fragment can contain control frames that were reported on their own.
    MessageEnd {
        message: MessageKind,
        /// Payload bytes of all fragments together.
        len: u64,
        /// Number of frames the message arrived in, `1` when not fragmented.
        fragments: u64,
    },
    Control {
        start: u64,
        end: u64,
        opcode: u8,
        payload: Vec<u8>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct FeedResult {
    /// Bytes consumed, including the byte that first reported an error. The
    /// safe forwarding prefix ends at the last emitted event, not here.
    pub consumed: usize,
    pub error: Option<ProtocolError>,
}

/// Capacity taken when the first payload byte of a frame arrives, or the frame
/// length when that is smaller.
const FIRST_RESERVE: usize = 64;

#[derive(Debug)]
pub struct Parser {
    max_frame: usize,
    max_message: u64,
    max_fragments: u64,
    max_controls: u64,
    controls: u64,
    header: [u8; 2],
    header_read: usize,
    ext: [u8; 8],
    ext_need: usize,
    ext_read: usize,
    mask: [u8; 4],
    mask_read: usize,
    fin: bool,
    opcode: u8,
    payload_len: u64,
    payload_read: u64,
    payload: Vec<u8>,
    fragment_opcode: Option<u8>,
    fragments: u64,
    message_len: u64,
    utf8_need: u8,
    utf8_code: u32,
    utf8_min: u8,
    utf8_max: u8,
    closed: bool,
    failed: Option<ProtocolError>,
    stream_offset: u64,
    frame_start: u64,
}

impl Parser {
    pub fn new(max_frame: usize, max_message: u64, max_fragments: u64, max_controls: u64) -> Self {
        Self {
            max_frame,
            max_message,
            max_fragments,
            max_controls,
            controls: 0,
            header: [0; 2],
            header_read: 0,
            ext: [0; 8],
            ext_need: 0,
            ext_read: 0,
            mask: [0; 4],
            mask_read: 0,
            fin: false,
            opcode: 0,
            payload_len: 0,
            payload_read: 0,
            payload: Vec::new(),
            fragment_opcode: None,
            fragments: 0,
            message_len: 0,
            utf8_need: 0,
            utf8_code: 0,
            utf8_min: 0,
            utf8_max: 0,
            closed: false,
            failed: None,
            stream_offset: 0,
            frame_start: 0,
        }
    }

    /// Feeds bytes and reports exactly how many input bytes were consumed.
    /// `Frame` payloads are held by the parser up to `max_frame`; only
    /// `MessageEnd` means a complete message is valid for policy or forwarding.
    /// Control frames outside an open message are the caller's responsibility
    /// to rate-limit. `max_controls == 0` rejects controls inside a fragmented message.
    pub fn feed(&mut self, input: &[u8], mut emit: impl FnMut(Event)) -> FeedResult {
        if let Some(error) = self.failed.clone() {
            return FeedResult {
                consumed: 0,
                error: Some(error),
            };
        }
        for (index, &byte) in input.iter().enumerate() {
            self.stream_offset += 1;
            match self.byte(byte, &mut emit) {
                Ok(()) => {}
                Err(error) => {
                    self.fail(&error);
                    return FeedResult {
                        consumed: index + 1,
                        error: Some(error),
                    };
                }
            }
        }
        FeedResult {
            consumed: input.len(),
            error: None,
        }
    }

    /// Number of control frames seen since the current fragmented message began.
    pub fn control_count(&self) -> u64 {
        self.controls
    }
    /// Bytes currently retained by the parser, measured by allocation capacity.
    /// This is the payload of the frame that is arriving and nothing else: it
    /// is zero between frames and after an error, never more than `max_frame`,
    /// and never more than twice the payload bytes received so far or
    /// 64 bytes, whichever is larger. A length in a header reserves
    /// nothing.
    pub fn held_capacity(&self) -> usize {
        self.payload.capacity()
    }

    /// Ends input. A partial frame or fragmented message is rejected.
    pub fn finish(&mut self) -> Result<(), ProtocolError> {
        if let Some(error) = self.failed.clone() {
            return Err(error);
        }
        let error = if self.header_read != 0
            || self.mask_read != 0
            || (self.payload_read != 0 && self.payload_read < self.payload_len)
        {
            Some(ProtocolError::TruncatedFrame)
        } else if self.fragment_opcode.is_some() {
            Some(ProtocolError::TruncatedMessage)
        } else {
            None
        };
        if let Some(error) = error {
            self.fail(&error);
            return Err(error);
        }
        Ok(())
    }

    /// Stops the parser for good and gives the partial payload back.
    fn fail(&mut self, error: &ProtocolError) {
        self.failed = Some(error.clone());
        self.payload = Vec::new();
    }

    /// Stores one payload byte. The buffer doubles as bytes arrive and never
    /// passes the frame length, so that it ends exactly as long as the payload
    /// without a copy at the end, and an announced length alone holds nothing.
    fn push_payload(&mut self, byte: u8) {
        let len = self.payload.len();
        if len == self.payload.capacity() {
            let frame = usize::try_from(self.payload_len)
                .unwrap_or(usize::MAX)
                .min(self.max_frame);
            let want = len.saturating_mul(2).max(FIRST_RESERVE).min(frame);
            self.payload.reserve_exact(want.saturating_sub(len));
        }
        self.payload.push(byte);
    }

    fn byte(&mut self, byte: u8, emit: &mut impl FnMut(Event)) -> Result<(), ProtocolError> {
        if self.header_read == 0 {
            self.frame_start = self.stream_offset - 1;
        }
        if self.header_read < 2 {
            self.header[self.header_read] = byte;
            self.header_read += 1;
            if self.header_read < 2 {
                return Ok(());
            }
            self.fin = self.header[0] & 0x80 != 0;
            if self.header[0] & 0x70 != 0 {
                return Err(ProtocolError::ReservedBits);
            }
            self.opcode = self.header[0] & 0x0f;
            if !matches!(self.opcode, 0 | 1 | 2 | 8 | 9 | 10) {
                return Err(ProtocolError::UnknownOpcode);
            }
            let masked = self.header[1] & 0x80 != 0;
            if !masked {
                return Err(ProtocolError::ClientNotMasked);
            }
            let short = self.header[1] & 0x7f;
            if self.opcode >= 8 {
                if !self.fin {
                    return Err(ProtocolError::FragmentedControl);
                }
                if short > 125 {
                    return Err(ProtocolError::ControlTooLarge);
                }
            }
            self.ext_need = match short {
                126 => 2,
                127 => 8,
                n => {
                    self.payload_len = n as u64;
                    0
                }
            };
            self.ext_read = 0;
            if self.ext_need == 0 {
                return self.start_payload();
            }
            return Ok(());
        }
        if self.ext_read < self.ext_need {
            self.ext[self.ext_read] = byte;
            self.ext_read += 1;
            if self.ext_read < self.ext_need {
                return Ok(());
            }
            self.payload_len = self.ext[..self.ext_need]
                .iter()
                .fold(0u64, |n, &b| (n << 8) | b as u64);
            if self.ext_need == 8 && self.payload_len & (1 << 63) != 0 {
                return Err(ProtocolError::LengthTooLarge);
            }
            if (self.ext_need == 2 && self.payload_len < 126)
                || (self.ext_need == 8 && self.payload_len <= u16::MAX as u64)
            {
                return Err(ProtocolError::NonMinimalLength);
            }
            return self.start_payload();
        }
        if self.mask_read < 4 {
            self.mask[self.mask_read] = byte;
            self.mask_read += 1;
            if self.mask_read < 4 || self.payload_len != 0 {
                return Ok(());
            }
            return self.finish_payload(Vec::new(), emit);
        }
        self.push_payload(byte ^ self.mask[(self.payload_read as usize) & 3]);
        self.payload_read += 1;
        if self.payload_read < self.payload_len {
            return Ok(());
        }
        let payload = std::mem::take(&mut self.payload);
        self.finish_payload(payload, emit)
    }

    fn finish_payload(
        &mut self,
        mut payload: Vec<u8>,
        emit: &mut impl FnMut(Event),
    ) -> Result<(), ProtocolError> {
        // `push_payload` already ends at the exact length. This only does work
        // if an allocator handed out more than was asked for.
        payload.shrink_to_fit();
        let opcode = self.opcode;
        let fin = self.fin;
        let end = self.stream_offset;
        let start = self.frame_start;
        self.header_read = 0;
        self.mask_read = 0;
        self.ext_need = 0;
        self.ext_read = 0;
        self.payload_read = 0;
        if opcode >= 8 {
            if opcode == 8 {
                self.validate_close(&payload)?;
                self.closed = true;
            }
            self.controls = self
                .controls
                .checked_add(1)
                .ok_or(ProtocolError::TooManyControls)?;
            if self.fragment_opcode.is_some() && self.controls > self.max_controls {
                return Err(ProtocolError::TooManyControls);
            }
            emit(Event::Control {
                start,
                end,
                opcode,
                payload,
            });
            return Ok(());
        }
        let kind = if opcode == 1 {
            MessageKind::Text
        } else {
            self.fragment_opcode
                .map(|v| {
                    if v == 1 {
                        MessageKind::Text
                    } else {
                        MessageKind::Binary
                    }
                })
                .unwrap_or(MessageKind::Binary)
        };
        if opcode == 0 {
            self.message_len = self
                .message_len
                .checked_add(self.payload_len)
                .ok_or(ProtocolError::MessageTooLarge)?;
            if self.message_len > self.max_message {
                return Err(ProtocolError::MessageTooLarge);
            }
            if kind == MessageKind::Text && self.utf8_invalid(&payload) {
                return Err(ProtocolError::InvalidUtf8);
            }
            self.fragments += 1;
            if self.fragments > self.max_fragments {
                return Err(ProtocolError::TooManyFragments);
            }
        } else {
            self.message_len = self.payload_len;
            if self.message_len > self.max_message {
                return Err(ProtocolError::MessageTooLarge);
            }
            if self.fragment_opcode.is_some() {
                return Err(ProtocolError::NewDataDuringFragment);
            }
            if !fin {
                if self.max_fragments == 0 {
                    return Err(ProtocolError::TooManyFragments);
                }
                self.fragment_opcode = Some(opcode);
                self.fragments = 1;
                self.controls = 0;
                self.utf8_need = 0;
            }
            if opcode == 1 && self.utf8_invalid(&payload) {
                return Err(ProtocolError::InvalidUtf8);
            }
        }
        if fin && self.utf8_need != 0 {
            return Err(ProtocolError::InvalidUtf8);
        }
        emit(Event::Frame {
            start,
            end,
            fin,
            opcode,
            message: kind,
            payload,
        });
        if fin {
            emit(Event::MessageEnd {
                message: kind,
                len: self.message_len,
                fragments: self.fragments.max(1),
            });
            self.fragment_opcode = None;
            self.fragments = 0;
            self.message_len = 0;
            self.utf8_need = 0;
            self.controls = 0;
        }
        Ok(())
    }

    fn validate_close(&self, p: &[u8]) -> Result<(), ProtocolError> {
        if p.len() == 1 {
            return Err(ProtocolError::InvalidClose);
        }
        if p.len() >= 2 {
            let code = u16::from_be_bytes([p[0], p[1]]);
            if !(1000..=1003).contains(&code)
                && !(1007..=1014).contains(&code)
                && !(3000..=4999).contains(&code)
            {
                return Err(ProtocolError::InvalidClose);
            }
            if std::str::from_utf8(&p[2..]).is_err() {
                return Err(ProtocolError::InvalidClose);
            }
        }
        Ok(())
    }

    fn start_payload(&mut self) -> Result<(), ProtocolError> {
        if self.closed {
            return Err(ProtocolError::DataAfterClose);
        }
        if self.opcode == 0 {
            if self.fragment_opcode.is_none() {
                return Err(ProtocolError::UnexpectedContinuation);
            }
        } else if self.opcode < 8 && self.fragment_opcode.is_some() {
            return Err(ProtocolError::NewDataDuringFragment);
        }
        if self.payload_len > self.max_frame as u64 {
            return Err(ProtocolError::FrameTooLarge);
        }
        self.payload.clear();
        self.payload_read = 0;
        self.mask_read = 0;
        Ok(())
    }

    fn utf8_invalid(&mut self, bytes: &[u8]) -> bool {
        for &byte in bytes {
            if self.utf8_need == 0 {
                match byte {
                    0..=0x7f => continue,
                    0xc2..=0xdf => {
                        self.utf8_need = 1;
                        self.utf8_code = (byte & 0x1f) as u32;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0xbf;
                    }
                    0xe0 => {
                        self.utf8_need = 2;
                        self.utf8_code = (byte & 0x0f) as u32;
                        self.utf8_min = 0xa0;
                        self.utf8_max = 0xbf;
                    }
                    0xe1..=0xec | 0xee..=0xef => {
                        self.utf8_need = 2;
                        self.utf8_code = (byte & 0x0f) as u32;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0xbf;
                    }
                    0xed => {
                        self.utf8_need = 2;
                        self.utf8_code = (byte & 0x0f) as u32;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0x9f;
                    }
                    0xf0 => {
                        self.utf8_need = 3;
                        self.utf8_code = (byte & 7) as u32;
                        self.utf8_min = 0x90;
                        self.utf8_max = 0xbf;
                    }
                    0xf1..=0xf3 => {
                        self.utf8_need = 3;
                        self.utf8_code = (byte & 7) as u32;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0xbf;
                    }
                    0xf4 => {
                        self.utf8_need = 3;
                        self.utf8_code = (byte & 7) as u32;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0x8f;
                    }
                    _ => return true,
                }
            } else {
                if byte < self.utf8_min || byte > self.utf8_max {
                    return true;
                }
                self.utf8_code = (self.utf8_code << 6) | (byte & 0x3f) as u32;
                self.utf8_need -= 1;
                self.utf8_min = 0x80;
                self.utf8_max = 0xbf;
                if self.utf8_need == 0 && self.utf8_code > 0x10ffff {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn f(fin: bool, op: u8, p: &[u8]) -> Vec<u8> {
        let m = [1, 2, 3, 4];
        let mut x = vec![((fin as u8) * 128) | op, 128 | (p.len() as u8)];
        x.extend(m);
        x.extend(p.iter().enumerate().map(|(i, b)| b ^ m[i & 3]));
        x
    }
    fn p(
        x: &[u8],
        lim: (usize, u64, u64, u64),
        cuts: &[usize],
    ) -> Result<Vec<Event>, ProtocolError> {
        let mut q = Parser::new(lim.0, lim.1, lim.2, lim.3);
        let mut e = Vec::new();
        let mut n = 0;
        for &z in cuts {
            let r = (n + z).min(x.len());
            let v = q.feed(&x[n..r], |v| e.push(v));
            if let Some(err) = v.error {
                return Err(err);
            }
            n = r;
        }
        if n < x.len() {
            let v = q.feed(&x[n..], |v| e.push(v));
            if let Some(err) = v.error {
                return Err(err);
            }
        }
        Ok(e)
    }
    #[test]
    fn incremental_and_unmask() {
        let x = f(true, 1, b"hello");
        let a = p(&x, (32, 64, 8, 4), &[x.len()]).unwrap();
        let b = p(&x, (32, 64, 8, 4), &vec![1; x.len()]).unwrap();
        assert_eq!(a, b);
        assert!(matches!(
            a[0],
            Event::Frame {
                start: 0,
                end: 11,
                fin: true,
                opcode: 1,
                message: MessageKind::Text,
                ..
            }
        ));
        assert_eq!(
            a[1],
            Event::MessageEnd {
                message: MessageKind::Text,
                len: 5,
                fragments: 1
            }
        );
    }
    #[test]
    fn utf8_fragments_and_control() {
        let mut x = f(false, 1, &[0xe2]);
        x.extend(f(true, 9, b"x"));
        x.extend(f(true, 0, &[0x82, 0xac]));
        let e = p(&x, (32, 64, 8, 4), &[1, 2, 3, 4, 5]).unwrap();
        assert!(matches!(e[1], Event::Control { opcode: 9, .. }));
        assert_eq!(
            e[3],
            Event::MessageEnd {
                message: MessageKind::Text,
                len: 3,
                fragments: 2
            }
        );
        assert_eq!(
            p(&f(true, 1, &[255]), (32, 64, 8, 4), &[1]),
            Err(ProtocolError::InvalidUtf8)
        );
    }
    #[test]
    fn limits_and_rejections() {
        let bad = [
            (
                f(true, 1, b"12345"),
                (4, 4, 2, 4),
                ProtocolError::FrameTooLarge,
            ),
            (vec![0x81, 0], (4, 4, 2, 4), ProtocolError::ClientNotMasked),
            (
                vec![0x81, 0xfe, 0, 125, 1, 2, 3, 4],
                (128, 128, 2, 4),
                ProtocolError::NonMinimalLength,
            ),
        ];
        for (x, l, e) in bad {
            assert_eq!(p(&x, l, &[99]), Err(e));
        }
        let mut x = f(false, 1, b"a");
        x.extend(f(false, 0, b"b"));
        x.extend(f(true, 0, b"c"));
        assert_eq!(
            p(&x, (4, 4, 2, 4), &[99]),
            Err(ProtocolError::TooManyFragments)
        );
        let mut c = f(true, 8, b"");
        c.extend(f(true, 1, b"x"));
        assert_eq!(
            p(&c, (4, 4, 2, 4), &[99]),
            Err(ProtocolError::DataAfterClose)
        );
    }
    fn wire(fin: bool, op: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut x = vec![((fin as u8) * 128) | op];
        if payload.len() < 126 {
            x.push(128 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            x.push(254);
            x.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            x.push(255);
            x.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        x.extend(mask);
        x.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        x
    }
    fn finish(x: &[u8], lim: (usize, u64, u64, u64)) -> Result<Vec<Event>, ProtocolError> {
        let e = p(x, lim, &[x.len()]);
        let mut q = Parser::new(lim.0, lim.1, lim.2, lim.3);
        let mut out = Vec::new();
        let r = q.feed(x, |v| out.push(v));
        if let Some(err) = r.error {
            return Err(err);
        }
        q.finish()
            .map(|_| out)
            .or_else(|err| if e.is_err() { e } else { Err(err) })
    }
    #[test]
    fn length_table_and_limits() {
        for n in [125, 126, 65535, 65536] {
            let x = wire(true, 2, &vec![7; n], [0; 4]);
            assert!(finish(&x, (n + 1, n as u64 + 1, 8, 4)).is_ok(), "{n}");
        }
        let mut high = vec![0x82, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(
            p(&high, (70000, 70000, 8, 4), &[99]),
            Err(ProtocolError::LengthTooLarge)
        );
        high[2] = 0;
        high[3] = 0;
        high[4] = 0;
        high[5] = 0;
        high[6] = 0;
        high[7] = 0;
        high[8] = 0;
        high[9] = 125;
        assert_eq!(
            p(&high, (70000, 70000, 8, 4), &[99]),
            Err(ProtocolError::NonMinimalLength)
        );
        assert!(finish(&wire(true, 2, &[0; 4], [0; 4]), (4, 4, 8, 4)).is_ok());
        assert_eq!(
            finish(&wire(true, 2, &[0; 5], [0; 4]), (4, 4, 8, 4)),
            Err(ProtocolError::FrameTooLarge)
        );
    }
    #[test]
    fn framing_opcode_and_control_table() {
        for b in [0x40, 0x20, 0x10] {
            let mut x = f(true, 1, b"x");
            x[0] |= b;
            assert_eq!(
                p(&x, (32, 32, 8, 4), &[99]),
                Err(ProtocolError::ReservedBits)
            );
        }
        for op in 3..=7 {
            assert_eq!(
                p(&f(true, op, b""), (32, 32, 8, 4), &[99]),
                Err(ProtocolError::UnknownOpcode)
            );
        }
        for op in 0xb..=0xf {
            assert_eq!(
                p(&f(true, op, b""), (32, 32, 8, 4), &[99]),
                Err(ProtocolError::UnknownOpcode)
            );
        }
        assert_eq!(
            p(&f(false, 9, b""), (32, 32, 8, 4), &[99]),
            Err(ProtocolError::FragmentedControl)
        );
        assert_eq!(
            p(&wire(true, 9, &[0; 126], [0; 4]), (200, 200, 8, 4), &[99]),
            Err(ProtocolError::ControlTooLarge)
        );
        let mut x = f(false, 1, &[0xe2]);
        x.extend(f(true, 9, b"p"));
        x.extend(f(true, 0, &[0x82, 0xac]));
        assert!(p(&x, (32, 32, 8, 1), &[1, 2, 3]).is_ok());
    }
    #[test]
    fn utf8_binary_close_and_fragment_table() {
        for bytes in [
            &b"\xc0\x80"[..],
            &b"\xe0\x80\x80"[..],
            &b"\xed\xa0\x80"[..],
            &b"\xf4\x90\x80\x80"[..],
        ] {
            assert_eq!(
                p(&f(true, 1, bytes), (32, 32, 8, 4), &[99]),
                Err(ProtocolError::InvalidUtf8)
            );
        }
        let trunc = f(false, 1, &[0xe2]);
        let mut q = Parser::new(32, 32, 8, 4);
        let mut e = Vec::new();
        assert!(q.feed(&trunc, |v| e.push(v)).error.is_none());
        assert_eq!(q.finish(), Err(ProtocolError::TruncatedMessage));
        assert!(p(&f(true, 2, &[0xff, 0xfe]), (32, 32, 8, 4), &[99]).is_ok());
        assert_eq!(
            p(&f(true, 0, b""), (32, 32, 8, 4), &[99]),
            Err(ProtocolError::UnexpectedContinuation)
        );
        let mut n = f(false, 1, b"a");
        n.extend(f(true, 1, b"b"));
        assert_eq!(
            p(&n, (32, 32, 8, 4), &[99]),
            Err(ProtocolError::NewDataDuringFragment)
        );
        for code in [0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000] {
            let x = wire(true, 8, &(code as u16).to_be_bytes(), [0; 4]);
            assert_eq!(
                p(&x, (32, 32, 8, 4), &[99]),
                Err(ProtocolError::InvalidClose)
            );
        }
        for code in [1000, 1003, 1007, 1012, 1014, 3000, 4999] {
            let x = wire(true, 8, &(code as u16).to_be_bytes(), [0; 4]);
            assert!(p(&x, (32, 32, 8, 4), &[99]).is_ok());
        }
        assert_eq!(
            p(
                &wire(true, 8, &[3, 232, 0xff], [0; 4]),
                (32, 32, 8, 4),
                &[99]
            ),
            Err(ProtocolError::InvalidClose)
        );
    }
    #[test]
    fn finish_and_error_state_are_sticky_and_bounded() {
        let x = f(true, 1, b"hello");
        let mut q = Parser::new(32, 32, 8, 4);
        let mut e = Vec::new();
        assert!(q.feed(&x, |v| e.push(v)).error.is_none());
        assert!(q.finish().is_ok());
        assert!(q.finish().is_ok());
        let mut partial = Parser::new(32, 32, 8, 4);
        let mut ignored = Vec::new();
        assert!(
            partial
                .feed(&f(false, 1, b"a"), |v| ignored.push(v))
                .error
                .is_none()
        );
        assert_eq!(partial.finish(), Err(ProtocolError::TruncatedMessage));
        let after_finish = partial.feed(&[0; 64], |_| {});
        assert_eq!(after_finish.consumed, 0);
        assert_eq!(after_finish.error, Some(ProtocolError::TruncatedMessage));
        let mut q = Parser::new(4, 4, 8, 4);
        let r = q.feed(&f(true, 1, b"12345"), |_| {});
        assert_eq!(r.error, Some(ProtocolError::FrameTooLarge));
        let again = q.feed(&[0; 64], |_| {});
        assert_eq!(again.consumed, 0);
        assert_eq!(again.error, r.error);
        let mut q = Parser::new(32, 32, 8, 4);
        let r = q.feed(&[0x81, 0], |_| {});
        assert_eq!(r.consumed, 2);
        assert_eq!(r.error, Some(ProtocolError::ClientNotMasked));
        let mut e = Vec::new();
        let x = wire(true, 1, &vec![7; 65536], [0; 4]);
        let mut q = Parser::new(65536, 65536, 8, 4);
        assert!(q.feed(&x, |v| e.push(v)).error.is_none());
        if let Event::Frame { payload, .. } = &e[0] {
            assert_eq!(payload.capacity(), payload.len());
        }
        assert_eq!(q.held_capacity(), 0);
    }

    #[test]
    fn mask_restart_finish_and_random_cuts() {
        let mut x = wire(true, 1, b"a", [0; 4]);
        x.extend(wire(true, 2, b"b", [9, 8, 7, 6]));
        assert!(p(&x, (32, 32, 8, 4), &[99]).is_ok());
        let whole = p(&x, (32, 32, 8, 4), &[x.len()]).unwrap();
        let mut seed = 7usize;
        let mut cuts = Vec::new();
        for _ in 0..x.len() {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            cuts.push(seed % 5 + 1);
        }
        assert_eq!(whole, p(&x, (32, 32, 8, 4), &cuts).unwrap());
        let first = wire(true, 1, b"a", [0; 4]).len();
        for i in 0..=x.len() {
            let (mut q, e, r) = feed_all(&x[..i], (32, 32, 8, 4));
            assert_eq!(r.error, None);
            let want = if i == 0 || i == first || i == x.len() {
                Ok(())
            } else {
                Err(ProtocolError::TruncatedFrame)
            };
            assert_eq!(q.finish(), want, "cut at {i}");
            assert_eq!(e.len(), 2 * (i / first), "cut at {i}");
        }
        let z = f(false, 1, b"a");
        for i in 1..=z.len() {
            let (mut q, _, r) = feed_all(&z[..i], (32, 32, 8, 4));
            assert_eq!(r.error, None);
            let want = if i == z.len() {
                ProtocolError::TruncatedMessage
            } else {
                ProtocolError::TruncatedFrame
            };
            assert_eq!(q.finish(), Err(want), "cut at {i}");
        }
    }

    type Lim = (usize, u64, u64, u64);

    fn feed_all(x: &[u8], lim: Lim) -> (Parser, Vec<Event>, FeedResult) {
        let mut q = Parser::new(lim.0, lim.1, lim.2, lim.3);
        let mut e = Vec::new();
        let r = q.feed(x, |v| e.push(v));
        (q, e, r)
    }

    /// Every byte range an event carries.
    fn range(event: &Event) -> Option<(u64, u64)> {
        match event {
            Event::Frame { start, end, .. } | Event::Control { start, end, .. } => {
                Some((*start, *end))
            }
            Event::MessageEnd { .. } => None,
        }
    }

    fn join(frames: &[Vec<u8>]) -> Vec<u8> {
        frames.concat()
    }

    #[test]
    fn payload_capacity_matches_length_at_every_size() {
        let max = 70000usize;
        let mut wrong = Vec::new();
        for n in [1usize, 17, 129, 1025, 32769, 65537, max] {
            let x = wire(true, 2, &vec![7; n], [5, 6, 7, 8]);
            let (q, e, r) = feed_all(&x, (max, max as u64, 8, 4));
            assert_eq!(r.error, None, "{n}");
            let Event::Frame { payload, .. } = &e[0] else {
                panic!("a frame at {n}");
            };
            assert_eq!(payload.len(), n);
            if payload.capacity() != n {
                wrong.push((n, payload.capacity()));
            }
            assert_eq!(q.held_capacity(), 0, "{n}");
        }
        for n in [1usize, 17, 125] {
            let (q, e, r) = feed_all(&wire(true, 9, &vec![7; n], [5, 6, 7, 8]), (125, 4, 8, 4));
            assert_eq!(r.error, None, "{n}");
            let Event::Control { payload, .. } = &e[0] else {
                panic!("a control frame at {n}");
            };
            if payload.capacity() != n {
                wrong.push((n, payload.capacity()));
            }
            assert_eq!(q.held_capacity(), 0, "{n}");
        }
        assert!(wrong.is_empty(), "length:capacity {wrong:?}");
    }

    #[test]
    fn held_capacity_follows_received_bytes_not_the_header() {
        let max = 70000usize;
        let x = wire(true, 2, &vec![7; max], [0; 4]);
        let head = x.len() - max;
        let mut q = Parser::new(max, max as u64, 8, 4);
        assert!(q.feed(&x[..head], |_| {}).error.is_none());
        assert_eq!(q.held_capacity(), 0, "the header alone reserves nothing");
        let mut got = 0usize;
        let mut events = Vec::new();
        for step in [1usize, 16, 47, 64, 900, 31741, 32768, max] {
            let end = (got + step).min(max);
            let r = q.feed(&x[head + got..head + end], |v| events.push(v));
            assert!(r.error.is_none());
            got = end;
            if got < max {
                let held = q.held_capacity();
                assert!(held >= got, "{got}: {held}");
                assert!(held <= (got * 2).max(64).min(max), "{got}: {held}");
            }
        }
        assert_eq!(q.held_capacity(), 0);
        assert_eq!(events.len(), 2);
        // A frame shorter than the first step never reserves past its length.
        let small = wire(true, 2, &[7; 9], [0; 4]);
        let mut q = Parser::new(max, max as u64, 8, 4);
        assert!(q.feed(&small[..7], |_| {}).error.is_none());
        assert_eq!(q.held_capacity(), 9);
    }

    #[test]
    fn event_ranges_never_cover_a_byte_twice() {
        let ping = |n: u8| f(true, 9, &[n]);
        let (a, b, c) = (f(false, 1, b"a"), f(false, 0, b"b"), f(true, 0, b"c"));
        let cases = [
            (
                "ping before the message",
                vec![ping(1), a.clone(), b.clone(), c.clone()],
            ),
            (
                "ping after the first fragment",
                vec![a.clone(), ping(1), b.clone(), c.clone()],
            ),
            (
                "ping in the middle",
                vec![a.clone(), b.clone(), ping(1), c.clone()],
            ),
            (
                "ping after the last fragment",
                vec![a.clone(), b.clone(), c.clone(), ping(1)],
            ),
            (
                "several pings in a row",
                vec![
                    a.clone(),
                    ping(1),
                    ping(2),
                    ping(3),
                    b.clone(),
                    ping(4),
                    f(true, 10, b"5"),
                    c.clone(),
                ],
            ),
        ];
        let mut twice = Vec::new();
        for (name, frames) in cases {
            let x = join(&frames);
            let (mut q, e, r) = feed_all(&x, (8, 8, 8, 8));
            assert_eq!(r.error, None, "{name}");
            assert_eq!(q.finish(), Ok(()), "{name}");
            let mut at = 0;
            let mut overlap = false;
            for event in &e {
                if let Some((start, end)) = range(event) {
                    overlap |= start != at || end <= start;
                    at = at.max(end);
                }
            }
            if overlap {
                twice.push(name);
            }
            assert_eq!(at, x.len() as u64, "{name}");
            let ends: Vec<usize> = (0..e.len())
                .filter(|&i| matches!(e[i], Event::MessageEnd { .. }))
                .collect();
            assert_eq!(ends.len(), 1, "{name}");
            assert!(
                matches!(e[ends[0] - 1], Event::Frame { fin: true, .. }),
                "{name}: the end follows the final fragment"
            );
            assert_eq!(
                e[ends[0]],
                Event::MessageEnd {
                    message: MessageKind::Text,
                    len: 3,
                    fragments: 3
                },
                "{name}"
            );
        }
        assert!(
            twice.is_empty(),
            "a range repeats forwarded bytes: {twice:?}"
        );
    }

    #[test]
    fn utf8_four_byte_sequences() {
        let lim = (32, 32, 8, 4);
        for text in ["\u{10000}", "\u{1F600}", "\u{10FFFF}", "a\u{1F600}b"] {
            let bytes = text.as_bytes();
            let (_, e, r) = feed_all(&f(true, 1, bytes), lim);
            assert_eq!(r.error, None, "{text:?}");
            assert!(matches!(&e[0], Event::Frame { payload, .. } if payload == bytes));
            for cut in 1..bytes.len() {
                let x = join(&[f(false, 1, &bytes[..cut]), f(true, 0, &bytes[cut..])]);
                let (mut q, _, r) = feed_all(&x, lim);
                assert_eq!(r.error, None, "{text:?} cut at {cut}");
                assert_eq!(q.finish(), Ok(()));
            }
        }
        assert_eq!(
            feed_all(&f(true, 1, &[0xf0, 0x8f, 0xbf, 0xbf]), lim)
                .2
                .error,
            Some(ProtocolError::InvalidUtf8)
        );
        for bad in [
            &[0xf0u8, 0x90, 0x80][..],
            &[0xf4, 0x90, 0x80, 0x80],
            &[0xf5, 0x80, 0x80, 0x80],
            &[0xf0, 0x9f, 0x98, 0x41],
        ] {
            assert_eq!(
                feed_all(&f(true, 1, bad), lim).2.error,
                Some(ProtocolError::InvalidUtf8),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn controls_in_a_message_stop_at_the_exact_limit_and_reset() {
        let lim = (8, 8, 8, 2);
        let (a, c) = (f(false, 2, b"a"), f(true, 0, b"c"));
        let ping = f(true, 9, b"");
        let at_limit = join(&[a.clone(), ping.clone(), ping.clone(), c.clone()]);
        let (mut q, e, r) = feed_all(&at_limit, lim);
        assert_eq!(r.error, None);
        assert_eq!(q.finish(), Ok(()));
        assert_eq!(e.len(), 5);
        let over = join(&[
            a.clone(),
            ping.clone(),
            ping.clone(),
            ping.clone(),
            c.clone(),
        ]);
        let (q, e, r) = feed_all(&over, lim);
        assert_eq!(r.error, Some(ProtocolError::TooManyControls));
        assert_eq!(r.consumed, a.len() + 3 * ping.len());
        assert_eq!(e.len(), 3, "the first fragment and two controls");
        assert_eq!(q.control_count(), 3);
        // The count starts again with every message, and controls between
        // messages are not counted against the next one.
        let mut again = at_limit.clone();
        for _ in 0..5 {
            again.extend(&ping);
        }
        again.extend(&at_limit);
        again.extend(f(true, 1, b"x"));
        again.extend(&at_limit);
        let (mut q, _, r) = feed_all(&again, lim);
        assert_eq!(r.error, None);
        assert_eq!(q.finish(), Ok(()));
        let (_, e, r) = feed_all(&join(&[a.clone(), ping.clone(), c.clone()]), (8, 8, 8, 0));
        assert_eq!(r.error, Some(ProtocolError::TooManyControls));
        assert_eq!(e.len(), 1);
        let (_, _, r) = feed_all(&join(&[ping.clone(), a, c, ping]), (8, 8, 8, 0));
        assert_eq!(r.error, None);
    }

    #[test]
    fn close_payload_of_one_byte_is_refused() {
        for byte in [0u8, 3, 0xe8, 0xff] {
            let (_, e, r) = feed_all(&f(true, 8, &[byte]), (32, 32, 8, 4));
            assert_eq!(r.error, Some(ProtocolError::InvalidClose));
            assert!(e.is_empty());
        }
        assert_eq!(feed_all(&f(true, 8, b""), (32, 32, 8, 4)).2.error, None);
    }

    #[test]
    fn every_frame_kind_after_close_is_refused() {
        let close = f(true, 8, &[3, 232]);
        for (fin, op) in [
            (true, 1),
            (false, 1),
            (true, 2),
            (false, 2),
            (true, 0),
            (false, 0),
            (true, 9),
            (true, 10),
            (true, 8),
        ] {
            for payload in [&b""[..], &b"x"[..]] {
                let x = join(&[close.clone(), f(fin, op, payload)]);
                let (mut q, e, r) = feed_all(&x, (32, 32, 8, 4));
                assert_eq!(r.error, Some(ProtocolError::DataAfterClose), "{op}");
                assert_eq!(r.consumed, close.len() + 2, "{op}");
                assert_eq!(e.len(), 1, "{op}");
                assert!(matches!(e[0], Event::Control { opcode: 8, .. }));
                assert_eq!(q.finish(), Err(ProtocolError::DataAfterClose));
            }
        }
        // A close inside a fragmented message leaves the message unfinished.
        let x = join(&[f(false, 1, b"a"), close.clone()]);
        let (mut q, _, r) = feed_all(&x, (32, 32, 8, 4));
        assert_eq!(r.error, None);
        assert_eq!(q.finish(), Err(ProtocolError::TruncatedMessage));
        let x = join(&[f(false, 1, b"a"), close, f(true, 0, b"b")]);
        assert_eq!(
            feed_all(&x, (32, 32, 8, 4)).2.error,
            Some(ProtocolError::DataAfterClose)
        );
    }

    #[test]
    fn message_size_and_fragment_count_at_the_boundary() {
        let lim = (16, 8, 3, 4);
        assert_eq!(feed_all(&f(true, 2, &[0; 8]), lim).2.error, None);
        assert_eq!(
            feed_all(&f(true, 2, &[0; 9]), lim).2.error,
            Some(ProtocolError::MessageTooLarge)
        );
        let exact = join(&[f(false, 2, &[0; 4]), f(true, 0, &[0; 4])]);
        let (mut q, e, r) = feed_all(&exact, lim);
        assert_eq!(r.error, None);
        assert_eq!(q.finish(), Ok(()));
        assert_eq!(e.len(), 3);
        let over = join(&[f(false, 2, &[0; 4]), f(true, 0, &[0; 5])]);
        let (_, e, r) = feed_all(&over, lim);
        assert_eq!(r.error, Some(ProtocolError::MessageTooLarge));
        assert_eq!(e.len(), 1, "the fragment over the limit is not handed out");
        let three = join(&[
            f(false, 2, &[0; 3]),
            f(false, 0, &[0; 3]),
            f(true, 0, &[0; 2]),
        ]);
        let (mut q, e, r) = feed_all(&three, lim);
        assert_eq!(r.error, None);
        assert_eq!(q.finish(), Ok(()));
        assert_eq!(e.len(), 4);
        let four = join(&[
            f(false, 2, b"a"),
            f(false, 0, b"b"),
            f(false, 0, b"c"),
            f(true, 0, b"d"),
        ]);
        let (_, e, r) = feed_all(&four, lim);
        assert_eq!(r.error, Some(ProtocolError::TooManyFragments));
        assert_eq!(r.consumed, four.len());
        assert_eq!(e.len(), 3, "the fragment over the limit is not handed out");
        // The limits start again with the next message.
        let (mut q, _, r) = feed_all(&join(&[three.clone(), exact, three]), lim);
        assert_eq!(r.error, None);
        assert_eq!(q.finish(), Ok(()));
        let (_, _, r) = feed_all(&f(false, 2, b"a"), (16, 8, 0, 4));
        assert_eq!(r.error, Some(ProtocolError::TooManyFragments));
        assert_eq!(feed_all(&f(true, 2, b"a"), (16, 8, 0, 4)).2.error, None);
    }

    #[test]
    fn offsets_are_contiguous_across_frames() {
        let frames = [
            wire(true, 9, b"", [1, 2, 3, 4]),
            wire(false, 1, b"ab", [0; 4]),
            wire(true, 10, &[1; 125], [9; 4]),
            wire(false, 0, &[b'x'; 126], [4, 3, 2, 1]),
            wire(true, 0, b"", [0; 4]),
            wire(true, 2, &[0; 65536], [7; 4]),
            wire(true, 8, b"", [0; 4]),
        ];
        let x = join(&frames);
        for cuts in [vec![x.len()], vec![1; x.len()], vec![5; x.len()]] {
            let e = p(&x, (65536, 65536, 8, 4), &cuts).unwrap();
            let got: Vec<(u64, u64)> = e.iter().filter_map(range).collect();
            let mut want = Vec::new();
            let mut at = 0u64;
            for frame in &frames {
                want.push((at, at + frame.len() as u64));
                at += frame.len() as u64;
            }
            assert_eq!(got, want);
        }
    }

    #[test]
    fn nothing_grows_when_bytes_follow_an_error() {
        use ProtocolError as E;
        let lim = (16, 16, 2, 1);
        let ping = f(true, 9, b"");
        let cases: Vec<(E, Vec<u8>, bool)> = vec![
            (E::FrameTooLarge, wire(true, 2, &[0; 17], [0; 4]), false),
            (
                E::MessageTooLarge,
                join(&[f(false, 2, &[0; 10]), f(true, 0, &[0; 10])]),
                false,
            ),
            (
                E::LengthTooLarge,
                vec![0x82, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0],
                false,
            ),
            (E::NonMinimalLength, vec![0x82, 0xfe, 0, 125], false),
            (E::ReservedBits, vec![0xc2, 0x80], false),
            (E::UnknownOpcode, vec![0x83, 0x80], false),
            (E::ClientNotMasked, vec![0x82, 0x01], false),
            (E::FragmentedControl, vec![0x09, 0x80], false),
            (E::ControlTooLarge, vec![0x89, 0xfe], false),
            (E::UnexpectedContinuation, f(true, 0, b"a"), false),
            (
                E::NewDataDuringFragment,
                join(&[f(false, 1, b"a"), f(true, 1, b"b")]),
                false,
            ),
            (E::InvalidUtf8, f(true, 1, &[b'a', 0xff, b'b']), false),
            (
                E::TooManyFragments,
                join(&[f(false, 2, b"a"), f(false, 0, b"b"), f(true, 0, b"c")]),
                false,
            ),
            (
                E::DataAfterClose,
                join(&[f(true, 8, b""), ping.clone()]),
                false,
            ),
            (E::InvalidClose, f(true, 8, &[3]), false),
            (
                E::TooManyControls,
                join(&[f(false, 2, b"a"), ping.clone(), ping.clone()]),
                false,
            ),
            (E::TruncatedFrame, f(true, 2, &[7; 16])[..15].to_vec(), true),
            (E::TruncatedMessage, f(false, 2, &[7; 16]), true),
        ];
        assert_eq!(cases.len(), 18, "one case for every error kind");
        let mut tail = vec![0u8; 512];
        while tail.len() < 8192 {
            tail.extend(wire(true, 2, &[9; 16], [1, 2, 3, 4]));
            tail.extend(wire(true, 9, b"p", [4, 3, 2, 1]));
        }
        for (want, x, at_finish) in cases {
            let (mut q, e, r) = feed_all(&x, lim);
            if at_finish {
                assert_eq!(r.error, None, "{want:?}");
                assert_eq!(q.finish(), Err(want.clone()));
            } else {
                assert_eq!(r.error, Some(want.clone()));
                assert!(r.consumed <= x.len());
            }
            let end = e.iter().filter_map(range).map(|v| v.1).max().unwrap_or(0);
            assert!(end <= r.consumed as u64, "{want:?}");
            assert_eq!(q.held_capacity(), 0, "{want:?} keeps a buffer");
            let rest = [&x[r.consumed..], &tail[..]].concat();
            for width in [1usize, 7, rest.len()] {
                for chunk in rest.chunks(width).take(600) {
                    let mut seen = 0;
                    let again = q.feed(chunk, |_| seen += 1);
                    assert_eq!(again.consumed, 0, "{want:?}");
                    assert_eq!(again.error, Some(want.clone()));
                    assert_eq!(seen, 0, "{want:?}");
                    assert_eq!(q.held_capacity(), 0, "{want:?}");
                }
            }
            assert_eq!(q.finish(), Err(want.clone()));
            assert_eq!(q.finish(), Err(want));
        }
    }

    #[test]
    fn finish_after_a_full_control_frame() {
        for op in [9u8, 10] {
            let x = wire(true, op, &[7; 125], [1, 2, 3, 4]);
            assert_eq!(x.len(), 131);
            let (mut q, e, r) = feed_all(&x, (125, 4, 8, 4));
            assert_eq!(r.error, None);
            assert_eq!(e.len(), 1);
            assert_eq!(q.finish(), Ok(()));
            assert_eq!(q.held_capacity(), 0);
            for cut in 1..x.len() {
                let (mut q, e, r) = feed_all(&x[..cut], (125, 4, 8, 4));
                assert_eq!(r.error, None);
                assert!(e.is_empty());
                assert_eq!(q.finish(), Err(ProtocolError::TruncatedFrame), "{cut}");
            }
        }
        // The frame limit covers control frames as well.
        assert_eq!(
            feed_all(&wire(true, 9, &[7; 125], [0; 4]), (124, 4, 8, 4))
                .2
                .error,
            Some(ProtocolError::FrameTooLarge)
        );
        let mut reason = vec![3, 232];
        reason.extend([b'r'; 123]);
        let (mut q, _, r) = feed_all(&wire(true, 8, &reason, [0; 4]), (125, 4, 8, 4));
        assert_eq!(r.error, None);
        assert_eq!(q.finish(), Ok(()));
    }
}
