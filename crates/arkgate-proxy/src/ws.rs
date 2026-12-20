//! Incremental, bounded RFC 6455 frame parsing. This module performs no I/O.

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
    MessageEnd {
        start: u64,
        end: u64,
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
    pub consumed: usize,
    pub error: Option<ProtocolError>,
}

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
                    self.failed = Some(error.clone());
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

    /// Ends input. A partial frame or fragmented message is rejected.
    pub fn finish(&mut self) -> Result<(), ProtocolError> {
        if let Some(error) = self.failed.clone() {
            return Err(error);
        }
        if self.header_read != 0
            || self.mask_read != 0
            || (self.payload_read != 0 && self.payload_read < self.payload_len)
        {
            return Err(ProtocolError::TruncatedFrame);
        }
        if self.fragment_opcode.is_some() {
            return Err(ProtocolError::TruncatedMessage);
        }
        Ok(())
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
        self.payload
            .push(byte ^ self.mask[(self.payload_read as usize) & 3]);
        self.payload_read += 1;
        if self.payload_read < self.payload_len {
            return Ok(());
        }
        let payload = std::mem::take(&mut self.payload);
        self.finish_payload(payload, emit)
    }

    fn finish_payload(
        &mut self,
        payload: Vec<u8>,
        emit: &mut impl FnMut(Event),
    ) -> Result<(), ProtocolError> {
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
            emit(Event::MessageEnd { start, end });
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
        assert!(matches!(a[1], Event::MessageEnd { start: 0, end: 11 }));
    }
    #[test]
    fn utf8_fragments_and_control() {
        let mut x = f(false, 1, &[0xe2]);
        x.extend(f(true, 0, &[0x82, 0xac]));
        x.extend(f(true, 9, b"x"));
        let e = p(&x, (32, 64, 8, 4), &[1, 2, 3, 4, 5]).unwrap();
        assert!(matches!(e[3], Event::Control { opcode: 9, .. }));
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
}
