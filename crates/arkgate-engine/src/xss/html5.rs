//! HTML5 tokenizer, ported from `src/libinjection_html5.c`.
//!
//! This is not a general HTML parser. It keeps the quirks of the C code,
//! because the detector depends on them. Each state function returns `true`
//! when it produced a token, like the C functions return 1.

/// Token kinds, same set and order as `enum html5_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenType {
    DataText,
    TagNameOpen,
    TagNameClose,
    TagNameSelfclose,
    TagData,
    TagClose,
    AttrName,
    AttrValue,
    TagComment,
    Doctype,
}

impl TokenType {
    /// The name upstream `testdriver.c` prints for this token kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DataText => "DATA_TEXT",
            Self::TagNameOpen => "TAG_NAME_OPEN",
            Self::TagNameClose => "TAG_NAME_CLOSE",
            Self::TagNameSelfclose => "TAG_NAME_SELFCLOSE",
            Self::TagData => "TAG_DATA",
            Self::TagClose => "TAG_CLOSE",
            Self::AttrName => "ATTR_NAME",
            Self::AttrValue => "ATTR_VALUE",
            Self::TagComment => "TAG_COMMENT",
            Self::Doctype => "DOCTYPE",
        }
    }
}

/// Where in a page the input is assumed to land, same as `enum html5_flags`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// Plain page text.
    DataState,
    /// Inside a tag, after an unquoted attribute value.
    ValueNoQuote,
    /// Inside a single quoted attribute value.
    ValueSingleQuote,
    /// Inside a double quoted attribute value.
    ValueDoubleQuote,
    /// Inside a back quoted attribute value (old Internet Explorer).
    ValueBackQuote,
}

impl Context {
    /// All contexts, in the order `libinjection_xss` tries them.
    pub const ALL: [Self; 5] = [
        Self::DataState,
        Self::ValueNoQuote,
        Self::ValueSingleQuote,
        Self::ValueDoubleQuote,
        Self::ValueBackQuote,
    ];
}

/// The state functions that the C code stores in `hs->state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Eof,
    Data,
    TagOpen,
    TagNameClose,
    SelfClosingStartTag,
    BeforeAttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    AttributeValueSingleQuote,
    AttributeValueDoubleQuote,
    AttributeValueBackQuote,
    AfterAttributeValueQuoted,
}

/// Tokenizer state, same fields as `h5_state_t`.
#[derive(Clone, Debug)]
pub struct Tokenizer<'a> {
    s: &'a [u8],
    pos: usize,
    is_close: bool,
    state: State,
    token_start: usize,
    token_len: usize,
    token_type: TokenType,
}

/// `h5_is_white`. The C code uses `strchr`, which also matches NUL.
fn is_white(ch: u8) -> bool {
    matches!(ch, 0x00 | b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

impl<'a> Tokenizer<'a> {
    /// `libinjection_h5_init`.
    pub fn new(input: &'a [u8], context: Context) -> Self {
        let state = match context {
            Context::DataState => State::Data,
            Context::ValueNoQuote => State::BeforeAttributeName,
            Context::ValueSingleQuote => State::AttributeValueSingleQuote,
            Context::ValueDoubleQuote => State::AttributeValueDoubleQuote,
            Context::ValueBackQuote => State::AttributeValueBackQuote,
        };
        Self {
            s: input,
            pos: 0,
            is_close: false,
            state,
            token_start: 0,
            token_len: 0,
            token_type: TokenType::DataText,
        }
    }

    /// `libinjection_h5_next`. Returns `true` when a token is ready.
    pub fn next_token(&mut self) -> bool {
        match self.state {
            State::Eof => false,
            State::Data => self.state_data(),
            State::TagOpen => self.state_tag_open(),
            State::TagNameClose => self.state_tag_name_close(),
            State::SelfClosingStartTag => self.state_self_closing_start_tag(),
            State::BeforeAttributeName => self.state_before_attribute_name(),
            State::AfterAttributeName => self.state_after_attribute_name(),
            State::BeforeAttributeValue => self.state_before_attribute_value(),
            State::AttributeValueSingleQuote => self.state_attribute_value_quote(b'\''),
            State::AttributeValueDoubleQuote => self.state_attribute_value_quote(b'"'),
            State::AttributeValueBackQuote => self.state_attribute_value_quote(b'`'),
            State::AfterAttributeValueQuoted => self.state_after_attribute_value_quoted(),
        }
    }

    /// Kind of the current token.
    pub fn token_type(&self) -> TokenType {
        self.token_type
    }

    /// Bytes of the current token.
    pub fn token(&self) -> &'a [u8] {
        let end = self.token_start.saturating_add(self.token_len);
        self.s.get(self.token_start..end).unwrap_or(&[])
    }

    fn len(&self) -> usize {
        self.s.len()
    }

    fn at(&self, index: usize) -> Option<u8> {
        self.s.get(index).copied()
    }

    /// `memchr` from `from` to the end. Returns an index into the input.
    fn find(&self, from: usize, byte: u8) -> Option<usize> {
        let tail = self.s.get(from..)?;
        tail.iter().position(|&b| b == byte).map(|i| from + i)
    }

    fn set_token(&mut self, start: usize, len: usize, token_type: TokenType) {
        self.token_start = start;
        self.token_len = len;
        self.token_type = token_type;
    }

    /// Token that runs from the current position to the end of input.
    fn set_token_to_end(&mut self, token_type: TokenType) {
        let len = self.len().saturating_sub(self.pos);
        self.set_token(self.pos, len, token_type);
    }

    /// `h5_skip_white`. Returns the next byte that is not white, or `None`
    /// at the end of input. NUL counts as white here.
    fn skip_white(&mut self) -> Option<u8> {
        while let Some(ch) = self.at(self.pos) {
            match ch {
                0x00 | 0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D => self.pos += 1,
                _ => return Some(ch),
            }
        }
        None
    }

    fn state_data(&mut self) -> bool {
        if self.len() < self.pos {
            // The C code reports an error here. No state can reach it.
            return false;
        }
        match self.find(self.pos, b'<') {
            None => {
                self.set_token_to_end(TokenType::DataText);
                self.state = State::Eof;
                if self.token_len == 0 {
                    return false;
                }
            }
            Some(idx) => {
                self.set_token(self.pos, idx - self.pos, TokenType::DataText);
                self.pos = idx + 1;
                self.state = State::TagOpen;
                if self.token_len == 0 {
                    return self.state_tag_open();
                }
            }
        }
        true
    }

    /// 12.2.4.8
    fn state_tag_open(&mut self) -> bool {
        let Some(ch) = self.at(self.pos) else {
            return false;
        };
        match ch {
            b'!' => {
                self.pos += 1;
                self.state_markup_declaration_open()
            }
            b'/' => {
                self.pos += 1;
                self.is_close = true;
                self.state_end_tag_open()
            }
            b'?' => {
                self.pos += 1;
                self.state_bogus_comment()
            }
            b'%' => {
                // Not in the spec. Old IE and Safari comment format.
                self.pos += 1;
                self.state_bogus_comment2()
            }
            // IE ignores NUL characters in a tag name.
            0 => self.state_tag_name(),
            _ if ch.is_ascii_alphabetic() => self.state_tag_name(),
            _ => {
                if self.pos == 0 {
                    return self.state_data();
                }
                self.set_token(self.pos - 1, 1, TokenType::DataText);
                self.state = State::Data;
                true
            }
        }
    }

    /// 12.2.4.9
    fn state_end_tag_open(&mut self) -> bool {
        let Some(ch) = self.at(self.pos) else {
            return false;
        };
        if ch == b'>' {
            return self.state_data();
        } else if ch.is_ascii_alphabetic() {
            return self.state_tag_name();
        }
        self.is_close = false;
        self.state_bogus_comment()
    }

    fn state_tag_name_close(&mut self) -> bool {
        self.is_close = false;
        self.set_token(self.pos, 1, TokenType::TagNameClose);
        self.pos += 1;
        self.state = if self.pos < self.len() {
            State::Data
        } else {
            State::Eof
        };
        true
    }

    /// 12.2.4.10
    fn state_tag_name(&mut self) -> bool {
        let mut pos = self.pos;
        while let Some(ch) = self.at(pos) {
            if ch == 0 {
                // Not standard. Some old browsers allow NUL in a tag name
                // and ignore it.
                pos += 1;
            } else if is_white(ch) {
                self.set_token(self.pos, pos - self.pos, TokenType::TagNameOpen);
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return true;
            } else if ch == b'/' {
                self.set_token(self.pos, pos - self.pos, TokenType::TagNameOpen);
                self.pos = pos + 1;
                self.state = State::SelfClosingStartTag;
                return true;
            } else if ch == b'>' {
                let len = pos - self.pos;
                if self.is_close {
                    self.set_token(self.pos, len, TokenType::TagClose);
                    self.pos = pos + 1;
                    self.is_close = false;
                    self.state = State::Data;
                } else {
                    self.set_token(self.pos, len, TokenType::TagNameOpen);
                    self.pos = pos;
                    self.state = State::TagNameClose;
                }
                return true;
            } else {
                pos += 1;
            }
        }
        self.set_token_to_end(TokenType::TagNameOpen);
        self.state = State::Eof;
        true
    }

    /// 12.2.4.34
    fn state_before_attribute_name(&mut self) -> bool {
        // The loop replaces the recursion with the self closing state, the
        // same way the C code does it with a goto.
        loop {
            match self.skip_white() {
                None => return false,
                Some(b'/') => {
                    self.pos += 1;
                    if self.at(self.pos).is_some_and(|ch| ch != b'>') {
                        continue;
                    }
                    return self.state_self_closing_start_tag();
                }
                Some(b'>') => {
                    self.state = State::Data;
                    self.set_token(self.pos, 1, TokenType::TagNameClose);
                    self.pos += 1;
                    return true;
                }
                Some(_) => return self.state_attribute_name(),
            }
        }
    }

    fn state_attribute_name(&mut self) -> bool {
        // The first byte always belongs to the name.
        let mut pos = self.pos.saturating_add(1);
        while let Some(ch) = self.at(pos) {
            let (state, next) = if is_white(ch) {
                (State::AfterAttributeName, pos + 1)
            } else if ch == b'/' {
                (State::SelfClosingStartTag, pos + 1)
            } else if ch == b'=' {
                (State::BeforeAttributeValue, pos + 1)
            } else if ch == b'>' {
                (State::TagNameClose, pos)
            } else {
                pos += 1;
                continue;
            };
            self.set_token(self.pos, pos - self.pos, TokenType::AttrName);
            self.state = state;
            self.pos = next;
            return true;
        }
        self.set_token_to_end(TokenType::AttrName);
        self.state = State::Eof;
        self.pos = self.len();
        true
    }

    /// 12.2.4.36
    fn state_after_attribute_name(&mut self) -> bool {
        match self.skip_white() {
            None => false,
            Some(b'/') => {
                self.pos += 1;
                self.state_self_closing_start_tag()
            }
            Some(b'=') => {
                self.pos += 1;
                self.state_before_attribute_value()
            }
            Some(b'>') => self.state_tag_name_close(),
            Some(_) => self.state_attribute_name(),
        }
    }

    /// 12.2.4.37
    fn state_before_attribute_value(&mut self) -> bool {
        match self.skip_white() {
            None => {
                self.state = State::Eof;
                false
            }
            Some(b'"') => self.state_attribute_value_quote(b'"'),
            Some(b'\'') => self.state_attribute_value_quote(b'\''),
            // Not standard, IE only.
            Some(b'`') => self.state_attribute_value_quote(b'`'),
            Some(_) => self.state_attribute_value_no_quote(),
        }
    }

    fn state_attribute_value_quote(&mut self, quote: u8) -> bool {
        // Skip the opening quote in the normal case. At position 0 the
        // tokenizer started inside a value, so there is no quote to skip.
        if self.pos > 0 {
            self.pos += 1;
        }
        match self.find(self.pos, quote) {
            None => {
                self.set_token_to_end(TokenType::AttrValue);
                self.state = State::Eof;
            }
            Some(idx) => {
                self.set_token(self.pos, idx - self.pos, TokenType::AttrValue);
                self.state = State::AfterAttributeValueQuoted;
                self.pos = idx + 1;
            }
        }
        true
    }

    fn state_attribute_value_no_quote(&mut self) -> bool {
        let mut pos = self.pos;
        while let Some(ch) = self.at(pos) {
            if is_white(ch) {
                self.set_token(self.pos, pos - self.pos, TokenType::AttrValue);
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return true;
            } else if ch == b'>' {
                self.set_token(self.pos, pos - self.pos, TokenType::AttrValue);
                self.pos = pos;
                self.state = State::TagNameClose;
                return true;
            }
            pos += 1;
        }
        self.state = State::Eof;
        self.set_token_to_end(TokenType::AttrValue);
        true
    }

    /// 12.2.4.41
    fn state_after_attribute_value_quoted(&mut self) -> bool {
        let Some(ch) = self.at(self.pos) else {
            return false;
        };
        if is_white(ch) {
            self.pos += 1;
            self.state_before_attribute_name()
        } else if ch == b'/' {
            self.pos += 1;
            self.state_self_closing_start_tag()
        } else if ch == b'>' {
            self.set_token(self.pos, 1, TokenType::TagNameClose);
            self.pos += 1;
            self.state = State::Data;
            true
        } else {
            self.state_before_attribute_name()
        }
    }

    /// 12.2.4.43
    fn state_self_closing_start_tag(&mut self) -> bool {
        let Some(ch) = self.at(self.pos) else {
            return false;
        };
        if ch == b'>' {
            // The token is "/>". The slash is the byte before.
            self.set_token(self.pos.saturating_sub(1), 2, TokenType::TagNameSelfclose);
            self.state = State::Data;
            self.pos += 1;
            true
        } else {
            self.state_before_attribute_name()
        }
    }

    /// 12.2.4.44
    fn state_bogus_comment(&mut self) -> bool {
        match self.find(self.pos, b'>') {
            None => {
                self.set_token_to_end(TokenType::TagComment);
                self.pos = self.len();
                self.state = State::Eof;
            }
            Some(idx) => {
                self.set_token(self.pos, idx - self.pos, TokenType::TagComment);
                self.pos = idx + 1;
                self.state = State::Data;
            }
        }
        true
    }

    /// 12.2.4.44 ALT. A comment that ends in `%>`.
    fn state_bogus_comment2(&mut self) -> bool {
        let mut pos = self.pos;
        loop {
            let found = self.find(pos, b'%');
            let Some(idx) = found.filter(|idx| idx + 1 < self.len()) else {
                self.set_token_to_end(TokenType::TagComment);
                self.pos = self.len();
                self.state = State::Eof;
                return true;
            };
            if self.at(idx + 1) != Some(b'>') {
                pos = idx + 1;
                continue;
            }
            self.set_token(self.pos, idx - self.pos, TokenType::TagComment);
            self.pos = idx + 2;
            self.state = State::Data;
            return true;
        }
    }

    /// 8.2.4.45
    fn state_markup_declaration_open(&mut self) -> bool {
        let word = self.s.get(self.pos..self.pos.saturating_add(7));
        if word.is_some_and(|w| w.eq_ignore_ascii_case(b"DOCTYPE")) {
            return self.state_doctype();
        } else if word == Some(b"[CDATA[".as_slice()) {
            // Upper case required.
            self.pos += 7;
            return self.state_cdata();
        } else if self.at(self.pos) == Some(b'-') && self.at(self.pos + 1) == Some(b'-') {
            self.pos += 2;
            return self.state_comment();
        }
        self.state_bogus_comment()
    }

    /// Comment that ends the tokenizer at the end of input.
    fn comment_to_end(&mut self) -> bool {
        self.state = State::Eof;
        self.set_token_to_end(TokenType::TagComment);
        true
    }

    /// 12.2.4.48 to 12.2.4.51. A comment ends at the end of input, at `-->`
    /// or at `-!>`. NUL bytes after the first dash are skipped.
    fn state_comment(&mut self) -> bool {
        let end = self.len();
        let mut pos = self.pos;
        loop {
            // Nothing found, or fewer than 3 bytes left.
            let found = self.find(pos, b'-');
            let Some(idx) = found.filter(|idx| idx + 3 <= end) else {
                return self.comment_to_end();
            };
            let mut offset = 1;
            while self.at(idx + offset) == Some(0) {
                offset += 1;
            }
            let Some(ch) = self.at(idx + offset) else {
                return self.comment_to_end();
            };
            if ch != b'-' && ch != b'!' {
                pos = idx + 1;
                continue;
            }
            offset += 1;
            let Some(ch) = self.at(idx + offset) else {
                return self.comment_to_end();
            };
            if ch != b'>' {
                pos = idx + 1;
                continue;
            }
            offset += 1;
            self.set_token(self.pos, idx - self.pos, TokenType::TagComment);
            self.pos = idx + offset;
            self.state = State::Data;
            return true;
        }
    }

    fn state_cdata(&mut self) -> bool {
        let mut pos = self.pos;
        loop {
            // Nothing found, or fewer than 3 bytes left.
            let found = self.find(pos, b']');
            let Some(idx) = found.filter(|idx| idx + 3 <= self.len()) else {
                self.state = State::Eof;
                self.set_token_to_end(TokenType::DataText);
                return true;
            };
            if self.at(idx + 1) == Some(b']') && self.at(idx + 2) == Some(b'>') {
                self.state = State::Data;
                self.set_token(self.pos, idx - self.pos, TokenType::DataText);
                self.pos = idx + 3;
                return true;
            }
            pos = idx + 1;
        }
    }

    /// 8.2.4.52
    fn state_doctype(&mut self) -> bool {
        match self.find(self.pos, b'>') {
            None => {
                self.state = State::Eof;
                self.set_token_to_end(TokenType::Doctype);
            }
            Some(idx) => {
                self.state = State::Data;
                self.set_token(self.pos, idx - self.pos, TokenType::Doctype);
                self.pos = idx + 1;
            }
        }
        true
    }
}
