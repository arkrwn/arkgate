//! SQL injection detection.
//!
//! This module is a port of the SQLi detector of libinjection
//! (<https://github.com/libinjection/libinjection>), tag `v4.0.3`, commit
//! `40946c5c6a0800a6d6c77d829635e66a6353a934`. libinjection is distributed
//! under the BSD-3-Clause license, see `licenses/libinjection.txt`.
//!
//! The input is split into SQL tokens, the tokens are folded into at most
//! five, and the token types form a fingerprint that is looked up in a list
//! of known attack fingerprints. A few extra checks then drop common false
//! positives. [`detect`] returns the same answer as `libinjection_sqli` in C.
//!
//! Porting notes:
//! - The C code is built with a signed `char` on the common targets. The two
//!   comparisons that depend on it treat bytes above 127 as negative here too.
//! - The C helper `strlenspn` uses `strchr`, which also matches the NUL
//!   terminator of the accept set. A NUL byte in the input is therefore
//!   accepted by every "span of these characters" scan. This is kept.
//! - Token values are stored like the C `val[32]` buffer: at most 31 bytes
//!   and a NUL terminator. Code that reads the value as a C string stops at
//!   the first NUL byte.

mod data;

use data::{CHAR_PARSERS, FINGERPRINTS, KEYWORDS};

/// Size of the token value buffer, including the NUL terminator.
const TOKEN_SIZE: usize = 32;
/// Maximum number of tokens in a fingerprint.
const MAX_TOKENS: usize = 5;

/// Parse the input as is.
pub const FLAG_QUOTE_NONE: u32 = 1;
/// Parse as if the input started inside a single quoted string.
pub const FLAG_QUOTE_SINGLE: u32 = 2;
/// Parse as if the input started inside a double quoted string.
pub const FLAG_QUOTE_DOUBLE: u32 = 4;
/// ANSI comment rules: `--x` starts a comment, `#` is an operator.
pub const FLAG_SQL_ANSI: u32 = 8;
/// MySQL comment rules: `--x` is two operators, `#` starts a comment.
pub const FLAG_SQL_MYSQL: u32 = 16;

const TYPE_NONE: u8 = 0;
const TYPE_KEYWORD: u8 = b'k';
const TYPE_UNION: u8 = b'U';
const TYPE_GROUP: u8 = b'B';
const TYPE_EXPRESSION: u8 = b'E';
const TYPE_SQLTYPE: u8 = b't';
const TYPE_FUNCTION: u8 = b'f';
const TYPE_BAREWORD: u8 = b'n';
const TYPE_NUMBER: u8 = b'1';
const TYPE_VARIABLE: u8 = b'v';
const TYPE_STRING: u8 = b's';
const TYPE_OPERATOR: u8 = b'o';
const TYPE_LOGIC_OPERATOR: u8 = b'&';
const TYPE_COMMENT: u8 = b'c';
const TYPE_COLLATE: u8 = b'A';
const TYPE_LEFTPARENS: u8 = b'(';
const TYPE_RIGHTPARENS: u8 = b')';
const TYPE_LEFTBRACE: u8 = b'{';
const TYPE_RIGHTBRACE: u8 = b'}';
const TYPE_DOT: u8 = b'.';
const TYPE_COMMA: u8 = b',';
const TYPE_COLON: u8 = b':';
const TYPE_SEMICOLON: u8 = b';';
const TYPE_TSQL: u8 = b'T';
const TYPE_UNKNOWN: u8 = b'?';
const TYPE_EVIL: u8 = b'X';
const TYPE_FINGERPRINT: u8 = b'F';
const TYPE_BACKSLASH: u8 = b'\\';

const CHAR_NULL: u8 = 0;
const CHAR_SINGLE: u8 = b'\'';
const CHAR_DOUBLE: u8 = b'"';
const CHAR_TICK: u8 = b'`';

/// Bytes that end a bare word. NUL also ends it, see [`cspan`].
const WORD_END: &[u8] = b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0";
/// Bytes that end a variable name. NUL also ends it.
const VAR_END: &[u8] = b" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r'`\"";
const HEX_DIGITS: &[u8] = b"0123456789ABCDEFabcdef";
const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Token parser selected by the first byte, `char_parse_map` in C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Parser {
    White,
    Operator1,
    Operator2,
    Backslash,
    Dash,
    String,
    Hash,
    Number,
    Slash,
    Char,
    Var,
    Other,
    Money,
    Tick,
    UString,
    QString,
    NqString,
    XString,
    BString,
    EString,
    BWord,
    Word,
}

/// One SQL token, `stoken_t` in C.
#[derive(Clone, Copy, Debug, Default)]
pub struct Token {
    /// Offset of the token in the input.
    pub pos: usize,
    /// Length of the stored value, at most 31.
    pub len: usize,
    /// Number of leading `@` of a variable.
    pub count: u8,
    /// Token type, one ASCII byte. Zero means no token.
    pub kind: u8,
    /// Opening quote of a string, zero when there is none.
    pub str_open: u8,
    /// Closing quote of a string, zero when there is none.
    pub str_close: u8,
    val: [u8; TOKEN_SIZE],
}

impl Token {
    /// The stored value read as a C string: it stops at the first NUL byte.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        let end = self.val.iter().position(|&b| b == 0).unwrap_or(0);
        &self.val[..end]
    }

    /// `st_assign`: keeps at most 31 bytes of `value`.
    fn assign(&mut self, kind: u8, pos: usize, value: &[u8]) {
        let last = value.len().min(TOKEN_SIZE - 1);
        self.kind = kind;
        self.pos = pos;
        self.len = last;
        self.val[..last].copy_from_slice(&value[..last]);
        self.val[last] = CHAR_NULL;
    }

    /// `st_assign_char`.
    fn assign_char(&mut self, kind: u8, pos: usize, value: u8) {
        self.kind = kind;
        self.pos = pos;
        self.len = 1;
        self.val[0] = value;
        self.val[1] = CHAR_NULL;
    }

    /// True when the value is exactly `word`, ignoring ASCII case.
    /// Same as `cstrcasecmp(word, val, len) == 0` for an upper case `word`.
    fn is_word(&self, word: &[u8]) -> bool {
        self.val[..self.len].eq_ignore_ascii_case(word)
    }

    fn is_arithmetic_op(&self) -> bool {
        self.kind == TYPE_OPERATOR
            && self.len == 1
            && matches!(self.val[0], b'*' | b'/' | b'-' | b'+' | b'%')
    }

    fn is_unary_op(&self) -> bool {
        if self.kind != TYPE_OPERATOR {
            return false;
        }
        match self.len {
            1 => matches!(self.val[0], b'+' | b'-' | b'!' | b'~'),
            2 => self.val[0] == b'!' && self.val[1] == b'!',
            3 => self.is_word(b"NOT"),
            _ => false,
        }
    }
}

/// Byte at `i`, or NUL when out of range. Every caller checks the range the
/// same way the C code does, the fallback only keeps the port free of panics.
fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(CHAR_NULL)
}

/// The input from `from` to the end.
fn tail(s: &[u8], from: usize) -> &[u8] {
    s.get(from..).unwrap_or(&[])
}

/// `len` bytes of the input starting at `from`.
fn sub(s: &[u8], from: usize, len: usize) -> &[u8] {
    let rest = tail(s, from);
    rest.get(..len).unwrap_or(rest)
}

/// Absolute offset of the first `byte` at or after `from`.
fn find_byte(s: &[u8], from: usize, byte: u8) -> Option<usize> {
    tail(s, from)
        .iter()
        .position(|&b| b == byte)
        .map(|off| from + off)
}

/// `memchr2`: offset of the two byte sequence `c0 c1` in `haystack`.
fn find_pair(haystack: &[u8], c0: u8, c1: u8) -> Option<usize> {
    haystack.windows(2).position(|w| w[0] == c0 && w[1] == c1)
}

/// `my_memmem`: offset of `needle` in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// `strlenspn`: length of the leading run of bytes from `accept`.
/// A NUL byte is always accepted, see the module notes.
fn span(s: &[u8], accept: &[u8]) -> usize {
    s.iter()
        .position(|&b| b != 0 && !accept.contains(&b))
        .unwrap_or(s.len())
}

/// `strlencspn`: length of the leading run of bytes not in `reject`.
/// A NUL byte always ends the run.
fn cspan(s: &[u8], reject: &[u8]) -> usize {
    s.iter()
        .position(|&b| b == 0 || reject.contains(&b))
        .unwrap_or(s.len())
}

fn char_is_white(ch: u8) -> bool {
    matches!(ch, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0xa0 | 0x00)
}

/// Looks up a word, operator or `0` prefixed fingerprint, ignoring ASCII
/// case. Returns the token type or zero. `bsearch_keyword_type` in C.
fn lookup_word(key: &[u8]) -> u8 {
    if key.is_empty() || key.len() >= TOKEN_SIZE {
        return CHAR_NULL;
    }
    let mut buf = [0u8; TOKEN_SIZE];
    let upper = &mut buf[..key.len()];
    upper.copy_from_slice(key);
    upper.make_ascii_uppercase();
    let upper: &[u8] = upper;
    // Upstream keeps fingerprints in the keyword table with a `0` prefix.
    // No keyword starts with `0`, so the two lists can be searched apart.
    if let Some(fingerprint) = upper.strip_prefix(b"0") {
        return match FINGERPRINTS.binary_search_by(|probe| probe.as_bytes().cmp(fingerprint)) {
            Ok(_) => TYPE_FINGERPRINT,
            Err(_) => CHAR_NULL,
        };
    }
    match KEYWORDS.binary_search_by(|probe| probe.0.as_bytes().cmp(upper)) {
        Ok(i) => KEYWORDS[i].1,
        Err(_) => CHAR_NULL,
    }
}

/// Tokenizer and folding state, `struct libinjection_sqli_state` in C.
#[derive(Clone, Debug)]
pub struct State<'a> {
    s: &'a [u8],
    flags: u32,
    pos: usize,
    tokenvec: [Token; 8],
    current: usize,
    fingerprint: [u8; 8],
    stats_comment_ddx: usize,
    stats_comment_hash: usize,
    stats_tokens: usize,
}

impl<'a> State<'a> {
    /// `libinjection_sqli_init`. A zero `flags` means no quote and ANSI.
    #[must_use]
    pub fn new(input: &'a [u8], flags: u32) -> Self {
        let flags = if flags == 0 {
            FLAG_QUOTE_NONE | FLAG_SQL_ANSI
        } else {
            flags
        };
        State {
            s: input,
            flags,
            pos: 0,
            tokenvec: [Token::default(); 8],
            current: 0,
            fingerprint: [0; 8],
            stats_comment_ddx: 0,
            stats_comment_hash: 0,
            stats_tokens: 0,
        }
    }

    /// The token written by the last call to [`State::tokenize`].
    #[must_use]
    pub fn current(&self) -> &Token {
        &self.tokenvec[self.current]
    }

    /// Token `i` after [`State::fold`], `libinjection_sqli_get_token` in C.
    #[must_use]
    pub fn token(&self, i: usize) -> Option<&Token> {
        if i > MAX_TOKENS {
            return None;
        }
        self.tokenvec.get(i)
    }

    /// The fingerprint computed by the last call to [`State::fingerprint`].
    #[must_use]
    pub fn fingerprint_bytes(&self) -> &[u8] {
        let end = self.fingerprint.iter().position(|&b| b == 0).unwrap_or(0);
        &self.fingerprint[..end]
    }

    fn cur(&mut self) -> &mut Token {
        &mut self.tokenvec[self.current]
    }

    fn parse_operator1(&mut self) -> usize {
        let pos = self.pos;
        let ch = at(self.s, pos);
        self.cur().assign_char(TYPE_OPERATOR, pos, ch);
        pos + 1
    }

    fn parse_other(&mut self) -> usize {
        let pos = self.pos;
        let ch = at(self.s, pos);
        self.cur().assign_char(TYPE_UNKNOWN, pos, ch);
        pos + 1
    }

    fn parse_char(&mut self) -> usize {
        let pos = self.pos;
        let ch = at(self.s, pos);
        self.cur().assign_char(ch, pos, ch);
        pos + 1
    }

    fn parse_eol_comment(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        match find_byte(s, pos, b'\n') {
            None => {
                self.cur().assign(TYPE_COMMENT, pos, tail(s, pos));
                s.len()
            }
            Some(end) => {
                self.cur().assign(TYPE_COMMENT, pos, sub(s, pos, end - pos));
                end + 1
            }
        }
    }

    /// `#` is an operator in ANSI mode and a comment in MySQL mode.
    fn parse_hash(&mut self) -> usize {
        self.stats_comment_hash += 1;
        if self.flags & FLAG_SQL_MYSQL != 0 {
            self.stats_comment_hash += 1;
            self.parse_eol_comment()
        } else {
            let pos = self.pos;
            self.cur().assign_char(TYPE_OPERATOR, pos, b'#');
            pos + 1
        }
    }

    fn parse_dash(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;

        // `--` then white space or end of input is a comment everywhere.
        // `--x` is a comment in ANSI mode and two operators in MySQL mode.
        if (pos + 2 < slen && s[pos + 1] == b'-' && char_is_white(s[pos + 2]))
            || (pos + 2 == slen && s[pos + 1] == b'-')
        {
            self.parse_eol_comment()
        } else if pos + 1 < slen && s[pos + 1] == b'-' && self.flags & FLAG_SQL_ANSI != 0 {
            self.stats_comment_ddx += 1;
            self.parse_eol_comment()
        } else {
            self.cur().assign_char(TYPE_OPERATOR, pos, b'-');
            pos + 1
        }
    }

    fn parse_slash(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;
        if pos + 1 >= slen || s[pos + 1] != b'*' {
            return self.parse_operator1();
        }

        // Skip the opening `/*` and look for the closing `*/`.
        let end = find_pair(tail(s, pos + 2), b'*', b'/');
        let clen = match end {
            None => slen - pos,
            Some(off) => off + 4,
        };

        // A nested comment opener and the MySQL `/*!` form cannot be parsed
        // reliably, so both are marked as evil.
        let nested =
            end.is_some_and(|off| find_pair(sub(s, pos + 2, off + 1), b'/', b'*').is_some());
        let mysql = pos + 2 < slen && s[pos + 2] == b'!';
        let ctype = if nested || mysql {
            TYPE_EVIL
        } else {
            TYPE_COMMENT
        };

        self.cur().assign(ctype, pos, sub(s, pos, clen));
        pos + clen
    }

    fn parse_backslash(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;

        // MySQL alias for NULL: `\N`, capital N only.
        if pos + 1 < s.len() && s[pos + 1] == b'N' {
            self.cur().assign(TYPE_NUMBER, pos, sub(s, pos, 2));
            pos + 2
        } else {
            let ch = at(s, pos);
            self.cur().assign_char(TYPE_BACKSLASH, pos, ch);
            pos + 1
        }
    }

    fn parse_operator2(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;

        if pos + 1 >= slen {
            return self.parse_operator1();
        }

        if pos + 2 < slen && s[pos] == b'<' && s[pos + 1] == b'=' && s[pos + 2] == b'>' {
            self.cur().assign(TYPE_OPERATOR, pos, sub(s, pos, 3));
            return pos + 3;
        }

        let ch = lookup_word(sub(s, pos, 2));
        if ch != CHAR_NULL {
            self.cur().assign(ch, pos, sub(s, pos, 2));
            return pos + 2;
        }

        if s[pos] == b':' {
            // A lone `:` is not an operator.
            self.cur().assign(TYPE_COLON, pos, sub(s, pos, 1));
            pos + 1
        } else {
            self.parse_operator1()
        }
    }

    /// Parses a quoted string that starts at `pos`. `offset` is the length
    /// of the opening quote, zero when the quote is only assumed.
    /// A backslash or a doubled delimiter escapes the delimiter.
    fn parse_string_core(&mut self, pos: usize, delim: u8, offset: usize) -> usize {
        let s = self.s;
        let len = s.len();
        let start = pos + offset;
        let mut qpos = find_byte(s, start, delim);

        self.cur().str_open = if offset > 0 { delim } else { CHAR_NULL };

        loop {
            let Some(q) = qpos else {
                // No closing quote: the string runs to the end of the input.
                let tok = self.cur();
                tok.assign(TYPE_STRING, start, tail(s, start));
                tok.str_close = CHAR_NULL;
                return len;
            };
            if is_backslash_escaped(s, start, q) {
                qpos = find_byte(s, q + 1, delim);
            } else if q + 1 < len && s[q + 1] == s[q] {
                qpos = find_byte(s, q + 2, delim);
            } else {
                let tok = self.cur();
                tok.assign(TYPE_STRING, start, sub(s, start, q - start));
                tok.str_close = delim;
                return q + 1;
            }
        }
    }

    /// The current byte is a single or double quote.
    fn parse_string(&mut self) -> usize {
        let pos = self.pos;
        let delim = at(self.s, pos);
        self.parse_string_core(pos, delim, 1)
    }

    /// `E'...'` (PostgreSQL escaped string) and `N'...'` (MySQL national).
    fn parse_estring(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        if pos + 2 >= s.len() || s[pos + 1] != CHAR_SINGLE {
            return self.parse_word();
        }
        self.parse_string_core(pos, CHAR_SINGLE, 2)
    }

    /// `U&'...'`.
    fn parse_ustring(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        if pos + 2 < s.len() && s[pos + 1] == b'&' && s[pos + 2] == b'\'' {
            self.pos += 2;
            let pos = self.parse_string();
            let tok = self.cur();
            tok.str_open = b'u';
            if tok.str_close == b'\'' {
                tok.str_close = b'u';
            }
            pos
        } else {
            self.parse_word()
        }
    }

    /// Oracle `q'[...]'` string. `offset` skips the `N` of `nq'...'`.
    fn parse_qstring_core(&mut self, offset: usize) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos + offset;

        if pos >= slen
            || (s[pos] != b'q' && s[pos] != b'Q')
            || pos + 2 >= slen
            || s[pos + 1] != b'\''
        {
            return self.parse_word();
        }

        // C compares a signed char with 33, so bytes above 127 fail too.
        let ch = match s[pos + 2] {
            ch if !(33..=127).contains(&ch) => return self.parse_word(),
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            b'<' => b'>',
            ch => ch,
        };

        let body = pos + 3;
        match find_pair(tail(s, body), ch, b'\'') {
            None => {
                let tok = self.cur();
                tok.assign(TYPE_STRING, body, tail(s, body));
                tok.str_open = b'q';
                tok.str_close = CHAR_NULL;
                slen
            }
            Some(off) => {
                let tok = self.cur();
                tok.assign(TYPE_STRING, body, sub(s, body, off));
                tok.str_open = b'q';
                tok.str_close = b'q';
                body + off + 2
            }
        }
    }

    fn parse_nqstring(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        if pos + 2 < s.len() && s[pos + 1] == CHAR_SINGLE {
            return self.parse_estring();
        }
        self.parse_qstring_core(1)
    }

    /// Binary literal `b'01'` and hex literal `x'0f'`.
    fn parse_literal(&mut self, digits: &[u8]) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;

        if pos + 2 >= slen || s[pos + 1] != b'\'' {
            return self.parse_word();
        }

        let wlen = span(tail(s, pos + 2), digits);
        if pos + 2 + wlen >= slen || s[pos + 2 + wlen] != b'\'' {
            return self.parse_word();
        }
        self.cur().assign(TYPE_NUMBER, pos, sub(s, pos, wlen + 3));
        pos + 2 + wlen + 1
    }

    /// SQL Server bracket word: `[name]`.
    fn parse_bword(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        match find_byte(s, pos, b']') {
            None => {
                self.cur().assign(TYPE_BAREWORD, pos, tail(s, pos));
                s.len()
            }
            Some(end) => {
                self.cur()
                    .assign(TYPE_BAREWORD, pos, sub(s, pos, end - pos + 1));
                end + 1
            }
        }
    }

    fn parse_word(&mut self) -> usize {
        let s = self.s;
        let pos = self.pos;
        let wlen = cspan(tail(s, pos), WORD_END);

        self.cur().assign(TYPE_BAREWORD, pos, sub(s, pos, wlen));

        // A keyword may be glued to what follows by `.` or a backtick,
        // like `SELECT.1` or SELECT`column`.
        let tok = *self.cur();
        for i in 0..tok.len {
            let delim = tok.val[i];
            if delim == b'.' || delim == b'`' {
                let ch = lookup_word(&tok.val[..i]);
                if ch != TYPE_NONE && ch != TYPE_BAREWORD {
                    let cur = self.cur();
                    *cur = Token::default();
                    cur.assign(ch, pos, sub(s, pos, i));
                    return pos + i;
                }
            }
        }

        // Normal lookup of the whole word, when it fits the token buffer.
        if wlen < TOKEN_SIZE {
            let ch = lookup_word(&tok.val[..wlen]);
            self.cur().kind = if ch == CHAR_NULL { TYPE_BAREWORD } else { ch };
        }
        pos + wlen
    }

    /// MySQL backtick names are a mix of a string and a bare word.
    fn parse_tick(&mut self) -> usize {
        let pos = self.parse_string_core(self.pos, CHAR_TICK, 1);
        let tok = self.cur();
        let ch = lookup_word(&tok.val[..tok.len]);
        tok.kind = if ch == TYPE_FUNCTION {
            TYPE_FUNCTION
        } else {
            TYPE_BAREWORD
        };
        pos
    }

    fn parse_var(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let mut pos = self.pos + 1;

        // Skip an optional second `@`. The count is kept to print the token.
        if pos < slen && s[pos] == b'@' {
            pos += 1;
            self.cur().count = 2;
        } else {
            self.cur().count = 1;
        }

        // MySQL allows @@`version` and quoted variable names.
        if pos < slen {
            if s[pos] == b'`' {
                self.pos = pos;
                let pos = self.parse_tick();
                self.cur().kind = TYPE_VARIABLE;
                return pos;
            } else if s[pos] == CHAR_SINGLE || s[pos] == CHAR_DOUBLE {
                self.pos = pos;
                let pos = self.parse_string();
                self.cur().kind = TYPE_VARIABLE;
                return pos;
            }
        }

        let xlen = cspan(tail(s, pos), VAR_END);
        self.cur().assign(TYPE_VARIABLE, pos, sub(s, pos, xlen));
        pos + xlen
    }

    fn parse_money(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let pos = self.pos;

        if pos + 1 >= slen {
            self.cur().assign_char(TYPE_BAREWORD, pos, b'$');
            return slen;
        }

        // $1,000.00 or $1.000,00. This also takes `$....,,,111`.
        let xlen = span(tail(s, pos + 1), b"0123456789.,");
        if xlen == 0 {
            if s[pos + 1] == b'$' {
                // `$$ ... $$` is a PostgreSQL string.
                let body = pos + 2;
                return match find_pair(tail(s, body), b'$', b'$') {
                    None => {
                        let tok = self.cur();
                        tok.assign(TYPE_STRING, body, tail(s, body));
                        tok.str_open = b'$';
                        tok.str_close = CHAR_NULL;
                        slen
                    }
                    Some(off) => {
                        let tok = self.cur();
                        tok.assign(TYPE_STRING, body, sub(s, body, off));
                        tok.str_open = b'$';
                        tok.str_close = b'$';
                        body + off + 2
                    }
                };
            }

            // Maybe a PostgreSQL `$tag$ ... $tag$` string.
            let xlen = span(tail(s, pos + 1), LETTERS);
            if xlen == 0 {
                self.cur().assign_char(TYPE_BAREWORD, pos, b'$');
                return pos + 1;
            }
            if pos + xlen + 1 == slen || at(s, pos + xlen + 1) != b'$' {
                self.cur().assign_char(TYPE_BAREWORD, pos, b'$');
                return pos + 1;
            }

            // Found the opening `$tag$`, look for the closing one.
            let body = pos + xlen + 2;
            match find_bytes(tail(s, body), sub(s, pos, xlen + 2)) {
                None => {
                    let tok = self.cur();
                    tok.assign(TYPE_STRING, body, tail(s, body));
                    tok.str_open = b'$';
                    tok.str_close = CHAR_NULL;
                    slen
                }
                Some(off) => {
                    let tok = self.cur();
                    tok.assign(TYPE_STRING, body, sub(s, body, off));
                    tok.str_open = b'$';
                    tok.str_close = b'$';
                    body + off + xlen + 2
                }
            }
        } else if xlen == 1 && s[pos + 1] == b'.' {
            // `$.` is parsed as a word.
            self.parse_word()
        } else {
            self.cur().assign(TYPE_NUMBER, pos, sub(s, pos, 1 + xlen));
            pos + 1 + xlen
        }
    }

    fn parse_number(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let mut pos = self.pos;
        let mut have_e = false;
        let mut have_exp = false;

        if at(s, pos) == b'0' && pos + 1 < slen {
            let digits: Option<&[u8]> = match s[pos + 1] {
                b'X' | b'x' => Some(HEX_DIGITS),
                b'B' | b'b' => Some(b"01"),
                _ => None,
            };
            if let Some(digits) = digits {
                let xlen = span(tail(s, pos + 2), digits);
                return if xlen == 0 {
                    self.cur().assign(TYPE_BAREWORD, pos, sub(s, pos, 2));
                    pos + 2
                } else {
                    self.cur().assign(TYPE_NUMBER, pos, sub(s, pos, 2 + xlen));
                    pos + 2 + xlen
                };
            }
        }

        let start = pos;
        while pos < slen && s[pos].is_ascii_digit() {
            pos += 1;
        }

        if pos < slen && s[pos] == b'.' {
            pos += 1;
            while pos < slen && s[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos - start == 1 {
                // A lone dot.
                self.cur().assign_char(TYPE_DOT, start, b'.');
                return pos;
            }
        }

        if pos < slen && (s[pos] == b'E' || s[pos] == b'e') {
            have_e = true;
            pos += 1;
            if pos < slen && (s[pos] == b'+' || s[pos] == b'-') {
                pos += 1;
            }
            while pos < slen && s[pos].is_ascii_digit() {
                have_exp = true;
                pos += 1;
            }
        }

        // Oracle float and double suffix, as in `1.2f` and `1.2d`.
        if pos < slen && matches!(s[pos], b'd' | b'D' | b'f' | b'F') {
            if pos + 1 == slen {
                pos += 1;
            } else {
                let next = s[pos + 1];
                // `1fUNION` is read as `1f UNION`, `123FROM` as `123 FROM`.
                if char_is_white(next) || next == b';' || next == b'u' || next == b'U' {
                    pos += 1;
                }
            }
        }

        // Forms like `1.e` and `10.10E` have an exponent mark and no
        // exponent. MySQL ignores them, so no token is produced.
        if !(have_e && !have_exp) {
            self.cur()
                .assign(TYPE_NUMBER, start, sub(s, start, pos - start));
        }

        pos
    }

    /// Reads the next token into the current slot. Returns false at the end
    /// of the input. `libinjection_sqli_tokenize` in C.
    pub fn tokenize(&mut self) -> bool {
        let slen = self.s.len();
        if slen == 0 {
            return false;
        }

        *self.cur() = Token::default();

        // In a quote mode, pretend the input starts with that quote.
        if self.pos == 0 && self.flags & (FLAG_QUOTE_SINGLE | FLAG_QUOTE_DOUBLE) != 0 {
            let delim = if self.flags & FLAG_QUOTE_SINGLE != 0 {
                CHAR_SINGLE
            } else {
                CHAR_DOUBLE
            };
            self.pos = self.parse_string_core(0, delim, 0);
            self.stats_tokens += 1;
            return true;
        }

        while self.pos < slen {
            let ch = self.s[self.pos];
            self.pos = match CHAR_PARSERS[usize::from(ch)] {
                Parser::White => self.pos + 1,
                Parser::Operator1 => self.parse_operator1(),
                Parser::Operator2 => self.parse_operator2(),
                Parser::Backslash => self.parse_backslash(),
                Parser::Dash => self.parse_dash(),
                Parser::String => self.parse_string(),
                Parser::Hash => self.parse_hash(),
                Parser::Number => self.parse_number(),
                Parser::Slash => self.parse_slash(),
                Parser::Char => self.parse_char(),
                Parser::Var => self.parse_var(),
                Parser::Other => self.parse_other(),
                Parser::Money => self.parse_money(),
                Parser::Tick => self.parse_tick(),
                Parser::UString => self.parse_ustring(),
                Parser::QString => self.parse_qstring_core(0),
                Parser::NqString => self.parse_nqstring(),
                Parser::XString => self.parse_literal(HEX_DIGITS),
                Parser::BString => self.parse_literal(b"01"),
                Parser::EString => self.parse_estring(),
                Parser::BWord => self.parse_bword(),
                Parser::Word => self.parse_word(),
            };

            if self.cur().kind != CHAR_NULL {
                self.stats_tokens += 1;
                return true;
            }
        }
        false
    }

    /// Merges two tokens when they form a known phrase, like `UNION ALL`.
    fn syntax_merge_words(&mut self, ia: usize, ib: usize) -> bool {
        let a = self.tokenvec[ia];
        let b = self.tokenvec[ib];

        let mergeable = |kind: u8| {
            matches!(
                kind,
                TYPE_KEYWORD
                    | TYPE_BAREWORD
                    | TYPE_OPERATOR
                    | TYPE_UNION
                    | TYPE_FUNCTION
                    | TYPE_EXPRESSION
                    | TYPE_TSQL
                    | TYPE_SQLTYPE
            )
        };
        if !mergeable(a.kind) {
            return false;
        }
        if !(mergeable(b.kind) || b.kind == TYPE_LOGIC_OPERATOR) {
            return false;
        }

        let sz1 = a.len;
        let sz2 = b.len;
        let sz3 = sz1 + sz2 + 1;
        if sz3 >= TOKEN_SIZE {
            return false;
        }

        let mut tmp = [0u8; TOKEN_SIZE];
        tmp[..sz1].copy_from_slice(&a.val[..sz1]);
        tmp[sz1] = b' ';
        tmp[sz1 + 1..sz3].copy_from_slice(&b.val[..sz2]);

        let ch = lookup_word(&tmp[..sz3]);
        if ch == CHAR_NULL {
            return false;
        }
        self.tokenvec[ia].assign(ch, a.pos, &tmp[..sz3]);
        true
    }

    /// Reads one more token into slot `pos`. A comment is remembered and
    /// overwritten by the next token, anything else advances `pos`.
    fn fold_next(&mut self, pos: &mut usize, last_comment: &mut Token) -> bool {
        self.current = *pos;
        let more = self.tokenize();
        if more {
            if self.cur().kind == TYPE_COMMENT {
                *last_comment = *self.cur();
            } else {
                last_comment.kind = CHAR_NULL;
                *pos += 1;
            }
        }
        more
    }

    /// Five token shapes that are folded again from the start.
    fn is_five_token_special(&self) -> bool {
        let k = [
            self.tokenvec[0].kind,
            self.tokenvec[1].kind,
            self.tokenvec[2].kind,
            self.tokenvec[3].kind,
            self.tokenvec[4].kind,
        ];
        (k[0] == TYPE_NUMBER
            && (k[1] == TYPE_OPERATOR || k[1] == TYPE_COMMA)
            && k[2] == TYPE_LEFTPARENS
            && k[3] == TYPE_NUMBER
            && k[4] == TYPE_RIGHTPARENS)
            || (k[0] == TYPE_BAREWORD
                && k[1] == TYPE_OPERATOR
                && k[2] == TYPE_LEFTPARENS
                && (k[3] == TYPE_BAREWORD || k[3] == TYPE_NUMBER)
                && k[4] == TYPE_RIGHTPARENS)
            || (k[0] == TYPE_NUMBER
                && k[1] == TYPE_RIGHTPARENS
                && k[2] == TYPE_COMMA
                && k[3] == TYPE_LEFTPARENS
                && k[4] == TYPE_NUMBER)
            || (k[0] == TYPE_BAREWORD
                && k[1] == TYPE_RIGHTPARENS
                && k[2] == TYPE_OPERATOR
                && k[3] == TYPE_LEFTPARENS
                && k[4] == TYPE_BAREWORD)
    }

    /// Tokenizes and folds the input into at most five tokens. Returns the
    /// number of tokens. `libinjection_sqli_fold` in C.
    ///
    /// `pos` is the slot of the next token and `left` the number of tokens
    /// that are final. The loop keeps `left <= pos <= 6`, and a slot at
    /// `left + n` is read only when `pos - left > n`, so every index stays
    /// inside the eight slots and no subtraction can underflow.
    ///
    /// The rules are kept one by one in the upstream order, also where two
    /// neighbours have the same effect, so the code can be compared with C.
    #[allow(clippy::if_same_then_else)]
    pub fn fold(&mut self) -> usize {
        let mut last_comment = Token::default();
        let mut pos: usize = 0;
        let mut left: usize = 0;
        let mut more = true;

        // Skip leading comments, left parentheses, types and unary operators.
        self.current = 0;
        while more {
            more = self.tokenize();
            let t = &self.tokenvec[0];
            if !(t.kind == TYPE_COMMENT
                || t.kind == TYPE_LEFTPARENS
                || t.kind == TYPE_SQLTYPE
                || t.is_unary_op())
            {
                break;
            }
        }

        if !more {
            return 0;
        }
        pos += 1;

        loop {
            if pos >= MAX_TOKENS && self.is_five_token_special() {
                if pos > MAX_TOKENS {
                    self.tokenvec[1] = self.tokenvec[MAX_TOKENS];
                    pos = 2;
                } else {
                    pos = 1;
                }
                left = 0;
            }

            if !more || left >= MAX_TOKENS {
                left = pos;
                break;
            }

            // Get up to two tokens.
            while more && pos <= MAX_TOKENS && pos - left < 2 {
                more = self.fold_next(&mut pos, &mut last_comment);
            }
            if pos - left < 2 {
                left = pos;
                continue;
            }

            let a = self.tokenvec[left];
            let b = self.tokenvec[left + 1];

            if a.kind == TYPE_STRING && b.kind == TYPE_STRING {
                // "foo" "bar" is valid SQL, drop the second string.
                pos -= 1;
                continue;
            } else if a.kind == TYPE_SEMICOLON && b.kind == TYPE_SEMICOLON {
                // Fold repeated semicolons.
                pos -= 1;
                continue;
            } else if (a.kind == TYPE_OPERATOR || a.kind == TYPE_LOGIC_OPERATOR)
                && (b.is_unary_op() || b.kind == TYPE_SQLTYPE)
            {
                pos -= 1;
                left = 0;
                continue;
            } else if a.kind == TYPE_LEFTPARENS && b.is_unary_op() {
                pos -= 1;
                left = left.saturating_sub(1);
                continue;
            } else if self.syntax_merge_words(left, left + 1) {
                pos -= 1;
                left = left.saturating_sub(1);
                continue;
            } else if a.kind == TYPE_SEMICOLON
                && b.kind == TYPE_FUNCTION
                && (b.val[0] == b'I' || b.val[0] == b'i')
                && (b.val[1] == b'F' || b.val[1] == b'f')
            {
                // IF is a function, but after a semicolon it is the
                // Transact-SQL control flow word.
                self.tokenvec[left + 1].kind = TYPE_TSQL;
                continue;
            } else if (a.kind == TYPE_BAREWORD || a.kind == TYPE_VARIABLE)
                && b.kind == TYPE_LEFTPARENS
                && (a.is_word(b"USER_ID")
                    || a.is_word(b"USER_NAME")
                    || a.is_word(b"DATABASE")
                    || a.is_word(b"PASSWORD")
                    || a.is_word(b"USER")
                    || a.is_word(b"CURRENT_USER")
                    || a.is_word(b"CURRENT_DATE")
                    || a.is_word(b"CURRENT_TIME")
                    || a.is_word(b"CURRENT_TIMESTAMP")
                    || a.is_word(b"LOCALTIME")
                    || a.is_word(b"LOCALTIMESTAMP"))
            {
                // Words that are column names or functions. Before a left
                // parenthesis they are functions.
                self.tokenvec[left].kind = TYPE_FUNCTION;
                continue;
            } else if a.kind == TYPE_KEYWORD && (a.is_word(b"IN") || a.is_word(b"NOT IN")) {
                // `IN (` is an operator. Any other `IN` is a plain word,
                // for example in `IN BOOLEAN MODE`.
                self.tokenvec[left].kind = if b.kind == TYPE_LEFTPARENS {
                    TYPE_OPERATOR
                } else {
                    TYPE_BAREWORD
                };
                continue;
            } else if a.kind == TYPE_OPERATOR && (a.is_word(b"LIKE") || a.is_word(b"NOT LIKE")) {
                if b.kind == TYPE_LEFTPARENS
                    && !(left > 0
                        && matches!(
                            self.tokenvec[left - 1].kind,
                            TYPE_NUMBER
                                | TYPE_STRING
                                | TYPE_BAREWORD
                                | TYPE_VARIABLE
                                | TYPE_RIGHTPARENS
                        ))
                {
                    // `SELECT LIKE(...` is a function call.
                    self.tokenvec[left].kind = TYPE_FUNCTION;
                }
            } else if a.kind == TYPE_SQLTYPE
                && matches!(
                    b.kind,
                    TYPE_BAREWORD
                        | TYPE_NUMBER
                        | TYPE_SQLTYPE
                        | TYPE_LEFTPARENS
                        | TYPE_FUNCTION
                        | TYPE_VARIABLE
                        | TYPE_STRING
                )
            {
                self.tokenvec[left] = b;
                pos -= 1;
                left = 0;
                continue;
            } else if a.kind == TYPE_COLLATE && b.kind == TYPE_BAREWORD {
                // There are too many collations to list. A bare word with
                // an underscore after COLLATE is taken as a type.
                if b.value().contains(&b'_') {
                    self.tokenvec[left + 1].kind = TYPE_SQLTYPE;
                    left = 0;
                }
            } else if a.kind == TYPE_BACKSLASH {
                if b.is_arithmetic_op() {
                    // T-SQL reads `\%1` as `0 % 1`.
                    self.tokenvec[left].kind = TYPE_NUMBER;
                } else {
                    // T-SQL reads `\1` as `1`, drop the backslash.
                    self.tokenvec[left] = b;
                    pos -= 1;
                }
                left = 0;
                continue;
            } else if (a.kind == TYPE_LEFTPARENS && b.kind == TYPE_LEFTPARENS)
                || (a.kind == TYPE_RIGHTPARENS && b.kind == TYPE_RIGHTPARENS)
            {
                pos -= 1;
                left = 0;
                continue;
            } else if a.kind == TYPE_LEFTBRACE && b.kind == TYPE_BAREWORD {
                // MySQL accepts `select { ``.``.id }`. The folding cannot
                // look that far, so `{` followed by an empty backtick name
                // is rejected outright.
                if b.len == 0 {
                    self.tokenvec[left + 1].kind = TYPE_EVIL;
                    return left + 2;
                }
                // ODBC and MySQL `{foo expr}` becomes `expr`.
                left = 0;
                pos -= 2;
                continue;
            } else if b.kind == TYPE_RIGHTBRACE {
                pos -= 1;
                left = 0;
                continue;
            }

            // No two token rule matched, get one more token.
            while more && pos <= MAX_TOKENS && pos - left < 3 {
                more = self.fold_next(&mut pos, &mut last_comment);
            }
            if pos - left < 3 {
                left = pos;
                continue;
            }

            let a = self.tokenvec[left];
            let b = self.tokenvec[left + 1];
            let c = self.tokenvec[left + 2];

            if a.kind == TYPE_NUMBER && b.kind == TYPE_OPERATOR && c.kind == TYPE_NUMBER {
                pos -= 2;
                left = 0;
                continue;
            } else if a.kind == TYPE_OPERATOR
                && b.kind != TYPE_LEFTPARENS
                && c.kind == TYPE_OPERATOR
            {
                left = 0;
                pos -= 2;
                continue;
            } else if a.kind == TYPE_LOGIC_OPERATOR && c.kind == TYPE_LOGIC_OPERATOR {
                pos -= 2;
                left = 0;
                continue;
            } else if a.kind == TYPE_VARIABLE
                && b.kind == TYPE_OPERATOR
                && matches!(c.kind, TYPE_VARIABLE | TYPE_NUMBER | TYPE_BAREWORD)
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(a.kind, TYPE_BAREWORD | TYPE_NUMBER)
                && b.kind == TYPE_OPERATOR
                && matches!(c.kind, TYPE_NUMBER | TYPE_BAREWORD)
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(
                a.kind,
                TYPE_BAREWORD | TYPE_NUMBER | TYPE_VARIABLE | TYPE_STRING
            ) && b.kind == TYPE_OPERATOR
                && b.value() == b"::"
                && c.kind == TYPE_SQLTYPE
            {
                // A cast like `1::int`.
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(
                a.kind,
                TYPE_BAREWORD | TYPE_NUMBER | TYPE_STRING | TYPE_VARIABLE
            ) && b.kind == TYPE_COMMA
                && matches!(
                    c.kind,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_STRING | TYPE_VARIABLE
                )
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(a.kind, TYPE_EXPRESSION | TYPE_GROUP | TYPE_COMMA)
                && b.is_unary_op()
                && c.kind == TYPE_LEFTPARENS
            {
                // `SELECT + (` or `LIMIT + (`: drop the unary operator.
                self.tokenvec[left + 1] = c;
                pos -= 1;
                left = 0;
                continue;
            } else if matches!(a.kind, TYPE_KEYWORD | TYPE_EXPRESSION | TYPE_GROUP)
                && b.is_unary_op()
                && matches!(
                    c.kind,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_VARIABLE | TYPE_STRING | TYPE_FUNCTION
                )
            {
                // `select - 1`: drop the unary operator.
                self.tokenvec[left + 1] = c;
                pos -= 1;
                left = 0;
                continue;
            } else if a.kind == TYPE_COMMA
                && b.is_unary_op()
                && matches!(
                    c.kind,
                    TYPE_NUMBER | TYPE_BAREWORD | TYPE_VARIABLE | TYPE_STRING
                )
            {
                // `, -1` becomes `,1`. Back up so that `1,-1` can fold to `1`.
                self.tokenvec[left + 1] = c;
                left = 0;
                pos -= 3;
                continue;
            } else if a.kind == TYPE_COMMA && b.is_unary_op() && c.kind == TYPE_FUNCTION {
                // `1,-sin(1)` becomes `1,sin(1)`.
                self.tokenvec[left + 1] = c;
                pos -= 1;
                left = 0;
                continue;
            } else if a.kind == TYPE_BAREWORD && b.kind == TYPE_DOT && c.kind == TYPE_BAREWORD {
                // `database.table`: ignore the `.table` part.
                pos -= 2;
                left = 0;
                continue;
            } else if a.kind == TYPE_EXPRESSION && b.kind == TYPE_DOT && c.kind == TYPE_BAREWORD {
                // select . `foo` becomes select `foo`.
                self.tokenvec[left + 1] = c;
                pos -= 1;
                left = 0;
                continue;
            } else if a.kind == TYPE_FUNCTION
                && b.kind == TYPE_LEFTPARENS
                && c.kind != TYPE_RIGHTPARENS
                && a.is_word(b"USER")
            {
                // USER() takes no argument, so `user(foo)` is not the function.
                self.tokenvec[left].kind = TYPE_BAREWORD;
            }

            // No folding. The left token is final, keep the other two.
            left += 1;
        }

        // With fewer than five tokens, a trailing comment is added back.
        if left < MAX_TOKENS && last_comment.kind == TYPE_COMMENT {
            self.tokenvec[left] = last_comment;
            left += 1;
        }

        // A sixth token is sometimes read to settle the type of the fifth.
        left.min(MAX_TOKENS)
    }

    /// Computes the fingerprint of the input for one quote and comment
    /// mode. `libinjection_sqli_fingerprint` in C.
    pub fn fingerprint(&mut self, flags: u32) -> &[u8] {
        *self = State::new(self.s, flags);

        let tlen = self.fold();

        // PHP backquote comment: a trailing bare word that opens with a
        // backtick, is empty and is not closed counts as a comment.
        if tlen > 2 {
            let last = &mut self.tokenvec[tlen - 1];
            if last.kind == TYPE_BAREWORD
                && last.str_open == CHAR_TICK
                && last.len == 0
                && last.str_close == CHAR_NULL
            {
                last.kind = TYPE_COMMENT;
            }
        }

        // `fold` returns at most 6, the buffer holds 8.
        for i in 0..tlen {
            self.fingerprint[i] = self.tokenvec[i].kind;
        }
        self.fingerprint[tlen] = CHAR_NULL;

        // An evil token means the input cannot be parsed reliably.
        // The whole fingerprint collapses to `X`.
        if self.fingerprint_bytes().contains(&TYPE_EVIL) {
            self.fingerprint = [0; 8];
            self.fingerprint[0] = TYPE_EVIL;
            self.tokenvec[0].val = [0; TOKEN_SIZE];
            self.tokenvec[0].kind = TYPE_EVIL;
            self.tokenvec[0].val[0] = TYPE_EVIL;
            self.tokenvec[1].kind = CHAR_NULL;
        }

        self.fingerprint_bytes()
    }

    /// True when the fingerprint is in the list of attack fingerprints.
    fn blacklist(&self) -> bool {
        let fp = self.fingerprint_bytes();
        if fp.is_empty() {
            return false;
        }
        let mut key = [0u8; 9];
        key[0] = b'0';
        key[1..=fp.len()].copy_from_slice(fp);
        lookup_word(&key[..=fp.len()]) == TYPE_FINGERPRINT
    }

    /// Second look at a matched fingerprint to drop false positives.
    /// Returns true when the input is still considered SQL injection.
    fn not_whitelist(&self) -> bool {
        let fp = self.fingerprint_bytes();
        let tlen = fp.len();
        let t0 = &self.tokenvec[0];
        let t1 = &self.tokenvec[1];

        // SQL Server audit logs skip statements that contain `sp_password`,
        // so a trailing comment with that word is an attack.
        if tlen > 1 && fp[tlen - 1] == TYPE_COMMENT && find_bytes(self.s, b"sp_password").is_some()
        {
            return true;
        }

        match tlen {
            2 => {
                if fp[1] == TYPE_UNION {
                    // A plain number and `union` is too common in normal
                    // text. With folding or comments it is an attack.
                    return self.stats_tokens != 2;
                }

                // A `#` comment gives too many false positives.
                if t1.val[0] == b'#' {
                    return false;
                }

                // For a word and a comment only `/*` counts.
                if t0.kind == TYPE_BAREWORD && t1.kind == TYPE_COMMENT && t1.val[0] != b'/' {
                    return false;
                }

                // A number followed by a `/*` comment is an attack.
                if t0.kind == TYPE_NUMBER && t1.kind == TYPE_COMMENT && t1.val[0] == b'/' {
                    return true;
                }

                // Values like `1234-ABCDEFEhfhihwuefi--` also give a number
                // and a comment. Look at the input after the number.
                if t0.kind == TYPE_NUMBER && t1.kind == TYPE_COMMENT {
                    if self.stats_tokens > 2 {
                        // Folding took place, very likely an attack.
                        return true;
                    }
                    // C indexes the input with the token length and
                    // compares a signed char, so bytes above 127 count as
                    // white space here.
                    let ch = at(self.s, t0.len);
                    if ch <= 32 || ch > 127 {
                        return true;
                    }
                    let next = at(self.s, t0.len + 1);
                    if ch == b'/' && next == b'*' {
                        return true;
                    }
                    if ch == b'-' && next == b'-' {
                        return true;
                    }
                    return false;
                }

                // Many people write `--` in plain text. Only an input that
                // ends with `--` counts, like `1--` and not `1-- foo`.
                if t1.len > 2 && t1.val[0] == b'-' {
                    return false;
                }
            }
            3 => {
                if fp == b"sos" || fp == b"s&s" {
                    // `...foo" + "bar...`: no opening quote, no closing
                    // quote, and the inner quotes match.
                    let t2 = &self.tokenvec[2];
                    return t0.str_open == CHAR_NULL
                        && t2.str_close == CHAR_NULL
                        && t0.str_close == t2.str_open;
                } else if fp == b"s&n"
                    || fp == b"n&1"
                    || fp == b"1&1"
                    || fp == b"1&v"
                    || fp == b"1&s"
                {
                    // `sexy and 17` is not an attack, `sexy and 17<18` is.
                    if self.stats_tokens == 3 {
                        return false;
                    }
                } else if t1.kind == TYPE_KEYWORD {
                    // Only `INTO OUTFILE` and `INTO DUMPFILE` are attacks.
                    if t1.len < 5 || !t1.val[..4].eq_ignore_ascii_case(b"INTO") {
                        return false;
                    }
                }
            }
            _ => {}
        }

        true
    }

    /// `libinjection_sqli_check_fingerprint`.
    fn check_fingerprint(&self) -> bool {
        self.blacklist() && self.not_whitelist()
    }

    /// Fingerprints the input in one mode and checks the result.
    fn check(&mut self, flags: u32) -> bool {
        self.fingerprint(flags);
        self.check_fingerprint()
    }

    /// The first pass saw `--x` or `#`, which MySQL reads differently.
    fn reparse_as_mysql(&self) -> bool {
        self.stats_comment_ddx != 0 || self.stats_comment_hash != 0
    }

    /// Tests the input as is, then as the tail of a single quoted string,
    /// then as the tail of a double quoted string. On a match the
    /// fingerprint is left in the state. `libinjection_is_sqli` in C.
    pub fn is_sqli(&mut self) -> bool {
        let s = self.s;
        if s.is_empty() {
            return false;
        }

        if self.check(FLAG_QUOTE_NONE | FLAG_SQL_ANSI) {
            return true;
        }
        if self.reparse_as_mysql() && self.check(FLAG_QUOTE_NONE | FLAG_SQL_MYSQL) {
            return true;
        }

        if s.contains(&CHAR_SINGLE) {
            if self.check(FLAG_QUOTE_SINGLE | FLAG_SQL_ANSI) {
                return true;
            }
            if self.reparse_as_mysql() && self.check(FLAG_QUOTE_SINGLE | FLAG_SQL_MYSQL) {
                return true;
            }
        }

        if s.contains(&CHAR_DOUBLE) && self.check(FLAG_QUOTE_DOUBLE | FLAG_SQL_MYSQL) {
            return true;
        }

        false
    }
}

/// True when the delimiter at `q` follows an odd number of backslashes.
/// Only the bytes from `start` on are looked at.
fn is_backslash_escaped(s: &[u8], start: usize, q: usize) -> bool {
    let before = s.get(start..q).unwrap_or(&[]);
    let run = before.iter().rev().take_while(|&&b| b == b'\\').count();
    run % 2 == 1
}

/// Returns the fingerprint when `input` is SQL injection, `None` otherwise.
/// Same result as `libinjection_sqli` in C.
#[must_use]
pub fn detect(input: &[u8]) -> Option<String> {
    let mut state = State::new(input, 0);
    if state.is_sqli() {
        Some(String::from_utf8_lossy(state.fingerprint_bytes()).into_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_sorted_and_unique() {
        assert!(
            KEYWORDS
                .windows(2)
                .all(|w| w[0].0.as_bytes() < w[1].0.as_bytes())
        );
        assert!(
            FINGERPRINTS
                .windows(2)
                .all(|w| w[0].as_bytes() < w[1].as_bytes())
        );
    }

    #[test]
    fn tables_match_lookup_assumptions() {
        for (word, kind) in KEYWORDS {
            assert!(!word.starts_with('0'), "{word}");
            assert!(word.len() < TOKEN_SIZE, "{word}");
            assert_eq!(*word, word.to_ascii_uppercase());
            assert_eq!(lookup_word(word.to_ascii_lowercase().as_bytes()), kind);
        }
        for fingerprint in FINGERPRINTS {
            assert!(
                (1..=MAX_TOKENS).contains(&fingerprint.len()),
                "{fingerprint}"
            );
            assert!(!fingerprint.contains(' '), "{fingerprint}");
        }
    }

    #[test]
    fn detects_basic_injection() {
        assert_eq!(detect(b"1' OR '1'='1").as_deref(), Some("s&sos"));
        assert_eq!(detect(b"1 UNION SELECT 1,2,3").as_deref(), Some("1UE1"));
        assert_eq!(detect(b""), None);
        assert_eq!(detect(b"hello world"), None);
    }
}
