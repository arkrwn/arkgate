//! Byte transformations applied to a value before a CRS operator runs.
//!
//! Each function follows the documented behavior of the matching SecLang
//! transformation. Input is arbitrary bytes and the output is never longer
//! than a small multiple of the input.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transform {
    Base64Decode,
    CmdLine,
    CompressWhitespace,
    CssDecode,
    EscapeSeqDecode,
    HexEncode,
    HtmlEntityDecode,
    JsDecode,
    Length,
    Lowercase,
    NormalizePath,
    NormalizePathWin,
    RemoveCommentsChar,
    RemoveNulls,
    RemoveWhitespace,
    ReplaceComments,
    ReplaceNulls,
    Trim,
    TrimLeft,
    TrimRight,
    Uppercase,
    UrlDecode,
    UrlDecodeUni,
    Utf8ToUnicode,
}

impl Transform {
    /// Maps a SecLang transformation name. `none` is handled by the importer.
    pub fn from_seclang(name: &str) -> Option<Self> {
        Some(match name {
            "base64Decode" => Self::Base64Decode,
            "cmdLine" => Self::CmdLine,
            "compressWhitespace" => Self::CompressWhitespace,
            "cssDecode" => Self::CssDecode,
            "escapeSeqDecode" => Self::EscapeSeqDecode,
            "hexEncode" => Self::HexEncode,
            "htmlEntityDecode" => Self::HtmlEntityDecode,
            "jsDecode" => Self::JsDecode,
            "length" => Self::Length,
            "lowercase" => Self::Lowercase,
            "normalizePath" | "normalisePath" => Self::NormalizePath,
            "normalizePathWin" | "normalisePathWin" => Self::NormalizePathWin,
            "removeCommentsChar" => Self::RemoveCommentsChar,
            "removeNulls" => Self::RemoveNulls,
            "removeWhitespace" => Self::RemoveWhitespace,
            "replaceComments" => Self::ReplaceComments,
            "replaceNulls" => Self::ReplaceNulls,
            "trim" => Self::Trim,
            "trimLeft" => Self::TrimLeft,
            "trimRight" => Self::TrimRight,
            "uppercase" => Self::Uppercase,
            "urlDecode" => Self::UrlDecode,
            "urlDecodeUni" => Self::UrlDecodeUni,
            "utf8toUnicode" => Self::Utf8ToUnicode,
            _ => return None,
        })
    }

    /// True when the transformation certainly leaves `input` as it is. A
    /// cheap scan that lets ordinary values skip the work and the copy.
    pub fn keeps(self, input: &[u8]) -> bool {
        self.keeps_with(Summary::of(input), input)
    }

    /// True when the transformation leaves every value with these byte
    /// classes as it is, whatever the value.
    pub fn keeps_classes(self, summary: Summary) -> bool {
        match self {
            // These also depend on where a byte stands in the value.
            Self::Trim | Self::NormalizePath | Self::NormalizePathWin => false,
            other => other.keeps_with(summary, b""),
        }
    }

    /// Like [`Self::keeps`], with the summary of `input` already at hand.
    pub fn keeps_with(self, summary: Summary, input: &[u8]) -> bool {
        let none = |classes: u16| summary.0 & classes == 0;
        match self {
            Self::Lowercase => none(UPPER),
            Self::Uppercase => none(LOWER),
            Self::UrlDecode | Self::UrlDecodeUni => none(ESCAPE),
            Self::HtmlEntityDecode => none(AMPERSAND),
            Self::JsDecode | Self::CssDecode | Self::EscapeSeqDecode => none(BACKSLASH),
            Self::RemoveNulls | Self::ReplaceNulls => none(NUL),
            Self::Utf8ToUnicode => none(HIGH),
            Self::RemoveWhitespace | Self::CompressWhitespace => none(SPACE),
            Self::CmdLine => none(UPPER | COMMAND),
            // A comment needs both characters. Having only one is safe.
            Self::ReplaceComments => none(SLASH) || none(STAR),
            Self::RemoveCommentsChar => none(STAR | MARKER),
            Self::Trim => {
                let edge = |b: Option<&u8>| b.is_none_or(|b| !matches!(b, 9..=13 | b' '));
                edge(input.first()) && edge(input.last())
            }
            // Without a separator there is one segment, and only `.` is dropped.
            Self::NormalizePath => none(SLASH) && input != b".",
            Self::NormalizePathWin => none(SLASH | BACKSLASH) && input != b".",
            _ => false,
        }
    }

    pub fn apply(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Base64Decode => base64_decode(input),
            Self::CmdLine => cmd_line(input),
            Self::CompressWhitespace => compress_whitespace(input),
            Self::CssDecode => css_decode(input),
            Self::EscapeSeqDecode => escape_seq_decode(input),
            Self::HexEncode => input
                .iter()
                .flat_map(|b| [HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]])
                .collect(),
            Self::HtmlEntityDecode => html_entity_decode(input),
            Self::JsDecode => js_decode(input),
            Self::Length => input.len().to_string().into_bytes(),
            Self::Lowercase => input.to_ascii_lowercase(),
            Self::NormalizePath => normalize_path(input),
            Self::NormalizePathWin => {
                let swapped: Vec<u8> = input
                    .iter()
                    .map(|&b| if b == b'\\' { b'/' } else { b })
                    .collect();
                normalize_path(&swapped)
            }
            Self::RemoveCommentsChar => remove_comments_char(input),
            Self::RemoveNulls => input.iter().copied().filter(|&b| b != 0).collect(),
            Self::RemoveWhitespace => input.iter().copied().filter(|&b| !is_space(b)).collect(),
            Self::ReplaceComments => replace_comments(input),
            Self::ReplaceNulls => input
                .iter()
                .map(|&b| if b == 0 { b' ' } else { b })
                .collect(),
            Self::Trim => trim(input, true, true).to_vec(),
            Self::TrimLeft => trim(input, true, false).to_vec(),
            Self::TrimRight => trim(input, false, true).to_vec(),
            Self::Uppercase => input.to_ascii_uppercase(),
            Self::UrlDecode => url_decode(input, false),
            Self::UrlDecodeUni => url_decode(input, true),
            Self::Utf8ToUnicode => utf8_to_unicode(input),
        }
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

const UPPER: u16 = 1;
const LOWER: u16 = 1 << 1;
const ESCAPE: u16 = 1 << 2;
const AMPERSAND: u16 = 1 << 3;
const BACKSLASH: u16 = 1 << 4;
const NUL: u16 = 1 << 5;
const HIGH: u16 = 1 << 6;
const SPACE: u16 = 1 << 7;
const COMMAND: u16 = 1 << 8;
const SLASH: u16 = 1 << 9;
const STAR: u16 = 1 << 10;
const MARKER: u16 = 1 << 11;

/// The classes of every byte value, for [`Summary`].
const CLASSES: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut byte = 0usize;
    while byte < 256 {
        let b = byte as u8;
        let mut classes = 0;
        if b.is_ascii_uppercase() {
            classes |= UPPER;
        }
        if b.is_ascii_lowercase() {
            classes |= LOWER;
        }
        if b >= 0x80 {
            classes |= HIGH;
        }
        if matches!(b, 9..=13 | b' ' | 0xa0) {
            classes |= SPACE;
        }
        if matches!(
            b,
            b'"' | b'\'' | b'\\' | b'^' | b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' | b'/' | b'('
        ) {
            classes |= COMMAND;
        }
        classes |= match b {
            b'%' | b'+' => ESCAPE,
            b'&' => AMPERSAND,
            b'\\' => BACKSLASH,
            0 => NUL,
            b'/' => SLASH,
            b'*' => STAR,
            b'-' | b'#' => MARKER,
            _ => 0,
        };
        table[byte] = classes;
        byte += 1;
    }
    table
};

/// Which classes of bytes a value contains. One pass over the value answers
/// the unchanged check of every transformation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary(u16);

impl Summary {
    /// The classes of two values together.
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn of(input: &[u8]) -> Self {
        Self(
            input
                .iter()
                .fold(0, |classes, &b| classes | CLASSES[usize::from(b)]),
        )
    }
}

/// C `isspace` plus the non-breaking space byte.
fn is_space(byte: u8) -> bool {
    matches!(byte, 9..=13 | b' ' | 0xa0)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Reads two hexadecimal digits at `at`.
pub(super) fn hex_pair(input: &[u8], at: usize) -> Option<u8> {
    Some(hex(*input.get(at)?)? << 4 | hex(*input.get(at + 1)?)?)
}

/// Reads four hexadecimal digits and keeps the low byte. A full width ASCII
/// code point (U+FF01 to U+FF5E) maps to its ASCII counterpart.
fn unicode_low_byte(input: &[u8], at: usize) -> Option<u8> {
    let high = hex_pair(input, at)?;
    let low = hex_pair(input, at + 2)?;
    Some(if high == 0xff && low > 0 && low < 0x5f {
        low + 0x20
    } else {
        low
    })
}

/// Decodes one layer of percent encoding. Invalid sequences are kept as is.
pub fn url_decode(input: &[u8], unicode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'%' => {
                if unicode && matches!(input.get(i + 1), Some(b'u' | b'U')) {
                    if let Some(byte) = unicode_low_byte(input, i + 2) {
                        out.push(byte);
                        i += 6;
                    } else {
                        out.extend_from_slice(&input[i..i + 2]);
                        i += 2;
                    }
                } else if let Some(byte) = hex_pair(input, i + 1) {
                    out.push(byte);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

/// Decodes the escapes of a C string: `\a \b \f \n \r \t \v`, a backslash,
/// a question mark and both quotes, `\x` with two hexadecimal digits, and one
/// to three octal digits, of which the low byte is kept. A backslash before
/// any other byte is dropped and that byte stays. A backslash at the very end
/// stays. The output is never longer than the input.
fn escape_seq_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let Some(&next) = input.get(i + 1).filter(|_| input[i] == b'\\') else {
            out.push(input[i]);
            i += 1;
            continue;
        };
        let simple = match next {
            b'a' => Some(0x07),
            b'b' => Some(0x08),
            b'f' => Some(0x0c),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'v' => Some(0x0b),
            b'\\' | b'?' | b'\'' | b'"' => Some(next),
            _ => None,
        };
        if let Some(byte) = simple {
            out.push(byte);
            i += 2;
        } else if matches!(next, b'x' | b'X')
            && let Some(byte) = hex_pair(input, i + 2)
        {
            out.push(byte);
            i += 4;
        } else if matches!(next, b'0'..=b'7') {
            let mut value = 0u32;
            let mut used = 0;
            while used < 3
                && let Some(digit @ b'0'..=b'7') = input.get(i + 1 + used).copied()
            {
                value = value * 8 + u32::from(digit - b'0');
                used += 1;
            }
            out.push((value & 0xff) as u8);
            i += 1 + used;
        } else {
            out.push(next);
            i += 2;
        }
    }
    out
}

fn html_entity_decode(input: &[u8]) -> Vec<u8> {
    const NAMED: [(&[u8], u8); 5] = [
        (b"quot", b'"'),
        (b"amp", b'&'),
        (b"lt", b'<'),
        (b"gt", b'>'),
        (b"nbsp", 0xa0),
    ];
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'&' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let mut end = i + 1;
        let mut decoded = None;
        if input.get(end) == Some(&b'#') {
            end += 1;
            let radix = if matches!(input.get(end), Some(b'x' | b'X')) {
                end += 1;
                16
            } else {
                10
            };
            let start = end;
            let mut value = 0u32;
            while let Some(digit) = input.get(end).and_then(|&b| hex(b)) {
                if u32::from(digit) >= radix {
                    break;
                }
                value = value.wrapping_mul(radix).wrapping_add(u32::from(digit));
                end += 1;
            }
            if end > start {
                // The low byte is kept, as a C cast to char does.
                decoded = Some(value as u8);
            }
        } else {
            while input.get(end).is_some_and(u8::is_ascii_alphanumeric) {
                end += 1;
            }
            let name = &input[i + 1..end];
            decoded = NAMED
                .iter()
                .find(|(known, _)| name.eq_ignore_ascii_case(known))
                .map(|&(_, byte)| byte);
        }
        match decoded {
            Some(byte) => {
                out.push(byte);
                i = end + usize::from(input.get(end) == Some(&b';'));
            }
            None => {
                out.push(b'&');
                i += 1;
            }
        }
    }
    out
}

fn js_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let Some(&next) = input.get(i + 1) else {
            out.push(b'\\');
            break;
        };
        if next == b'u'
            && let Some(byte) = unicode_low_byte(input, i + 2)
        {
            out.push(byte);
            i += 6;
        } else if next == b'x'
            && let Some(byte) = hex_pair(input, i + 2)
        {
            out.push(byte);
            i += 4;
        } else if matches!(next, b'0'..=b'7') {
            let mut digits = input[i + 1..]
                .iter()
                .take(3)
                .take_while(|b| matches!(b, b'0'..=b'7'))
                .count();
            // Three digits only fit a byte when the first is at most 3.
            if digits == 3 && next > b'3' {
                digits = 2;
            }
            let value = input[i + 1..i + 1 + digits]
                .iter()
                .fold(0u8, |acc, b| acc << 3 | (b - b'0'));
            out.push(value);
            i += 1 + digits;
        } else {
            out.push(match next {
                b'a' => 7,
                b'b' => 8,
                b'f' => 12,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 11,
                other => other,
            });
            i += 2;
        }
    }
    out
}

fn css_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        i += 1;
        let Some(&next) = input.get(i) else { break };
        let digits = input[i..]
            .iter()
            .take(6)
            .take_while(|&&b| hex(b).is_some())
            .count();
        if digits == 0 {
            if next != b'\n' {
                out.push(next);
            }
            i += 1;
            continue;
        }
        let run = &input[i..i + digits];
        let mut byte = if digits == 1 {
            hex(run[0]).unwrap_or(0)
        } else {
            hex_pair(run, digits - 2).unwrap_or(0)
        };
        // A full width code point needs "ff" before the low byte and only
        // zeros before that.
        let full_width = digits >= 4
            && run[digits - 4..digits - 2].eq_ignore_ascii_case(b"ff")
            && run[..digits - 4].iter().all(|&b| b == b'0');
        if full_width && byte > 0 && byte < 0x5f {
            byte += 0x20;
        }
        out.push(byte);
        i += digits;
        if input.get(i).is_some_and(|&b| is_space(b) && b != 0xa0) {
            i += 1;
        }
    }
    out
}

fn utf8_to_unicode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_ascii() {
                out.push(c as u8);
            } else {
                out.extend_from_slice(format!("%u{:04x}", u32::from(c)).as_bytes());
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    out
}

fn compress_whitespace(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut in_space = false;
    for &byte in input {
        if is_space(byte) {
            if !in_space {
                out.push(b' ');
            }
            in_space = true;
        } else {
            out.push(byte);
            in_space = false;
        }
    }
    out
}

fn cmd_line(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut in_space = false;
    for &byte in input {
        match byte {
            b'"' | b'\'' | b'\\' | b'^' => {}
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !in_space {
                    out.push(b' ');
                    in_space = true;
                }
            }
            b'/' | b'(' => {
                if in_space {
                    out.pop();
                }
                in_space = false;
                out.push(byte);
            }
            other => {
                out.push(other.to_ascii_lowercase());
                in_space = false;
            }
        }
    }
    out
}

fn replace_comments(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut in_comment = false;
    let mut i = 0;
    while i < input.len() {
        let pair = input.get(i..i + 2);
        if !in_comment && pair == Some(b"/*") {
            in_comment = true;
            i += 2;
        } else if in_comment && pair == Some(b"*/") {
            in_comment = false;
            out.push(b' ');
            i += 2;
        } else {
            if !in_comment {
                out.push(input[i]);
            }
            i += 1;
        }
    }
    if in_comment {
        out.push(b' ');
    }
    out
}

fn remove_comments_char(input: &[u8]) -> Vec<u8> {
    const MARKERS: [&[u8]; 6] = [b"/*", b"*/", b"<!--", b"-->", b"--", b"#"];
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match MARKERS.iter().find(|m| input[i..].starts_with(m)) {
            Some(marker) => i += marker.len(),
            None => {
                out.push(input[i]);
                i += 1;
            }
        }
    }
    out
}

/// Removes empty and `.` segments and resolves `..` against earlier segments.
fn normalize_path(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let absolute = input[0] == b'/';
    let mut segments: Vec<&[u8]> = Vec::new();
    let mut trailing = false;
    for segment in input.split(|&b| b == b'/') {
        trailing = true;
        match segment {
            b"" | b"." => {}
            b".." => {
                if segments.last().is_some_and(|last| *last != b"..") {
                    segments.pop();
                } else if !absolute {
                    segments.push(segment);
                    trailing = false;
                }
            }
            other => {
                segments.push(other);
                trailing = false;
            }
        }
    }
    let mut out = Vec::with_capacity(input.len());
    if absolute {
        out.push(b'/');
    }
    out.extend_from_slice(&segments.join(&b'/'));
    if trailing && !segments.is_empty() {
        out.push(b'/');
    }
    out
}

/// Decodes until the first byte outside the standard alphabet.
fn base64_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let (mut bits, mut count) = (0u32, 0u8);
    for &byte in input {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

fn trim(input: &[u8], left: bool, right: bool) -> &[u8] {
    let space = |b: &u8| matches!(b, 9..=13 | b' ');
    let start = if left {
        input.iter().position(|b| !space(b)).unwrap_or(input.len())
    } else {
        0
    };
    let end = if right {
        input
            .iter()
            .rposition(|b| !space(b))
            .map_or(start, |p| p + 1)
    } else {
        input.len()
    };
    &input[start..end.max(start)]
}

#[cfg(test)]
mod tests {
    use super::Transform::{self, *};

    fn run(transform: Transform, input: &[u8]) -> Vec<u8> {
        transform.apply(input)
    }

    #[test]
    fn escape_sequences_keep_the_text_of_what_they_cannot_decode() {
        // The documented escapes.
        assert_eq!(run(EscapeSeqDecode, br"a\n\t\x41\101\\\?"), b"a\n\tAA\\?");
        // Not conformance-proven against the reference: the
        // backslash goes and every other byte stays, so a rule sees all of
        // the text that the attacker wrote.
        assert_eq!(run(EscapeSeqDecode, br"\xZZ"), b"xZZ");
        assert_eq!(run(EscapeSeqDecode, br"\x4"), b"x4");
        assert_eq!(run(EscapeSeqDecode, br"\8\9"), b"89");
        assert_eq!(run(EscapeSeqDecode, br"\q\s"), b"qs");
        // An octal above 377 keeps its low byte, so `\474` is `<` and the
        // escape cannot hide a character from a rule.
        assert_eq!(run(EscapeSeqDecode, br"\474"), b"<");
        assert_eq!(run(EscapeSeqDecode, br"\400"), b"\0");
        // A backslash at the end stays.
        assert_eq!(run(EscapeSeqDecode, br"ab\"), br"ab\");
    }

    #[test]
    fn url_decoding_keeps_invalid_sequences() {
        assert_eq!(run(UrlDecode, b"a%20b+c%2"), b"a b c%2");
        assert_eq!(run(UrlDecode, b"%zz%"), b"%zz%");
        assert_eq!(run(UrlDecode, b"%u0041"), b"%u0041");
        assert_eq!(run(UrlDecodeUni, b"%u0041%U003c%uff1c"), b"A<<");
        assert_eq!(run(UrlDecodeUni, b"%u00zz%u12"), b"%u00zz%u12");
        assert_eq!(run(UrlDecodeUni, b"%3Cscript%3e"), b"<script>");
    }

    #[test]
    fn html_entities() {
        assert_eq!(
            run(
                HtmlEntityDecode,
                b"&lt;a&GT; &#60;&#x3c&#X3C; &quot&amp;&nbsp;"
            ),
            b"<a> <<< \"&\xa0"
        );
        assert_eq!(
            run(HtmlEntityDecode, b"&unknown; &# &#x; &"),
            b"&unknown; &# &#x; &"
        );
        assert_eq!(run(HtmlEntityDecode, b"&#316;"), b"<");
    }

    #[test]
    fn javascript_escapes() {
        assert_eq!(run(JsDecode, br"\u003c\x3c\74\074\n\'\q"), b"<<<<\n'q");
        assert_eq!(run(JsDecode, br"\uff1c\u00"), b"<u00");
        assert_eq!(run(JsDecode, br"\477\8\"), b"\x277\x38\\");
    }

    #[test]
    fn css_escapes() {
        assert_eq!(
            run(CssDecode, br"\3c \00003c\ff1c x\z"),
            b"<<<xz".as_slice()
        );
        assert_eq!(run(CssDecode, b"a\\\nb\\"), b"ab");
        assert_eq!(run(CssDecode, br"\6a\61vascript"), b"javascript");
    }

    #[test]
    fn unicode_and_whitespace() {
        assert_eq!(
            run(Utf8ToUnicode, "a\u{e9}\u{ff1c}".as_bytes()),
            b"a%u00e9%uff1c"
        );
        assert_eq!(run(Utf8ToUnicode, b"a\xffb"), b"a\xffb");
        assert_eq!(run(RemoveNulls, b"a\0b"), b"ab");
        assert_eq!(run(ReplaceNulls, b"a\0b"), b"a b");
        assert_eq!(run(RemoveWhitespace, b" a\t\xa0b\n"), b"ab");
        assert_eq!(run(CompressWhitespace, b"a \t\n b  "), b"a b ");
        assert_eq!(run(Trim, b" \ta b\n"), b"a b");
        assert_eq!(run(TrimLeft, b"  a "), b"a ");
        assert_eq!(run(TrimRight, b"  "), b"");
    }

    #[test]
    fn command_line_and_comments() {
        assert_eq!(run(CmdLine, b"C^md  \"/C\" 'DIR' ;  (x)"), b"cmd/c dir(x)");
        assert_eq!(run(ReplaceComments, b"a/*x*/b/**/c*/d/*e"), b"a b c*/d ");
        assert_eq!(run(RemoveCommentsChar, b"a/*b*/c--d#e<!--f-->"), b"abcdef");
    }

    #[test]
    fn paths() {
        assert_eq!(run(NormalizePath, b"/a//b/./c/../d/"), b"/a/b/d/");
        assert_eq!(run(NormalizePath, b"/../../etc/passwd"), b"/etc/passwd");
        assert_eq!(run(NormalizePath, b"../a/../../b"), b"../../b");
        assert_eq!(run(NormalizePath, b"a/.."), b"");
        assert_eq!(run(NormalizePathWin, br"c:\a\..\b"), b"c:/b");
    }

    #[test]
    fn encodings_and_length() {
        assert_eq!(run(Base64Decode, b"PHNjcmlwdD4="), b"<script>");
        assert_eq!(run(Base64Decode, b"PHNj!cmlwdD4"), b"<sc");
        assert_eq!(run(HexEncode, b"\x00<"), b"003c");
        assert_eq!(run(Length, b"abcd"), b"4");
        assert_eq!(run(Lowercase, b"AbC\xc9"), b"abc\xc9");
        assert_eq!(run(Uppercase, b"abc"), b"ABC");
    }

    #[test]
    fn the_unchanged_check_is_never_wrong() {
        const NAMES: [&str; 23] = [
            "base64Decode",
            "cmdLine",
            "compressWhitespace",
            "cssDecode",
            "hexEncode",
            "htmlEntityDecode",
            "jsDecode",
            "length",
            "lowercase",
            "normalizePath",
            "normalizePathWin",
            "removeCommentsChar",
            "removeNulls",
            "removeWhitespace",
            "replaceComments",
            "replaceNulls",
            "trim",
            "trimLeft",
            "trimRight",
            "uppercase",
            "urlDecode",
            "urlDecodeUni",
            "utf8toUnicode",
        ];
        let samples: [&[u8]; 14] = [
            b"",
            b"plain",
            b"Mixed Case",
            b"a%20b",
            b"a+b",
            b"&lt;",
            b"a\\x41",
            b"a\0b",
            b"caf\xc3\xa9",
            b" padded ",
            b"a/*c*/b",
            b"a--b#c",
            b"x,y;z",
            b"item number 12",
        ];
        let mut kept = 0;
        for name in NAMES {
            let transform = Transform::from_seclang(name).unwrap();
            for sample in samples {
                if transform.keeps(sample) {
                    kept += 1;
                    assert_eq!(transform.apply(sample), sample, "{name} {sample:?}");
                }
            }
        }
        for path in [&b"."[..], b"..", b"a.b", b"a\\..\\b", b"plain", b"a/b"] {
            for transform in [NormalizePath, NormalizePathWin] {
                if transform.keeps(path) {
                    assert_eq!(transform.apply(path), path, "{path:?}");
                }
            }
        }
        assert!(NormalizePath.keeps(b"a.b") && !NormalizePathWin.keeps(b"a\\b"));
        // The check has to be useful as well as safe.
        assert!(kept > 80, "{kept}");
    }

    #[test]
    fn every_name_round_trips_through_serde() {
        for name in [
            "urlDecodeUni",
            "cmdLine",
            "normalisePathWin",
            "utf8toUnicode",
        ] {
            let transform = Transform::from_seclang(name).unwrap();
            let json = serde_json::to_string(&transform).unwrap();
            assert_eq!(serde_json::from_str::<Transform>(&json).unwrap(), transform);
        }
        assert!(Transform::from_seclang("sha1").is_none());
    }
}
