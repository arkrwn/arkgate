//! Shapes: what a client looks like below HTTP, beside what it
//! says that it is. Experimental.
//!
//! A program that opens a TLS connection sends a list of ciphers in an
//! order that its TLS library decides, and one that speaks HTTP/2 opens
//! with settings that its HTTP library decides. A `User-Agent` is a line
//! of text that anybody writes. The two are the *shape* of a connection,
//! and the proxy keeps each as a number of 64 bits. A request that names a
//! browser on a connection that no such browser makes says something that
//! is not so.
//!
//! This module has what a compiled policy holds, the limits that the
//! compiler enforces, and the one thing that the compiler and the proxy
//! both need: how a shape is written.

use serde::{Deserialize, Serialize};

use crate::given::Holder;

/// The `shapes` node of the `behavior` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shapes {
    /// How long the proxy remembers which clients came with which shape,
    /// and which shape a session came with, in ticks of 100 ms.
    pub keep_ticks: u32,
    /// The least clients that the usual shape of a browser has before any
    /// other shape of that browser is called rare.
    pub many: u16,
    /// A shape is rare when its clients are fewer than this many percent
    /// of those of the usual one.
    pub share: u8,
    /// Where a request says which session it is of. Without it no session
    /// is followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<Holder>,
    /// The header in which a trusted ingress names the shape of its
    /// client, in small letters. A request that came through no ingress
    /// has it taken off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// The shapes that the policy lists, each as 16 hex digits, sorted and
    /// without one twice.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listed: Vec<String>,
}

impl Shapes {
    /// Ten minutes.
    pub const MIN_KEEP_TICKS: u32 = 6_000;
    /// 24 hours.
    pub const MAX_KEEP_TICKS: u32 = 24 * 36_000;
    /// One hour.
    pub const DEFAULT_KEEP_TICKS: u32 = 36_000;
    pub const MIN_MANY: u32 = 10;
    /// As far as the count of the clients of a shape is a count and not a
    /// full map.
    pub const MAX_MANY: u32 = 150;
    pub const DEFAULT_MANY: u32 = 50;
    pub const MIN_SHARE: u32 = 1;
    pub const MAX_SHARE: u32 = 50;
    pub const DEFAULT_SHARE: u32 = 5;
    /// The most shapes that a policy lists.
    pub const MAX_LISTED: usize = 64;
    /// The most bytes of the name of the header of an ingress.
    pub const MAX_HEADER: usize = 64;
    /// The most bytes of the value of that header. A longer one, an empty
    /// one and one with a byte that is not visible ASCII is no shape.
    pub const MAX_VALUE: usize = 256;
    /// The most bytes of the value that says which session a request is
    /// of. A longer one is not read.
    pub const MAX_HOLDER: usize = 4096;

    /// The listed shapes as numbers, ascending. An entry that is no shape
    /// is left out: the compiler refused the policy that has one.
    pub fn numbers(&self) -> Vec<u64> {
        let mut numbers: Vec<u64> = self.listed.iter().filter_map(|text| read(text)).collect();
        numbers.sort_unstable();
        numbers.dedup();
        numbers
    }
}

/// A shape as it is written: 16 hex digits in small letters.
pub fn write(shape: u64) -> String {
    format!("{shape:016x}")
}

/// The shape that 16 hex digits name. Zero is no shape, and capital
/// letters are none either, so one shape is written in one way.
pub fn read(text: &str) -> Option<u64> {
    let digit = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if text.len() != 16 || !text.bytes().all(digit) {
        return None;
    }
    u64::from_str_radix(text, 16)
        .ok()
        .filter(|shape| *shape != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shape_is_written_in_one_way() {
        assert_eq!(write(1), "0000000000000001");
        assert_eq!(write(u64::MAX), "ffffffffffffffff");
        assert_eq!(read("0000000000000001"), Some(1));
        assert_eq!(read("00000000000000ff"), Some(255));
        assert_eq!(
            read(&write(0x3f9a_0c1d_22b4_e6f8)),
            Some(0x3f9a_0c1d_22b4_e6f8)
        );
        for bad in [
            "",
            "1",
            "0000000000000000",
            "00000000000000FF",
            "000000000000000g",
            "00000000000000001",
            "+000000000000001",
            " 000000000000001",
        ] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_listed_shapes_are_numbers_in_order() {
        let shapes = Shapes {
            keep_ticks: Shapes::DEFAULT_KEEP_TICKS,
            many: 50,
            share: 5,
            holder: None,
            header: None,
            listed: vec![
                "00000000000000ff".into(),
                "0000000000000002".into(),
                "not a shape".into(),
                "0000000000000002".into(),
            ],
        };
        assert_eq!(shapes.numbers(), [2, 255]);
    }
}
