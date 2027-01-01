//! The keyed hash of every key and every counted value.

use std::fmt;

use sha2::{Digest, Sha256};

/// The 32 secret bytes that keep a client from choosing values that collide.
///
/// The caller draws them from the operating system at the start of the
/// process and never writes them anywhere. The type cannot be printed.
#[derive(Clone)]
pub struct HashKey([u8; 32]);

impl fmt::Debug for HashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashKey(..)")
    }
}

/// The first 16 bytes of a keyed hash. It is not a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hashed([u8; 16]);

impl Hashed {
    /// A value that a store hands back, or that a test builds.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl HashKey {
    /// Wraps the key bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// `SHA-256(key || tag || fields)`, cut to 16 bytes.
    ///
    /// Each field is written as its length in 8 bytes, big-endian, and then
    /// its bytes, so no two lists of fields give the same input. The tag says
    /// what is hashed, so the same bytes under two tags give unrelated values.
    /// The cut hides the rest of the digest, so the hash of a longer input
    /// cannot be built from this one.
    pub fn hash(&self, tag: u8, fields: &[&[u8]]) -> Hashed {
        let mut sha = Sha256::new();
        sha.update(self.0);
        sha.update([tag]);
        for field in fields {
            sha.update((field.len() as u64).to_be_bytes());
            sha.update(field);
        }
        let mut out = [0u8; 16];
        for (to, from) in out.iter_mut().zip(sha.finalize()) {
            *to = from;
        }
        Hashed(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;

    fn key(seed: u8) -> HashKey {
        HashKey::new(std::array::from_fn(|i| seed.wrapping_add(i as u8)))
    }

    fn hex(hashed: Hashed) -> String {
        hashed
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn it_is_the_documented_construction() {
        // Both values come from another SHA-256, over the bytes 0 to 31 as the key.
        assert_eq!(
            hex(key(0).hash(1, &[b"ab", b"c"])),
            "cacbcfe3aaa686a8268f3f43c88f3627"
        );
        assert_eq!(hex(key(0).hash(0, &[])), "1b170dcb8d81735abf2c1e096158e067");
        assert_eq!(format!("{:?}", key(0)), "HashKey(..)");
    }

    #[test]
    fn bytes_cannot_move_between_fields_or_tags() {
        let key = key(9);
        let forms: [&[&[u8]]; 8] = [
            &[b"abc"],
            &[b"ab", b"c"],
            &[b"a", b"bc"],
            &[b"", b"abc"],
            &[b"abc", b""],
            &[b"a", b"b", b"c"],
            &[],
            &[b""],
        ];
        let mut seen: Vec<Hashed> = forms.iter().map(|fields| key.hash(1, fields)).collect();
        seen.push(key.hash(2, &[b"abc"]));
        // A length that is written by hand inside a field is no second field.
        seen.push(key.hash(1, &[b"ab\0\0\0\0\0\0\0\x01c"]));
        for (i, one) in seen.iter().enumerate() {
            assert!(seen.iter().skip(i + 1).all(|other| other != one));
        }
    }

    #[test]
    fn every_split_of_the_same_bytes_gives_another_hash() {
        let mut rng = TestRng(17);
        let key = key(3);
        for _ in 0..300 {
            let bytes: Vec<u8> = (0..1 + rng.below(40)).map(|_| rng.next() as u8).collect();
            let cuts: Vec<Hashed> = (0..=bytes.len())
                .map(|at| key.hash(7, &[&bytes[..at], &bytes[at..]]))
                .collect();
            for (i, one) in cuts.iter().enumerate() {
                assert!(cuts.iter().skip(i + 1).all(|other| other != one));
            }
            assert_eq!(cuts[0], key.hash(7, &[b"", &bytes]));
        }
    }

    #[test]
    fn two_keys_give_unrelated_hashes() {
        let mut rng = TestRng(23);
        let (mut differing, rounds) = (0u32, 2_000u32);
        for _ in 0..rounds {
            let value = rng.next().to_be_bytes();
            let mut bytes: [u8; 32] = std::array::from_fn(|_| rng.next() as u8);
            let one = HashKey::new(bytes).hash(1, &[&value]);
            // The second key differs from the first in one bit.
            bytes[rng.below(32) as usize] ^= 1 << rng.below(8);
            let other = HashKey::new(bytes).hash(1, &[&value]);
            let distance: u32 = (one.as_bytes().iter().zip(other.as_bytes()))
                .map(|(a, b)| (a ^ b).count_ones())
                .sum();
            // 64 of 128 bits differ on average, with a deviation of 5.7.
            assert!((24..=104).contains(&distance));
            differing += distance;
        }
        assert!((63 * rounds..=65 * rounds).contains(&differing));
    }
}
