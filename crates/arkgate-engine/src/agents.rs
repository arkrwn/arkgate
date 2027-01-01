//! Signed agents: the programs that say who they are by signing
//! their requests, and what a policy knows of them. Experimental.
//!
//! An agent signs a request as RFC 9421 says, with the tag [`TAG`], and
//! names its key by the thumbprint of the key, RFC 7638. A policy lists
//! the agents that it knows, each with the public keys that it signs with.
//! The proxy checks the signature and nothing else decides who a request
//! is from: a `User-Agent` is a text that anybody writes.
//!
//! This module has what a compiled policy holds, and the two small things
//! that the compiler and the proxy both need: the alphabet of a key and
//! the thumbprint.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The tag of a signature that is meant for this.
pub const TAG: &str = "web-bot-auth";

/// The `agents` block of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agents {
    pub agents: Vec<Agent>,
    /// The status with which a request is refused that says it is one of
    /// the agents and has no signature of it. Without one such a request
    /// is recorded and goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impostor: Option<u16>,
    /// Whether an agent asked for an `https` address. The proxy may stand
    /// behind something that ends TLS, so the listener does not say.
    pub https: bool,
    /// How far the clock of an agent may be off, in seconds.
    pub skew_secs: u32,
    /// The longest that a signature may say it is good for, in seconds.
    pub max_age_secs: u32,
    /// The request header in which an upstream gets the name of a
    /// verified agent. The proxy takes it out of every other request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
}

/// One agent that the policy knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    pub name: String,
    pub keys: Vec<AgentKey>,
    /// Words of a `User-Agent`, in small letters, that only this agent
    /// has. A request with one of them and no signature of the agent is
    /// not from the agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<String>,
    /// The status with which a request of this agent is refused, for an
    /// agent that the operator does not want.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse: Option<u16>,
    /// Whether the client score counts and holds a request of the agent
    /// as any other.
    pub scored: bool,
}

/// A public key of an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentKey {
    /// The thumbprint of the key, which a signature names as its `keyid`.
    pub id: String,
    /// The 32 bytes of an Ed25519 public key, as the `x` of its JWK.
    pub x: String,
}

impl Agents {
    pub const MAX_AGENTS: usize = 64;
    pub const MAX_KEYS: usize = 8;
    pub const MAX_CLAIMS: usize = 8;
    pub const MAX_NAME: usize = 32;
    pub const MIN_CLAIM: usize = 4;
    pub const MAX_CLAIM: usize = 64;
    pub const MAX_SKEW_SECS: u32 = 300;
    pub const DEFAULT_SKEW_SECS: u32 = 60;
    pub const MIN_MAX_AGE_SECS: u32 = 60;
    pub const MAX_MAX_AGE_SECS: u32 = 7 * 86_400;
    pub const DEFAULT_MAX_AGE_SECS: u32 = 86_400;

    /// The agent that signs with the key of this thumbprint, and the key.
    pub fn key(&self, id: &str) -> Option<(&Agent, &AgentKey)> {
        self.agents.iter().find_map(|agent| {
            let key = agent.keys.iter().find(|key| key.id == id)?;
            Some((agent, key))
        })
    }

    /// The agent that a `User-Agent` in small letters says it is.
    pub fn claimed(&self, user_agent: &str) -> Option<&Agent> {
        self.agents.iter().find(|agent| {
            let named = |claim: &String| user_agent.contains(claim.as_str());
            agent.claims.iter().any(named)
        })
    }

    /// Whether any agent has a word of a `User-Agent`.
    pub fn claims(&self) -> bool {
        self.agents.iter().any(|agent| !agent.claims.is_empty())
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 with the alphabet of a URL and no padding, as a JWK has it.
pub fn encode_url(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut word = [0u8; 3];
        word[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from(word[0]) << 16 | u32::from(word[1]) << 8 | u32::from(word[2]);
        for at in 0..=chunk.len() {
            let six = (bits >> (18 - 6 * at)) & 63;
            text.push(char::from(ALPHABET[six as usize]));
        }
    }
    text
}

/// The bytes of [`encode_url`], and nothing for a text that is not what
/// that function writes: another character, padding, or bits that are
/// left over. Two texts are then never the same bytes.
pub fn decode_url(text: &str) -> Option<Vec<u8>> {
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let text = text.as_bytes();
    if text.len() % 4 == 1 {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3 + 2);
    for chunk in text.chunks(4) {
        let mut bits = 0u32;
        for (at, byte) in chunk.iter().enumerate() {
            bits |= value(*byte)? << (18 - 6 * at);
        }
        let whole = chunk.len() - 1;
        // The bits behind the last whole byte have to be zero.
        if bits & ((1 << (24 - 8 * whole)) - 1) != 0 {
            return None;
        }
        bytes.extend_from_slice(&bits.to_be_bytes()[1..=whole]);
    }
    Some(bytes)
}

/// The thumbprint of an Ed25519 public key, RFC 7638 with the members of
/// RFC 8037: what a signature names as its `keyid`. `x` is the key as its
/// JWK has it, and has to be what [`decode_url`] reads.
pub fn thumbprint(x: &str) -> String {
    let json = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}");
    encode_url(&Sha256::digest(json.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_alphabet_of_a_key_reads_back_and_takes_one_text_for_one_value() {
        for size in 0..40usize {
            let bytes: Vec<u8> = (0..size).map(|at| (at * 37 + 11) as u8).collect();
            let text = encode_url(&bytes);
            assert_eq!(text.len(), (size * 4).div_ceil(3), "{size}");
            assert_eq!(decode_url(&text).as_deref(), Some(bytes.as_slice()));
        }
        assert_eq!(encode_url(&[0xfb, 0xff]), "-_8");
        // Padding, the other alphabet, a length that no bytes have, and
        // bits that are left over.
        for wrong in ["-_8=", "+/8", "a", "abcde", "-_9", "AB"] {
            assert_eq!(decode_url(wrong), None, "{wrong}");
        }
        assert_eq!(decode_url("AA"), Some(vec![0]));
        assert_eq!(decode_url(""), Some(Vec::new()));
    }

    /// The key and the thumbprint of the example in RFC 8037, appendix
    /// A.3.
    #[test]
    fn a_thumbprint_is_the_one_of_the_standard() {
        let x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        assert_eq!(decode_url(x).map(|key| key.len()), Some(32));
        assert_eq!(thumbprint(x), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }

    #[test]
    fn an_agent_is_found_by_its_key_and_by_what_a_user_agent_says() {
        let agent = |name: &str, id: &str, claim: &str| Agent {
            name: name.into(),
            keys: vec![AgentKey {
                id: id.into(),
                x: String::new(),
            }],
            claims: vec![claim.into()],
            refuse: None,
            scored: true,
        };
        let block = Agents {
            agents: vec![agent("one", "k1", "onebot"), agent("two", "k2", "twobot/")],
            impostor: None,
            https: true,
            skew_secs: 60,
            max_age_secs: 86_400,
            forward: None,
        };
        assert_eq!(
            block.key("k2").map(|(agent, _)| agent.name.as_str()),
            Some("two")
        );
        assert!(block.key("k3").is_none());
        let said = "mozilla/5.0 (compatible; twobot/2.1)";
        assert_eq!(
            block.claimed(said).map(|agent| agent.name.as_str()),
            Some("two")
        );
        assert!(block.claimed("mozilla/5.0").is_none());
        assert!(block.claims());
    }
}
