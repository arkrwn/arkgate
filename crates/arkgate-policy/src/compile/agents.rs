//! The `agents` block of a policy.
//!
//! The compiler checks every key, gives each its thumbprint, which is the
//! name that a signature has for it, and refuses what would make two
//! agents one: a key or a word of a `User-Agent` that two of them have.

use std::collections::HashSet;

use arkgate_config::agent as a;
use arkgate_config::model as m;
use arkgate_engine::agents::{self as ir, Agents as Limits};

use super::{Compiler, parse_duration_ms};

/// Keys that a standard prints together with their private half, as test
/// keys: appendix A of RFC 8037 and appendix B.1.4 of RFC 9421. Anybody
/// signs with them.
const PUBLISHED: [&str; 2] = [
    "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
];

/// The status of a refusal of the block that names none.
pub const DEFAULT_STATUS: u16 = 403;

/// A name of an agent: small letters, digits and `-`, and a letter or a
/// digit first. It is a label of a metric and a word in a record.
fn name(text: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let rest = |byte: u8| plain(byte) || byte == b'-';
    let bytes = text.as_bytes();
    matches!(bytes.first(), Some(first) if plain(*first))
        && bytes.len() <= Limits::MAX_NAME
        && bytes.iter().all(|byte| rest(*byte))
}

impl Compiler<'_> {
    /// Whole seconds within `range`, or an error and the low end.
    fn agent_seconds(&mut self, text: &str, range: (u32, u32), at: &str, bounds: &str) -> u32 {
        let ms = match parse_duration_ms(text) {
            Ok(ms) => ms,
            Err(message) => {
                self.error(at, message);
                return range.0;
            }
        };
        if ms % 1000 != 0 {
            self.error(at, format!("`{text}` is not in whole seconds"));
        }
        match u32::try_from(ms / 1000) {
            Ok(seconds) if (range.0..=range.1).contains(&seconds) => seconds,
            _ => {
                self.error(at, format!("`{text}` is outside {bounds}"));
                range.0
            }
        }
    }

    /// The status of a refusal, or nothing for `detect`.
    fn agent_refusal(
        &mut self,
        action: Option<a::AgentAction>,
        status: Option<u16>,
        at: &str,
    ) -> Option<u16> {
        if let Some(status) = status {
            self.status(status, 400..=599, &format!("{at}.status"));
        }
        match action {
            Some(a::AgentAction::Block) => Some(status.unwrap_or(DEFAULT_STATUS)),
            _ => {
                if status.is_some() {
                    let message = "a status is for `block`: nothing is refused without it";
                    self.error(&format!("{at}.status"), message);
                }
                None
            }
        }
    }

    pub(super) fn agents(&mut self, policy: &m::Policy) -> Option<ir::Agents> {
        let block = policy.agents.as_ref()?;
        let https = match block.scheme.as_deref() {
            None | Some("https") => true,
            Some("http") => false,
            Some(other) => {
                let message = format!("expected \"https\" or \"http\", found \"{other}\"");
                self.error("agents.scheme", message);
                true
            }
        };
        let skew_secs = block
            .skew
            .as_deref()
            .map_or(Limits::DEFAULT_SKEW_SECS, |text| {
                self.agent_seconds(text, (1, Limits::MAX_SKEW_SECS), "agents.skew", "1s to 5m")
            });
        let max_age_secs = block
            .max_age
            .as_deref()
            .map_or(Limits::DEFAULT_MAX_AGE_SECS, |text| {
                let range = (Limits::MIN_MAX_AGE_SECS, Limits::MAX_MAX_AGE_SECS);
                self.agent_seconds(text, range, "agents.max-age", "1m to 168h")
            });
        let forward = block.forward.as_deref().map(|header| {
            let header = self.header_name(header, "agents.forward");
            // A name of the application's own, so that the header of
            // nothing else is taken out of a request.
            if !header.starts_with("x-") || header.len() > 64 {
                let message = "the header starts with `x-` and has at most 64 characters";
                self.error("agents.forward", message);
            }
            // And none that a proxy before this one writes an address or
            // a scheme into, which an upstream may read too.
            let taken = ["x-forwarded-", "x-arkgate-", "x-real-"];
            if taken.iter().any(|start| header.starts_with(start)) {
                let message =
                    "the header is one that proxies write: name one that only this is for";
                self.error("agents.forward", message);
            }
            header
        });
        let impostor = block.impostor.as_ref().and_then(|impostor| {
            self.agent_refusal(Some(impostor.action), impostor.status, "agents.impostor")
        });
        if block.agents.is_empty() {
            self.error("agents", "the block names no agent");
        }
        if block.agents.len() > Limits::MAX_AGENTS {
            let message = format!(
                "at most {} are allowed, found {}",
                Limits::MAX_AGENTS,
                block.agents.len()
            );
            self.error("agents", message);
        }
        let (mut names, mut ids, mut words) = (HashSet::new(), HashSet::new(), Vec::new());
        let mut agents = Vec::with_capacity(block.agents.len());
        for agent in &block.agents {
            let at = format!("agents[{}]", agent.name);
            if !name(&agent.name) {
                let message = "a name has 1 to 32 small letters, digits and `-`, and starts with a letter or a digit";
                self.error(&at, message);
            }
            if !names.insert(agent.name.as_str()) {
                self.error(&at, "the name is used more than once");
            }
            if agent.keys.is_empty() {
                let message =
                    "an agent needs a `key`: without one nothing says that a request is from it";
                self.error(&at, message);
            }
            if agent.keys.len() > Limits::MAX_KEYS {
                let message = format!("at most {} keys are allowed", Limits::MAX_KEYS);
                self.error(&format!("{at}.keys"), message);
            }
            let mut keys = Vec::with_capacity(agent.keys.len());
            for (index, x) in agent.keys.iter().enumerate() {
                let at = format!("{at}.keys[{index}]");
                // The text of a key is in the thumbprint, so only the one
                // way of writing 32 bytes is a key.
                if ir::decode_url(x).is_none_or(|bytes| bytes.len() != 32) {
                    let message = "a key is the `x` of an Ed25519 public JWK: 43 characters of base64url without padding";
                    self.error(&at, message);
                    continue;
                }
                if PUBLISHED.contains(&x.as_str()) {
                    let message = "this is a test key that an RFC prints with its private half: anybody can sign as this agent";
                    self.warning(&at, message);
                }
                let id = ir::thumbprint(x);
                if !ids.insert(id.clone()) {
                    self.error(&at, "the key is named more than once in the block");
                }
                keys.push(ir::AgentKey { id, x: x.clone() });
            }
            if agent.user_agents.len() > Limits::MAX_CLAIMS {
                let message = format!("at most {} are allowed", Limits::MAX_CLAIMS);
                self.error(&format!("{at}.user-agents"), message);
            }
            let mut claims = Vec::with_capacity(agent.user_agents.len());
            for (index, word) in agent.user_agents.iter().enumerate() {
                let at = format!("{at}.user-agents[{index}]");
                let printable = word.bytes().all(|byte| (0x20..0x7f).contains(&byte));
                let sized = (Limits::MIN_CLAIM..=Limits::MAX_CLAIM).contains(&word.len());
                if !printable || !sized || word.trim() != word {
                    let message = "a word of a User-Agent has 4 to 64 printable ASCII characters and no space at its ends";
                    self.error(&at, message);
                    continue;
                }
                let word = word.to_ascii_lowercase();
                // A word that is a part of another would give a request to
                // whichever agent stands first.
                let near = |known: &String| known.contains(&word) || word.contains(known.as_str());
                if words.iter().any(near) {
                    let message = "the word is, or is a part of, a word that is named already";
                    self.error(&at, message);
                }
                words.push(word.clone());
                claims.push(word);
            }
            let refuse = self.agent_refusal(agent.action, agent.status, &format!("{at}.action"));
            let scored = agent.scored.unwrap_or(true);
            if refuse.is_some() && !scored {
                let message = "every request of the agent is refused before the client score is asked, so this changes nothing";
                self.warning(&format!("{at}.scored"), message);
            }
            agents.push(ir::Agent {
                name: agent.name.clone(),
                keys,
                claims,
                refuse,
                scored,
            });
        }
        if impostor.is_some() && words.is_empty() {
            let message = "no agent has a `user-agent`, so no request says that it is one: nothing is an impostor";
            self.warning("agents.impostor", message);
        }
        Some(ir::Agents {
            agents,
            impostor,
            https,
            skew_secs,
            max_age_secs,
            forward,
        })
    }
}
