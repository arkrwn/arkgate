//! Signed agents: who a request is from when it says so with a
//! signature. Experimental.
//!
//! An agent signs a request as RFC 9421 says. The headers `signature-input`
//! and `signature` carry the signature, with the tag `web-bot-auth` and
//! the thumbprint of the key as `keyid`. The policy lists the agents that
//! it knows, each with its Ed25519 public keys. Nothing is fetched: a key
//! is in the policy or the proxy does not know it.
//!
//! **What a request can be:**
//!
//! - `verified`: a signature of a listed key that is good now and covers
//!   the host that was asked for,
//! - `refused`: the same, for an agent that the policy does not want,
//! - `impostor`: its `User-Agent` has a word of a listed agent, and it has
//!   no signature of that agent that is good,
//! - `invalid`: a signature that names a listed key and is not good,
//! - `unknown`: a signature that names a key that the policy does not have.
//!
//! A request that says nothing of the kind has no record.
//!
//! **What is read.** At most [`MAX_FIELD`] bytes of each of the three
//! headers and [`MAX_MEMBERS`] signatures. A `signature-input` is taken
//! only as a sender writes it: one space between the components, nothing
//! around a `;`. The signature covers that text as it stands, so the proxy
//! never writes it anew and a second way to read it cannot exist.
//!
//! **What a signature has to cover:** `@authority` or `@target-uri`.
//! Without the host a signature that was made for one site would be good
//! for every other.
//!
//! **What it does not do.** A signature is good until it ends, for any
//! number of requests: agents sign once and send the headers many times.
//! Whoever sees the headers of an agent can send them again until then.
//! That needs a place on the path of the agent, behind its TLS.
//!
//! **What it costs.** A signature is checked only when it names a key of
//! the policy, is good now by its own times and covers the host. A
//! request gets one such check that fails and no second, so a client
//! that names a listed key costs one Ed25519 check for each request.

use arkgate_engine::agents::{Agent, Agents, TAG, decode_url};
use arkgate_engine::decision::{Action, Decision, ReasonCode};
use openssl::pkey::{Id, PKey};
use openssl::sign::Verifier;
use pingora::http::RequestHeader;
use serde::Serialize;

/// The reason of a request that says it is an agent and is not.
pub const REASON_IMPOSTOR: &str = "AGENT_IMPOSTOR";
/// The reason of a request of an agent that the policy refuses.
pub const REASON_REFUSED: &str = "AGENT_REFUSED";

const INPUT: &str = "signature-input";
const SIGNATURE: &str = "signature";
const FROM: &str = "signature-agent";
/// The longest value of one of the three headers that is read.
pub const MAX_FIELD: usize = 1024;
/// The most signatures of one request that are looked at.
pub const MAX_MEMBERS: usize = 4;
/// The most components that one signature covers.
const MAX_COMPONENTS: usize = 8;
/// The longest text that a signature is checked over.
const MAX_BASE: usize = 4096;
/// The longest `User-Agent` that is searched for the word of an agent.
const MAX_USER_AGENT: usize = 512;

/// What the proxy made of a request that says it is from an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentRecord {
    /// `verified`, `refused`, `impostor`, `invalid` or `unknown`.
    pub verdict: &'static str,
    /// The agent of the policy: the one that signed, or the one that the
    /// `User-Agent` names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Why a signature was not taken.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<&'static str>,
    /// The key that the signature names, when it has the form of a
    /// thumbprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyid: Option<String>,
    /// Where the request says its keys are, when that is a plain `https`
    /// address. Nothing vouches for it: the request wrote it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The status of the refusal, when the policy refuses this request.
    /// Not written.
    #[serde(skip)]
    pub refuse: Option<u16>,
    /// Whether the client score leaves the request alone. Not written.
    #[serde(skip)]
    pub unscored: bool,
}

impl AgentRecord {
    /// Whether the request is from an agent of the policy.
    pub fn verified(&self) -> bool {
        self.verdict == "verified"
    }

    /// Whether the request said it was an agent in a way that is false:
    /// what the input `false-agent` of the client score counts.
    pub fn is_false(&self) -> bool {
        matches!(self.verdict, "impostor" | "invalid")
    }
}

/// The lines of a field as one value, as RFC 9421 joins them: each without
/// the space at its ends, with `, ` between them. `Ok(None)` for a field
/// that is not there, and an error for one that is too long or no text.
fn field(request: &RequestHeader, name: &str) -> Result<Option<String>, ()> {
    let mut joined: Option<String> = None;
    for line in request.headers.get_all(name) {
        let line = line.to_str().map_err(|_| ())?.trim_matches([' ', '\t']);
        let text = joined.get_or_insert_with(String::new);
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(line);
        if text.len() > MAX_FIELD {
            return Err(());
        }
    }
    Ok(joined)
}

fn key_start(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte == b'*'
}

fn key_rest(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-.*".contains(&byte)
}

/// The members of a dictionary of structured fields: the key of each, and
/// what stands behind its `=`. Cut at the commas that are in no string.
/// Nothing for a text that is no such list, or that has too many.
fn members(text: &str) -> Option<Vec<(&str, &str)>> {
    let bytes = text.as_bytes();
    let plain = |byte: &u8| (0x20..0x7f).contains(byte) || *byte == b'\t';
    if !bytes.iter().all(plain) {
        return None;
    }
    let mut found = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for at in 0..=bytes.len() {
        match bytes.get(at) {
            Some(_) if escaped => {
                escaped = false;
                continue;
            }
            Some(b'\\') if quoted => {
                escaped = true;
                continue;
            }
            Some(b'"') => {
                quoted = !quoted;
                continue;
            }
            // The end of a member: a comma outside of a string, or the
            // end of the text.
            Some(b',') if !quoted => {}
            None => {}
            Some(_) => continue,
        }
        let member = text[start..at].trim_matches([' ', '\t']);
        let (key, value) = member.split_once('=').unwrap_or((member, ""));
        let named = key.bytes().next().is_some_and(key_start) && key.bytes().all(key_rest);
        if !named || found.len() == MAX_MEMBERS {
            return None;
        }
        found.push((key, value));
        start = at + 1;
    }
    (!quoted).then_some(found)
}

/// A parameter of a signature that the proxy reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value<'a> {
    Number(u64),
    Text(&'a str),
    Other,
}

/// One member of `signature-input`, read and not changed.
#[derive(Debug, PartialEq, Eq)]
struct Signed<'a> {
    /// The member as it was sent, which is what the signature covers as
    /// `@signature-params`.
    raw: &'a str,
    /// The components, each as it was written: `"@authority"` or
    /// `"signature-agent";key="sig1"`.
    components: Vec<&'a str>,
    created: Option<u64>,
    expires: Option<u64>,
    keyid: Option<&'a str>,
    alg: Option<&'a str>,
    tag: Option<&'a str>,
}

/// A cursor over the bytes of one member.
struct Cursor<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.at += 1;
        }
        found
    }

    /// A string in quotes, without them. A `\` may stand before a `"` or
    /// another `\` only.
    fn string(&mut self) -> Option<&'a str> {
        if !self.eat(b'"') {
            return None;
        }
        let start = self.at;
        loop {
            match self.peek()? {
                b'"' => break,
                b'\\' => {
                    self.at += 1;
                    if !matches!(self.peek()?, b'"' | b'\\') {
                        return None;
                    }
                }
                0x20..=0x7e => {}
                _ => return None,
            }
            self.at += 1;
        }
        let inner = &self.text[start..self.at];
        self.at += 1;
        Some(inner)
    }

    fn key(&mut self) -> Option<&'a str> {
        let start = self.at;
        if !self.peek().is_some_and(key_start) {
            return None;
        }
        while self.peek().is_some_and(key_rest) {
            self.at += 1;
        }
        Some(&self.text[start..self.at])
    }

    /// The value of a parameter: a number, a string, or one of the other
    /// kinds, which are stepped over.
    fn value(&mut self) -> Option<Value<'a>> {
        let start = self.at;
        match self.peek()? {
            b'"' => self.string().map(Value::Text),
            b'0'..=b'9' => {
                while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                    self.at += 1;
                }
                let digits = &self.text[start..self.at];
                (digits.len() <= 15).then(|| digits.parse().ok().map(Value::Number))?
            }
            b'?' => {
                self.at += 1;
                (self.eat(b'0') || self.eat(b'1')).then_some(Value::Other)
            }
            b':' => {
                self.at += 1;
                let more = self.text[self.at..].find(':')?;
                self.at += more + 1;
                Some(Value::Other)
            }
            byte if byte.is_ascii_alphabetic() || byte == b'*' => {
                let token =
                    |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:/".contains(&byte);
                while self.peek().is_some_and(token) {
                    self.at += 1;
                }
                Some(Value::Other)
            }
            _ => None,
        }
    }

    /// The parameters behind an item or a list: `;key` or `;key=value`,
    /// with nothing between them.
    fn parameters(&mut self, mut each: impl FnMut(&'a str, Option<Value<'a>>)) -> Option<()> {
        while self.eat(b';') {
            let key = self.key()?;
            let value = match self.eat(b'=') {
                true => Some(self.value()?),
                false => None,
            };
            each(key, value);
        }
        Some(())
    }
}

/// Reads one member of `signature-input`: a list of components in round
/// brackets, and its parameters. Only the one way in which a sender writes
/// it is taken.
fn signed(raw: &str) -> Option<Signed<'_>> {
    let mut cursor = Cursor { text: raw, at: 0 };
    if !cursor.eat(b'(') {
        return None;
    }
    let mut components = Vec::new();
    while !cursor.eat(b')') {
        if !components.is_empty() && !cursor.eat(b' ') {
            return None;
        }
        if components.len() == MAX_COMPONENTS {
            return None;
        }
        let start = cursor.at;
        let name = cursor.string()?;
        let plain = |byte: u8| key_rest(byte) || byte == b'@';
        if name.is_empty() || !name.bytes().all(plain) {
            return None;
        }
        cursor.parameters(|_, _| {})?;
        let item = &raw[start..cursor.at];
        // A component twice would be two lines with one name.
        if components.contains(&item) {
            return None;
        }
        components.push(item);
    }
    let mut found = Signed {
        raw,
        components,
        created: None,
        expires: None,
        keyid: None,
        alg: None,
        tag: None,
    };
    let mut odd = false;
    cursor.parameters(|key, value| match (key, value) {
        ("created", Some(Value::Number(at))) => found.created = Some(at),
        ("expires", Some(Value::Number(at))) => found.expires = Some(at),
        ("keyid", Some(Value::Text(text))) => found.keyid = Some(text),
        ("alg", Some(Value::Text(text))) => found.alg = Some(text),
        ("tag", Some(Value::Text(text))) => found.tag = Some(text),
        // One of the five with a value of another kind.
        ("created" | "expires" | "keyid" | "alg" | "tag", _) => odd = true,
        _ => {}
    })?;
    (cursor.at == raw.len() && !odd).then_some(found)
}

/// The host that was asked for, as a signature has it: in small letters,
/// without the port that the scheme has anyway.
fn authority(host: &str, https: bool) -> String {
    let host = host.to_ascii_lowercase();
    let usual = if https { ":443" } else { ":80" };
    match host.strip_suffix(usual) {
        // An IPv6 address ends with its bracket and not with a port.
        Some(bare) if !bare.is_empty() && !bare.ends_with(':') => bare.to_owned(),
        _ => host,
    }
}

/// The request as a signature sees it.
struct Asked<'a> {
    request: &'a RequestHeader,
    host: &'a str,
    https: bool,
}

impl Asked<'_> {
    /// The path and the query, as they were sent.
    fn target(&self) -> String {
        let uri = &self.request.uri;
        let path = if uri.path().is_empty() {
            "/"
        } else {
            uri.path()
        };
        match uri.query() {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        }
    }

    /// The value of one component, or nothing for one that the request
    /// does not have or that the proxy does not know how to read.
    fn value(&self, item: &str) -> Option<String> {
        let rest = item.strip_prefix('"')?;
        let (name, parameters) = rest.split_once('"')?;
        let scheme = if self.https { "https" } else { "http" };
        if let Some(label) = parameters.strip_prefix(";key=\"") {
            // One member of a dictionary, as it was sent. Only the header
            // that says where the keys are is read in that way.
            let label = label.strip_suffix('"')?;
            if name != FROM {
                return None;
            }
            let whole = field(self.request, FROM).ok()??;
            let member = members(&whole)?
                .into_iter()
                .find(|(key, _)| *key == label)?;
            return (!member.1.is_empty()).then(|| member.1.to_owned());
        }
        if !parameters.is_empty() {
            return None;
        }
        let uri = &self.request.uri;
        Some(match name {
            "@authority" => authority(self.host, self.https),
            "@scheme" => scheme.to_owned(),
            "@method" => self.request.method.as_str().to_owned(),
            "@path" if uri.path().is_empty() => "/".to_owned(),
            "@path" => uri.path().to_owned(),
            "@query" => format!("?{}", uri.query().unwrap_or("")),
            "@request-target" => self.target(),
            "@target-uri" => {
                let host = authority(self.host, self.https);
                format!("{scheme}://{host}{}", self.target())
            }
            name if name.starts_with('@') => return None,
            name => field(self.request, name).ok()??,
        })
    }

    /// The text that the signature was made over, RFC 9421, section 2.5.
    fn base(&self, signed: &Signed<'_>) -> Option<String> {
        let mut base = String::with_capacity(256);
        for item in &signed.components {
            let value = self.value(item)?;
            base.push_str(item);
            base.push_str(": ");
            base.push_str(&value);
            base.push('\n');
            if base.len() > MAX_BASE {
                return None;
            }
        }
        base.push_str("\"@signature-params\": ");
        base.push_str(signed.raw);
        (base.len() <= MAX_BASE).then_some(base)
    }
}

/// Whether `signature` is the Ed25519 signature of `base` under the key
/// that a JWK writes as `x`.
fn verify(x: &str, base: &[u8], signature: &[u8]) -> bool {
    let Some(raw) = decode_url(x).filter(|raw| raw.len() == 32) else {
        return false;
    };
    let Ok(key) = PKey::public_key_from_raw_bytes(&raw, Id::ED25519) else {
        return false;
    };
    let Ok(mut verifier) = Verifier::new_without_digest(&key) else {
        return false;
    };
    signature.len() == 64 && verifier.verify_oneshot(signature, base).unwrap_or(false)
}

/// The bytes of a signature: `:` base64 `:`, with its padding.
fn bytes_of(value: &str) -> Option<Vec<u8>> {
    let inner = value.strip_prefix(':')?.strip_suffix(':')?;
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte);
    if inner.len() != 88 || !inner.bytes().all(plain) {
        return None;
    }
    openssl::base64::decode_block(inner).ok()
}

/// What the signatures of a request say.
#[derive(Debug, PartialEq, Eq)]
enum Outcome<'a> {
    Verified(&'a Agent),
    /// A signature that names a key of this agent and is not good.
    Failed(&'a Agent, &'static str),
    /// A signature that is meant for this, of a key that the policy does
    /// not have, or one that could not be read.
    Unknown(&'static str),
}

/// A key of the form of a thumbprint, for a record.
fn shown(keyid: &str) -> Option<String> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
    let sized = (16..=64).contains(&keyid.len());
    (sized && keyid.bytes().all(plain)).then(|| keyid.to_owned())
}

/// The first address in the header that says where the keys of a request
/// are, when it is a plain `https` address.
fn place(request: &RequestHeader) -> Option<String> {
    let whole = field(request, FROM).ok()??;
    let rest = &whole[whole.find('"')? + 1..];
    let address = &rest[..rest.find('"')?];
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._~:/-".contains(&byte);
    let host = address.strip_prefix("https://")?;
    (!host.is_empty() && address.len() <= 128 && host.bytes().all(plain))
        .then(|| address.to_owned())
}

/// Checks one signature that names a key of the policy.
fn check(
    block: &Agents,
    asked: &Asked<'_>,
    signed: &Signed<'_>,
    x: &str,
    signature: Option<&str>,
    now: u64,
) -> Result<(), &'static str> {
    if signed.alg.is_some_and(|alg| alg != "ed25519") {
        return Err("algorithm");
    }
    let (Some(created), Some(expires)) = (signed.created, signed.expires) else {
        return Err("times");
    };
    let (skew, most) = (u64::from(block.skew_secs), u64::from(block.max_age_secs));
    if expires <= created || expires - created > most {
        return Err("lifetime");
    }
    if created > now + skew {
        return Err("early");
    }
    if expires + skew < now {
        return Err("expired");
    }
    // The host, or a signature for one site is good for every other.
    let covers = |name: &str| signed.components.contains(&name);
    if !covers("\"@authority\"") && !covers("\"@target-uri\"") {
        return Err("components");
    }
    let base = asked.base(signed).ok_or("components")?;
    let signature = signature.and_then(bytes_of).ok_or("signature")?;
    match verify(x, base.as_bytes(), &signature) {
        true => Ok(()),
        false => Err("signature"),
    }
}

/// Reads the signatures of a request that are meant for this, and the key
/// that the first of them names.
fn signatures<'a>(
    block: &'a Agents,
    request: &RequestHeader,
    host: &str,
    now: u64,
) -> Option<(Outcome<'a>, Option<String>)> {
    let input = match field(request, INPUT) {
        Ok(None) => return None,
        Ok(Some(input)) => input,
        Err(()) => return Some((Outcome::Unknown("malformed"), None)),
    };
    // A request with a signature of some other kind says nothing here.
    if !input.contains(TAG) {
        return None;
    }
    let Some(inputs) = members(&input) else {
        return Some((Outcome::Unknown("malformed"), None));
    };
    let signature = field(request, SIGNATURE).ok().flatten();
    let signatures = signature.as_deref().and_then(members).unwrap_or_default();
    let asked = Asked {
        request,
        host,
        https: block.https,
    };
    let (mut failed, mut first, mut meant) = (None, None, false);
    for (label, raw) in inputs {
        let Some(signed) = signed(raw) else {
            // It cannot be told whether it was meant for this.
            meant |= raw.contains(TAG);
            continue;
        };
        if signed.tag != Some(TAG) {
            continue;
        }
        meant = true;
        let keyid = signed.keyid.unwrap_or("");
        if first.is_none() {
            first = shown(keyid);
        }
        let Some((agent, key)) = block.key(keyid) else {
            continue;
        };
        let sent = signatures.iter().find(|(key, _)| *key == label);
        match check(
            block,
            &asked,
            &signed,
            &key.x,
            sent.map(|(_, value)| *value),
            now,
        ) {
            Ok(()) => return Some((Outcome::Verified(agent), shown(keyid))),
            Err(why) => {
                if failed.is_none() {
                    failed = Some((agent, why, shown(keyid)));
                }
                // One check of a signature that fails is all that a
                // request gets: an agent sends one that is good, and a
                // request with four that are not would cost four checks.
                if why == "signature" {
                    break;
                }
            }
        }
    }
    match failed {
        Some((agent, why, keyid)) => Some((Outcome::Failed(agent, why), keyid)),
        None if meant => {
            let why = if first.is_some() { "key" } else { "malformed" };
            Some((Outcome::Unknown(why), first))
        }
        None => None,
    }
}

/// What the request says it is, and whether that is so. `host` is the
/// host that was asked for, as it was sent, and `now` the time in seconds.
/// Nothing for a request that has no signature that is meant for this and
/// whose `User-Agent` names no agent of the policy.
pub fn judge(block: &Agents, request: &RequestHeader, host: &str, now: u64) -> Option<AgentRecord> {
    let said = block
        .claims()
        .then(|| request.headers.get(http::header::USER_AGENT))
        .flatten()
        .and_then(|value| {
            let value = value.as_bytes();
            let read = &value[..value.len().min(MAX_USER_AGENT)];
            block.claimed(&String::from_utf8_lossy(read).to_ascii_lowercase())
        });
    let signed = signatures(block, request, host, now);
    let (outcome, keyid) = match signed {
        Some((outcome, keyid)) => (Some(outcome), keyid),
        None => (None, None),
    };
    let from = outcome.as_ref().and_then(|_| place(request));
    let record = |verdict, agent: Option<&Agent>, why| AgentRecord {
        verdict,
        name: agent.map(|agent| agent.name.clone()),
        why,
        keyid: keyid.clone(),
        from: from.clone(),
        refuse: None,
        unscored: false,
    };
    Some(match (outcome, said) {
        (Some(Outcome::Verified(agent)), _) => match agent.refuse {
            Some(status) => AgentRecord {
                refuse: Some(status),
                ..record("refused", Some(agent), None)
            },
            None => AgentRecord {
                unscored: !agent.scored,
                ..record("verified", Some(agent), None)
            },
        },
        // The word of an agent without a signature of it that is good.
        (other, Some(agent)) => {
            let why = match other {
                Some(Outcome::Failed(_, why) | Outcome::Unknown(why)) => why,
                _ => "unsigned",
            };
            AgentRecord {
                refuse: block.impostor,
                ..record("impostor", Some(agent), Some(why))
            }
        }
        (Some(Outcome::Failed(agent, why)), None) => record("invalid", Some(agent), Some(why)),
        (Some(Outcome::Unknown(why)), None) => record("unknown", None, Some(why)),
        (None, None) => return None,
    })
}

/// The refusal of a request that the policy refuses for what it said: an
/// agent that is not wanted, or one that is none.
pub fn refusal(record: &AgentRecord, route: Option<String>) -> Option<Decision> {
    let status = record.refuse?;
    let reason = match record.verdict {
        "refused" => REASON_REFUSED,
        _ => REASON_IMPOSTOR,
    };
    let mut decision = Decision::allow(route);
    decision.action = Action::Block { status };
    decision
        .reasons
        .push(ReasonCode::new(reason).expect("static reason"));
    Some(decision)
}

/// Tells an upstream who a request is from: the header that the policy
/// names has the name of a verified agent, and is taken out of every
/// other request, so that no client can write it. A header whose name has
/// a `_` where that one has a `-` goes too: some application servers read
/// the two as one header.
pub fn forward(block: &Agents, request: &mut RequestHeader, record: Option<&AgentRecord>) {
    let Some(header) = block.forward.clone() else {
        return;
    };
    let same = |name: &str| {
        let pairs = name.bytes().zip(header.bytes());
        name.len() == header.len()
            && pairs
                .clone()
                .all(|(a, b)| a == b || (a == b'_' && b == b'-'))
    };
    let names = request.headers.keys().map(|name| name.as_str());
    let written: Vec<String> = names.filter(|name| same(name)).map(str::to_owned).collect();
    for name in written {
        request.remove_header(&name);
    }
    let name = record
        .filter(|record| record.verified())
        .and_then(|record| record.name.as_deref());
    if let Some(name) = name {
        // A name of the policy is small letters, digits and `-`.
        let _ = request.insert_header(header, name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_engine::agents::{AgentKey, encode_url, thumbprint};
    use openssl::sign::Signer;

    const NOW: u64 = 1_800_000_000;

    /// A key pair, and the public key as a policy has it.
    fn pair() -> (PKey<openssl::pkey::Private>, AgentKey) {
        let key = PKey::generate_ed25519().unwrap();
        let x = encode_url(&key.raw_public_key().unwrap());
        let id = thumbprint(&x);
        (key, AgentKey { id, x })
    }

    fn agent(name: &str, key: &AgentKey, claim: &str) -> Agent {
        Agent {
            name: name.into(),
            keys: vec![key.clone()],
            claims: vec![claim.into()],
            refuse: None,
            scored: true,
        }
    }

    fn block(agents: Vec<Agent>) -> Agents {
        Agents {
            agents,
            impostor: None,
            https: true,
            skew_secs: 60,
            max_age_secs: 3_600,
            forward: Some("x-verified-agent".into()),
        }
    }

    fn request(headers: &[(&'static str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/items?page=2", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        request
    }

    /// Signs as an agent does: the components over the request, and the
    /// two headers.
    fn sign(
        key: &PKey<openssl::pkey::Private>,
        request: &mut RequestHeader,
        host: &str,
        parameters: &str,
    ) {
        let raw = format!("(\"@authority\" \"signature-agent\"){parameters}");
        let asked = Asked {
            request,
            host,
            https: true,
        };
        let base = asked.base(&signed(&raw).unwrap()).unwrap();
        let mut signer = Signer::new_without_digest(key).unwrap();
        let signature = signer.sign_oneshot_to_vec(base.as_bytes()).unwrap();
        let signature = openssl::base64::encode_block(&signature);
        request.insert_header(INPUT, format!("sig1={raw}")).unwrap();
        request
            .insert_header(SIGNATURE, format!("sig1=:{signature}:"))
            .unwrap();
    }

    fn parameters(key: &AgentKey, created: u64, expires: u64) -> String {
        format!(
            ";created={created};expires={expires};keyid=\"{}\";alg=\"ed25519\";tag=\"web-bot-auth\"",
            key.id
        )
    }

    const HOME: (&str, &str) = ("signature-agent", "\"https://crawler.example\"");

    /// The example of RFC 9421, appendix B.2.6: its key, its request and
    /// its signature. The text that a signature is made over is the one
    /// of the standard.
    #[test]
    fn the_text_that_is_signed_is_the_one_of_the_standard() {
        let mut request = RequestHeader::build("POST", b"/foo?param=Value&Pet=dog", None).unwrap();
        for (name, value) in [
            ("host", "example.com"),
            ("date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            ("content-type", "application/json"),
            ("content-length", "18"),
        ] {
            request.append_header(name, value).unwrap();
        }
        let raw = "(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"";
        let signed = signed(raw).unwrap();
        assert_eq!(signed.components.len(), 6);
        assert_eq!(
            (signed.created, signed.keyid, signed.tag),
            (Some(1_618_884_473), Some("test-key-ed25519"), None)
        );
        let asked = Asked {
            request: &request,
            host: "example.com",
            https: true,
        };
        let base = asked.base(&signed).unwrap();
        assert_eq!(
            base,
            "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@method\": POST\n\"@path\": /foo\n\"@authority\": example.com\n\"content-type\": application/json\n\"content-length\": 18\n\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
        );
        let x = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
        let signature = bytes_of(
            ":wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
        )
        .unwrap();
        assert!(verify(x, base.as_bytes(), &signature));
        // One byte of the text or of the signature changed, or another key.
        assert!(!verify(
            x,
            base.replace("/foo", "/fop").as_bytes(),
            &signature
        ));
        let mut other = signature.clone();
        other[10] ^= 1;
        assert!(!verify(x, base.as_bytes(), &other));
        let another = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        assert!(!verify(another, base.as_bytes(), &signature));
        assert!(!verify("short", base.as_bytes(), &signature));
    }

    /// The headers that the test kit made with its own Ed25519, for the
    /// test key of RFC 9421 and the host `shop.example`. They are the
    /// example of the guide. Another implementation signed, and this one
    /// takes it: the two build the same text.
    #[test]
    fn a_request_that_the_test_kit_signed_is_verified() {
        let x = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
        let key = AgentKey {
            id: thumbprint(x),
            x: x.into(),
        };
        // The thumbprint of the key, RFC 7638, as the test kit made it.
        assert_eq!(key.id, "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U");
        let block = block(vec![agent("crawler", &key, "examplecrawler/")]);
        let input = "sig1=(\"@authority\" \"signature-agent\");created=1798761600;expires=1798765200;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";alg=\"ed25519\";tag=\"web-bot-auth\"";
        let signature = "sig1=:Xy1psqkSTbzQqXPLbZHLVPx1OVrI1Zers5+6kGzl7t49xvvhGNLhvLs11Bsz5VOKBXEee9oeqpPEKdDz6bogBg==:";
        let request = request(&[HOME, (INPUT, input), (SIGNATURE, signature)]);
        let at = 1_798_761_600;
        let record = judge(&block, &request, "shop.example", at + 5).unwrap();
        assert_eq!((record.verdict, record.why), ("verified", None));
        assert_eq!(record.from.as_deref(), Some("https://crawler.example"));
        // With the port that `https` has anyway it is the same host, and
        // on another port it is another.
        assert!(
            judge(&block, &request, "SHOP.example:443", at)
                .unwrap()
                .verified()
        );
        let other = judge(&block, &request, "shop.example:8443", at).unwrap();
        assert_eq!((other.verdict, other.why), ("invalid", Some("signature")));
        // An hour and a minute later it has ended.
        let late = judge(&block, &request, "shop.example", at + 3_661).unwrap();
        assert_eq!((late.verdict, late.why), ("invalid", Some("expired")));
    }

    #[test]
    fn a_request_with_a_good_signature_of_a_listed_key_is_from_that_agent() {
        let (key, public) = pair();
        let block = block(vec![agent("crawler", &public, "examplecrawler/")]);
        let mut request = request(&[HOME, ("user-agent", "ExampleCrawler/2.0")]);
        sign(
            &key,
            &mut request,
            "Shop.Example:443",
            &parameters(&public, NOW - 10, NOW + 300),
        );
        let record = judge(&block, &request, "Shop.Example:443", NOW).unwrap();
        assert_eq!(
            (record.verdict, record.name.as_deref(), record.why),
            ("verified", Some("crawler"), None)
        );
        assert_eq!(record.keyid.as_deref(), Some(public.id.as_str()));
        assert_eq!(record.from.as_deref(), Some("https://crawler.example"));
        assert!(record.verified() && !record.is_false() && !record.unscored);
        assert!(refusal(&record, None).is_none());
        // The same headers at another host are no signature for it.
        let other = judge(&block, &request, "bank.example", NOW).unwrap();
        assert_eq!((other.verdict, other.why), ("impostor", Some("signature")));
        // Nor is it one when what it covers was changed on the way.
        let mut changed = request.clone();
        changed
            .insert_header("signature-agent", "\"https://other.example\"")
            .unwrap();
        let record = judge(&block, &changed, "shop.example", NOW).unwrap();
        assert_eq!(
            (record.verdict, record.why),
            ("impostor", Some("signature"))
        );
        // It is written as JSON without what the proxy keeps for itself.
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        let text = serde_json::to_string(&record).unwrap();
        assert!(
            !text.contains("unscored") && !text.contains("refuse"),
            "{text}"
        );
    }

    #[test]
    fn a_signature_is_good_for_its_time_and_no_longer_than_the_policy_lets_one_be() {
        let (key, public) = pair();
        let block = block(vec![agent("crawler", &public, "examplecrawler/")]);
        let judged = |created: u64, expires: u64, now: u64| {
            let mut request = request(&[HOME]);
            sign(
                &key,
                &mut request,
                "shop.example",
                &parameters(&public, created, expires),
            );
            let record = judge(&block, &request, "shop.example", now).unwrap();
            (record.verdict, record.why)
        };
        assert_eq!(judged(NOW, NOW + 300, NOW), ("verified", None));
        // The clock of the agent may be a minute off, either way.
        assert_eq!(judged(NOW + 60, NOW + 300, NOW), ("verified", None));
        assert_eq!(judged(NOW + 61, NOW + 300, NOW), ("invalid", Some("early")));
        assert_eq!(judged(NOW - 300, NOW - 60, NOW), ("verified", None));
        assert_eq!(
            judged(NOW - 300, NOW - 61, NOW),
            ("invalid", Some("expired"))
        );
        // An hour at the most, and an end behind its start.
        assert_eq!(judged(NOW, NOW + 3_600, NOW), ("verified", None));
        assert_eq!(judged(NOW, NOW + 3_601, NOW), ("invalid", Some("lifetime")));
        assert_eq!(judged(NOW, NOW, NOW), ("invalid", Some("lifetime")));
    }

    #[test]
    fn what_a_signature_has_to_say_is_asked_before_it_is_checked() {
        let (key, public) = pair();
        let block = block(vec![agent("crawler", &public, "examplecrawler/")]);
        let with = |raw: &str| {
            let mut request = request(&[HOME, ("accept", "text/html")]);
            let asked = Asked {
                request: &request,
                host: "shop.example",
                https: true,
            };
            // What has no text to sign is signed over nothing.
            let base = asked.base(&signed(raw).unwrap()).unwrap_or_default();
            let mut signer = Signer::new_without_digest(&key).unwrap();
            let signature = signer.sign_oneshot_to_vec(base.as_bytes()).unwrap();
            let signature = openssl::base64::encode_block(&signature);
            request.insert_header(INPUT, format!("sig1={raw}")).unwrap();
            request
                .insert_header(SIGNATURE, format!("sig1=:{signature}:"))
                .unwrap();
            let record = judge(&block, &request, "shop.example", NOW).unwrap();
            (record.verdict, record.why)
        };
        let times = format!(";created={};expires={}", NOW, NOW + 60);
        let named = format!("{times};keyid=\"{}\";tag=\"web-bot-auth\"", public.id);
        // The host by itself, in the address, and with more beside it.
        assert_eq!(
            with(&format!("(\"@authority\"){named}")),
            ("verified", None)
        );
        assert_eq!(
            with(&format!("(\"@target-uri\"){named}")),
            ("verified", None)
        );
        let many = "(\"@method\" \"@path\" \"@query\" \"@scheme\" \"@request-target\" \"@authority\" \"accept\")";
        assert_eq!(with(&format!("{many}{named}")), ("verified", None));
        let keyed = "(\"@authority\" \"signature-agent\";key=\"me\")";
        assert_eq!(
            with(&format!("{keyed}{named}")),
            ("invalid", Some("components"))
        );
        // Without the host it is good for every site.
        assert_eq!(
            with(&format!("(\"@method\" \"@path\"){named}")),
            ("invalid", Some("components"))
        );
        // A header that the request does not have, and a component that
        // the proxy does not read.
        assert_eq!(
            with(&format!("(\"@authority\" \"@status\"){named}")).1,
            Some("components")
        );
        // Without its times, and with another algorithm.
        let bare = format!(";keyid=\"{}\";tag=\"web-bot-auth\"", public.id);
        assert_eq!(
            with(&format!("(\"@authority\"){bare}")),
            ("invalid", Some("times"))
        );
        let other = format!("{named};alg=\"rsa-pss-sha512\"");
        assert_eq!(
            with(&format!("(\"@authority\"){other}")),
            ("invalid", Some("algorithm"))
        );
        // A signature with another tag is not meant for this.
        let mut request = request(&[]);
        let raw = format!(
            "(\"@authority\"){times};keyid=\"{}\";tag=\"other\"",
            public.id
        );
        request.insert_header(INPUT, format!("sig1={raw}")).unwrap();
        assert!(judge(&block, &request, "shop.example", NOW).is_none());
    }

    #[test]
    fn a_member_of_a_dictionary_is_signed_as_it_was_sent() {
        let (key, public) = pair();
        let block = block(vec![agent("crawler", &public, "examplecrawler/")]);
        let home = (
            "signature-agent",
            "me=\"https://crawler.example\", old=\"https://old.example\"",
        );
        let mut request = request(&[home]);
        let raw = format!(
            "(\"@authority\" \"signature-agent\";key=\"me\"){}",
            parameters(&public, NOW, NOW + 60)
        );
        let asked = Asked {
            request: &request,
            host: "shop.example",
            https: true,
        };
        let base = asked.base(&signed(&raw).unwrap()).unwrap();
        assert!(base.starts_with(
            "\"@authority\": shop.example\n\"signature-agent\";key=\"me\": \"https://crawler.example\"\n"
        ));
        let mut signer = Signer::new_without_digest(&key).unwrap();
        let signature =
            openssl::base64::encode_block(&signer.sign_oneshot_to_vec(base.as_bytes()).unwrap());
        request.insert_header(INPUT, format!("sig2={raw}")).unwrap();
        request
            .insert_header(SIGNATURE, format!("sig1=:AAAA:, sig2=:{signature}:"))
            .unwrap();
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        assert_eq!(record.verdict, "verified");
        assert_eq!(record.from.as_deref(), Some("https://crawler.example"));
    }

    #[test]
    fn the_word_of_an_agent_without_its_signature_is_an_impostor() {
        let (key, public) = pair();
        let (_, other) = pair();
        let mut block = block(vec![
            agent("crawler", &public, "examplecrawler/"),
            agent("reader", &other, "examplereader"),
        ]);
        // Nothing but the word.
        let plain = request(&[("user-agent", "Mozilla/5.0 (compatible; ExampleCrawler/2.0)")]);
        let record = judge(&block, &plain, "shop.example", NOW).unwrap();
        assert_eq!(
            (record.verdict, record.name.as_deref(), record.why),
            ("impostor", Some("crawler"), Some("unsigned"))
        );
        assert!(record.is_false() && refusal(&record, None).is_none());
        // The policy can refuse it.
        block.impostor = Some(403);
        let record = judge(&block, &plain, "shop.example", NOW).unwrap();
        let decision = refusal(&record, Some("r".into())).unwrap();
        assert_eq!(decision.action, Action::Block { status: 403 });
        assert_eq!(decision.reasons[0].as_str(), REASON_IMPOSTOR);
        // A good signature of one agent under the word of another is the
        // agent that signed.
        let mut signed_as = request(&[HOME, ("user-agent", "ExampleReader 1")]);
        sign(
            &key,
            &mut signed_as,
            "shop.example",
            &parameters(&public, NOW, NOW + 60),
        );
        let record = judge(&block, &signed_as, "shop.example", NOW).unwrap();
        assert_eq!(
            (record.verdict, record.name.as_deref()),
            ("verified", Some("crawler"))
        );
        // A key that the policy does not have, under the word of an agent.
        let (stranger, unlisted) = pair();
        let mut request = request(&[HOME, ("user-agent", "ExampleReader 1")]);
        sign(
            &stranger,
            &mut request,
            "shop.example",
            &parameters(&unlisted, NOW, NOW + 60),
        );
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        assert_eq!(
            (record.verdict, record.name.as_deref(), record.why),
            ("impostor", Some("reader"), Some("key"))
        );
        // And without the word: a signature of nobody that the policy
        // knows. It is recorded with its key, and held against nobody.
        let mut request = self::request(&[HOME]);
        sign(
            &stranger,
            &mut request,
            "shop.example",
            &parameters(&unlisted, NOW, NOW + 60),
        );
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        assert_eq!((record.verdict, record.name.as_deref()), ("unknown", None));
        assert_eq!(record.keyid.as_deref(), Some(unlisted.id.as_str()));
        assert!(!record.is_false() && !record.verified());
        // A browser is nothing of this.
        let browser = self::request(&[("user-agent", "Mozilla/5.0 (X11; Linux x86_64)")]);
        assert!(judge(&block, &browser, "shop.example", NOW).is_none());
    }

    #[test]
    fn an_agent_that_is_not_wanted_is_refused_and_one_that_is_spared_is_marked() {
        let (key, public) = pair();
        let mut listed = agent("crawler", &public, "examplecrawler/");
        listed.refuse = Some(451);
        let refusing = block(vec![listed.clone()]);
        let mut request = request(&[HOME]);
        sign(
            &key,
            &mut request,
            "shop.example",
            &parameters(&public, NOW, NOW + 60),
        );
        let record = judge(&refusing, &request, "shop.example", NOW).unwrap();
        assert_eq!(record.verdict, "refused");
        let decision = refusal(&record, None).unwrap();
        assert_eq!(decision.action, Action::Block { status: 451 });
        assert_eq!(decision.reasons[0].as_str(), REASON_REFUSED);
        assert!(!record.verified() && !record.is_false());
        listed.refuse = None;
        listed.scored = false;
        let sparing = block(vec![listed]);
        let record = judge(&sparing, &request, "shop.example", NOW).unwrap();
        assert!(record.verified() && record.unscored);
    }

    #[test]
    fn an_upstream_gets_the_name_from_the_proxy_and_from_nobody_else() {
        let (_, public) = pair();
        let block = block(vec![agent("crawler", &public, "examplecrawler/")]);
        let verified = AgentRecord {
            verdict: "verified",
            name: Some("crawler".into()),
            why: None,
            keyid: None,
            from: None,
            refuse: None,
            unscored: false,
        };
        let header = |request: &RequestHeader| {
            let found = request.headers.get("x-verified-agent");
            found.map(|value| value.to_str().unwrap().to_owned())
        };
        let mut request = request(&[("x-verified-agent", "crawler")]);
        forward(&block, &mut request, None);
        assert_eq!(header(&request), None);
        let impostor = AgentRecord {
            verdict: "impostor",
            ..verified.clone()
        };
        let mut request = self::request(&[("x-verified-agent", "crawler")]);
        forward(&block, &mut request, Some(&impostor));
        assert_eq!(header(&request), None);
        let mut request = self::request(&[("x-verified-agent", "someone-else")]);
        forward(&block, &mut request, Some(&verified));
        assert_eq!(header(&request).as_deref(), Some("crawler"));
        // A name that an application server reads as the same header.
        let twins = [
            ("x_verified_agent", "a"),
            ("x-verified_agent", "b"),
            ("x-verified-agents", "c"),
        ];
        let mut request = self::request(&twins);
        forward(&block, &mut request, None);
        let left: Vec<&str> = request.headers.keys().map(|name| name.as_str()).collect();
        assert_eq!(left, ["x-verified-agents"]);
        // Without the node nothing is touched.
        let mut quiet = block.clone();
        quiet.forward = None;
        let mut request = self::request(&[("x-verified-agent", "kept")]);
        forward(&quiet, &mut request, Some(&verified));
        assert_eq!(header(&request).as_deref(), Some("kept"));
    }

    /// The longest record that the proxy writes: 300 bytes.
    #[test]
    fn a_record_has_a_bound() {
        let record = AgentRecord {
            verdict: "impostor",
            name: Some("n".repeat(Agents::MAX_NAME)),
            why: Some("components"),
            keyid: shown(&"k".repeat(64)),
            from: Some(format!("https://{}", "h".repeat(120))),
            refuse: Some(403),
            unscored: true,
        };
        let request = request(&[(
            "signature-agent",
            &format!("\"https://{}\"", "h".repeat(120)),
        )]);
        assert_eq!(place(&request), record.from);
        let longer = format!("\"https://{}\"", "h".repeat(121));
        assert_eq!(place(&self::request(&[("signature-agent", &longer)])), None);
        assert_eq!(shown(&"k".repeat(65)), None);
        let written = serde_json::to_string(&record).unwrap();
        assert!((290..=300).contains(&written.len()), "{}", written.len());
    }

    #[test]
    fn only_what_a_sender_writes_is_read() {
        let good = "(\"@authority\" \"signature-agent\");created=1;expires=2;keyid=\"k\";tag=\"web-bot-auth\"";
        assert!(signed(good).is_some());
        for bad in [
            "",
            "(",
            "()x",
            "(\"@authority\"  \"accept\")",
            "( \"@authority\")",
            "(\"@authority\" )",
            "(\"@authority\");created=1 ;expires=2",
            "(\"@authority\"); created=1",
            "(\"@authority\");created=\"1\"",
            "(\"@authority\");keyid=k",
            "(\"@authority\");created=1234567890123456",
            "(\"@authority\" \"@authority\")",
            "(\"Accept\")",
            "(\"a b\")",
            "(\"\")",
            "(\"@authority\");tag=\"a\\nb\"",
            "(\"@authority\");tag=\"open",
            "\"@authority\"",
        ] {
            assert!(signed(bad).is_none(), "{bad}");
        }
        // Nine components are one too many.
        let many: Vec<String> = (0..9).map(|at| format!("\"h{at}\"")).collect();
        assert!(signed(&format!("({})", many.join(" "))).is_none());
        // Parameters of other kinds are stepped over, and a quote in a
        // string does not end it.
        let more =
            "(\"@authority\");nonce=\"a\\\"b,c\";flag;ok=?1;bytes=:AAA=:;kind=token/1;created=7";
        let found = signed(more).unwrap();
        assert_eq!((found.created, found.raw), (Some(7), more));
        // The members of a dictionary are cut at the commas outside of
        // strings.
        let list = members("sig1=(\"a\");nonce=\"x,y\" ,\tsig2=:AA==:, bare").unwrap();
        assert_eq!(
            list,
            [
                ("sig1", "(\"a\");nonce=\"x,y\""),
                ("sig2", ":AA==:"),
                ("bare", "")
            ]
        );
        for bad in [
            "a=1,,b=2",
            "A=1",
            "a=\"open",
            "a=1,b=2,c=3,d=4,e=5",
            "a=\u{e9}",
        ] {
            assert!(members(bad).is_none(), "{bad}");
        }
        assert_eq!(members("a=1").unwrap(), [("a", "1")]);
        // The host as a signature has it.
        assert_eq!(authority("Shop.Example:443", true), "shop.example");
        assert_eq!(authority("shop.example:443", false), "shop.example:443");
        assert_eq!(authority("shop.example:80", false), "shop.example");
        assert_eq!(authority("shop.example:8443", true), "shop.example:8443");
        assert_eq!(authority("[2001:db8::1]:443", true), "[2001:db8::1]");
        assert_eq!(authority("[2001:db8::443]", true), "[2001:db8::443]");
    }

    #[test]
    fn what_cannot_be_read_is_held_against_nobody_and_costs_no_check() {
        let (_, public) = pair();
        let block = block(vec![agent("crawler", &public, "examplecrawler/")]);
        // Too long, in pieces or in one.
        let long = format!(
            "sig1=(\"@authority\");tag=\"web-bot-auth\";nonce=\"{}\"",
            "n".repeat(1100)
        );
        let request = self::request(&[(INPUT, long.as_str())]);
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        assert_eq!((record.verdict, record.why), ("unknown", Some("malformed")));
        // Meant for this, and no list.
        let request = self::request(&[(INPUT, "sig1=web-bot-auth")]);
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        assert_eq!((record.verdict, record.why), ("unknown", Some("malformed")));
        assert!(record.keyid.is_none() && record.from.is_none());
        // A listed key with no signature beside it.
        let raw = format!(
            "sig1=(\"@authority\"){}",
            parameters(&public, NOW, NOW + 60)
        );
        let request = self::request(&[(INPUT, raw.as_str())]);
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        assert_eq!((record.verdict, record.why), ("invalid", Some("signature")));
        // And with one that is no signature of it.
        let empty = format!("sig1=:{}:", openssl::base64::encode_block(&[0u8; 64]));
        let request = self::request(&[(INPUT, raw.as_str()), (SIGNATURE, empty.as_str())]);
        let record = judge(&block, &request, "shop.example", NOW).unwrap();
        assert_eq!((record.verdict, record.why), ("invalid", Some("signature")));
        // The place of the keys is shown only as a plain address.
        for odd in [
            "\"http://crawler.example\"",
            "\"https://crawler.example/?<script>\"",
            "\"https://user@crawler.example\"",
            "https://crawler.example",
        ] {
            let request = self::request(&[("signature-agent", odd)]);
            assert_eq!(place(&request), None, "{odd}");
        }
    }
}
