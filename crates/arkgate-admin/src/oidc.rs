//! One explicitly configured OpenID provider. Never follow a URL from a token.
use crate::{Result, accounts::Role, hex, now, random_hex, sessions::same};
use arkgate_state::{deadline::Deadline, remote::address};
use openssl::{
    base64::{decode_block, encode_block},
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    sha::sha256,
    sign::Verifier,
    ssl::{SslConnector, SslMethod},
    x509::{X509, store::X509StoreBuilder},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs,
    io::Write,
    net::{IpAddr, ToSocketAddrs},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const TTL: u64 = 300;
const FLOW: &str = "__Host-arkgate-flow";
const REFUSED: &str = "OIDC sign-in refused";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Settings {
    pub issuer: String,
    pub authorize: String,
    pub token: String,
    pub jwks: String,
    pub client_id: String,
    pub secret: PathBuf,
    pub ca: PathBuf,
    pub redirect: String,
    pub claim: String,
    #[serde(default = "default_scope", deserialize_with = "read_scope")]
    pub scope: String,
    pub viewer: Option<String>,
    pub editor: Option<String>,
    pub approver: Option<String>,
    /// More values of the claim and the group that each one gives.
    #[serde(default, deserialize_with = "read_groups")]
    pub groups: Vec<GroupMap>,
}

/// One value of the claim that puts a person into a group.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GroupMap {
    pub claim: String,
    pub group: String,
}

/// What a sign-in gave: the audit name, the roles, the groups by name, the
/// subject that the provider claimed and the contact (an address), which the
/// log keeps in fields of their own.
pub type Identity = (String, Vec<Role>, Vec<String>, String, String);

const MAX_GROUP_MAPS: usize = 64;

fn read_groups<'de, D>(input: D) -> std::result::Result<Vec<GroupMap>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let maps = Vec::<GroupMap>::deserialize(input)?;
    let refuse = |text| Err(serde::de::Error::custom(text));
    if maps.len() > MAX_GROUP_MAPS {
        return refuse("at most 64 OIDC group mappings");
    }
    for map in &maps {
        if map.claim.is_empty() || map.claim.len() > 255 {
            return refuse("an OIDC group mapping needs a claim value of at most 255 bytes");
        }
        // The power over accounts never comes from a sign-in provider.
        if map.group == "admin" {
            return refuse("an OIDC group mapping cannot give the group admin");
        }
        let built_in = Role::parse(&map.group).is_some();
        if !built_in && crate::groups::refuse_name(&map.group).is_some() {
            return refuse("an OIDC group mapping names a group that cannot exist");
        }
    }
    Ok(maps)
}

fn default_scope() -> String {
    "openid".into()
}

fn read_scope<'de, D: serde::Deserializer<'de>>(input: D) -> std::result::Result<String, D::Error> {
    let scope = String::deserialize(input)?;
    let valid = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
    };
    if !scope.split(' ').any(|word| word == "openid") || !scope.split(' ').all(valid) {
        return Err(serde::de::Error::custom(
            "OIDC scope requires openid and space-separated values",
        ));
    }
    Ok(scope)
}

pub struct Flow {
    peer: IpAddr,
    args: HashMap<String, String>,
    until: Instant,
    /// The same deadline as a wall-clock time, as the file of a cluster holds
    /// it. It is made once, at the start of the flow, and a reload or a
    /// rewrite never moves it later.
    wall: u64,
    browser: [u8; 32],
    nonce: String,
    verifier: String,
}

#[derive(Default)]
struct Cache {
    attempted: Option<Instant>,
    keys: Vec<Value>,
}

type Table = crate::cluster::Shared<HashMap<String, Flow>>;

pub struct Provider {
    cfg: Settings,
    tls: SslConnector,
    pending: Mutex<HashMap<String, Flow>>,
    /// With more than one admin process the flows are a file that all of
    /// them use, so the callback may reach another process than the start.
    /// The file holds no secret: the nonce and the verifier are made from the
    /// state again with a key that only the cluster directory has.
    shared: Option<(Arc<crate::cluster::Cluster>, Table)>,
    cache: Mutex<Cache>,
}

/// A flow as the file of a cluster holds it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowRow {
    state: String,
    peer: IpAddr,
    browser: String,
    until: u64,
}

fn decode_flows(bytes: &[u8]) -> Result<HashMap<String, Flow>> {
    let rows: Vec<FlowRow> = serde_json::from_slice(bytes)?;
    let mut flows = HashMap::new();
    for row in rows.into_iter().take(MAX_FLOWS) {
        let browser = crate::unhex(&row.browser).and_then(|b| <[u8; 32]>::try_from(b).ok());
        // A deadline of a clock that runs ahead is cut to what this host
        // allows. The minimum is kept, so no reload extends a flow.
        let wall = row.until.min(now() + TTL);
        let left = wall.saturating_sub(now());
        flows.insert(
            row.state,
            Flow {
                peer: row.peer,
                args: HashMap::new(),
                until: Instant::now() + Duration::from_secs(left),
                wall,
                browser: browser.ok_or("a table of flows is not valid")?,
                nonce: String::new(),
                verifier: String::new(),
            },
        );
    }
    Ok(flows)
}

fn encode_flows(flows: &HashMap<String, Flow>) -> Result<Vec<u8>> {
    let rows: Vec<FlowRow> = flows
        .iter()
        .map(|(state, flow)| FlowRow {
            state: state.clone(),
            peer: flow.peer,
            browser: hex(&flow.browser),
            until: flow.wall,
        })
        .collect();
    Ok(serde_json::to_vec(&rows)?)
}

fn endpoint(value: &str) -> Result<http::Uri> {
    let uri: http::Uri = value.parse()?;
    let authority = uri.authority().ok_or(REFUSED)?;
    address(&format!("https://{authority}"))?;
    if uri.scheme_str() != Some("https")
        || value.contains(['?', '#', '\\', '@'])
        || !value.is_ascii()
    {
        return Err(REFUSED.into());
    }
    Ok(uri)
}

fn url64(bytes: &[u8]) -> String {
    encode_block(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}
fn decode(text: &str) -> Result<Vec<u8>> {
    if text.is_empty()
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(REFUSED.into());
    }
    let mut padded = text.replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=')
    }
    let bytes = decode_block(&padded)?;
    if url64(&bytes) != text {
        return Err(REFUSED.into());
    }
    Ok(bytes)
}
fn encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b))
        } else {
            out.push_str(&format!("%{b:02X}"))
        }
    }
    out
}

impl Provider {
    /// The values of the claim that give a group.
    pub(crate) fn maps(&self) -> &[GroupMap] {
        &self.cfg.groups
    }

    pub fn open(cfg: Settings) -> Result<Self> {
        for url in [&cfg.issuer, &cfg.authorize, &cfg.token, &cfg.jwks] {
            endpoint(url)?;
        }
        if endpoint(&cfg.redirect)?.path() != "/oidc/callback"
            || cfg.client_id.trim().is_empty()
            || cfg.claim.trim().is_empty()
        {
            return Err("invalid OIDC settings".into());
        }
        let mut tls = SslConnector::builder(SslMethod::tls())?;
        let mut store = X509StoreBuilder::new()?;
        for cert in X509::stack_from_pem(&fs::read(&cfg.ca)?)? {
            store.add_cert(cert)?
        }
        tls.set_cert_store(store.build());
        let provider = Self {
            cfg,
            tls: tls.build(),
            pending: Mutex::default(),
            shared: None,
            cache: Mutex::default(),
        };
        provider.secret()?;
        Ok(provider)
    }

    /// Keeps the flows in the directory of a cluster.
    pub fn share(&mut self, cluster: Arc<crate::cluster::Cluster>) {
        let table = crate::cluster::Shared::open(
            cluster.dir(),
            "oidc",
            4 << 20,
            decode_flows,
            encode_flows,
        );
        self.shared = Some((cluster, table));
    }

    /// Reads and changes the flows that wait. `change` says whether a file
    /// has to be written.
    fn flows<R>(&self, change: impl FnOnce(&mut HashMap<String, Flow>) -> (R, bool)) -> Result<R> {
        match &self.shared {
            Some((_, table)) => table.change(change),
            None => {
                let mut pending = self.pending.lock().map_err(|_| REFUSED)?;
                Ok(change(&mut pending).0)
            }
        }
    }

    /// The nonce and the verifier of a flow.
    fn secrets(&self, state: &str) -> Result<(String, String)> {
        match &self.shared {
            Some((cluster, _)) => Ok((
                cluster.derive("oidc-nonce", state)?,
                cluster.derive("oidc-verifier", state)?,
            )),
            None => Ok((random_hex(32)?, random_hex(32)?)),
        }
    }

    fn secret(&self) -> Result<String> {
        let value = fs::read_to_string(&self.cfg.secret).map_err(|_| "cannot read OIDC secret")?;
        let value = value.trim();
        if value.is_empty() || value.len() > 4096 {
            return Err("invalid OIDC secret file".into());
        }
        Ok(encode(value))
    }

    pub fn begin(&self, peer: IpAddr) -> Result<(String, String)> {
        let time = Instant::now();
        let (state, browser) = (random_hex(32)?, random_hex(32)?);
        let (nonce, verifier) = self.secrets(&state)?;
        let challenge = url64(&sha256(verifier.as_bytes()));
        let c = &self.cfg;
        let url = format!(
            "{}?response_type=code&scope={}&client_id={}&redirect_uri={}&state={state}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256",
            c.authorize,
            encode(&c.scope),
            encode(&c.client_id),
            encode(&c.redirect)
        );
        let flow = Flow {
            peer,
            args: HashMap::new(),
            until: time + Duration::from_secs(TTL),
            wall: now() + TTL,
            browser: sha256(browser.as_bytes()),
            nonce,
            verifier,
        };
        let held = state.clone();
        let admitted = self.flows(|pending| {
            if !admit(pending, peer, time) {
                return (false, true);
            }
            pending.insert(held, flow);
            (true, true)
        })?;
        if !admitted {
            return Err(REFUSED.into());
        }
        Ok((
            url,
            format!("{FLOW}={browser}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={TTL}"),
        ))
    }

    pub fn consume(&self, query: &str, cookies: &str) -> Result<Flow> {
        let mut args = HashMap::new();
        for (k, v) in arkgate_engine::normalize::query(query)? {
            if args.insert(k, v).is_some() {
                return Err(REFUSED.into());
            }
        }
        let state = args.get("state").ok_or(REFUSED)?;
        let browser = cookies
            .split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| *k == FLOW)
            .ok_or(REFUSED)?
            .1;
        let mut flow = self
            .flows(|pending| {
                let Some(f) = pending.get(state) else {
                    return (None, false);
                };
                if Instant::now() >= f.until
                    || !openssl::memcmp::eq(&f.browser, &sha256(browser.as_bytes()))
                {
                    return (None, false);
                }
                (pending.remove(state), true)
            })?
            .ok_or(REFUSED)?;
        if self.shared.is_some() {
            (flow.nonce, flow.verifier) = self.secrets(state)?;
        }
        flow.args = args;
        Ok(flow)
    }

    pub fn finish(&self, flow: Flow) -> std::result::Result<Identity, &'static str> {
        let args = flow.args;
        let code = args
            .get("code")
            .filter(|s| !s.is_empty())
            .ok_or("provider returned no authorization code")?;
        if args.contains_key("error") || args.get("iss").is_some_and(|v| v != &self.cfg.issuer) {
            return Err("provider refused authorization or returned another issuer");
        }
        let body = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
            encode(code),
            encode(&self.cfg.redirect),
            flow.verifier
        );
        let response = self
            .exchange(&self.cfg.token, Some(&body))
            .map_err(|_| "token exchange failed, check endpoint, TLS and client credentials")?;
        self.verify(
            response["id_token"].as_str().ok_or("missing ID token")?,
            &flow.nonce,
        )
    }

    // Serialize refreshes. A missing kid cannot force another fetch within the minute.
    fn key(&self, kid: &str) -> Result<Value> {
        let mut cache = self.cache.lock().map_err(|_| REFUSED)?;
        cache.refresh(Instant::now(), || self.exchange(&self.cfg.jwks, None))?;
        let mut keys = cache.keys.iter().filter(|k| k["kid"] == kid);
        let key = keys.next().ok_or(REFUSED)?;
        if keys.next().is_some()
            || key["kty"] != "RSA"
            || key.get("alg").is_some_and(|v| v != "RS256")
            || key.get("use").is_some_and(|v| v != "sig")
            || key
                .get("key_ops")
                .is_some_and(|v| v != &serde_json::json!(["verify"]))
        {
            return Err(REFUSED.into());
        }
        Ok(key.clone())
    }

    fn signed_claims(&self, jwt: &str) -> Result<Value> {
        let (signed, sig) = jwt.rsplit_once('.').ok_or(REFUSED)?;
        let (header, payload) = signed.split_once('.').ok_or(REFUSED)?;
        let h: Value = serde_json::from_slice(&decode(header)?)?;
        if h["alg"] != "RS256" || h.get("crit").is_some() || h.get("b64").is_some() {
            return Err(REFUSED.into());
        }
        let key = self.key(h["kid"].as_str().filter(|v| !v.is_empty()).ok_or(REFUSED)?)?;
        let number = |field: &str| -> Result<BigNum> {
            Ok(BigNum::from_slice(&decode(
                key[field].as_str().ok_or(REFUSED)?,
            )?)?)
        };
        let public = PKey::from_rsa(Rsa::from_public_components(number("n")?, number("e")?)?)?;
        if !(2048..=8192).contains(&public.bits()) {
            return Err(REFUSED.into());
        }
        let mut verifier = Verifier::new(MessageDigest::sha256(), &public)?;
        if !verifier.verify_oneshot(&decode(sig)?, signed.as_bytes())? {
            return Err(REFUSED.into());
        }
        Ok(serde_json::from_slice(&decode(payload)?)?)
    }

    fn verify(&self, jwt: &str, nonce: &str) -> std::result::Result<Identity, &'static str> {
        let claims = self
            .signed_claims(jwt)
            .map_err(|_| "ID token verification failed, check signing keys, RS256 and signature")?;
        let sub = claims["sub"].as_str().ok_or("missing subject")?;
        let time = now();
        let c = &self.cfg;
        if sub.is_empty() || sub.len() > 255 || !sub.is_ascii() {
            return Err("invalid subject");
        }
        if claims["iss"] != c.issuer {
            return Err("unexpected issuer");
        }
        if !(claims["aud"] == c.client_id || claims["aud"] == serde_json::json!([c.client_id]))
            || claims.get("azp").is_some_and(|v| v != &c.client_id)
        {
            return Err("wrong audience or authorized party");
        }
        if claims["exp"].as_u64().is_none_or(|t| t <= time)
            || claims["iat"]
                .as_u64()
                .is_none_or(|t| t > time + 30 || t < time.saturating_sub(TTL))
            || claims
                .get("nbf")
                .is_some_and(|v| v.as_u64().is_none_or(|t| t > time))
        {
            return Err("ID token expired or invalid token times");
        }
        if !same(claims["nonce"].as_str().unwrap_or_default(), nonce) {
            return Err("nonce mismatch");
        }
        let claim = &claims[&c.claim];
        let found = |name: &str| {
            let listed = claim.as_array();
            !name.is_empty()
                && (claim == name || listed.is_some_and(|vs| vs.iter().any(|v| v == name)))
        };
        let mut roles: Vec<_> = [
            (Role::Viewer, c.viewer.as_deref().unwrap_or("viewer")),
            (Role::Editor, c.editor.as_deref().unwrap_or("editor")),
            (Role::Approver, c.approver.as_deref().unwrap_or("approver")),
        ]
        .into_iter()
        .filter_map(|(role, name)| found(name).then_some(role))
        .collect();
        let mut groups = Vec::new();
        for map in c.groups.iter().filter(|map| found(&map.claim)) {
            // A mapping to a built-in group is the role of that name.
            match Role::parse(&map.group) {
                Some(role) if !roles.contains(&role) => roles.push(role),
                Some(_) => {}
                None if !groups.contains(&map.group) => groups.push(map.group.clone()),
                None => {}
            }
        }
        if roles.is_empty() && groups.is_empty() {
            return Err("role claim missing or no configured role or group matched");
        }
        let pair = serde_json::to_vec(&(&c.issuer, sub)).map_err(|_| "invalid identity")?;
        let label = claims["email"]
            .as_str()
            .or_else(|| claims["preferred_username"].as_str())
            .unwrap_or_default();
        let clean = |s: &str| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect::<String>()
        };
        let subject = clean(sub);
        Ok((
            format!("oidc:{}", hex(&sha256(&pair))),
            roles,
            groups,
            subject,
            clean(label),
        ))
    }

    // HTTP/1.1 with bounded replies. No redirects or ambient credentials.
    fn exchange(&self, url: &str, body: Option<&str>) -> Result<Value> {
        self.exchange_within(url, body, TIMEOUT)
    }

    fn exchange_within(&self, url: &str, body: Option<&str>, total: Duration) -> Result<Value> {
        // The clock starts before the connection is made. No part of the
        // request has time of its own.
        let deadline = Deadline::new(total);
        self.ask(url, body, &deadline)
            .map_err(|error| if deadline.late() { LATE.into() } else { error })
    }

    fn ask(&self, url: &str, body: Option<&str>, deadline: &Deadline) -> Result<Value> {
        let uri = endpoint(url)?;
        let authority = uri.authority().ok_or(REFUSED)?;
        let (host, port) = address(&format!("https://{authority}"))?;
        let found: Vec<_> = (host.as_str(), port).to_socket_addrs()?.take(3).collect();
        let socket = deadline.connect_any(&found, CONNECT).map_err(|_| REFUSED)?;
        let mut stream = self.tls.connect(&host, socket).map_err(|_| REFUSED)?;
        let method = if body.is_some() { "POST" } else { "GET" };
        let mut request = format!(
            "{method} {} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\nConnection: close\r\n",
            uri.path()
        );
        if let Some(data) = body {
            let credentials = format!("{}:{}", encode(&self.cfg.client_id), self.secret()?);
            request += &format!(
                "Authorization: Basic {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                encode_block(credentials.as_bytes()),
                data.len()
            );
        }
        stream.write_all(format!("{request}\r\n{}", body.unwrap_or_default()).as_bytes())?;
        super::provider_http::receive(&mut stream)
    }
}

/// One request to the provider: the connection, the TLS handshake, the
/// request and the whole reply together.
const TIMEOUT: Duration = Duration::from_secs(5);
/// The longest that one address gets to accept the connection. Each one
/// gets a share of the time that is left, see `Deadline::connect_any`.
const CONNECT: Duration = Duration::from_millis(2500);
const LATE: &str = "the OpenID provider answers too slowly";

/// Sign-ins that are under way at the same time, and those of one address.
const MAX_FLOWS: usize = 4096;
const MAX_FLOWS_PER_PEER: usize = 16;

/// Whoever has one IPv6 address has the /64 around it.
fn network(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(address) => {
            let mut parts = address.segments();
            parts[4..].fill(0);
            IpAddr::V6(parts.into())
        }
        other => other,
    }
}

/// Makes room for one more sign-in, or says that this address has too many.
/// A full table drops the sign-in that ends soonest, so that many addresses
/// together cannot keep everybody else from starting one.
fn admit(pending: &mut HashMap<String, Flow>, peer: IpAddr, time: Instant) -> bool {
    pending.retain(|_, f| time < f.until);
    // An IPv6 /64 is one address, as for wrong passwords.
    let from = network(peer);
    let same = |f: &&Flow| network(f.peer) == from;
    if pending.values().filter(same).count() >= MAX_FLOWS_PER_PEER {
        return false;
    }
    if pending.len() >= MAX_FLOWS
        && let Some(oldest) = pending
            .iter()
            .min_by_key(|(_, f)| f.until)
            .map(|(k, _)| k.clone())
    {
        pending.remove(&oldest);
    }
    true
}

/// Checks one ID token against a key set without a provider to ask.
#[cfg(any(fuzzing, test))]
pub fn check_token(
    cfg: Settings,
    keys: Vec<Value>,
    jwt: &str,
    nonce: &str,
) -> std::result::Result<Identity, &'static str> {
    let provider = Provider {
        cfg,
        tls: SslConnector::builder(SslMethod::tls()).unwrap().build(),
        pending: Mutex::default(),
        shared: None,
        cache: Mutex::new(Cache {
            attempted: Some(Instant::now()),
            keys,
        }),
    };
    provider.verify(jwt, nonce)
}

impl Cache {
    fn refresh(&mut self, time: Instant, fetch: impl FnOnce() -> Result<Value>) -> Result<()> {
        if self
            .attempted
            .is_none_or(|at| time.duration_since(at).as_secs() >= 60)
        {
            self.attempted = Some(time);
            self.keys.clear();
            self.keys = fetch()?["keys"].as_array().ok_or(REFUSED)?.clone();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slow::{self, Slow};
    use openssl::{hash::MessageDigest, pkey::PKey, rsa::Rsa, sign::Signer};
    use serde_json::json;

    #[test]
    fn values_of_the_claim_give_groups_and_built_in_roles() {
        let url = |bytes: &[u8]| {
            encode_block(bytes)
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_")
        };
        let rsa = Rsa::generate(2048).unwrap();
        let key =
            json!({"kty":"RSA","kid":"k","n":url(&rsa.n().to_vec()),"e":url(&rsa.e().to_vec())});
        let private = PKey::from_rsa(rsa).unwrap();
        let settings: Settings = serde_json::from_value(json!({
            "issuer":"i","authorize":"","token":"","jwks":"","client-id":"c","secret":"","ca":"","redirect":"","claim":"g",
            "groups":[{"claim":"sec-oncall","group":"oncall"},{"claim":"sec-leads","group":"approver"},{"claim":"sec-oncall-2","group":"oncall"}],
        }))
        .unwrap();
        let check = |held: Value| {
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let claims = json!({"iss":"i","aud":"c","sub":"s","nonce":"n","g":held,"iat":time,"exp":time + 600});
            let text = format!(
                "{}.{}",
                url(br#"{"alg":"RS256","kid":"k"}"#),
                url(claims.to_string().as_bytes())
            );
            let mut signer = Signer::new(MessageDigest::sha256(), &private).unwrap();
            let signature = url(&signer.sign_oneshot_to_vec(text.as_bytes()).unwrap());
            let token = format!("{text}.{signature}");
            check_token(settings.clone(), vec![key.clone()], &token, "n")
                .map(|(_, roles, groups, _, _)| (roles, groups))
        };
        let oncall = vec!["oncall".to_string()];
        assert_eq!(
            check(json!(["editor", "sec-oncall", "sec-oncall-2"])),
            Ok((vec![Role::Editor], oncall.clone()))
        );
        assert_eq!(check(json!("sec-oncall")), Ok((vec![], oncall)));
        assert_eq!(
            check(json!(["sec-leads", "approver"])),
            Ok((vec![Role::Approver], vec![]))
        );
        assert!(check(json!(["oncall", "admin", "sec-admins"])).is_err());
    }
    /// A host whose clock runs ahead cannot extend a flow, and a rewrite by
    /// another host does not move the deadline.
    #[test]
    fn a_stored_deadline_is_cut_and_never_extended_by_a_reload() {
        let row = |until: u64| {
            json!([{"state": "s", "peer": "10.0.0.1", "browser": "00".repeat(32), "until": until}])
                .to_string()
        };
        let ahead = decode_flows(row(now() + 100_000).as_bytes()).unwrap();
        assert!(ahead["s"].wall <= now() + TTL);
        let honest = decode_flows(row(now() + 100).as_bytes()).unwrap();
        let wall = honest["s"].wall;
        assert_eq!(wall, now() + 100);
        // Written again by a process that read it, it says the same.
        let again: Value = serde_json::from_slice(&encode_flows(&honest).unwrap()).unwrap();
        assert_eq!(again[0]["until"], wall);
        let twice = decode_flows(&encode_flows(&honest).unwrap()).unwrap();
        assert_eq!(twice["s"].wall, wall);
    }

    /// Many addresses that start sign-ins and never finish them do not keep
    /// another address from starting one.
    #[test]
    fn a_full_table_of_sign_ins_drops_the_oldest() {
        let start = Instant::now();
        let flow = |peer: IpAddr, until: Instant| Flow {
            peer,
            args: HashMap::new(),
            until,
            wall: 0,
            browser: [0; 32],
            nonce: String::new(),
            verifier: String::new(),
        };
        let mut pending = HashMap::new();
        for n in 0..MAX_FLOWS as u32 {
            let peer = IpAddr::V4((0x0a00_0000 + n / 16).into());
            assert!(admit(&mut pending, peer, start), "{n}");
            let until = start + std::time::Duration::from_secs(60 + u64::from(n));
            pending.insert(n.to_string(), flow(peer, until));
        }
        // That address has its share.
        assert!(!admit(&mut pending, "10.0.0.0".parse().unwrap(), start));
        assert_eq!(pending.len(), MAX_FLOWS);
        // Another one gets in, at the cost of the sign-in that ends soonest.
        assert!(admit(&mut pending, "192.0.2.1".parse().unwrap(), start));
        assert_eq!(pending.len(), MAX_FLOWS - 1);
        assert!(!pending.contains_key("0") && pending.contains_key("1"));
        // Another address of the same IPv6 /64 is the same address here.
        let mut six = HashMap::new();
        for n in 0..MAX_FLOWS_PER_PEER as u16 {
            let peer: IpAddr = format!("2001:db8:1:2::{n:x}").parse().unwrap();
            assert!(admit(&mut six, peer, start));
            six.insert(
                n.to_string(),
                flow(peer, start + std::time::Duration::from_secs(60)),
            );
        }
        assert!(!admit(
            &mut six,
            "2001:db8:1:2:ffff::1".parse().unwrap(),
            start
        ));
        assert!(admit(&mut six, "2001:db8:1:3::1".parse().unwrap(), start));
        // Those whose time is over go by themselves.
        let later = start + std::time::Duration::from_secs(60 + 100);
        assert!(admit(&mut pending, "10.0.0.0".parse().unwrap(), later));
        assert_eq!(pending.len(), MAX_FLOWS - 101);
    }

    #[test]
    fn rotation_and_outages_share_the_refresh_limit() {
        let time = Instant::now();
        let mut cache = Cache::default();
        for (secs, id) in [(0, "one"), (60, "two")] {
            let at = time + Duration::from_secs(secs);
            cache
                .refresh(at, || Ok(serde_json::json!({"keys":[{"kid":id}]})))
                .unwrap();
            cache
                .refresh(at + Duration::from_secs(59), || panic!("too soon"))
                .unwrap();
            assert_eq!(cache.keys[0]["kid"], id);
        }
        let later = time + Duration::from_secs(120);
        assert!(cache.refresh(later, || Err(REFUSED.into())).is_err());
        cache.refresh(later, || panic!("too soon")).unwrap();
        assert!(cache.keys.is_empty());
    }

    /// A provider on loopback and what its answer is.
    fn provider(dir: &std::path::Path, slow: Slow) -> (Provider, slow::Peer, String) {
        let body = json!({"keys": [], "pad": "a".repeat(800)}).to_string();
        let head = format!(
            "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\n\r\n",
            slow::padding(),
            body.len()
        );
        let tls = Some(slow::acceptor(dir));
        let peer = slow::peer(tls, slow, &head, body.as_bytes());
        fs::write(dir.join("secret"), "secret\n").unwrap();
        let at = format!("https://localhost:{}", peer.port);
        let settings: Settings = serde_json::from_value(json!({
            "issuer": at, "authorize": format!("{at}/authorize"), "token": format!("{at}/token"),
            "jwks": format!("{at}/jwks"), "client-id": "c", "secret": dir.join("secret"),
            "ca": dir.join("ca.pem"), "redirect": "https://admin.example/oidc/callback", "claim": "g",
        }))
        .unwrap();
        (Provider::open(settings).unwrap(), peer, body)
    }

    #[test]
    fn a_provider_that_is_not_slow_is_read_with_and_without_a_body() {
        for form in [None, Some("grant_type=authorization_code")] {
            let dir = tempfile::tempdir().unwrap();
            let (provider, _peer, body) = provider(dir.path(), Slow::Never);
            let url = &provider.cfg.token;
            let answer = provider.exchange(url, form).unwrap();
            assert_eq!(answer, serde_json::from_str::<Value>(&body).unwrap());
        }
    }

    /// A request ends at its deadline wherever the provider turns slow.
    fn held(slow: Slow) {
        let dir = tempfile::tempdir().unwrap();
        let (provider, peer, _) = provider(dir.path(), slow);
        let start = Instant::now();
        let result = provider.exchange_within(&provider.cfg.jwks, None, slow::TOTAL);
        peer.held(start.elapsed());
        assert_eq!(result.unwrap_err().to_string(), LATE);
    }

    #[test]
    fn a_silent_provider_ends_at_the_deadline() {
        held(Slow::Silent);
    }

    #[test]
    fn a_slow_handshake_ends_at_the_deadline() {
        held(Slow::Handshake);
    }

    #[test]
    fn a_slow_head_ends_at_the_deadline() {
        held(Slow::Head);
    }

    #[test]
    fn a_slow_body_ends_at_the_deadline() {
        held(Slow::Body);
    }
}
