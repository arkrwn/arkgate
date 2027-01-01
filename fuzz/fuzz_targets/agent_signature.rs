#![no_main]

// The signature of an agent. The first byte of the input chooses
// one of two ways.
//
// In the first the input writes the three headers itself, and may name the
// key of the policy. It has no private key, so nothing that it writes is
// the agent: a verdict of `verified` would be a forgery. Nothing panics,
// and a record stays within its bound.
//
// In the second the target signs, with the private key, over components
// and times that the input chooses, and builds the text that is signed by
// itself and not with the code of the proxy. The proxy has to say
// `verified` for exactly the signatures that are good now, cover the host
// and were not changed by one bit, and `invalid` for every other.

use std::sync::OnceLock;

use arkgate_engine::agents::{Agent, AgentKey, Agents, encode_url, thumbprint};
use arkgate_proxy::agent::judge;
use libfuzzer_sys::fuzz_target;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use pingora_http::RequestHeader;

const NOW: u64 = 1_800_000_000;
const HOST: &str = "Shop.Example:443";
/// The longest record, see the test of the bound in the proxy.
const MAX_RECORD: usize = 300;

/// Every component that the target signs over, with its value for the one
/// request of this target.
const PARTS: [(&str, &str); 8] = [
    ("\"@authority\"", "shop.example"),
    ("\"@method\"", "GET"),
    ("\"@path\"", "/items"),
    ("\"@query\"", "?page=2"),
    ("\"@scheme\"", "https"),
    ("\"@target-uri\"", "https://shop.example/items?page=2"),
    ("\"accept\"", "text/html"),
    ("\"signature-agent\"", "\"https://crawler.example\""),
];
/// The two of them that name the host.
const HOSTED: u8 = 0b0010_0001;

fn key() -> &'static (PKey<Private>, AgentKey) {
    static KEY: OnceLock<(PKey<Private>, AgentKey)> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = PKey::generate_ed25519().unwrap();
        let x = encode_url(&key.raw_public_key().unwrap());
        let id = thumbprint(&x);
        (key, AgentKey { id, x })
    })
}

fn block() -> Agents {
    Agents {
        agents: vec![Agent {
            name: "crawler".into(),
            keys: vec![key().1.clone()],
            claims: vec!["examplecrawler/".into()],
            refuse: None,
            scored: true,
        }],
        impostor: None,
        https: true,
        skew_secs: 60,
        max_age_secs: 3_600,
        forward: None,
    }
}

fuzz_target!(|data: &[u8]| {
    let block = block();
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    let mut request = RequestHeader::build("GET", b"/items?page=2", None).unwrap();
    request.append_header("accept", "text/html").unwrap();
    let home = "\"https://crawler.example\"";
    request.append_header("signature-agent", home).unwrap();
    if mode & 1 == 0 {
        let text = String::from_utf8_lossy(rest);
        let mut lines = text.splitn(3, '\n');
        for name in ["signature-input", "signature", "user-agent"] {
            let value = lines.next().unwrap_or_default();
            let _ = request.append_header(name, value.replace("KEYID", &key().1.id));
        }
        if let Some(record) = judge(&block, &request, HOST, NOW) {
            assert!(
                !record.verified() && record.verdict != "refused",
                "{record:?}"
            );
            assert!(serde_json::to_string(&record).unwrap().len() <= MAX_RECORD);
        }
        return;
    }
    let mut bytes = rest.iter().copied().chain(std::iter::repeat(0));
    let mut next = || bytes.next().unwrap_or(0);
    let chosen = next();
    let picked: Vec<(&str, &str)> = PARTS
        .iter()
        .enumerate()
        .filter(|(at, _)| (chosen >> at) & 1 == 1)
        .map(|(_, part)| *part)
        .collect();
    // From 200 seconds before now to 55 after it, for up to 3999 seconds.
    let created = NOW - 200 + u64::from(next());
    let life = u64::from(u16::from_le_bytes([next(), next()]) % 4_000);
    let expires = created + life;
    let names: Vec<&str> = picked.iter().map(|(name, _)| *name).collect();
    let said = format!(
        "({});created={created};expires={expires};keyid=\"{}\";tag=\"web-bot-auth\"",
        names.join(" "),
        key().1.id
    );
    let mut base = String::new();
    for (name, value) in &picked {
        base.push_str(&format!("{name}: {value}\n"));
    }
    base.push_str(&format!("\"@signature-params\": {said}"));
    let mut signer = Signer::new_without_digest(&key().0).unwrap();
    let mut signature = signer.sign_oneshot_to_vec(base.as_bytes()).unwrap();
    // One bit of the signature is changed when the input asks for it.
    let change = next();
    if change & 0x80 != 0 {
        signature[usize::from(change & 0x3f)] ^= 1;
    }
    let signature = openssl::base64::encode_block(&signature);
    let input = format!("sig1={said}");
    request.append_header("signature-input", input).unwrap();
    let sent = format!("sig1=:{signature}:");
    request.append_header("signature", sent).unwrap();
    let record = judge(&block, &request, HOST, NOW).expect("a signature that is meant for this");
    let timed = life > 0 && life <= 3_600 && created <= NOW + 60 && expires + 60 >= NOW;
    let good = chosen & HOSTED != 0 && timed && change & 0x80 == 0;
    assert_eq!(record.verified(), good, "{record:?} {said}");
    if !good {
        assert_eq!(record.verdict, "invalid", "{said}");
    }
    assert!(serde_json::to_string(&record).unwrap().len() <= MAX_RECORD);
});
