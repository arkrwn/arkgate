#![no_main]

// The JWT check of a route. The first byte decides whether the input is the
// whole header value, or the claims of a token that the target signs itself.
// Without the signature no input would ever reach the checks behind it.

use arkgate_proxy::auth::{Issuer, Keys, Signing};
use libfuzzer_sys::fuzz_target;
use openssl::{
    base64::encode_block,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
};
use serde_json::{Value, json};
use std::{
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

fn url(bytes: &[u8]) -> String {
    encode_block(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn sign(key: &PKey<Private>, text: &str) -> String {
    let mut signer = Signer::new(MessageDigest::sha256(), key).expect("a signer");
    url(&signer
        .sign_oneshot_to_vec(text.as_bytes())
        .expect("a signature"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock")
        .as_secs()
}

/// An object in the input changes claims that would be accepted. Anything else
/// is used as it is.
fn claims(input: &[u8]) -> Vec<u8> {
    let Ok(Value::Object(changes)) = serde_json::from_slice(input) else {
        return input.to_vec();
    };
    let mut claims = json!({"iss": "i", "aud": "a", "exp": now() + 600});
    claims.as_object_mut().expect("an object").extend(changes);
    claims.to_string().into_bytes()
}

fn setup() -> &'static (Keys, PKey<Private>) {
    static SETUP: OnceLock<(Keys, PKey<Private>)> = OnceLock::new();
    SETUP.get_or_init(|| {
        let rsa = Rsa::generate(2048).expect("a test key");
        let (n, e) = (url(&rsa.n().to_vec()), url(&rsa.e().to_vec()));
        let path = std::env::temp_dir().join(format!("arkgate-fuzz-jwks-{}", std::process::id()));
        let set = json!({"keys": [{"kty": "RSA", "kid": "k", "n": n, "e": e}]});
        std::fs::write(&path, set.to_string()).expect("the key set");
        let issuer = Issuer {
            route: "r".into(),
            issuer: "i".into(),
            audience: "a".into(),
            jwks: path,
            max_age: u32::MAX,
            algorithm: Signing::RS256,
        };
        let keys = Keys::load(&[issuer]).expect("the key set");
        (keys, PKey::from_rsa(rsa).expect("a test key"))
    })
}

/// A second opinion on the claims, written without the JWT library.
fn acceptable(claims: &[u8]) -> bool {
    let Ok(claims) = serde_json::from_slice::<Value>(claims) else {
        return false;
    };
    let names = |value: &Value, name: &str| {
        value == name
            || value
                .as_array()
                .is_some_and(|all| all.iter().any(|v| v == name))
    };
    let now = now();
    // One second for the time between the two checks.
    names(&claims["iss"], "i")
        && names(&claims["aud"], "a")
        && claims["exp"]
            .as_f64()
            .is_some_and(|t| t + 1.0 >= now as f64)
        && (claims["nbf"].is_null()
            || claims["nbf"]
                .as_f64()
                .is_some_and(|t| t <= now as f64 + 1.0))
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    let (keys, key) = setup();
    let signed = mode % 2 == 1;
    let claims = claims(rest);
    let value = if signed {
        let text = format!("{}.{}", url(br#"{"alg":"RS256","kid":"k"}"#), url(&claims));
        format!("Bearer {text}.{}", sign(key, &text)).into_bytes()
    } else {
        rest.to_vec()
    };
    let Ok(value) = http::HeaderValue::from_bytes(&value) else {
        return;
    };
    let mut headers = http::HeaderMap::new();
    headers.insert("authorization", value);
    if keys.verify("r", &headers).is_ok() {
        assert!(signed, "a token without our signature was accepted");
        assert!(
            acceptable(&claims),
            "a token with wrong claims was accepted"
        );
    }
});
