#![no_main]

// The check of an ID token in the admin role. The first byte decides what the
// input is: a whole token, the key of the provider, or the claims of a token
// that the target signs itself.

use arkgate_admin::oidc::{Settings, check_token};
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
    let mut claims = json!({
        "iss": "i", "aud": "c", "sub": "s", "nonce": "n", "r": "viewer",
        "iat": now(), "exp": now() + 600,
    });
    claims.as_object_mut().expect("an object").extend(changes);
    claims.to_string().into_bytes()
}

fn setup() -> &'static (Settings, Value, PKey<Private>) {
    static SETUP: OnceLock<(Settings, Value, PKey<Private>)> = OnceLock::new();
    SETUP.get_or_init(|| {
        let settings = serde_json::from_value(json!({
            "issuer": "i", "authorize": "", "token": "", "jwks": "", "client-id": "c",
            "secret": "", "ca": "", "redirect": "", "claim": "r",
        }));
        let rsa = Rsa::generate(2048).expect("a test key");
        let (n, e) = (url(&rsa.n().to_vec()), url(&rsa.e().to_vec()));
        let key = json!({"kty": "RSA", "kid": "k", "n": n, "e": e});
        let private = PKey::from_rsa(rsa).expect("a test key");
        (settings.expect("the settings"), key, private)
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    let (settings, key, private) = setup();
    let check = |keys: Vec<Value>, jwt: &str| check_token(settings.clone(), keys, jwt, "n");
    let header = url(br#"{"alg":"RS256","kid":"k"}"#);
    match mode % 3 {
        0 => {
            let Ok(jwt) = std::str::from_utf8(rest) else {
                return;
            };
            let result = check(vec![key.clone()], jwt);
            assert!(
                result.is_err(),
                "a token without our signature was accepted"
            );
        }
        1 => {
            let Ok(other) = serde_json::from_slice::<Value>(rest) else {
                return;
            };
            let _ = check(
                vec![other],
                &format!("{header}.{}.{}", url(b"{}"), url(&[1; 256])),
            );
        }
        _ => {
            let claims = claims(rest);
            let text = format!("{header}.{}", url(&claims));
            let jwt = format!("{text}.{}", sign(private, &text));
            let Ok((account, roles, _, _)) = check(vec![key.clone()], &jwt) else {
                return;
            };
            let claims: Value = serde_json::from_slice(&claims).expect("accepted claims are JSON");
            assert!(account.starts_with("oidc:") && !roles.is_empty());
            assert!(claims["iss"] == "i" && claims["nonce"] == "n");
            assert!(claims["aud"] == "c" || claims["aud"] == json!(["c"]));
        }
    }
});
