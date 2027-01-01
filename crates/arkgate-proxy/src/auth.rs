//! Route authentication. Only the reload thread touches key files after boot.
use crate::snapshot::{Result, now};
use arc_swap::ArcSwap;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub route: String,
    pub issuer: String,
    pub audience: String,
    pub jwks: PathBuf,
    pub max_age: u32,
    pub algorithm: Signing,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Signing {
    RS256,
}

#[derive(Deserialize)]
struct Document {
    keys: Vec<Key>,
}
#[derive(Deserialize)]
struct Key {
    kid: String,
    kty: String,
    alg: Option<String>,
    r#use: Option<String>,
    key_ops: Option<Vec<String>>,
    n: String,
    e: String,
}

struct Cache {
    keys: HashMap<String, DecodingKey>,
    until: Instant,
}

impl Issuer {
    fn read(&self) -> Result<Cache> {
        let file = File::open(&self.jwks)?;
        let age = file.metadata()?.modified()?.elapsed()?;
        let remaining = Duration::from_secs(self.max_age.into())
            .checked_sub(age)
            .ok_or("expired key set")?;
        let until = Instant::now() + remaining;
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        if bytes.len() > 65536 {
            return Err("oversized JWKS".into());
        }
        let doc: Document = serde_json::from_slice(&bytes)?;
        let mut keys = HashMap::new();
        for k in doc.keys {
            if k.kid.is_empty()
                || k.kty != "RSA"
                || k.alg.is_some_and(|a| a != "RS256")
                || k.r#use.is_some_and(|u| u != "sig")
                || k.key_ops.is_some_and(|ops| ops != ["verify"])
            {
                return Err("invalid JWKS signing key".into());
            }
            let key = DecodingKey::from_rsa_components(&k.n, &k.e)?;
            if keys.insert(k.kid, key).is_some() {
                return Err("duplicate kid".into());
            }
        }
        Ok(Cache { keys, until })
    }
}

struct Route {
    issuer: Issuer,
    validation: Validation,
    cache: ArcSwap<Cache>,
}

#[derive(Default)]
pub struct Keys(HashMap<String, Route>);

#[derive(Deserialize)]
struct Claims {
    exp: u64,
    nbf: Option<u64>,
    /// Any JSON value: a `sub` that is no string does not make the token
    /// invalid, it only names nobody.
    #[serde(default)]
    sub: Option<serde_json::Value>,
}

/// The longest subject that is taken from a token, in bytes.
pub const MAX_SUBJECT: usize = 256;

/// The longest issuer that a subject is taken under, in bytes.
pub const MAX_ISSUER: usize = 256;

/// Whom a verified token names: its `sub` claim under its issuer. Two
/// issuers may give the same `sub` to two callers, so the issuer is part of
/// it. It never goes into a log, an audit record, an error or a metric, and
/// `Debug` writes no byte of it.
///
/// The bytes are the length of the issuer as 2 bytes, big endian, the
/// issuer, and the subject, so no two pairs give the same bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Subject(Box<[u8]>);

impl Subject {
    /// A `sub` that is a string of 1 to [`MAX_SUBJECT`] bytes, under an
    /// issuer of at most [`MAX_ISSUER`] bytes, and nothing else. A token
    /// without an issuer has the empty one.
    pub(crate) fn of(issuer: &str, claim: Option<serde_json::Value>) -> Option<Self> {
        let Some(serde_json::Value::String(text)) = claim else {
            return None;
        };
        if text.is_empty() || text.len() > MAX_SUBJECT || issuer.len() > MAX_ISSUER {
            return None;
        }
        let length = u16::try_from(issuer.len()).ok()?.to_be_bytes();
        let mut bytes = Vec::with_capacity(length.len() + issuer.len() + text.len());
        bytes.extend_from_slice(&length);
        bytes.extend_from_slice(issuer.as_bytes());
        bytes.extend_from_slice(text.as_bytes());
        Some(Self(bytes.into_boxed_slice()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Subject(..)")
    }
}

/// What a request that passed [`Keys::verify`] is known by. A route without
/// a `jwt` verifies nothing and has no subject.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verified {
    pub subject: Option<Subject>,
}

#[derive(Debug, PartialEq)]
pub enum Failure {
    Invalid,
    Stale,
}

impl Keys {
    pub fn load(config: &[Issuer]) -> Result<Self> {
        let mut routes = HashMap::new();
        for i in config {
            let mut validation = Validation::new(Algorithm::RS256);
            validation.set_required_spec_claims(&["iss", "aud", "exp"]);
            validation.set_issuer(&[&i.issuer]);
            validation.set_audience(&[&i.audience]);
            validation.leeway = 0;
            validation.validate_nbf = true;
            routes.insert(
                i.route.clone(),
                Route {
                    issuer: i.clone(),
                    validation,
                    cache: ArcSwap::from_pointee(i.read()?),
                },
            );
        }
        Ok(Self(routes))
    }
    pub fn refresh(&self) {
        for route in self.0.values() {
            if let Ok(cache) = route.issuer.read() {
                route.cache.store(Arc::new(cache));
            }
        }
    }
    pub fn verify(
        &self,
        id: &str,
        headers: &http::HeaderMap,
    ) -> std::result::Result<Verified, Failure> {
        use Failure::*;
        let Some(route) = self.0.get(id) else {
            return Ok(Verified::default());
        };
        let mut values = headers.get_all("authorization").iter();
        let (scheme, token) = values
            .next()
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.split_once(' '))
            .ok_or(Invalid)?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") || token.len() > 8192 {
            return Err(Invalid);
        }
        let header = decode_header(token).map_err(|_| Invalid)?;
        if header.alg != Algorithm::RS256 {
            return Err(Invalid);
        }
        let kid = header.kid.ok_or(Invalid)?;
        let cache = route.cache.load();
        if Instant::now() >= cache.until {
            return Err(Stale);
        }
        let key = cache.keys.get(&kid).ok_or(Invalid)?;
        let claims = decode::<Claims>(token, key, &route.validation)
            .map_err(|_| Invalid)?
            .claims;
        let time = now();
        if claims.exp <= time || claims.nbf.is_some_and(|t| t > time) {
            return Err(Invalid);
        }
        // The token was verified against this one issuer, so it is the
        // issuer of the token, whatever form the claim had.
        Ok(Verified {
            subject: Subject::of(&route.issuer.issuer, claims.sub),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{base64::encode_block, hash::MessageDigest, pkey::PKey, rsa::Rsa, sign::Signer};
    use serde_json::json;
    use std::fs;

    fn url(bytes: &[u8]) -> String {
        encode_block(bytes)
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_")
    }

    #[test]
    fn signed_tokens_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let jwks = dir.path().join("keys.json");
        let rsa = Rsa::generate(2048).unwrap();
        let doc = json!({"keys":[{"kty":"RSA","kid":"one","n":url(&rsa.n().to_vec()),"e":url(&rsa.e().to_vec())}]});
        fs::write(&jwks, doc.to_string()).unwrap();
        let issuer = Issuer {
            issuer: "https://id.example".into(),
            audience: "api".into(),
            route: "orders".into(),
            jwks: jwks.clone(),
            algorithm: Signing::RS256,
            max_age: 600,
        };
        let keys = Keys::load(&[issuer]).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let valid = json!({"iss":"https://id.example","aud":"api","exp":now()+600,"nbf":now()-1});
        let sign = |alg: &str, kid: &str, c: &serde_json::Value, corrupt: bool| {
            let data = format!(
                "{}.{}",
                url(json!({"alg":alg,"kid":kid}).to_string().as_bytes()),
                url(c.to_string().as_bytes())
            );
            let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
            signer.update(data.as_bytes()).unwrap();
            let mut sig = signer.sign_to_vec().unwrap();
            if corrupt {
                sig[0] ^= 1;
            }
            let mut h = http::HeaderMap::new();
            h.insert(
                "authorization",
                format!("Bearer {data}.{}", url(&sig)).parse().unwrap(),
            );
            h
        };
        let good = sign("RS256", "one", &valid, false);
        assert_eq!(keys.verify("orders", &good), Ok(Verified::default()));
        for headers in [
            http::HeaderMap::new(),
            sign("none", "one", &valid, false),
            sign("HS256", "one", &valid, false),
            sign("RS256", "two", &valid, false),
            sign("RS256", "one", &valid, true),
        ] {
            assert_eq!(keys.verify("orders", &headers), Err(Failure::Invalid));
        }
        for (field, value) in [
            ("iss", json!("other")),
            ("aud", json!("other")),
            ("exp", json!(now() - 1)),
            ("nbf", json!(now() + 100)),
        ] {
            let mut claims = valid.clone();
            claims[field] = value;
            assert_eq!(
                keys.verify("orders", &sign("RS256", "one", &claims, false)),
                Err(Failure::Invalid)
            );
        }
        fs::remove_file(&jwks).unwrap();
        keys.refresh();
        assert_eq!(keys.verify("orders", &good), Ok(Verified::default()));
        keys.0["orders"].cache.store(Arc::new(Cache {
            keys: HashMap::new(),
            until: Instant::now(),
        }));
        assert_eq!(keys.verify("orders", &good), Err(Failure::Stale));
        fs::write(jwks, r#"{"keys":[]}"#).unwrap();
        keys.refresh();
        assert_eq!(keys.verify("orders", &good), Err(Failure::Invalid));
    }

    /// The subject of a verified token is its `sub` when that is a string
    /// of 1 to 256 bytes. Any other `sub` names nobody and the token stays
    /// as valid as it was.
    #[test]
    fn the_subject_is_a_string_of_1_to_256_bytes_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let jwks = dir.path().join("keys.json");
        let rsa = Rsa::generate(2048).unwrap();
        let doc = json!({"keys":[{"kty":"RSA","kid":"one","n":url(&rsa.n().to_vec()),"e":url(&rsa.e().to_vec())}]});
        fs::write(&jwks, doc.to_string()).unwrap();
        let issuer = Issuer {
            issuer: "https://id.example".into(),
            audience: "api".into(),
            route: "orders".into(),
            jwks,
            algorithm: Signing::RS256,
            max_age: 600,
        };
        let keys = Keys::load(&[issuer]).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let verify = |sub: Option<serde_json::Value>| {
            let mut claims = json!({"iss":"https://id.example","aud":"api","exp":now()+600});
            if let Some(sub) = sub {
                claims["sub"] = sub;
            }
            let data = format!(
                "{}.{}",
                url(json!({"alg":"RS256","kid":"one"}).to_string().as_bytes()),
                url(claims.to_string().as_bytes())
            );
            let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
            signer.update(data.as_bytes()).unwrap();
            let signature = url(&signer.sign_to_vec().unwrap());
            let mut headers = http::HeaderMap::new();
            let value = format!("Bearer {data}.{signature}");
            headers.insert("authorization", value.parse().unwrap());
            keys.verify("orders", &headers)
        };
        // A token that is valid, and whom it names.
        let subject = |sub: Option<serde_json::Value>| verify(sub).unwrap().subject;
        // The bytes of a subject: the length of the issuer, the issuer of
        // the route, and the `sub`.
        let under = b"\x00\x12https://id.example";
        let named = |text: &str| {
            let subject = subject(Some(json!(text)))?;
            Some(subject.as_bytes().strip_prefix(under).unwrap().to_vec())
        };
        assert_eq!(named("synthetic-user"), Some(b"synthetic-user".to_vec()));
        assert_eq!(named("a"), Some(b"a".to_vec()));
        assert_eq!(named(&"a".repeat(256)).map(|s| s.len()), Some(256));
        // 256 bytes, not 256 characters.
        assert_eq!(named(&"\u{e9}".repeat(128)).map(|s| s.len()), Some(256));
        assert_eq!(named(&format!("a{}", "\u{e9}".repeat(128))), None);
        assert_eq!(named(&"a".repeat(257)), None);
        assert_eq!(named(""), None);
        assert_eq!(subject(None), None);
        for other in [json!(7), json!(7.5), json!(null), json!(true)] {
            assert_eq!(subject(Some(other.clone())), None, "{other}");
        }
        // A `sub` that is a list or an object was never a valid token: the
        // library refuses it before this code reads a claim, with or
        // without a subject to take. That stays as it was.
        for other in [json!(["synthetic-user"]), json!({"id": "synthetic-user"})] {
            assert_eq!(
                verify(Some(other.clone())),
                Err(Failure::Invalid),
                "{other}"
            );
        }
        // Two tokens of one subject are one subject, and nothing prints it.
        assert_eq!(
            subject(Some(json!("synthetic-user"))),
            subject(Some(json!("synthetic-user")))
        );
        let shown = format!("{:?}", subject(Some(json!("synthetic-user"))));
        assert_eq!(shown, "Some(Subject(..))");
        // A route without a `jwt` verifies nothing and names nobody.
        let none = keys.verify("public", &http::HeaderMap::new());
        assert_eq!(none, Ok(Verified::default()));

        // The same `sub` under two issuers is two subjects, and no issuer
        // and `sub` put end to end are those of another pair.
        let of = |issuer: &str, sub: &str| Subject::of(issuer, Some(json!(sub)));
        assert_ne!(of("https://a.example", "u"), of("https://b.example", "u"));
        assert_ne!(of("ab", "c"), of("a", "bc"));
        assert_ne!(of("", "abc"), of("a", "bc"));
        assert_eq!(of("", "u").unwrap().as_bytes(), b"\x00\x00u");
        assert_eq!(of("i", "u").unwrap().as_bytes(), b"\x00\x01iu");
        // An issuer of 256 bytes is taken, and no longer one.
        let long = "i".repeat(256);
        assert_eq!(of(&long, "u").unwrap().as_bytes().len(), 2 + 256 + 1);
        assert_eq!(of(&long, "u").unwrap().as_bytes()[..2], [1, 0]);
        assert_eq!(of(&format!("{long}i"), "u"), None);
        assert!(!format!("{:?}", of("https://a.example", "u")).contains("example"));
    }
}
