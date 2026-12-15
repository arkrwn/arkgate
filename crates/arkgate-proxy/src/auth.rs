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
    pub fn verify(&self, id: &str, headers: &http::HeaderMap) -> std::result::Result<(), Failure> {
        use Failure::*;
        let Some(route) = self.0.get(id) else {
            return Ok(());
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
        Ok(())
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
        assert_eq!(keys.verify("orders", &good), Ok(()));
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
        assert_eq!(keys.verify("orders", &good), Ok(()));
        keys.0["orders"].cache.store(Arc::new(Cache {
            keys: HashMap::new(),
            until: Instant::now(),
        }));
        assert_eq!(keys.verify("orders", &good), Err(Failure::Stale));
        fs::write(jwks, r#"{"keys":[]}"#).unwrap();
        keys.refresh();
        assert_eq!(keys.verify("orders", &good), Err(Failure::Invalid));
    }
}
