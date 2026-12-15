//! Immutable databases shared by requests from the same policy generation.
use crate::snapshot::{Result, now};
use arkgate_engine::{
    CompiledPolicy,
    ir::{Condition, Predicate},
};
use maxminddb::{Reader, path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, net::IpAddr, os::unix::fs::MetadataExt, path::PathBuf, sync::Arc, time::SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Files {
    pub country: Option<PathBuf>,
    pub asn: Option<PathBuf>,
    pub max_age: u32,
}

type Stamp = (u64, u64, SystemTime, u64);
struct Database {
    reader: Reader<Vec<u8>>,
    stamp: Stamp,
    hash: String,
}
#[derive(Clone, Default)]
pub struct Geo {
    country: Option<Arc<Database>>,
    asn: Option<Arc<Database>>,
}

fn digest(data: impl AsRef<[u8]>) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(data).iter() {
        write!(&mut hex, "{byte:02x}").expect("string write");
    }
    hex
}

fn read(
    file: &Option<PathBuf>,
    previous: &Option<Arc<Database>>,
    kind: &str,
    max_age: u32,
) -> Result<Option<Arc<Database>>> {
    let Some(file) = file else { return Ok(None) };
    let meta = fs::metadata(file)?;
    let stamp = (meta.dev(), meta.ino(), meta.modified()?, meta.len());
    let db = if let Some(old) = previous.as_ref().filter(|d| d.stamp == stamp) {
        old.clone()
    } else {
        let bytes = fs::read(file)?;
        let hash = digest(&bytes);
        let reader = Reader::from_source(bytes)?;
        reader.verify()?;
        if !reader.metadata().database_type.ends_with(kind) {
            return Err("wrong database type".into());
        }
        Arc::new(Database {
            reader,
            stamp,
            hash,
        })
    };
    let built = db.reader.metadata().build_epoch;
    if now()
        .checked_sub(built)
        .is_none_or(|v| v >= u64::from(max_age))
    {
        return Err("invalid database age".into());
    }
    Ok(Some(db))
}

impl Geo {
    pub fn load(&mut self, files: Option<&Files>, policy: &CompiledPolicy) -> Result<Self> {
        if let Some(f) = files {
            *self = Self {
                country: read(&f.country, &self.country, "-Country", f.max_age)?,
                asn: read(&f.asn, &self.asn, "-ASN", f.max_age)?,
            };
        }
        for c in policy
            .rules
            .iter()
            .chain(policy.routes.iter().flat_map(|r| &r.rules))
            .map(|r| &r.when)
            .chain(policy.exceptions.iter().map(|e| &e.when))
        {
            self.require(c)?;
        }
        Ok(self.clone())
    }
    fn require(&self, c: &Condition) -> Result<()> {
        match c {
            Condition::Any(items) | Condition::All(items) => {
                items.iter().try_for_each(|child| self.require(child))
            }
            Condition::Not(child) => self.require(child),
            Condition::Test(Predicate::Country { .. }) if self.country.is_none() => {
                Err("missing country database".into())
            }
            Condition::Test(Predicate::Asn { .. }) if self.asn.is_none() => {
                Err("missing ASN database".into())
            }
            _ => Ok(()),
        }
    }
    pub fn bind(&self, mut hash: String) -> String {
        for (kind, db) in [("country", &self.country), ("asn", &self.asn)] {
            if let Some(db) = db {
                hash = digest(format!("{hash}:{kind}:{}", db.hash));
            }
        }
        hash
    }
    pub fn age(&self) -> u64 {
        [&self.country, &self.asn]
            .into_iter()
            .flatten()
            .map(|db| now().saturating_sub(db.reader.metadata().build_epoch))
            .max()
            .unwrap_or(0)
    }
}

pub trait GeoSource {
    fn lookup(&self, ip: IpAddr) -> Result<(Option<&str>, Option<u32>)>;
}
impl GeoSource for Geo {
    fn lookup(&self, ip: IpAddr) -> Result<(Option<&str>, Option<u32>)> {
        let mut country = None;
        let mut asn = None;
        if let Some(db) = &self.country {
            country = db
                .reader
                .lookup(ip)?
                .decode_path(&path!["country", "iso_code"])?;
        }
        if let Some(db) = &self.asn {
            asn = db
                .reader
                .lookup(ip)?
                .decode_path(&path!["autonomous_system_number"])?;
        }
        Ok((country, asn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Single 24-bit node. Only the right branch has a data record.
    fn fixture(kind: &str, built: u64) -> Vec<u8> {
        fn string(v: &str) -> Vec<u8> {
            let mut out = vec![0x40 + v.len() as u8];
            out.extend(v.as_bytes());
            out
        }
        let mut b = vec![0, 0, 1, 0, 0, 17];
        b.extend([0; 16]);
        b.push(0xe1);
        if kind == "Test-ASN" {
            b.extend(string("autonomous_system_number"));
            b.extend([0xc2, 0xfb, 0xf0]);
        } else {
            b.extend(string("country"));
            b.push(0xe1);
            b.extend(string("iso_code"));
            b.extend(string("ID"));
        }
        b.extend(b"\xab\xcd\xefMaxMind.com");
        b.push(0xe8);
        for (key, value) in [
            ("binary_format_major_version", 2),
            ("binary_format_minor_version", 1),
            ("ip_version", 4),
            ("record_size", 24),
        ] {
            b.extend(string(key));
            b.extend([0xa1, value]);
        }
        b.extend(string("description"));
        b.push(0xe1);
        b.extend(string("en"));
        b.extend(string("Synthetic"));
        b.extend(string("node_count"));
        b.extend([0xc1, 1]);
        b.extend(string("database_type"));
        b.extend(string(kind));
        b.extend(string("build_epoch"));
        b.extend([8, 2]);
        b.extend(built.to_be_bytes());
        b
    }
    #[test]
    fn snapshot_pins_verified_databases() {
        let dir = tempfile::tempdir().unwrap();
        let country_path = dir.path().join("country.mmdb");
        let country = Some(country_path.clone());
        let asn_path = dir.path().join("asn.mmdb");
        let asn = Some(asn_path.clone());
        let empty = Geo::default();
        assert!(
            empty
                .require(&Condition::Not(Box::new(Condition::Test(
                    Predicate::Country { codes: vec![] }
                ))))
                .is_err()
        );
        assert!(read(&country, &None, "-Country", 60).is_err());
        fs::write(&country_path, fixture("Test-Country", now())).unwrap();
        fs::write(&asn_path, fixture("Test-ASN", now())).unwrap();
        let geo = Geo {
            country: read(&country, &None, "-Country", 60).unwrap(),
            asn: read(&asn, &None, "-ASN", 60).unwrap(),
        };
        let ip = "192.0.2.1".parse().unwrap();
        assert_eq!(geo.lookup(ip).unwrap(), (Some("ID"), Some(64496)));
        assert_ne!(geo.bind(String::new()), empty.bind(String::new()));
        fs::write(&asn_path, fixture("Test-ASN", now() - 120)).unwrap();
        assert!(read(&asn, &None, "-ASN", 60).is_err());
        assert_eq!(geo.lookup(ip).unwrap().1, Some(64496));
    }
}
