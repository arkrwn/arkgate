//! The certificate of the admin listener.

use crate::{Result, config::Config, hex};
use arkgate_state::file;
use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, SubjectAlternativeName},
    },
};
use std::{fs, net::IpAddr, path::PathBuf};

/// Browsers refuse leaf certificates that are valid for longer.
const VALID_DAYS: u32 = 397;
/// A self-signed certificate is replaced when it has fewer days left.
const RENEW_DAYS: u32 = 30;

pub struct Certificate {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// SHA-256 of the certificate, for a comparison with what a browser shows.
    pub fingerprint: String,
    pub self_signed: bool,
}

/// Returns the supplied certificate, or the self-signed one of this
/// installation, which the first start creates.
pub fn certificate(config: &Config) -> Result<Certificate> {
    let (cert, key, self_signed) = match &config.tls {
        Some(tls) => (tls.cert.clone(), tls.key.clone(), false),
        None => {
            let dir = config.state.join("tls");
            fs::create_dir_all(&dir)?;
            let (cert, key) = (dir.join("self-signed.crt"), dir.join("self-signed.key"));
            if !usable(&cert, &key) {
                let (cert_pem, key_pem) = generate(config)?;
                file::replace(&key, &key_pem, 0o600)?;
                file::replace(&cert, &cert_pem, 0o644)?;
            }
            (cert, key, true)
        }
    };
    let parsed = X509::from_pem(&fs::read(&cert)?)?;
    let digest = parsed.digest(MessageDigest::sha256())?;
    Ok(Certificate {
        fingerprint: hex(&digest),
        cert,
        key,
        self_signed,
    })
}

fn usable(cert: &PathBuf, key: &PathBuf) -> bool {
    let check = || -> Result<bool> {
        let cert = X509::from_pem(&fs::read(cert)?)?;
        let key = PKey::private_key_from_pem(&fs::read(key)?)?;
        let limit = Asn1Time::days_from_now(RENEW_DAYS)?;
        Ok(cert.not_after() > limit.as_ref() && cert.public_key()?.public_eq(&key))
    };
    check().unwrap_or(false)
}

fn generate(config: &Config) -> Result<(Vec<u8>, Vec<u8>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, "Arkgate admin")?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(serial.to_asn1_integer()?.as_ref())?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    builder.set_not_after(Asn1Time::days_from_now(VALID_DAYS)?.as_ref())?;
    let mut names = SubjectAlternativeName::new();
    names.dns("localhost").ip("127.0.0.1").ip("::1");
    if !config.bind.ip().is_unspecified() && !config.bind.ip().is_loopback() {
        names.ip(&config.bind.ip().to_string());
    }
    for name in &config.names {
        match name.parse::<IpAddr>() {
            Ok(_) => names.ip(name),
            Err(_) => names.dns(name),
        };
    }
    let names = names.build(&builder.x509v3_context(None, None))?;
    builder.append_extension(names)?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    builder.sign(&key, MessageDigest::sha256())?;
    Ok((builder.build().to_pem()?, key.private_key_to_pem_pkcs8()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_config::Format;
    use std::os::unix::fs::PermissionsExt;

    fn config(dir: &std::path::Path, extra: &str) -> Config {
        let text = format!(
            "state \"admin\"\nstore \"store\"\nfiles \"files\"\nbind \"127.0.0.1:443\"\nname \"waf.example.com\"\n{extra}"
        );
        let mut config = Config::parse(Format::Kdl, &text).unwrap();
        config.state = dir.join("admin");
        config
    }

    #[test]
    fn a_first_start_creates_a_certificate_and_later_starts_keep_it() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), "");
        let first = certificate(&config).unwrap();
        assert!(first.self_signed);
        let mode = fs::metadata(&first.key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let cert = X509::from_pem(&fs::read(&first.cert).unwrap()).unwrap();
        let names = cert.subject_alt_names().unwrap();
        let dns: Vec<_> = names.iter().filter_map(|n| n.dnsname()).collect();
        assert_eq!(dns, ["localhost", "waf.example.com"]);
        assert_eq!(certificate(&config).unwrap().fingerprint, first.fingerprint);
        // A key that does not belong to the certificate is not kept.
        fs::write(&first.key, "broken").unwrap();
        assert_ne!(certificate(&config).unwrap().fingerprint, first.fingerprint);
    }

    #[test]
    fn a_supplied_certificate_replaces_the_self_signed_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path(), "tls cert=\"a\" key=\"b\"\n");
        let (cert, key) = generate(&config).unwrap();
        let tls = config.tls.as_mut().unwrap();
        (tls.cert, tls.key) = (dir.path().join("a"), dir.path().join("b"));
        assert!(certificate(&config).is_err());
        fs::write(dir.path().join("a"), cert).unwrap();
        fs::write(dir.path().join("b"), key).unwrap();
        let chosen = certificate(&config).unwrap();
        assert!(!chosen.self_signed);
        assert_eq!(chosen.cert, dir.path().join("a"));
        assert!(!dir.path().join("admin/tls").exists());
    }
}
