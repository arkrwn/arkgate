//! The names that the process file declares and that a policy may name:
//! address lists and honeypot upstreams. The admin role reads them from the
//! metrics page, so that a proposal that names something this proxy does not
//! have gets a warning before it is approved. Names only: no address, no
//! path of a file and no secret is on the page. A honeypot is published as a
//! short hash of its name, so that the page does not say which upstream is the
//! trap. Experimental.

use crate::config::Config;
use prometheus::{IntGauge, IntGaugeVec, Opts};

/// The most names that are published. A file with more is cut here, and the
/// page then says it is not complete.
pub const MAX_NAMES: usize = 128;

/// The two collectors: `arkgate_declared_names{kind,name}` with the value 1
/// for each name (the tag of the name for a honeypot), and `arkgate_declared_published` with 1 when the list is
/// whole and 0 when it was cut.
pub fn collectors(config: &Config) -> prometheus::Result<(IntGaugeVec, IntGauge)> {
    let names = IntGaugeVec::new(
        Opts::new(
            "arkgate_declared_names",
            "Names of address lists and honeypot upstreams of the process file",
        ),
        &["kind", "name"],
    )?;
    let lists = config
        .address_lists
        .iter()
        .map(|list| ("list", list.name.clone()));
    let honeypots = config
        .upstreams
        .iter()
        .filter(|upstream| upstream.honeypot)
        .map(|upstream| {
            (
                "honeypot",
                arkgate_engine::lists::honeypot_tag(&upstream.name),
            )
        });
    let mut whole = true;
    for (count, (kind, name)) in lists.chain(honeypots).enumerate() {
        if count >= MAX_NAMES {
            whole = false;
            break;
        }
        names.with_label_values(&[kind, &name]).set(1);
    }
    let published = IntGauge::new(
        "arkgate_declared_published",
        "1 when every name of the process file is on this page",
    )?;
    published.set(i64::from(whole));
    Ok((names, published))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_config::Format;
    use prometheus::Encoder;

    #[test]
    fn the_page_has_a_tag_for_a_honeypot_and_not_its_name() {
        let text = r#"policy "policy.kdl"
state "snapshots"
metrics "127.0.0.1:9000"
listener bind="127.0.0.1:8080" mode="waf" fixed="app"
upstream name="app" address="192.0.2.1:80" honeypot=#false
upstream name="secret-trap-name" address="192.0.2.9:80" honeypot=#true
"#;
        let config = Config::parse(Format::Kdl, text).unwrap();
        let (names, _) = collectors(&config).unwrap();
        let registry = prometheus::Registry::new();
        registry.register(Box::new(names)).unwrap();
        let mut page = Vec::new();
        prometheus::TextEncoder::new()
            .encode(&registry.gather(), &mut page)
            .unwrap();
        let page = String::from_utf8(page).unwrap();
        assert!(!page.contains("secret-trap-name"), "{page}");
        let tag = arkgate_engine::lists::honeypot_tag("secret-trap-name");
        assert!(
            page.contains(&format!("kind=\"honeypot\",name=\"{tag}\"")),
            "{page}"
        );
        assert_eq!(tag.len(), 16);
        assert_ne!(tag, arkgate_engine::lists::honeypot_tag("app"));
    }
}
