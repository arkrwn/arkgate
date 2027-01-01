//! Only an authenticated ingress can supply the client address.
use arkgate_engine::ir::{ClientIpSource, Ingress};
use pingora::http::RequestHeader;
use std::net::IpAddr;

pub struct Identity {
    pub client: IpAddr,
    pub ingress: Option<String>,
    pub discarded: bool,
}

fn source(ingress: &Ingress) -> (&str, usize) {
    match &ingress.client_ip {
        ClientIpSource::Header { name } => (name, 0),
        ClientIpSource::ForwardedFor { trusted_hops } => {
            ("x-forwarded-for", usize::from(*trusted_hops))
        }
    }
}

fn address(req: &RequestHeader, ingress: &Ingress) -> Option<IpAddr> {
    let (key, hops) = source(ingress);
    let mut values = req.headers.get_all(key).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    match ingress.client_ip {
        ClientIpSource::Header { .. } => value.trim().parse().ok(),
        ClientIpSource::ForwardedFor { .. } => {
            let mut chain = value.rsplit(',').map(|s| s.trim().parse::<IpAddr>());
            for _ in 0..hops {
                chain.next()?.ok()?;
            }
            chain.next()?.ok()
        }
    }
}

pub fn resolve(
    req: &mut RequestHeader,
    peer: IpAddr,
    verified: bool,
    trust: &[Ingress],
) -> pingora::Result<Identity> {
    let ingress = trust
        .iter()
        .find(|i| i.peer_cidrs.iter().any(|net| net.contains(&peer)))
        .filter(|i| !i.mtls_required || verified);
    let client = ingress.and_then(|i| address(req, i));
    let accepted = ingress.filter(|_| client.is_some()).map(|i| source(i).0);
    let mut discarded = false;
    const NAMES: [&str; 8] = [
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "x-client-ip",
        "x-arkgate-client-ip",
    ];
    let names = || NAMES.into_iter().chain(trust.iter().map(|i| source(i).0));
    // Servers that hand headers to an application as CGI variables read
    // `X_Real_IP` as `X-Real-IP`. Such a spelling of a name above would be
    // a second value of it at the upstream, so it goes too.
    let aliases: Vec<_> = req
        .headers
        .keys()
        .filter(|field| {
            // Another spelling of a name, in either direction: the name of
            // a trusted header can have an underscore itself.
            let field = field.as_str();
            names().any(|name| name != field && same_name(name, field))
        })
        .cloned()
        .collect();
    for alias in aliases {
        req.remove_header(&alias);
        discarded = true;
    }
    for name in names() {
        if req.remove_header(name).is_some() && accepted != Some(name) {
            discarded = true
        }
    }
    let client = client.unwrap_or(peer);
    req.insert_header("x-arkgate-client-ip", client.to_string())?;
    Ok(Identity {
        client,
        ingress: ingress.map(|i| i.id.clone()),
        discarded,
    })
}

/// Whether two header names are one name to a server that reads an
/// underscore as a dash and ignores case.
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    let plain = |byte: u8| match byte {
        b'_' => b'-',
        other => other.to_ascii_lowercase(),
    };
    a.bytes().map(plain).eq(b.bytes().map(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client must not get a second value of an identity header to the
    /// upstream under a spelling that the upstream reads as the same name.
    #[test]
    fn an_underscore_spelling_of_an_identity_header_is_removed() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        for name in [
            "x_arkgate_client_ip",
            "X_Forwarded-For",
            "x_edge_ip",
            "x_other",
        ] {
            req.insert_header(name.to_owned(), "198.51.100.1").unwrap();
        }
        let result = resolve(&mut req, "203.0.113.1".parse().unwrap(), false, &[edge()]).unwrap();
        assert!(result.discarded);
        assert_eq!(req.headers.len(), 2);
        assert_eq!(req.headers["x-arkgate-client-ip"], "203.0.113.1");
        assert_eq!(req.headers["x_other"], "198.51.100.1");

        // A trusted header that is written with underscores: the spelling
        // with dashes is the alias, and the real one is not counted as one.
        let mut edge = edge();
        edge.mtls_required = false;
        edge.client_ip = ClientIpSource::Header {
            name: "my_edge_ip".into(),
        };
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("my_edge_ip", "198.51.100.9").unwrap();
        let result = resolve(
            &mut req,
            "192.0.2.1".parse().unwrap(),
            false,
            &[edge.clone()],
        )
        .unwrap();
        assert!(!result.discarded);
        assert_eq!(req.headers["x-arkgate-client-ip"], "198.51.100.9");
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("my-edge-ip", "198.51.100.1").unwrap();
        let result = resolve(&mut req, "203.0.113.1".parse().unwrap(), false, &[edge]).unwrap();
        assert!(result.discarded);
        assert_eq!(req.headers.len(), 1);
    }

    fn edge() -> Ingress {
        Ingress {
            id: "edge".into(),
            peer_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            mtls_required: true,
            client_ip: ClientIpSource::Header {
                name: "x-edge-ip".into(),
            },
        }
    }
    #[test]
    fn verify_peer_and_strip_spoofed_headers() {
        for (peer, tls, expected) in [
            ("192.0.2.1", true, "198.51.100.1"),
            ("192.0.2.1", false, "192.0.2.1"),
            ("203.0.113.1", true, "203.0.113.1"),
        ] {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            for key in ["x-edge-ip", "x-arkgate-client-ip", "x-real-ip", "forwarded"] {
                req.insert_header(key, "198.51.100.1").unwrap();
            }
            let result = resolve(&mut req, peer.parse().unwrap(), tls, &[edge()]).unwrap();
            assert!(result.discarded);
            assert_eq!(req.headers.len(), 1);
            assert_eq!(req.headers["x-arkgate-client-ip"], expected);
        }
    }
    #[test]
    fn right_to_left_and_no_ambiguous_chain() {
        let mut edge = edge();
        edge.client_ip = ClientIpSource::ForwardedFor { trusted_hops: 1 };
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("x-forwarded-for", "203.0.113.1, 198.51.100.1, 192.0.2.2")
            .unwrap();
        assert_eq!(address(&req, &edge).unwrap().to_string(), "198.51.100.1");
        req.append_header("x-forwarded-for", "192.0.2.3").unwrap();
        assert_eq!(address(&req, &edge), None);
    }
}
