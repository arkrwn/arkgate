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
    for name in [
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "x-client-ip",
        "x-arkgate-client-ip",
    ]
    .into_iter()
    .chain(trust.iter().map(|i| source(i).0))
    {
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

#[cfg(test)]
mod tests {
    use super::*;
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
