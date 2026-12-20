//! The admin role and a proxy give one answer about the address of an
//! upstream, because both ask `arkgate_state::address::upstream`. They
//! differ only where one of them does not know a socket of the other.
use arkgate_admin::policies::{refused, used};
use arkgate_config::Format;
use arkgate_proxy::config::{Added, Config};
use std::net::SocketAddr;

const PROXY: &str = r#"policy "policy.kdl"
state "snapshots"
metrics "127.0.0.1:9000"
store "10.0.0.9:6379"
listener bind="127.0.0.1:8080" mode="waf" fixed="app"
upstream name="app" address="192.0.2.1:80"
"#;

const ADMIN: &str = r#"state "admin"
store "store"
files "files"
initial "policy.kdl"
bind "10.0.0.2:8443"
proxy name="other" metrics="10.0.0.4:9000"
"#;

/// What the admin role and the proxy say about one upstream.
fn verdicts(networks: &[&str], address: SocketAddr) -> (Option<String>, Option<String>) {
    let lines = |name: &str| -> String {
        let line = |n: &&str| format!("{name} \"{n}\"\n");
        networks.iter().map(line).collect()
    };
    let admin = format!("{ADMIN}{}", lines("upstream-network"));
    let admin = arkgate_admin::config::Config::parse(Format::Kdl, &admin).unwrap();
    let proxy = format!("{PROXY}{}", lines("upstream_network"));
    let proxy = Config::parse(Format::Kdl, &proxy).unwrap();
    assert_eq!(admin.upstream_networks, proxy.upstream_networks);
    let sockets = used(&admin);
    assert_eq!(
        sockets.len(),
        2,
        "the bind and the metrics of the other proxy"
    );
    let upstream = Added {
        name: "new".into(),
        address,
        honeypot: false,
    };
    let there = refused(&admin.upstream_networks, &sockets, &upstream);
    let here = proxy.check_upstreams(std::slice::from_ref(&upstream));
    (there, here.err().map(|error| error.to_string()))
}

#[test]
fn the_admin_role_and_a_proxy_agree_on_every_address() {
    let sets: [&[&str]; 5] = [
        &["0.0.0.0/0", "::/0"],
        &["10.0.0.0/8", "fd00::/8"],
        &["127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10"],
        &[
            "::ffff:10.0.0.0/104",
            "64:ff9b::7f00:0/104",
            "100.100.100.200/32",
        ],
        &["64:ff9b:1::/48", "168.63.129.16/32", "::ffff:0:0/95"],
    ];
    let addresses = [
        "10.0.0.1",
        "::ffff:10.0.0.1",
        "::10.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1::a00:1",
        "2002:a00:1::",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "100.100.100.200",
        "168.63.129.16",
        "192.0.0.192",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::127.0.0.1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::7f00:1",
        "2002:7f00:1::",
        "169.254.169.254",
        "169.254.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "fe80::1",
        "fd00::1",
        "fd00:ec2::254",
        "fd00:ec2::23",
        "fd20:ce::254",
        "fec0::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "192.0.2.7",
        "198.18.0.1",
        "240.0.0.1",
        "8.8.8.8",
        "2606:4700::1111",
    ];
    let (mut passed, mut failed) = (0, 0);
    for networks in sets {
        for address in addresses {
            // No role has a socket on this port.
            let address = SocketAddr::new(address.parse().unwrap(), 443);
            let (there, here) = verdicts(networks, address);
            assert_eq!(there, here, "{address} in {networks:?}");
            match there {
                Some(_) => failed += 1,
                None => passed += 1,
            }
        }
    }
    // The table holds both answers, so it cannot agree by accident.
    assert!(passed > 20 && failed > 20, "{passed} {failed}");
}

#[test]
fn each_role_refuses_only_the_sockets_that_it_knows() {
    let networks = ["10.0.0.0/8", "127.0.0.0/8"];
    let uses = "the upstream new points at an address that Arkgate uses";
    // (socket, the admin role refuses it, the proxy refuses it)
    for (socket, there, here) in [
        // Where the admin role listens, and the metrics of a proxy in its
        // file. This proxy has no `managed url`, so it knows neither.
        ("10.0.0.2:8443", true, false),
        ("[::ffff:10.0.0.2]:8443", true, false),
        ("10.0.0.4:9000", true, false),
        // The listener, the metrics and the store of this proxy, which the
        // admin role cannot see. Such a version is approved, and this proxy
        // refuses its snapshot and keeps the one it has.
        ("127.0.0.1:8080", false, true),
        ("[::ffff:127.0.0.1]:8080", false, true),
        ("127.0.0.1:9000", false, true),
        ("10.0.0.9:6379", false, true),
        ("[::ffff:10.0.0.9]:6379", false, true),
        // Next to them both agree.
        ("10.0.0.2:8444", false, false),
        ("10.0.0.9:6380", false, false),
        ("127.0.0.1:8081", false, false),
    ] {
        let (admin, proxy) = verdicts(&networks, socket.parse().unwrap());
        assert_eq!(
            admin.as_deref(),
            there.then_some(uses),
            "admin role, {socket}"
        );
        assert_eq!(proxy.as_deref(), here.then_some(uses), "proxy, {socket}");
    }
}
