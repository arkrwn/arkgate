//! The admin role and a proxy give one answer about the address of an
//! upstream, because both ask `arkgate_state::address::upstream`.
use arkgate_admin::policies::refused;
use arkgate_config::Format;
use arkgate_proxy::config::{Added, Config};

const PROXY: &str = r#"policy "policy.kdl"
state "snapshots"
metrics "127.0.0.1:9000"
listener bind="127.0.0.1:8080" mode="waf" fixed="app"
upstream name="app" address="192.0.2.1:80"
"#;

#[test]
fn the_admin_role_and_a_proxy_agree_on_every_address() {
    let sets: [&[&str]; 4] = [
        &["0.0.0.0/0", "::/0"],
        &["10.0.0.0/8", "fd00::/8"],
        &["127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10"],
        &[
            "::ffff:10.0.0.0/104",
            "64:ff9b::7f00:0/104",
            "100.100.100.200/32",
        ],
    ];
    let addresses = [
        "10.0.0.1",
        "::ffff:10.0.0.1",
        "::10.0.0.1",
        "64:ff9b::a00:1",
        "2002:a00:1::",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "100.100.100.200",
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
        let lines = networks
            .iter()
            .map(|n| format!("upstream_network \"{n}\"\n"));
        let text = format!("{PROXY}{}", lines.collect::<String>());
        let proxy = Config::parse(Format::Kdl, &text).unwrap();
        for address in addresses {
            let upstream = Added {
                name: "new".into(),
                address: std::net::SocketAddr::new(address.parse().unwrap(), 443),
                honeypot: false,
            };
            let admin = refused(&proxy.upstream_networks, &[], &upstream);
            let here = proxy.check_upstreams(std::slice::from_ref(&upstream));
            let here = here.err().map(|error| error.to_string());
            assert_eq!(admin, here, "{address} in {networks:?}");
            match admin {
                Some(_) => failed += 1,
                None => passed += 1,
            }
        }
    }
    // The table holds both answers, so it cannot agree by accident.
    assert!(passed > 20 && failed > 20, "{passed} {failed}");
}
