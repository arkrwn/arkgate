//! Which addresses a role may contact.
//!
//! Both roles open connections to places that a setting names: an upstream
//! of a snapshot, a receiver of a webhook, the metrics listener of a proxy,
//! the shared store. Each of them asks here, so that one address gets one
//! answer everywhere. Nothing in this module looks a name up or opens a
//! connection. A caller resolves a name once, asks about every address of
//! the answer and connects to an address that passed, never to the name.
//!
//! An address can be written in several forms. `::ffff:10.0.0.1` is
//! `10.0.0.1`, and `64:ff9b::a00:1` reaches it through a translator. Such a
//! form is read through to the IPv4 address inside it, and the class is the
//! class of that address. See `docs/adr/0052-upstream-pools.md`, section 2.

use ipnet::{IpNet, Ipv4Net};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

/// What kind of place an address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// An address of the internet.
    Public,
    /// `127.0.0.0/8` and `::1`.
    Loopback,
    /// `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`.
    Private,
    /// `fc00::/7`.
    UniqueLocal,
    /// `169.254.0.0/16` and `fe80::/10`. The address of the metadata
    /// service of most clouds is in the first.
    LinkLocal,
    /// `fec0::/10`, which is no longer assigned.
    SiteLocal,
    /// `100.64.0.0/10`, shared between a provider and its customers.
    CarrierNat,
    /// `0.0.0.0` and `::`.
    Unspecified,
    /// `224.0.0.0/4` and `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`
    /// and `3fff::/20`.
    Documentation,
    /// `198.18.0.0/15` and `2001:2::/48`.
    Benchmark,
    /// `100::/64`.
    Discard,
    /// `64:ff9b:1::/48`, where the translators of one network live. How
    /// such an address carries an IPv4 address is the choice of that
    /// network, so it is not read.
    Translation,
    /// Kept back by the registries: the rest of `0.0.0.0/8`, `192.0.0.0/24`,
    /// `192.88.99.0/24`, `240.0.0.0/4`, the rest of `2001::/23` and every
    /// IPv6 address outside `2000::/3` that has no class of its own.
    Reserved,
}

impl fmt::Display for Class {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Public => "public",
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::UniqueLocal => "unique local",
            Self::LinkLocal => "link-local",
            Self::SiteLocal => "site-local",
            Self::CarrierNat => "carrier NAT",
            Self::Unspecified => "unspecified",
            Self::Multicast => "multicast",
            Self::Broadcast => "broadcast",
            Self::Documentation => "documentation",
            Self::Benchmark => "benchmark",
            Self::Discard => "discard",
            Self::Translation => "local translation",
            Self::Reserved => "reserved",
        })
    }
}

/// How an address carries an IPv4 address inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The address stands for itself.
    Plain,
    /// `::ffff:a.b.c.d`.
    Mapped,
    /// `::a.b.c.d`, the oldest form.
    Compatible,
    /// `::ffff:0:a.b.c.d`.
    Translated,
    /// `64:ff9b::/96`, the well-known prefix of a translator.
    Nat64,
    /// `2002::/16`, with the IPv4 address after the first 16 bits.
    SixToFour,
    /// `2001::/32`, with the IPv4 address of the client in the last 32
    /// bits, each bit turned around.
    Teredo,
}

/// An address as this module sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub form: Form,
    pub class: Class,
}

const fn four(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_be_bytes([a, b, c, d])
}

fn v4(address: Ipv4Addr) -> Class {
    let bits = u32::from(address);
    let within = |first: u32, prefix: u32| bits >> (32 - prefix) == first >> (32 - prefix);
    match bits {
        0 => Class::Unspecified,
        u32::MAX => Class::Broadcast,
        _ if within(four(0, 0, 0, 0), 8) => Class::Reserved,
        _ if within(four(10, 0, 0, 0), 8) => Class::Private,
        _ if within(four(100, 64, 0, 0), 10) => Class::CarrierNat,
        _ if within(four(127, 0, 0, 0), 8) => Class::Loopback,
        _ if within(four(169, 254, 0, 0), 16) => Class::LinkLocal,
        _ if within(four(172, 16, 0, 0), 12) => Class::Private,
        _ if within(four(192, 0, 0, 0), 24) => Class::Reserved,
        _ if within(four(192, 0, 2, 0), 24) => Class::Documentation,
        _ if within(four(192, 88, 99, 0), 24) => Class::Reserved,
        _ if within(four(192, 168, 0, 0), 16) => Class::Private,
        _ if within(four(198, 18, 0, 0), 15) => Class::Benchmark,
        _ if within(four(198, 51, 100, 0), 24) => Class::Documentation,
        _ if within(four(203, 0, 113, 0), 24) => Class::Documentation,
        _ if within(four(224, 0, 0, 0), 4) => Class::Multicast,
        _ if within(four(240, 0, 0, 0), 4) => Class::Reserved,
        _ => Class::Public,
    }
}

/// The form of an IPv6 address and the IPv4 address inside it, if any.
fn inside(address: Ipv6Addr) -> (Form, Option<Ipv4Addr>) {
    let s = address.segments();
    let low = Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
    let found = |form| (form, Some(low));
    match s {
        // `::` and `::1` are addresses of their own.
        [0, 0, 0, 0, 0, 0, 0, 0 | 1] => (Form::Plain, None),
        [0, 0, 0, 0, 0, 0xffff, _, _] => found(Form::Mapped),
        [0, 0, 0, 0, 0, 0, _, _] => found(Form::Compatible),
        [0, 0, 0, 0, 0xffff, 0, _, _] => found(Form::Translated),
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => found(Form::Nat64),
        [0x2002, first, second, ..] => {
            let inner = (u32::from(first) << 16) | u32::from(second);
            (Form::SixToFour, Some(Ipv4Addr::from(inner)))
        }
        [0x2001, 0, ..] => (Form::Teredo, Some(Ipv4Addr::from(!u32::from(low)))),
        _ => (Form::Plain, None),
    }
}

fn v6(address: Ipv6Addr) -> Class {
    let s = address.segments();
    let bits = u128::from(address);
    match s[0] {
        _ if bits == 0 => Class::Unspecified,
        _ if bits == 1 => Class::Loopback,
        0x64 if s[1] == 0xff9b && s[2] == 1 => Class::Translation,
        0x100 if s[1..4] == [0, 0, 0] => Class::Discard,
        0x2001 if s[1] == 2 && s[2] == 0 => Class::Benchmark,
        0x2001 if s[1] == 0xdb8 => Class::Documentation,
        0x2001 if s[1] < 0x200 => Class::Reserved,
        0x3fff if s[1] & 0xf000 == 0 => Class::Documentation,
        first if first & 0xfe00 == 0xfc00 => Class::UniqueLocal,
        first if first & 0xffc0 == 0xfe80 => Class::LinkLocal,
        first if first & 0xffc0 == 0xfec0 => Class::SiteLocal,
        first if first & 0xff00 == 0xff00 => Class::Multicast,
        first if first & 0xe000 == 0x2000 => Class::Public,
        _ => Class::Reserved,
    }
}

/// The form and the class of an address. An address with an IPv4 address
/// inside it has the class of that address.
pub fn classify(address: IpAddr) -> Seen {
    match address {
        IpAddr::V4(address) => Seen {
            form: Form::Plain,
            class: v4(address),
        },
        IpAddr::V6(address) => match inside(address) {
            (form, Some(inner)) => Seen {
                form,
                class: v4(inner),
            },
            (form, None) => Seen {
                form,
                class: v6(address),
            },
        },
    }
}

/// Whether an address is a known place where a provider serves the
/// credentials or the settings of a machine, also when it is written in a
/// form that carries such an address. The list holds what is known and is
/// not complete.
pub fn metadata(address: IpAddr) -> bool {
    const V4: [Ipv4Addr; 4] = [
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(100, 100, 100, 200),
        Ipv4Addr::new(168, 63, 129, 16),
        Ipv4Addr::new(192, 0, 0, 192),
    ];
    const V6: [Ipv6Addr; 3] = [
        Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
        Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23),
        Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
    ];
    match address {
        IpAddr::V4(address) => V4.contains(&address),
        IpAddr::V6(address) => match inside(address) {
            (_, Some(inner)) => V4.contains(&inner),
            (_, None) => V6.contains(&address),
        },
    }
}

/// Why an address may not be an upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No allowed network has the address.
    Outside,
    /// The address is of a class that a wide network does not allow, or
    /// that nothing allows.
    Special(Class),
    /// The address is one that the role itself listens on or depends on.
    Own,
}

impl Refusal {
    /// The sentence for the person who set the upstream `name`.
    pub fn explain(&self, name: &str) -> String {
        match self {
            Self::Outside => format!("the upstream {name} is outside the allowed networks"),
            Self::Special(class @ (Class::Unspecified | Class::Multicast | Class::Broadcast)) => {
                format!("the upstream {name} has a {class} address, which is never an upstream")
            }
            Self::Special(class) => format!(
                "the upstream {name} has a {class} address, which needs an allowed network of that kind only"
            ),
            Self::Own => format!("the upstream {name} points at an address that Arkgate uses"),
        }
    }
}

/// An IPv4 network that was written as IPv6 is read as IPv4. A network of
/// fewer than 96 bits is no IPv4 network and stays as it is, so it holds
/// no IPv4 address.
fn plain(network: &IpNet) -> IpNet {
    if let IpNet::V6(wide) = network
        && wide.prefix_len() >= 96
        && let Some(inner) = wide.network().to_ipv4_mapped()
        && let Ok(narrow) = Ipv4Net::new(inner, wide.prefix_len() - 96)
    {
        return IpNet::V4(narrow.trunc());
    }
    *network
}

/// Whether every address of a network is seen as `seen`. The first and the
/// last address decide, because each class of one form is one block.
fn whole(network: &IpNet, seen: Seen) -> bool {
    classify(network.network()) == seen && classify(network.broadcast()) == seen
}

/// Whether one of `own` is the socket `address`. A listener on every
/// address is also reached over loopback, and an IPv4 address written as
/// IPv6 is the same socket.
pub fn own(address: SocketAddr, own: &[SocketAddr]) -> bool {
    let ip = address.ip().to_canonical();
    own.iter().any(|bind| {
        let listens = bind.ip().to_canonical();
        let everywhere = listens.is_unspecified() && ip.is_loopback();
        bind.port() == address.port() && (listens == ip || everywhere)
    })
}

/// Whether requests may go to `address` as an upstream, given the networks
/// that the host allows and the sockets that the role uses itself.
///
/// - The address is inside an allowed network. An IPv4 address or network
///   that is written as IPv6 is read as IPv4 first, so `::ffff:10.0.0.1`
///   needs an IPv4 network and no IPv6 network allows it.
/// - A loopback or link-local address and one of a local translation
///   prefix pass only when an allowed network lies wholly inside that
///   range, so a wide network never allows one. A metadata address outside
///   these ranges needs a network of its own.
/// - The unspecified address, multicast and broadcast never pass, and
///   neither does a socket of `used`.
pub fn upstream(
    address: SocketAddr,
    networks: &[IpNet],
    used: &[SocketAddr],
) -> Result<(), Refusal> {
    let canonical = address.ip().to_canonical();
    let seen = classify(canonical);
    let around: Vec<IpNet> = networks
        .iter()
        .map(plain)
        .filter(|network| network.contains(&canonical))
        .collect();
    if around.is_empty() {
        return Err(Refusal::Outside);
    }
    let narrow = match seen.class {
        Class::Unspecified | Class::Multicast | Class::Broadcast => {
            return Err(Refusal::Special(seen.class));
        }
        Class::Loopback | Class::LinkLocal | Class::Translation => {
            around.iter().any(|network| whole(network, seen))
        }
        _ if metadata(canonical) => around
            .iter()
            .any(|network| network.prefix_len() == network.max_prefix_len()),
        _ => true,
    };
    if !narrow {
        return Err(Refusal::Special(seen.class));
    }
    if own(address, used) {
        return Err(Refusal::Own);
    }
    Ok(())
}

/// Whether a webhook may be sent to an address. Only an address of the
/// internet passes, written plainly or as `::ffff:a.b.c.d`. With `private`,
/// which the operator sets, the private and unique local ranges pass too,
/// and the range of carrier NAT, where mesh networks place their hosts.
/// Loopback, link-local, a metadata address, the unspecified address and
/// every other class or form never pass.
pub fn webhook(address: IpAddr, private: bool) -> bool {
    let seen = classify(address);
    if !matches!(seen.form, Form::Plain | Form::Mapped) || metadata(address) {
        return false;
    }
    match seen.class {
        Class::Public => true,
        Class::Private | Class::UniqueLocal | Class::CarrierNat => private,
        _ => false,
    }
}

/// Whether a webhook may be sent to a socket, with everything that the
/// process file says about receivers.
///
/// - A socket of `used`, which the role itself listens on or asks, is
///   never a receiver.
/// - What `webhook` allows is a receiver.
/// - Everything else needs one of `networks`, under the rule for an
///   upstream: a loopback or link-local address only inside a network that
///   lies wholly in that range, and never the unspecified address,
///   multicast or broadcast. A metadata address needs a network of its own
///   here, also the one in the link-local range.
pub fn receiver(
    address: SocketAddr,
    private: bool,
    networks: &[IpNet],
    used: &[SocketAddr],
) -> bool {
    if own(address, used) {
        return false;
    }
    let ip = address.ip();
    if webhook(ip, private) {
        return true;
    }
    if metadata(ip) {
        let canonical = ip.to_canonical();
        let single = |network: IpNet| {
            network.contains(&canonical) && network.prefix_len() == network.max_prefix_len()
        };
        return networks.iter().map(plain).any(single);
    }
    upstream(address, networks, &[]).is_ok()
}

/// Whether an address is inside the organisation, as the shared store and
/// the metrics listener of a proxy must be: loopback, a private IPv4
/// address or a unique local IPv6 address, written plainly.
pub fn internal(address: IpAddr) -> bool {
    let seen = classify(address);
    let near = matches!(
        seen.class,
        Class::Loopback | Class::Private | Class::UniqueLocal
    );
    seen.form == Form::Plain && near
}

/// Whether the admin role reads a proxy at an address, from a `metrics`
/// address in its file or from behind a `find` name: what `internal` allows
/// and the range of carrier NAT, where clusters and mesh networks place
/// their hosts, but no metadata address. The store, the address where a
/// role listens and the metrics listener in the file of a proxy keep
/// `internal`.
pub fn replica(address: IpAddr) -> bool {
    let seen = classify(address);
    let nat = seen.form == Form::Plain && seen.class == Class::CarrierNat;
    (internal(address) || nat) && !metadata(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Class::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn nets(texts: &[&str]) -> Vec<IpNet> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn class(address: IpAddr) -> Class {
        classify(address).class
    }

    /// Every form that carries `inner`, with its name.
    fn forms(inner: Ipv4Addr) -> Vec<(Form, IpAddr)> {
        let low = u128::from(u32::from(inner));
        let v6 = |bits: u128| IpAddr::V6(Ipv6Addr::from(bits));
        vec![
            (Form::Mapped, v6((0xffff << 32) | low)),
            (Form::Compatible, v6(low)),
            (Form::Translated, v6((0xffff << 48) | low)),
            (Form::Nat64, v6((0x64_ff9b << 96) | low)),
            (Form::SixToFour, v6((0x2002 << 112) | (low << 80))),
            (
                Form::Teredo,
                v6((0x2001_0000_c000_0201 << 64) | u128::from(!u32::from(inner))),
            ),
        ]
    }

    #[test]
    fn every_ipv4_range_has_its_class_from_the_first_to_the_last_address() {
        let ranges = [
            ("0.0.0.0", "0.0.0.0", Unspecified),
            ("0.0.0.1", "0.255.255.255", Reserved),
            ("10.0.0.0", "10.255.255.255", Private),
            ("100.64.0.0", "100.127.255.255", CarrierNat),
            ("127.0.0.0", "127.255.255.255", Loopback),
            ("169.254.0.0", "169.254.255.255", LinkLocal),
            ("172.16.0.0", "172.31.255.255", Private),
            ("192.0.0.0", "192.0.0.255", Reserved),
            ("192.0.2.0", "192.0.2.255", Documentation),
            ("192.88.99.0", "192.88.99.255", Reserved),
            ("192.168.0.0", "192.168.255.255", Private),
            ("198.18.0.0", "198.19.255.255", Benchmark),
            ("198.51.100.0", "198.51.100.255", Documentation),
            ("203.0.113.0", "203.0.113.255", Documentation),
            ("224.0.0.0", "239.255.255.255", Multicast),
            ("240.0.0.0", "255.255.255.254", Reserved),
            ("255.255.255.255", "255.255.255.255", Broadcast),
        ];
        let at = |bits: u32| IpAddr::V4(Ipv4Addr::from(bits));
        for (first, last, expected) in ranges {
            let (first, last): (Ipv4Addr, Ipv4Addr) =
                (first.parse().unwrap(), last.parse().unwrap());
            let (first, last) = (u32::from(first), u32::from(last));
            for inside in [first, last, first + (last - first) / 2] {
                assert_eq!(class(at(inside)), expected, "{}", at(inside));
                assert_eq!(classify(at(inside)).form, Form::Plain);
            }
            let around = [first.checked_sub(1), last.checked_add(1)];
            for outside in around.into_iter().flatten() {
                assert_ne!(class(at(outside)), expected, "{}", at(outside));
            }
        }
        // Between the ranges lies the internet.
        for public in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.0.3.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
        ] {
            assert_eq!(class(ip(public)), Public, "{public}");
        }
    }

    #[test]
    fn every_ipv6_range_has_its_class_from_the_first_to_the_last_address() {
        let ranges = [
            ("::", "::", Unspecified),
            ("::1", "::1", Loopback),
            (
                "64:ff9b:1::",
                "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
                Translation,
            ),
            ("100::", "100::ffff:ffff:ffff:ffff", Discard),
            ("2001:2::", "2001:2:0:ffff:ffff:ffff:ffff:ffff", Benchmark),
            (
                "2001:db8::",
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                Documentation,
            ),
            (
                "3fff::",
                "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
                Documentation,
            ),
            (
                "fc00::",
                "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                UniqueLocal,
            ),
            (
                "fe80::",
                "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                LinkLocal,
            ),
            (
                "fec0::",
                "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                SiteLocal,
            ),
            (
                "ff00::",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                Multicast,
            ),
        ];
        let at = |bits: u128| IpAddr::V6(Ipv6Addr::from(bits));
        for (first, last, expected) in ranges {
            let (first, last): (Ipv6Addr, Ipv6Addr) =
                (first.parse().unwrap(), last.parse().unwrap());
            let (first, last) = (u128::from(first), u128::from(last));
            for inside in [first, last, first + (last - first) / 2] {
                let seen = classify(at(inside));
                assert_eq!(
                    (seen.form, seen.class),
                    (Form::Plain, expected),
                    "{}",
                    at(inside)
                );
            }
            let around = [first.checked_sub(1), last.checked_add(1)];
            for outside in around.into_iter().flatten() {
                assert_ne!(class(at(outside)), expected, "{}", at(outside));
            }
        }
        // The rest of 2001::/23 around the ranges with a class of their own.
        for reserved in [
            "2001:1::",
            "2001:1:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:2:1::",
            "2001:3::",
            "2001:10::1",
            "2001:20::1",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Outside of 2000::/3 nothing is assigned.
            "101::",
            "ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "4000::",
            "5f00::1",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert_eq!(
                classify(ip(reserved)),
                Seen {
                    form: Form::Plain,
                    class: Reserved
                },
                "{reserved}"
            );
        }
        for public in [
            "2000::",
            "2001:200::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "2003::",
            "2606:4700::1111",
            "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff:1000::",
        ] {
            assert_eq!(
                classify(ip(public)),
                Seen {
                    form: Form::Plain,
                    class: Public
                },
                "{public}"
            );
        }
    }

    #[test]
    fn an_address_inside_another_form_has_the_class_of_that_address() {
        let cases = [
            ("127.0.0.1", Loopback),
            ("10.0.0.1", Private),
            ("169.254.169.254", LinkLocal),
            ("100.64.0.1", CarrierNat),
            ("224.0.0.1", Multicast),
            ("255.255.255.255", Broadcast),
            ("192.0.2.1", Documentation),
            ("198.18.0.1", Benchmark),
            ("240.0.0.1", Reserved),
            ("8.8.8.8", Public),
        ];
        for (inner, expected) in cases {
            let inner: Ipv4Addr = inner.parse().unwrap();
            for (form, address) in forms(inner) {
                let seen = classify(address);
                assert_eq!(
                    seen,
                    Seen {
                        form,
                        class: expected
                    },
                    "{address}"
                );
                assert_eq!(
                    metadata(address),
                    inner.octets() == [169, 254, 169, 254],
                    "{address}"
                );
                // No form makes an address of the internet out of another.
                assert!(!webhook(address, false) || expected == Public, "{address}");
                assert!(!internal(address), "{address}");
            }
        }
        // The forms as they are written.
        for (text, form, expected) in [
            ("::ffff:127.0.0.1", Form::Mapped, Loopback),
            ("::127.0.0.1", Form::Compatible, Loopback),
            ("::ffff:0:127.0.0.1", Form::Translated, Loopback),
            ("64:ff9b::7f00:1", Form::Nat64, Loopback),
            ("2002:7f00:1::", Form::SixToFour, Loopback),
            ("2001:0:c000:201::80ff:fffe", Form::Teredo, Loopback),
            ("::ffff:10.0.0.1", Form::Mapped, Private),
            ("64:ff9b::a00:1", Form::Nat64, Private),
            ("2002:a00:1::1", Form::SixToFour, Private),
            ("::ffff:169.254.169.254", Form::Mapped, LinkLocal),
            ("64:ff9b::a9fe:a9fe", Form::Nat64, LinkLocal),
            ("2002:a9fe:a9fe::", Form::SixToFour, LinkLocal),
            ("2001::5601:5601", Form::Teredo, LinkLocal),
        ] {
            assert_eq!(
                classify(ip(text)),
                Seen {
                    form,
                    class: expected
                },
                "{text}"
            );
        }
        // The edges of the forms.
        for (text, form) in [
            ("::2", Form::Compatible),
            ("::ffff:ffff", Form::Compatible),
            ("::1:0:0", Form::Plain),
            ("::fffe:ffff:ffff", Form::Plain),
            ("::ffff:0:0", Form::Mapped),
            ("::ffff:ffff:ffff", Form::Mapped),
            ("::ffff:0:0:0", Form::Translated),
            ("::ffff:0:ffff:ffff", Form::Translated),
            ("::ffff:1:0:0", Form::Plain),
            ("64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", Form::Plain),
            ("64:ff9b::", Form::Nat64),
            ("64:ff9b::ffff:ffff", Form::Nat64),
            ("64:ff9b::1:0:0", Form::Plain),
            ("64:ff9b:1::", Form::Plain),
            ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", Form::Plain),
            ("64:ff9b:2::", Form::Plain),
            ("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Form::Plain),
            ("2001::", Form::Teredo),
            ("2001:0:ffff:ffff:ffff:ffff:ffff:ffff", Form::Teredo),
            ("2001:1::", Form::Plain),
            ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Form::Plain),
            ("2002::", Form::SixToFour),
            ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Form::SixToFour),
            ("2003::", Form::Plain),
        ] {
            assert_eq!(classify(ip(text)).form, form, "{text}");
        }
    }

    #[test]
    fn the_metadata_addresses_are_known_in_every_form() {
        for inner in ["169.254.169.254", "100.100.100.200"] {
            let inner: Ipv4Addr = inner.parse().unwrap();
            assert!(metadata(IpAddr::V4(inner)));
            for (_, address) in forms(inner) {
                assert!(metadata(address), "{address}");
            }
        }
        assert!(metadata(ip("fd00:ec2::254")));
        for other in [
            "169.254.169.253",
            "169.254.169.255",
            "100.100.100.199",
            "100.100.100.201",
            "fd00:ec2::253",
            "fd00:ec2::255",
            "10.0.0.1",
            "::1",
        ] {
            assert!(!metadata(ip(other)), "{other}");
        }
    }

    fn verdict(address: &str, networks: &[&str]) -> Result<(), Refusal> {
        let address = match address.parse::<SocketAddr>() {
            Ok(address) => address,
            Err(_) => SocketAddr::new(ip(address), 80),
        };
        upstream(address, &nets(networks), &[])
    }

    #[test]
    fn a_wide_network_never_allows_a_special_address_as_an_upstream() {
        let wide = ["0.0.0.0/0", "10.0.0.0/8", "::/0"];
        for special in ["127.0.0.1", "169.254.169.254", "169.254.1.1"] {
            let inner: Ipv4Addr = special.parse().unwrap();
            let expected = Err(Refusal::Special(v4(inner)));
            assert_eq!(verdict(special, &wide), expected, "{special}");
            for (_, address) in forms(inner) {
                let got = upstream(SocketAddr::new(address, 80), &nets(&wide), &[]);
                assert_eq!(got, expected, "{address}");
            }
        }
        for (special, class) in [
            ("::1", Loopback),
            ("fe80::1", LinkLocal),
            ("febf::1", LinkLocal),
            ("0.0.0.0", Unspecified),
            ("::", Unspecified),
            ("::ffff:0.0.0.0", Unspecified),
            ("224.0.0.1", Multicast),
            ("ff02::1", Multicast),
            ("::ffff:239.1.1.1", Multicast),
            ("255.255.255.255", Broadcast),
            ("::ffff:255.255.255.255", Broadcast),
            // A metadata address outside of the link-local range.
            ("100.100.100.200", CarrierNat),
            ("fd00:ec2::254", UniqueLocal),
        ] {
            assert_eq!(
                verdict(special, &wide),
                Err(Refusal::Special(class)),
                "{special}"
            );
        }
        // Everything else inside a network is the choice of the operator.
        for fine in [
            "10.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "8.8.8.8",
            "fd00::1",
            "fec0::1",
            "2606:4700::1111",
        ] {
            assert_eq!(verdict(fine, &wide), Ok(()), "{fine}");
        }
    }

    #[test]
    fn a_network_inside_a_special_range_allows_that_range() {
        for (address, networks, expected) in [
            ("127.0.0.1", vec!["127.0.0.0/8"], Ok(())),
            ("127.255.255.255", vec!["127.0.0.0/8"], Ok(())),
            ("127.0.0.1", vec!["127.0.0.1/32"], Ok(())),
            ("127.0.0.1", vec!["10.0.0.0/8", "127.0.0.0/16"], Ok(())),
            // One bit wider than the range is too wide.
            (
                "127.0.0.1",
                vec!["126.0.0.0/7"],
                Err(Refusal::Special(Loopback)),
            ),
            (
                "127.0.0.1",
                vec!["0.0.0.0/1"],
                Err(Refusal::Special(Loopback)),
            ),
            ("127.0.0.2", vec!["127.0.0.1/32"], Err(Refusal::Outside)),
            ("169.254.169.254", vec!["169.254.0.0/16"], Ok(())),
            ("169.254.169.254", vec!["169.254.169.254/32"], Ok(())),
            (
                "169.254.169.254",
                vec!["169.254.0.0/15"],
                Err(Refusal::Special(LinkLocal)),
            ),
            ("::1", vec!["::1/128"], Ok(())),
            ("::1", vec!["::/127"], Err(Refusal::Special(Loopback))),
            ("fe80::1", vec!["fe80::/10"], Ok(())),
            ("fe80::1", vec!["fe80::/64"], Ok(())),
            (
                "fe80::1",
                vec!["fe80::/9"],
                Err(Refusal::Special(LinkLocal)),
            ),
            // Both ways of writing an IPv4 address and network are one.
            ("::ffff:127.0.0.1", vec!["127.0.0.0/8"], Ok(())),
            ("127.0.0.1", vec!["::ffff:127.0.0.0/104"], Ok(())),
            ("::ffff:127.0.0.1", vec!["::ffff:127.0.0.0/104"], Ok(())),
            (
                "::ffff:127.0.0.1",
                vec!["::ffff:0:0/96"],
                Err(Refusal::Special(Loopback)),
            ),
            ("::ffff:10.0.0.3", vec!["10.0.0.0/8"], Ok(())),
            ("10.0.0.3", vec!["::ffff:10.0.0.0/104"], Ok(())),
            ("::ffff:10.0.0.3", vec!["::ffff:10.0.0.0/104"], Ok(())),
            (
                "::ffff:11.0.0.3",
                vec!["::ffff:10.0.0.0/104"],
                Err(Refusal::Outside),
            ),
            // Another form needs a network inside that form.
            (
                "64:ff9b::7f00:1",
                vec!["127.0.0.0/8"],
                Err(Refusal::Outside),
            ),
            (
                "64:ff9b::7f00:1",
                vec!["64:ff9b::/96"],
                Err(Refusal::Special(Loopback)),
            ),
            ("64:ff9b::7f00:1", vec!["64:ff9b::7f00:0/104"], Ok(())),
            (
                "2002:a9fe:a9fe::",
                vec!["2002::/16"],
                Err(Refusal::Special(LinkLocal)),
            ),
            ("2002:a9fe:a9fe::", vec!["2002:a9fe::/32"], Ok(())),
            // A metadata address elsewhere needs a network of its own.
            (
                "100.100.100.200",
                vec!["100.64.0.0/10"],
                Err(Refusal::Special(CarrierNat)),
            ),
            ("100.100.100.200", vec!["100.100.100.200/32"], Ok(())),
            ("100.100.100.201", vec!["100.64.0.0/10"], Ok(())),
            (
                "fd00:ec2::254",
                vec!["fd00:ec2::/32"],
                Err(Refusal::Special(UniqueLocal)),
            ),
            ("fd00:ec2::254", vec!["fd00:ec2::254/128"], Ok(())),
            // Never, whatever the networks say.
            (
                "0.0.0.0",
                vec!["0.0.0.0/32"],
                Err(Refusal::Special(Unspecified)),
            ),
            ("::", vec!["::/128"], Err(Refusal::Special(Unspecified))),
            (
                "224.0.0.1",
                vec!["224.0.0.0/4"],
                Err(Refusal::Special(Multicast)),
            ),
            (
                "ff02::1",
                vec!["ff00::/8"],
                Err(Refusal::Special(Multicast)),
            ),
            (
                "255.255.255.255",
                vec!["255.255.255.255/32"],
                Err(Refusal::Special(Broadcast)),
            ),
            ("10.0.0.1", vec![], Err(Refusal::Outside)),
            ("10.0.0.1", vec!["fd00::/8"], Err(Refusal::Outside)),
            ("fd00::1", vec!["10.0.0.0/8"], Err(Refusal::Outside)),
        ] {
            assert_eq!(
                verdict(address, &networks),
                expected,
                "{address} in {networks:?}"
            );
        }
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_needs_an_ipv4_network() {
        for (address, networks, expected) in [
            ("::ffff:10.0.0.1", vec!["::/0"], Err(Refusal::Outside)),
            (
                "::ffff:10.0.0.1",
                vec!["::ffff:0:0/95"],
                Err(Refusal::Outside),
            ),
            ("::ffff:10.0.0.1", vec!["::/80"], Err(Refusal::Outside)),
            ("::ffff:10.0.0.1", vec!["::ffff:0:0/96"], Ok(())),
            ("::ffff:10.0.0.1", vec!["::ffff:10.0.0.0/104"], Ok(())),
            ("::ffff:10.0.0.1", vec!["::ffff:10.0.0.1/128"], Ok(())),
            ("::ffff:10.0.0.1", vec!["0.0.0.0/0"], Ok(())),
            ("::ffff:10.0.0.1", vec!["::/0", "10.0.0.0/8"], Ok(())),
            ("10.0.0.1", vec!["::/0"], Err(Refusal::Outside)),
            ("10.0.0.1", vec!["::ffff:0:0/95"], Err(Refusal::Outside)),
            ("::ffff:127.0.0.1", vec!["::/0"], Err(Refusal::Outside)),
            (
                "::ffff:127.0.0.1",
                vec!["::ffff:0:0/95"],
                Err(Refusal::Outside),
            ),
            ("::ffff:127.0.0.1", vec!["::ffff:127.0.0.0/104"], Ok(())),
            // Other IPv6 addresses are not touched by this.
            ("fd00::1", vec!["::/0"], Ok(())),
            ("64:ff9b::a00:1", vec!["::/0"], Ok(())),
        ] {
            assert_eq!(
                verdict(address, &networks),
                expected,
                "{address} in {networks:?}"
            );
        }
    }

    #[test]
    fn a_listener_written_as_ipv6_is_the_same_socket() {
        let used: Vec<SocketAddr> = ["[::ffff:0.0.0.0]:9200", "[::ffff:10.0.0.9]:7000"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        for (address, expected) in [
            ("127.0.0.1:9200", true),
            ("[::1]:9200", true),
            ("[::ffff:127.0.0.1]:9200", true),
            ("10.0.0.1:9200", false),
            ("127.0.0.1:9201", false),
            ("10.0.0.9:7000", true),
            ("[::ffff:10.0.0.9]:7000", true),
            ("10.0.0.9:7001", false),
            ("10.0.0.8:7000", false),
        ] {
            assert_eq!(own(address.parse().unwrap(), &used), expected, "{address}");
        }
    }

    #[test]
    fn a_local_translation_prefix_needs_a_network_inside_it() {
        for address in [
            "64:ff9b:1::",
            "64:ff9b:1::7f00:1",
            "64:ff9b:1:7f00:1::",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
        ] {
            let seen = Seen {
                form: Form::Plain,
                class: Translation,
            };
            assert_eq!(classify(ip(address)), seen, "{address}");
            assert!(!webhook(ip(address), true), "{address}");
            for wide in [
                vec!["::/0"],
                vec!["64:ff9b::/32"],
                vec!["64:ff9b:1::/47"],
                vec!["64::/16"],
            ] {
                let expected = Err(Refusal::Special(Translation));
                assert_eq!(verdict(address, &wide), expected, "{address} in {wide:?}");
            }
            assert_eq!(verdict(address, &["64:ff9b:1::/48"]), Ok(()), "{address}");
        }
        assert_eq!(
            verdict("64:ff9b:1:a::7f00:1", &["64:ff9b:1:a::/96"]),
            Ok(())
        );
        assert_eq!(
            verdict("64:ff9b:1:b::7f00:1", &["64:ff9b:1:a::/96"]),
            Err(Refusal::Outside)
        );
        for outside in ["64:ff9b:0:ffff:ffff:ffff:ffff:ffff", "64:ff9b:2::"] {
            assert_eq!(class(ip(outside)), Reserved, "{outside}");
        }
    }

    #[test]
    fn every_known_metadata_address_needs_a_network_of_its_own() {
        for (address, network, wide) in [
            (
                "100.100.100.200",
                "100.100.100.200/32",
                "100.100.100.200/31",
            ),
            ("168.63.129.16", "168.63.129.16/32", "168.63.129.16/31"),
            ("192.0.0.192", "192.0.0.192/32", "192.0.0.192/31"),
            ("fd00:ec2::254", "fd00:ec2::254/128", "fd00:ec2::254/127"),
            ("fd00:ec2::23", "fd00:ec2::23/128", "fd00:ec2::22/127"),
            ("fd20:ce::254", "fd20:ce::254/128", "fd20:ce::254/127"),
        ] {
            assert!(metadata(ip(address)), "{address}");
            assert!(!webhook(ip(address), true), "{address}");
            let class = class(ip(address));
            for networks in [vec![wide], vec!["0.0.0.0/0", "::/0"]] {
                let expected = Err(Refusal::Special(class));
                assert_eq!(
                    verdict(address, &networks),
                    expected,
                    "{address} in {networks:?}"
                );
            }
            assert_eq!(
                verdict(address, &["0.0.0.0/0", "::/0", network]),
                Ok(()),
                "{address}"
            );
            if let IpAddr::V4(inner) = ip(address) {
                for (form, written) in forms(inner) {
                    assert!(metadata(written), "{written}");
                    // Also behind a translator, where only its own
                    // network of 128 bits allows it.
                    if form != Form::Mapped {
                        let got = upstream(SocketAddr::new(written, 80), &nets(&["::/0"]), &[]);
                        assert!(matches!(got, Err(Refusal::Special(_))), "{written}");
                        let own = [IpNet::new(written, 128).unwrap()];
                        assert_eq!(upstream(SocketAddr::new(written, 80), &own, &[]), Ok(()));
                    }
                }
            }
        }
        // The address of most clouds follows the rule of its range.
        assert_eq!(verdict("169.254.169.254", &["169.254.0.0/16"]), Ok(()));
        for other in [
            "168.63.129.15",
            "168.63.129.17",
            "192.0.0.191",
            "192.0.0.193",
            "fd00:ec2::22",
            "fd00:ec2::24",
            "fd20:ce::253",
            "fd20:ce::255",
        ] {
            assert!(!metadata(ip(other)), "{other}");
        }
    }

    #[test]
    fn a_socket_of_the_role_is_never_an_upstream() {
        let used: Vec<SocketAddr> = [
            "127.0.0.1:8080",
            "0.0.0.0:9000",
            "[::]:9100",
            "10.0.0.9:6379",
        ]
        .iter()
        .map(|text| text.parse().unwrap())
        .collect();
        let networks = nets(&[
            "10.0.0.0/8",
            "127.0.0.0/8",
            "::1/128",
            "::ffff:127.0.0.0/104",
        ]);
        for (address, expected) in [
            ("127.0.0.1:8080", Err(Refusal::Own)),
            ("[::ffff:127.0.0.1]:8080", Err(Refusal::Own)),
            ("127.0.0.2:8080", Ok(())),
            ("127.0.0.1:8081", Ok(())),
            // A listener on every address, over loopback of both families.
            ("127.0.0.1:9000", Err(Refusal::Own)),
            ("127.9.9.9:9000", Err(Refusal::Own)),
            ("[::1]:9000", Err(Refusal::Own)),
            ("[::ffff:127.0.0.1]:9000", Err(Refusal::Own)),
            ("127.0.0.1:9100", Err(Refusal::Own)),
            ("[::1]:9100", Err(Refusal::Own)),
            ("10.0.0.9:6379", Err(Refusal::Own)),
            ("[::ffff:10.0.0.9]:6379", Err(Refusal::Own)),
            ("10.0.0.9:6380", Ok(())),
            ("10.0.0.8:6379", Ok(())),
        ] {
            let address: SocketAddr = address.parse().unwrap();
            assert_eq!(upstream(address, &networks, &used), expected, "{address}");
        }
        assert!(Refusal::Own.explain("app").contains("app"));
        assert!(
            Refusal::Outside
                .explain("app")
                .contains("outside the allowed networks")
        );
        assert!(
            Refusal::Special(Loopback)
                .explain("app")
                .contains("loopback")
        );
        assert!(Refusal::Special(Multicast).explain("app").contains("never"));
    }

    #[test]
    fn a_webhook_goes_to_the_internet_and_to_private_ranges_when_allowed() {
        // (address, without `private`, with `private`)
        for (address, open, private) in [
            ("1.1.1.1", true, true),
            ("8.8.8.8", true, true),
            ("2606:4700::1111", true, true),
            ("::ffff:8.8.8.8", true, true),
            ("10.0.0.1", false, true),
            ("172.31.255.255", false, true),
            ("192.168.0.1", false, true),
            ("fd00::1", false, true),
            ("::ffff:10.0.0.1", false, true),
            ("127.0.0.1", false, false),
            ("::1", false, false),
            ("::ffff:127.0.0.1", false, false),
            ("169.254.169.254", false, false),
            ("::ffff:169.254.169.254", false, false),
            ("169.254.1.1", false, false),
            ("fe80::1", false, false),
            ("fd00:ec2::254", false, false),
            ("100.100.100.200", false, false),
            ("0.0.0.0", false, false),
            ("::", false, false),
            ("100.64.0.1", false, true),
            ("100.127.255.255", false, true),
            ("::ffff:100.64.0.1", false, true),
            ("224.0.0.1", false, false),
            ("ff02::1", false, false),
            ("255.255.255.255", false, false),
            ("192.0.2.1", false, false),
            ("2001:db8::1", false, false),
            ("198.18.0.1", false, false),
            ("240.0.0.1", false, false),
            ("0.1.2.3", false, false),
            ("192.0.0.1", false, false),
            ("fec0::1", false, false),
            ("100::1", false, false),
            // A form that leads somewhere else, also to a public address.
            ("64:ff9b::a00:1", false, false),
            ("64:ff9b::808:808", false, false),
            ("64:ff9b:1::a00:1", false, false),
            ("2002:808:808::", false, false),
            ("2001::f7f7:f7f7", false, false),
            ("::8.8.8.8", false, false),
            ("::ffff:0:8.8.8.8", false, false),
        ] {
            assert_eq!(webhook(ip(address), false), open, "{address}");
            assert_eq!(
                webhook(ip(address), true),
                private,
                "{address} with private"
            );
        }
    }

    #[test]
    fn a_receiver_is_what_the_file_allows_and_never_the_role_itself() {
        let used: Vec<SocketAddr> = ["127.0.0.1:8443", "10.0.0.4:9000", "0.0.0.0:7000"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        let local = nets(&[
            "127.0.0.0/8",
            "::1/128",
            "10.9.0.0/16",
            "100.100.100.200/32",
        ]);
        let wide = nets(&["0.0.0.0/0", "::/0"]);
        let link = nets(&["169.254.0.0/16", "169.254.169.254/32"]);
        // (socket, private, networks, allowed)
        for (socket, private, networks, allowed) in [
            ("1.1.1.1:443", false, &[][..], true),
            ("10.0.0.1:443", false, &[][..], false),
            ("10.0.0.1:443", true, &[][..], true),
            ("100.64.0.1:443", true, &[][..], true),
            ("[fd00::1]:443", true, &[][..], true),
            // `private` is not loopback, link-local or a provider endpoint.
            ("127.0.0.1:443", true, &[][..], false),
            ("[::1]:443", true, &[][..], false),
            ("169.254.169.254:443", true, &[][..], false),
            ("[fe80::1]:443", true, &[][..], false),
            ("100.100.100.200:443", true, &[][..], false),
            ("[fd00:ec2::254]:443", true, &[][..], false),
            ("0.0.0.0:443", true, &[][..], false),
            // A network of the file allows what lies inside it.
            ("127.0.0.1:443", false, &local[..], true),
            ("[::ffff:127.0.0.1]:443", false, &local[..], true),
            ("[::1]:443", false, &local[..], true),
            ("10.9.1.1:443", false, &local[..], true),
            ("10.8.1.1:443", false, &local[..], false),
            ("100.100.100.200:443", false, &local[..], true),
            // A wide network allows no special range and no endpoint.
            ("127.0.0.1:443", true, &wide[..], false),
            ("[::1]:443", true, &wide[..], false),
            ("169.254.1.1:443", true, &wide[..], false),
            ("169.254.169.254:443", true, &wide[..], false),
            ("100.100.100.200:443", true, &wide[..], false),
            ("168.63.129.16:443", true, &wide[..], false),
            ("[fd00:ec2::254]:443", true, &wide[..], false),
            ("0.0.0.0:443", true, &wide[..], false),
            ("224.0.0.1:443", true, &wide[..], false),
            ("192.0.2.1:443", false, &wide[..], true),
            // Link-local by its range, the endpoint in it only by itself.
            ("169.254.1.1:443", false, &link[..1], true),
            ("169.254.169.254:443", false, &link[..1], false),
            ("169.254.169.254:443", false, &link[..], true),
            // What the role uses itself, whatever else allows it.
            ("127.0.0.1:8443", true, &local[..], false),
            ("[::ffff:127.0.0.1]:8443", true, &local[..], false),
            ("127.0.0.1:7000", true, &local[..], false),
            ("10.0.0.4:9000", true, &[][..], false),
            ("[::ffff:10.0.0.4]:9000", true, &[][..], false),
            ("10.0.0.4:9001", true, &[][..], true),
        ] {
            let socket: SocketAddr = socket.parse().unwrap();
            let got = receiver(socket, private, networks, &used);
            assert_eq!(got, allowed, "{socket} private={private} {networks:?}");
        }
        // Every form of a special address stays refused by `private` and by
        // a wide network.
        for inner in ["127.0.0.1", "169.254.169.254", "10.0.0.1"] {
            for (form, address) in forms(inner.parse().unwrap()) {
                let got = receiver(SocketAddr::new(address, 443), true, &wide, &[]);
                let fine = form == Form::Mapped && inner == "10.0.0.1";
                // A translator form of a private address is the choice of
                // the operator who allows `::/0`.
                let chosen = inner == "10.0.0.1" && form != Form::Mapped;
                assert_eq!(got, fine || chosen, "{address}");
                assert_eq!(
                    receiver(SocketAddr::new(address, 443), true, &[], &[]),
                    fine,
                    "{address}"
                );
            }
        }
    }

    #[test]
    fn a_replica_is_inside_the_organisation_or_in_the_range_of_carrier_nat() {
        for (address, expected) in [
            ("127.0.0.1", true),
            ("::1", true),
            ("10.0.0.1", true),
            ("172.31.255.255", true),
            ("192.168.0.1", true),
            ("fd00::1", true),
            // The edges of 100.64.0.0/10.
            ("100.63.255.255", false),
            ("100.64.0.0", true),
            ("100.64.0.1", true),
            ("100.127.255.255", true),
            ("100.128.0.0", false),
            // A metadata address in a range that is allowed otherwise.
            ("100.100.100.200", false),
            ("100.100.100.199", true),
            ("100.100.100.201", true),
            ("fd00:ec2::254", false),
            ("fd00:ec2::23", false),
            ("fd20:ce::254", false),
            ("169.254.169.254", false),
            ("169.254.0.1", false),
            ("fe80::1", false),
            ("8.8.8.8", false),
            ("168.63.129.16", false),
            ("2606:4700::1111", false),
            ("0.0.0.0", false),
            ("::", false),
            ("224.0.0.1", false),
            ("192.0.2.1", false),
            // Written plainly only, as for `internal`.
            ("::ffff:100.64.0.1", false),
            ("::ffff:10.0.0.1", false),
            ("64:ff9b::6440:1", false),
        ] {
            assert_eq!(replica(ip(address)), expected, "{address}");
            // The store stays where it was.
            let nat = classify(ip(address)).class == CarrierNat;
            if nat {
                assert!(!internal(ip(address)), "{address}");
            } else if !metadata(ip(address)) {
                assert_eq!(internal(ip(address)), expected, "{address}");
            }
        }
    }

    #[test]
    fn the_store_and_the_metrics_of_a_proxy_are_inside_the_organisation() {
        // As `IpAddr::is_loopback`, `Ipv4Addr::is_private` and
        // `Ipv6Addr::is_unique_local` say, which the roles asked before.
        let before = |address: IpAddr| {
            address.is_loopback()
                || match address {
                    IpAddr::V4(v) => v.is_private(),
                    IpAddr::V6(v) => v.is_unique_local(),
                }
        };
        let mut all: Vec<IpAddr> = [
            "127.0.0.1",
            "127.255.255.255",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "172.32.0.1",
            "192.168.255.255",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::",
            "8.8.8.8",
            "2606:4700::1111",
            "224.0.0.1",
            "192.0.2.1",
        ]
        .iter()
        .map(|text| ip(text))
        .collect();
        for inner in ["127.0.0.1", "10.0.0.1", "169.254.169.254"] {
            all.extend(forms(inner.parse().unwrap()).into_iter().map(|(_, a)| a));
        }
        for address in all {
            assert_eq!(internal(address), before(address), "{address}");
        }
    }
}
