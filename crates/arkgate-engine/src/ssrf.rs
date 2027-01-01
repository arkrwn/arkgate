//! A test for server-side request forgery targets.
//! Experimental.
//!
//! Given one value that a client sent, such as a `url` parameter, says
//! whether it names a place that a server should not fetch for a client:
//! a loopback, private, link-local or unique local address, the unspecified
//! address, the shared address space, or the metadata address
//! `169.254.169.254`. Only the written form is read. **No name is looked up
//! in DNS**, so a name that resolves to such an address is not seen, and
//! neither is a redirect that an answer will send later.
//!
//! The parts of the value that parsers read differently are read both ways,
//! and the value counts when either reading is a target: the part before
//! and the part after an `@`, forms of an address that `inet_aton` takes
//! (decimal, octal, hex, fewer than four parts), IPv6 with an embedded IPv4
//! address, percent-encoding, full-width digits and dots, and a dot at the
//! end. A value that is too long to check counts as a target, so that
//! padding cannot hide one.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Longest value that is looked at, in bytes. A longer one is a target.
pub const MAX_VALUE_BYTES: usize = 2048;
/// How many times percent-encoding is undone, at most.
const MAX_DECODES: usize = 3;

/// Where a rule takes the value from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "name")]
pub enum Source {
    /// A query parameter, by name.
    Query(String),
    /// A value of the body by JSON Pointer. A form body is an object of
    /// strings, so `/url` is its field `url`.
    Json(String),
}

/// Whether the text names a place that a server must not fetch.
pub fn is_target(text: &str) -> bool {
    if text.len() > MAX_VALUE_BYTES {
        return true;
    }
    let mut value = text.to_owned();
    for round in 0..=MAX_DECODES {
        if round_matches(&value, round > 0) {
            return true;
        }
        match decode(&value) {
            None => return false,
            // Still encoded after the last round: a parser that decodes one
            // more time would read something that was never checked.
            Some(_) if round == MAX_DECODES => return true,
            Some(next) => value = next,
        }
    }
    false
}

/// One round of checks on a value at one depth of decoding. `decoded` is
/// true after at least one round of percent-decoding. The value is mapped
/// again in every round: what a decoding produces is read like what the
/// client wrote.
fn round_matches(value: &str, decoded: bool) -> bool {
    let mapped = map_chars(value);
    let stripped: String = mapped
        .trim_matches(|c: char| c.is_ascii_control() || c == ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    // A character of the full-width block is the ASCII one for a reader
    // that folds the text first (`／` ends the host, `＠` ends the user
    // information) and an ordinary character for a reader that splits the
    // text as it is and maps only the host afterwards. Both are tested: the
    // second one on the text as it came, where the host goes through the
    // IDNA mapping.
    let plain: String = value
        .trim_matches(|c: char| c.is_ascii_control() || c == ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    // A backslash is a slash for some parsers and a part of the user
    // information for others: both readings are tested.
    for reading in [
        stripped.replace('\\', "/"),
        stripped,
        plain.replace('\\', "/"),
        plain,
    ] {
        let found = hosts(&reading);
        if found.too_many {
            return true;
        }
        for host in &found.list {
            if host_matches(host, found.marker, found.port, decoded) {
                return true;
            }
        }
    }
    if decoded {
        // Bytes that came out of a percent-decoding and sit in the host.
        for host in hosts(&mapped).list {
            if host
                .chars()
                .any(|c| c.is_control() || c == ' ' || c == '\\')
            {
                return true;
            }
        }
    }
    false
}

/// Whether one host of a value names a forbidden place. A host with
/// characters outside ASCII goes through the mapping that URL parsers use
/// (UTS 46): when it fails, parsers disagree about the host and it counts,
/// and when it works the ASCII result is tested.
fn host_matches(host: &str, marker: bool, port: bool, decoded: bool) -> bool {
    if !host.is_ascii() {
        match idna::domain_to_ascii(host) {
            Ok(ascii) => return host_matches(&ascii.to_ascii_lowercase(), marker, port, decoded),
            // A bare phrase with a space is text and not a host.
            Err(_) => return marker || decoded || !host.contains(' '),
        }
    }
    if forbidden_host(host) {
        return marker || bare_host_matches(host, port);
    }
    false
}

/// A forbidden host in a value without a mark of an authority. Such a value
/// may be any text, so a number or a word that is only like an address does
/// not count: a dotted number needs exactly four parts, one integer needs
/// 2^24 or more (`100`, `2024/05`, `10:30`, `10.5`, `0.75` and `192.168.1`
/// are text), and `internal`, `local`, `metadata` and `instance-data` count
/// only as the last label of a longer name.
fn bare_host_matches(host: &str, port: bool) -> bool {
    let numeric = [true, false]
        .into_iter()
        .any(|octal| parse_v4(host, octal).is_some());
    if numeric {
        let parts: Vec<&str> = host.split('.').collect();
        let hex = |part: &&str| part.starts_with("0x") || part.starts_with("0X");
        let octal = |part: &&str| {
            part.len() > 1
                && part.starts_with('0')
                && part.bytes().all(|b| (b'0'..=b'7').contains(&b))
        };
        return match parts.len() {
            4 => true,
            1 => !small_integer(host) || hex(&parts[0]),
            // A command line fetcher takes `127.1`, `0x7f.1` and
            // `127.1:8080/admin` without a scheme. A part in hex or octal is
            // not an amount, and a port next to a short dotted number is not
            // a time of day.
            _ => parts.iter().any(hex) || parts.iter().any(octal) || port,
        };
    }
    !matches!(host, "internal" | "local" | "metadata" | "instance-data")
}

fn small_integer(host: &str) -> bool {
    !host.contains('.') && number(host, false).is_some_and(|n| n < 1 << 24)
}

/// Maps the forms that a parser or a resolver folds into plain ASCII:
/// full-width forms, ideographic dots, circled and mathematical digits. It
/// drops the characters that are invisible (soft hyphen, zero-width). Every
/// other non-ASCII character is kept and makes a host a match.
fn map_chars(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{ad}' | '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}'
            )
        })
        .map(|c| match c {
            '\u{3002}' | '\u{ff61}' | '\u{fe52}' => '.',
            '\u{ff01}'..='\u{ff5e}' => char::from((c as u32 - 0xfee0) as u8),
            '\u{2460}'..='\u{2468}' => char::from(b'1' + (c as u32 - 0x2460) as u8),
            '\u{24ea}' => '0',
            '\u{24b6}'..='\u{24cf}' => char::from(b'a' + (c as u32 - 0x24b6) as u8),
            '\u{24d0}'..='\u{24e9}' => char::from(b'a' + (c as u32 - 0x24d0) as u8),
            '\u{1d7ce}'..='\u{1d7ff}' => char::from(b'0' + ((c as u32 - 0x1d7ce) % 10) as u8),
            other => other,
        })
        .collect()
}

/// One pass of percent-decoding, or none when nothing was encoded.
fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(i + 1).and_then(|b| char::from(*b).to_digit(16)),
                bytes.get(i + 2).and_then(|b| char::from(*b).to_digit(16)),
            )
        {
            out.push((high * 16 + low) as u8);
            changed = true;
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// The hosts that a value can have.
struct Hosts {
    list: Vec<String>,
    /// The value has a scheme, a leading `//` or an `@`.
    marker: bool,
    /// More `@` than a reader is given the time for.
    too_many: bool,
    /// The authority is `host:port` with a port of 1 to 5 digits.
    port: bool,
}

/// The most segments between `@` signs that are read.
const MAX_SEGMENTS: usize = 8;

/// The host parts that a parser could take from the value. A value has a
/// host after `scheme://`, after `//`, after `@`, and, without any of these,
/// as the whole value up to the first `/`, `?` or `#` unless it starts with
/// a single `/`: that is a path.
fn hosts(value: &str) -> Hosts {
    let mut value = value;
    // `jar:http://h/x!/` and `view-source:http://h/` carry an inner URL.
    for _ in 0..4 {
        match value.split_once(':') {
            Some((scheme, rest)) if is_wrapping_scheme(scheme) => value = rest,
            _ => break,
        }
    }
    // `file:` names a place on the machine itself, with or without a host.
    if value.split_once(':').is_some_and(|(scheme, rest)| {
        // `File: report.pdf` is text: a place follows the colon at once.
        scheme.eq_ignore_ascii_case("file")
            && rest.chars().next().is_some_and(|c| !c.is_whitespace())
    }) {
        return Hosts {
            list: Vec::new(),
            marker: true,
            too_many: true,
            port: false,
        };
    }
    let mut marker = true;
    let rest = match value.find("://") {
        Some(at) if value[..at].bytes().all(is_scheme_byte) => &value[at + 3..],
        _ => match value.strip_prefix("//") {
            Some(rest) => rest,
            None => match value.split_once(':') {
                // `localhost:80` is a host and a port, `http:127.0.0.1` is
                // a scheme and a host, so only schemes that are known count.
                Some((scheme, rest)) if is_known_scheme(scheme) => rest,
                _ => {
                    marker = false;
                    value
                }
            },
        },
    };
    if !marker && rest.starts_with('/') {
        return Hosts {
            list: Vec::new(),
            marker,
            too_many: false,
            port: false,
        };
    }
    let rest = rest.trim_start_matches('/');
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let segments: Vec<&str> = authority.split('@').collect();
    if segments.len() > 1 {
        marker = true;
    }
    let mut list = Vec::new();
    // Every segment between `@` signs: readers differ about which one is
    // the host.
    for segment in segments.iter().take(MAX_SEGMENTS) {
        list.extend(host_parts(segment));
    }
    let port = segments.len() == 1
        && authority.split_once(':').is_some_and(|(_, tail)| {
            (1..=5).contains(&tail.len()) && tail.bytes().all(|b| b.is_ascii_digit())
        });
    Hosts {
        list,
        marker,
        too_many: segments.len() > MAX_SEGMENTS,
        port,
    }
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_wrapping_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "jar" | "view-source" | "feed" | "url" | "blob" | "filesystem" | "wyciwyg" | "resource"
    )
}

fn is_known_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ftp" | "ws" | "wss" | "gopher" | "dict" | "ldap" | "sftp" | "tftp"
    )
}

/// The hosts that `host[:port]` or `[v6][:port]` can be read as, in lower
/// case, without the dot at their end. An authority with more than one
/// colon and no bracket is an IPv6 address for one reader and a host with a
/// port for another, so both are given.
fn host_parts(authority: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    if let Some(inner) = authority.strip_prefix('[') {
        hosts.push(inner.split(']').next().unwrap_or(""));
    } else if authority.matches(':').count() > 1 {
        hosts.push(authority);
        hosts.push(authority.split(':').next().unwrap_or(""));
    } else {
        hosts.push(authority.split(':').next().unwrap_or(""));
    }
    hosts
        .into_iter()
        .map(|host| {
            // A zone of an IPv6 address: `fe80::1%25eth0` or `fe80::1%eth0`.
            let host = if host.contains(':') {
                host.split('%').next().unwrap_or("")
            } else {
                host
            };
            host.trim_end_matches('.').to_lowercase()
        })
        .collect()
}

/// Names that mean this machine or its network on their own.
const SINGLE_LABELS: [&str; 5] = [
    "localhost",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "instance-data",
];

fn forbidden_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.contains(':') {
        return host.parse::<Ipv6Addr>().is_ok_and(forbidden_v6);
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    if SINGLE_LABELS.contains(&host)
        || host == "localhost.localdomain"
        || matches!(last, "localhost" | "internal" | "local")
    {
        return true;
    }
    // A part with a leading zero is octal for some readers and decimal for
    // others: both are tested.
    [true, false]
        .into_iter()
        .any(|octal| parse_v4(host, octal).is_some_and(forbidden_v4))
}

/// The forms of an IPv4 address that `inet_aton` takes: one to four parts,
/// each decimal, octal with a leading zero, or hex with `0x`. The last part
/// fills the bytes that are left.
fn parse_v4(host: &str, octal: bool) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for part in &parts {
        numbers.push(number(part, octal)?);
    }
    let (last, head) = numbers.split_last()?;
    let mut value: u64 = 0;
    for part in head {
        if *part > 255 {
            return None;
        }
        value = (value << 8) | part;
    }
    let left = 4 - head.len() as u32;
    if *last >= 1u64 << (8 * left) {
        return None;
    }
    value = (value << (8 * left)) | last;
    u32::try_from(value).ok().map(Ipv4Addr::from)
}

fn number(part: &str, octal: bool) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (digits, radix) =
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            (hex, 16)
        } else if octal && part.len() > 1 && part.starts_with('0') {
            (&part[1..], 8)
        } else {
            (part, 10)
        };
    // Leading zeros do not count and a long number saturates: the caller
    // rejects what is above the range of an address.
    let mut value: u64 = 0;
    for c in digits.chars() {
        let digit = u64::from(c.to_digit(radix)?);
        value = value.saturating_mul(u64::from(radix)).saturating_add(digit);
    }
    Some(value)
}

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        // Shared address space, which some clouds use for metadata.
        || (a == 100 && (64..=127).contains(&b))
        // 192.0.0.0/24 protocol assignments, 198.18.0.0/15 benchmarking and
        // the limited broadcast address.
        || (a == 192 && b == 0 && ip.octets()[2] == 0)
        || (a == 198 && (b == 18 || b == 19))
        || ip == Ipv4Addr::BROADCAST
        // Multicast, 224.0.0.0/4.
        || (224..=239).contains(&a)
}

fn forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return forbidden_v4(v4);
    }
    let segments = ip.segments();
    // SIIT, `::ffff:0:a.b.c.d`: the IPv4 address is in the last 32 bits.
    if segments[..4] == [0; 4] && segments[4] == 0xffff && segments[5] == 0 {
        let [high, low] = [segments[6], segments[7]];
        let v4 = Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
        if forbidden_v4(v4) {
            return true;
        }
    }
    // The NAT64 prefix 64:ff9b::/96 and the old IPv4-compatible form.
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || segments[..6] == [0; 6] {
        let [high, low] = [segments[6], segments[7]];
        let v4 = Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
        if ip.is_unspecified() || ip.is_loopback() || forbidden_v4(v4) {
            return true;
        }
    }
    // 6to4 carries an IPv4 address in the next 32 bits.
    if segments[0] == 0x2002 {
        let [high, low] = [segments[1], segments[2]];
        let v4 = Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
        if forbidden_v4(v4) {
            return true;
        }
    }
    // The discard prefix 100::/64 and the local NAT64 prefix 64:ff9b:1::/48.
    if (segments[0] == 0x100 && segments[1..4] == [0; 3])
        || (segments[0] == 0x64 && segments[1] == 0xff9b && segments[2] == 1)
    {
        return true;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        // Multicast, ff00::/8.
        || (segments[0] & 0xff00) == 0xff00
        // Teredo, 2001::/32, tunnels to an address that is not told here.
        || (segments[0] == 0x2001 && segments[1] == 0)
        // fc00::/7, unique local.
        || (segments[0] & 0xfe00) == 0xfc00
        // fe80::/10 link-local and fec0::/10 site-local.
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
}

/// Whether a parameter or field name is the one that a rule names: without
/// regard to case, and with a suffix of array brackets (`url[]`, `url[0]`,
/// `url[a][b]`) that many frameworks read as the same parameter.
pub fn name_matches(key: &str, name: &str) -> bool {
    if key.eq_ignore_ascii_case(name) {
        return true;
    }
    match key.split_once('[') {
        Some((base, brackets)) => {
            base.eq_ignore_ascii_case(name)
                && brackets.ends_with(']')
                && brackets.split('[').all(|part| {
                    part.strip_suffix(']')
                        .is_some_and(|i| !i.contains([']', '[']))
                })
        }
        None => false,
    }
}

/// The most strings that one source may hold before it counts as a target.
const MAX_VALUES: usize = 64;
/// How deep below the named member the strings are read.
const MAX_VALUE_DEPTH: usize = 8;

/// Whether a value of a JSON body, found by pointer, is a target. Member
/// names compare without regard to case, as many applications read them,
/// and every member that matches is read, so `URL` next to `url` is two
/// values. Every string and number below the member counts, in arrays and
/// in nested objects. More values than the bound, or a deeper one, count as
/// a target.
pub fn json_is_target(root: &serde_json::Value, pointer: &str) -> bool {
    let mut nodes = vec![root];
    for raw in pointer
        .split('/')
        .skip(usize::from(pointer.starts_with('/')))
    {
        let segment = raw.replace("~1", "/").replace("~0", "~");
        let mut next = Vec::new();
        for node in nodes {
            match node {
                serde_json::Value::Object(map) => next.extend(
                    map.iter()
                        .filter(|(key, _)| name_matches(key, &segment))
                        .map(|(_, value)| value),
                ),
                serde_json::Value::Array(items) => {
                    if let Some(item) = segment.parse::<usize>().ok().and_then(|i| items.get(i)) {
                        next.push(item);
                    }
                }
                _ => {}
            }
        }
        if next.len() > MAX_VALUES {
            return true;
        }
        nodes = next;
    }
    let mut seen = 0;
    let mut stack: Vec<(&serde_json::Value, usize)> = nodes.into_iter().map(|n| (n, 0)).collect();
    while let Some((node, depth)) = stack.pop() {
        match node {
            serde_json::Value::Array(items) => {
                if depth >= MAX_VALUE_DEPTH {
                    return true;
                }
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            serde_json::Value::Object(map) => {
                if depth >= MAX_VALUE_DEPTH {
                    return true;
                }
                stack.extend(map.values().map(|item| (item, depth + 1)));
            }
            scalar => {
                seen += 1;
                // A number is never a URL: only a string is a target.
                let string = scalar.as_str();
                if seen > MAX_VALUES || string.is_some_and(is_target) {
                    return true;
                }
            }
        }
    }
    false
}

/// The text of a string or a number.
pub fn text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{is_target, name_matches};

    #[test]
    fn plain_targets_and_plain_outside_addresses() {
        for hit in [
            "http://127.0.0.1/",
            "http://169.254.169.254/latest",
            "http://localhost:8080/",
            "http://[::1]/",
            "//10.0.0.1/x",
        ] {
            assert!(is_target(hit), "{hit}");
        }
        for miss in [
            "http://example.com/",
            "https://203.0.113.9/",
            "hello world",
            "http://example.com/?next=%2Fhome",
            "http://example.com/100%25",
        ] {
            assert!(!is_target(miss), "{miss}");
        }
    }

    #[test]
    fn encoded_and_non_ascii_forms_of_an_internal_host() {
        for hit in [
            "http://169%EF%BC%8E254%EF%BC%8E169%EF%BC%8E254/",
            "http://\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}/",
            "http://\u{ff10}\u{ff58}\u{ff17}\u{ff46}.1/",
            "http://\u{2460}\u{2461}\u{2466}.0.0.1/",
            "http://\u{1d7d9}\u{1d7da}\u{1d7df}.0.0.1/",
            "http://127\u{ad}.0.0.1/",
            "http://127.0\u{200b}.0.1/",
            "http://127.0.0.1%0a/",
            "http://evil.example%09/",
            "http://evil.example%5c/",
            "http://evil.example%20/",
        ] {
            assert!(is_target(hit), "{hit:?}");
        }
    }

    #[test]
    fn long_leading_zeros_do_not_hide_an_address() {
        for hit in [
            "http://000000000000000000177.0.0.1/",
            "http://0x0000000000000000000007f.1/",
            "http://0x0000000000000000000007f000001/",
            "http://00000000000000000000000017700000001/",
        ] {
            assert!(is_target(hit), "{hit}");
        }
        // Above the range of an address it is not an address.
        assert!(!is_target("http://99999999999999999999999999/"));
        assert!(!is_target("http://0x1ffffffff/"));
    }

    #[test]
    fn json_source_reads_case_arrays_and_nested_values() {
        let hit = |json: &str, pointer: &str| {
            super::json_is_target(&serde_json::from_str(json).unwrap(), pointer)
        };
        assert!(hit(r#"{"URL":"http://127.0.0.1/"}"#, "/url"));
        assert!(hit(
            r#"{"url":["http://example.com/","http://127.0.0.1/"]}"#,
            "/url"
        ));
        assert!(hit(
            r#"{"url":{"a":{"b":"http://169.254.169.254/"}}}"#,
            "/url"
        ));
        assert!(hit(
            r#"{"url":"http://example.com/","Url":"http://[::1]/"}"#,
            "/url"
        ));
        assert!(hit(r#"{"a":[{"u":"http://127.0.0.1/"}]}"#, "/a/0/U"));
        // A number is never a target, a string with the same digits is.
        assert!(!hit(r#"{"url":2130706433}"#, "/url"));
        assert!(!hit(r#"{"url":0.5}"#, "/url"));
        assert!(hit(r#"{"url":"2130706433"}"#, "/url"));
        assert!(!hit(r#"{"url":["http://example.com/",true]}"#, "/url"));
        assert!(!hit(r#"{"other":"http://127.0.0.1/"}"#, "/url"));
        let many = format!(
            "{{\"url\":[{}]}}",
            vec!["\"http://example.com/\""; 65].join(",")
        );
        assert!(hit(&many, "/url"));
    }

    #[test]
    fn backslash_is_read_both_ways() {
        assert!(is_target("http://evil.example\\@127.0.0.1/"));
        assert!(is_target("http://127.0.0.1\\@evil.example/"));
        assert!(!is_target("http://evil.example\\@203.0.113.1/"));
    }

    #[test]
    fn a_value_still_encoded_after_the_last_round_is_a_target() {
        assert!(is_target("%252525252531%2537.0.0.1"));
        assert!(is_target("http://%2525252525%2532%2537.0.0.1/"));
        assert!(!is_target("http://example.com/%2525"));
    }

    #[test]
    fn more_forbidden_ranges_and_wrapping_schemes() {
        for hit in [
            "http://192.0.0.8/",
            "http://198.18.0.1/",
            "http://198.19.255.255/",
            "http://255.255.255.255/",
            "http://[2002:7f00:1::]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
            "jar:http://127.0.0.1/x!/",
            "view-source:http://169.254.169.254/",
            "jar:view-source:http://[::1]/",
        ] {
            assert!(is_target(hit), "{hit}");
        }
        for miss in [
            "http://198.20.0.1/",
            "http://[2002:cb00:7109::1]/",
            "jar:http://example.com/x!/",
        ] {
            assert!(!is_target(miss), "{miss}");
        }
    }

    #[test]
    fn honest_values_are_not_targets() {
        for miss in [
            "https://caf\u{e9}.com/",
            "https://m\u{fc}nchen.de",
            "/caf\u{e9}",
            "/\u{65e5}\u{672c}\u{8a9e}/page",
            "Zo\u{eb}",
            "100",
            "10:30",
            "/10/",
            "/10.0.0.1/x",
            "/localhost/page",
            "/2024/05/post",
            "2024/05/post",
            "hello w\u{f6}rld",
            "10.5",
            "0.75",
            "127.5",
            "10.30",
            "10.0",
            "192.168",
            "192.168.1",
            "internal",
            "local",
            "metadata",
            "instance-data",
            "10.5/x",
        ] {
            assert!(!is_target(miss), "{miss}");
        }
        for hit in [
            "http://2130706433/",
            "2130706433",
            "//10.1/",
            "//127.1",
            "http://10.5/",
            "http://192.168.1/",
            "http://internal/",
            "//local",
            "a@metadata",
            "10.0.0.5",
            "a.internal",
            "x.local",
            "http://0/",
            "http://100/",
            "localhost",
        ] {
            assert!(is_target(hit), "{hit}");
        }
    }

    #[test]
    fn each_class_of_look_alike_character_is_read() {
        // Both the mapping of this module (in front) and the UTS 46 mapping
        // of the `idna` crate on its own read every class below, except a
        // zero-width joiner, which `idna` refuses: that is a match as well.
        let host = |value: &str| {
            value
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_owned()
        };
        for (class, value) in [
            (
                "full-width digits",
                "http://\u{ff11}\u{ff12}\u{ff17}.0.0.1/",
            ),
            ("full-width dot", "http://127\u{ff0e}0.0.1/"),
            ("ideographic dot", "http://127\u{3002}0.0.1/"),
            ("circled digits", "http://\u{2460}\u{2461}\u{2466}.0.0.1/"),
            (
                "mathematical digits",
                "http://\u{1d7d9}\u{1d7da}\u{1d7df}.0.0.1/",
            ),
            ("soft hyphen", "http://127\u{ad}.0.0.1/"),
            ("zero width space", "http://127.0\u{200b}.0.1/"),
        ] {
            assert!(is_target(value), "{class}");
            assert_eq!(
                idna::domain_to_ascii(&host(value)).ok().as_deref(),
                Some("127.0.0.1"),
                "{class}"
            );
        }
        let joiner = "http://127.0\u{200d}.0.1/";
        assert!(is_target(joiner));
        assert!(idna::domain_to_ascii(&host(joiner)).is_err());
    }

    #[test]
    fn more_internal_forms() {
        for hit in [
            "http://127.0.0.1:80:80/",
            "http://localhost:80:80/",
            "http://0127.0.0.1/",
            "http://010.0.0.1/",
            "http://0127.0.0.09/",
            "http://a@127.0.0.1:80@evil.example/",
            "http://127.0.0.1@a@b@c@d@e@f@g@h@i/",
            "http://localhost.localdomain/",
            "http://ip6-localhost/",
            "http://IP6-LOOPBACK./",
            "http://app.localhost/",
            "http://db.internal/",
            "http://printer.local./",
            "http://metadata/",
            "http://instance-data/",
            "http://metadata.google.internal/",
            "http://[::ffff:0:127.0.0.1]/",
            "http://[::ffff:0:a9fe:a9fe]/",
        ] {
            assert!(is_target(hit), "{hit}");
        }
        for miss in [
            "http://example.com:80:80/",
            "http://0128.0.0.1.example/",
            "http://metadata.example/",
            "http://[::ffff:0:203.0.113.9]/",
        ] {
            assert!(!is_target(miss), "{miss}");
        }
    }

    #[test]
    fn names_with_array_brackets_are_the_same_name() {
        for key in ["url", "URL", "url[]", "url[0]", "Url[a][b]"] {
            assert!(name_matches(key, "url"), "{key}");
        }
        for key in ["urls", "url[", "url[]x", "url]", "xurl[]", "url[[]]"] {
            assert!(!name_matches(key, "url"), "{key}");
        }
    }

    #[test]
    fn what_a_decoding_produces_is_read_again() {
        // A full-width dot after one decoding, and after two.
        assert!(is_target("http://169%EF%BC%8E254%EF%BC%8E169%EF%BC%8E254/"));
        assert!(is_target(
            "http://169%25EF%25BC%258E254%25EF%25BC%258E169%25EF%25BC%258E254/"
        ));
        // A full-width slash that a decoding produces ends the host for a
        // reader that folds the text first: the address is the host.
        assert!(is_target("http://127.0.0.1%EF%BC%8F@evil.example/"));
        assert!(is_target("http://127.0.0.1%25EF%25BC%258F@evil.example/"));
    }

    #[test]
    fn a_full_width_delimiter_is_read_as_a_delimiter_and_as_a_character() {
        // A reader that splits the text as it is sees `evil.example／` as the
        // user information and the address as the host. One that folds the
        // text first sees the host `evil.example`. Either is enough.
        for hit in [
            "http://evil.example\u{ff0f}@127.0.0.1/",
            "http://evil.example\u{ff03}@127.0.0.1/",
            "http://evil.example\u{ff1f}@169.254.169.254/",
            "http://evil.example%EF%BC%8F%40127.0.0.1/",
            "http://evil.example%25EF%25BC%258F%2540127.0.0.1/",
            "http://evil.example\u{ff0f}@localhost/",
            // The other way round: the address in front of the full-width
            // delimiter.
            "http://127.0.0.1\u{ff0f}@evil.example/",
            "http://127.0.0.1\u{ff20}evil.example/",
            "http://127.0.0.1\u{ff1a}80/",
        ] {
            assert!(is_target(hit), "{hit:?}");
        }
        // An honest address with a full-width character in its path.
        for miss in [
            "https://example.com/\u{ff21}\u{ff22}",
            "https://example.com/a\u{ff0f}b",
            "https://example.com/?q=\u{ff20}home",
        ] {
            assert!(!is_target(miss), "{miss:?}");
        }
    }
}

#[cfg(test)]
mod address_forms {
    use super::*;

    fn flagged(values: &[&str]) {
        for value in values {
            assert!(is_target(value), "should be a target: {value:?}");
        }
    }

    fn clean_values(values: &[&str]) {
        for value in values {
            assert!(!is_target(value), "should not be a target: {value:?}");
        }
    }

    #[test]
    fn the_numeric_forms_of_loopback_and_the_unspecified_address_are_targets() {
        flagged(&[
            "http://2130706433/",
            "2130706433",
            "http://0x7f000001/",
            "http://0x7f.1/",
            "http://0177.0.0.1/",
            "http://017700000001/",
            "http://127.1/",
            "http://127.0.1/",
            "http://0/",
            "http://0.0.0.0/",
            "http://0X7F.0.0.1/",
            "http://0x7f.0x0.0x0.0x1/",
            "http://127.000.000.001/",
            "http://127.0.0.1./",
        ]);
    }

    #[test]
    fn the_forms_of_loopback_and_private_ranges_in_ipv6_are_targets() {
        flagged(&[
            "http://[::1]/",
            "[::1]",
            "::1",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[0:0:0:0:0:ffff:7f00:1]/",
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::7f00:1]/",
            "http://[fe80::1%25eth0]/",
            "http://[fe80::1%eth0]/",
            "http://[fd00:ec2::254]/",
            "http://[fc00::1]:8080/",
            "http://[fec0::1]/",
            "http://[::]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:a9fe:a9fe]/",
        ]);
        clean_values(&[
            "http://[2001:db8::1]/",
            "[2001:db8::1]",
            "http://[::ffff:8.8.8.8]/",
        ]);
    }

    #[test]
    fn the_metadata_address_and_the_shared_space_in_every_form_are_targets() {
        flagged(&[
            "169.254.169.254",
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254./",
            "http://0xa9fea9fe/",
            "http://2852039166/",
            "http://100.100.100.200/",
            "http://0251.0376.0251.0376/",
            "http://169.254.43.2/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://172.31.255.255/",
            "http://192.168.1.1/",
        ]);
    }

    #[test]
    fn both_readings_of_an_authority_are_read() {
        flagged(&[
            "http://127.0.0.1:80@evil.example/",
            "http://evil.example@127.0.0.1/",
            "http://127.0.0.1#@evil.example/",
            "http://127.0.0.1?@evil.example/",
            "http://user:pass@169.254.169.254/",
            "http://a@b@127.0.0.1/",
            "http://127.0.0.1@a@evil.example/",
            // A backslash ends the host for a browser and is part of the
            // user name for a library that follows RFC 3986.
            "http://evil.example\\@127.0.0.1/",
            "http://evil.example\\@169.254.169.254/latest",
            "http://127.0.0.1\\@evil.example/",
        ]);
        clean_values(&[
            "http://evil.example#@127.0.0.1/",
            "http://evil.example/@127.0.0.1/",
            "http://evil.example/?u=http://127.0.0.1",
        ]);
    }

    #[test]
    fn encodings_and_look_alike_characters_do_not_hide_a_target() {
        flagged(&[
            "http://\u{ff11}\u{ff12}\u{ff17}\u{ff0e}\u{ff10}\u{ff0e}\u{ff10}\u{ff0e}\u{ff11}/",
            "http://127\u{3002}0\u{3002}0\u{3002}1/",
            "http://127\u{ff61}0.0.1/",
            "http://\u{ff3b}\u{ff1a}\u{ff1a}1\u{ff3d}/",
            "http://127.0.0.1\t/",
            "http://127.0\n.0.1/",
            "http://127.0.0\r\n.1/",
            "  http://127.0.0.1/ ",
            "\u{1}\u{2}http://127.0.0.1/",
            "http://%31%32%37.0.0.1/",
            "http://127%2e0%2e0%2e1/",
            "http://%2531%2532%2537.0.0.1/",
            "http://%252531%252532%252537.0.0.1/",
            "http://0x7f%2e1/",
        ]);
    }

    #[test]
    fn names_and_schemes_that_mean_the_machine_itself_are_targets() {
        flagged(&[
            "localhost",
            "http://LOCALHOST./",
            "http://a.localhost/",
            "http://localhost:8080/admin",
            "http:127.0.0.1",
            "//127.0.0.1/",
            "127.0.0.1:8080",
            "ftp://127.0.0.1/",
            "gopher://127.0.0.1:6379/_INFO",
            "dict://127.0.0.1:11211/stats",
            "ldap://127.0.0.1/",
            "ws://127.0.0.1/",
            "http:///127.0.0.1/",
            "http:////127.0.0.1/",
        ]);
    }

    #[test]
    fn what_is_not_a_target_is_not_flagged() {
        clean_values(&[
            "https://example.com/",
            "203.0.113.5",
            "8.8.8.8",
            "172.32.0.1",
            "172.15.255.255",
            "192.169.0.1",
            "100.128.0.1",
            "100.63.255.255",
            "169.253.0.1",
            "169.255.0.1",
            "https://example.com/?next=http://example.org",
            "https://127.example.com/",
            "https://notlocalhost/",
            "https://localhost.example.com/",
            "https://example.com:8080@example.org/",
            "",
            " ",
            "plain text with no address",
            "https://[2001:db8::1]:8443/path",
        ]);
        // Padding cannot hide a target and cannot make a clean value a hit
        // below the bound.
        let long = format!("https://example.com/{}", "a".repeat(MAX_VALUE_BYTES - 20));
        assert_eq!(long.len(), MAX_VALUE_BYTES);
        assert!(!is_target(&long));
        assert!(is_target(&format!("{long}a")));
        let padded = format!("http://127.0.0.1/{}", "a".repeat(100));
        assert!(is_target(&padded));
    }

    #[test]
    fn a_plain_number_is_an_address_only_from_two_to_the_24th_or_with_a_mark() {
        // `10` is the address 0.0.0.10 for inet_aton, but a bare number
        // below 2^24 is a count or a year in a text, so it is not flagged
        // unless the value shows an authority (`http://10/`, `//10`).
        flagged(&["167772161", "2130706433", "http://10/", "//0", "http://0/"]);
        clean_values(&[
            "10",
            "0",
            "100",
            "16777215",
            "16777216000000",
            "99999999999",
            "4294967296",
        ]);
        // 2^32 does not fit an address: not read as one.
        assert_eq!(parse_v4("4294967296", true), None);
        assert_eq!(
            parse_v4("4294967295", true),
            Some(Ipv4Addr::new(255, 255, 255, 255))
        );
        assert_eq!(parse_v4("256.1", true), None);
        assert_eq!(parse_v4("1.2.3.4.5", true), None);
        assert_eq!(parse_v4("1..2", true), None);
        assert_eq!(parse_v4("08.1", true), None);
    }

    #[test]
    fn the_value_of_a_rule_is_a_string_or_a_number_and_nothing_else() {
        use serde_json::json;
        assert_eq!(text(&json!("http://x/")), Some("http://x/".into()));
        assert_eq!(text(&json!(2130706433)), Some("2130706433".into()));
        assert_eq!(text(&json!(1.5)), Some("1.5".into()));
        for other in [
            json!(null),
            json!(true),
            json!(["127.0.0.1"]),
            json!({"u": "127.0.0.1"}),
        ] {
            assert_eq!(text(&other), None, "{other}");
        }
        assert!(is_target(&text(&json!(2130706433)).unwrap()));
    }

    #[test]
    fn multicast_discard_local_nat64_and_the_file_scheme() {
        for hit in [
            "http://224.0.0.1/",
            "http://239.255.255.250/",
            "http://[ff02::1]/",
            "http://[ff00::]/",
            "http://[100::1]/",
            "http://[64:ff9b:1::7f00:1]/",
            "http://[64:ff9b:1:ffff::1]/",
            "file:///etc/passwd",
            "FILE:/etc/passwd",
            "file://localhost/etc/passwd",
            "jar:file:///tmp/x.jar!/",
            "view-source:file:///etc/hosts",
        ] {
            assert!(is_target(hit), "{hit}");
        }
        for miss in [
            "http://223.255.255.255/",
            "http://[fe00::1]/",
            "http://[100:0:0:1::1]/",
            "http://[64:ff9b:2::1]/",
            "http://example.com/file:/x",
            "profile:x",
        ] {
            assert!(!is_target(miss), "{miss}");
        }
    }

    #[test]
    fn bare_forms_that_command_line_fetchers_send_to_an_internal_address() {
        for hit in [
            "0x7f.1",
            "0X7F.0.1",
            "0177.1",
            "0177.0.0.1",
            "127.1:8080/admin",
            "0.0:80",
            "10.30:15",
            "169.254.1:80",
            "0x7f000001",
        ] {
            assert!(is_target(hit), "{hit}");
        }
        for miss in [
            "127.1",
            "10.5",
            "0.75",
            "4.5/5",
            "127.1/x",
            "10.5/x",
            "169.254.1",
            "0/",
            "0:8080",
            "10:30",
            "0.08",
            "0.08",
            "0.09",
            "05:30",
            "0",
            "metadata/computeMetadata/v1/",
            "metadata/x",
            "instance-data/latest/meta-data",
            "internal/x",
            "8.8:80",
            "10.30:123456",
            "10.30:",
        ] {
            assert!(!is_target(miss), "{miss}");
        }
    }

    #[test]
    fn file_is_a_scheme_only_when_a_place_follows_the_colon() {
        for hit in [
            "file:/etc/passwd",
            "file:///etc/passwd",
            "FILE:c:/x",
            "jar:file:/x",
            "File:x",
        ] {
            assert!(is_target(hit), "{hit}");
        }
        for miss in [
            "file: x",
            "File: report.pdf",
            "file:",
            "File:  ",
            "jar:file: x",
        ] {
            assert!(!is_target(miss), "{miss}");
        }
    }
}
