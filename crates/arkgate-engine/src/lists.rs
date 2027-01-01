//! Address lists from files. Experimental.
//!
//! A list is a set of addresses and networks that an operator names in the
//! process file and a rule tests with `address in-list="<name>"`. This module
//! has no I/O: the proxy reads the files and hands the text to
//! [`AddressList::parse`], then installs the result with [`install`]. A
//! lookup walks one binary trie, so it costs at most 32 steps for IPv4 and
//! 128 for IPv6 and does not depend on how many entries the list has.
//!
//! The text format is plain: one entry per line. These forms are read, and
//! nothing else:
//!
//! - an address, `192.0.2.7` or `2001:db8::7`
//! - a network, `192.0.2.0/24` or `2001:db8::/32`
//! - one of those followed by white space, a comma, a semicolon or a hash
//!   and any text, so `192.0.2.0/24 ; SBL12345` and `192.0.2.7,note` work
//! - a blank line, or a line that starts with `#`, `;` or `//`, which is
//!   ignored
//!
//! A line that has none of these forms (a range `a-b`, a name, a CSV header)
//! is skipped and counted. A file with lines but no valid entry is refused
//! as a whole, so that an error page saved under the name of a block list can
//! never replace a good list with an empty one.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock, RwLock};

use ipnet::IpNet;

/// Most lists of one process.
pub const MAX_LISTS: usize = 8;
/// Most lines that one file may have, blank lines and comments included.
pub const MAX_LINES: usize = 200_000;
/// Largest file that is read, in bytes.
pub const MAX_FILE_BYTES: usize = 16 << 20;
/// Longest line that is read. A longer line is skipped.
pub const MAX_LINE_BYTES: usize = 256;
/// Most trie nodes of one list. A file that needs more is refused.
pub const MAX_NODES: usize = 3_000_000;
/// Longest name of a list.
pub const MAX_NAME_BYTES: usize = 64;

/// Whether `name` is a name that a list can have: 1 to 64 bytes of
/// `a-z`, `0-9`, `.`, `_` and `-`, starting with a letter or a digit.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=MAX_NAME_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !bytes[0].is_ascii_uppercase()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The short tag that a proxy publishes for a honeypot upstream instead of
/// its name, and that the admin role computes from the name in a policy to
/// compare: the first 8 bytes of SHA-256 over a fixed prefix and the name,
/// in hex. A metrics page then does not tell an attacker which upstream is
/// the trap.
pub fn honeypot_tag(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"arkgate-honeypot-tag-v1\0");
    hash.update(name.as_bytes());
    hash.finalize()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Why a file was refused as a whole. No variant carries file text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListError {
    TooLarge,
    NotText,
    TooManyLines,
    TooManyNodes,
    /// The file has lines but not one entry that could be read.
    NoEntries,
}

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the file is too large",
            Self::NotText => "the file is not UTF-8 text",
            Self::TooManyLines => "the file has too many lines",
            Self::TooManyNodes => "the entries need too much memory",
            Self::NoEntries => "the file has no entry that can be read",
        })
    }
}

impl std::error::Error for ListError {}

#[derive(Debug, Clone, Copy, Default)]
struct Node {
    /// Index of the child for bit 0 and bit 1. Zero is the root, so it
    /// means "no child" here.
    child: [u32; 2],
    /// Every address below this node is in the list.
    end: bool,
}

#[derive(Debug)]
struct Trie {
    nodes: Vec<Node>,
}

impl Default for Trie {
    fn default() -> Self {
        Self {
            nodes: vec![Node::default()],
        }
    }
}

impl Trie {
    /// Adds the first `len` bits of `bits`, which has `width` bits.
    /// Returns false when the node budget is spent.
    fn insert(&mut self, bits: u128, len: u8, width: u8, budget: usize) -> bool {
        let mut at = 0usize;
        for i in 0..len {
            if self.nodes[at].end {
                return true;
            }
            let bit = usize::from((bits >> (width - 1 - i)) & 1 == 1);
            let next = self.nodes[at].child[bit];
            at = if next == 0 {
                if self.nodes.len() >= budget {
                    return false;
                }
                let Ok(index) = u32::try_from(self.nodes.len()) else {
                    return false;
                };
                self.nodes.push(Node::default());
                self.nodes[at].child[bit] = index;
                index as usize
            } else {
                next as usize
            };
        }
        self.nodes[at].end = true;
        true
    }

    fn contains(&self, bits: u128, width: u8) -> bool {
        let mut at = 0usize;
        for i in 0..=width {
            let Some(node) = self.nodes.get(at) else {
                return false;
            };
            if node.end {
                return true;
            }
            if i == width {
                return false;
            }
            let bit = usize::from((bits >> (width - 1 - i)) & 1 == 1);
            match node.child[bit] {
                0 => return false,
                next => at = next as usize,
            }
        }
        false
    }
}

/// What reading a file found, for the metric and the log. Never a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Entries that were read, including those that a wider entry covers.
    pub entries: usize,
    /// Lines that were not blank, not comments and not read.
    pub skipped: usize,
}

/// A set of networks.
#[derive(Debug, Default)]
pub struct AddressList {
    v4: Trie,
    v6: Trie,
    counts: Counts,
}

impl AddressList {
    /// Reads the text of one file. Bounded in lines, line length and memory.
    pub fn parse(bytes: &[u8]) -> Result<Self, ListError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ListError::TooLarge);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ListError::NotText)?;
        let mut list = Self::default();
        let mut content = 0usize;
        for (number, line) in text.lines().enumerate() {
            if number >= MAX_LINES {
                return Err(ListError::TooManyLines);
            }
            let line = if number == 0 {
                line.strip_prefix('\u{feff}').unwrap_or(line)
            } else {
                line
            };
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
                continue;
            }
            content += 1;
            match entry(line) {
                Some(net) => {
                    list.add(net)?;
                    list.counts.entries += 1;
                }
                None => list.counts.skipped += 1,
            }
        }
        if content > 0 && list.counts.entries == 0 {
            return Err(ListError::NoEntries);
        }
        Ok(list)
    }

    fn add(&mut self, net: IpNet) -> Result<(), ListError> {
        let ok = match net {
            IpNet::V4(net) => self.v4.insert(
                u128::from(u32::from(net.network())),
                net.prefix_len(),
                32,
                MAX_NODES,
            ),
            IpNet::V6(net) => {
                self.v6
                    .insert(u128::from(net.network()), net.prefix_len(), 128, MAX_NODES)
            }
        };
        if ok {
            Ok(())
        } else {
            Err(ListError::TooManyNodes)
        }
    }

    /// Whether the address is in one of the networks. An IPv4 address that
    /// is written as IPv6 is the same address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => self.v4.contains(u128::from(u32::from(ip)), 32),
            IpAddr::V6(ip) => self.v6.contains(u128::from(ip), 128),
        }
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }
}

/// One entry of a line, or none when the line has no readable form.
fn entry(line: &str) -> Option<IpNet> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let end = line
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '#'))
        .unwrap_or(line.len());
    let token = &line[..end];
    let net = if token.contains('/') {
        token.parse::<IpNet>().ok()?
    } else {
        IpNet::from(token.parse::<IpAddr>().ok()?)
    };
    let net = net.trunc();
    // An IPv4 network that is written as IPv6 is the IPv4 network.
    if let IpNet::V6(v6) = net
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.network().to_ipv4_mapped()
    {
        return ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96)
            .ok()
            .map(IpNet::V4);
    }
    Some(net)
}

fn registry() -> &'static RwLock<HashMap<String, Arc<AddressList>>> {
    static LISTS: OnceLock<RwLock<HashMap<String, Arc<AddressList>>>> = OnceLock::new();
    LISTS.get_or_init(Default::default)
}

/// Installs or replaces the list `name`. Returns false for a name that is
/// not valid, or for a ninth list.
pub fn install(name: &str, list: Arc<AddressList>) -> bool {
    if !valid_name(name) {
        return false;
    }
    let Ok(mut map) = registry().write() else {
        return false;
    };
    if !map.contains_key(name) && map.len() >= MAX_LISTS {
        return false;
    }
    map.insert(name.to_owned(), list);
    true
}

/// The list `name`, when the process has one.
pub fn get(name: &str) -> Option<Arc<AddressList>> {
    registry().read().ok()?.get(name).cloned()
}

/// Whether the list `name` has the address. A list that the process does not
/// have has no address: a rule that uses it on its own never matches.
pub fn contains(name: &str, ip: IpAddr) -> bool {
    registry()
        .read()
        .ok()
        .and_then(|map| map.get(name).map(|list| list.contains(ip)))
        .unwrap_or(false)
}

/// The names of the lists that the policy tests, sorted and without
/// repeats. The proxy refuses a policy that names a list it does not have.
pub fn referenced(policy: &crate::ir::CompiledPolicy) -> Vec<String> {
    use crate::ir::{Condition, Predicate};
    fn walk(condition: &Condition, names: &mut Vec<String>) {
        match condition {
            Condition::All(items) | Condition::Any(items) => {
                items.iter().for_each(|item| walk(item, names));
            }
            Condition::Not(item) => walk(item, names),
            Condition::Test(Predicate::AddressList { name }) => names.push(name.clone()),
            Condition::Test(_) => {}
        }
    }
    let mut names = Vec::new();
    let rules = policy
        .rules
        .iter()
        .chain(policy.routes.iter().flat_map(|route| &route.rules));
    rules.for_each(|rule| walk(&rule.when, &mut names));
    policy
        .exceptions
        .iter()
        .for_each(|exception| walk(&exception.when, &mut names));
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(text: &str) -> AddressList {
        AddressList::parse(text.as_bytes()).unwrap()
    }

    fn has(list: &AddressList, ip: &str) -> bool {
        list.contains(ip.parse().unwrap())
    }

    #[test]
    fn a_network_holds_its_first_and_last_address_and_not_the_next_one() {
        let l = list("192.0.2.0/24\n2001:db8::/32\n198.51.100.7\n2001:db8:ffff::1/128\n");
        for yes in [
            "192.0.2.0",
            "192.0.2.255",
            "192.0.2.77",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "198.51.100.7",
            "2001:db8:ffff::1",
        ] {
            assert!(has(&l, yes), "{yes}");
        }
        for no in [
            "192.0.1.255",
            "192.0.3.0",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "198.51.100.6",
            "198.51.100.8",
            "::1",
            "0.0.0.0",
        ] {
            assert!(!has(&l, no), "{no}");
        }
        assert_eq!(
            l.counts(),
            Counts {
                entries: 4,
                skipped: 0
            }
        );
    }

    #[test]
    fn the_whole_space_and_one_address_are_the_two_ends_of_the_prefix() {
        let all = list("0.0.0.0/0\n");
        assert!(has(&all, "1.2.3.4") && has(&all, "255.255.255.255") && has(&all, "0.0.0.0"));
        assert!(!has(&all, "2001:db8::1"), "the IPv6 space is another list");
        let all6 = list("::/0\n");
        assert!(has(&all6, "2001:db8::1") && has(&all6, "::1"));
        assert!(!has(&all6, "1.2.3.4"));
        let one = list("192.0.2.7/32\n::1/128\n");
        assert!(has(&one, "192.0.2.7") && has(&one, "::1"));
        assert!(!has(&one, "192.0.2.6") && !has(&one, "192.0.2.8") && !has(&one, "::2"));
    }

    #[test]
    fn host_bits_are_cleared_and_a_nested_network_changes_nothing() {
        let l = list("192.0.2.7/24\n192.0.2.128/25\n192.0.2.9\n");
        assert!(has(&l, "192.0.2.0") && has(&l, "192.0.2.200") && has(&l, "192.0.2.9"));
        assert!(!has(&l, "192.0.3.0"));
        // The wide one first, then the narrow ones: the same answers.
        let again = list("192.0.2.9\n192.0.2.128/25\n192.0.2.7/24\n");
        for ip in [
            "192.0.2.0",
            "192.0.2.9",
            "192.0.2.200",
            "192.0.3.0",
            "192.0.1.255",
        ] {
            assert_eq!(has(&l, ip), has(&again, ip), "{ip}");
        }
        assert_eq!(l.counts().entries, 3);
    }

    #[test]
    fn an_ipv4_client_written_as_ipv6_is_the_same_client() {
        let l = list("192.0.2.0/24\n198.51.100.7\n");
        assert!(has(&l, "::ffff:192.0.2.1") && has(&l, "::ffff:c000:201"));
        assert!(has(&l, "::ffff:198.51.100.7"));
        assert!(!has(&l, "::ffff:192.0.3.1") && !has(&l, "::ffff:198.51.100.8"));
        // And an entry that is written as IPv6 is the IPv4 entry.
        let mapped = list("::ffff:192.0.2.1\n::ffff:198.51.100.0/120\n");
        assert!(has(&mapped, "192.0.2.1") && has(&mapped, "::ffff:192.0.2.1"));
        assert!(has(&mapped, "198.51.100.200") && !has(&mapped, "198.51.101.0"));
        assert!(!has(&mapped, "192.0.2.2"));
        // The whole mapped range is the whole IPv4 space.
        let space = list("::ffff:0:0/96\n");
        assert!(has(&space, "203.0.113.9") && has(&space, "::ffff:203.0.113.9"));
        assert!(!has(&space, "2001:db8::9"));
        // A mapped /128 in the list does not cover its neighbour.
        let single = list("::ffff:192.0.2.1/128\n");
        assert!(has(&single, "192.0.2.1") && !has(&single, "192.0.2.0"));
    }

    #[test]
    fn comments_bom_line_ends_and_notes_are_read_the_documented_way() {
        let text = "\u{feff}# header\r\n; another\r\n// third\r\n\r\n\
                    192.0.2.0/24 ; SBL12345\r\n198.51.100.7,note\n203.0.113.1 # trailing\n\
                    2001:db8::7\tnote\n  192.0.2.200  \n";
        let l = list(text);
        assert_eq!(
            l.counts(),
            Counts {
                entries: 5,
                skipped: 0
            }
        );
        for ip in [
            "192.0.2.9",
            "198.51.100.7",
            "203.0.113.1",
            "2001:db8::7",
            "192.0.2.200",
        ] {
            assert!(has(&l, ip), "{ip}");
        }
        // A byte order mark only counts on the first line.
        let l = AddressList::parse("192.0.2.1\n\u{feff}198.51.100.1\n".as_bytes()).unwrap();
        assert_eq!(
            l.counts(),
            Counts {
                entries: 1,
                skipped: 1
            }
        );
        assert!(!has(&l, "198.51.100.1"));
    }

    #[test]
    fn lines_without_an_address_are_skipped_and_counted_and_never_widen_a_list() {
        let text = "ip,reason\n192.0.2.1-192.0.2.9\nexample.com\n192.0.2.1\n\
                    192.0.2.0/33\n192.0.2.0/-1\n2001:db8::/129\n999.1.1.1\n\
                    192.0.2.0/24x\n1.2.3.4/\n/24\n*\n0\n0x7f000001\n127.1\n";
        let l = list(text);
        assert_eq!(l.counts().entries, 1);
        assert_eq!(l.counts().skipped, 14);
        assert!(has(&l, "192.0.2.1"));
        for no in [
            "192.0.2.2",
            "192.0.2.5",
            "0.0.0.0",
            "127.0.0.1",
            "1.2.3.4",
            "127.0.0.2",
        ] {
            assert!(!has(&l, no), "{no}");
        }
        // A line that is too long is skipped, one at the bound is read.
        let long = format!("192.0.2.9 {}", "x".repeat(MAX_LINE_BYTES));
        assert_eq!(list(&format!("{long}\n192.0.2.1\n")).counts().skipped, 1);
        let exact = format!("192.0.2.9 {}", "x".repeat(MAX_LINE_BYTES - 10));
        assert_eq!(exact.len(), MAX_LINE_BYTES);
        assert_eq!(list(&exact).counts().entries, 1);
        assert!(!has(&list(&format!("{long}\n192.0.2.1\n")), "192.0.2.9"));
    }

    #[test]
    fn a_file_that_is_not_a_list_is_refused_whole() {
        let page = "<!DOCTYPE html>\n<html><body>Too many requests</body></html>\n";
        assert_eq!(
            AddressList::parse(page.as_bytes()).unwrap_err(),
            ListError::NoEntries
        );
        assert_eq!(
            AddressList::parse(b"a\0b\n192.0.2.1\0\n").unwrap_err(),
            ListError::NoEntries
        );
        assert_eq!(
            AddressList::parse(&[0xff, 0xfe, b'\n', b'1']).unwrap_err(),
            ListError::NotText
        );
        // An empty file and a file of comments are an empty list.
        for empty in ["", "\n\n", "# nothing\n; at all\n// here\n", "\u{feff}"] {
            let l = list(empty);
            assert_eq!(l.counts(), Counts::default());
            assert!(!has(&l, "192.0.2.1") && !has(&l, "::1"));
        }
        // A NUL in the middle of an entry does not end the line early.
        let l = list("192.0.2.1\n192.0.2.2\0 ; x\n");
        assert!(has(&l, "192.0.2.1") && !has(&l, "192.0.2.2"));
        // The messages carry no text of the file.
        for error in [
            ListError::TooLarge,
            ListError::NotText,
            ListError::TooManyLines,
            ListError::TooManyNodes,
            ListError::NoEntries,
        ] {
            assert!(!error.to_string().contains("html"));
        }
    }

    #[test]
    fn the_bounds_of_a_file_hold_at_the_edge_and_one_over() {
        let lines = |count: usize| "192.0.2.1\n".repeat(count);
        assert!(AddressList::parse(lines(MAX_LINES).as_bytes()).is_ok());
        assert_eq!(
            AddressList::parse(lines(MAX_LINES + 1).as_bytes()).unwrap_err(),
            ListError::TooManyLines
        );
        // Comments and blank lines count as lines.
        let mixed = format!("{}{}", "#\n".repeat(MAX_LINES), "192.0.2.1\n");
        assert_eq!(
            AddressList::parse(mixed.as_bytes()).unwrap_err(),
            ListError::TooManyLines
        );
        let bytes = |len: usize| {
            let mut text = vec![b'#'; len];
            for at in (0..len).step_by(100).skip(1) {
                text[at] = b'\n';
            }
            text
        };
        assert!(AddressList::parse(&bytes(MAX_FILE_BYTES)).is_ok());
        assert_eq!(
            AddressList::parse(&bytes(MAX_FILE_BYTES + 1)).unwrap_err(),
            ListError::TooLarge
        );
    }

    #[test]
    fn a_file_that_needs_too_many_trie_nodes_is_refused_and_does_not_grow() {
        // Addresses that share no prefix beyond a few bits need about 128
        // nodes each: 200000 of them are more than the 3 million nodes.
        let mut text = String::new();
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..40_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let other = state.rotate_left(29);
            text.push_str(&format!(
                "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}\n",
                state >> 48,
                (state >> 32) & 0xffff,
                (state >> 16) & 0xffff,
                state & 0xffff,
                other >> 48,
                (other >> 32) & 0xffff,
                (other >> 16) & 0xffff,
                other & 0xffff
            ));
        }
        assert_eq!(
            AddressList::parse(text.as_bytes()).unwrap_err(),
            ListError::TooManyNodes
        );
        // The same number of IPv4 addresses fits: 32 levels at most.
        let v4: String = (0..40_000u32)
            .map(|i| {
                format!(
                    "{}\n",
                    std::net::Ipv4Addr::from(i.wrapping_mul(2_654_435_761))
                )
            })
            .collect();
        assert_eq!(
            AddressList::parse(v4.as_bytes()).unwrap().counts().entries,
            40_000
        );
    }

    #[test]
    fn a_name_has_a_fixed_form_and_a_missing_list_holds_nobody() {
        for good in [
            "blocklist",
            "a",
            "9lists",
            "tor.exit-nodes_1",
            &"a".repeat(64),
        ] {
            assert!(valid_name(good), "{good}");
        }
        for bad in [
            "",
            "Blocklist",
            "-a",
            ".a",
            "_a",
            "a b",
            "a/b",
            "../x",
            "a\n",
            "é",
            &"a".repeat(65),
            "a\0",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(!contains(
            "no-such-list-in-this-process",
            "192.0.2.1".parse().unwrap()
        ));
        assert!(!install("Bad Name", Arc::new(AddressList::default())));
        assert!(get("no-such-list-in-this-process").is_none());
    }
}
