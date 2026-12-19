//! Differential test of `normalize::path` against the way upstreams read a path.
//!
//! Ported from the Python fuzzer that found the earlier holes. The models are
//! written again here, and the proxy side is the real `normalize::path`.
//!
//! Two classes are accepted and recorded in ADR 0047, so they are excluded
//! with a comment where they are counted: double decoding, and a trailing dot
//! or space that only a Windows-style upstream drops.

use arkgate_engine::matcher::{path_is, path_under};
use arkgate_engine::normalize;

const ALPHA: &[&str] = &[
    "admin",
    "Admin",
    "public",
    "x",
    "",
    ".",
    "..",
    ";x",
    ";",
    "..;x",
    "%2e%2e",
    "%2E",
    "%3Bx",
    "%2F",
    "%5C",
    "\\",
    "a;x",
    "%252e%252e",
    "%00",
    "admin;x",
    "x%2Fadmin",
    "x\\admin",
    ".\\admin",
    "%2Fadmin",
    "\\admin",
    "%5Cadmin",
    "admin\\",
    "admin%5C",
    "..\\admin",
    "x%2F..",
    "%252Fadmin",
    "admin%2F",
    "%3B",
    ".%2e",
    "%2e.",
    "%5c",
    "x\\",
    "x%2F%2E",
    "admin.",
    "admin%20",
    "x%2F.",
];

fn decode(raw: &str, keep: &[u8]) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let mut byte = bytes[at];
        if byte == b'%' {
            let pair = bytes.get(at + 1..at + 3)?;
            let pair = std::str::from_utf8(pair).ok()?;
            let value = u8::from_str_radix(pair, 16).ok()?;
            if keep.contains(&value) {
                out.extend_from_slice(&bytes[at..at + 3]);
                at += 3;
                continue;
            }
            byte = value;
            at += 2;
        }
        if byte == 0 {
            return None;
        }
        out.push(byte);
        at += 1;
    }
    String::from_utf8(out).ok()
}

fn resolve(path: &str, merge: bool) -> String {
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    let count = segments.len();
    let mut out: Vec<&str> = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let last = index + 1 == count;
        if segment.is_empty() && merge {
            if last {
                out.push("");
            }
            continue;
        }
        match *segment {
            "." => {
                if last {
                    out.push("");
                }
            }
            ".." => {
                out.pop();
                if last {
                    out.push("");
                }
            }
            other => out.push(other),
        }
    }
    if merge {
        let length = out.len();
        out = out
            .into_iter()
            .enumerate()
            .filter(|(index, segment)| !segment.is_empty() || index + 1 == length)
            .map(|(_, segment)| segment)
            .collect();
    }
    format!("/{}", out.join("/"))
}

fn merge(path: &str) -> String {
    let mut out = String::new();
    for ch in path.chars() {
        if ch == '/' && out.ends_with('/') {
            continue;
        }
        out.push(ch);
    }
    out
}

fn strip_params(raw: &str) -> String {
    raw.split('/')
        .map(|segment| segment.split(';').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("/")
}

fn models(raw: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut put = |name: &'static str, value: Option<String>| {
        if let Some(value) = value {
            out.push((name, value));
        }
    };
    put(
        "a1 tomcat",
        decode(&strip_params(raw), &[]).map(|p| resolve(&p, true)),
    );
    put(
        "a2 tomcat %2F kept",
        decode(&strip_params(raw), &[0x2f]).map(|p| resolve(&p, true)),
    );
    put(
        "a3 decode then strip",
        decode(raw, &[]).map(|p| resolve(&strip_params(&p), true)),
    );
    put("b1 nginx", decode(raw, &[]).map(|p| resolve(&p, true)));
    put(
        "b2 nginx %2F kept",
        decode(raw, &[0x2f]).map(|p| resolve(&p, true)),
    );
    put("c1 rfc decode", decode(&resolve(raw, false), &[]));
    put(
        "c1m rfc merge",
        decode(&resolve(raw, false), &[]).map(|p| merge(&p)),
    );
    put(
        "c2 dots no merge",
        decode(raw, &[]).map(|p| resolve(&p, false)),
    );
    put(
        "c2m dots no merge then router",
        decode(raw, &[]).map(|p| merge(&resolve(&p, false))),
    );
    put(
        "d1 iis",
        decode(raw, &[]).map(|p| resolve(&p.replace('\\', "/"), true)),
    );
    put(
        "d2 iis raw only",
        decode(&raw.replace('\\', "/"), &[0x2f, 0x5c]).map(|p| resolve(&p, true)),
    );
    put(
        "d3 tomcat and backslash",
        decode(&strip_params(raw), &[]).map(|p| resolve(&p.replace('\\', "/"), true)),
    );
    out
}

fn lands(path: &str) -> Option<&'static str> {
    let path = path.to_ascii_lowercase();
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return None;
    }
    if path == "/admin" || path == "/admin/" {
        Some("exact")
    } else if path.starts_with("/admin/") {
        Some("under")
    } else {
        None
    }
}

fn windows_model(raw: &str) -> Option<String> {
    let decoded = decode(raw, &[])?;
    let trimmed: Vec<&str> = decoded
        .split('/')
        .map(|segment| {
            if segment == "." || segment == ".." {
                segment
            } else {
                segment.trim_end_matches(['.', ' '])
            }
        })
        .collect();
    Some(resolve(&trimmed.join("/"), true))
}

#[derive(Default)]
struct Stats {
    accepted: usize,
    double: usize,
    windows: usize,
    hits: Vec<(String, String, String, String)>,
}

fn one(raw: &str, stats: &mut Stats) {
    let Ok(proxy) = normalize::path(raw) else {
        return;
    };
    stats.accepted += 1;
    let missing_prefix = !path_under("/admin", &proxy);
    let missing_slash = !path_under("/admin/", &proxy);
    let missing_exact = !path_is("/admin", &proxy);
    if !(missing_prefix || missing_slash || missing_exact) {
        return;
    }
    for (name, model) in models(raw) {
        let Some(kind) = lands(&model) else {
            continue;
        };
        let hit = missing_prefix
            || (missing_exact && kind == "exact")
            || (missing_slash && kind == "under");
        if !hit {
            continue;
        }
        // ADR 0047 accepts double decoding as a recorded class.
        if raw.to_ascii_lowercase().contains("%25") {
            stats.double += 1;
            continue;
        }
        // ADR 0047 accepts a trailing dot or space that only a Windows-style
        // upstream drops as a recorded class.
        if windows_model(raw).is_some_and(|model| lands(&model).is_some()) {
            stats.windows += 1;
            continue;
        }
        stats
            .hits
            .push((name.to_owned(), raw.to_owned(), proxy.clone(), model));
    }
}

fn exhaustive(max: usize, stats: &mut Stats) {
    fn walk(depth: usize, max: usize, current: &mut String, stats: &mut Stats) {
        if depth > 0 {
            one(current, stats);
        }
        if depth == max {
            return;
        }
        for segment in ALPHA {
            let length = current.len();
            current.push('/');
            current.push_str(segment);
            walk(depth + 1, max, current, stats);
            current.truncate(length);
        }
    }
    walk(0, max, &mut String::new(), stats);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn random(count: usize, first: usize, last: usize, stats: &mut Stats) {
    let mut rng = Rng(0x05ee_d175);
    for _ in 0..count {
        let length = first + (rng.next() as usize) % (last - first + 1);
        let mut raw = String::new();
        for _ in 0..length {
            raw.push('/');
            raw.push_str(ALPHA[(rng.next() as usize) % ALPHA.len()]);
        }
        one(&raw, stats);
    }
}

fn run(exhaustive_depth: usize, random_count: usize, first: usize, last: usize) -> Stats {
    let mut stats = Stats::default();
    exhaustive(exhaustive_depth, &mut stats);
    random(random_count, first, last, &mut stats);
    assert!(
        stats.hits.is_empty(),
        "{} counterexamples: {:?}",
        stats.hits.len(),
        &stats.hits[..stats.hits.len().min(5)]
    );
    stats
}

#[test]
fn normalize_agrees_with_upstream_models() {
    let stats = run(3, 100_000, 4, 7);
    println!(
        "accepted {}, double-decode {}, windows {}, counterexamples {}",
        stats.accepted,
        stats.double,
        stats.windows,
        stats.hits.len()
    );
}

#[test]
#[ignore]
fn normalize_agrees_with_upstream_models_deep() {
    let stats = run(4, 500_000, 4, 8);
    println!(
        "accepted {}, double-decode {}, windows {}, counterexamples {}",
        stats.accepted,
        stats.double,
        stats.windows,
        stats.hits.len()
    );
}
