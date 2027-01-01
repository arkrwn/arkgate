//! Bot signals computed from the request head alone.
//! Experimental.
//!
//! Each signal is one yes or no answer from the headers of one request. No
//! state is kept, nothing is looked up and no order of headers is used. All
//! of them are hints: every header here is chosen by the client, and a
//! client that wants to look like a browser can send what a browser sends.
//! A rule combines them with other conditions, and nothing blocks by default.

use serde::{Deserialize, Serialize};

use crate::request::RequestView;

/// One signal that a rule can test with `bot "<name>"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Signal {
    /// The `User-Agent` header is absent or has only white space.
    NoUserAgent,
    /// The `User-Agent` names a well known automation tool or scanner.
    ToolUserAgent,
    /// The `User-Agent` says that the client is a browser, and `Accept` or
    /// `Accept-Language`, which every browser sends, is absent or empty.
    BrowserMissingHeaders,
    /// The `User-Agent` says that the client is a current Chromium or
    /// Firefox browser, and `Sec-Fetch-Site` or `Sec-Fetch-Mode` is absent.
    /// A browser leaves these out on a plain `http` address that is not
    /// local, so use this on a listener with TLS.
    BrowserMissingFetchMetadata,
}

impl Signal {
    /// The names, as a policy writes them.
    pub const ALL: [&'static str; 4] = [
        "no-user-agent",
        "tool-user-agent",
        "browser-missing-headers",
        "browser-missing-fetch-metadata",
    ];

    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "no-user-agent" => Self::NoUserAgent,
            "tool-user-agent" => Self::ToolUserAgent,
            "browser-missing-headers" => Self::BrowserMissingHeaders,
            "browser-missing-fetch-metadata" => Self::BrowserMissingFetchMetadata,
            _ => return None,
        })
    }
}

/// Only this many bytes of a `User-Agent` are looked at.
const MAX_AGENT_BYTES: usize = 512;

/// Tools that send a request without a browser, in lower case. Short on
/// purpose, written from general knowledge. A client can change its
/// `User-Agent` in one line, so this finds the careless, not the careful.
const TOOLS: [&str; 36] = [
    "curl/",
    "wget/",
    "libcurl",
    "python-requests",
    "python-urllib",
    "python-httpx",
    "aiohttp",
    "go-http-client",
    "okhttp",
    "java/",
    "apache-httpclient",
    "libwww-perl",
    "scrapy",
    "node-fetch",
    "axios/",
    "undici",
    "postmanruntime",
    "insomnia",
    "httpie",
    "headlesschrome",
    "phantomjs",
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "zgrab",
    "nuclei",
    "gobuster",
    "dirbuster",
    "wfuzz",
    "feroxbuster",
    "ffuf",
    "hydra",
    "burp",
    "zaproxy",
    "httpclient",
];

/// Evaluates one signal.
pub fn test(signal: Signal, request: &RequestView<'_>) -> bool {
    let agent = request
        .header("user-agent")
        .map(|agent| &agent[..floor(agent, MAX_AGENT_BYTES)]);
    match signal {
        Signal::NoUserAgent => agent.is_none_or(|agent| agent.trim().is_empty()),
        Signal::ToolUserAgent => agent.is_some_and(|agent| {
            let agent = agent.to_ascii_lowercase();
            TOOLS.iter().any(|tool| agent.contains(tool))
        }),
        Signal::BrowserMissingHeaders => {
            agent.and_then(browser).is_some()
                && (!filled(request, "accept") || !filled(request, "accept-language"))
        }
        Signal::BrowserMissingFetchMetadata => {
            let current = agent
                .and_then(browser)
                .is_some_and(|family| family.fetch_metadata);
            current && (!filled(request, "sec-fetch-site") || !filled(request, "sec-fetch-mode"))
        }
    }
}

/// The largest index at or below `limit` that is a character boundary.
fn floor(text: &str, limit: usize) -> usize {
    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn filled(request: &RequestView<'_>, name: &str) -> bool {
    request
        .header(name)
        .is_some_and(|value| !value.trim().is_empty())
}

struct Family {
    /// This version of the browser sends the fetch metadata headers.
    fetch_metadata: bool,
}

/// What the `User-Agent` claims, when it claims to be a browser. A tool
/// that is on the list above is not taken for a browser.
fn browser(agent: &str) -> Option<Family> {
    if !agent.starts_with("Mozilla/5.0") {
        return None;
    }
    let lower = agent.to_ascii_lowercase();
    if TOOLS.iter().any(|tool| lower.contains(tool)) {
        return None;
    }
    // The order matters: Edge and Opera also say Chrome, and Chrome also
    // says Safari.
    let version = |token: &str| -> Option<u32> {
        let rest = agent.split(token).nth(1)?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    };
    if agent.contains("CriOS/") || agent.contains("FxiOS/") {
        // Browsers on iOS use the engine of the system, which is not
        // checked here.
        return Some(Family {
            fetch_metadata: false,
        });
    }
    if let Some(version) = version("Edg/").or_else(|| version("OPR/")) {
        return Some(Family {
            fetch_metadata: version >= 80,
        });
    }
    if let Some(version) = version("Chrome/") {
        return Some(Family {
            fetch_metadata: version >= 80,
        });
    }
    if let Some(version) = version("Firefox/") {
        return Some(Family {
            fetch_metadata: version >= 90,
        });
    }
    if agent.contains("Safari/") || agent.contains("AppleWebKit/") {
        return Some(Family {
            fetch_metadata: false,
        });
    }
    None
}
