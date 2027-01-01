//! Syslog destinations.
//!
//! A socket to a host and a port is never something that a person can make
//! from the web UI, since it would let an account make the admin server talk to
//! any port of the network. So a syslog destination is declared in the
//! process file, at most four of them, and the web UI only names one. This
//! file holds what a declaration says, the messages of RFC 5424 (with the
//! framing of RFC 6587 for streams) and the three transports.
//!
//! Every value that reaches a message is cleaned first: no control
//! character, no line break, a bound on its length. Then the escapes of the
//! place it goes to are applied: the structured data of RFC 5424, the header
//! and the extension of CEF, or JSON. They are small functions with tests that
//! try to inject a second message, a forged header and a forged element.

use crate::Result;
use arkgate_state::deadline::Deadline;
use openssl::{
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::X509,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    io::Write,
    net::{SocketAddr, ToSocketAddrs, UdpSocket},
    path::{Path, PathBuf},
    time::Duration,
};

/// At most this many declarations.
pub const MAX_SYSLOG: usize = 4;
/// What a datagram holds. The least that every path carries is 576 bytes of
/// IPv4, and RFC 5426 asks receivers for 480 bytes, so this is a safe size
/// for ordinary networks and is marked when a message is cut to it.
pub const DATAGRAM: usize = 1200;
/// The longest message of a stream. A longer one is cut and marked.
pub const FRAME: usize = 8192;
/// The most that one value gets in a message.
const VALUE: usize = 240;
/// All time of one delivery: lookup is not covered, connection, handshake
/// and writes are.
const TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT: Duration = Duration::from_millis(2500);
/// What marks a message that was cut.
pub const CUT: &str = "[cut]";
/// The enterprise number of the structured data element. 32473 is the one
/// that RFC 5612 sets aside for examples and documentation.
const ELEMENT: &str = "arkgate@32473";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tls,
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Form {
    /// The event as JSON in the message part.
    #[default]
    Json,
    /// One line of Common Event Format.
    Cef,
    /// One line of Log Event Extended Format 2.0, with `^` between its
    /// fields.
    Leef,
}

/// One `syslog` node of the process file of the admin server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Settings {
    /// The name that the web UI uses for it.
    pub name: String,
    /// `host:port`, or `[address]:port` for IPv6.
    pub address: String,
    #[serde(default)]
    pub transport: Transport,
    /// Authorities for the certificate of the server, for `tls`. There is no
    /// setting that turns the check of the certificate off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    #[serde(default = "local0")]
    pub facility: String,
    #[serde(default = "arkgate")]
    pub app: String,
    #[serde(default)]
    pub form: Form,
    /// The kinds of event that go to it, as a list with commas. All four
    /// without it. The audit log goes to it when the web UI says so.
    #[serde(default = "kinds")]
    pub events: String,
}

fn local0() -> String {
    "local0".into()
}
fn arkgate() -> String {
    "arkgate".into()
}
fn kinds() -> String {
    "change,proxy,account,alert".into()
}

const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

fn facility(name: &str) -> Option<u8> {
    FACILITIES
        .iter()
        .position(|one| *one == name)
        .and_then(|at| u8::try_from(at).ok())
}

/// Splits `host:port`. The host is a name of letters, digits, dots and
/// hyphens, or an IP address, with brackets for IPv6.
pub fn split(address: &str) -> Option<(String, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    let digits = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| digits && *port > 0)?;
    let host = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(inner) => inner.parse::<std::net::Ipv6Addr>().ok().map(|_| inner)?,
        None => host,
    };
    let name = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    (!host.is_empty() && host.len() <= 253 && (host.chars().all(name) || host.contains(':')))
        .then(|| (host.to_string(), port))
}

impl Settings {
    /// The kinds of event, in the order of the list.
    pub fn kinds(&self) -> Vec<String> {
        self.events
            .split(',')
            .map(|one| one.trim().to_string())
            .filter(|one| !one.is_empty())
            .collect()
    }

    pub fn validate(&self) -> Result<()> {
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-_".contains(c);
        if self.name.is_empty() || self.name.len() > 32 || !self.name.chars().all(plain) {
            return Err("a syslog name has 1 to 32 characters of a to z, 0 to 9, dot, hyphen and underscore".into());
        }
        if split(&self.address).is_none() {
            return Err("a syslog address is host:port with a port from 1 to 65535".into());
        }
        if facility(&self.facility).is_none() {
            return Err("a syslog facility is one of kern, user, mail, daemon, auth, syslog, lpr, news, uucp, cron, authpriv, ftp, ntp, audit, alert, clock, local0 to local7".into());
        }
        let printable = |c: char| c.is_ascii_graphic();
        if self.app.is_empty() || self.app.len() > 48 || !self.app.chars().all(printable) {
            return Err(
                "a syslog app name has 1 to 48 printable characters without a space".into(),
            );
        }
        if self.ca.is_some() && self.transport != Transport::Tls {
            return Err("a syslog ca belongs to the transport tls".into());
        }
        let kinds = self.kinds();
        let known = kinds
            .iter()
            .all(|k| crate::hooks::KINDS.contains(&k.as_str()));
        let mut once = kinds.clone();
        once.sort();
        once.dedup();
        if !known || once.len() != kinds.len() {
            return Err("syslog events is a list of change, proxy, account and alert".into());
        }
        Ok(())
    }
}

/// A line of the audit log or an event, ready to be a message.
pub struct Record {
    pub time: u64,
    /// `audit` or the kind of the event.
    pub kind: String,
    /// The action of the audit entry, or the name of the event.
    pub name: String,
    pub who: String,
    pub target: String,
    pub detail: String,
    /// Only for a destination that the process file declared.
    pub peer: Option<String>,
    pub id: String,
}

/// Turns control characters into spaces and cuts a value, with a marker.
pub fn clean(text: &str, most: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .take(most + 1)
        .collect();
    if out.chars().count() > most {
        out = out.chars().take(most.saturating_sub(3)).collect();
        out.push_str("...");
    }
    out
}

/// The value of a parameter of structured data: `\`, `"` and `]` escaped
/// (RFC 5424, section 6.3.3).
pub fn sd_value(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '"' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A field of the header of CEF: `\` and `|` escaped.
pub fn cef_header(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '|') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The value of a field of the extension of CEF: `\` and `=` escaped.
/// A line break would be `\n`, and `clean` has taken those out already.
pub fn cef_ext(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A field of the header of LEEF. The form has no escape for `|`, so it
/// becomes `_`.
pub fn leef_header(text: &str) -> String {
    text.replace('|', "_")
}

/// The value of a field of LEEF. The form has no escape for the character
/// between fields, so a `^` in a value becomes a space, and a forged field
/// cannot follow it.
pub fn leef_value(text: &str) -> String {
    text.replace('^', " ")
}

/// A name of the header (HOSTNAME, APP-NAME, MSGID) is printable ASCII
/// without a space, and at most `most` long. Anything else becomes `_`.
fn header_word(text: &str, most: usize) -> String {
    let word: String = text
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .take(most)
        .collect();
    if word.is_empty() { "-".into() } else { word }
}

/// `2026-12-27T10:11:12Z` for seconds since 1970.
pub fn rfc3339(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let rest = seconds % 86_400;
    // Days since 1970-01-01 to a date of the proleptic Gregorian calendar.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// 4 for what asks for a look (an alert that fires, a proxy that does not
/// answer, a gap in the stream), 6 for the rest.
fn severity(record: &Record) -> u8 {
    let words = [
        "fired",
        "unreachable",
        "refused",
        "failing",
        "gap",
        "failed",
    ];
    if words.iter().any(|word| record.name.contains(word)) {
        4
    } else {
        6
    }
}

/// The message of RFC 5424 for a record, without the framing.
pub fn message(settings: &Settings, record: &Record, process: u32) -> String {
    let who = clean(&record.who, 80);
    let name = clean(&record.name, 64);
    let target = clean(&record.target, 200);
    let detail = clean(&record.detail, VALUE * 2);
    let peer = record.peer.as_deref().map(|peer| clean(peer, 64));
    let severity = severity(record);
    let priority = u16::from(facility(&settings.facility).unwrap_or(16)) * 8 + u16::from(severity);
    let mut element = format!(
        "[{ELEMENT} kind=\"{}\" who=\"{}\" action=\"{}\" target=\"{}\" id=\"{}\"",
        sd_value(&clean(&record.kind, 32)),
        sd_value(&who),
        sd_value(&name),
        sd_value(&target),
        sd_value(&clean(&record.id, 64)),
    );
    if let Some(peer) = &peer {
        element.push_str(&format!(" peer=\"{}\"", sd_value(peer)));
    }
    element.push(']');
    let body = match settings.form {
        Form::Json => {
            let mut event = json!({"time": record.time, "kind": clean(&record.kind, 32),
                "event": name, "who": who, "target": target, "detail": detail,
                "id": clean(&record.id, 64)});
            if let Some(peer) = &peer {
                event["peer"] = json!(peer);
            }
            event.to_string()
        }
        Form::Cef => {
            let level = if severity <= 4 { 6 } else { 3 };
            let mut extension = format!(
                "rt={} suser={} act={} cs1Label=target cs1={} msg={} externalId={}",
                record.time.saturating_mul(1000),
                cef_ext(&who),
                cef_ext(&name),
                cef_ext(&target),
                cef_ext(&detail),
                cef_ext(&clean(&record.id, 64)),
            );
            if let Some(peer) = &peer {
                extension.push_str(&format!(" src={}", cef_ext(peer)));
            }
            format!(
                "CEF:0|Arkgate|Arkgate|{}|{}|{}|{level}|{extension}",
                cef_header(env!("CARGO_PKG_VERSION")),
                cef_header(&name),
                cef_header(&clean(&format!("{} {}", record.kind, name), 96)),
            )
        }
        Form::Leef => {
            // 1 to 10, as the form counts it.
            let level = if severity <= 4 { 7 } else { 3 };
            let mut fields = format!(
                "devTime={}^devTimeFormat=yyyy-MM-dd'T'HH:mm:ssX^cat={}^sev={level}^usrName={}^resource={}^msg={}^eventId={}",
                rfc3339(record.time),
                leef_value(&clean(&record.kind, 32)),
                leef_value(&who),
                leef_value(&target),
                leef_value(&detail),
                leef_value(&clean(&record.id, 64)),
            );
            if let Some(peer) = &peer {
                fields.push_str(&format!("^src={}", leef_value(peer)));
            }
            format!(
                "LEEF:2.0|Arkgate|Arkgate|{}|{}|^|{fields}",
                leef_header(env!("CARGO_PKG_VERSION")),
                leef_header(&name),
            )
        }
    };
    format!(
        "<{priority}>1 {} - {} {process} {} {element} {body}",
        rfc3339(record.time),
        header_word(&settings.app, 48),
        header_word(&name, 32),
    )
}

/// A message that fits `most` bytes, cut at a character and marked when it
/// is longer. The header and the element stay whole when they fit.
pub fn fit(message: &str, most: usize) -> String {
    if message.len() <= most {
        return message.to_string();
    }
    let room = most.saturating_sub(CUT.len() + 1);
    let mut end = room;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} {CUT}", &message[..end])
}

/// The message as a stream carries it, with the length in front (octet
/// counting, RFC 6587 section 3.4.1).
pub fn frame(message: &str) -> Vec<u8> {
    let message = fit(message, FRAME);
    let mut out = format!("{} ", message.len()).into_bytes();
    out.extend_from_slice(message.as_bytes());
    out
}

/// What a declaration is, ready to send to: the connector of TLS is built
/// once, with the authorities of the file.
pub struct Declared {
    pub settings: Settings,
    tls: Option<SslConnector>,
}

impl Declared {
    pub fn open(settings: Settings) -> Result<Self> {
        let tls = if settings.transport == Transport::Tls {
            let mut builder = SslConnector::builder(SslMethod::tls())?;
            builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
            if let Some(file) = &settings.ca {
                for cert in X509::stack_from_pem(&std::fs::read(file)?)? {
                    builder.cert_store_mut().add_cert(cert)?;
                }
            }
            Some(builder.build())
        } else {
            None
        };
        Ok(Self { settings, tls })
    }

    /// Sends messages in one connection, or one datagram each. The texts of
    /// the errors are fixed: they carry no name, no address and no answer.
    pub fn send(&self, messages: &[String]) -> std::result::Result<(), String> {
        let (host, port) = split(&self.settings.address)
            .ok_or_else(|| "The address of the syslog server is not valid.".to_string())?;
        let found: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| "The address of the syslog server was not found.".to_string())?
            .take(3)
            .collect();
        if found.is_empty() {
            return Err("The address of the syslog server was not found.".into());
        }
        if self.settings.transport == Transport::Udp {
            return datagrams(&found[0], messages);
        }
        let deadline = Deadline::new(TIMEOUT);
        let stream = deadline
            .connect_any(&found, CONNECT)
            .map_err(|_| "The syslog server did not accept a connection.".to_string())?;
        let failed = |_| "The connection to the syslog server failed.".to_string();
        let frames: Vec<u8> = messages.iter().flat_map(|m| frame(m)).collect();
        match &self.tls {
            Some(tls) => {
                let mut stream = tls.connect(&host, stream).map_err(|_| {
                    "The certificate of the syslog server was not accepted.".to_string()
                })?;
                stream.write_all(&frames).map_err(failed)?;
                stream.flush().map_err(failed)?;
                // A close notice, so that the last frame is not cut.
                let _ = stream.shutdown();
                Ok(())
            }
            None => {
                let mut stream = stream;
                stream.write_all(&frames).map_err(failed)?;
                stream.flush().map_err(failed)
            }
        }
    }
}

fn datagrams(to: &SocketAddr, messages: &[String]) -> std::result::Result<(), String> {
    let local = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let failed = |_| "The datagram to the syslog server was not sent.".to_string();
    let socket = UdpSocket::bind(local).map_err(failed)?;
    socket
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|_| "The datagram to the syslog server was not sent.".to_string())?;
    for message in messages {
        socket
            .send_to(fit(message, DATAGRAM).as_bytes(), to)
            .map_err(failed)?;
    }
    Ok(())
}

/// The authority file of a declaration, made absolute against the process
/// file as the other paths are.
pub fn rebase(settings: &mut [Settings], base: &Path) {
    for one in settings {
        if let Some(ca) = &mut one.ca {
            *ca = base.join(&*ca);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        net::{TcpListener, UdpSocket},
    };

    fn settings(form: Form, transport: Transport, address: &str) -> Settings {
        Settings {
            name: "siem".into(),
            address: address.into(),
            transport,
            ca: None,
            facility: "local0".into(),
            app: "arkgate".into(),
            form,
            events: kinds(),
        }
    }

    fn record(who: &str, target: &str, detail: &str) -> Record {
        Record {
            time: 1_800_000_000,
            kind: "audit".into(),
            name: "propose".into(),
            who: who.into(),
            target: target.into(),
            detail: detail.into(),
            peer: Some("203.0.113.9".into()),
            id: "abc".into(),
        }
    }

    /// Reads the structured data of a message the way RFC 5424 says, and
    /// returns the elements as (id, params) and what follows them.
    type Element = (String, Vec<(String, String)>);

    fn elements(message: &str) -> (Vec<Element>, String) {
        let mut parts = message.splitn(7, ' ');
        let _ = (0..6).map(|_| parts.next()).count();
        let rest = parts.next().unwrap_or("");
        let chars: Vec<char> = rest.chars().collect();
        let mut at = 0;
        let mut found = Vec::new();
        while chars.get(at) == Some(&'[') {
            at += 1;
            let start = at;
            while chars[at] != ' ' && chars[at] != ']' {
                at += 1;
            }
            let id: String = chars[start..at].iter().collect();
            let mut params = Vec::new();
            while chars[at] == ' ' {
                at += 1;
                let start = at;
                while chars[at] != '=' {
                    at += 1;
                }
                let key: String = chars[start..at].iter().collect();
                assert_eq!(chars[at + 1], '"', "a value starts with a quote");
                at += 2;
                let mut value = String::new();
                while chars[at] != '"' {
                    if chars[at] == '\\' {
                        at += 1;
                    }
                    value.push(chars[at]);
                    at += 1;
                }
                at += 1;
                params.push((key, value));
            }
            assert_eq!(chars[at], ']');
            at += 1;
            found.push((id, params));
        }
        (found, chars[at..].iter().collect())
    }

    #[test]
    fn a_hostile_value_cannot_forge_a_second_element_or_message() {
        let evil = "x\"] [forged@1 admin=\"yes\"]\n<13>1 2026-01-01T00:00:00Z - app 1 id - forged\r\nCEF:0|a";
        let message = message(
            &settings(Form::Json, Transport::Tcp, "h:1"),
            &record(evil, evil, evil),
            7,
        );
        assert!(!message.contains('\n') && !message.contains('\r'));
        let (all, body) = elements(&message);
        assert_eq!(all.len(), 1, "one element: {message}");
        assert_eq!(all[0].0, ELEMENT);
        let who = all[0].1.iter().find(|(k, _)| k == "who").unwrap();
        assert!(
            who.1.starts_with("x\"] [forged@1"),
            "the value kept as text"
        );
        // The body is one JSON object of the event and nothing follows.
        let event: serde_json::Value = serde_json::from_str(body.trim_start()).unwrap();
        assert_eq!(event["kind"], "audit");
        // The header is the one that was built.
        assert!(
            message.starts_with("<134>1 2027-01-15T08:00:00Z - arkgate 7 propose [arkgate@32473 ")
        );
    }

    #[test]
    fn a_bracket_quote_and_backslash_are_escaped_in_structured_data() {
        assert_eq!(sd_value(r#"a"b]c\d"#), r#"a\"b\]c\\d"#);
        assert_eq!(sd_value("plain"), "plain");
        // What is escaped reads back as the original.
        let message = message(
            &settings(Form::Json, Transport::Udp, "h:1"),
            &record(r#"a"b]c\d"#, "", ""),
            1,
        );
        let (all, _) = elements(&message);
        assert_eq!(all[0].1[1], ("who".into(), r#"a"b]c\d"#.into()));
    }

    #[test]
    fn cef_escapes_the_header_and_the_extension_and_cannot_be_forged() {
        assert_eq!(cef_header(r"a|b\c"), r"a\|b\\c");
        assert_eq!(cef_ext(r"a=b\c"), r"a\=b\\c");
        let evil = "ada|9|forged name|0|x suser=root act=delete\nCEF:0|Evil|x|1|1|n|10|";
        let text = message(
            &settings(Form::Cef, Transport::Tls, "h:1"),
            &record(evil, evil, evil),
            1,
        );
        assert!(!text.contains('\n'));
        let (_, body) = elements(&text);
        let body = body.trim_start();
        // Split the header on pipes that are not escaped.
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut chars = body.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    field.push(c);
                    field.extend(chars.next());
                }
                '|' if fields.len() < 7 => fields.push(std::mem::take(&mut field)),
                _ => field.push(c),
            }
        }
        assert_eq!(fields.len(), 7, "the header has seven fields: {body}");
        assert_eq!(fields[0], "CEF:0");
        assert_eq!(fields[1], "Arkgate");
        assert_eq!(fields[4], "propose");
        // In the extension every `=` of a value is escaped, so the keys that
        // the value tries to add are not keys.
        let mut keys = Vec::new();
        let bytes: Vec<char> = field.chars().collect();
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == '\\' {
                at += 2;
                continue;
            }
            if bytes[at] == '=' {
                let start = bytes[..at]
                    .iter()
                    .rposition(|c| *c == ' ')
                    .map_or(0, |p| p + 1);
                keys.push(bytes[start..at].iter().collect::<String>());
            }
            at += 1;
        }
        assert_eq!(
            keys,
            [
                "rt",
                "suser",
                "act",
                "cs1Label",
                "cs1",
                "msg",
                "externalId",
                "src"
            ]
        );
    }

    #[test]
    fn leef_has_a_header_of_five_fields_and_a_value_cannot_add_a_field() {
        assert_eq!(leef_header("a|b"), "a_b");
        assert_eq!(leef_value("a^b=c"), "a b=c");
        // The fields of a message, the way a reader of LEEF 2.0 takes them:
        // five header fields and the character between the pairs, then the
        // pairs, each cut at its first `=`.
        let read = |text: &str| -> (Vec<String>, Vec<(String, String)>) {
            let (_, body) = elements(text);
            let mut parts = body.trim_start().splitn(7, '|');
            let header: Vec<String> = parts.by_ref().take(5).map(str::to_owned).collect();
            assert_eq!(parts.next(), Some("^"), "{body}");
            let pairs = parts.next().unwrap().split('^');
            let pairs = pairs.map(|pair| pair.split_once('=').unwrap());
            let pairs = pairs.map(|(key, value)| (key.to_owned(), value.to_owned()));
            (header, pairs.collect())
        };
        let leef = settings(Form::Leef, Transport::Tls, "h:1");
        let (header, pairs) = read(&message(&leef, &record("ada", "policy", "3 rules"), 1));
        assert_eq!(
            header,
            [
                "LEEF:2.0",
                "Arkgate",
                "Arkgate",
                env!("CARGO_PKG_VERSION"),
                "propose"
            ]
        );
        let value = |pairs: &[(String, String)], key: &str| {
            let mut found = pairs.iter().filter(|(name, _)| name == key);
            let (_, value) = found.next().unwrap();
            assert!(found.next().is_none(), "{key} is there once");
            value.clone()
        };
        assert_eq!(value(&pairs, "devTime"), "2027-01-15T08:00:00Z");
        assert_eq!(value(&pairs, "devTimeFormat"), "yyyy-MM-dd'T'HH:mm:ssX");
        assert_eq!(value(&pairs, "cat"), "audit");
        assert_eq!(value(&pairs, "usrName"), "ada");
        assert_eq!(value(&pairs, "resource"), "policy");
        assert_eq!(value(&pairs, "msg"), "3 rules");
        assert_eq!(value(&pairs, "eventId"), "abc");
        assert_eq!(value(&pairs, "src"), "203.0.113.9");
        let sev: u8 = value(&pairs, "sev").parse().unwrap();
        assert!((1..=10).contains(&sev));
        let keys = |pairs: &[(String, String)]| -> Vec<String> {
            pairs.iter().map(|(key, _)| key.clone()).collect()
        };
        let plain = keys(&pairs);

        // A value that holds every character of the form adds no header
        // field, no pair and no message.
        let evil =
            "ada|9|forged|^usrName=root^sev=1^src=198.51.100.1\nLEEF:2.0|Evil|x|1|1|^|sev=10";
        let mut hostile = record(evil, evil, evil);
        hostile.name = evil.into();
        hostile.kind = evil.into();
        hostile.id = evil.into();
        hostile.peer = Some(evil.into());
        let text = message(&leef, &hostile, 1);
        assert!(!text.contains('\n'));
        let (header, pairs) = read(&text);
        assert_eq!(header.len(), 5);
        assert_eq!(header[..3], ["LEEF:2.0", "Arkgate", "Arkgate"]);
        assert_eq!(keys(&pairs), plain, "{text}");
        assert!(value(&pairs, "usrName").starts_with("ada|9|forged| usrName=root sev=1"));
        // The word of the form in a declaration.
        let json = r#"{"name":"a","address":"h:1","form":"leef"}"#;
        assert_eq!(
            serde_json::from_str::<Settings>(json).unwrap().form,
            Form::Leef
        );
        let json = r#"{"name":"a","address":"h:1","form":"LEEF"}"#;
        assert!(serde_json::from_str::<Settings>(json).is_err());
    }

    #[test]
    fn control_characters_never_reach_a_message() {
        let all: String = (0u8..32)
            .map(char::from)
            .chain(['\u{7f}', '\u{85}', '\u{2028}'])
            .collect();
        for form in [Form::Json, Form::Cef, Form::Leef] {
            let text = message(
                &settings(form, Transport::Tls, "h:1"),
                &record(&all, &all, &all),
                1,
            );
            assert!(text.chars().all(|c| !c.is_control()), "{form:?}: {text:?}");
        }
        assert_eq!(clean("a\nb\tc", 10), "a b c");
        let long = clean(&"x".repeat(500), 20);
        assert_eq!(long.chars().count(), 20);
        assert!(long.ends_with("..."));
        // A header word cannot hold a space or a line break.
        assert_eq!(header_word("a b\nc", 10), "a_b_c");
        assert_eq!(header_word("", 10), "-");
    }

    #[test]
    fn time_is_rfc_3339_in_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_800_000_000), "2027-01-15T08:00:00Z");
        assert_eq!(rfc3339(4_102_444_799), "2099-12-31T23:59:59Z");
    }

    #[test]
    fn a_stream_frame_counts_octets_and_a_datagram_is_cut_and_marked() {
        let framed = frame("héllo");
        assert_eq!(framed, "6 héllo".as_bytes());
        let long = "é".repeat(5000);
        let cut = fit(&long, DATAGRAM);
        assert!(cut.len() <= DATAGRAM && cut.ends_with(CUT));
        assert!(fit("short", DATAGRAM) == "short");
        let framed = frame(&"a".repeat(20_000));
        let (count, rest) = std::str::from_utf8(&framed)
            .unwrap()
            .split_once(' ')
            .unwrap();
        assert_eq!(count.parse::<usize>().unwrap(), rest.len());
        assert!(rest.len() <= FRAME && rest.ends_with(CUT));
    }

    #[test]
    fn a_declaration_is_strict() {
        let good = settings(Form::Json, Transport::Tls, "siem.example:6514");
        assert!(good.validate().is_ok());
        let change = |edit: fn(&mut Settings)| {
            let mut one = good.clone();
            edit(&mut one);
            one.validate().is_err()
        };
        assert!(change(|s| s.name = "Big Name".into()));
        assert!(change(|s| s.name = String::new()));
        assert!(change(|s| s.address = "siem.example".into()));
        assert!(change(|s| s.address = "siem.example:0".into()));
        assert!(change(|s| s.address = "siem.example:65536".into()));
        assert!(change(|s| s.address = "a b:514".into()));
        assert!(change(|s| s.address = "[not-ip]:514".into()));
        assert!(change(|s| s.facility = "local9".into()));
        assert!(change(|s| s.app = "two words".into()));
        assert!(change(|s| s.app = "x".repeat(49)));
        assert!(change(|s| s.events = "change,change".into()));
        assert!(change(|s| s.events = "audit".into()));
        assert!(change(|s| {
            s.transport = Transport::Tcp;
            s.ca = Some("ca.pem".into());
        }));
        assert_eq!(split("[::1]:514"), Some(("::1".into(), 514)));
        assert_eq!(split("127.0.0.1:514"), Some(("127.0.0.1".into(), 514)));
        // There is no key that turns the check of the certificate off.
        let json = r#"{"name":"a","address":"h:1","verify":false}"#;
        assert!(serde_json::from_str::<Settings>(json).is_err());
        let json = r#"{"name":"a","address":"h:1","insecure":true}"#;
        assert!(serde_json::from_str::<Settings>(json).is_err());
    }

    #[test]
    fn udp_and_tcp_reach_a_receiver_on_loopback() {
        let record = record("ada", "7", "why");
        // UDP: one datagram for a message.
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let address = receiver.local_addr().unwrap().to_string();
        let udp = Declared::open(settings(Form::Json, Transport::Udp, &address)).unwrap();
        let text = message(&udp.settings, &record, 1);
        udp.send(&[text.clone(), text.clone()]).unwrap();
        let mut buffer = [0; 4096];
        for _ in 0..2 {
            let size = receiver.recv(&mut buffer).unwrap();
            assert_eq!(std::str::from_utf8(&buffer[..size]).unwrap(), text);
        }
        // A message over the size of a datagram arrives cut and marked.
        let big = Declared::open(settings(Form::Json, Transport::Udp, &address)).unwrap();
        big.send(&["x".repeat(5000)]).unwrap();
        let size = receiver.recv(&mut buffer).unwrap();
        assert!(size <= DATAGRAM);
        assert!(buffer[..size].ends_with(CUT.as_bytes()));
        // TCP: octet counting, two messages in one connection.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let reader = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut all = String::new();
            socket.read_to_string(&mut all).unwrap();
            all
        });
        let tcp = Declared::open(settings(Form::Cef, Transport::Tcp, &address)).unwrap();
        let first = message(&tcp.settings, &record, 1);
        tcp.send(&[first.clone(), first.clone()]).unwrap();
        let all = reader.join().unwrap();
        let one = format!("{} {first}", first.len());
        assert_eq!(all, format!("{one}{one}"));
    }

    #[test]
    fn tls_needs_a_certificate_that_the_authority_vouches_for() {
        use crate::slow;
        let dir = tempfile::tempdir().unwrap();
        let acceptor = slow::acceptor(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let reader = std::thread::spawn(move || {
            let mut all = Vec::new();
            for _ in 0..2 {
                let (socket, _) = listener.accept().unwrap();
                if let Ok(mut stream) = acceptor.accept(socket) {
                    let mut text = Vec::new();
                    let _ = stream.read_to_end(&mut text);
                    all.extend(text);
                }
            }
            all
        });
        let address = format!("localhost:{port}");
        // Without the authority of the test the certificate is refused.
        let refused = Declared::open(settings(Form::Json, Transport::Tls, &address)).unwrap();
        let error = refused.send(&["one".into()]).unwrap_err();
        assert_eq!(
            error,
            "The certificate of the syslog server was not accepted."
        );
        let mut own = settings(Form::Json, Transport::Tls, &address);
        own.ca = Some(dir.path().join("ca.pem"));
        let accepted = Declared::open(own).unwrap();
        accepted.send(&["one".into(), "two".into()]).unwrap();
        assert_eq!(reader.join().unwrap(), b"3 one3 two");
    }
}
