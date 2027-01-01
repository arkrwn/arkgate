//! The values of one request or response that CRS rules can inspect.
//!
//! The caller supplies complete, already bounded parts. Nothing here reads
//! from a socket. A body that cannot be represented marks the transaction
//! incomplete so that a caller never reads a missing match as a clean result.

use super::Variable;
use super::transform::{hex_pair, url_decode};
use crate::{multipart, xml};

/// A named value. Scalars use an empty name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct Transaction {
    response: bool,
    method: Vec<u8>,
    protocol: Vec<u8>,
    uri_raw: Vec<u8>,
    uri: Vec<u8>,
    filename: Vec<u8>,
    query: Vec<u8>,
    line: Vec<u8>,
    status: Vec<u8>,
    body: Option<Vec<u8>>,
    /// A body that a parser consumed. Rules see it only when one forces it.
    hidden: Option<Vec<u8>>,
    processor: &'static str,
    body_length: usize,
    headers: Vec<Item>,
    cookies: Vec<Item>,
    args_get: Vec<Item>,
    args_post: Vec<Item>,
    xml_text: Vec<Item>,
    xml_attributes: Vec<Item>,
    files: Vec<Item>,
    files_size: usize,
    part_headers: Vec<Item>,
    incomplete: Option<&'static str>,
}

fn item(name: &[u8], value: &[u8]) -> Item {
    Item {
        name: name.to_vec(),
        value: value.to_vec(),
    }
}

/// Decodes `%XX` in a path. A plus sign stays a plus sign.
fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match hex_pair(input, i + 1).filter(|_| input[i] == b'%') {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(input[i]);
                i += 1;
            }
        }
    }
    out
}

/// Splits `a=1&b=2` and decodes one layer of percent encoding.
fn form_pairs(input: &[u8]) -> Vec<Item> {
    input
        .split(|&b| b == b'&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let split = pair.iter().position(|&b| b == b'=');
            let (name, value) = match split {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, &pair[pair.len()..]),
            };
            Item {
                name: url_decode(name, false),
                value: url_decode(value, false),
            }
        })
        .collect()
}

fn cookie_pairs(header: &[u8], out: &mut Vec<Item>) {
    for pair in header.split(|&b| b == b';') {
        let pair = pair.trim_ascii_start();
        let split = pair.iter().position(|&b| b == b'=');
        let (name, value) = match split {
            Some(at) => (&pair[..at], &pair[at + 1..]),
            None => (pair, &pair[pair.len()..]),
        };
        if !name.is_empty() {
            out.push(item(name, value));
        }
    }
}

fn json_pairs(name: String, value: &serde_json::Value, out: &mut Vec<Item>) {
    use serde_json::Value;
    let text = match value {
        Value::Object(map) => {
            for (key, inner) in map {
                json_pairs(format!("{name}.{key}"), inner, out);
            }
            return;
        }
        Value::Array(list) => {
            for (index, inner) in list.iter().enumerate() {
                json_pairs(format!("{name}.{index}"), inner, out);
            }
            return;
        }
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    out.push(item(name.as_bytes(), text.as_bytes()));
}

impl Transaction {
    /// Builds the request view. `uri` is the request target as received.
    ///
    /// The body is interpreted by its declared media type. Form bodies fill
    /// the argument collections, JSON bodies become arguments named by their
    /// path under `json`, and XML bodies fill the two XML collections. Any
    /// other body is exposed as raw bytes and also read as form pairs.
    pub fn request(
        method: &str,
        uri: &[u8],
        protocol: &str,
        headers: &[(String, Vec<u8>)],
        body: Option<&[u8]>,
        limits: xml::Limits,
    ) -> Self {
        let mut tx = Self {
            method: method.as_bytes().to_vec(),
            protocol: protocol.as_bytes().to_vec(),
            uri_raw: uri.to_vec(),
            line: [method.as_bytes(), uri, protocol.as_bytes()].join(&b' '),
            headers: headers.iter().map(|(n, v)| item(n.as_bytes(), v)).collect(),
            ..Self::default()
        };
        // An absolute target keeps its path and query only.
        let mut local = uri;
        if !uri.starts_with(b"/")
            && let Some(scheme) = uri.windows(3).position(|w| w == b"://")
        {
            let rest = &uri[scheme + 3..];
            local = rest
                .iter()
                .position(|&b| b == b'/' || b == b'?')
                .map_or(&rest[rest.len()..], |at| &rest[at..]);
        }
        tx.uri = local.to_vec();
        let (path, query) = match local.iter().position(|&b| b == b'?') {
            Some(at) => (&local[..at], &local[at + 1..]),
            None => (local, &local[local.len()..]),
        };
        tx.filename = percent_decode(path);
        tx.query = query.to_vec();
        tx.args_get = form_pairs(query);
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("cookie") {
                cookie_pairs(value, &mut tx.cookies);
            }
        }
        tx.read_body(body.unwrap_or_default(), limits);
        tx
    }

    /// The declared media type selects the parser even without a body.
    fn read_body(&mut self, body: &[u8], limits: xml::Limits) {
        let declared = self
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(b"content-type"))
            .map(|h| h.value.trim_ascii().to_vec())
            .unwrap_or_default();
        let media = declared.to_ascii_lowercase();
        let is = |prefix: &[u8]| media.starts_with(prefix);
        // Structured syntax suffixes such as `application/problem+json`.
        let essence = media.split(|&b| b == b';').next().unwrap_or_default();
        let json_suffix =
            essence.starts_with(b"application/") && essence.trim_ascii_end().ends_with(b"+json");
        self.processor = if is(b"application/x-www-form-urlencoded") {
            "URLENCODED"
        } else if is(b"multipart/form-data") {
            "MULTIPART"
        } else if is(b"text/xml") || is(b"application/xml") || is(b"application/soap+xml") {
            "XML"
        } else if is(b"application/json") || is(b"application/x-amz-json-1.") || json_suffix {
            "JSON"
        } else {
            ""
        };
        self.body_length = body.len();
        if body.is_empty() {
            return;
        }
        match self.processor {
            "URLENCODED" => {
                self.args_post = form_pairs(body);
                self.body = Some(body.to_vec());
            }
            "MULTIPART" => {
                self.hidden = Some(body.to_vec());
                match multipart::parse(&declared, body, multipart::Limits::default()) {
                    Ok(parts) => {
                        for part in parts {
                            for line in &part.headers {
                                self.part_headers.push(item(&part.name, line));
                            }
                            match &part.filename {
                                // File content is not an argument and is not
                                // inspected. A part is a file only with a name
                                // of a file: with an empty one, applications
                                // such as those on Go's `mime/multipart` read
                                // the part as a field, so its content must be
                                // seen as one.
                                Some(filename) if !filename.is_empty() => {
                                    self.files.push(item(&part.name, filename));
                                    self.files_size += part.data.len();
                                }
                                _ => self.args_post.push(item(&part.name, &part.data)),
                            }
                        }
                    }
                    Err(_) => self.incomplete = Some("multipart body outside parser limits"),
                }
            }
            "XML" => {
                self.hidden = Some(body.to_vec());
                match xml::parse(body, limits) {
                    Ok(found) => {
                        let wrap = |values: Vec<String>| {
                            values
                                .into_iter()
                                .map(|v| item(b"", v.as_bytes()))
                                .collect()
                        };
                        self.xml_text = wrap(found.text);
                        self.xml_attributes = wrap(found.attributes);
                    }
                    Err(_) => self.incomplete = Some("XML body outside parser limits"),
                }
            }
            "JSON" => {
                self.hidden = Some(body.to_vec());
                match serde_json::from_slice::<serde_json::Value>(body) {
                    Ok(value) => json_pairs("json".into(), &value, &mut self.args_post),
                    Err(_) => self.incomplete = Some("unparseable JSON body"),
                }
            }
            // A body of any other type is read as form pairs too. This is what
            // the reference engine does once the raw body is forced.
            _ => {
                self.processor = "URLENCODED";
                self.args_post = form_pairs(body);
                self.body = Some(body.to_vec());
            }
        }
    }

    /// Builds the response view from complete, bounded parts.
    pub fn response(status: u16, headers: &[(String, Vec<u8>)], body: Option<&[u8]>) -> Self {
        Self {
            response: true,
            status: status.to_string().into_bytes(),
            headers: headers.iter().map(|(n, v)| item(n.as_bytes(), v)).collect(),
            body: body.map(<[u8]>::to_vec),
            ..Self::default()
        }
    }

    pub fn is_response(&self) -> bool {
        self.response
    }

    /// The raw bytes of a body that was handed to a parser.
    pub fn hidden_body(&self) -> Option<&[u8]> {
        self.hidden.as_deref()
    }

    /// Why part of the message could not be inspected, if any.
    pub fn incomplete(&self) -> Option<&'static str> {
        self.incomplete
    }

    /// Calls `visit` with the name and value of each entry of `variable`.
    /// Stops early and returns true when `visit` returns true.
    pub fn any(&self, variable: Variable, mut visit: impl FnMut(&[u8], &[u8]) -> bool) -> bool {
        use Variable::*;
        if variable.is_response() != self.response {
            return false;
        }
        fn each(items: &[Item], names: bool, visit: &mut impl FnMut(&[u8], &[u8]) -> bool) -> bool {
            items
                .iter()
                .any(|i| visit(&i.name, if names { &i.name } else { &i.value }))
        }
        let mut values = |items: &[Item]| each(items, false, &mut visit);
        match variable {
            Args => values(&self.args_get) || values(&self.args_post),
            ArgsNames => {
                each(&self.args_get, true, &mut visit) || each(&self.args_post, true, &mut visit)
            }
            ArgsGet => values(&self.args_get),
            ArgsGetNames => each(&self.args_get, true, &mut visit),
            RequestCookies => values(&self.cookies),
            RequestCookiesNames => each(&self.cookies, true, &mut visit),
            RequestHeaders | ResponseHeaders => values(&self.headers),
            RequestHeadersNames => each(&self.headers, true, &mut visit),
            Files => values(&self.files),
            FilesNames => each(&self.files, true, &mut visit),
            FilesCombinedSize => visit(b"", self.files_size.to_string().as_bytes()),
            ArgsCombinedSize => {
                // Names and values of the query and form arguments.
                let size = self
                    .args_get
                    .iter()
                    .chain(&self.args_post)
                    .fold(0usize, |sum, i| {
                        sum.saturating_add(i.name.len())
                            .saturating_add(i.value.len())
                    });
                visit(b"", size.to_string().as_bytes())
            }
            MultipartPartHeaders => values(&self.part_headers),
            XmlText => values(&self.xml_text),
            XmlAttributes => values(&self.xml_attributes),
            ReqbodyProcessor => visit(b"", self.processor.as_bytes()),
            RequestBodyLength => visit(b"", self.body_length.to_string().as_bytes()),
            // Chain values belong to the evaluator, not to the message.
            MatchedVars | MatchedVar | Derived => false,
            RequestBody | ResponseBody => self.body.as_deref().is_some_and(|b| visit(b"", b)),
            RequestFilename => visit(b"", &self.filename),
            RequestBasename => {
                let start = self
                    .filename
                    .iter()
                    .rposition(|&b| b == b'/' || b == b'\\')
                    .map_or(0, |at| at + 1);
                visit(b"", &self.filename[start..])
            }
            RequestUri => visit(b"", &self.uri),
            RequestUriRaw => visit(b"", &self.uri_raw),
            RequestLine => visit(b"", &self.line),
            RequestMethod => visit(b"", &self.method),
            RequestProtocol => visit(b"", &self.protocol),
            QueryString => visit(b"", &self.query),
            ResponseStatus => visit(b"", &self.status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(tx: &Transaction, variable: Variable) -> Vec<(String, String)> {
        let mut out = Vec::new();
        tx.any(variable, |name, value| {
            out.push((
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            ));
            false
        });
        out
    }

    fn values(tx: &Transaction, variable: Variable) -> Vec<String> {
        collect(tx, variable).into_iter().map(|(_, v)| v).collect()
    }

    fn request(uri: &str, headers: &[(&str, &str)], body: Option<&str>) -> Transaction {
        let headers: Vec<_> = headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.as_bytes().to_vec()))
            .collect();
        Transaction::request(
            "POST",
            uri.as_bytes(),
            "HTTP/1.1",
            &headers,
            body.map(str::as_bytes),
            xml::Limits::default(),
        )
    }

    #[test]
    fn target_is_split_into_path_query_and_arguments() {
        let tx = request("/a/b.php?x=1%2B1&y&=z&&x=+2%zz", &[], None);
        assert_eq!(values(&tx, Variable::RequestFilename), ["/a/b.php"]);
        assert_eq!(values(&tx, Variable::RequestBasename), ["b.php"]);
        assert_eq!(
            values(&tx, Variable::QueryString),
            ["x=1%2B1&y&=z&&x=+2%zz"]
        );
        assert_eq!(
            values(&tx, Variable::RequestLine),
            ["POST /a/b.php?x=1%2B1&y&=z&&x=+2%zz HTTP/1.1"]
        );
        let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(
            collect(&tx, Variable::Args),
            [
                pair("x", "1+1"),
                pair("y", ""),
                pair("", "z"),
                pair("x", " 2%zz")
            ]
        );
        assert_eq!(values(&tx, Variable::ArgsNames), ["x", "y", "", "x"]);
        assert!(values(&tx, Variable::RequestBody).is_empty());
        assert!(tx.incomplete().is_none());
    }

    #[test]
    fn absolute_target_keeps_the_raw_form_separately() {
        let tx = request("http://example.com/p?q=1", &[], None);
        assert_eq!(values(&tx, Variable::RequestUri), ["/p?q=1"]);
        assert_eq!(
            values(&tx, Variable::RequestUriRaw),
            ["http://example.com/p?q=1"]
        );
        assert_eq!(values(&tx, Variable::RequestFilename), ["/p"]);
        let encoded = request("/a%2Fb/%3Bid+%zz%4", &[], None);
        assert_eq!(
            values(&encoded, Variable::RequestFilename),
            ["/a/b/;id+%zz%4"]
        );
        assert_eq!(
            values(&encoded, Variable::RequestUri),
            ["/a%2Fb/%3Bid+%zz%4"]
        );
        let bare = request("http://example.com", &[], None);
        assert_eq!(values(&bare, Variable::RequestFilename), [""]);
    }

    #[test]
    fn headers_and_cookies() {
        let tx = request(
            "/",
            &[
                ("Cookie", "a=1; b=x=y;c;  ;"),
                ("X-One", "v"),
                ("cookie", "d=4"),
            ],
            None,
        );
        let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(
            collect(&tx, Variable::RequestCookies),
            [
                pair("a", "1"),
                pair("b", "x=y"),
                pair("c", ""),
                pair("d", "4")
            ]
        );
        assert_eq!(
            values(&tx, Variable::RequestCookiesNames),
            ["a", "b", "c", "d"]
        );
        assert_eq!(
            values(&tx, Variable::RequestHeadersNames),
            ["Cookie", "X-One", "cookie"]
        );
        assert!(values(&tx, Variable::ResponseHeaders).is_empty());
    }

    #[test]
    fn body_follows_the_declared_media_type() {
        let form = [(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )];
        let tx = request("/?a=1", &form, Some("b=%3C&c"));
        assert_eq!(values(&tx, Variable::Args), ["1", "<", ""]);
        assert_eq!(values(&tx, Variable::ArgsGet), ["1"]);
        assert_eq!(values(&tx, Variable::RequestBody), ["b=%3C&c"]);
        assert_eq!(values(&tx, Variable::ReqbodyProcessor), ["URLENCODED"]);
        assert_eq!(values(&tx, Variable::RequestBodyLength), ["7"]);

        let json = [("content-type", "application/json")];
        let tx = request("/", &json, Some(r#"{"a":{"b":[1,"x",null,true]},"c":"d"}"#));
        let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(
            collect(&tx, Variable::Args),
            [
                pair("json.a.b.0", "1"),
                pair("json.a.b.1", "x"),
                pair("json.a.b.2", ""),
                pair("json.a.b.3", "true"),
                pair("json.c", "d"),
            ]
        );
        assert!(values(&tx, Variable::RequestBody).is_empty());

        let xml = [("Content-Type", "text/xml")];
        let tx = request("/", &xml, Some("<a k='v'> t <b>u</b></a>"));
        assert_eq!(values(&tx, Variable::XmlText), ["t", "u"]);
        assert_eq!(values(&tx, Variable::XmlAttributes), ["v"]);
        assert!(values(&tx, Variable::Args).is_empty());

        let tx = request("/", &[("Content-Type", "text/plain")], Some("raw <x>"));
        assert_eq!(values(&tx, Variable::RequestBody), ["raw <x>"]);
        let tx = request("/", &[], Some("raw"));
        assert_eq!(values(&tx, Variable::RequestBody), ["raw"]);
        assert_eq!(values(&tx, Variable::ReqbodyProcessor), ["URLENCODED"]);
        assert_eq!(
            collect(&tx, Variable::Args),
            [("raw".to_string(), String::new())]
        );
        let tx = request("/", &[("Content-Type", "text/plain")], None);
        assert_eq!(values(&tx, Variable::ReqbodyProcessor), [""]);
        let tx = request("/", &[("Content-Type", "application/json")], None);
        assert_eq!(values(&tx, Variable::ReqbodyProcessor), ["JSON"]);
        assert!(tx.incomplete().is_none());
        for media in [
            "application/problem+json; charset=utf-8",
            "application/x-amz-json-1.1",
        ] {
            let tx = request("/", &[("Content-Type", media)], Some(r#"{"k":"v"}"#));
            assert_eq!(values(&tx, Variable::Args), ["v"], "{media}");
            assert_eq!(values(&tx, Variable::ReqbodyProcessor), ["JSON"]);
        }
    }

    /// A part with an empty file name is a field to many applications. Its
    /// content must not slip past the rules as the content of a file.
    #[test]
    fn a_part_with_an_empty_file_name_is_inspected_as_a_field() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"q\"; filename=\"\"\r\n\r\n\
                    ' OR 1=1--\r\n--b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.txt\"\r\n\r\n\
                    file\r\n--b--\r\n";
        let tx = request(
            "/",
            &[("Content-Type", "multipart/form-data; boundary=b")],
            Some(body),
        );
        assert!(tx.incomplete().is_none());
        let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(collect(&tx, Variable::Args), [pair("q", "' OR 1=1--")]);
        assert_eq!(collect(&tx, Variable::Files), [pair("up", "a.txt")]);
        assert_eq!(values(&tx, Variable::FilesCombinedSize), ["4"]);
    }

    #[test]
    fn multipart_fields_become_arguments_and_uploads_become_files() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\na%20b\r\n--b\r\n\
                    Content-Disposition: form-data; name=\"up\"; filename=\"x.php\"\r\n\
                    Content-Type: text/plain\r\n\r\n<?php\r\n--b--\r\n";
        let tx = request(
            "/?q=1",
            &[("Content-Type", "multipart/form-data; boundary=b")],
            Some(body),
        );
        assert!(tx.incomplete().is_none());
        let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
        // Field values are not percent decoded, and file content is not an argument.
        assert_eq!(
            collect(&tx, Variable::Args),
            [pair("q", "1"), pair("note", "a%20b")]
        );
        assert_eq!(collect(&tx, Variable::Files), [pair("up", "x.php")]);
        assert_eq!(values(&tx, Variable::FilesNames), ["up"]);
        assert_eq!(values(&tx, Variable::FilesCombinedSize), ["5"]);
        assert_eq!(
            collect(&tx, Variable::MultipartPartHeaders),
            [
                pair("note", "Content-Disposition: form-data; name=\"note\""),
                pair(
                    "up",
                    "Content-Disposition: form-data; name=\"up\"; filename=\"x.php\""
                ),
                pair("up", "Content-Type: text/plain"),
            ]
        );
        assert_eq!(values(&tx, Variable::ReqbodyProcessor), ["MULTIPART"]);
        assert!(values(&tx, Variable::RequestBody).is_empty());
    }

    #[test]
    fn unreadable_bodies_mark_the_transaction_incomplete() {
        for (media, body) in [
            ("application/xml", "<a>"),
            ("application/soap+xml", "<!DOCTYPE a><a/>"),
            ("application/json", "{oops"),
            ("multipart/form-data; boundary=x", "--x"),
            ("multipart/form-data", "--x--"),
        ] {
            let tx = request("/", &[("Content-Type", media)], Some(body));
            assert!(tx.incomplete().is_some(), "{media}");
            assert!(values(&tx, Variable::RequestBody).is_empty(), "{media}");
            assert!(values(&tx, Variable::XmlText).is_empty(), "{media}");
        }
    }

    #[test]
    fn response_exposes_only_response_variables() {
        let headers = vec![("Server".to_string(), b"x".to_vec())];
        let tx = Transaction::response(500, &headers, Some(b"error"));
        assert!(tx.is_response());
        assert_eq!(values(&tx, Variable::ResponseStatus), ["500"]);
        assert_eq!(values(&tx, Variable::ResponseHeaders), ["x"]);
        assert_eq!(values(&tx, Variable::ResponseBody), ["error"]);
        assert!(values(&tx, Variable::RequestHeaders).is_empty());
        assert!(values(&tx, Variable::RequestMethod).is_empty());
    }
}
