//! Bounded, complete XML documents for the two CRS XML collections.
// contract
use roxmltree::{Document, ParsingOptions};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: usize,
    pub depth: usize,
    pub nodes: u32,
    pub attributes: usize,
    pub output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 65536,
            depth: 64,
            nodes: 4096,
            attributes: 1024,
            output_bytes: 65536,
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Collections {
    pub text: Vec<String>,
    pub attributes: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Size,
    Encoding,
    Malformed,
    Depth,
    Nodes,
    Attributes,
    Output,
}

fn declaration(text: &str) -> Result<(), Error> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(rest) = text.strip_prefix("<?xml")
        && rest.starts_with(char::is_whitespace)
    {
        let (decl, _) = rest.split_once("?>").ok_or(Error::Malformed)?;
        if let Some((_, encoding)) = decl.split_once("encoding") {
            let value = encoding
                .trim_start()
                .strip_prefix('=')
                .ok_or(Error::Malformed)?
                .trim_start();
            if !value.get(..7).is_some_and(|s| {
                s.eq_ignore_ascii_case("\"utf-8\"") || s.eq_ignore_ascii_case("'utf-8'")
            }) {
                return Err(Error::Encoding);
            }
        }
    }
    Ok(())
}

/// Callers may tighten the hard limits. Never return partial collections.
pub fn parse(data: &[u8], limits: Limits) -> Result<Collections, Error> {
    let cap = Limits::default();
    if data.len() > limits.bytes.min(cap.bytes) {
        return Err(Error::Size);
    }
    let text = std::str::from_utf8(data).map_err(|_| Error::Encoding)?;
    declaration(text)?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: limits.nodes.min(cap.nodes),
        ..Default::default()
    };
    let doc = Document::parse_with_options(text, options).map_err(|err| match err {
        roxmltree::Error::NodesLimitReached => Error::Nodes,
        _ => Error::Malformed,
    })?;
    let mut out = Collections::default();
    let mut remaining = limits.output_bytes.min(cap.output_bytes);
    let mut append = |values: &mut Vec<String>, value: &str| -> Result<(), Error> {
        remaining = remaining.checked_sub(value.len()).ok_or(Error::Output)?;
        values.push(value.to_owned());
        Ok(())
    };
    for node in doc.descendants() {
        if node.is_element() {
            if node.ancestors().filter(|n| n.is_element()).count() > limits.depth.min(cap.depth) {
                return Err(Error::Depth);
            }
            for attr in node.attributes() {
                if out.attributes.len() >= limits.attributes.min(cap.attributes) {
                    return Err(Error::Attributes);
                }
                append(&mut out.attributes, attr.value())?;
            }
        } else if node.is_text() {
            let value = node.text().unwrap_or_default().trim();
            if !value.is_empty() {
                append(&mut out.text, value)?;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collections_keep_order_and_duplicate_values() {
        let xml=br#"<?xml version="1.0" encoding="UTF-8"?><a x="A&amp;B"> one <b y="A&amp;B"><![CDATA[two]]></b> one </a>"#;
        let result = parse(xml, Limits::default()).unwrap();
        assert_eq!(result.text, ["one", "two", "one"]);
        assert_eq!(result.attributes, ["A&B", "A&B"]);
    }

    #[test]
    fn forbidden_or_incomplete_documents_never_return_partial_data() {
        for input in [
            b"<a>part".as_slice(),
            b"<a/><b/>",
            b"<a>&custom;</a>",
            b"<!DOCTYPE a><a/>",
            b"<a x='a' x='b'/>",
            b"<a>\xff</a>",
            br#"<?xml version="1.0" encoding="iso-8859-1"?><a/>"#,
        ] {
            assert!(parse(input, Limits::default()).is_err())
        }
    }

    #[test]
    fn every_resource_limit_is_enforced() {
        let data = b"<a x='v'><b>ok</b></a>";
        let limits = Limits {
            bytes: data.len(),
            depth: 2,
            nodes: 4,
            attributes: 1,
            output_bytes: 3,
        };
        assert!(parse(data, limits).is_ok());
        for (limit, err) in [
            (
                Limits {
                    bytes: data.len() - 1,
                    ..limits
                },
                Error::Size,
            ),
            (Limits { depth: 1, ..limits }, Error::Depth),
            (Limits { nodes: 3, ..limits }, Error::Nodes),
            (
                Limits {
                    attributes: 0,
                    ..limits
                },
                Error::Attributes,
            ),
            (
                Limits {
                    output_bytes: 2,
                    ..limits
                },
                Error::Output,
            ),
        ] {
            assert_eq!(parse(data, limit), Err(err));
        }
        let deep = format!("{}{}", "<a>".repeat(65), "</a>".repeat(65));
        assert_eq!(
            parse(
                deep.as_bytes(),
                Limits {
                    depth: usize::MAX,
                    ..Limits::default()
                }
            ),
            Err(Error::Depth)
        );
    }
}
