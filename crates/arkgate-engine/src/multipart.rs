//! Bounded, strict parsing of complete `multipart/form-data` bodies.
//!
//! The parser accepts one unambiguous form and rejects everything else, so
//! that it cannot read a body differently from the application behind it.
// contract

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: usize,
    pub parts: usize,
    /// Header lines in one part.
    pub headers: usize,
    /// Bytes in one header line.
    pub header_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 65536,
            parts: 64,
            headers: 8,
            header_bytes: 1024,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Part {
    /// The form field name.
    pub name: Vec<u8>,
    /// Present for a file upload, possibly empty.
    pub filename: Option<Vec<u8>>,
    /// Header lines as received, without line ends.
    pub headers: Vec<Vec<u8>>,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Size,
    Boundary,
    Malformed,
    Parts,
    Headers,
}

/// A lowercase parameter name and its value.
type Parameter = (Vec<u8>, Vec<u8>);

/// Reads `; name=value` parameters. Values may be quoted.
///
/// A backslash before a quote or another backslash is read differently by
/// different parsers and is rejected.
fn parameters(mut rest: &[u8]) -> Result<Vec<Parameter>, Error> {
    let mut out = Vec::new();
    loop {
        rest = rest.trim_ascii_start();
        if rest.is_empty() {
            return Ok(out);
        }
        rest = rest
            .strip_prefix(b";")
            .ok_or(Error::Malformed)?
            .trim_ascii_start();
        if rest.is_empty() {
            return Ok(out);
        }
        let eq = rest
            .iter()
            .position(|&b| b == b'=')
            .ok_or(Error::Malformed)?;
        let name = rest[..eq].trim_ascii().to_ascii_lowercase();
        let token = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        if name.is_empty() || !name.iter().all(token) {
            return Err(Error::Malformed);
        }
        rest = &rest[eq + 1..];
        let value = if let Some(quoted) = rest.strip_prefix(b"\"") {
            let end = quoted
                .iter()
                .position(|&b| b == b'"')
                .ok_or(Error::Malformed)?;
            let value = &quoted[..end];
            let escapes = value.windows(2).any(|w| w == b"\\\\") || value.ends_with(b"\\");
            if escapes {
                return Err(Error::Malformed);
            }
            rest = &quoted[end + 1..];
            value
        } else {
            let end = rest.iter().position(|&b| b == b';').unwrap_or(rest.len());
            let value = rest[..end].trim_ascii();
            if value.is_empty() || value.iter().any(|&b| b == b'"' || b.is_ascii_whitespace()) {
                return Err(Error::Malformed);
            }
            rest = &rest[end..];
            value
        };
        if out.iter().any(|(known, _)| *known == name) {
            return Err(Error::Malformed);
        }
        out.push((name, value.to_vec()));
    }
}

/// Extracts the boundary from a `Content-Type` value.
pub fn boundary(content_type: &[u8]) -> Result<Vec<u8>, Error> {
    let at = content_type
        .iter()
        .position(|&b| b == b';')
        .ok_or(Error::Boundary)?;
    let found = parameters(&content_type[at..]).map_err(|_| Error::Boundary)?;
    let value = found
        .into_iter()
        .find(|(name, _)| name == b"boundary")
        .map(|(_, value)| value)
        .ok_or(Error::Boundary)?;
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(b);
    if value.is_empty() || value.len() > 70 || value.ends_with(b" ") || !value.iter().all(allowed) {
        return Err(Error::Boundary);
    }
    Ok(value)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parses a complete body. Never returns a partial list of parts.
///
/// Lines end with CR LF. The body starts at the first delimiter and ends at
/// the closing delimiter. Each part has exactly one `Content-Disposition:
/// form-data` header with a `name`.
pub fn parse(content_type: &[u8], body: &[u8], limits: Limits) -> Result<Vec<Part>, Error> {
    let cap = Limits::default();
    if body.len() > limits.bytes.min(cap.bytes) {
        return Err(Error::Size);
    }
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(&boundary(content_type)?);
    let mut next = b"\r\n".to_vec();
    next.extend_from_slice(&delimiter);
    let mut rest = body
        .strip_prefix(delimiter.as_slice())
        .ok_or(Error::Malformed)?;
    let mut parts = Vec::new();
    loop {
        if let Some(tail) = rest.strip_prefix(b"--") {
            return if tail.is_empty() || tail == b"\r\n" {
                Ok(parts)
            } else {
                Err(Error::Malformed)
            };
        }
        rest = rest.strip_prefix(b"\r\n").ok_or(Error::Malformed)?;
        if parts.len() >= limits.parts.min(cap.parts) {
            return Err(Error::Parts);
        }
        let mut part = Part::default();
        let mut disposition = None;
        loop {
            let end = find(rest, b"\r\n").ok_or(Error::Malformed)?;
            let line = &rest[..end];
            rest = &rest[end + 2..];
            if line.is_empty() {
                break;
            }
            if part.headers.len() >= limits.headers.min(cap.headers)
                || line.len() > limits.header_bytes.min(cap.header_bytes)
            {
                return Err(Error::Headers);
            }
            let colon = line
                .iter()
                .position(|&b| b == b':')
                .ok_or(Error::Malformed)?;
            let name = &line[..colon];
            let token = |b: &u8| b.is_ascii_graphic() && *b != b':';
            // A line that starts with white space would continue the one before.
            if name.is_empty() || !name.iter().all(token) || line.contains(&b'\n') {
                return Err(Error::Malformed);
            }
            if name.eq_ignore_ascii_case(b"content-disposition") {
                if disposition.is_some() {
                    return Err(Error::Malformed);
                }
                disposition = Some(line[colon + 1..].trim_ascii());
            }
            part.headers.push(line.to_vec());
        }
        let disposition = disposition.ok_or(Error::Malformed)?;
        let kind_end = disposition
            .iter()
            .position(|&b| b == b';')
            .ok_or(Error::Malformed)?;
        if !disposition[..kind_end]
            .trim_ascii()
            .eq_ignore_ascii_case(b"form-data")
        {
            return Err(Error::Malformed);
        }
        for (name, value) in parameters(&disposition[kind_end..])? {
            match name.as_slice() {
                b"name" => part.name = value,
                b"filename" => part.filename = Some(value),
                _ => return Err(Error::Malformed),
            }
        }
        if part.name.is_empty() {
            return Err(Error::Malformed);
        }
        let end = find(rest, &next).ok_or(Error::Malformed)?;
        part.data = rest[..end].to_vec();
        rest = &rest[end + next.len()..];
        parts.push(part);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TYPE: &[u8] = b"multipart/form-data; boundary=xyz";

    fn body(text: &str) -> Vec<u8> {
        text.replace('\n', "\r\n").into_bytes()
    }

    #[test]
    fn fields_and_files_are_separated() {
        let data = body(concat!(
            "--xyz\n",
            "Content-Disposition: form-data; name=\"note\"\n",
            "\n",
            "line one\nline two\n",
            "--xyz\n",
            "content-disposition: FORM-DATA; filename=\"a b.php\"; name=upload\n",
            "Content-Type: text/plain\n",
            "\n",
            "\n",
            "--xyz--\n",
        ));
        let parts = parse(TYPE, &data, Limits::default()).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name, b"note");
        assert_eq!(parts[0].filename, None);
        assert_eq!(parts[0].data, b"line one\r\nline two");
        assert_eq!(parts[1].name, b"upload");
        assert_eq!(parts[1].filename.as_deref(), Some(b"a b.php".as_slice()));
        assert_eq!(parts[1].data, b"");
        assert_eq!(parts[1].headers[1], b"Content-Type: text/plain");
        assert_eq!(parse(TYPE, b"--xyz--", Limits::default()), Ok(vec![]));
    }

    #[test]
    fn boundary_parameter_is_validated() {
        assert_eq!(
            boundary(b"multipart/form-data; charset=x; BOUNDARY=\"a b\"").unwrap(),
            b"a b"
        );
        for bad in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=a; boundary=b",
            "multipart/form-data; boundary=a\"b",
            "multipart/form-data; boundary=\"a \"",
            "multipart/form-data; boundary=a{b",
        ] {
            assert_eq!(boundary(bad.as_bytes()), Err(Error::Boundary), "{bad}");
        }
        let long = format!("multipart/form-data; boundary={}", "a".repeat(71));
        assert_eq!(boundary(long.as_bytes()), Err(Error::Boundary));
    }

    #[test]
    fn ambiguous_bodies_are_rejected_whole() {
        let part = "--xyz\nContent-Disposition: form-data; name=\"a\"\n\nv\n";
        for bad in [
            format!("preamble\n{part}--xyz--\n"),
            format!("{part}--xyz--\nepilogue"),
            part.to_string(),
            format!("{part}--xyz"),
            "--xyz\nContent-Disposition: form-data; name=\"a\"\nv\n--xyz--\n".into(),
            "--xyz\nContent-Type: text/plain\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: attachment; name=\"a\"\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: form-data\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: form-data; name=\"\"\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: form-data; name=\"a\"; filename*=x\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: form-data; name=\"a\\\"b\"\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: form-data; name=\"a\"\nContent-Disposition: form-data; name=\"b\"\n\nv\n--xyz--\n".into(),
            "--xyz\nContent-Disposition: form-data; name=\"a\"\n folded\n\nv\n--xyz--\n".into(),
            "--xyz \nContent-Disposition: form-data; name=\"a\"\n\nv\n--xyz--\n".into(),
        ] {
            assert_eq!(parse(TYPE, &body(&bad), Limits::default()), Err(Error::Malformed), "{bad}");
        }
        // Bare line feeds are not line ends.
        let bare = format!("{part}--xyz--\n");
        assert_eq!(
            parse(TYPE, bare.as_bytes(), Limits::default()),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn every_resource_limit_is_enforced() {
        let data =
            body("--xyz\nContent-Disposition: form-data; name=\"a\"\nX-One: 1\n\nv\n--xyz--\n");
        let limits = Limits {
            bytes: data.len(),
            parts: 1,
            headers: 2,
            header_bytes: 40,
        };
        assert!(parse(TYPE, &data, limits).is_ok());
        let cases = [
            (
                Limits {
                    bytes: data.len() - 1,
                    ..limits
                },
                Error::Size,
            ),
            (Limits { parts: 0, ..limits }, Error::Parts),
            (
                Limits {
                    headers: 1,
                    ..limits
                },
                Error::Headers,
            ),
            (
                Limits {
                    header_bytes: 39,
                    ..limits
                },
                Error::Headers,
            ),
        ];
        for (limit, error) in cases {
            assert_eq!(parse(TYPE, &data, limit), Err(error));
        }
        let many = format!(
            "{}--xyz--\r\n",
            "--xyz\r\nContent-Disposition: form-data; name=a\r\n\r\n\r\n".repeat(65)
        );
        let wide = Limits {
            parts: usize::MAX,
            ..Limits::default()
        };
        assert_eq!(parse(TYPE, many.as_bytes(), wide), Err(Error::Parts));
    }
}
