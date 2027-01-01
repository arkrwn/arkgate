//! Changes the request after inspection and before the upstream sees it.
use arkgate_engine::Engine;
use arkgate_engine::ir::{HeaderEdit, RewriteRoute};
use pingora::http::RequestHeader;
use pingora::{Error, ErrorType};

/// The rewrite of the route that the request was matched to, if any.
pub fn route<'a>(engine: &'a Engine, id: Option<&str>) -> Option<&'a RewriteRoute> {
    engine
        .policy()
        .routes
        .iter()
        .find(|route| Some(route.id.as_str()) == id)
        .and_then(|route| route.rewrite.as_ref())
}

fn name(value: &str) -> pingora::Result<http::HeaderName> {
    http::HeaderName::from_bytes(value.as_bytes())
        .map_err(|_| Error::explain(ErrorType::HTTPStatus(500), "invalid rewritten header name"))
}

pub fn apply(req: &mut RequestHeader, rewrite: &RewriteRoute) -> pingora::Result<()> {
    if let Some(host) = &rewrite.host {
        req.insert_header("host", host.as_str())?;
    }
    for edit in &rewrite.request_headers {
        let (HeaderEdit::Set { name: field, .. } | HeaderEdit::Remove { name: field }) = edit;
        // An upstream that reads `_` as `-` takes `x_role` for `x-role`.
        // A client must not get a value past a header that the route sets
        // or takes away by writing it that way.
        let aliases: Vec<_> = req
            .headers
            .keys()
            .filter(|other| {
                other.as_str() != field && crate::identity::same_name(other.as_str(), field)
            })
            .cloned()
            .collect();
        for alias in aliases {
            req.remove_header(&alias);
        }
        match edit {
            HeaderEdit::Set { name: field, value } => {
                req.insert_header(name(field)?, value.as_str())?;
            }
            HeaderEdit::Remove { name: field } => {
                req.remove_header(&name(field)?);
            }
        }
    }
    path(req, rewrite)?;
    Ok(())
}

fn path(req: &mut RequestHeader, rewrite: &RewriteRoute) -> pingora::Result<()> {
    if rewrite.strip_prefix.is_none() && rewrite.prepend_prefix.is_none() {
        return Ok(());
    }
    let raw = req.uri.path();
    let rest = match &rewrite.strip_prefix {
        Some(prefix) => {
            let Some(rest) = raw.strip_prefix(prefix.as_str()) else {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(500),
                    "the path does not start with the strip prefix",
                ));
            };
            if !rest.is_empty() && !rest.starts_with('/') {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(500),
                    "the strip prefix ends inside a path segment",
                ));
            }
            rest
        }
        None => raw,
    };
    if rest.split('/').any(|segment| segment == "..") {
        return Err(Error::explain(
            ErrorType::HTTPStatus(500),
            "the rewritten path has a `..` segment",
        ));
    }
    let mut candidate = String::new();
    if let Some(prefix) = &rewrite.prepend_prefix {
        candidate.push_str(prefix.trim_end_matches('/'));
    }
    candidate.push_str(rest);
    if candidate.is_empty() {
        candidate.push('/');
    }
    if !candidate.starts_with('/') {
        return Err(Error::explain(
            ErrorType::HTTPStatus(500),
            "the rewritten path does not start with a slash",
        ));
    }
    let normalized = crate::strict::rewritten_path(&candidate).ok_or_else(|| {
        Error::explain(
            ErrorType::HTTPStatus(500),
            "the rewritten path is not valid",
        )
    })?;
    if let Some(prefix) = &rewrite.prepend_prefix {
        let base = crate::strict::rewritten_path(prefix).ok_or_else(|| {
            Error::explain(
                ErrorType::HTTPStatus(500),
                "the prepend prefix is not valid",
            )
        })?;
        let base = base.trim_end_matches('/');
        if !(normalized == base || normalized.starts_with(&format!("{base}/"))) {
            return Err(Error::explain(
                ErrorType::HTTPStatus(500),
                "the rewritten path escapes the prepended prefix",
            ));
        }
    }
    let query = req
        .uri
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    let uri = format!("{candidate}{query}").parse().map_err(|_| {
        Error::explain(
            ErrorType::HTTPStatus(500),
            "the rewritten path is not valid",
        )
    })?;
    req.set_uri(uri);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> RequestHeader {
        let mut req = RequestHeader::build("GET", b"/api/x", None).unwrap();
        req.insert_header("host", "edge.example").unwrap();
        req.insert_header("x-keep", "one").unwrap();
        req.insert_header("x-gone", "two").unwrap();
        req
    }

    #[test]
    fn set_remove_and_host() {
        let rewrite = RewriteRoute {
            request_headers: vec![
                HeaderEdit::Set {
                    name: "x-keep".into(),
                    value: "changed".into(),
                },
                HeaderEdit::Remove {
                    name: "x-gone".into(),
                },
            ],
            host: Some("upstream.internal".into()),

            ..RewriteRoute::default()
        };
        let mut req = request();
        apply(&mut req, &rewrite).unwrap();
        assert_eq!(req.headers["x-keep"], "changed");
        assert!(!req.headers.contains_key("x-gone"));
        assert_eq!(req.headers["host"], "upstream.internal");
    }

    /// The same header written with an underscore goes with it.
    #[test]
    fn another_spelling_of_an_edited_header_is_removed() {
        let rewrite = RewriteRoute {
            request_headers: vec![
                HeaderEdit::Set {
                    name: "x-user-role".into(),
                    value: "guest".into(),
                },
                HeaderEdit::Remove {
                    name: "x-internal".into(),
                },
            ],
            ..RewriteRoute::default()
        };
        let mut req = request();
        for (field, value) in [
            ("x_user_role", "admin"),
            ("x_user-role", "admin"),
            ("x_internal", "1"),
            ("x-user-roles", "kept"),
        ] {
            req.insert_header(field, value).unwrap();
        }
        apply(&mut req, &rewrite).unwrap();
        assert_eq!(req.headers["x-user-role"], "guest");
        for gone in ["x_user_role", "x_user-role", "x_internal", "x-internal"] {
            assert!(!req.headers.contains_key(gone), "{gone}");
        }
        assert_eq!(req.headers["x-user-roles"], "kept");
    }
}
