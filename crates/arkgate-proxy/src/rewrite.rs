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
        match edit {
            HeaderEdit::Set { name: field, value } => {
                req.insert_header(name(field)?, value.as_str())?;
            }
            HeaderEdit::Remove { name: field } => {
                req.remove_header(&name(field)?);
            }
        }
    }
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
        };
        let mut req = request();
        apply(&mut req, &rewrite).unwrap();
        assert_eq!(req.headers["x-keep"], "changed");
        assert!(!req.headers.contains_key("x-gone"));
        assert_eq!(req.headers["host"], "upstream.internal");
    }
}
