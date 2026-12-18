//! Browser sharing is opt-in. Only the gateway owns these response fields.
use crate::ListenerMode;
use arkgate_engine::ir::Cors;
use http::HeaderMap;
use pingora::http::{RequestHeader, ResponseHeader};

const METHOD: &str = "access-control-request-method";
const HEADERS: &str = "access-control-request-headers";

pub fn preflight(req: &RequestHeader, mode: ListenerMode, enabled: bool) -> bool {
    enabled
        && mode != ListenerMode::Waf
        && req.method == http::Method::OPTIONS
        && req.headers.contains_key("origin")
        && req.headers.contains_key(METHOD)
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn permits(c: &Cors, req: &HeaderMap) -> bool {
    let Some(method) = single(req, METHOD) else {
        return false;
    };
    if !c.methods.iter().any(|m| m == method) {
        return false;
    }
    req.get_all(HEADERS).iter().all(|v| {
        v.to_str().is_ok_and(|names| {
            names.split(',').all(|name| {
                c.headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(name.trim()))
            })
        })
    })
}

fn vary(response: &mut ResponseHeader, field: &'static str) -> pingora::Result<()> {
    let present = response
        .headers
        .get_all("vary")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|s| s.trim() == "*" || s.trim().eq_ignore_ascii_case(field));
    if !present {
        response.append_header("vary", field)?;
    }
    Ok(())
}

fn allowed<'a>(c: &'a Cors, req: &HeaderMap) -> Option<&'a str> {
    let origin = single(req, "origin")?;
    c.origins
        .iter()
        .find(|o| *o == "*" || *o == origin)
        .map(String::as_str)
}

fn grant(c: &Cors, origin: &str, res: &mut ResponseHeader) -> pingora::Result<()> {
    res.insert_header("access-control-allow-origin", origin)?;
    if c.credentials {
        res.insert_header("access-control-allow-credentials", "true")?;
    }
    Ok(())
}

fn vary_origin(c: &Cors, res: &mut ResponseHeader) -> pingora::Result<()> {
    if !c.origins.iter().any(|s| s == "*") {
        vary(res, "Origin")?;
    }
    Ok(())
}

pub fn answer(c: &Cors, req: &HeaderMap) -> pingora::Result<ResponseHeader> {
    let origin = allowed(c, req).filter(|_| permits(c, req));
    let mut res = ResponseHeader::build(if origin.is_some() { 204 } else { 403 }, Some(8))?;
    vary_origin(c, &mut res)?;
    vary(&mut res, "Access-Control-Request-Method")?;
    vary(&mut res, "Access-Control-Request-Headers")?;
    if let Some(origin) = origin {
        grant(c, origin, &mut res)?;
        res.insert_header("access-control-allow-methods", c.methods.join(", "))?;
        if !c.headers.is_empty() {
            res.insert_header("access-control-allow-headers", c.headers.join(", "))?;
        }
        res.insert_header("access-control-max-age", c.max_age.to_string())?;
    } else {
        res.insert_header("content-length", "0")?;
    }
    Ok(res)
}

pub fn decorate(c: &Cors, req: &HeaderMap, res: &mut ResponseHeader) -> pingora::Result<()> {
    let old: Vec<_> = res
        .headers
        .keys()
        .filter(|n| n.as_str().starts_with("access-control-"))
        .cloned()
        .collect();
    for name in old {
        res.remove_header(&name);
    }
    vary_origin(c, res)?;
    // A wildcard is independent of Origin, including for cached GETs.
    if let Some(origin) =
        allowed(c, req).or_else(|| c.origins.iter().any(|s| s == "*").then_some("*"))
    {
        grant(c, origin, res)?;
        if !c.expose.is_empty() {
            res.insert_header("access-control-expose-headers", c.expose.join(", "))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_is_cache_invariant_and_vary_is_not_duplicated() {
        let mut cors = Cors {
            origins: vec!["*".into()],
            methods: vec!["GET".into()],
            headers: vec![],
            expose: vec![],
            credentials: false,
            max_age: 0,
        };
        let mut response = ResponseHeader::build(200, None).unwrap();
        decorate(&cors, &HeaderMap::new(), &mut response).unwrap();
        assert_eq!(response.headers["access-control-allow-origin"], "*");
        assert!(!response.headers.contains_key("vary"));
        cors.origins = vec!["https://example.org".into()];
        response.insert_header("vary", "Accept, ORIGIN").unwrap();
        decorate(&cors, &HeaderMap::new(), &mut response).unwrap();
        assert!(!response.headers.contains_key("access-control-allow-origin"));
        assert_eq!(response.headers.get_all("vary").iter().count(), 1);
        assert_eq!(response.headers["vary"], "Accept, ORIGIN");
    }
}
