//! Offline regression adapter. Fixture URLs and destination addresses are never used.
//!
//! Reads a program on the first line of standard input, then one message per
//! line. A request is `[method, target, protocol, headers, body]`. A response
//! is `[status, headers, body]`. Prints the matched rule IDs and why
//! inspection was incomplete, if so.
use arkgate_engine::crs::{Program, Transaction};
use arkgate_engine::xml::Limits;
use std::{error::Error, io};

type Headers = Vec<(String, String)>;
type Request = (String, String, String, Headers, Option<String>);
type Response = (u16, Headers, Option<String>);

fn bytes(headers: Headers) -> Vec<(String, Vec<u8>)> {
    headers
        .into_iter()
        .map(|(name, value)| (name, value.into_bytes()))
        .collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut lines = io::stdin().lines();
    let program: Program = serde_json::from_str(&lines.next().ok_or("missing program")??)?;
    let prepared = program.prepare()?;
    for line in lines {
        let line = line?;
        let tx = if let Ok((status, headers, body)) = serde_json::from_str::<Response>(&line) {
            Transaction::response(status, &bytes(headers), body.as_deref().map(str::as_bytes))
        } else {
            let (method, uri, version, headers, body): Request = serde_json::from_str(&line)?;
            Transaction::request(
                &method,
                uri.as_bytes(),
                &version,
                &bytes(headers),
                body.as_deref().map(str::as_bytes),
                Limits::default(),
            )
        };
        let output = serde_json::json!({
            "matched": prepared.evaluate(&tx).matched,
            "incomplete": tx.incomplete(),
        });
        println!("{output}");
    }
    Ok(())
}
