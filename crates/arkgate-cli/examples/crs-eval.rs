//! Offline regression adapter. Fixture URLs and destination addresses are never used.
//!
//! Reads a program on the first line of standard input, then one request per
//! line. Prints the matched rule IDs and why inspection was incomplete, if so.
use arkgate_engine::crs::{Program, Transaction};
use arkgate_engine::xml::Limits;
use std::{error::Error, io};

/// Method, target, protocol, headers and body of one fixture request.
type Case = (
    String,
    String,
    String,
    Vec<(String, String)>,
    Option<String>,
);

fn main() -> Result<(), Box<dyn Error>> {
    let mut lines = io::stdin().lines();
    let program: Program = serde_json::from_str(&lines.next().ok_or("missing program")??)?;
    let prepared = program.prepare()?;
    for line in lines {
        let (method, uri, version, headers, body): Case = serde_json::from_str(&line?)?;
        let headers: Vec<_> = headers
            .into_iter()
            .map(|(name, value)| (name, value.into_bytes()))
            .collect();
        let tx = Transaction::request(
            &method,
            uri.as_bytes(),
            &version,
            &headers,
            body.as_deref().map(str::as_bytes),
            Limits::default(),
        );
        let output = serde_json::json!({
            "matched": prepared.evaluate(&tx).matched,
            "incomplete": tx.incomplete(),
        });
        println!("{output}");
    }
    Ok(())
}
