//! Offline regression adapter. Fixture URLs and destination addresses are never used.
use arkgate_engine::crs::{Program, Transaction};
use arkgate_engine::xml::Limits;
use std::{error::Error, io};

fn main() -> Result<(), Box<dyn Error>> {
    let mut lines = io::stdin().lines();
    let program: Program = serde_json::from_str(&lines.next().ok_or("missing program")??)?;
    let prepared = program.prepare()?;
    for line in lines {
        let (method, headers): (String, Vec<(String, String)>) = serde_json::from_str(&line?)?;
        let headers: Vec<_> = headers
            .into_iter()
            .map(|(name, value)| (name, value.into_bytes()))
            .collect();
        let tx = Transaction::request(&method, b"/", "HTTP/1.1", &headers, None, Limits::default());
        println!(
            "{}",
            serde_json::to_string(&prepared.evaluate(&tx).matched)?
        );
    }
    Ok(())
}
