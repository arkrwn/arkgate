//! Offline regression adapter. Fixture URLs and destination addresses are never used.
use arkgate_engine::crs::{Direction, Program};
use std::{error::Error, io};

fn main() -> Result<(), Box<dyn Error>> {
    let mut lines = io::stdin().lines();
    let program: Program = serde_json::from_str(&lines.next().ok_or("missing program")??)?;
    let prepared = program.prepare()?;
    for line in lines {
        let (method, headers): (String, Vec<(String, String)>) = serde_json::from_str(&line?)?;
        let score = prepared.evaluate(Direction::Request { method: &method }, &headers, None);
        println!("{}", serde_json::to_string(&score.matched)?);
    }
    Ok(())
}
