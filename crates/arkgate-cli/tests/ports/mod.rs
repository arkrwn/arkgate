//! Loopback ports for test fixtures.
//!
//! A test binds a port, releases it, and starts a process on it. In that gap
//! the kernel could hand the port to another `bind(0)` in the same test
//! process or to a client connection. Ports therefore come from below the
//! ephemeral ranges of Linux (32768 and up) and macOS (49152 and up), and
//! every candidate is bound before it is returned.

use std::net::TcpListener;
use std::sync::atomic::{AtomicU16, Ordering};

const FIRST: u16 = 20_000;
const COUNT: u16 = 12_000;

/// One loopback port that no client connection can take in between.
pub fn bind() -> TcpListener {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // A wide shift per process, so two test processes rarely meet.
    let own = (std::process::id() as u16 % 60) * 200;
    loop {
        let port = FIRST + (own + NEXT.fetch_add(1, Ordering::Relaxed)) % COUNT;
        if port == 8443 || port == 9443 {
            continue;
        }
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            return listener;
        }
    }
}
