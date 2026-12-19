//! Loopback ports for test fixtures.
//!
//! A test binds a port, releases it, and starts a process on it. In that gap
//! the kernel could hand the port to another `bind(0)` in the same test
//! process or to a client connection. Ports therefore come from below the
//! ephemeral ranges of Linux (32768 and up) and macOS (49152 and up), and
//! every candidate is bound before it is returned.

use std::fs::File;
use std::net::TcpListener;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU16, Ordering};

const FIRST: u16 = 20_000;
const COUNT: u16 = 12_000;

/// One loopback port that no client connection can take in between.
/// One 200 port block per process, held by a lock file until it exits.
fn block() -> u16 {
    static BLOCK: OnceLock<(u16, File)> = OnceLock::new();
    BLOCK
        .get_or_init(|| {
            let dir = std::env::temp_dir();
            for number in 0..60u16 {
                let path = dir.join(format!("arkgate-test-ports-{number}.lock"));
                let Ok(file) = File::create(path) else {
                    continue;
                };
                if file.try_lock().is_ok() {
                    return (number, file);
                }
            }
            // Every block is taken: share block zero and accept the risk.
            (
                0,
                File::create(dir.join("arkgate-test-ports-0.lock")).unwrap(),
            )
        })
        .0
}

pub fn bind() -> TcpListener {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let own = block() * 200;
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
