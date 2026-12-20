//! One deadline for a whole exchange with another host.
//!
//! A timeout on a socket bounds one wait. A peer that sends one byte before
//! each of them ends keeps a thread for as long as it likes, also inside a
//! TLS handshake. So the clock starts once, before the connection is made,
//! and every wait on the socket gets the time that is left of it.
//!
//! The lookup of a name is not covered: the system gives no way to bound it
//! without a thread of its own.

use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

/// The moment at which an exchange has to be over.
#[derive(Clone, Copy, Debug)]
pub struct Deadline {
    until: Instant,
    wait: Duration,
}

impl Deadline {
    /// Starts the clock. Call it before the connection is made.
    pub fn new(total: Duration) -> Self {
        Self {
            until: Instant::now() + total,
            wait: total,
        }
    }

    /// No single wait is longer than `wait`. The deadline still ends the
    /// exchange, however often the peer breaks its silence.
    #[must_use]
    pub fn silence(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// The time that the next wait may take.
    pub fn left(&self) -> io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .map(|left| left.min(self.wait))
            .ok_or_else(|| ErrorKind::TimedOut.into())
    }

    /// Whether the time is used up. A caller asks this after a failure, to
    /// name the cause.
    pub fn passed(&self) -> bool {
        Instant::now() >= self.until
    }

    /// Connects within the time that is left, and within `most` of it.
    pub fn connect(&self, addr: &SocketAddr, most: Duration) -> io::Result<Timed> {
        let socket = TcpStream::connect_timeout(addr, self.left()?.min(most))?;
        Ok(self.over(socket))
    }

    /// Puts every read and write of the socket under the deadline.
    pub fn over(&self, socket: TcpStream) -> Timed {
        Timed {
            socket,
            deadline: *self,
        }
    }
}

/// A socket on which no read and no write outlasts the deadline. A TLS
/// handshake over it is bound as well, because it reads and writes here.
#[derive(Debug)]
pub struct Timed {
    socket: TcpStream,
    deadline: Deadline,
}

/// The system reports a wait that ran out in two ways. Both become
/// `TimedOut`, which no caller and no TLS library tries again.
fn ended<T>(result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => ErrorKind::TimedOut.into(),
        _ => error,
    })
}

impl Read for Timed {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.deadline.left()?))?;
        ended(self.socket.read(bytes))
    }
}

impl Write for Timed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.deadline.left()?))?;
        ended(self.socket.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn a_wait_gets_the_time_that_is_left_and_no_more_than_the_silence() {
        let deadline = Deadline::new(Duration::from_secs(60));
        let left = deadline.left().unwrap();
        assert!(left > Duration::from_secs(59) && left <= Duration::from_secs(60));
        let quiet = deadline.silence(Duration::from_secs(10));
        assert_eq!(quiet.left().unwrap(), Duration::from_secs(10));
        let over = Deadline::new(Duration::ZERO);
        assert_eq!(over.left().unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(over.passed() && !deadline.passed());
        // The silence does not bring a deadline back that has passed.
        let over = over.silence(Duration::from_secs(10));
        assert_eq!(over.left().unwrap_err().kind(), ErrorKind::TimedOut);
    }

    #[test]
    fn a_peer_that_sends_one_byte_at_a_time_does_not_move_the_deadline() {
        const TOTAL: Duration = Duration::from_millis(600);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            // Longer than the test allows, and it stops when nobody reads.
            for _ in 0..200 {
                if socket.write_all(b"a").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let deadline = Deadline::new(TOTAL).silence(Duration::from_millis(200));
        let mut stream = deadline.connect(&addr, TOTAL).unwrap();
        let mut all = Vec::new();
        let error = stream.read_to_end(&mut all).unwrap_err();
        let took = start.elapsed();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(!all.is_empty());
        assert!(took >= TOTAL, "ended early after {took:?}");
        assert!(took < TOTAL + Duration::from_secs(4), "held for {took:?}");
        // A write after the deadline does not reach the socket either.
        assert_eq!(stream.write(b"a").unwrap_err().kind(), ErrorKind::TimedOut);
        drop(stream);
        peer.join().unwrap();
    }
}
