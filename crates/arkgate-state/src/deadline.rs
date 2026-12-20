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
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// The system refuses a wait of no time and one that is too long. A longer
/// silence than this is not what any caller means.
const SHORTEST: Duration = Duration::from_micros(1);
const LONGEST: Duration = Duration::from_secs(24 * 3600);
/// The most that one write hands to the system. Some systems let a larger
/// write go on past its timeout for as long as the peer takes a little.
const CHUNK: usize = 16 << 10;

/// The moment at which an exchange has to be over.
#[derive(Clone, Debug)]
pub struct Deadline {
    /// Without a value the end is further away than the clock can tell.
    until: Option<Instant>,
    wait: Duration,
    /// A wait on the socket ran out. A TLS library can report that as
    /// something else, so it is kept here.
    ran_out: Arc<AtomicBool>,
}

impl Deadline {
    /// Starts the clock. Call it before the connection is made.
    pub fn new(total: Duration) -> Self {
        Self {
            until: Instant::now().checked_add(total),
            wait: total.clamp(SHORTEST, LONGEST),
            ran_out: Arc::default(),
        }
    }

    /// No single wait is longer than `wait`. The deadline still ends the
    /// exchange, however often the peer breaks its silence.
    #[must_use]
    pub fn silence(mut self, wait: Duration) -> Self {
        self.wait = wait.clamp(SHORTEST, LONGEST);
        self
    }

    /// What is left of the whole time.
    fn rest(&self) -> io::Result<Duration> {
        let rest = match self.until {
            Some(until) => until.checked_duration_since(Instant::now()),
            None => Some(LONGEST),
        };
        rest.filter(|rest| !rest.is_zero()).ok_or_else(|| {
            self.ran_out.store(true, Ordering::Relaxed);
            ErrorKind::TimedOut.into()
        })
    }

    /// The time that the next wait may take.
    pub fn left(&self) -> io::Result<Duration> {
        Ok(self.rest()?.min(self.wait))
    }

    /// Whether the exchange ran out of time: the deadline has passed, or a
    /// wait on the socket ended without the peer. A caller asks this after
    /// a failure, to name the cause.
    pub fn late(&self) -> bool {
        self.ran_out.load(Ordering::Relaxed)
            || self.until.is_some_and(|until| Instant::now() >= until)
    }

    /// Connects within the time that is left, and within `most` of it.
    pub fn connect(&self, addr: &SocketAddr, most: Duration) -> io::Result<Timed> {
        let socket = TcpStream::connect_timeout(addr, self.left()?.min(most))?;
        Ok(self.over(socket))
    }

    /// Connects to the first address that accepts. An address that does not
    /// answer cannot use up the time of the later ones or of the exchange:
    /// each one still to try gets an equal share of what is left, one share
    /// stays for the exchange, and no share is longer than `most`.
    pub fn connect_any(&self, addrs: &[SocketAddr], most: Duration) -> io::Result<Timed> {
        self.first(addrs, most, TcpStream::connect_timeout)
    }

    fn first(
        &self,
        addrs: &[SocketAddr],
        most: Duration,
        connect: impl Fn(&SocketAddr, Duration) -> io::Result<TcpStream>,
    ) -> io::Result<Timed> {
        let mut last = io::Error::from(ErrorKind::AddrNotAvailable);
        for (at, addr) in addrs.iter().enumerate() {
            let shares = u32::try_from(addrs.len() - at).unwrap_or(u32::MAX);
            let share = self.rest()? / shares.saturating_add(1);
            match connect(addr, share.clamp(SHORTEST, most.max(SHORTEST))) {
                Ok(socket) => return Ok(self.over(socket)),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Puts every read and write of the socket under the deadline.
    pub fn over(&self, socket: TcpStream) -> Timed {
        Timed {
            socket,
            deadline: self.clone(),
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

impl Timed {
    /// The system reports a wait that ran out in two ways. Both become
    /// `TimedOut`, which no caller and no TLS library tries again.
    fn ended<T>(&self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|error| match error.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => {
                self.deadline.ran_out.store(true, Ordering::Relaxed);
                ErrorKind::TimedOut.into()
            }
            _ => error,
        })
    }
}

impl Read for Timed {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.deadline.left()?))?;
        let result = self.socket.read(bytes);
        self.ended(result)
    }
}

impl Write for Timed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.deadline.left()?))?;
        let result = self.socket.write(&bytes[..bytes.len().min(CHUNK)]);
        self.ended(result)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slow::{self, Slow};
    use std::{cell::RefCell, net::TcpListener, thread};

    #[test]
    fn a_wait_gets_the_time_that_is_left_and_no_more_than_the_silence() {
        let deadline = Deadline::new(Duration::from_secs(60));
        let left = deadline.left().unwrap();
        assert!(left > Duration::from_secs(59) && left <= Duration::from_secs(60));
        let quiet = deadline.clone().silence(Duration::from_secs(10));
        assert_eq!(quiet.left().unwrap(), Duration::from_secs(10));
        let over = Deadline::new(Duration::ZERO);
        assert_eq!(over.left().unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(over.late() && !deadline.late());
        // The silence does not bring a deadline back that has passed.
        let over = over.silence(Duration::from_secs(10));
        assert_eq!(over.left().unwrap_err().kind(), ErrorKind::TimedOut);
    }

    #[test]
    fn a_total_beyond_the_clock_is_far_away_and_does_not_panic() {
        for total in [Duration::MAX, Duration::from_secs(u64::MAX / 2)] {
            let deadline = Deadline::new(total);
            assert_eq!(deadline.left().unwrap(), LONGEST);
            assert!(!deadline.late());
            let quiet = deadline.silence(Duration::MAX);
            assert_eq!(quiet.left().unwrap(), LONGEST);
        }
    }

    #[test]
    fn a_silence_of_no_time_is_the_shortest_wait_and_no_invalid_input() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let deadline = Deadline::new(Duration::from_secs(30)).silence(Duration::ZERO);
        assert_eq!(deadline.left().unwrap(), SHORTEST);
        let mut stream = deadline.connect(&addr, Duration::from_secs(30)).unwrap();
        let error = stream.read(&mut [0; 1]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        // The silence ended the wait, long before the deadline.
        assert!(deadline.late());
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

    /// A write of more than the system keeps for a peer ends at the
    /// deadline, whether the peer takes nothing or a little.
    fn written(slow: Slow) {
        let peer = slow::peer(None, slow, "", b"");
        let addr = SocketAddr::from(([127, 0, 0, 1], peer.port));
        let start = Instant::now();
        let deadline = Deadline::new(slow::TOTAL);
        let mut stream = deadline.connect(&addr, slow::TOTAL).unwrap();
        let error = stream.write_all(&slow::large()).unwrap_err();
        peer.held_within(start.elapsed(), slow::SLACK / 2);
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(deadline.late());
    }

    #[test]
    fn a_write_to_a_peer_that_never_reads_ends_at_the_deadline() {
        written(Slow::Deaf);
    }

    #[test]
    fn a_write_to_a_peer_that_reads_slowly_ends_at_the_deadline() {
        written(Slow::Sip);
    }

    /// Stands in for the system: `dead` addresses wait as long as they may
    /// and then fail, like a host that drops what it gets. So the test does
    /// not depend on which address hangs on which system.
    fn tried(
        deadline: &Deadline,
        addrs: &[SocketAddr],
        dead: usize,
    ) -> (io::Result<Timed>, Vec<Duration>) {
        let waits = RefCell::new(Vec::new());
        let result = deadline.first(addrs, Duration::from_millis(2500), |addr, wait| {
            waits.borrow_mut().push(wait);
            if waits.borrow().len() <= dead {
                thread::sleep(wait);
                return Err(ErrorKind::TimedOut.into());
            }
            TcpStream::connect_timeout(addr, wait)
        });
        (result, waits.into_inner())
    }

    /// Answers each connection with one byte after `pause`.
    fn late_answer(pause: Duration) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            while let Ok((mut socket, _)) = listener.accept() {
                thread::sleep(pause);
                let _ = socket.write_all(b"a");
            }
        });
        addr
    }

    #[test]
    fn a_dead_first_address_leaves_time_for_an_answer_after_a_second() {
        let addr = late_answer(Duration::from_secs(1));
        let deadline = Deadline::new(Duration::from_secs(3));
        let (stream, waits) = tried(&deadline, &[addr, addr], 1);
        // A third of the time for each address and a third for the exchange.
        assert!(waits[0] <= Duration::from_secs(1), "{waits:?}");
        let mut byte = [0; 1];
        stream.unwrap().read_exact(&mut byte).unwrap();
        assert!(!deadline.late());
    }

    #[test]
    fn two_dead_addresses_still_reach_the_third() {
        let addr = late_answer(Duration::ZERO);
        let deadline = Deadline::new(slow::TOTAL);
        let (stream, waits) = tried(&deadline, &[addr, addr, addr], 2);
        assert_eq!(waits.len(), 3);
        let share = slow::TOTAL / 4;
        assert!(waits.iter().all(|wait| *wait <= share), "{waits:?}");
        let mut byte = [0; 1];
        stream.unwrap().read_exact(&mut byte).unwrap();
        // About a quarter of the time is left for the exchange.
        assert!(deadline.left().unwrap() > share / 4);
    }

    #[test]
    fn no_address_gets_more_than_the_cap_and_none_is_an_error() {
        let addr = late_answer(Duration::ZERO);
        let deadline = Deadline::new(Duration::from_secs(60));
        let (stream, waits) = tried(&deadline, &[addr], 0);
        assert!(stream.is_ok());
        assert_eq!(waits, [Duration::from_millis(2500)]);
        let (none, _) = tried(&deadline, &[], 0);
        assert_eq!(none.unwrap_err().kind(), ErrorKind::AddrNotAvailable);
    }
}
