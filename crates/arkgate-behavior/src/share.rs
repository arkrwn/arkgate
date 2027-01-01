//! What the replicas of a proxy tell each other about a request.
//!
//! A [`Shared`] is what one finished request gave to the layers that count
//! across requests: the cells of the behavior layer that count it, its
//! observation without the time, and the keys and inputs of combined
//! scoring. A batch is a [`Head`] and up to [`MAX_RECORDS`] of them in at
//! most [`MAX_BATCH`] bytes.
//!
//! The crate stays pure: this module has no I/O, no key and no clock. The
//! caller signs a batch and checks the signature before it reads one, and
//! the time of a record is the time at which its reader counts it.
//!
//! **Nothing here trusts its input.** [`decode`] reads bytes that came from
//! a store. It never panics, never allocates more than [`MAX_RECORDS`]
//! records, and takes a batch only when every byte of it was read as what
//! the format says: a batch with one byte too many, one too few, a flag
//! that does not fit the others or a key of zero is no batch.

use crate::{
    Hashed,
    combined::{INPUTS, Inputs},
    given::Pair,
    signal::{Explored, Login, Names, Object, Observation},
};

/// The version of the format, the first byte of a batch. Version 2 had
/// flags of 32 bits, the parts and samples of 16 bits. Version
/// 3 has inputs of 64 bits and the object that an answer gave. A
/// replica reads the batches of its own version and no other, so replicas
/// of two versions count apart until all are of one.
pub const VERSION: u8 = 3;
/// The bytes of the head of a batch.
pub const HEAD_BYTES: usize = 35;
/// The most bytes of one record.
pub const MAX_RECORD: usize = 223;
/// The most bytes of a batch, without the signature of its caller.
pub const MAX_BATCH: usize = 16 * 1024;
/// The most records of a batch.
pub const MAX_RECORDS: usize = 1024;

/// The place of each kind of client in the arrays of a [`Shared`].
pub const IP: usize = 0;
pub const NETWORK: usize = 1;
pub const SUBJECT: usize = 2;

const CELL_IP: u32 = 1 << 0;
const CELL_NETWORK: u32 = 1 << 1;
const CELL_SUBJECT: u32 = 1 << 2;
const LOGIN_FAILURE: u32 = 1 << 3;
const LOGIN_SUCCESS: u32 = 1 << 4;
const ACCOUNT: u32 = 1 << 5;
const NOT_FOUND: u32 = 1 << 6;
const OBJECT: u32 = 1 << 7;
const OBJECT_NUMBER: u32 = 1 << 8;
const OBJECT_DENIED: u32 = 1 << 9;
const FROM_NETWORK: u32 = 1 << 10;
const ROUTE: u32 = 1 << 11;
const KEY_IP: u32 = 1 << 12;
const KEY_NETWORK: u32 = 1 << 13;
const KEY_SUBJECT: u32 = 1 << 14;
const INPUTS_SET: u32 = 1 << 15;

/// The upstream refused what the request sent.
const INPUT_REFUSED: u32 = 1 << 16;
/// The path of an answer `403`.
const FORBIDDEN: u32 = 1 << 17;
/// The names of the query parameters.
const NAMES: u32 = 1 << 18;
/// An object that an answer gave to a client.
const GIVEN: u32 = 1 << 19;
/// Every flag that the format has.
const KNOWN: u32 = (1 << 20) - 1;

const CELLS: [u32; 3] = [CELL_IP, CELL_NETWORK, CELL_SUBJECT];
const KEYS: [u32; 3] = [KEY_IP, KEY_NETWORK, KEY_SUBJECT];
/// What only a record with a cell can have: the parts of an observation.
const SEEN: u32 = LOGIN_FAILURE
    | LOGIN_SUCCESS
    | ACCOUNT
    | NOT_FOUND
    | OBJECT
    | OBJECT_NUMBER
    | OBJECT_DENIED
    | FROM_NETWORK
    | ROUTE
    | INPUT_REFUSED
    | FORBIDDEN
    | NAMES;

const _: () = assert!(INPUTS <= 64);
// The flags, three cells, an account, a path, an object with its route and
// number, a network, a route, the path of a `403`, the names with their
// count, three keys, three sets of inputs, the samples and a given object.
const NAMES_BYTES: usize = 1 + arkgate_engine::ir::BehaviorSignalId::MAX_NAMES;
const _: () =
    assert!(MAX_RECORD == 4 + 48 + 16 + 16 + 26 + 16 + 2 + 16 + NAMES_BYTES + 24 + 24 + 2 + 12);
const _: () = assert!(HEAD_BYTES == 1 + 8 + 8 + 8 + 8 + 2);
const _: () = assert!(HEAD_BYTES + MAX_RECORD <= MAX_BATCH);

/// What one finished request gave, as its replica tells the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shared {
    /// The cells of the behavior layer that count the request: the address,
    /// its network and the subject. All `None` in a record that is for
    /// combined scoring alone.
    pub cells: [Option<Hashed>; 3],
    /// The observation, for the cells. Its `now` is not shared: a reader
    /// counts a record at its own time.
    pub seen: Observation,
    /// The keys of combined scoring for the address, its network and the
    /// subject. Zero is none.
    pub keys: [u64; 3],
    /// The inputs of the request for each of the three, one bit each.
    pub inputs: [Inputs; 3],
    /// The signals that the request was a failure sample of in the cell of
    /// its network, when the replica that sends says so.
    pub samples: u16,
    /// An object that an answer gave to a client. Such a record
    /// is of an answer and not of a request, and may have nothing else.
    pub given: Option<Pair>,
}

/// An observation that counts nothing, at no time.
pub const NOTHING: Observation = Observation {
    now: 0,
    login: None,
    account: None,
    not_found: None,
    object: None,
    network: None,
    route: None,
    explored: Explored::NONE,
};

impl Shared {
    /// A record with nothing in it. It is not sent.
    pub const EMPTY: Self = Self {
        cells: [None; 3],
        seen: NOTHING,
        keys: [0; 3],
        inputs: [0; 3],
        samples: 0,
        given: None,
    };

    /// Whether the record says anything to another replica: it has a cell
    /// with something to count, or a key with an input.
    pub fn says_something(&self) -> bool {
        let seen = &self.seen;
        let counts = seen.login.is_some()
            || seen.account.is_some()
            || seen.not_found.is_some()
            || seen.object.is_some()
            || seen.route.is_some()
            || seen.explored != Explored::NONE
            || (self.cells[SUBJECT].is_some() && seen.network.is_some());
        let cell = self.cells.iter().any(Option::is_some) && counts;
        let scored = (self.inputs.iter().any(|bits| *bits != 0) || self.samples != 0)
            && self.keys.iter().any(|key| *key != 0);
        // A cell with a key and nothing to count can still fire nothing,
        // so the key alone says nothing.
        cell || scored || self.given.is_some()
    }

    fn flags(&self) -> u32 {
        let mut flags = 0;
        for (cell, bit) in self.cells.iter().zip(CELLS) {
            if cell.is_some() {
                flags |= bit;
            }
        }
        if self.cells.iter().any(Option::is_some) {
            let seen = &self.seen;
            flags |= match seen.login {
                Some(Login::Failure) => LOGIN_FAILURE,
                Some(Login::Success) => LOGIN_SUCCESS,
                None => 0,
            };
            let object = seen.object.as_ref();
            let parts = [
                (seen.account.is_some(), ACCOUNT),
                (seen.not_found.is_some(), NOT_FOUND),
                (object.is_some(), OBJECT),
                (object.is_some_and(|o| o.number.is_some()), OBJECT_NUMBER),
                (object.is_some_and(|o| o.denied), OBJECT_DENIED),
                (seen.network.is_some(), FROM_NETWORK),
                (seen.route.is_some(), ROUTE),
                (seen.explored.input, INPUT_REFUSED),
                (seen.explored.forbidden.is_some(), FORBIDDEN),
                (!seen.explored.names.is_empty(), NAMES),
            ];
            for (on, bit) in parts {
                if on {
                    flags |= bit;
                }
            }
        }
        for (key, bit) in self.keys.iter().zip(KEYS) {
            if *key != 0 {
                flags |= bit;
            }
        }
        if self.inputs.iter().any(|bits| *bits != 0) || self.samples != 0 {
            flags |= INPUTS_SET;
        }
        if self.given.is_some() {
            flags |= GIVEN;
        }
        flags
    }

    /// Writes the record at the end of `out`: at most [`MAX_RECORD`] bytes.
    /// The observation of a record without a cell is not written.
    pub fn write(&self, out: &mut Vec<u8>) {
        let flags = self.flags();
        out.extend_from_slice(&flags.to_le_bytes());
        for cell in self.cells.iter().flatten() {
            out.extend_from_slice(cell.as_bytes());
        }
        let seen = &self.seen;
        if flags & ACCOUNT != 0
            && let Some(account) = &seen.account
        {
            out.extend_from_slice(account.as_bytes());
        }
        if flags & NOT_FOUND != 0
            && let Some(path) = &seen.not_found
        {
            out.extend_from_slice(path.as_bytes());
        }
        if flags & OBJECT != 0
            && let Some(object) = &seen.object
        {
            out.extend_from_slice(object.id.as_bytes());
            out.extend_from_slice(&object.route.to_le_bytes());
            if let Some(number) = object.number {
                out.extend_from_slice(&number.to_le_bytes());
            }
        }
        if flags & FROM_NETWORK != 0
            && let Some(network) = &seen.network
        {
            out.extend_from_slice(network.as_bytes());
        }
        if flags & ROUTE != 0
            && let Some(route) = seen.route
        {
            out.extend_from_slice(&route.to_le_bytes());
        }
        if flags & FORBIDDEN != 0
            && let Some(path) = &seen.explored.forbidden
        {
            out.extend_from_slice(path.as_bytes());
        }
        if flags & NAMES != 0 {
            let names = seen.explored.names.bits();
            // At most 16.
            out.push(names.len() as u8);
            out.extend_from_slice(names);
        }
        for key in self.keys.iter().filter(|key| **key != 0) {
            out.extend_from_slice(&key.to_le_bytes());
        }
        if flags & INPUTS_SET != 0 {
            for bits in self.inputs {
                out.extend_from_slice(&bits.to_le_bytes());
            }
            out.extend_from_slice(&self.samples.to_le_bytes());
        }
        if let Some(pair) = &self.given {
            out.extend_from_slice(&pair.id.to_le_bytes());
            out.extend_from_slice(&pair.who.to_le_bytes());
        }
    }

    /// Reads one record from the start of `bytes`.
    fn read(bytes: &mut Bytes<'_>) -> Option<Self> {
        let flags = u32::from_le_bytes(bytes.take()?);
        if flags & !KNOWN != 0 {
            return None;
        }
        let has = |bit: u32| flags & bit != 0;
        let with_cell = CELLS.into_iter().any(has);
        // What is of an observation needs a cell that counts it. A number
        // and a refusal need their object, and a sign-in ends one way.
        if (!with_cell && flags & SEEN != 0)
            || (!has(OBJECT) && (has(OBJECT_NUMBER) || has(OBJECT_DENIED)))
            || (has(LOGIN_FAILURE) && has(LOGIN_SUCCESS))
        {
            return None;
        }
        let mut cells = [None; 3];
        for (cell, bit) in cells.iter_mut().zip(CELLS) {
            if has(bit) {
                *cell = Some(Hashed::from_bytes(bytes.take()?));
            }
        }
        let mut hashed = |bit: u32| -> Option<Option<Hashed>> {
            if !has(bit) {
                return Some(None);
            }
            Some(Some(Hashed::from_bytes(bytes.take()?)))
        };
        let account = hashed(ACCOUNT)?;
        let not_found = hashed(NOT_FOUND)?;
        let object = match hashed(OBJECT)? {
            Some(id) => {
                let route = u16::from_le_bytes(bytes.take()?);
                let number = match has(OBJECT_NUMBER) {
                    true => Some(u64::from_le_bytes(bytes.take()?)),
                    false => None,
                };
                Some(Object {
                    id,
                    number,
                    route,
                    denied: has(OBJECT_DENIED),
                })
            }
            None => None,
        };
        let mut hashed = |bit: u32| -> Option<Option<Hashed>> {
            if !has(bit) {
                return Some(None);
            }
            Some(Some(Hashed::from_bytes(bytes.take()?)))
        };
        let network = hashed(FROM_NETWORK)?;
        let route = match has(ROUTE) {
            true => Some(u16::from_le_bytes(bytes.take()?)),
            false => None,
        };
        let forbidden = match has(FORBIDDEN) {
            true => Some(Hashed::from_bytes(bytes.take()?)),
            false => None,
        };
        // The flag says that there is a name, and each is a bit of 128.
        let names = match has(NAMES) {
            true => {
                let count = usize::from(u8::from_le_bytes(bytes.take()?));
                let found = Names::from_bits(bytes.some(count)?)?;
                if found.is_empty() {
                    return None;
                }
                found
            }
            false => Names::NONE,
        };
        let mut keys = [0u64; 3];
        for (key, bit) in keys.iter_mut().zip(KEYS) {
            if has(bit) {
                *key = u64::from_le_bytes(bytes.take()?);
                // A key is never zero, so a zero is no key that was sent.
                if *key == 0 {
                    return None;
                }
            }
        }
        let mut inputs: [Inputs; 3] = [0; 3];
        let mut samples = 0;
        if has(INPUTS_SET) {
            for bits in &mut inputs {
                *bits = Inputs::from_le_bytes(bytes.take()?);
                if *bits >> INPUTS != 0 {
                    return None;
                }
            }
            samples = u16::from_le_bytes(bytes.take()?);
            // The flag says that one of them is set.
            if inputs == [0; 3] && samples == 0 {
                return None;
            }
        }
        // A pair with a part of zero, or with the bit of a mark, is none
        // that a replica sends.
        let given = match has(GIVEN) {
            true => {
                let id = u64::from_le_bytes(bytes.take()?);
                let who = u32::from_le_bytes(bytes.take()?);
                Some(Pair::told(id, who)?)
            }
            false => None,
        };
        let login = match (has(LOGIN_FAILURE), has(LOGIN_SUCCESS)) {
            (true, _) => Some(Login::Failure),
            (_, true) => Some(Login::Success),
            _ => None,
        };
        Some(Self {
            cells,
            seen: Observation {
                now: 0,
                login,
                account,
                not_found,
                object,
                network,
                route,
                explored: Explored {
                    input: has(INPUT_REFUSED),
                    forbidden,
                    names,
                },
            },
            keys,
            inputs,
            samples,
            given,
        })
    }
}

/// The bytes that are left of a batch.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    /// The next `count` bytes.
    fn some(&mut self, count: usize) -> Option<&[u8]> {
        let (head, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(head)
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }
}

/// The head of a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The replica that wrote the batch: drawn at its start.
    pub origin: [u8; 8],
    /// The number of the batch of that replica, each above the one before.
    pub sequence: u64,
    /// The time of the store in milliseconds, as the replica knew it when
    /// it wrote the batch.
    pub sent_ms: u64,
    /// What gives the records their meaning: a fingerprint of the policy
    /// that the requests ran under.
    pub policy: [u8; 8],
}

/// Writes a batch into `out`, which is cleared first: the head and as many
/// of `records` from the start as fit. Returns how many it took.
pub fn encode(head: &Head, records: &[Shared], out: &mut Vec<u8>) -> usize {
    out.clear();
    out.push(VERSION);
    out.extend_from_slice(&head.origin);
    out.extend_from_slice(&head.sequence.to_le_bytes());
    out.extend_from_slice(&head.sent_ms.to_le_bytes());
    out.extend_from_slice(&head.policy);
    out.extend_from_slice(&[0, 0]);
    let mut taken = 0usize;
    for record in records.iter().take(MAX_RECORDS) {
        if out.len() + MAX_RECORD > MAX_BATCH {
            break;
        }
        record.write(out);
        taken += 1;
    }
    // At most `MAX_RECORDS`, which a `u16` holds.
    let count = (taken as u16).to_le_bytes();
    if let Some(place) = out.get_mut(HEAD_BYTES - 2..HEAD_BYTES) {
        place.copy_from_slice(&count);
    }
    taken
}

/// Reads a batch. `None` for anything that [`encode`] does not write.
pub fn decode(bytes: &[u8]) -> Option<(Head, Vec<Shared>)> {
    if bytes.len() > MAX_BATCH {
        return None;
    }
    let mut bytes = Bytes(bytes);
    if bytes.take::<1>()? != [VERSION] {
        return None;
    }
    let head = Head {
        origin: bytes.take()?,
        sequence: u64::from_le_bytes(bytes.take()?),
        sent_ms: u64::from_le_bytes(bytes.take()?),
        policy: bytes.take()?,
    };
    let count = usize::from(u16::from_le_bytes(bytes.take()?));
    if count > MAX_RECORDS {
        return None;
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        records.push(Shared::read(&mut bytes)?);
    }
    bytes.0.is_empty().then_some((head, records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;

    fn hashed(seed: u8) -> Hashed {
        Hashed::from_bytes([seed; 16])
    }

    const HEAD: Head = Head {
        origin: [7; 8],
        sequence: 42,
        sent_ms: 1_800_000_000_123,
        policy: [9; 8],
    };

    /// The largest record: every part that the format has.
    fn full() -> Shared {
        Shared {
            cells: [Some(hashed(1)), Some(hashed(2)), Some(hashed(3))],
            seen: Observation {
                now: 0,
                login: Some(Login::Failure),
                account: Some(hashed(4)),
                not_found: Some(hashed(5)),
                object: Some(Object {
                    id: hashed(6),
                    number: Some(u64::MAX),
                    route: 65_535,
                    denied: true,
                }),
                network: Some(hashed(2)),
                route: Some(63),
                explored: Explored {
                    input: true,
                    forbidden: Some(hashed(7)),
                    names: Names::from_bits(&[127; 16]).unwrap(),
                },
            },
            keys: [u64::MAX, 1, 2],
            inputs: [(1 << INPUTS) - 1, 1, 2],
            samples: 0xffff,
            given: Pair::told(u64::MAX, u32::MAX >> 1),
        }
    }

    fn scored() -> Shared {
        Shared {
            keys: [11, 0, 13],
            inputs: [1, 0, 4],
            ..Shared::EMPTY
        }
    }

    fn walked() -> Shared {
        Shared {
            cells: [Some(hashed(8)), None, None],
            seen: Observation {
                route: Some(3),
                ..NOTHING
            },
            keys: [5, 0, 0],
            ..Shared::EMPTY
        }
    }

    #[test]
    fn a_batch_reads_back_as_it_was_written() {
        let records = [full(), scored(), walked(), Shared::EMPTY];
        let mut bytes = Vec::new();
        assert_eq!(encode(&HEAD, &records, &mut bytes), records.len());
        assert_eq!(decode(&bytes), Some((HEAD, records.to_vec())));
    }

    #[test]
    fn the_largest_record_is_as_long_as_the_bound_says() {
        let mut bytes = Vec::new();
        full().write(&mut bytes);
        assert_eq!(bytes.len(), MAX_RECORD);
        bytes.clear();
        walked().write(&mut bytes);
        // The flags, one cell, the route and one key.
        assert_eq!(bytes.len(), 4 + 16 + 2 + 8);
        bytes.clear();
        Shared::EMPTY.write(&mut bytes);
        assert_eq!(bytes, [0; 4]);
    }

    #[test]
    fn a_batch_takes_what_fits_and_no_more() {
        let records = vec![full(); 2000];
        let mut bytes = Vec::new();
        let taken = encode(&HEAD, &records, &mut bytes);
        assert_eq!(taken, (MAX_BATCH - HEAD_BYTES) / MAX_RECORD);
        assert!(bytes.len() <= MAX_BATCH);
        assert_eq!(decode(&bytes).map(|(_, read)| read.len()), Some(taken));

        // Small records are bound by their number.
        let records = vec![Shared::EMPTY; 2000];
        assert_eq!(encode(&HEAD, &records, &mut bytes), MAX_RECORDS);
        assert_eq!(
            decode(&bytes).map(|(_, read)| read.len()),
            Some(MAX_RECORDS)
        );
    }

    #[test]
    fn a_batch_that_is_cut_or_has_more_is_no_batch() {
        let records = [full(), scored(), walked()];
        let mut bytes = Vec::new();
        encode(&HEAD, &records, &mut bytes);
        for length in 0..bytes.len() {
            assert_eq!(decode(&bytes[..length]), None, "{length} bytes");
        }
        bytes.push(0);
        assert_eq!(decode(&bytes), None);
        bytes.pop();
        bytes[0] = VERSION + 1;
        assert_eq!(decode(&bytes), None);
        // More bytes than a batch has, whatever they are.
        assert_eq!(decode(&vec![VERSION; MAX_BATCH + 1]), None);
    }

    /// One record after the head, from its flags and the bytes after them.
    fn one(flags: u32, rest: &[u8]) -> Option<Shared> {
        let mut bytes = Vec::new();
        encode(&HEAD, &[], &mut bytes);
        bytes[HEAD_BYTES - 2] = 1;
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(rest);
        decode(&bytes).and_then(|(_, records)| records.first().copied())
    }

    #[test]
    fn flags_that_do_not_fit_each_other_are_refused() {
        // A part of an observation without a cell.
        assert_eq!(one(ROUTE, &[1, 0]), None);
        assert_eq!(one(LOGIN_FAILURE, &[]), None);
        assert!(one(CELL_IP | ROUTE, &[1; 18]).is_some());
        // A number or a refusal without the object.
        assert_eq!(one(CELL_IP | OBJECT_NUMBER, &[1; 24]), None);
        assert_eq!(one(CELL_IP | OBJECT_DENIED, &[1; 16]), None);
        // A sign-in that failed and worked.
        assert_eq!(one(CELL_IP | LOGIN_FAILURE | LOGIN_SUCCESS, &[1; 16]), None);
        // A key of zero.
        assert_eq!(one(KEY_IP, &[0; 8]), None);
        assert!(one(KEY_IP, &[1; 8]).is_some());
        // A flag that the format does not have.
        assert_eq!(one(KNOWN + 1, &[]), None);
        assert_eq!(one(CELL_IP | 1 << 31, &[1; 16]), None);
        // What the upstream refused, with a cell and without one.
        assert_eq!(one(INPUT_REFUSED, &[]), None);
        let refused = one(CELL_IP | INPUT_REFUSED, &[1; 16]).unwrap();
        assert!(refused.seen.explored.input);
        // Names: at least one, at most 16, each a bit of 128.
        let names = |rest: &[u8]| {
            let mut bytes = vec![1u8; 16];
            bytes.extend_from_slice(rest);
            one(CELL_IP | NAMES, &bytes)
        };
        assert_eq!(names(&[0]), None);
        assert_eq!(names(&[1, 128]), None);
        assert_eq!(names(&[2, 5]), None);
        let mut most = vec![17u8];
        most.extend_from_slice(&[5; 17]);
        assert_eq!(names(&most), None);
        let read = names(&[3, 0, 127, 5]).unwrap();
        assert_eq!(read.seen.explored.names.bits(), [0, 127, 5]);
        // An input that the code does not have.
        let mut inputs = [0u8; 26];
        inputs[..8].copy_from_slice(&(1u64 << INPUTS).to_le_bytes());
        assert_eq!(one(INPUTS_SET, &inputs), None);
        // The flag of the inputs with no input and no sample.
        assert_eq!(one(INPUTS_SET, &[0; 26]), None);
        let mut sample = [0u8; 26];
        sample[25] = 1;
        assert!(one(INPUTS_SET, &sample).is_some());
        inputs[..8].copy_from_slice(&1u64.to_le_bytes());
        assert!(one(INPUTS_SET, &inputs).is_some());
        // The last input that the code has, which is above 32 bits.
        inputs[..8].copy_from_slice(&(1u64 << (INPUTS - 1)).to_le_bytes());
        assert_eq!(
            one(INPUTS_SET, &inputs).map(|r| r.inputs[0]),
            Some(1 << (INPUTS - 1))
        );
        // A given object alone is a record, and one with a part of zero
        // or with the bit of a mark is none.
        let pair = |id: u64, who: u32| {
            let mut bytes = id.to_le_bytes().to_vec();
            bytes.extend_from_slice(&who.to_le_bytes());
            one(GIVEN, &bytes)
        };
        assert_eq!(pair(7, 9).and_then(|r| r.given), Pair::told(7, 9));
        assert!(pair(7, 9).is_some_and(|r| r.says_something()));
        assert_eq!(pair(0, 9), None);
        assert_eq!(pair(7, 0), None);
        assert_eq!(pair(7, 1 << 31), None);
        assert_eq!(one(GIVEN, &[1; 11]), None);
    }

    #[test]
    fn what_says_nothing_is_known() {
        assert!(!Shared::EMPTY.says_something());
        assert!(full().says_something());
        assert!(scored().says_something());
        assert!(walked().says_something());
        // A key without an input, and an input without a key.
        let key = Shared {
            keys: [5, 0, 0],
            ..Shared::EMPTY
        };
        assert!(!key.says_something());
        let input = Shared {
            inputs: [1, 0, 0],
            ..Shared::EMPTY
        };
        assert!(!input.says_something());
        // A cell with nothing to count.
        let cell = Shared {
            cells: [Some(hashed(1)), None, None],
            keys: [5, 0, 0],
            ..Shared::EMPTY
        };
        assert!(!cell.says_something());
        // What the upstream refused is something to count.
        let refused = Shared {
            cells: [Some(hashed(1)), None, None],
            seen: Observation {
                explored: Explored {
                    input: true,
                    ..Explored::NONE
                },
                ..NOTHING
            },
            ..Shared::EMPTY
        };
        assert!(refused.says_something());
        // A network is something to count for a subject alone.
        let from = Observation {
            network: Some(hashed(2)),
            ..NOTHING
        };
        let address = Shared {
            cells: [Some(hashed(1)), None, None],
            seen: from,
            ..Shared::EMPTY
        };
        assert!(!address.says_something());
        let subject = Shared {
            cells: [None, None, Some(hashed(3))],
            seen: from,
            ..Shared::EMPTY
        };
        assert!(subject.says_something());
    }

    #[test]
    fn no_bytes_make_the_reader_panic_and_what_it_reads_writes_back() {
        let mut random = TestRng(0x5eed_0087);
        let mut bytes = Vec::new();
        let mut again = Vec::new();
        for round in 0..20_000 {
            bytes.clear();
            let length = random.below(400) as usize;
            // Half of the rounds start as a batch with a small count, so
            // that the reader gets past the head.
            if round % 2 == 0 {
                encode(&HEAD, &[], &mut bytes);
                bytes[HEAD_BYTES - 2] = random.below(4) as u8;
            }
            for _ in 0..length {
                bytes.push(random.next() as u8);
            }
            let Some((head, records)) = decode(&bytes) else {
                continue;
            };
            // What was read is what the writer writes for it, byte for
            // byte: a batch has one form.
            assert_eq!(encode(&head, &records, &mut again), records.len());
            assert_eq!(again, bytes);
            assert_eq!(decode(&again), Some((head, records)));
        }
    }
}
