#![no_main]

// A batch of what the replicas tell each other. The bytes of the
// input are read as a batch from a store, and then they build records that
// are written and read back. Nothing panics, a batch that is read stays
// within the bounds of the format and writes back as the same bytes, and
// what the writer writes is read as what it was given.

use arkgate_behavior::given::Pair;
use arkgate_behavior::share::{
    self, HEAD_BYTES, Head, MAX_BATCH, MAX_RECORD, MAX_RECORDS, NOTHING, Shared,
};
use arkgate_behavior::{Explored, Hashed, Login, Names, Object, Observation, combined::INPUTS};
use libfuzzer_sys::fuzz_target;

/// The bytes of the input, in order, and zeros after its end.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    fn number(&mut self) -> u64 {
        let mut bytes = [0; 8];
        for byte in &mut bytes {
            *byte = self.byte();
        }
        u64::from_le_bytes(bytes)
    }

    fn hashed(&mut self) -> Hashed {
        let mut bytes = [0; 16];
        for byte in &mut bytes {
            *byte = self.byte();
        }
        Hashed::from_bytes(bytes)
    }

    /// A record with the parts that three bytes of flags name.
    fn record(&mut self) -> Shared {
        let flags = u32::from(self.byte()) | u32::from(self.byte()) << 8;
        let flags = flags | u32::from(self.byte()) << 16;
        let has = |bit: u16| flags >> bit & 1 == 1;
        let mut record = Shared::EMPTY;
        for (at, cell) in record.cells.iter_mut().enumerate() {
            if has(at as u16) {
                *cell = Some(self.hashed());
            }
        }
        record.seen = Observation {
            now: 0,
            login: match (has(3), has(4)) {
                (true, _) => Some(Login::Failure),
                (_, true) => Some(Login::Success),
                _ => None,
            },
            account: has(5).then(|| self.hashed()),
            not_found: has(6).then(|| self.hashed()),
            object: has(7).then(|| Object {
                id: self.hashed(),
                number: has(8).then(|| self.number()),
                route: self.number() as u16,
                denied: has(9),
            }),
            network: has(10).then(|| self.hashed()),
            route: has(11).then(|| self.number() as u16),
            explored: Explored {
                input: has(16),
                forbidden: has(17).then(|| self.hashed()),
                names: match has(18) {
                    // From one name to more than the most, which are cut.
                    true => {
                        let count = usize::from(self.byte() % 20) + 1;
                        Names::of((0..count).map(|_| self.hashed()))
                    }
                    false => Names::NONE,
                },
            },
        };
        for (at, key) in record.keys.iter_mut().enumerate() {
            if has(12 + at as u16) {
                *key = self.number();
            }
        }
        if has(15) {
            for bits in &mut record.inputs {
                *bits = self.number() & ((1u64 << INPUTS) - 1);
            }
            record.samples = self.number() as u16;
        }
        // An object that an answer gave: any two numbers, of
        // which the ones that can be no pair are no part of the record.
        if has(19) {
            record.given = Pair::told(self.number(), self.number() as u32);
        }
        record
    }
}

/// A record as a reader gets it: the observation of a record without a
/// cell is not written.
fn written(mut record: Shared) -> Shared {
    if record.cells.iter().all(Option::is_none) {
        record.seen = NOTHING;
    }
    record
}

fuzz_target!(|data: &[u8]| {
    // The bytes of a store.
    if let Some((head, records)) = share::decode(data) {
        assert!(data.len() <= MAX_BATCH && records.len() <= MAX_RECORDS);
        assert!(data.len() <= HEAD_BYTES + records.len() * MAX_RECORD);
        let mut again = Vec::new();
        assert_eq!(share::encode(&head, &records, &mut again), records.len());
        assert_eq!(again, data);
    }

    // Records of a replica.
    let mut input = Input(data);
    let head = Head {
        origin: input.number().to_le_bytes(),
        sequence: input.number(),
        sent_ms: input.number(),
        policy: input.number().to_le_bytes(),
    };
    let count = usize::from(input.byte()) * 5;
    let records: Vec<Shared> = (0..count).map(|_| input.record()).collect();
    let mut batch = Vec::new();
    let taken = share::encode(&head, &records, &mut batch);
    assert!(taken <= records.len() && taken <= MAX_RECORDS);
    assert!(batch.len() <= MAX_BATCH);
    // What did not fit is at least what a batch always has room for.
    if taken < records.len() {
        assert!(batch.len() + MAX_RECORD > MAX_BATCH || taken == MAX_RECORDS);
    }
    let expected: Vec<Shared> = records[..taken].iter().copied().map(written).collect();
    assert_eq!(share::decode(&batch), Some((head, expected)));
    // One byte more or one byte less is no batch.
    batch.push(0);
    assert_eq!(share::decode(&batch), None);
    batch.truncate(batch.len() - 2);
    assert_eq!(share::decode(&batch), None);
});
