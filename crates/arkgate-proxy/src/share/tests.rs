//! The exchange of records between replicas, against a store on loopback.
//! Every hash and key here is synthetic.

use super::*;
use arkgate_behavior::{
    Hashed,
    share::{NOTHING, Shared},
    signal::Observation,
};
use std::cell::RefCell;

const KEY: &[u8] = b"synthetic key of a fleet of proxies, 48 bytes...";
const POLICY: [u8; 8] = [3; 8];

/// A store on loopback, as `tests/store.rs` starts one.
struct Server(std::process::Child, SocketAddr);

impl Server {
    fn start() -> Self {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let port = addr.port().to_string();
        let child = std::process::Command::new("redis-server")
            .args(["--bind", "127.0.0.1", "--port", &port])
            .args(["--save", "", "--appendonly", "no"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Self(child, addr)
    }

    /// A connection of a test, once the store answers.
    fn connect(&self) -> Store {
        let began = Instant::now();
        loop {
            let store = Store::connect(self.1).ok();
            if let Some(mut store) = store
                && store.now().is_ok()
            {
                return store;
            }
            assert!(began.elapsed() < Duration::from_secs(20), "no store");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One replica without its thread: a test runs its rounds.
struct Replica {
    share: Share,
    metrics: Metrics,
    store: Store,
    reader: Reader,
    waiting: Waiting,
    /// What it was told, batch by batch.
    learned: RefCell<Vec<([u8; 8], Vec<Shared>)>>,
}

impl Replica {
    fn of(server: &Server, key: &[u8], origin: u8) -> Self {
        let metrics = Metrics::new().unwrap();
        let share = Share::new(&Keys::of(key).unwrap(), metrics.clone());
        share.running.store(true, Ordering::SeqCst);
        share.follow(POLICY);
        let mut store = server.connect();
        let now_ms = store.now().unwrap();
        Self {
            share,
            metrics,
            store,
            reader: Reader::at([origin; 8], 0, Origins::default(), now_ms),
            waiting: Waiting {
                policy: [0; 8],
                records: Vec::with_capacity(OUTBOX),
                sent: 0,
            },
            learned: RefCell::new(Vec::new()),
        }
    }

    fn round(&mut self) {
        let learned = &self.learned;
        let learn = |policy: &[u8; 8], records: &[Shared]| {
            learned.borrow_mut().push((*policy, records.to_vec()));
        };
        round(
            &self.share,
            &mut self.store,
            &mut self.reader,
            &mut self.waiting,
            &learn,
        )
        .unwrap();
    }

    /// The records that it was told so far, and forgets them.
    fn told(&self) -> Vec<Shared> {
        let batches = self.learned.take();
        batches
            .into_iter()
            .flat_map(|(policy, records)| {
                assert_eq!(policy, POLICY);
                records
            })
            .collect()
    }

    fn counted(&self, event: &str) -> u64 {
        counted(&self.metrics, event)
    }
}

fn counted(metrics: &Metrics, event: &str) -> u64 {
    let text = String::from_utf8(metrics.render().unwrap()).unwrap();
    let line = format!("arkgate_behavior_shared_total{{event=\"{event}\"}} ");
    let found = text.lines().find_map(|l| l.strip_prefix(line.as_str()));
    found.map_or(0, |count| count.parse().unwrap())
}

/// A request on the route `route` of the order, of the client `client`.
fn walked(client: u8, route: u16) -> Shared {
    Shared {
        cells: [Some(Hashed::from_bytes([client; 16])), None, None],
        seen: Observation {
            route: Some(route),
            ..NOTHING
        },
        keys: [u64::from(client) + 1, 0, 0],
        ..Shared::EMPTY
    }
}

/// The largest record that there is.
fn large(client: u8) -> Shared {
    let hashed = |seed: u8| Some(Hashed::from_bytes([seed; 16]));
    Shared {
        cells: [hashed(client), hashed(2), hashed(3)],
        seen: Observation {
            now: 0,
            login: Some(arkgate_behavior::Login::Failure),
            account: hashed(4),
            not_found: hashed(5),
            object: Some(arkgate_behavior::Object {
                id: Hashed::from_bytes([6; 16]),
                number: Some(7),
                route: 8,
                denied: true,
            }),
            network: hashed(2),
            route: Some(9),
            explored: arkgate_behavior::Explored {
                input: true,
                forbidden: hashed(10),
                names: arkgate_behavior::Names::from_bits(&[127; 16]).unwrap(),
            },
        },
        keys: [1, 2, 3],
        // The highest input that there is: a bit above it is no record.
        inputs: [1 << (arkgate_behavior::combined::INPUTS - 1), 2, 4],
        samples: 1,
        given: arkgate_behavior::given::Pair::told(11, 12),
    }
}

/// The batches that the stream holds, as bytes.
fn stream(store: &mut Store) -> Vec<Vec<u8>> {
    let read: Value = cmd("XREAD")
        .arg("STREAMS")
        .arg(STREAM)
        .arg("0-0")
        .query(&mut store.0)
        .unwrap();
    entries(read).into_iter().map(|(_, bytes)| bytes).collect()
}

fn add(store: &mut Store, bytes: &[u8]) {
    let _: String = cmd("XADD")
        .arg(STREAM)
        .arg("*")
        .arg("b")
        .arg(bytes)
        .query(&mut store.0)
        .unwrap();
}

#[test]
fn what_one_replica_tells_is_counted_once_by_each_other_one() {
    let server = Server::start();
    let mut a = Replica::of(&server, KEY, 1);
    let mut b = Replica::of(&server, KEY, 2);
    let mut c = Replica::of(&server, KEY, 3);
    let records = [walked(10, 1), walked(10, 2), large(11)];
    for record in records {
        a.share.tell(&POLICY, record);
    }
    a.round();
    assert_eq!(a.counted("sent"), 3);
    b.round();
    c.round();
    assert_eq!(b.told(), records);
    assert_eq!(c.told(), records);
    // Its own batch is no news for the one that wrote it, and a second
    // round reads nothing a second time.
    for replica in [&mut a, &mut b, &mut c] {
        replica.round();
        assert_eq!(replica.told(), []);
        assert_eq!(replica.counted("refused"), 0);
    }
    // Both ways, and in the order in which each was told.
    b.share.tell(&POLICY, walked(20, 1));
    c.share.tell(&POLICY, walked(30, 1));
    b.round();
    c.round();
    a.round();
    assert_eq!(a.told(), [walked(20, 1), walked(30, 1)]);
    b.round();
    assert_eq!(b.told(), [walked(30, 1)]);
}

#[test]
fn the_notes_of_given_objects_leave_room_for_the_records_of_requests() {
    let server = Server::start();
    let a = Replica::of(&server, KEY, 1);
    let note = |id: u64| Shared {
        given: arkgate_behavior::given::Pair::told(id, 7),
        ..Shared::EMPTY
    };
    for id in 1..=OUTBOX_NOTES as u64 {
        a.share.tell(&POLICY, note(id));
    }
    assert_eq!(a.counted("dropped"), 0);
    // One more note is left out, and a request is still told of.
    a.share.tell(&POLICY, note(u64::MAX));
    assert_eq!(a.counted("dropped"), 1);
    for at in 0..(OUTBOX - OUTBOX_NOTES) as u16 {
        a.share.tell(&POLICY, walked(10, at + 1));
    }
    assert_eq!(a.counted("dropped"), 1);
    a.share.tell(&POLICY, walked(10, 1));
    assert_eq!(a.counted("dropped"), 2);
}

#[test]
fn a_batch_that_the_key_did_not_sign_is_refused() {
    let server = Server::start();
    let mut a = Replica::of(&server, KEY, 1);
    let mut b = Replica::of(&server, KEY, 2);
    let mut stranger = Replica::of(&server, b"another synthetic key of 32 bytes", 9);
    // A batch under another key, bytes that are no batch, nothing at all,
    // and a batch of the fleet with one bit turned.
    stranger.share.tell(&POLICY, walked(66, 1));
    stranger.round();
    let mut raw = server.connect();
    add(&mut raw, b"not a batch");
    add(&mut raw, b"");
    a.share.tell(&POLICY, walked(10, 1));
    a.round();
    let mut turned = stream(&mut raw).pop().unwrap();
    turned[share::HEAD_BYTES + 3] ^= 1;
    add(&mut raw, &turned);
    b.round();
    // Only what the fleet signed is counted.
    assert_eq!(b.told(), [walked(10, 1)]);
    assert_eq!(b.counted("refused"), 4);
    // The other way round the fleet is refused too.
    stranger.round();
    assert_eq!(stranger.told(), []);
    assert!(stranger.counted("refused") >= 1);
}

#[test]
fn a_batch_that_is_told_a_second_time_is_refused() {
    let server = Server::start();
    let mut a = Replica::of(&server, KEY, 1);
    let mut b = Replica::of(&server, KEY, 2);
    let mut raw = server.connect();
    a.share.tell(&POLICY, walked(10, 1));
    a.round();
    let first = stream(&mut raw).pop().unwrap();
    // In the same read as the batch itself, and in a later one.
    add(&mut raw, &first);
    b.round();
    assert_eq!(b.told(), [walked(10, 1)]);
    assert_eq!(b.counted("refused"), 1);
    add(&mut raw, &first);
    b.round();
    assert_eq!(b.told(), []);
    assert_eq!(b.counted("refused"), 2);
    // A later batch of the same replica is taken, and the one before it
    // stays refused after that.
    a.share.tell(&POLICY, walked(10, 2));
    a.round();
    add(&mut raw, &first);
    b.round();
    assert_eq!(b.told(), [walked(10, 2)]);
    assert_eq!(b.counted("refused"), 3);
}

#[test]
fn a_batch_of_another_time_is_refused_and_one_that_waited_is_not_counted() {
    let server = Server::start();
    let mut a = Replica::of(&server, KEY, 1);
    let mut b = Replica::of(&server, KEY, 2);
    let mut raw = server.connect();
    // Signed by the fleet with a time that is not the one of the store: a
    // batch that somebody kept and wrote again much later looks like this.
    let now_ms = raw.now().unwrap();
    for (sequence, sent_ms) in [
        (1, now_ms - SKEW_MS - 1_000),
        (2, now_ms + SKEW_MS + 1_000),
        (3, 0),
    ] {
        let head = Head {
            origin: [7; 8],
            sequence,
            sent_ms,
            policy: POLICY,
        };
        let mut body = Vec::new();
        share::encode(&head, &[walked(66, 1)], &mut body);
        add(&mut raw, &a.share.seal(body).unwrap());
    }
    b.round();
    assert_eq!(b.told(), []);
    assert_eq!(b.counted("refused"), 3);
    // The same with the time of the store is taken.
    let head = Head {
        origin: [7; 8],
        sequence: 4,
        sent_ms: now_ms,
        policy: POLICY,
    };
    let mut body = Vec::new();
    share::encode(&head, &[walked(66, 2)], &mut body);
    add(&mut raw, &a.share.seal(body).unwrap());
    b.round();
    assert_eq!(b.told(), [walked(66, 2)]);
    // A batch that waited in the store for longer than a moment: the
    // requests of it are over.
    a.share.tell(&POLICY, walked(10, 1));
    a.round();
    thread::sleep(Duration::from_millis(STALE_MS + 300));
    b.round();
    assert_eq!(b.told(), []);
    assert_eq!((b.counted("stale"), b.counted("refused")), (1, 3));
}

#[test]
fn more_records_than_one_write_takes_go_out_in_the_next_rounds() {
    let server = Server::start();
    let mut a = Replica::of(&server, KEY, 1);
    let mut b = Replica::of(&server, KEY, 2);
    // The largest records: about a hundred fit a batch.
    let fit = (share::MAX_BATCH - share::HEAD_BYTES) / share::MAX_RECORD;
    let all = SENT * fit * 2 + 7;
    for at in 0..all {
        a.share.tell(&POLICY, large((at % 250) as u8));
    }
    // What came while the first ones went out waits behind them.
    a.round();
    assert_eq!(a.counted("sent"), (SENT * fit) as u64);
    a.share.tell(&POLICY, walked(99, 1));
    a.round();
    a.round();
    assert_eq!(a.counted("sent"), all as u64);
    a.round();
    assert_eq!(a.counted("sent"), all as u64 + 1);
    let mut told = Vec::new();
    for _ in 0..4 {
        b.round();
        told.extend(b.told());
    }
    assert_eq!(told.len(), all + 1);
    assert_eq!(told.last(), Some(&walked(99, 1)));
    let large: Vec<Shared> = (0..all).map(|at| large((at % 250) as u8)).collect();
    assert_eq!(told[..all], large);
    assert_eq!((b.counted("refused"), a.counted("dropped")), (0, 0));
}

fn share() -> (Share, Metrics) {
    let metrics = Metrics::new().unwrap();
    let share = Share::new(&Keys::of(KEY).unwrap(), metrics.clone());
    share.follow(POLICY);
    (share, metrics)
}

#[test]
fn a_new_connection_reads_from_the_millisecond_it_asked_in() {
    let server = Server::start();
    let a = Replica::of(&server, KEY, 1);
    let mut raw = server.connect();
    // A batch that the store takes in the millisecond in which a reader
    // asked for the time is one of after the question as likely as one of
    // before it. An entry with that very time is written here, since no
    // test can make two calls fall into one millisecond.
    let now_ms = raw.now().unwrap() + 60_000;
    let mut b = Replica::of(&server, KEY, 2);
    b.reader = Reader::at([2; 8], 0, Origins::default(), now_ms);
    let head = Head {
        origin: [1; 8],
        sequence: 1,
        sent_ms: now_ms,
        policy: POLICY,
    };
    let mut body = Vec::new();
    share::encode(&head, &[walked(10, 1)], &mut body);
    let sealed = a.share.seal(body).unwrap();
    for id in [format!("{}-5", now_ms - 1), format!("{now_ms}-0")] {
        let _: String = cmd("XADD")
            .arg(STREAM)
            .arg(&id)
            .arg("b")
            .arg(sealed.as_slice())
            .query(&mut raw.0)
            .unwrap();
    }
    // The entry of the millisecond before is not read, and the one of the
    // same millisecond is. The time of the store in the answer is behind
    // these made-up ids, so nothing here is stale.
    b.round();
    assert_eq!(b.told(), [walked(10, 1)]);
    assert_eq!(b.counted("refused"), 0);
    assert_eq!(b.reader.cursor, format!("{now_ms}-0"));
}

#[test]
fn a_full_list_leaves_the_next_record_out() {
    let (share, metrics) = share();
    share.running.store(true, Ordering::SeqCst);
    for at in 0..OUTBOX + 5 {
        share.tell(&POLICY, walked((at % 250) as u8, 1));
    }
    assert_eq!(counted(&metrics, "dropped"), 5);
    let mut list = Vec::new();
    assert_eq!(share.take(&mut list), POLICY);
    assert_eq!(list.len(), OUTBOX);
    // The list that came back is the one that fills next.
    share.tell(&POLICY, walked(1, 2));
    assert_eq!(share.take(&mut list), POLICY);
    assert_eq!(list, [walked(1, 2)]);
}

#[test]
fn a_record_of_another_policy_and_one_that_says_nothing_are_left_out() {
    let (share, metrics) = share();
    share.running.store(true, Ordering::SeqCst);
    let mut list = Vec::new();
    share.tell(&[4; 8], walked(1, 1));
    share.tell(&POLICY, Shared::EMPTY);
    assert_eq!(share.take(&mut list), POLICY);
    assert_eq!(list, []);
    // Only the first is a record that was lost.
    assert_eq!(counted(&metrics, "dropped"), 1);
    // A new policy drops what waits under the one before.
    share.tell(&POLICY, walked(1, 1));
    share.tell(&POLICY, walked(1, 2));
    share.follow([4; 8]);
    assert_eq!(counted(&metrics, "dropped"), 3);
    share.tell(&[4; 8], walked(1, 3));
    assert_eq!(share.take(&mut list), [4; 8]);
    assert_eq!(list, [walked(1, 3)]);
    // The same policy again drops nothing.
    share.tell(&[4; 8], walked(1, 4));
    share.follow([4; 8]);
    share.take(&mut list);
    assert_eq!(list, [walked(1, 4)]);
}

#[test]
fn a_process_without_a_store_keeps_no_record() {
    let (share, metrics) = share();
    let mut list = Vec::new();
    for route in 0..100 {
        share.tell(&POLICY, walked(1, route));
    }
    share.take(&mut list);
    assert_eq!(list, []);
    assert_eq!(counted(&metrics, "dropped"), 0);
    assert!(!share.online());
}

#[test]
fn the_keys_of_one_file_are_three_and_the_same_on_every_replica() {
    let (one, other) = (Keys::of(KEY).unwrap(), Keys::of(KEY).unwrap());
    assert_eq!((one.hash, one.score), (other.hash, other.score));
    assert_ne!(one.hash[..16], one.score);
    let metrics = Metrics::new().unwrap();
    let (a, b) = (
        Share::new(&one, metrics.clone()),
        Share::new(&other, metrics.clone()),
    );
    assert_eq!(a.mac(b"batch"), b.mac(b"batch"));
    assert_ne!(a.mac(b"batch"), a.mac(b"batcH"));
    // Neither of the hash keys signs a batch.
    for bytes in [&one.hash[..], &one.score[..]] {
        let key = PKey::hmac(bytes).unwrap();
        let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
        signer.update(LABEL_BATCH).unwrap();
        signer.update(b"batch").unwrap();
        let mac = signer.sign_to_vec().unwrap();
        assert_ne!(
            Some(&mac[..MAC_BYTES]),
            a.mac(b"batch").as_ref().map(|m| &m[..])
        );
    }
    // Another file: other keys, all three.
    let third = Keys::of(b"another synthetic key of 32 bytes").unwrap();
    assert_ne!(one.hash, third.hash);
    assert_ne!(one.score, third.score);
    assert_ne!(a.mac(b"batch"), Share::new(&third, metrics).mac(b"batch"));
}

#[test]
fn a_sealed_batch_opens_with_its_key_and_with_nothing_else() {
    let (share, metrics) = share();
    let head = Head {
        origin: [1; 8],
        sequence: 1,
        sent_ms: 5,
        policy: POLICY,
    };
    let records = [walked(1, 1), large(2)];
    let mut body = Vec::new();
    share::encode(&head, &records, &mut body);
    let sealed = share.seal(body.clone()).unwrap();
    assert_eq!(sealed.len(), body.len() + MAC_BYTES);
    assert_eq!(share.open(&sealed), Some((head, records.to_vec())));
    // Every bit of it counts, and so does its length.
    for at in 0..sealed.len() {
        let mut turned = sealed.clone();
        turned[at] ^= 0x80;
        assert_eq!(share.open(&turned), None, "byte {at}");
    }
    for length in 0..sealed.len() {
        assert_eq!(share.open(&sealed[..length]), None, "{length} bytes");
    }
    let other = Share::new(
        &Keys::of(b"another synthetic key of 32 bytes").unwrap(),
        metrics,
    );
    assert_eq!(other.open(&sealed), None);
    // Signed, and still no batch: more bytes than a batch has, and bytes
    // that the format does not read.
    let long = share
        .seal(vec![share::VERSION; share::MAX_BATCH + 1])
        .unwrap();
    assert_eq!(share.open(&long), None);
    assert_eq!(share.open(&share.seal(b"signed".to_vec()).unwrap()), None);
}

#[test]
fn the_number_of_a_batch_has_to_rise_for_its_replica() {
    let mut origins = Origins::default();
    let (a, b) = ([1; 8], [2; 8]);
    assert!(origins.newer(a, 5, 1_000));
    assert!(!origins.newer(a, 5, 1_001));
    assert!(!origins.newer(a, 4, 1_002));
    assert!(origins.newer(a, 6, 1_003));
    // Each replica has its own numbers.
    assert!(origins.newer(b, 1, 1_004));
    assert!(!origins.newer(b, 1, 1_005));
    // A replica that was silent for long is forgotten: its old batches
    // are then refused by their time, which the caller tests first.
    assert!(origins.newer(a, 1, 1_003 + REMEMBERED_MS + 1));
    // The list holds a fixed number of replicas.
    let mut origins = Origins::default();
    for at in 0..ORIGINS as u64 + 50 {
        assert!(origins.newer(at.to_le_bytes(), 1, 1_000 + at));
        assert!(origins.0.len() <= ORIGINS);
    }
    // The newest ones are the ones that it still knows.
    let last = (ORIGINS as u64 + 49).to_le_bytes();
    assert!(!origins.newer(last, 1, 1_400));
}

#[test]
fn an_answer_of_another_shape_has_no_entries() {
    let bulk = |text: &str| Value::BulkString(text.as_bytes().to_vec());
    let entry = |id: &str, bytes: &str| {
        Value::Array(vec![bulk(id), Value::Array(vec![bulk("b"), bulk(bytes)])])
    };
    let answer =
        |rows: Vec<Value>| Value::Array(vec![Value::Array(vec![bulk(STREAM), Value::Array(rows)])]);
    let read = entries(answer(vec![entry("5-0", "one"), entry("5-1", "two")]));
    assert_eq!(
        read,
        [
            ("5-0".to_owned(), b"one".to_vec()),
            ("5-1".to_owned(), b"two".to_vec())
        ]
    );
    // An entry without a value, with a number for an id or with no fields
    // is left out, and the ones around it stay.
    let odd = vec![
        Value::Array(vec![bulk("6-0"), Value::Array(vec![bulk("b")])]),
        Value::Array(vec![
            Value::Int(7),
            Value::Array(vec![bulk("b"), bulk("x")]),
        ]),
        Value::Array(vec![bulk("8-0")]),
        Value::Nil,
        entry("9-0", "kept"),
    ];
    assert_eq!(entries(answer(odd)), [("9-0".to_owned(), b"kept".to_vec())]);
    for none in [
        Value::Nil,
        Value::Int(1),
        Value::Array(Vec::new()),
        Value::Array(vec![Value::Nil]),
        Value::Array(vec![Value::Array(vec![bulk(STREAM)])]),
        Value::Array(vec![Value::Array(vec![bulk(STREAM), Value::Int(3)])]),
    ] {
        assert_eq!(entries(none), []);
    }
    assert_eq!(id_ms("1700000000123-4"), Some(1_700_000_000_123));
    for none in ["", "-", "x-1", "5", "-5-1"] {
        assert_eq!(id_ms(none), None, "{none}");
    }
}
