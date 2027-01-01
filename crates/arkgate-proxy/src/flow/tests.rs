use super::*;
use crate::ListenerMode;
use arkgate_flow::Program;
use std::os::unix::fs::PermissionsExt;

/// The routes that the flows of these tests name.
const ROUTES: [&str; 8] = [
    "start", "confirm", "pay", "submit", "cancel", "other", "second", "plain",
];

/// A flow with a branch, a step that runs once and two ends.
const CHECKOUT: &str = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    step "start" route="start"
    step "confirm" route="confirm" { after "start" }
    step "pay" route="pay" { after "confirm"; once }
    step "submit" route="submit" { after "pay"; once; end; success 201 }
    step "cancel" route="cancel" { after "start"; end }
}
"#;

/// A flow with two steps that each run once and do not need each other.
const APART: &str = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    step "start" route="start"
    step "pay" route="pay" { after "start"; once }
    step "submit" route="submit" { after "start"; once }
}
"#;

/// A second flow, with the header as its carrier.
const SECOND: &str = r#"flow "second" {
    mode "enforce"
    carrier "header"
    expires "10s"
    reject status=409
    step "open" route="other"
    step "close" route="second" { after "open"; end }
}
"#;

/// A request of a client with these headers and no body, as a POST.
fn plain(headers: &http::HeaderMap) -> Request<'_> {
    static POST: http::Method = http::Method::POST;
    plain_as(&POST, headers)
}

fn plain_as<'a>(method: &'a http::Method, headers: &'a http::HeaderMap) -> Request<'a> {
    Request {
        client: "192.0.2.7".parse().unwrap(),
        method,
        headers,
        body: BodyState::Unusable,
    }
}

fn policy(flows: &str) -> CompiledPolicy {
    let mut text = String::from("schema-version 1\n");
    for route in ROUTES {
        text.push_str(&format!(
            "route \"{route}\" {{\n    match method=\"POST\" path=\"/{route}\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}}\n"
        ));
    }
    text.push_str(flows);
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, &text).unwrap();
    arkgate_policy::compile::compile(&source, Path::new(".")).unwrap()
}

/// One process with one active policy.
struct Bench {
    flows: Arc<Flows>,
    policy: CompiledPolicy,
    program: Program,
}

/// The time of these tests, in seconds.
const NOW: u64 = 1_800_000_000;

/// The issuer of the tokens of these tests.
const ISSUER: &str = "https://id.example";

impl Bench {
    fn new(flows: &str) -> Self {
        Self::of(Key::load(None).unwrap(), 1_024, flows)
    }

    fn of(key: Key, journeys: u32, flows: &str) -> Self {
        let policy = policy(flows);
        let flows = Arc::new(Flows::new(journeys, key, Metrics::new().unwrap()));
        flows.retain(&policy);
        Self {
            program: Program::new(&policy),
            flows,
            policy,
        }
    }

    /// Makes another policy the active one, as a reload does.
    fn reload(&mut self, flows: &str) {
        self.policy = policy(flows);
        self.program = Program::new(&self.policy);
        self.flows.retain(&self.policy);
    }

    fn place(&self, route: &str) -> Place {
        let index = self.policy.routes.iter().position(|r| r.id == route);
        self.program.place(index.unwrap()).unwrap()
    }

    fn flow(&self, id: &str) -> &ir::Flow {
        self.policy.flows.iter().find(|flow| flow.id == id).unwrap()
    }

    /// A request on the route with these headers, at `now`.
    fn ask_at(
        &self,
        route: &str,
        headers: &[(&str, &str)],
        subject: Option<&str>,
        now: u64,
    ) -> (Decision, AuditRecord) {
        self.ask_as(&http::Method::POST, route, headers, subject, now)
    }

    /// The same with another method.
    fn ask_as(
        &self,
        method: &http::Method,
        route: &str,
        headers: &[(&str, &str)],
        subject: Option<&str>,
        now: u64,
    ) -> (Decision, AuditRecord) {
        let mut map = http::HeaderMap::new();
        for (name, value) in headers {
            let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
            map.append(name, value.parse().unwrap());
        }
        let subject = subject.map(|text| Subject::of(ISSUER, Some(text.into())).unwrap());
        let ip = "192.0.2.7".parse().unwrap();
        let mut audit = AuditRecord::start(ListenerMode::Gateway, ip, "p".into());
        // As `enforce::apply` leaves a request that it allowed.
        audit.decision = "allow";
        let place = self.place(route);
        let decision = self.flows.check(
            &self.policy,
            place,
            &plain_as(method, &map),
            subject.as_ref(),
            now,
            &mut audit,
        );
        (decision, audit)
    }

    /// A request with the cookie of the flow `checkout`.
    fn ask(&self, route: &str, ticket: Option<&str>) -> (Decision, AuditRecord) {
        let cookie = ticket.map(|ticket| format!("__Host-arkgate-flow-checkout={ticket}"));
        let headers: Vec<(&str, &str)> = cookie.iter().map(|c| ("cookie", c.as_str())).collect();
        self.ask_at(route, &headers, None, NOW)
    }

    /// The answer of the upstream to a request that went on: the header
    /// as the client gets it and the record as the audit log gets it.
    fn answer_at(
        &self,
        asked: (Decision, AuditRecord),
        status: u16,
        now: u64,
    ) -> (ResponseHeader, AuditRecord) {
        let (decision, mut audit) = sent(asked);
        let mut pending = match decision {
            Decision::Go(pending) => Some(pending),
            _ => panic!("the request did not go on: {:?}", audit.flow),
        };
        let mut header = ResponseHeader::build(status, None).unwrap();
        header.append_header("set-cookie", "app=1; Path=/").unwrap();
        header.insert_header("cache-control", "max-age=60").unwrap();
        self.flows.complete(
            &self.policy,
            &mut pending,
            status,
            now,
            &mut header,
            &mut audit.flow,
        );
        assert!(pending.is_none());
        (header, audit)
    }

    /// One step on the happy path: the request passes, the upstream
    /// answers `status`, and the ticket of the answer comes back.
    fn step(&self, route: &str, ticket: Option<&str>, status: u16) -> String {
        let asked = self.ask(route, ticket);
        let (header, audit) = self.answer_at(asked, status, NOW);
        let record = audit.flow.unwrap();
        assert!(record.completed, "{route}: {record:?}");
        cookie(&header, "checkout").unwrap()
    }

    fn metric(&self, series: &str) -> u64 {
        let text = String::from_utf8(self.flows.metrics.render().unwrap()).unwrap();
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '));
        value.map_or(0, |value| value.parse().unwrap())
    }

    fn errors(&self, cause: &str) -> u64 {
        self.metric(&format!("arkgate_flow_errors_total{{cause=\"{cause}\"}}"))
    }

    /// A ticket of `flow` that this process signs, whatever it says.
    fn forge(&self, flow: &str, ticket: Ticket) -> String {
        arkgate_flow::seal(self.flow(flow), &ticket, &Signing::new(&self.flows.key))
    }

    fn opened(&self, flow: &str, ticket: &str) -> Ticket {
        let signing = Signing::new(&self.flows.key);
        arkgate_flow::open(self.flow(flow), ticket.as_bytes(), &signing).unwrap()
    }
}

/// A request that went on, at the moment it is written to its upstream.
#[track_caller]
fn sent(asked: (Decision, AuditRecord)) -> (Decision, AuditRecord) {
    let (decision, audit) = asked;
    let Decision::Go(mut pending) = decision else {
        panic!("the request did not go on: {:?}", audit.flow)
    };
    pending.sent();
    (Decision::Go(pending), audit)
}

/// The same under a name that a local `cookie` does not hide.
fn cookie_of(header: &ResponseHeader, flow: &str) -> Option<String> {
    cookie(header, flow)
}

/// The ticket in the cookie that an answer sets for `flow`.
fn cookie(header: &ResponseHeader, flow: &str) -> Option<String> {
    let name = format!("__Host-arkgate-flow-{flow}=");
    let mut found = header
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok()?.strip_prefix(&name));
    let value = found.next()?;
    assert!(found.next().is_none(), "the cookie is set once");
    Some(value.split(';').next().unwrap().to_owned())
}

/// What a refusal looks like: the verdict, the cause and the reason.
#[track_caller]
fn refused(asked: &(Decision, AuditRecord), status: u16, cause: &str, reason: &str) {
    let (decision, audit) = asked;
    assert!(
        matches!(decision, Decision::Refuse(found) if *found == status),
        "{:?}",
        audit.flow
    );
    let record = audit.flow.as_ref().unwrap();
    assert_eq!((record.verdict, record.cause), ("reject", Some(cause)));
    assert!(!record.completed);
    assert_eq!(audit.decision, "block");
    assert_eq!(audit.reasons, [reason]);
    assert!(audit.shadow_reasons.is_empty());
    assert_eq!(audit.status, status);
}

#[test]
fn the_setting_is_checked_against_the_table() {
    assert_eq!(journeys(None), Ok(65_536));
    assert_eq!(journeys(Some(1_024)), Ok(1_024));
    assert_eq!(journeys(Some(1_048_576)), Ok(1_048_576));
    for outside in [0, 1, 1_023, 1_048_577, u32::MAX] {
        let said = journeys(Some(outside)).unwrap_err();
        assert_eq!(said, "flow-journeys is 1024 to 1048576 journeys");
    }
}

/// The figures of docs/sizing.md and docs/config-kdl.md. They are an
/// estimate from the sizes of the parts, not a measured footprint.
#[test]
fn the_estimate_of_the_table_follows_the_size_of_an_entry() {
    // 8 bytes more than before: the count of the budget and of
    // the tries of four steps.
    assert_eq!(size_of::<Entry>(), 64);
    // The node of a list: the id, the entry and two pointers, as large as
    // the node of `lru` with the same fields.
    let node = size_of::<([u8; 16], Entry, [usize; 2])>() as u64;
    // A bucket of an index: two pointers and a control byte.
    let bucket = 2 * size_of::<usize>() as u64 + 1;
    // Two lists in each shard, each of half its journeys.
    assert_eq!(bytes(1_024), 16 * 2 * (32 * node + 64 * bucket));
    assert_eq!(bytes(65_536), 16 * 2 * (2_048 * node + 4_096 * bucket));
    assert_eq!(bytes(1_048_576), 16 * 2 * (32_768 * node + 65_536 * bucket));
    if size_of::<usize>() == 8 {
        assert_eq!(node, 96);
        assert_eq!(bytes(1_024), 133_120);
        assert_eq!(bytes(65_536), 8_519_680);
        assert_eq!(bytes(1_048_576), 136_314_880);
    }
    // The table never holds more than the setting, also when 16 does not
    // divide it, and each shard gives half of its places to the journeys
    // that it knows more of than a ticket shows.
    for (setting, plain, kept) in [(1_030, 32, 32), (1_024, 32, 32), (65_536, 2_048, 2_048)] {
        let table = Table::new(setting, Metrics::new().unwrap());
        for shard in &table.shards {
            let shard = shard.lock().unwrap();
            assert_eq!(shard.plain.cap().get(), plain, "{setting}");
            assert_eq!(shard.kept.cap().get(), kept, "{setting}");
            assert_eq!(shard.horizon, None);
        }
    }
    assert_eq!(halves(64), (32, 32));
    assert_eq!(halves(65), (33, 32));
    assert_eq!(halves(1), (1, 1));
}

#[test]
fn the_key_frames_every_part_and_comes_from_a_private_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("flow.key");
    let put = |bytes: &[u8], mode: u32| {
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, bytes).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        Key::load(Some(&file)).map_err(|error| error.to_string())
    };
    let secret = [7u8; 32];
    let key = put(&secret, 0o600).unwrap();
    // HMAC-SHA-256 of the library over each part as 8 bytes of its length,
    // big endian, and then its bytes.
    let plain = PKey::hmac(&secret).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), &plain).unwrap();
    for part in [&b"ab"[..], b"", b"c"] {
        signer.update(&(part.len() as u64).to_be_bytes()).unwrap();
        signer.update(part).unwrap();
    }
    let expected = signer.sign_to_vec().unwrap();
    assert_eq!(key.sign(&[b"ab", b"", b"c"]).unwrap().to_vec(), expected);
    // No two lists of parts are one input.
    let all = [
        key.sign(&[b"ab", b"c"]).unwrap(),
        key.sign(&[b"a", b"bc"]).unwrap(),
        key.sign(&[b"abc"]).unwrap(),
        key.sign(&[b"abc", b""]).unwrap(),
        key.sign(&[b"", b"abc"]).unwrap(),
        key.sign(&[]).unwrap(),
    ];
    for (at, one) in all.iter().enumerate() {
        for other in &all[at + 1..] {
            assert_ne!(one, other);
        }
    }
    // Two proxies with one file agree, and a proxy without a file agrees
    // with nobody, not even with itself after a restart.
    let again = Key::load(Some(&file)).unwrap();
    assert_eq!(again.sign(&[b"a"]).unwrap(), key.sign(&[b"a"]).unwrap());
    let drawn = [Key::load(None).unwrap(), Key::load(None).unwrap()];
    assert_ne!(
        drawn[0].sign(&[b"a"]).unwrap(),
        drawn[1].sign(&[b"a"]).unwrap()
    );
    assert_ne!(drawn[0].sign(&[b"a"]).unwrap(), key.sign(&[b"a"]).unwrap());
    // The checks of `split-key`, under the name of this setting.
    for (bytes, mode, said) in [
        (
            &secret[..],
            0o644,
            "the flow-key file must be readable by its owner only, mode 600",
        ),
        (
            &secret[..],
            0o200,
            "the flow-key file must be readable by its owner",
        ),
        (
            &secret[..],
            0o4600,
            "the flow-key file must have no set-id or sticky bit",
        ),
        (
            &secret[..31],
            0o600,
            "the flow-key file holds 32 to 4096 bytes",
        ),
        (
            &[7u8; 4097][..],
            0o600,
            "the flow-key file holds 32 to 4096 bytes",
        ),
    ] {
        assert_eq!(put(bytes, mode).err().unwrap(), said);
    }
    assert!(put(&[7u8; 4096], 0o400).is_ok());
    std::fs::remove_file(&file).unwrap();
    let missing = Key::load(Some(&file)).err().unwrap().to_string();
    assert_eq!(missing, "the flow-key file cannot be read");
    let target = dir.path().join("target.key");
    std::fs::write(&target, secret).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&target, &file).unwrap();
    let linked = Key::load(Some(&file)).err().unwrap().to_string();
    assert_eq!(linked, "the flow-key is a symlink and not a file");
}

#[test]
fn the_carrier_is_read_strictly() {
    let bench = Bench::new(&format!("{CHECKOUT}{SECOND}"));
    let read = |flow: &str, lines: &[(&str, &str)]| {
        let mut map = http::HeaderMap::new();
        for (name, value) in lines {
            let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
            map.append(
                name,
                http::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        match carried(bench.flow(flow), &map) {
            Carried::Absent => "absent".to_owned(),
            Carried::Twice => "twice".to_owned(),
            Carried::Once(text) => format!("once:{}", String::from_utf8_lossy(text)),
        }
    };
    let cookie = |value: &'static str| [("cookie", value)];
    assert_eq!(read("checkout", &[]), "absent");
    assert_eq!(
        read("checkout", &cookie("__Host-arkgate-flow-checkout=T")),
        "once:T"
    );
    assert_eq!(
        read(
            "checkout",
            &cookie("a=1; __Host-arkgate-flow-checkout=T; b=2")
        ),
        "once:T"
    );
    // Without the space, with more of it, and with a tab.
    assert_eq!(
        read(
            "checkout",
            &cookie("a=1;__Host-arkgate-flow-checkout=T;b=2")
        ),
        "once:T"
    );
    assert_eq!(
        read(
            "checkout",
            &cookie("a=1;  \t__Host-arkgate-flow-checkout=T  ;b=2")
        ),
        "once:T"
    );
    // Everything after the first `=` is the value, as it is.
    for (sent, value) in [
        ("__Host-arkgate-flow-checkout=", ""),
        ("__Host-arkgate-flow-checkout==T", "=T"),
        ("__Host-arkgate-flow-checkout=\"T\"", "\"T\""),
        ("__Host-arkgate-flow-checkout= T", " T"),
        ("__Host-arkgate-flow-checkout=T=", "T="),
    ] {
        assert_eq!(read("checkout", &cookie(sent)), format!("once:{value}"));
    }
    // Twice is twice: in one line, in two, with one value or with two.
    for lines in [
        &[(
            "cookie",
            "__Host-arkgate-flow-checkout=T; __Host-arkgate-flow-checkout=T",
        )][..],
        &[(
            "cookie",
            "__Host-arkgate-flow-checkout=T; __Host-arkgate-flow-checkout=U",
        )],
        &[(
            "cookie",
            "__Host-arkgate-flow-checkout=; __Host-arkgate-flow-checkout=T",
        )],
        &[
            ("cookie", "__Host-arkgate-flow-checkout=T"),
            ("cookie", "__Host-arkgate-flow-checkout=T"),
        ],
        &[
            ("cookie", "a=1; __Host-arkgate-flow-checkout=T"),
            ("cookie", "b=2"),
            ("cookie", "__Host-arkgate-flow-checkout=U; c=3"),
        ],
    ] {
        assert_eq!(read("checkout", lines), "twice", "{lines:?}");
    }
    // A pair without a name is no carrier, whatever its value says: the
    // proxy never sets one. Alone it is nothing, and beside the carrier it
    // does not make a second one, so it cannot put a ticket in or take a
    // journey away.
    for nameless in [
        "=__Host-arkgate-flow-checkout=T",
        "a=1; = __Host-arkgate-flow-checkout=T",
        "==__Host-arkgate-flow-checkout=T",
    ] {
        assert_eq!(read("checkout", &cookie(nameless)), "absent", "{nameless}");
    }
    for beside in [
        "__Host-arkgate-flow-checkout=T; =__Host-arkgate-flow-checkout=U",
        "==__Host-arkgate-flow-checkout=U; __Host-arkgate-flow-checkout=T",
    ] {
        assert_eq!(read("checkout", &cookie(beside)), "once:T", "{beside}");
    }
    assert_eq!(read("checkout", &cookie("=T; ==; =; a")), "absent");
    // Only the exact name is the carrier of the flow.
    for other in [
        "__Host-arkgate-flow-checkout",
        "__Host-arkgate-flow-checkout2=T",
        "__Host-arkgate-flow-checkou=T",
        "x__Host-arkgate-flow-checkout=T",
        "__host-arkgate-flow-checkout=T",
        "__Host-arkgate-flow-checkout =T",
        "__Host-arkgate-flow-=T",
        "__Host-arkgate-flow-second=T",
        "arkgate-flow=T",
        "checkout=T",
        "a=__Host-arkgate-flow-checkout=T",
        "=T",
        "",
        ";;;",
    ] {
        assert_eq!(read("checkout", &cookie(other)), "absent", "{other}");
    }
    // A cookie of another flow beside the one of this flow is not a second.
    assert_eq!(
        read(
            "checkout",
            &cookie("__Host-arkgate-flow-second=U; __Host-arkgate-flow-checkout=T")
        ),
        "once:T"
    );
    // The header carrier: one line, and no cookie counts for it.
    assert_eq!(read("second", &[]), "absent");
    assert_eq!(read("second", &[("arkgate-flow", "T")]), "once:T");
    assert_eq!(read("second", &[("Arkgate-Flow", "T")]), "once:T");
    assert_eq!(
        read("second", &[("arkgate-flow", "T"), ("arkgate-flow", "T")]),
        "twice"
    );
    assert_eq!(
        read("second", &cookie("__Host-arkgate-flow-second=T")),
        "absent"
    );
    assert_eq!(read("checkout", &[("arkgate-flow", "T")]), "absent");
    // Bytes that are no text are a value like any other.
    let mut map = http::HeaderMap::new();
    let raw = http::HeaderValue::from_bytes(b"__Host-arkgate-flow-checkout=\xff\xfe").unwrap();
    map.insert("cookie", raw);
    let found = carried(bench.flow("checkout"), &map);
    assert_eq!(found, Carried::Once(b"\xff\xfe"));
}

#[test]
fn a_journey_goes_through_its_steps_in_order() {
    let bench = Bench::new(CHECKOUT);
    // The entry step needs nothing and starts a journey when it succeeds.
    let asked = bench.ask("start", None);
    let record = asked.1.flow.clone().unwrap();
    assert_eq!(
        (record.id.as_str(), record.step.as_str(), record.mode),
        ("checkout", "start", "enforce")
    );
    assert_eq!((record.verdict, record.cause), ("start", None));
    assert_eq!((record.completed, &record.journey), (false, &None));
    assert_eq!(asked.1.decision, "allow");
    assert!(asked.1.reasons.is_empty() && asked.1.shadow_reasons.is_empty());
    let (header, audit) = bench.answer_at(asked, 200, NOW);
    let record = audit.flow.unwrap();
    assert!(record.completed);
    let name = record.journey.clone().unwrap();
    assert!(name.len() == 8 && name.bytes().all(|b| b.is_ascii_hexdigit()));
    // The answer: the ticket beside the cookie of the upstream, and no
    // cache keeps it.
    let cookies: Vec<_> = header.headers.get_all("set-cookie").iter().collect();
    assert_eq!(cookies.len(), 2);
    assert_eq!(cookies[0], "app=1; Path=/");
    let first = cookie(&header, "checkout").unwrap();
    assert_eq!(first.len(), arkgate_flow::TICKET_CHARS);
    assert_eq!(
        cookies[1].to_str().unwrap(),
        format!(
            "__Host-arkgate-flow-checkout={first}; Path=/; Max-Age=900; Secure; HttpOnly; SameSite=Lax"
        )
    );
    let stores: Vec<_> = header.headers.get_all("cache-control").iter().collect();
    assert_eq!(stores, ["no-store"]);
    assert!(header.headers.get(HEADER).is_none());
    let ticket = bench.opened("checkout", &first);
    assert_eq!((ticket.done, ticket.ended), (0b1, false));
    assert_eq!((u64::from(ticket.started), ticket.subject), (NOW, [0; 8]));
    assert_eq!(bench.flows.held(), 1);

    // The next step passes, and the journey has one name on all of them.
    let asked = bench.ask("confirm", Some(&first));
    let record = asked.1.flow.clone().unwrap();
    assert_eq!((record.verdict, record.cause), ("pass", None));
    assert_eq!(record.journey.as_ref(), Some(&name));
    let (header, audit) = bench.answer_at(asked, 204, NOW + 30);
    assert!(audit.flow.as_ref().unwrap().completed);
    assert_eq!(audit.flow.unwrap().journey, Some(name.clone()));
    let second = cookie(&header, "checkout").unwrap();
    let ticket = bench.opened("checkout", &second);
    assert_eq!((ticket.done, u64::from(ticket.started)), (0b11, NOW));
    assert_eq!(ticket.journey, bench.opened("checkout", &first).journey);
    // What is left of the journey, not the whole time again.
    let set = header.headers.get_all("set-cookie").iter().nth(1).unwrap();
    assert!(set.to_str().unwrap().contains("; Max-Age=870; "));

    let third = bench.step("pay", Some(&second), 200);
    // `submit` takes 201 only: a 200 of the upstream completes nothing.
    let asked = bench.ask("submit", Some(&third));
    let (header, audit) = bench.answer_at(asked, 200, NOW);
    assert!(!audit.flow.unwrap().completed);
    assert_eq!(cookie(&header, "checkout"), None);
    assert_eq!(header.headers.get_all("set-cookie").iter().count(), 1);
    assert_eq!(header.headers["cache-control"], "max-age=60");
    let last = bench.step("submit", Some(&third), 201);
    let ticket = bench.opened("checkout", &last);
    assert_eq!((ticket.done, ticket.ended), (0b1111, true));
    assert_eq!(bench.flows.held(), 1);

    // Nothing but an entry step goes on after the end.
    for route in ["confirm", "pay", "submit", "cancel"] {
        refused(&bench.ask(route, Some(&last)), 403, "ended", "FLOW_ENDED");
    }
    // The entry step starts another journey, with another id and name.
    let asked = bench.ask("start", Some(&last));
    assert_eq!(asked.1.flow.as_ref().unwrap().verdict, "start");
    assert_eq!(asked.1.flow.as_ref().unwrap().journey, None);
    let (header, audit) = bench.answer_at(asked, 200, NOW + 60);
    let fresh = bench.opened("checkout", &cookie(&header, "checkout").unwrap());
    assert_ne!(fresh.journey, ticket.journey);
    assert_eq!((fresh.done, fresh.ended), (0b1, false));
    assert_eq!(u64::from(fresh.started), NOW + 60);
    assert_ne!(audit.flow.unwrap().journey, Some(name));
    assert_eq!(bench.flows.held(), 2);

    let count = |verdict: &str| {
        bench.metric(&format!(
            "arkgate_flow_decisions_total{{flow=\"checkout\",mode=\"enforce\",verdict=\"{verdict}\"}}"
        ))
    };
    assert_eq!((count("start"), count("pass"), count("reject")), (2, 4, 4));
    for cause in [
        "mac", "random", "lock", "table", "subject", "header", "place",
    ] {
        assert_eq!(bench.errors(cause), 0, "{cause}");
    }
}

#[test]
fn a_request_out_of_its_order_is_refused_and_completes_nothing() {
    let bench = Bench::new(CHECKOUT);
    let started = bench.step("start", None, 200);
    // No ticket, on every step but the entry.
    for route in ["confirm", "pay", "submit", "cancel"] {
        refused(
            &bench.ask(route, None),
            403,
            "no-journey",
            "FLOW_NO_JOURNEY",
        );
    }
    // A step whose requirement is not complete.
    for route in ["pay", "submit"] {
        let asked = bench.ask(route, Some(&started));
        refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
        // The journey is one that a proxy signed, so the record names it.
        assert!(asked.1.flow.unwrap().journey.is_some());
    }
    // An answer that is no success completes nothing: the journey stays
    // where it was, and the request can be made again.
    let asked = bench.ask("confirm", Some(&started));
    let (header, audit) = bench.answer_at(asked, 500, NOW);
    assert!(!audit.flow.unwrap().completed);
    assert_eq!(cookie(&header, "checkout"), None);
    refused(
        &bench.ask("pay", Some(&started)),
        403,
        "out-of-sequence",
        "FLOW_OUT_OF_SEQUENCE",
    );
    let confirmed = bench.step("confirm", Some(&started), 200);
    let paid = bench.step("pay", Some(&confirmed), 200);
    // `pay` runs once. The ticket from before it does not show that it
    // ran, and the table does.
    for ticket in [&paid, &confirmed] {
        refused(
            &bench.ask("pay", Some(ticket)),
            403,
            "repeated",
            "FLOW_REPEATED",
        );
    }
    // An old ticket does not take the journey back either: the step
    // after `pay` goes on with it.
    assert!(matches!(
        bench.ask("submit", Some(&confirmed)).0,
        Decision::Go(_)
    ));
    // A replica with the same key that has not seen the journey reads the
    // old ticket as it is. This is the gap that the design names.
    let key = Key(bench.flows.key.0.clone());
    let replica = Bench::of(key, 1_024, CHECKOUT);
    assert!(matches!(
        replica.ask("pay", Some(&confirmed)).0,
        Decision::Go(_)
    ));
    refused(
        &replica.ask("pay", Some(&paid)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    // A proxy with another key takes none of them.
    let stranger = Bench::new(CHECKOUT);
    refused(
        &stranger.ask("confirm", Some(&started)),
        403,
        "forged",
        "FLOW_FORGED",
    );
}

#[test]
fn a_value_that_no_proxy_signed_is_no_journey() {
    let bench = Bench::new(&format!("{CHECKOUT}{SECOND}"));
    let good = bench.step("start", None, 200);
    assert!(matches!(
        bench.ask("confirm", Some(&good)).0,
        Decision::Go(_)
    ));
    // Every single character changed to another one of the alphabet.
    for at in 0..good.len() {
        let mut bytes = good.clone().into_bytes();
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(bytes).unwrap();
        let asked = bench.ask("confirm", Some(&changed));
        let cause = asked.1.flow.as_ref().unwrap().cause.unwrap();
        // A change of the shape field reads as another shape only when the
        // tag still holds, which it does not.
        assert_eq!(cause, "forged", "{at}");
        refused(&asked, 403, "forged", "FLOW_FORGED");
        assert_eq!(asked.1.flow.unwrap().journey, None);
    }
    // No ticket at all: too short, too long, padded, of another alphabet.
    let long = format!("{good}A");
    let padded = format!("{}=", &good[..71]);
    let plus = format!("+{}", &good[1..]);
    for value in ["", "A", &good[..71], &long, &padded, &plus, "\"quoted\""] {
        refused(
            &bench.ask("confirm", Some(value)),
            403,
            "forged",
            "FLOW_FORGED",
        );
    }
    // Twice, also with the same good ticket both times.
    let twice = format!("{good}; __Host-arkgate-flow-checkout={good}");
    refused(
        &bench.ask("confirm", Some(&twice)),
        403,
        "no-journey",
        "FLOW_NO_JOURNEY",
    );
    // The ticket of another flow of the same proxy, under this name. The
    // other flow refuses with its own status.
    let asked = bench.ask_at("other", &[], None, NOW);
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let other = header.headers[HEADER].to_str().unwrap().to_owned();
    refused(
        &bench.ask("confirm", Some(&other)),
        403,
        "forged",
        "FLOW_FORGED",
    );
    let wrong = [("arkgate-flow", good.as_str())];
    refused(
        &bench.ask_at("second", &wrong, None, NOW),
        409,
        "forged",
        "FLOW_FORGED",
    );
    // A ticket that names a subject, in a flow that binds the ticket alone.
    let mut bound = bench.opened("checkout", &good);
    bound.subject = [1; 8];
    let bound = bench.forge("checkout", bound);
    refused(
        &bench.ask("confirm", Some(&bound)),
        403,
        "forged",
        "FLOW_FORGED",
    );
    // No refusal recorded a completion or changed the table.
    assert_eq!(bench.flows.held(), 2);
}

#[test]
fn a_journey_ends_at_its_time_whatever_its_ticket_says() {
    let bench = Bench::new(&format!("{CHECKOUT}{SECOND}"));
    let ticket = bench.step("start", None, 200);
    let cookie = format!("__Host-arkgate-flow-checkout={ticket}");
    let at = |now: u64| bench.ask_at("confirm", &[("cookie", &cookie)], None, now);
    // 15 minutes from the start: the last second passes, the next does not.
    assert!(matches!(at(NOW + 899).0, Decision::Go(_)));
    for late in [NOW + 900, NOW + 901, NOW + 86_400, u64::MAX] {
        let asked = at(late);
        refused(&asked, 403, "expired", "FLOW_EXPIRED");
        assert!(asked.1.flow.unwrap().journey.is_some());
    }
    // A clock that is behind the one that started the journey, by a
    // minute at the most.
    assert!(matches!(at(NOW - 60).0, Decision::Go(_)));
    refused(&at(NOW - 61), 403, "forged", "FLOW_FORGED");
    refused(&at(0), 403, "forged", "FLOW_FORGED");
    // The same from the side of the ticket: a start that is ahead.
    let mut ahead = bench.opened("checkout", &ticket);
    for (seconds, live) in [(60, true), (61, false), (86_400, false)] {
        ahead.started = (NOW + seconds) as u32;
        // The table has this journey with another start, so it adds
        // nothing to the ticket and takes nothing from it.
        let text = bench.forge("checkout", ahead);
        let asked = bench.ask("confirm", Some(&text));
        assert_eq!(matches!(asked.0, Decision::Go(_)), live, "{seconds}");
        if !live {
            refused(&asked, 403, "forged", "FLOW_FORGED");
            assert_eq!(asked.1.flow.unwrap().journey, None);
        }
    }
    ahead.started = u32::MAX;
    let text = bench.forge("checkout", ahead);
    refused(
        &bench.ask("confirm", Some(&text)),
        403,
        "forged",
        "FLOW_FORGED",
    );
    // An entry step goes on with an expired ticket and starts anew.
    let asked = bench.ask_at("start", &[("cookie", &cookie)], None, NOW + 900);
    assert_eq!(asked.1.flow.as_ref().unwrap().verdict, "start");
    let (header, _) = bench.answer_at(asked, 200, NOW + 900);
    let fresh = self::cookie(&header, "checkout").unwrap();
    assert_ne!(
        bench.opened("checkout", &fresh).journey,
        bench.opened("checkout", &ticket).journey
    );
    // A step that was let through in time and answered late still counts,
    // and its cookie leaves the client at once.
    let asked = at(NOW + 899);
    let (header, audit) = bench.answer_at(asked, 200, NOW + 905);
    assert!(audit.flow.unwrap().completed);
    let set = header.headers.get_all("set-cookie").iter().nth(1).unwrap();
    assert!(set.to_str().unwrap().contains("; Max-Age=0; "));
    // The shortest life, on the header carrier.
    let asked = bench.ask_at("other", &[], None, NOW);
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let short = header.headers[HEADER].to_str().unwrap().to_owned();
    let close = |now: u64| bench.ask_at("second", &[(HEADER, &short)], None, now);
    assert!(matches!(close(NOW + 9).0, Decision::Go(_)));
    refused(&close(NOW + 10), 409, "expired", "FLOW_EXPIRED");
}

#[test]
fn a_flow_that_binds_the_subject_takes_no_ticket_of_another_caller() {
    let bound = CHECKOUT.replace("mode \"enforce\"", "mode \"enforce\"\n    bind \"subject\"");
    let mut bench = Bench::new(&bound);
    let ask = |bench: &Bench, route: &str, ticket: Option<&str>, subject: Option<&str>| {
        let cookie = ticket.map(|ticket| format!("__Host-arkgate-flow-checkout={ticket}"));
        let headers: Vec<(&str, &str)> = cookie.iter().map(|c| ("cookie", c.as_str())).collect();
        bench.ask_at(route, &headers, subject, NOW)
    };
    let asked = ask(&bench, "start", None, Some("synthetic-alice"));
    let (header, audit) = bench.answer_at(asked, 200, NOW);
    let alice = cookie(&header, "checkout").unwrap();
    let ticket = bench.opened("checkout", &alice);
    assert_ne!(ticket.subject, [0; 8]);
    // Nothing of the subject is in the record or in the ticket.
    let line = serde_json::to_string(&audit).unwrap();
    for secret in ["synthetic-alice", "alice", alice.as_str()] {
        assert!(!line.contains(secret), "{line}");
    }
    assert!(!format!("{ticket:?}").contains("alice"));
    // The same subject goes on.
    let same = ask(&bench, "confirm", Some(&alice), Some("synthetic-alice"));
    assert!(matches!(same.0, Decision::Go(_)));
    // Another subject, a subject that only starts the same, and no
    // verified subject at all do not.
    for other in [
        Some("synthetic-bob"),
        Some("synthetic-alic"),
        Some("synthetic-alice "),
        Some("Synthetic-Alice"),
        None,
    ] {
        let asked = ask(&bench, "confirm", Some(&alice), other);
        refused(&asked, 403, "actor", "FLOW_ACTOR");
        assert!(asked.1.flow.unwrap().journey.is_some());
    }
    // A journey of another subject has another tag for the same flow.
    let asked = ask(&bench, "start", None, Some("synthetic-bob"));
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let bob = cookie(&header, "checkout").unwrap();
    assert_ne!(bench.opened("checkout", &bob).subject, ticket.subject);
    // A ticket that is bound to nobody is nobody's, for every subject.
    let mut unbound = ticket;
    unbound.subject = [0; 8];
    let unbound = bench.forge("checkout", unbound);
    let asked = ask(&bench, "confirm", Some(&unbound), Some("synthetic-alice"));
    refused(&asked, 403, "actor", "FLOW_ACTOR");
    // Without a verified subject an entry step goes on as it always does,
    // and no journey starts: there is nobody to bind it to.
    let asked = ask(&bench, "start", None, None);
    assert_eq!(asked.1.flow.as_ref().unwrap().verdict, "start");
    let (header, audit) = bench.answer_at(asked, 200, NOW);
    assert!(!audit.flow.unwrap().completed);
    assert_eq!(cookie(&header, "checkout"), None);
    assert_eq!(header.headers["cache-control"], "max-age=60");
    assert_eq!(bench.errors("subject"), 1);
    assert_eq!(bench.flows.held(), 2);
    // The binding is no part of the shape. A reload that drops it leaves
    // the bound tickets behind, and one that adds it the unbound ones.
    bench.reload(CHECKOUT);
    refused(
        &ask(&bench, "confirm", Some(&alice), Some("synthetic-alice")),
        403,
        "forged",
        "FLOW_FORGED",
    );
    assert!(matches!(
        ask(&bench, "confirm", Some(&unbound), None).0,
        Decision::Go(_)
    ));
}

#[test]
fn two_steps_of_one_journey_that_complete_together_both_stay() {
    let branch = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    step "start" route="start"
    step "confirm" route="confirm" { after "start" }
    step "pay" route="pay" { after "start" }
    step "submit" route="submit" { after "confirm" "pay"; end }
}
"#;
    let bench = Bench::new(branch);
    for round in 0..20 {
        let started = bench.step("start", None, 200);
        // Both requests are let through before either is answered.
        let one = bench.ask("confirm", Some(&started));
        let other = bench.ask("pay", Some(&started));
        let (first, second) = if round % 2 == 0 {
            (one, other)
        } else {
            (other, one)
        };
        let (header, _) = bench.answer_at(first, 200, NOW);
        let early = cookie(&header, "checkout").unwrap();
        let (header, _) = bench.answer_at(second, 200, NOW);
        let late = cookie(&header, "checkout").unwrap();
        // The answer that came second has both steps. The one that came
        // first has one, and the table makes up for it: the client may
        // keep either ticket.
        assert_eq!(bench.opened("checkout", &late).done, 0b111);
        assert_eq!(bench.opened("checkout", &early).done.count_ones(), 2);
        for ticket in [&early, &late, &started] {
            let asked = bench.ask("submit", Some(ticket));
            assert!(matches!(asked.0, Decision::Go(_)), "{round}");
        }
    }
    // On real threads: 20 rounds of two completions at the same moment.
    let bench = std::sync::Arc::new(bench);
    for round in 0..20 {
        let started = bench.step("start", None, 200);
        let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
        let run = |route: &'static str| {
            let (bench, gate, started) = (bench.clone(), gate.clone(), started.clone());
            std::thread::spawn(move || {
                let asked = bench.ask(route, Some(&started));
                gate.wait();
                let (header, _) = bench.answer_at(asked, 200, NOW);
                cookie(&header, "checkout").unwrap()
            })
        };
        let threads = [run("confirm"), run("pay")];
        let tickets = threads.map(|thread| thread.join().unwrap());
        let most = tickets.iter().map(|t| bench.opened("checkout", t).done);
        assert_eq!(most.max(), Some(0b111), "{round}");
        for ticket in &tickets {
            let asked = bench.ask("submit", Some(ticket));
            assert!(matches!(asked.0, Decision::Go(_)), "{round}");
        }
    }
    assert_eq!(bench.errors("lock"), 0);
}

#[test]
fn a_reload_keeps_the_journeys_of_a_flow_that_kept_its_shape() {
    let mut bench = Bench::new(&format!("{CHECKOUT}{SECOND}"));
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let paid = bench.step("pay", Some(&confirmed), 200);
    let repeated = |bench: &Bench| {
        refused(
            &bench.ask("pay", Some(&confirmed)),
            403,
            "repeated",
            "FLOW_REPEATED",
        );
    };
    repeated(&bench);
    // The mode, the life, the status, the carrier and the place among the
    // flows are no part of the shape: the journey goes on, and the table
    // still knows what the old ticket does not show.
    let shadow = CHECKOUT
        .replace("mode \"enforce\"", "mode \"shadow\"")
        .replace("expires \"15m\"", "expires \"1h\"");
    bench.reload(&format!("{SECOND}{shadow}"));
    assert_eq!(bench.place("pay").flow, 1);
    let asked = bench.ask("pay", Some(&confirmed));
    assert!(matches!(asked.0, Decision::Shadow));
    assert_eq!(asked.1.decision, "shadow");
    assert_eq!(asked.1.shadow_reasons, ["FLOW_REPEATED"]);
    assert!(asked.1.reasons.is_empty());
    let record = asked.1.flow.unwrap();
    assert_eq!((record.mode, record.verdict), ("shadow", "reject"));
    assert_eq!(record.cause, Some("repeated"));
    assert!(matches!(
        bench.ask("submit", Some(&paid)).0,
        Decision::Go(_)
    ));
    bench.reload(&format!("{CHECKOUT}{SECOND}"));
    repeated(&bench);
    assert_eq!(bench.flows.held(), 1);
    // A step that changed is another shape: the old tickets belong to no
    // journey of the flow, and the old entries are not read for it.
    let changed = CHECKOUT.replace("{ after \"confirm\"; once }", "{ after \"confirm\" }");
    assert_ne!(changed, CHECKOUT);
    bench.reload(&changed);
    for ticket in [&started, &confirmed, &paid] {
        let asked = bench.ask("confirm", Some(ticket));
        refused(&asked, 403, "shape", "FLOW_SHAPE");
        assert_eq!(asked.1.flow.unwrap().journey, None);
    }
    let fresh = bench.step("start", None, 200);
    assert!(matches!(
        bench.ask("confirm", Some(&fresh)).0,
        Decision::Go(_)
    ));
    // Back to the old shape: the old tickets are good again and so is
    // what the table kept of them.
    bench.reload(CHECKOUT);
    repeated(&bench);
    refused(
        &bench.ask("confirm", Some(&fresh)),
        403,
        "shape",
        "FLOW_SHAPE",
    );
    // An entry of another shape under the id of a journey adds nothing to
    // its ticket.
    let ticket = bench.opened("checkout", &confirmed);
    let table = bench.flows.table.load_full().unwrap();
    let all = State {
        done: u32::MAX,
        ended: true,
        ..State::default()
    };
    let put = |shape: u32, started: u32| {
        let mut shard = table.shard(&ticket.journey).lock().unwrap();
        let born = shard.next();
        let entry = Entry {
            shape,
            state: all,
            started,
            pending: 0,
            abandoned: 0,
            strikes: 0,
            born,
        };
        shard.put(ticket.journey, entry, Some(NOW));
    };
    let shape = bench.flow("checkout").shape;
    put(shape ^ 1, ticket.started);
    assert!(matches!(
        bench.ask("pay", Some(&confirmed)).0,
        Decision::Go(_)
    ));
    put(shape, ticket.started + 1);
    assert!(matches!(
        bench.ask("pay", Some(&confirmed)).0,
        Decision::Go(_)
    ));
    put(shape, ticket.started);
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "ended",
        "FLOW_ENDED",
    );
    // And a completion does not add to such an entry. It takes its place.
    put(shape ^ 1, ticket.started);
    let next = bench.step("pay", Some(&confirmed), 200);
    assert_eq!(bench.opened("checkout", &next).done, 0b111);
    let kept = table.shard(&ticket.journey).lock().unwrap();
    let kept = kept.raw(&ticket.journey).unwrap();
    assert_eq!(
        (kept.shape, kept.state.done, kept.state.ended),
        (shape, 0b111, false)
    );
}

#[test]
fn the_table_is_there_for_as_long_as_a_policy_has_a_flow() {
    let mut bench = Bench::new("");
    assert!(bench.flows.table.load().is_none());
    assert_eq!(bench.flows.held(), 0);
    bench.reload(CHECKOUT);
    let table = bench.flows.table.load_full().unwrap();
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    bench.step("pay", Some(&confirmed), 200);
    // Another policy with a flow keeps the very same table.
    bench.reload(&format!("{CHECKOUT}{SECOND}"));
    assert!(Arc::ptr_eq(&table, &bench.flows.table.load_full().unwrap()));
    assert_eq!(bench.flows.held(), 1);
    // No flow, no table. The journeys of before are gone with it: the
    // tickets still open, and `once` is forgotten, as after a restart.
    bench.reload("");
    assert!(bench.flows.table.load().is_none());
    assert_eq!(bench.flows.held(), 0);
    bench.reload(CHECKOUT);
    assert!(!Arc::ptr_eq(
        &table,
        &bench.flows.table.load_full().unwrap()
    ));
    assert!(matches!(
        bench.ask("pay", Some(&confirmed)).0,
        Decision::Go(_)
    ));
    // A request of a policy with a flow at a moment without a table: the
    // ticket alone is read, the step completes and gets its ticket, and
    // the miss is counted.
    bench.flows.table.store(None);
    let asked = bench.ask("confirm", Some(&started));
    let (header, audit) = bench.answer_at(asked, 200, NOW);
    assert!(audit.flow.unwrap().completed);
    let ticket = cookie(&header, "checkout").unwrap();
    assert_eq!(bench.opened("checkout", &ticket).done, 0b11);
    assert_eq!(bench.errors("table"), 1);
    assert_eq!(bench.flows.held(), 0);
}

#[test]
fn journeys_that_only_started_do_not_push_out_what_the_table_knows() {
    for journeys in [MIN_JOURNEYS, DEFAULT_JOURNEYS] {
        let bench = Bench::of(Key::load(None).unwrap(), journeys, CHECKOUT);
        let evicted = || bench.metric("arkgate_flow_evictions_total");
        // One journey pays, and another one ends.
        let [first, confirmed, paid] = paid(&bench);
        let other = bench.step("start", None, 200);
        let ended = bench.step("cancel", Some(&other), 200);
        assert_eq!(evicted(), 0);
        // Then more journeys start than the whole table has places for.
        let flood = u64::from(journeys) * 3 / 2;
        let mut tickets = Vec::new();
        for _ in 0..flood {
            tickets.push(bench.step("start", None, 200));
        }
        // Never more than the setting, and everything beyond it left.
        let held = bench.flows.held() as u64;
        assert!(held <= u64::from(journeys) / 2 + 2, "{journeys}: {held}");
        assert!(held > u64::from(journeys) * 2 / 5, "{journeys}: {held}");
        assert_eq!(evicted(), flood + 2 - held, "{journeys}");
        // The table still knows what the older tickets do not show.
        for ticket in [&first, &confirmed, &paid] {
            refused(
                &bench.ask("pay", Some(ticket)),
                403,
                "repeated",
                "FLOW_REPEATED",
            );
        }
        for step in ["confirm", "cancel"] {
            refused(&bench.ask(step, Some(&other)), 403, "ended", "FLOW_ENDED");
            refused(&bench.ask(step, Some(&ended)), 403, "ended", "FLOW_ENDED");
        }
        // A journey that only started and left the table goes on from its
        // ticket, the oldest too: the table has forgotten nothing that a
        // ticket does not show.
        for ticket in tickets.iter().step_by(997) {
            assert!(matches!(
                bench.ask("confirm", Some(ticket)).0,
                Decision::Go(_)
            ));
        }
        assert_eq!(forgotten(&bench), 0, "{journeys}");
        let table = bench.flows.table.load_full().unwrap();
        for shard in &table.shards {
            assert_eq!(shard.lock().unwrap().horizon, None);
        }
        for cause in [
            "mac", "random", "lock", "table", "subject", "header", "place",
        ] {
            assert_eq!(bench.errors(cause), 0, "{cause}");
        }
    }
}

#[test]
fn a_journey_of_the_time_that_the_table_forgot_starts_again() {
    for journeys in [MIN_JOURNEYS, DEFAULT_JOURNEYS] {
        let mut bench = Bench::of(Key::load(None).unwrap(), journeys, CHECKOUT);
        let cookie = |ticket: &str| format!("__Host-arkgate-flow-checkout={ticket}");
        // One step at another time than `NOW`.
        let step_at = |bench: &Bench, route: &str, ticket: Option<&str>, now: u64| {
            let cookie = ticket.map(cookie);
            let headers: Vec<_> = cookie.iter().map(|c| ("cookie", c.as_str())).collect();
            let asked = bench.ask_at(route, &headers, None, now);
            let (header, audit) = bench.answer_at(asked, 200, now);
            assert!(audit.flow.unwrap().completed);
            cookie_of(&header, "checkout").unwrap()
        };
        // A journey pays, and its client keeps the tickets of before.
        let [first, confirmed, receipt] = paid(&bench);
        // More journeys pay than the table has places for such journeys,
        // by so many that every shard is full of them: three times as many
        // at the smallest table, one and a half times at the default.
        let flood = (u64::from(journeys) * 3 / 4).max(1_536);
        for _ in 0..flood {
            paid(&bench);
        }
        // Two journeys of a later second. One only started, and one paid
        // and is in the table.
        let later = step_at(&bench, "start", None, NOW + 5);
        let later = step_at(&bench, "confirm", Some(&later), NOW + 5);
        let [_, kept_confirmed, _] = {
            let started = step_at(&bench, "start", None, NOW + 5);
            let confirmed = step_at(&bench, "confirm", Some(&started), NOW + 5);
            let paid = step_at(&bench, "pay", Some(&confirmed), NOW + 5);
            [started, confirmed, paid]
        };
        // And the later one that only started leaves the table as well.
        for _ in 0..flood {
            bench.step("start", None, 200);
        }
        let table = bench.flows.table.load_full().unwrap();
        let journey = bench.opened("checkout", &confirmed).journey;
        let gone = bench.opened("checkout", &later).journey;
        for id in [&journey, &gone] {
            assert_eq!(table.shard(id).lock().unwrap().raw(id), None);
        }
        for shard in &table.shards {
            assert_eq!(shard.lock().unwrap().horizon, Some(NOW as u32));
        }
        assert_eq!(forgotten(&bench), 0);

        // The replay: the older ticket of the journey that paid. The proxy
        // cannot tell any more what that journey did, so it is no journey,
        // on any step but an entry step.
        for (step, ticket) in [
            ("pay", &confirmed),
            ("pay", &first),
            ("pay", &receipt),
            ("submit", &receipt),
            ("confirm", &first),
            ("cancel", &first),
        ] {
            refused(
                &bench.ask(step, Some(ticket)),
                403,
                "no-journey",
                "FLOW_NO_JOURNEY",
            );
        }
        assert_eq!(forgotten(&bench), 6, "{journeys}");
        // Refused again and again: the refusal puts nothing into the table.
        refused(
            &bench.ask("pay", Some(&confirmed)),
            403,
            "no-journey",
            "FLOW_NO_JOURNEY",
        );
        // On an entry step the client starts again: another journey, with
        // nothing of the old one.
        let again = bench.step("start", Some(&receipt), 200);
        let again = bench.opened("checkout", &again);
        assert_ne!(again.journey, journey);
        assert_eq!((again.done, again.ended), (0b1, false));
        assert_eq!(forgotten(&bench), 8, "{journeys}");

        // A journey that started after the horizon goes on from its
        // ticket, though the table does not have it.
        let asked = bench.ask_at("pay", &[("cookie", &cookie(&later))], None, NOW + 5);
        assert!(matches!(asked.0, Decision::Go(_)), "{journeys}");
        drop(asked);
        // And one that the table has is known as before.
        let asked = bench.ask_at(
            "pay",
            &[("cookie", &cookie(&kept_confirmed))],
            None,
            NOW + 5,
        );
        refused(&asked, 403, "repeated", "FLOW_REPEATED");
        assert_eq!(forgotten(&bench), 8, "{journeys}");

        // A request that was on its way while its journey was forgotten
        // puts nothing back from its ticket.
        let [_, confirmed, _] = paid(&bench);
        let journey = bench.opened("checkout", &confirmed).journey;
        let slow = bench.ask("confirm", Some(&confirmed));
        assert!(matches!(slow.0, Decision::Go(_)));
        for _ in 0..flood {
            paid(&bench);
        }
        let (header, audit) = bench.answer_at(slow, 200, NOW);
        assert!(!audit.flow.unwrap().completed);
        assert_eq!(cookie_of(&header, "checkout"), None);
        assert_eq!(table.shard(&journey).lock().unwrap().raw(&journey), None);
        assert_eq!(forgotten(&bench), 9, "{journeys}");
        refused(
            &bench.ask("pay", Some(&confirmed)),
            403,
            "no-journey",
            "FLOW_NO_JOURNEY",
        );

        // The horizon goes with the table.
        bench.reload("");
        bench.reload(CHECKOUT);
        let table = bench.flows.table.load_full().unwrap();
        for shard in &table.shards {
            assert_eq!(shard.lock().unwrap().horizon, None);
        }
        for cause in [
            "mac", "random", "lock", "table", "subject", "header", "place",
        ] {
            assert_eq!(bench.errors(cause), 0, "{cause}");
        }
    }
}

#[test]
fn a_shard_behind_a_poisoned_lock_gives_no_journey() {
    let bench = std::sync::Arc::new(Bench::new(CHECKOUT));
    let started = bench.step("start", None, 200);
    let journey = bench.opened("checkout", &started).journey;
    let asked = bench.ask("confirm", Some(&started));
    let poison = {
        let bench = bench.clone();
        std::thread::spawn(move || {
            let table = bench.flows.table.load_full().unwrap();
            let _held = table.shard(&journey).lock().unwrap();
            panic!("synthetic panic under the lock of a shard");
        })
    };
    assert!(poison.join().is_err());
    // A request that was let through before does not complete.
    let (header, audit) = bench.answer_at(asked, 200, NOW);
    assert!(!audit.flow.unwrap().completed);
    assert_eq!(cookie(&header, "checkout"), None);
    assert_eq!(bench.errors("lock"), 1);
    // A request of that journey is refused, not taken on its ticket.
    refused(
        &bench.ask("confirm", Some(&started)),
        403,
        "no-journey",
        "FLOW_NO_JOURNEY",
    );
    assert_eq!(bench.errors("lock"), 2);
    // The count leaves the shard out, and the other shards go on.
    assert_eq!(bench.flows.held(), 0);
    let other = loop {
        let asked = bench.ask("start", None);
        let (header, _) = bench.answer_at(asked, 200, NOW);
        if let Some(ticket) = cookie(&header, "checkout") {
            break ticket;
        }
    };
    assert!(matches!(
        bench.ask("confirm", Some(&other)).0,
        Decision::Go(_)
    ));
}

#[test]
fn a_step_that_runs_once_is_held_by_the_request_that_passed_it() {
    let mut bench = Bench::new(CHECKOUT);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let held = |bench: &Bench| {
        let journey = bench.opened("checkout", &confirmed).journey;
        let table = bench.flows.table.load_full().unwrap();
        let shard = table.shard(&journey).lock().unwrap();
        shard.raw(&journey).map_or(0, |entry| entry.pending)
    };
    // Two requests with one ticket, the second before the first has its
    // answer: one goes on.
    let first = bench.ask("pay", Some(&confirmed));
    assert!(matches!(first.0, Decision::Go(_)));
    assert_eq!(held(&bench), 0b100);
    for ticket in [&confirmed, &started] {
        let second = bench.ask("pay", Some(ticket));
        refused(&second, 403, "repeated", "FLOW_REPEATED");
        assert!(second.1.flow.unwrap().journey.is_some());
    }
    // A step that does not run once is not held by anybody.
    let other = bench.ask("confirm", Some(&confirmed));
    assert!(matches!(
        bench.ask("confirm", Some(&confirmed)).0,
        Decision::Go(_)
    ));
    drop(other);
    assert_eq!(held(&bench), 0b100);
    // An answer that is no success gives the step back, at once.
    let (header, audit) = bench.answer_at(first, 500, NOW);
    assert!(!audit.flow.unwrap().completed);
    assert_eq!(cookie(&header, "checkout"), None);
    assert_eq!(held(&bench), 0);
    // So does a request that ends before it was written to an upstream,
    // whatever drops what the check gave: a later filter that refused it,
    // an upstream that could not be reached.
    let gone = bench.ask("pay", Some(&confirmed));
    assert_eq!(held(&bench), 0b100);
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    drop(gone);
    assert_eq!(held(&bench), 0);
    // The request that completes the step turns what it held into the
    // completed step. Nothing is held after it, and the step stays done.
    let third = bench.ask("pay", Some(&confirmed));
    let (header, audit) = bench.answer_at(third, 200, NOW);
    assert!(audit.flow.unwrap().completed);
    let paid = cookie(&header, "checkout").unwrap();
    assert_eq!(held(&bench), 0);
    for ticket in [&confirmed, &paid] {
        refused(
            &bench.ask("pay", Some(ticket)),
            403,
            "repeated",
            "FLOW_REPEATED",
        );
    }
    // The steps of one journey are held one by one.
    let last = bench.ask("submit", Some(&paid));
    assert_eq!(held(&bench), 0b1000);
    drop(last);
    assert_eq!(held(&bench), 0);

    // A journey that the table has never seen is put into it by the
    // reservation, so a ticket alone does not get past it.
    let replica = Bench::of(Key(bench.flows.key.0.clone()), 1_024, CHECKOUT);
    assert_eq!(replica.flows.held(), 0);
    let first = replica.ask("pay", Some(&confirmed));
    assert!(matches!(first.0, Decision::Go(_)));
    assert_eq!(replica.flows.held(), 1);
    refused(
        &replica.ask("pay", Some(&confirmed)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    drop(first);
    assert!(matches!(
        replica.ask("pay", Some(&confirmed)).0,
        Decision::Go(_)
    ));

    // In shadow the verdict is the same one, recorded and forwarded, and
    // the request that would be refused holds and gives back nothing.
    bench.reload(&CHECKOUT.replace("mode \"enforce\"", "mode \"shadow\""));
    let fresh = bench.step("start", None, 200);
    let fresh = bench.step("confirm", Some(&fresh), 200);
    let first = bench.ask("pay", Some(&fresh));
    assert!(matches!(first.0, Decision::Go(_)));
    for _ in 0..2 {
        let second = bench.ask("pay", Some(&fresh));
        assert!(matches!(second.0, Decision::Shadow));
        assert_eq!(second.1.shadow_reasons, ["FLOW_REPEATED"]);
        assert_eq!(second.1.flow.unwrap().cause, Some("repeated"));
    }
    let (_, audit) = bench.answer_at(first, 200, NOW);
    assert!(audit.flow.unwrap().completed);
    for cause in [
        "mac", "random", "lock", "table", "subject", "header", "place",
    ] {
        assert_eq!(bench.errors(cause), 0, "{cause}");
    }
}

#[test]
fn a_held_step_is_given_back_once_and_on_many_threads_one_request_goes_on() {
    let bench = std::sync::Arc::new(Bench::new(CHECKOUT));
    for round in 0..20 {
        let started = bench.step("start", None, 200);
        let confirmed = bench.step("confirm", Some(&started), 200);
        let gate = std::sync::Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (bench, gate, ticket) = (bench.clone(), gate.clone(), confirmed.clone());
                std::thread::spawn(move || {
                    gate.wait();
                    let asked = bench.ask("pay", Some(&ticket));
                    // Held until every thread has asked.
                    gate.wait();
                    asked
                })
            })
            .collect();
        let asked: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        let passed: Vec<_> = asked
            .into_iter()
            .filter(|asked| matches!(asked.0, Decision::Go(_)))
            .collect();
        assert_eq!(passed.len(), 1, "round {round}");
        if round % 2 == 1 {
            // The one that went on was written to its upstream and never
            // got an answer: nobody passes after it.
            drop(passed.into_iter().map(sent).collect::<Vec<_>>());
            refused(
                &bench.ask("pay", Some(&confirmed)),
                403,
                "repeated",
                "FLOW_REPEATED",
            );
            continue;
        }
        // The one that went on never reached an upstream: the next one
        // passes, completes, and that is the end of it.
        drop(passed);
        let next = bench.ask("pay", Some(&confirmed));
        bench.answer_at(next, 200, NOW);
        refused(
            &bench.ask("pay", Some(&confirmed)),
            403,
            "repeated",
            "FLOW_REPEATED",
        );
    }
    assert_eq!(bench.errors("lock"), 0);
}

#[test]
fn an_entry_step_is_never_held_and_a_step_without_a_table_is_not_passed() {
    // `once` on an entry step has no effect: the rule passes it always.
    let entry = CHECKOUT.replace(
        "step \"start\" route=\"start\"",
        "step \"start\" route=\"start\" { once }",
    );
    assert_ne!(entry, CHECKOUT);
    let bench = Bench::new(&entry);
    let started = bench.step("start", None, 200);
    let asked = [
        bench.ask("start", Some(&started)),
        bench.ask("start", Some(&started)),
        bench.ask("start", None),
        bench.ask("start", None),
    ];
    assert!(asked.iter().all(|asked| matches!(asked.0, Decision::Go(_))));
    drop(asked);
    bench.step("start", Some(&started), 200);
    bench.step("start", Some(&started), 200);

    // Without a table a step that runs once has nothing to be held in,
    // and it is refused, where any other step goes on from its ticket.
    let mut bench = Bench::new(CHECKOUT);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    bench.flows.table.store(None);
    assert!(matches!(
        bench.ask("confirm", Some(&started)).0,
        Decision::Go(_)
    ));
    assert_eq!(bench.errors("table"), 0);
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "no-journey",
        "FLOW_NO_JOURNEY",
    );
    assert_eq!(bench.errors("table"), 1);

    // A request that holds a step while the table goes away completes it
    // in the table of now, and changes nothing in the one that it was
    // taken from, which goes away with it.
    bench.reload(CHECKOUT);
    let old = bench.flows.table.load_full().unwrap();
    let first = bench.ask("pay", Some(&confirmed));
    assert!(matches!(first.0, Decision::Go(_)));
    bench.reload("");
    bench.reload(CHECKOUT);
    assert!(matches!(
        bench.ask("pay", Some(&confirmed)).0,
        Decision::Go(_)
    ));
    let journey = bench.opened("checkout", &confirmed).journey;
    let pending = |table: &Table| {
        let shard = table.shard(&journey).lock().unwrap();
        shard
            .raw(&journey)
            .map(|e| (e.pending | e.abandoned, e.state.done))
    };
    let now = bench.flows.table.load_full().unwrap();
    assert_eq!(pending(&old), Some((0b100, 0b011)));
    assert_eq!(pending(&now), Some((0, 0b011)));
    let (_, audit) = bench.answer_at(first, 200, NOW);
    assert!(audit.flow.unwrap().completed);
    assert_eq!(pending(&old), Some((0b100, 0b011)));
    assert_eq!(pending(&now), Some((0, 0b111)));
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    // Nothing but the test holds the old table now.
    assert_eq!(std::sync::Arc::strong_count(&old), 1);
}

/// A journey through `start`, `confirm` and `pay`: its tickets after
/// each of the three.
fn paid(bench: &Bench) -> [String; 3] {
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let paid = bench.step("pay", Some(&confirmed), 200);
    [started, confirmed, paid]
}

fn forgotten(bench: &Bench) -> u64 {
    bench.metric("arkgate_flow_forgotten_total")
}

/// A step that was sent and got no answer stays taken while another step
/// of the same journey is held, and after that one is left as well.
#[test]
fn a_step_left_without_an_answer_stays_taken_beside_another_held_step() {
    let bench = Bench::new(APART);
    let started = bench.step("start", None, 200);
    drop(sent(bench.ask("pay", Some(&started))));
    let other = sent(bench.ask("submit", Some(&started)));
    refused(
        &bench.ask("pay", Some(&started)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    drop(other);
    for step in ["pay", "submit"] {
        refused(
            &bench.ask(step, Some(&started)),
            403,
            "repeated",
            "FLOW_REPEATED",
        );
    }
}

#[test]
fn a_step_that_was_sent_and_got_no_answer_stays_held() {
    let bench = Bench::new(CHECKOUT);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let journey = bench.opened("checkout", &confirmed).journey;
    let table = bench.flows.table.load_full().unwrap();
    // Where the journey is, and what is held of it.
    let lists = || {
        let shard = table.shard(&journey).lock().unwrap();
        let taken = shard.raw(&journey).map(|e| (e.pending, e.abandoned));
        (
            shard.plain.contains(&journey),
            shard.kept.contains(&journey),
            taken,
        )
    };
    assert_eq!(lists(), (true, false, Some((0, 0))));
    // Written to the upstream, and then the client went away, or the
    // upstream did not answer in time, or the connection was reset: the
    // request ends without a final status. The upstream may have run the
    // step, so nobody gets it again.
    let first = sent(bench.ask("pay", Some(&confirmed)));
    assert_eq!(lists(), (false, true, Some((0b100, 0))));
    // The request is gone, and with it the one that held the step: the
    // step is taken, and held by nobody.
    drop(first);
    assert_eq!(lists(), (false, true, Some((0, 0b100))));
    for _ in 0..3 {
        for ticket in [&confirmed, &started] {
            refused(
                &bench.ask("pay", Some(ticket)),
                403,
                "repeated",
                "FLOW_REPEATED",
            );
        }
    }
    // The rest of the journey is as it was.
    assert!(matches!(
        bench.ask("confirm", Some(&started)).0,
        Decision::Go(_)
    ));
    // A step of it that completes leaves the journey among those that the
    // table knows more of: the step that is taken is such knowledge.
    assert_eq!(bench.step("confirm", Some(&started), 200).len(), 112);
    assert_eq!(lists(), (false, true, Some((0, 0b100))));
    assert_eq!(bench.step("cancel", Some(&confirmed), 200).len(), 112);
    assert_eq!(lists(), (false, true, Some((0, 0b100))));
    // Until the journey ends at its time, and a new one starts.
    let cookie = format!("__Host-arkgate-flow-checkout={confirmed}");
    let late = bench.ask_at("pay", &[("cookie", &cookie)], None, NOW + 900);
    refused(&late, 403, "expired", "FLOW_EXPIRED");

    // Every final status that is no success of the step says that the
    // upstream did not run it, and gives the step back at once.
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    for status in [500, 502, 404, 409, 302, 304] {
        let asked = bench.ask("pay", Some(&confirmed));
        let (header, audit) = bench.answer_at(asked, status, NOW);
        assert!(!audit.flow.unwrap().completed, "{status}");
        assert_eq!(cookie_of(&header, "checkout"), None);
        assert!(
            matches!(bench.ask("pay", Some(&confirmed)).0, Decision::Go(_)),
            "{status}"
        );
    }
    // And a success makes the step done, with nothing held.
    let asked = bench.ask("pay", Some(&confirmed));
    let (_, audit) = bench.answer_at(asked, 204, NOW);
    assert!(audit.flow.unwrap().completed);
    let journey = bench.opened("checkout", &confirmed).journey;
    let shard = table.shard(&journey).lock().unwrap();
    let entry = shard.raw(&journey).unwrap();
    assert_eq!((entry.pending, entry.state.done), (0, 0b111));
    assert!(shard.kept.contains(&journey) && !shard.plain.contains(&journey));
    drop(shard);
    assert_eq!(forgotten(&bench), 0);
}

#[test]
fn a_held_step_is_given_back_by_the_request_that_holds_it_only() {
    let bench = Bench::new(CHECKOUT);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let ticket = bench.opened("checkout", &confirmed);
    let journey = ticket.journey;
    let shape = bench.flow("checkout").shape;
    let table = bench.flows.table.load_full().unwrap();
    let entry = || table.shard(&journey).lock().unwrap().raw(&journey);
    let pending = || entry().map(|entry| entry.pending);

    // The first request holds the step, and the journey leaves the table.
    let first = bench.ask("pay", Some(&confirmed));
    let born = entry().unwrap().born;
    assert_eq!(pending(), Some(0b100));
    table.shard(&journey).lock().unwrap().kept.pop(&journey);
    // The second request puts the journey back and holds the step, in an
    // entry of its own.
    let second = sent(bench.ask("pay", Some(&confirmed)));
    assert_ne!(entry().unwrap().born, born);
    // The first ends before it was written: what it gives back is not in
    // the table any more, and the step of the second stays held.
    drop(first);
    assert_eq!(pending(), Some(0b100));
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    // An answer that is no success gives back the step of the request
    // that got it.
    let (_, audit) = bench.answer_at(second, 500, NOW);
    assert!(!audit.flow.unwrap().completed);
    assert_eq!(pending(), Some(0));

    // The same when the first request completes: the step is done, and
    // the entry of the second is still held by the second.
    let first = bench.ask("pay", Some(&confirmed));
    table.shard(&journey).lock().unwrap().kept.pop(&journey);
    let second = sent(bench.ask("pay", Some(&confirmed)));
    let (_, audit) = bench.answer_at(first, 200, NOW);
    assert!(audit.flow.unwrap().completed);
    let found = entry().unwrap();
    assert_eq!((found.pending, found.state.done), (0b100, 0b111));
    // The second was written and ends without an answer: its step is
    // taken in its own entry, and held by nobody.
    drop(second);
    let found = entry().unwrap();
    assert_eq!((found.pending, found.abandoned), (0, 0b100));

    // An entry of another shape, of another start or of another number
    // under the id of the journey is not the one that the step was held
    // in: giving back changes nothing there.
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let ticket = bench.opened("checkout", &confirmed);
    let journey = ticket.journey;
    let entry = || table.shard(&journey).lock().unwrap().raw(&journey);
    for (other_shape, other_start, other_born, given_back) in [
        (1, 0, 0, false),
        (0, 1, 0, false),
        (0, 0, 1, false),
        (0, 0, 0, true),
    ] {
        let held = bench.ask("pay", Some(&confirmed));
        let was = entry().unwrap();
        assert_eq!((was.shape, was.started), (shape, ticket.started));
        let other = Entry {
            shape: was.shape ^ other_shape,
            started: was.started + other_start,
            born: was.born + other_born,
            ..was
        };
        table
            .shard(&journey)
            .lock()
            .unwrap()
            .kept
            .put(journey, other);
        drop(held);
        let now = entry().unwrap();
        let expected = if given_back { 0 } else { 0b100 };
        assert_eq!(
            now.pending, expected,
            "{other_shape} {other_start} {other_born}"
        );
        // As it was, for the next round.
        let mut shard = table.shard(&journey).lock().unwrap();
        shard.kept.pop(&journey);
        shard.plain.pop(&journey);
    }
}

#[test]
fn a_full_shard_passes_over_a_journey_with_a_held_step() {
    let bench = Bench::of(Key::load(None).unwrap(), 1_024, CHECKOUT);
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let first = sent(bench.ask("pay", Some(&confirmed)));
    // 1500 journeys with a step that ran once, through the 512 places
    // for such journeys. The journey is never asked for in between.
    for _ in 0..1_500 {
        paid(&bench);
    }
    assert!(bench.flows.held() <= 1_024);
    let journey = bench.opened("checkout", &confirmed).journey;
    let table = bench.flows.table.load_full().unwrap();
    let pending = || {
        let shard = table.shard(&journey).lock().unwrap();
        shard.raw(&journey).map(|entry| entry.pending)
    };
    assert_eq!(pending(), Some(0b100));
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "repeated",
        "FLOW_REPEATED",
    );
    assert_eq!(forgotten(&bench), 0);
    // Given back, it is a journey like any other and leaves in its turn.
    // By then the table has forgotten journeys of its time, so its ticket
    // is no journey any more.
    bench.answer_at(first, 500, NOW);
    assert_eq!(pending(), Some(0));
    for _ in 0..3_000 {
        bench.step("start", None, 200);
    }
    assert_eq!(pending(), None);
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "no-journey",
        "FLOW_NO_JOURNEY",
    );
    assert_eq!(forgotten(&bench), 1);

    // More held journeys than are passed over: the size of the table
    // holds, and a journey that leaves does not get its step back.
    for answered in [false, true] {
        let bench = Bench::of(Key::load(None).unwrap(), 1_024, CHECKOUT);
        let mut held = Vec::new();
        let mut tickets = Vec::new();
        for _ in 0..2_000 {
            let started = bench.step("start", None, 200);
            let confirmed = bench.step("confirm", Some(&started), 200);
            let asked = bench.ask("pay", Some(&confirmed));
            // Either still on the way to an upstream, or written to it.
            held.push(if answered { sent(asked) } else { asked });
            tickets.push(confirmed);
        }
        assert!(held.iter().all(|asked| matches!(asked.0, Decision::Go(_))));
        assert_eq!(bench.flows.held(), 512);
        assert_eq!(bench.metric("arkgate_flow_evictions_total"), 1_488);
        // The requests end. One that was written keeps its step, one that
        // was not gives it back, and neither changes a journey that left.
        drop(held);
        assert_eq!(bench.flows.held(), 512);
        let table = bench.flows.table.load_full().unwrap();
        for shard in &table.shards {
            let shard = shard.lock().unwrap();
            let expected = if answered { 0b100 } else { 0 };
            let entries = shard.kept.iter().chain(shard.plain.iter());
            assert_eq!(entries.clone().count(), 32);
            // No request is left that holds a step.
            let taken = |entry: &Entry| (entry.pending, entry.abandoned) == (0, expected);
            assert!(entries.clone().all(|(_, entry)| taken(entry)));
            assert_eq!(shard.kept.len(), if answered { 32 } else { 0 });
            assert_eq!(shard.horizon, Some(NOW as u32));
        }
        // No ticket of a journey that left gets the step again.
        let mut causes = std::collections::BTreeMap::new();
        for ticket in &tickets {
            let (decision, audit) = bench.ask("pay", Some(ticket));
            let cause = match decision {
                Decision::Go(_) => "go",
                _ => audit.flow.unwrap().cause.unwrap(),
            };
            *causes.entry(cause).or_insert(0) += 1;
        }
        let in_table = if answered { "repeated" } else { "go" };
        let expected = [(in_table, 512), ("no-journey", 1_488)];
        assert_eq!(causes, std::collections::BTreeMap::from(expected));
        assert_eq!(forgotten(&bench), 1_488);
    }
}

#[test]
fn the_header_carrier_and_the_status_of_the_flow() {
    let bench = Bench::new(&format!("{CHECKOUT}{SECOND}"));
    let asked = bench.ask_at("other", &[], None, NOW);
    assert_eq!(asked.1.flow.as_ref().unwrap().id, "second");
    let (mut pending, mut audit) = match asked {
        (Decision::Go(pending), audit) => (Some(pending), audit),
        _ => panic!(),
    };
    // What the upstream wrote under the name of the carrier is replaced.
    let mut header = ResponseHeader::build(200, None).unwrap();
    header.append_header(HEADER, "from-the-upstream").unwrap();
    header.append_header(HEADER, "twice").unwrap();
    let policy = &bench.policy;
    bench
        .flows
        .complete(policy, &mut pending, 200, NOW, &mut header, &mut audit.flow);
    let sent: Vec<_> = header.headers.get_all(HEADER).iter().collect();
    assert_eq!(sent.len(), 1);
    let ticket = sent[0].to_str().unwrap().to_owned();
    assert_eq!(ticket.len(), arkgate_flow::TICKET_CHARS);
    assert_eq!(header.headers["cache-control"], "no-store");
    assert!(header.headers.get("set-cookie").is_none());
    // A second call has nothing to complete.
    let mut again = ResponseHeader::build(200, None).unwrap();
    bench
        .flows
        .complete(policy, &mut pending, 200, NOW, &mut again, &mut audit.flow);
    assert!(again.headers.is_empty());
    // The flow answers with its own status, and the ticket in a cookie is
    // not its carrier.
    let cookie = format!("__Host-arkgate-flow-second={ticket}");
    refused(
        &bench.ask_at("second", &[("cookie", &cookie)], None, NOW),
        409,
        "no-journey",
        "FLOW_NO_JOURNEY",
    );
    let sent = [(HEADER, ticket.as_str())];
    let asked = bench.ask_at("second", &sent, None, NOW);
    let (header, audit) = bench.answer_at(asked, 200, NOW);
    assert!(audit.flow.unwrap().completed);
    let last = header.headers[HEADER].to_str().unwrap();
    assert!(bench.opened("second", last).ended);
    refused(
        &bench.ask_at("second", &[(HEADER, last)], None, NOW),
        409,
        "ended",
        "FLOW_ENDED",
    );
    // A status that is no refusal is not sent as one.
    let mut policy = bench.policy.clone();
    for status in [0, 200, 302, 399, 500, 999, u16::MAX] {
        policy.flows[1].status = status;
        let ip = "192.0.2.7".parse().unwrap();
        let mut audit = AuditRecord::start(ListenerMode::Waf, ip, "p".into());
        let place = bench.place("second");
        let headers = http::HeaderMap::new();
        let decision = bench
            .flows
            .check(&policy, place, &plain(&headers), None, NOW, &mut audit);
        assert!(matches!(decision, Decision::Refuse(403)), "{status}");
    }
    // A place that the policy does not have is refused, whatever it is.
    for place in [
        Place { flow: 2, step: 0 },
        Place { flow: 0, step: 5 },
        Place {
            flow: u16::MAX,
            step: u8::MAX,
        },
    ] {
        let ip = "192.0.2.7".parse().unwrap();
        let mut audit = AuditRecord::start(ListenerMode::Waf, ip, "p".into());
        audit.decision = "allow";
        let headers = http::HeaderMap::new();
        let decision = bench.flows.check(
            &bench.policy,
            place,
            &plain(&headers),
            None,
            NOW,
            &mut audit,
        );
        assert!(matches!(decision, Decision::Refuse(503)));
        assert_eq!((audit.decision, audit.flow), ("block", None));
        assert_eq!(audit.reasons, ["ENGINE_ERROR"]);
    }
    assert_eq!(bench.errors("place"), 3);
}

/// Nothing that a client could use is in a record: no ticket, no journey
/// id and no value of a carrier, whatever the verdict.
#[test]
fn a_record_has_no_ticket_and_no_journey_id() {
    let bench = Bench::new(CHECKOUT);
    let started = bench.step("start", None, 200);
    let journey = bench.opened("checkout", &started).journey;
    let id: String = journey.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut lines = Vec::new();
    let asked = bench.ask("confirm", Some(&started));
    lines.push(serde_json::to_string(&asked.1).unwrap());
    let (_, audit) = bench.answer_at(asked, 200, NOW);
    lines.push(serde_json::to_string(&audit).unwrap());
    lines.push(serde_json::to_string(&bench.ask("submit", Some(&started)).1).unwrap());
    lines.push(serde_json::to_string(&bench.ask("submit", Some("synthetic-forgery")).1).unwrap());
    for line in &lines {
        assert!(!line.contains(&started), "{line}");
        assert!(
            !line.contains(&id[..8]) && !line.contains(&id[24..]),
            "{line}"
        );
        assert!(!line.contains("synthetic-forgery"), "{line}");
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        let flow = record["flow"].as_object().unwrap();
        for (name, value) in flow {
            let known = [
                "id",
                "step",
                "mode",
                "verdict",
                "cause",
                "completed",
                "journey",
            ];
            assert!(known.contains(&name.as_str()), "{name}");
            assert!(value.is_string() || value.is_boolean(), "{name}");
        }
    }
    // A record without a cause or a journey has no such field.
    let plain = serde_json::to_value(bench.ask("start", None).1).unwrap();
    let mut fields: Vec<_> = plain["flow"].as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["completed", "id", "mode", "step", "verdict"]);
    // And a request that is on no step has no `flow` at all.
    let ip = "192.0.2.7".parse().unwrap();
    let none = AuditRecord::start(ListenerMode::Waf, ip, "p".into());
    assert!(serde_json::to_value(none).unwrap().get("flow").is_none());
}

#[test]
fn no_upstream_gets_a_ticket_and_no_upstream_gives_one() {
    let request = |lines: &[(&str, &str)]| {
        let mut request = RequestHeader::build("POST", b"/pay", None).unwrap();
        request.insert_header("host", "example.com").unwrap();
        for (name, value) in lines {
            request.append_header(name.to_string(), *value).unwrap();
        }
        strip_request(&mut request);
        let cookies: Vec<String> = request
            .headers
            .get_all("cookie")
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect();
        assert_eq!(request.headers.get("host").unwrap(), "example.com");
        (cookies, request.headers.contains_key(HEADER))
    };
    let cookies = |line: &str| request(&[("cookie", line)]).0;
    // A request without any of it is as it was, byte for byte.
    assert_eq!(cookies("a=1; b=2"), ["a=1; b=2"]);
    assert_eq!(cookies("a=1;b=2 ;  c"), ["a=1;b=2 ;  c"]);
    assert_eq!(request(&[]), (vec![], false));
    // The header of the carrier goes, on its own and beside cookies, and
    // every line of it.
    assert_eq!(request(&[("arkgate-flow", "T")]), (vec![], false));
    assert_eq!(
        request(&[
            ("Arkgate-Flow", "T"),
            ("arkgate-flow", "U"),
            ("cookie", "a=1")
        ]),
        (vec!["a=1".to_owned()], false)
    );
    // The cookie of a flow goes, with other cookies around it, and the
    // others stay in their order.
    for (line, left) in [
        ("__Host-arkgate-flow-checkout=T", None),
        ("a=1; __Host-arkgate-flow-checkout=T", Some("a=1")),
        ("__Host-arkgate-flow-checkout=T; b=2", Some("b=2")),
        ("a=1; __Host-arkgate-flow-checkout=T; b=2", Some("a=1; b=2")),
        ("a=1;__Host-arkgate-flow-checkout=T;b=2", Some("a=1; b=2")),
        (
            "a=1 ;\t__Host-arkgate-flow-checkout=T ; b=2",
            Some("a=1; b=2"),
        ),
        // Of any flow, of a flow that the policy does not have, and more
        // than one.
        (
            "a=1; __Host-arkgate-flow-checkout=T; __Host-arkgate-flow-other=U; b=2",
            Some("a=1; b=2"),
        ),
        (
            "__Host-arkgate-flow-checkout=T; __Host-arkgate-flow-checkout=U",
            None,
        ),
        ("__Host-arkgate-flow-=T; __Host-arkgate-flow-x", None),
        // However the name is written: a browser reads the prefix without
        // regard to case, and a space before the `=` names no other cookie.
        ("a=1; __host-ARKGATE-flow-checkout=T", Some("a=1")),
        ("a=1; __Host-arkgate-flow-checkout =T", Some("a=1")),
        // A value that says the name is no cookie of that name.
        (
            "a=__Host-arkgate-flow-checkout=T; b=2",
            Some("a=__Host-arkgate-flow-checkout=T; b=2"),
        ),
        (
            "x__Host-arkgate-flow-checkout=T; b=2",
            Some("x__Host-arkgate-flow-checkout=T; b=2"),
        ),
        // A pair without a name whose value says the name: a client that
        // got such a cookie returns it under the name of the flow.
        (
            "a=1; =__Host-arkgate-flow-checkout=T; b=2",
            Some("a=1; b=2"),
        ),
        ("= __Host-arkgate-flow-checkout=T", None),
        ("==__Host-arkgate-flow-checkout=T", None),
        ("a=1; = == __Host-arkgate-flow-checkout=T", Some("a=1")),
        // Any other pair without a name stays as it is.
        ("=a; __Host-arkgate-flow-checkout=T; ==b", Some("=a; ==b")),
        // The value of another cookie is not changed.
        (
            "a=\"1 2\"; __Host-arkgate-flow-checkout=T; b==2=",
            Some("a=\"1 2\"; b==2="),
        ),
    ] {
        let expected: Vec<&str> = left.into_iter().collect();
        assert_eq!(cookies(line), expected, "{line}");
    }
    // Every line of the cookie header, each for itself.
    let (lines, header) = request(&[
        ("cookie", "a=1; __Host-arkgate-flow-checkout=T"),
        ("cookie", "__Host-arkgate-flow-checkout=U"),
        ("arkgate-flow", "V"),
        ("cookie", "c=3"),
    ]);
    assert_eq!(
        (lines, header),
        (vec!["a=1".to_owned(), "c=3".to_owned()], false)
    );
    // Bytes that are no text stay what they were.
    let mut raw = RequestHeader::build("GET", b"/", None).unwrap();
    let value = http::HeaderValue::from_bytes(b"a=\xff\xfe; __Host-arkgate-flow-x=T").unwrap();
    raw.append_header("cookie", value).unwrap();
    strip_request(&mut raw);
    assert_eq!(raw.headers.get("cookie").unwrap().as_bytes(), b"a=\xff\xfe");
    // A long line of many cookies is read once.
    let many: Vec<String> = (0..500).map(|n| format!("c{n}={n}")).collect();
    let line = format!("{}; __Host-arkgate-flow-checkout=T", many.join("; "));
    assert_eq!(cookies(&line), [many.join("; ")]);

    let response = |lines: &[(&str, &str)]| {
        let mut response = ResponseHeader::build(200, None).unwrap();
        for (name, value) in lines {
            response.append_header(name.to_string(), *value).unwrap();
        }
        strip_response(&mut response);
        let cookies: Vec<String> = response
            .headers
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        (cookies, response.headers.contains_key(HEADER))
    };
    assert_eq!(response(&[]), (vec![], false));
    assert_eq!(
        response(&[("set-cookie", "app=1; Path=/"), ("x-other", "1")]),
        (vec!["app=1; Path=/".to_owned()], false)
    );
    assert_eq!(response(&[("arkgate-flow", "T")]), (vec![], false));
    let (kept, header) = response(&[
        ("set-cookie", "app=1; Path=/"),
        (
            "set-cookie",
            "__Host-arkgate-flow-checkout=T; Path=/; Secure",
        ),
        ("Arkgate-Flow", "T"),
        ("set-cookie", "  __host-Arkgate-Flow-other=; Max-Age=0"),
        // Without a name: an old browser keeps the value and returns it
        // as the cookie of the flow.
        ("set-cookie", "=__Host-arkgate-flow-checkout=T; Path=/"),
        ("set-cookie", " = __Host-arkgate-flow-checkout=T"),
        (
            "set-cookie",
            "==__Host-arkgate-flow-checkout=T; Domain=example.com",
        ),
        ("set-cookie", "= = =__HOST-arkgate-flow-checkout=T"),
        ("set-cookie", "__Host-arkgate-flow-checkout"),
        ("set-cookie", "=other=1"),
        ("set-cookie", "last=__Host-arkgate-flow-checkout=T"),
    ]);
    assert!(!header);
    assert_eq!(
        kept,
        [
            "app=1; Path=/",
            "=other=1",
            "last=__Host-arkgate-flow-checkout=T"
        ]
    );

    // What the proxy adds afterwards is the one ticket of the answer.
    let bench = Bench::new(CHECKOUT);
    let asked = sent(bench.ask("start", None));
    let (Decision::Go(pending), mut audit) = asked else {
        panic!()
    };
    let mut header = ResponseHeader::build(200, None).unwrap();
    for line in ["app=1", "__Host-arkgate-flow-checkout=FROM-THE-UPSTREAM"] {
        header.append_header("set-cookie", line).unwrap();
    }
    strip_response(&mut header);
    let mut pending = Some(pending);
    bench.flows.complete(
        &bench.policy,
        &mut pending,
        200,
        NOW,
        &mut header,
        &mut audit.flow,
    );
    let ticket = cookie(&header, "checkout").unwrap();
    assert_eq!(bench.opened("checkout", &ticket).done, 0b1);
    assert_eq!(header.headers.get_all("set-cookie").iter().count(), 2);
}

/// Requests that were written to an upstream and never answered leave
/// their step taken. They do not keep their journeys in the table beyond
/// their turn: only a request that is in flight does.
#[test]
fn a_step_that_nobody_holds_any_more_does_not_keep_its_journey_from_leaving() {
    let bench = Bench::of(Key::load(None).unwrap(), 1_024, CHECKOUT);
    let table = bench.flows.table.load_full().unwrap();
    let part = |journey: &[u8; 16]| usize::from(journey[0]) & (SHARDS - 1);
    // 2000 journeys whose `once` step was written and never answered, in
    // the 512 places for journeys that the table knows more of.
    let mut planted = Vec::new();
    for _ in 0..2_000 {
        let started = bench.step("start", None, 200);
        let confirmed = bench.step("confirm", Some(&started), 200);
        drop(sent(bench.ask("pay", Some(&confirmed))));
        planted.push((bench.opened("checkout", &confirmed).journey, confirmed));
    }
    for shard in &table.shards {
        let shard = shard.lock().unwrap();
        assert_eq!((shard.kept.len(), shard.plain.len()), (32, 0));
        let taken = |entry: &Entry| (entry.pending, entry.abandoned) == (0, 0b100);
        assert!(shard.kept.iter().all(|(_, entry)| taken(entry)));
    }
    let before = forgotten(&bench);
    // 160 journeys of other clients pay, about ten in each shard.
    let mut honest = Vec::new();
    for _ in 0..160 {
        let [_, confirmed, _] = paid(&bench);
        honest.push((bench.opened("checkout", &confirmed).journey, confirmed));
    }
    // Every one of them is still known: its step does not run again.
    for (journey, confirmed) in &honest {
        let shard = table.shard(journey).lock().unwrap();
        assert!(shard.kept.contains(journey));
        drop(shard);
        refused(
            &bench.ask("pay", Some(confirmed)),
            403,
            "repeated",
            "FLOW_REPEATED",
        );
    }
    assert_eq!(forgotten(&bench), before);
    // The planted ones made room for them, the oldest first, as any other
    // journey of that list does.
    for (index, shard) in table.shards.iter().enumerate() {
        let shard = shard.lock().unwrap();
        let mine = planted.iter().filter(|(journey, _)| part(journey) == index);
        let there: Vec<bool> = mine
            .map(|(journey, _)| shard.kept.contains(journey))
            .collect();
        let left = there.iter().filter(|there| **there).count();
        let newest = &there[there.len() - left..];
        assert!(newest.iter().all(|there| *there), "shard {index}");
        let honest = honest.iter().filter(|(journey, _)| part(journey) == index);
        assert_eq!(left + honest.count(), 32, "shard {index}");
    }
    // A planted journey that is still in the table has its step taken, and
    // one that left has no journey. Neither gets the step again.
    let mut causes = std::collections::BTreeMap::new();
    for (journey, confirmed) in &planted {
        let there = table.shard(journey).lock().unwrap().kept.contains(journey);
        let (decision, audit) = bench.ask("pay", Some(confirmed));
        assert!(!matches!(decision, Decision::Go(_)));
        let cause = audit.flow.unwrap().cause.unwrap();
        assert_eq!(cause, if there { "repeated" } else { "no-journey" });
        *causes.entry(cause).or_insert(0) += 1;
    }
    let expected = [("no-journey", 1_488 + 160), ("repeated", 512 - 160)];
    assert_eq!(causes, std::collections::BTreeMap::from(expected));

    // A request that is in flight is still passed over: its journey stays
    // through any number of others.
    let started = bench.step("start", None, 200);
    let confirmed = bench.step("confirm", Some(&started), 200);
    let journey = bench.opened("checkout", &confirmed).journey;
    let flying = sent(bench.ask("pay", Some(&confirmed)));
    for _ in 0..1_500 {
        paid(&bench);
    }
    assert!(
        table
            .shard(&journey)
            .lock()
            .unwrap()
            .kept
            .contains(&journey)
    );
    // Once it is gone, the journey leaves in its turn.
    drop(flying);
    for _ in 0..1_500 {
        paid(&bench);
    }
    assert!(
        !table
            .shard(&journey)
            .lock()
            .unwrap()
            .kept
            .contains(&journey)
    );
    refused(
        &bench.ask("pay", Some(&confirmed)),
        403,
        "no-journey",
        "FLOW_NO_JOURNEY",
    );
}

/// A step that is given back leaves the journey where it is when the table
/// knows more of it: a step that ran once, or the end.
#[test]
fn a_step_given_back_leaves_what_else_the_table_knows() {
    let bench = Bench::of(Key::load(None).unwrap(), 1_024, CHECKOUT);
    let table = bench.flows.table.load_full().unwrap();
    let [started, confirmed, receipt] = paid(&bench);
    let journey = bench.opened("checkout", &confirmed).journey;
    let lists = || {
        let shard = table.shard(&journey).lock().unwrap();
        let entry = shard.raw(&journey).unwrap();
        (
            shard.kept.contains(&journey),
            entry.pending,
            entry.state.done,
        )
    };
    // A second step that runs once is held and given back, by a request
    // that was never written and by one that the upstream failed.
    let asked = bench.ask("submit", Some(&receipt));
    assert_eq!(lists(), (true, 0b1000, 0b111));
    drop(asked);
    assert_eq!(lists(), (true, 0, 0b111));
    let asked = bench.ask("submit", Some(&receipt));
    bench.answer_at(asked, 500, NOW);
    assert_eq!(lists(), (true, 0, 0b111));
    // Journeys that only start do not push it out, so the older tickets
    // do not get the first step again.
    for _ in 0..3_000 {
        bench.step("start", None, 200);
    }
    assert_eq!(lists(), (true, 0, 0b111));
    for ticket in [&started, &confirmed, &receipt] {
        refused(
            &bench.ask("pay", Some(ticket)),
            403,
            "repeated",
            "FLOW_REPEATED",
        );
    }
    assert_eq!(forgotten(&bench), 0);
}

/// A journey whose start another clock put ahead of this one, within the
/// skew, is forgotten like any other when it leaves: the horizon goes to
/// its start, so its older ticket does not open the step again.
#[test]
fn a_journey_ahead_of_the_clock_stays_forgotten_when_it_leaves() {
    let bench = Bench::of(Key::load(None).unwrap(), 1_024, CHECKOUT);
    let table = bench.flows.table.load_full().unwrap();
    let cookie = |ticket: &str| format!("__Host-arkgate-flow-checkout={ticket}");
    let step_at = |route: &str, ticket: Option<&str>, now: u64| {
        let cookie = ticket.map(cookie);
        let headers: Vec<_> = cookie.iter().map(|c| ("cookie", c.as_str())).collect();
        let asked = bench.ask_at(route, &headers, None, now);
        let (header, audit) = bench.answer_at(asked, 200, now);
        assert!(audit.flow.unwrap().completed);
        cookie_of(&header, "checkout").unwrap()
    };
    // A journey that starts 30 seconds from now pays, and the table
    // knows it.
    let ahead = step_at("start", None, NOW + 30);
    let ahead = step_at("confirm", Some(&ahead), NOW + 30);
    let confirmed_ahead = ahead.clone();
    step_at("pay", Some(&ahead), NOW + 30);
    let ahead = bench.opened("checkout", &ahead);
    assert_eq!(u64::from(ahead.started), NOW + 30);
    // A journey of the same shard that starts 5 seconds from now and only
    // goes to its second step.
    let later = loop {
        let started = step_at("start", None, NOW + 5);
        let confirmed = step_at("confirm", Some(&started), NOW + 5);
        let journey = bench.opened("checkout", &confirmed).journey;
        if journey[0] & 15 == ahead.journey[0] & 15 {
            break confirmed;
        }
    };
    // Now, by this clock, so many journeys pay that both leave the table.
    for _ in 0..1_536 {
        paid(&bench);
    }
    for _ in 0..3_000 {
        bench.step("start", None, 200);
    }
    let shard = table.shard(&ahead.journey).lock().unwrap();
    assert_eq!(shard.raw(&ahead.journey), None);
    assert_eq!(shard.raw(&bench.opened("checkout", &later).journey), None);
    drop(shard);
    let horizon = table.shard(&ahead.journey).lock().unwrap().horizon;
    assert!(horizon >= Some((NOW + 30) as u32));
    // The older ticket of the journey that paid, from before its `pay`,
    // gets no journey, and so does the other journey of that shard, which
    // started before the horizon.
    for ticket in [&confirmed_ahead, &later] {
        let asked = bench.ask_at("pay", &[("cookie", &cookie(ticket))], None, NOW + 31);
        assert!(matches!(asked.0, Decision::Refuse(_)));
    }
    assert_eq!(forgotten(&bench), 2);
}

// The second stage and the hardening that followed its review.

/// A flow that pins the journey to a header, paces `confirm`, fixes an order
/// from a header and locks a journey at three strikes.
const SECOND_STAGE: &str = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    pin "header" "x-pin"
    strikes 3
    step "start" route="start" { value "order" header="x-order" }
    step "confirm" route="confirm" {
        after "start"
        gap min="2s" max="60s"
        value "order" header="x-order"
    }
    step "pay" route="pay" { after "confirm"; once }
    step "cancel" route="cancel" { after "start"; end }
}
"#;

/// The same on routes that read the order from the body.
const FROM_BODY: &str = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    step "start" route="start" { value "order" json="/order" }
    step "confirm" route="confirm" { after "start"; value "order" json="/order" }
}
"#;

/// The headers of a request of this journey: its ticket, the pin and the
/// order, and what else the test adds.
fn with_ticket<'a>(
    ticket: Option<&'a str>,
    pin: &'a str,
    order: Option<&'a str>,
) -> Vec<(String, String)> {
    let mut headers = vec![("x-pin".to_owned(), pin.to_owned())];
    if let Some(order) = order {
        headers.push(("x-order".to_owned(), order.to_owned()));
    }
    if let Some(ticket) = ticket {
        headers.push((
            "cookie".to_owned(),
            format!("__Host-arkgate-flow-checkout={ticket}"),
        ));
    }
    headers
}

impl Bench {
    /// A request with owned headers.
    fn go(&self, route: &str, headers: &[(String, String)], now: u64) -> (Decision, AuditRecord) {
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        self.ask_at(route, &headers, None, now)
    }

    /// The same with another method.
    fn go_as(
        &self,
        method: &http::Method,
        route: &str,
        headers: &[(String, String)],
        now: u64,
    ) -> (Decision, AuditRecord) {
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        self.ask_as(method, route, &headers, None, now)
    }

    /// Starts a journey for this client and order at `NOW`.
    fn begin(&self, pin: &str, order: &str) -> String {
        let asked = self.go("start", &with_ticket(None, pin, Some(order)), NOW);
        let (header, audit) = self.answer_at(asked, 200, NOW);
        assert!(audit.flow.unwrap().completed);
        cookie(&header, "checkout").unwrap()
    }

    /// Completes a request that went on, at `now`, and gives the ticket.
    fn finish(&self, asked: (Decision, AuditRecord), now: u64) -> Option<String> {
        let (header, audit) = self.answer_at(asked, 200, now);
        let completed = audit.flow.unwrap().completed;
        let ticket = cookie(&header, "checkout");
        assert_eq!(completed, ticket.is_some());
        ticket
    }

    /// The cause of a refusal, or none when the request goes on.
    fn cause(&self, route: &str, headers: &[(String, String)], now: u64) -> Option<&'static str> {
        let (decision, audit) = self.go(route, headers, now);
        match decision {
            Decision::Go(_) | Decision::Shadow => None,
            _ => audit.flow.unwrap().cause,
        }
    }
}

#[test]
fn a_ticket_moved_to_a_client_with_another_pin_is_actor_and_no_strike() {
    let bench = Bench::new(SECOND_STAGE);
    let ticket = bench.begin("client-a", "o1");
    // Far more than the strikes of the flow: none of it counts.
    for pin in ["client-b", "", "client-a ", "CLIENT-A"] {
        for _ in 0..4 {
            let headers = with_ticket(Some(&ticket), pin, Some("o1"));
            let asked = bench.go("confirm", &headers, NOW + 2);
            refused(&asked, 403, "actor", "FLOW_ACTOR");
        }
    }
    // The header twice is another pin as well.
    let mut twice = with_ticket(Some(&ticket), "client-a", Some("o1"));
    twice.push(("x-pin".into(), "client-a".into()));
    refused(
        &bench.go("confirm", &twice, NOW + 2),
        403,
        "actor",
        "FLOW_ACTOR",
    );
    // The owner is not locked out by it.
    let headers = with_ticket(Some(&ticket), "client-a", Some("o1"));
    assert!(matches!(
        bench.go("confirm", &headers, NOW + 2).0,
        Decision::Go(_)
    ));
}

#[test]
fn the_gap_is_exact_at_min_and_at_max_and_a_refusal_is_a_strike() {
    let bench = Bench::new(SECOND_STAGE);
    let case = |wait: u64| {
        let ticket = bench.begin("c", "o");
        bench.cause(
            "confirm",
            &with_ticket(Some(&ticket), "c", Some("o")),
            NOW + wait,
        )
    };
    assert_eq!(case(0), Some("too-early"));
    assert_eq!(case(1), Some("too-early"));
    assert_eq!(case(2), None);
    assert_eq!(case(60), None);
    assert_eq!(case(61), Some("too-late"));
    assert_eq!(case(899), Some("too-late"));
}

#[test]
fn a_later_step_with_another_value_or_without_it_is_a_mismatch() {
    let bench = Bench::new(SECOND_STAGE);
    let long = "x".repeat(257);
    let longest = "x".repeat(256);
    let cases: [(Option<&str>, Option<&str>); 6] = [
        (Some("o2"), Some("mismatch")),
        (None, Some("mismatch")),
        (Some(""), Some("mismatch")),
        (Some(&long), Some("mismatch")),
        (Some("o"), None),
        (Some("O"), Some("mismatch")),
    ];
    for (order, expected) in cases {
        let ticket = bench.begin("c", "o");
        let headers = with_ticket(Some(&ticket), "c", order);
        assert_eq!(
            bench.cause("confirm", &headers, NOW + 2),
            expected,
            "{order:?}"
        );
    }
    // The header twice cannot be read, so it matches nothing.
    let ticket = bench.begin("c", "o");
    let mut twice = with_ticket(Some(&ticket), "c", Some("o"));
    twice.push(("x-order".into(), "o".into()));
    assert_eq!(bench.cause("confirm", &twice, NOW + 2), Some("mismatch"));
    // The longest value that counts is a value.
    let ticket = bench.begin("c", &longest);
    let headers = with_ticket(Some(&ticket), "c", Some(&longest));
    assert_eq!(bench.cause("confirm", &headers, NOW + 2), None);
}

#[test]
fn an_entry_step_with_a_value_that_cannot_be_read_goes_on_and_starts_no_journey() {
    let bench = Bench::new(SECOND_STAGE);
    for order in [None, Some(String::new()), Some("x".repeat(257))] {
        let headers = with_ticket(None, "c", order.as_deref());
        let asked = bench.go("start", &headers, NOW);
        // Never refused: rule 1 of the design.
        assert!(matches!(asked.0, Decision::Go(_)), "{order:?}");
        assert_eq!(bench.finish(asked, NOW), None, "{order:?}");
    }
    // A value that reads fixes it: the second journey of the same client
    // is no better for the first one that did not start.
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    assert_eq!(bench.cause("confirm", &headers, NOW + 2), None);
}

#[test]
fn a_journey_is_locked_at_exactly_n_strikes_and_an_entry_step_starts_again() {
    let bench = Bench::new(SECOND_STAGE);
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    // `pay` before `confirm`: out of sequence, three times.
    for strike in 1..=3 {
        let asked = bench.go("pay", &headers, NOW + 2);
        refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
        assert_eq!(
            bench.metric("arkgate_flow_locked_total{flow=\"checkout\"}"),
            u64::from(strike == 3)
        );
    }
    // Locked: a step that would pass is refused on every step but the entry.
    for route in ["confirm", "pay", "cancel"] {
        let asked = bench.go(route, &headers, NOW + 2);
        refused(&asked, 403, "locked", "FLOW_LOCKED");
    }
    assert_eq!(
        bench.metric("arkgate_flow_locked_total{flow=\"checkout\"}"),
        1
    );
    // The entry step starts a journey again, with none of the strikes.
    let asked = bench.go("start", &headers, NOW + 3);
    assert_eq!(asked.1.flow.as_ref().unwrap().verdict, "start");
    let fresh = bench.finish(asked, NOW + 3).unwrap();
    assert_ne!(fresh, ticket);
    let headers = with_ticket(Some(&fresh), "c", Some("o"));
    assert_eq!(bench.cause("confirm", &headers, NOW + 6), None);
    // The old ticket is still locked.
    let old = with_ticket(Some(&ticket), "c", Some("o"));
    assert_eq!(bench.cause("confirm", &old, NOW + 6), Some("locked"));
}

#[test]
fn a_journey_one_strike_short_of_the_limit_is_not_locked() {
    let bench = Bench::new(SECOND_STAGE);
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    for _ in 0..2 {
        assert_eq!(
            bench.cause("pay", &headers, NOW + 2),
            Some("out-of-sequence")
        );
    }
    assert_eq!(bench.cause("confirm", &headers, NOW + 2), None);
}

#[test]
fn a_navigation_that_another_site_caused_is_refused_and_is_no_strike() {
    let bench = Bench::new(SECOND_STAGE);
    let ticket = bench.begin("c", "o");
    let mut cross = with_ticket(Some(&ticket), "c", Some("o"));
    cross.push(("sec-fetch-site".into(), "cross-site".into()));
    // Far more than the strikes, and the request is refused every time and
    // is recorded as a refusal, which is what the score of the client
    // address counts.
    for method in [http::Method::GET, http::Method::HEAD] {
        for _ in 0..8 {
            let asked = bench.go_as(&method, "pay", &cross, NOW + 2);
            refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
        }
    }
    let plain = with_ticket(Some(&ticket), "c", Some("o"));
    // `Cross-Site` in any case counts the same.
    let mut loud = plain.clone();
    loud.push(("sec-fetch-site".into(), "Cross-Site".into()));
    for _ in 0..4 {
        let asked = bench.go_as(&http::Method::GET, "pay", &loud, NOW + 2);
        refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    }
    assert_eq!(bench.cause("confirm", &plain, NOW + 2), None);
    // The same request from the same site, from none, or without the
    // header is a strike as before.
    for site in ["same-origin", "same-site", "none"] {
        let ticket = bench.begin("c", "o");
        let mut headers = with_ticket(Some(&ticket), "c", Some("o"));
        headers.push(("sec-fetch-site".into(), site.into()));
        for _ in 0..3 {
            let asked = bench.go_as(&http::Method::GET, "pay", &headers, NOW + 2);
            assert!(matches!(asked.0, Decision::Refuse(_)));
        }
        let asked = bench.go_as(&http::Method::GET, "confirm", &headers, NOW + 2);
        refused(&asked, 403, "locked", "FLOW_LOCKED");
    }
}

#[test]
fn a_cross_site_post_is_a_strike() {
    let bench = Bench::new(SECOND_STAGE);
    let ticket = bench.begin("c", "o");
    let mut cross = with_ticket(Some(&ticket), "c", Some("o"));
    cross.push(("sec-fetch-site".into(), "cross-site".into()));
    // No third party can make a browser send the cookie on a POST: the
    // label is the client's own and excuses nothing.
    for method in [http::Method::POST, http::Method::PUT, http::Method::DELETE] {
        let ticket = bench.begin("c", "o");
        let mut cross = with_ticket(Some(&ticket), "c", Some("o"));
        cross.push(("sec-fetch-site".into(), "cross-site".into()));
        for _ in 0..3 {
            let asked = bench.go_as(&method, "pay", &cross, NOW + 2);
            refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
        }
        let asked = bench.go_as(&method, "confirm", &cross, NOW + 2);
        refused(&asked, 403, "locked", "FLOW_LOCKED");
    }
    assert_eq!(bench.cause("pay", &cross, NOW + 2), Some("out-of-sequence"));
}

/// A flow whose ticket travels in a header.
const BY_HEADER: &str = r#"flow "checkout" {
    mode "enforce"
    carrier "header"
    expires "15m"
    strikes 3
    step "start" route="start"
    step "confirm" route="confirm" { after "start" }
    step "pay" route="pay" { after "confirm" }
}
"#;

#[test]
fn a_cross_site_get_with_a_ticket_in_a_header_is_a_strike() {
    let bench = Bench::new(BY_HEADER);
    let asked = bench.ask_at("start", &[], None, NOW);
    let (header, _) = bench.answer_at(asked, 200, NOW);
    let ticket = header
        .headers
        .get("arkgate-flow")
        .unwrap()
        .to_str()
        .unwrap();
    let headers = [("arkgate-flow", ticket), ("sec-fetch-site", "cross-site")];
    // A browser never sends a ticket in a header for another site, so the
    // label excuses nothing.
    for _ in 0..3 {
        let asked = bench.ask_as(&http::Method::GET, "pay", &headers, None, NOW + 2);
        refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
    }
    let asked = bench.ask_as(&http::Method::GET, "confirm", &headers, None, NOW + 2);
    refused(&asked, 403, "locked", "FLOW_LOCKED");
}

#[test]
fn a_clock_behind_the_ticket_refuses_as_too_early_and_is_no_strike() {
    let bench = Bench::new(SECOND_STAGE);
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    // `last` of the ticket is NOW, this proxy believes it is 5 seconds
    // earlier.
    for _ in 0..6 {
        let asked = bench.go("confirm", &headers, NOW - 5);
        refused(&asked, 403, "too-early", "FLOW_TOO_EARLY");
    }
    assert_eq!(bench.cause("confirm", &headers, NOW + 2), None);
    // The real haste on the same clock is a strike.
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    for _ in 0..3 {
        assert_eq!(bench.cause("confirm", &headers, NOW + 1), Some("too-early"));
    }
    assert_eq!(bench.cause("confirm", &headers, NOW + 2), Some("locked"));
}

#[test]
fn a_double_click_on_a_step_that_runs_once_is_no_strike_but_a_repeat_is() {
    let bench = Bench::new(SECOND_STAGE);
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    let confirmed = bench
        .finish(bench.go("confirm", &headers, NOW + 2), NOW + 2)
        .unwrap();
    let headers = with_ticket(Some(&confirmed), "c", Some("o"));
    // The first request is still in flight.
    let first = bench.go("pay", &headers, NOW + 4);
    assert!(matches!(first.0, Decision::Go(_)));
    for _ in 0..6 {
        let asked = bench.go("pay", &headers, NOW + 4);
        refused(&asked, 403, "repeated", "FLOW_REPEATED");
    }
    // Nothing of it was held against the journey: the first request that
    // never reached an upstream gives the step back, and it passes.
    drop(first);
    let paid = bench
        .finish(bench.go("pay", &headers, NOW + 4), NOW + 4)
        .unwrap();
    // The step is complete now: a repeat of it counts.
    let headers = with_ticket(Some(&paid), "c", Some("o"));
    for _ in 0..3 {
        assert_eq!(bench.cause("pay", &headers, NOW + 5), Some("repeated"));
    }
    assert_eq!(bench.cause("cancel", &headers, NOW + 5), Some("locked"));
}

#[test]
fn in_shadow_strikes_are_counted_and_the_lock_never_reaches_the_table() {
    let shadow = SECOND_STAGE.replace("\"enforce\"", "\"shadow\"");
    let mut bench = Bench::new(&shadow);
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    let mut reasons = Vec::new();
    for _ in 0..5 {
        let (decision, audit) = bench.go("pay", &headers, NOW + 2);
        assert!(matches!(decision, Decision::Shadow));
        reasons.push(audit.shadow_reasons);
    }
    assert_eq!(reasons[0], ["FLOW_OUT_OF_SEQUENCE"]);
    assert_eq!(reasons[1], ["FLOW_OUT_OF_SEQUENCE"]);
    // The request that reaches the limit and each later one record the lock.
    assert_eq!(reasons[2], ["FLOW_OUT_OF_SEQUENCE", "FLOW_LOCKED"]);
    assert_eq!(reasons[3], ["FLOW_LOCKED"]);
    assert_eq!(reasons[4], ["FLOW_LOCKED"]);
    assert_eq!(
        bench.metric("arkgate_flow_locked_total{flow=\"checkout\"}"),
        0
    );
    // Nothing was locked: the same journey goes on in enforce, which keeps
    // the shape of the flow and so its journeys.
    bench.reload(SECOND_STAGE);
    assert_eq!(bench.cause("confirm", &headers, NOW + 2), None);
    // The strikes it collected in shadow did survive, though: the first
    // refusal that counts in enforce locks the journey.
    assert_eq!(
        bench.cause("pay", &headers, NOW + 2),
        Some("out-of-sequence")
    );
    assert_eq!(bench.cause("confirm", &headers, NOW + 2), Some("locked"));
}

#[test]
fn only_a_request_that_can_still_pass_is_worth_reading_a_body_for() {
    let bench = Bench::new(SECOND_STAGE);
    let admits = |route: &str, headers: &[(String, String)], now: u64| {
        let map: http::HeaderMap = headers
            .iter()
            .map(|(name, value)| {
                (
                    http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                )
            })
            .collect();
        bench
            .flows
            .admits(&bench.policy, bench.place(route), &plain(&map), None, now)
    };
    let ticket = bench.begin("c", "o");
    let good = with_ticket(Some(&ticket), "c", Some("o"));
    // The entry step reads whatever the client sends.
    assert!(admits("start", &with_ticket(None, "c", None), NOW));
    assert!(admits("confirm", &good, NOW + 2));
    // No ticket, a ticket of another client, a step out of its order, the
    // wrong time: not worth a place for a body.
    assert!(!admits(
        "confirm",
        &with_ticket(None, "c", Some("o")),
        NOW + 2
    ));
    assert!(!admits(
        "confirm",
        &with_ticket(Some(&ticket), "d", Some("o")),
        NOW + 2
    ));
    assert!(!admits("pay", &good, NOW + 2));
    assert!(!admits("confirm", &good, NOW));
    assert!(!admits("confirm", &good, NOW + 61));
    // Another last character, whatever the last one is.
    let last = if ticket.ends_with('A') { 'B' } else { 'A' };
    let forged = format!("{}{last}", &ticket[..ticket.len() - 1]);
    assert!(!admits(
        "confirm",
        &with_ticket(Some(&forged), "c", Some("o")),
        NOW + 2
    ));
    // A locked journey and one that ended.
    for _ in 0..3 {
        bench.cause("pay", &good, NOW + 2);
    }
    assert!(!admits("confirm", &good, NOW + 2));
    let ticket = bench.begin("c", "o");
    let cancelled = bench
        .finish(
            bench.go(
                "cancel",
                &with_ticket(Some(&ticket), "c", Some("o")),
                NOW + 2,
            ),
            NOW + 2,
        )
        .unwrap();
    assert!(!admits(
        "confirm",
        &with_ticket(Some(&cancelled), "c", Some("o")),
        NOW + 4
    ));
    // A step that runs once and is in flight.
    let ticket = bench.begin("c", "o");
    let headers = with_ticket(Some(&ticket), "c", Some("o"));
    let confirmed = bench
        .finish(bench.go("confirm", &headers, NOW + 2), NOW + 2)
        .unwrap();
    let headers = with_ticket(Some(&confirmed), "c", Some("o"));
    assert!(admits("pay", &headers, NOW + 4));
    let first = bench.go("pay", &headers, NOW + 4);
    assert!(!admits("pay", &headers, NOW + 4));
    drop(first);
    assert!(admits("pay", &headers, NOW + 4));
}

/// A body policy as a route would give it.
fn json_policy() -> ir::BodyPolicy {
    ir::BodyPolicy {
        content_type: "application/json".into(),
        max_bytes: 4096,
        max_keys: None,
        max_depth: 8,
        max_inspect_ms: 50,
        on_oversize: ir::BodyFailure::Block { status: 413 },
        on_unparseable: ir::BodyFailure::Block { status: 400 },
        schema: None,
    }
}

#[test]
fn a_json_value_that_cannot_be_read_is_never_a_match() {
    let mut text = String::from("schema-version 1\n");
    for route in ROUTES {
        text.push_str(&format!(
            "route \"{route}\" {{\n    match method=\"POST\" path=\"/{route}\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n    body content-type=\"application/json\" {{\n        max-bytes 4096\n        max-inspect-time \"50ms\"\n        on-oversize \"block\" status=413\n        on-unparseable \"block\" status=400\n    }}\n}}\n"
        ));
    }
    text.push_str(FROM_BODY);
    let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, &text).unwrap();
    let policy = arkgate_policy::compile::compile(&source, Path::new(".")).unwrap();
    let flows = Flows::new(1_024, Key::load(None).unwrap(), Metrics::new().unwrap());
    flows.retain(&policy);
    let program = Program::new(&policy);
    let place = |route: &str| {
        let index = policy.routes.iter().position(|r| r.id == route);
        program.place(index.unwrap()).unwrap()
    };
    let body = json_policy();
    let send = |route: &str, headers: &[(&str, &str)], data: &[u8]| {
        let mut map = http::HeaderMap::new();
        for (name, value) in headers {
            map.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let request = Request {
            client: "192.0.2.7".parse().unwrap(),
            method: &http::Method::POST,
            headers: &map,
            body: BodyState::Read(Body {
                policy: &body,
                data,
            }),
        };
        let ip = "192.0.2.7".parse().unwrap();
        let mut audit = AuditRecord::start(ListenerMode::Gateway, ip, "p".into());
        audit.decision = "allow";
        let decision = flows.check(&policy, place(route), &request, None, NOW + 1, &mut audit);
        (decision, audit)
    };
    let json = ("content-type", "application/json");
    // A journey that fixed the order `o1`.
    let (decision, audit) = send("start", &[json], br#"{"order":"o1"}"#);
    let Decision::Go(mut pending) = decision else {
        panic!("{:?}", audit.flow)
    };
    pending.sent();
    let mut header = ResponseHeader::build(200, None).unwrap();
    let mut record = audit.flow;
    flows.complete(
        &policy,
        &mut Some(pending),
        200,
        NOW + 1,
        &mut header,
        &mut record,
    );
    let ticket = cookie(&header, "checkout").unwrap();
    let cookie_line = format!("__Host-arkgate-flow-checkout={ticket}");
    let at = |headers: &[(&str, &str)], data: &[u8]| {
        let mut all = vec![("cookie", cookie_line.as_str())];
        all.extend_from_slice(headers);
        let (decision, audit) = send("confirm", &all, data);
        match decision {
            Decision::Go(_) => None,
            _ => audit.flow.unwrap().cause,
        }
    };
    // Duplicate keys, a byte order mark, another charset, a float, an
    // object, a missing key, bad JSON, and two `content-type` headers are
    // all `Missing`, and none of them matches the order of the journey.
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a [u8]);
    let unreadable: [Case; 9] = [
        (&[json], br#"{"order":"o1","order":"o1"}"#),
        (&[json], b"\xef\xbb\xbf{\"order\":\"o1\"}"),
        (
            &[("content-type", "application/json; charset=utf-16")],
            br#"{"order":"o1"}"#,
        ),
        (&[json], br#"{"order":1.5}"#),
        (&[json], br#"{"order":{"a":1}}"#),
        (&[json], br#"{"other":"o1"}"#),
        (&[json], b"{"),
        (&[json, json], br#"{"order":"o1"}"#),
        (&[("content-type", "text/plain")], br#"{"order":"o1"}"#),
    ];
    for (n, (headers, data)) in unreadable.into_iter().enumerate() {
        assert_eq!(at(headers, data), Some("mismatch"), "case {n}");
    }
    assert_eq!(at(&[json], br#"{"order":"o2"}"#), Some("mismatch"));
    // Each of those was a strike or not, but the right one goes on.
    let fresh = |order: &[u8]| {
        let (decision, audit) = send("start", &[json], order);
        let Decision::Go(mut pending) = decision else {
            panic!("{:?}", audit.flow)
        };
        pending.sent();
        let mut header = ResponseHeader::build(200, None).unwrap();
        let mut record = audit.flow;
        flows.complete(
            &policy,
            &mut Some(pending),
            200,
            NOW + 1,
            &mut header,
            &mut record,
        );
        cookie(&header, "checkout").unwrap()
    };
    let ticket = fresh(br#"{"order":"o1"}"#);
    let line = format!("__Host-arkgate-flow-checkout={ticket}");
    let (decision, _) = send("confirm", &[("cookie", &line), json], br#"{"order":"o1"}"#);
    assert!(matches!(decision, Decision::Go(_)));
    // An entry step whose body gives no order starts nothing.
    let (decision, audit) = send("start", &[json], br#"{"order":1.5}"#);
    let Decision::Go(mut pending) = decision else {
        panic!("{:?}", audit.flow)
    };
    pending.sent();
    let mut header = ResponseHeader::build(200, None).unwrap();
    let mut record = audit.flow;
    flows.complete(
        &policy,
        &mut Some(pending),
        200,
        NOW + 1,
        &mut header,
        &mut record,
    );
    assert_eq!(cookie(&header, "checkout"), None);
}

/// Routes that read a JSON body, and the flows on them.
struct Bodied {
    policy: CompiledPolicy,
    flows: Flows,
    program: Program,
}

/// How the service gave the body to a request.
#[derive(Clone, Copy, PartialEq)]
enum Body3 {
    /// As the service does: read it when `admits` says that the request can
    /// still pass.
    AsServed,
    /// Not read, whatever `admits` says: the table changed in between.
    NotRead,
}

impl Bodied {
    fn new(flows: &str) -> Self {
        let mut text = String::from("schema-version 1\n");
        for route in ROUTES {
            text.push_str(&format!(
                "route \"{route}\" {{\n    match method=\"POST\" path=\"/{route}\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n    body content-type=\"application/json\" {{\n        max-bytes 4096\n        max-inspect-time \"50ms\"\n        on-oversize \"block\" status=413\n        on-unparseable \"block\" status=400\n    }}\n}}\n"
            ));
        }
        text.push_str(flows);
        let source = arkgate_config::formats::parse(arkgate_config::Format::Kdl, &text).unwrap();
        let policy = arkgate_policy::compile::compile(&source, Path::new(".")).unwrap();
        let table = Flows::new(1_024, Key::load(None).unwrap(), Metrics::new().unwrap());
        table.retain(&policy);
        Self {
            program: Program::new(&policy),
            flows: table,
            policy,
        }
    }

    fn place(&self, route: &str) -> Place {
        let index = self.policy.routes.iter().position(|r| r.id == route);
        self.program.place(index.unwrap()).unwrap()
    }

    /// One request with a JSON body at `NOW + wait`.
    fn serve(
        &self,
        route: &str,
        ticket: Option<&str>,
        data: &[u8],
        wait: u64,
        given: Body3,
    ) -> (Decision, AuditRecord) {
        let mut map = http::HeaderMap::new();
        map.append("content-type", "application/json".parse().unwrap());
        if let Some(ticket) = ticket {
            let line = format!("__Host-arkgate-flow-checkout={ticket}");
            map.append("cookie", line.parse().unwrap());
        }
        let route_policy = self
            .policy
            .routes
            .iter()
            .find(|r| r.id == route)
            .and_then(|r| r.body.as_ref())
            .unwrap();
        let now = NOW + wait;
        let place = self.place(route);
        let client = "192.0.2.7".parse().unwrap();
        let probe = Request {
            client,
            method: &http::Method::POST,
            headers: &map,
            body: BodyState::NotRead,
        };
        let admitted =
            given == Body3::AsServed && self.flows.admits(&self.policy, place, &probe, None, now);
        let request = Request {
            body: if admitted {
                BodyState::Read(Body {
                    policy: route_policy,
                    data,
                })
            } else {
                BodyState::NotRead
            },
            ..probe
        };
        let mut audit = AuditRecord::start(ListenerMode::Gateway, client, "p".into());
        audit.decision = "allow";
        let decision = self
            .flows
            .check(&self.policy, place, &request, None, now, &mut audit);
        (decision, audit)
    }

    /// The ticket of the answer to a request that went on.
    fn finish(&self, asked: (Decision, AuditRecord), wait: u64) -> Option<String> {
        let (header, audit) =
            Bench::complete_with(&self.flows, &self.policy, asked, 200, NOW + wait);
        let completed = audit.flow.unwrap().completed;
        let ticket = cookie(&header, "checkout");
        assert_eq!(completed, ticket.is_some());
        ticket
    }
}

impl Bench {
    /// `answer_at` for a table that is no bench.
    fn complete_with(
        flows: &Flows,
        policy: &CompiledPolicy,
        asked: (Decision, AuditRecord),
        status: u16,
        now: u64,
    ) -> (ResponseHeader, AuditRecord) {
        let (decision, mut audit) = sent(asked);
        let Decision::Go(pending) = decision else {
            panic!("{:?}", audit.flow)
        };
        let mut pending = Some(pending);
        let mut header = ResponseHeader::build(status, None).unwrap();
        flows.complete(
            policy,
            &mut pending,
            status,
            now,
            &mut header,
            &mut audit.flow,
        );
        (header, audit)
    }
}

const SUBMIT: &str = r#"flow "checkout" {
    mode "enforce"
    expires "15m"
    strikes 3
    step "start" route="start" { value "order" json="/order" }
    step "confirm" route="confirm" { after "start"; value "order" json="/order" }
    step "pay" route="pay" { after "confirm"; once; value "order" json="/order" }
}
"#;

fn cause_of(asked: &(Decision, AuditRecord)) -> Option<&'static str> {
    match asked.0 {
        Decision::Go(_) | Decision::Shadow => None,
        _ => asked.1.flow.as_ref().unwrap().cause,
    }
}

/// A journey at `confirm` complete, for the order `o`.
fn confirmed(bodied: &Bodied) -> String {
    let order = br#"{"order":"o"}"#;
    let asked = bodied.serve("start", None, order, 0, Body3::AsServed);
    let started = bodied.finish(asked, 0).unwrap();
    let asked = bodied.serve("confirm", Some(&started), order, 1, Body3::AsServed);
    bodied.finish(asked, 1).unwrap()
}

#[test]
fn a_double_click_on_a_once_step_with_a_body_value_is_repeated_and_no_strike() {
    let bodied = Bodied::new(SUBMIT);
    let ticket = confirmed(&bodied);
    let order = br#"{"order":"o"}"#;
    // The first request is in flight: it holds the step.
    let first = bodied.serve("pay", Some(&ticket), order, 2, Body3::AsServed);
    assert!(matches!(first.0, Decision::Go(_)));
    // The second does not get its body read, and says repeated each time,
    // far more often than the strikes of the flow.
    for _ in 0..6 {
        let asked = bodied.serve("pay", Some(&ticket), order, 2, Body3::AsServed);
        refused(&asked, 403, "repeated", "FLOW_REPEATED");
    }
    // No strike: the journey is not locked, and once the first request
    // gives the step back, the same request passes.
    drop(first);
    let asked = bodied.serve("pay", Some(&ticket), order, 2, Body3::AsServed);
    assert_eq!(cause_of(&asked), None);
    let paid = bodied.finish(asked, 2).unwrap();
    // Now the step is complete, and a repeat of it is a strike, with the
    // real cause even though the body is not read.
    for _ in 0..3 {
        let asked = bodied.serve("pay", Some(&paid), order, 3, Body3::AsServed);
        assert_eq!(cause_of(&asked), Some("repeated"));
    }
    let asked = bodied.serve("confirm", Some(&paid), order, 3, Body3::AsServed);
    assert_eq!(cause_of(&asked), Some("locked"));
}

#[test]
fn a_request_whose_body_was_not_read_and_would_pass_is_a_mismatch_and_no_strike() {
    let bodied = Bodied::new(SUBMIT);
    let order = br#"{"order":"o"}"#;
    let asked = bodied.serve("start", None, order, 0, Body3::AsServed);
    let started = bodied.finish(asked, 0).unwrap();
    // The table changed between `admits` and `settle`: the request could
    // not pass when the body was left unread and can now. The race is driven
    // directly: the body is not read, and the rule says pass.
    for _ in 0..6 {
        let asked = bodied.serve("confirm", Some(&started), order, 1, Body3::NotRead);
        refused(&asked, 403, "mismatch", "FLOW_MISMATCH");
        // No ticket and no pending step: it never completes anything.
        assert!(!asked.1.flow.as_ref().unwrap().completed);
    }
    // Six of them are no strike (the limit is 3), and the journey did not
    // move: the same request with its body goes on.
    let asked = bodied.serve("confirm", Some(&started), order, 1, Body3::AsServed);
    assert_eq!(cause_of(&asked), None);
    // An entry step always reads, and is not affected.
    let asked = bodied.serve("start", None, order, 2, Body3::AsServed);
    assert_eq!(cause_of(&asked), None);
    // A request that is refused anyway gets its real cause, also when its
    // body was not read.
    let asked = bodied.serve("pay", Some(&started), order, 1, Body3::NotRead);
    refused(&asked, 403, "out-of-sequence", "FLOW_OUT_OF_SEQUENCE");
}

#[test]
fn a_request_whose_body_was_not_read_and_would_pass_is_refused_also_without_a_table() {
    let bodied = Bodied::new(SUBMIT);
    let order = br#"{"order":"o"}"#;
    let asked = bodied.serve("start", None, order, 0, Body3::AsServed);
    let started = bodied.finish(asked, 0).unwrap();
    // The table is gone, between the policy that became active and the
    // table that follows it. `confirm` is no step that runs once.
    bodied.flows.table.store(None);
    let asked = bodied.serve("confirm", Some(&started), order, 1, Body3::NotRead);
    refused(&asked, 403, "mismatch", "FLOW_MISMATCH");
    // With its body it goes on, as before.
    let asked = bodied.serve("confirm", Some(&started), order, 1, Body3::AsServed);
    assert_eq!(cause_of(&asked), None);
}

#[test]
fn a_refusal_of_the_body_is_recorded_and_counted_as_a_flow_refusal() {
    let bodied = Bodied::new(SUBMIT);
    let place = bodied.place("confirm");
    let ip = "192.0.2.7".parse().unwrap();
    for (read, status, reason, cause) in [
        (BodyRead::ReplayLimit, 413, "REPLAY_LIMIT", "replay-limit"),
        (BodyRead::Busy, 503, "BUFFER_LIMIT", "no-buffer"),
    ] {
        let mut audit = AuditRecord::start(ListenerMode::Gateway, ip, "p".into());
        audit.decision = "allow";
        let answered = refuse_body(&bodied.policy, &bodied.flows, place, &mut audit, &read);
        assert_eq!(answered, Some(status));
        assert_eq!((audit.decision, audit.status), ("block", status));
        assert_eq!(audit.reasons, [reason]);
        let record = audit.flow.unwrap();
        assert_eq!(
            (record.id.as_str(), record.step.as_str(), record.verdict),
            ("checkout", "confirm", "reject")
        );
        assert_eq!(
            (record.cause, record.completed, record.mode),
            (Some(cause), false, "enforce")
        );
    }
    let series =
        "arkgate_flow_decisions_total{flow=\"checkout\",mode=\"enforce\",verdict=\"reject\"}";
    let text = String::from_utf8(bodied.flows.metrics.render().unwrap()).unwrap();
    assert!(text.contains(&format!("{series} 2")), "{text}");
    // No answer for a body that is there or merely unusable.
    let mut audit = AuditRecord::start(ListenerMode::Gateway, ip, "p".into());
    assert_eq!(
        refuse_body(
            &bodied.policy,
            &bodied.flows,
            place,
            &mut audit,
            &BodyRead::Unusable
        ),
        None
    );
    assert!(audit.flow.is_none() && audit.reasons.is_empty());
}

mod third;
