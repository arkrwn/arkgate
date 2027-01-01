use arkgate_engine::{
    Action, Mode, ReasonCode,
    ir::{KeyPart, LimitScope, RateLimit, StoreErrorPolicy},
};
use arkgate_proxy::{limits::Governor, metrics::Metrics, sync};
use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

struct Store(Child);
impl Drop for Store {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn wait(f: impl Fn() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(8));
        thread::sleep(Duration::from_millis(20));
    }
}
#[test]
fn two_replicas_share_denials_and_continue_when_store_stops() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let store = Store(
        Command::new("redis-server")
            .args([
                "--bind",
                "127.0.0.1",
                "--port",
                &addr.port().to_string(),
                "--save",
                "",
                "--appendonly",
                "no",
            ])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let a = Arc::new(Governor::new(2));
    let b = Arc::new(Governor::new(2));
    for g in [&a, &b] {
        sync::start(addr, g, Metrics::new().unwrap()).unwrap();
        wait(|| g.health.online.load(Ordering::Relaxed));
    }
    let rule = RateLimit {
        id: "api".into(),
        mode: Mode::Enforce,
        when: None,
        key: vec![KeyPart::ClientIp],
        limit: 1,
        per_ms: 30000,
        burst: 0,
        scope: LimitScope::Global,
        on_store_error: StoreErrorPolicy::Local,
        action: Action::Block { status: 429 },
        reason: ReasonCode::new("LIMIT").unwrap(),
    };
    assert_eq!(a.check(&rule, [1; 32]), None);
    wait(|| b.remote.load().contains_key(&[1; 32]));
    assert!(b.check(&rule, [1; 32]).is_some());
    drop(store);
    wait(|| !b.health.online.load(Ordering::Relaxed));
    assert_eq!(b.check(&rule, [2; 32]), None);
    assert!(b.check(&rule, [2; 32]).unwrap() > 30);
}
