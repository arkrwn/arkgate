//! The process files that ship under `deploy/` must load with the real loader.
use arkgate_proxy::config::Config;
use std::path::Path;

fn deploy(file: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy")
        .join(file)
}

#[test]
fn compose_process_files_load() {
    for file in ["compose/dev/arkgate.kdl", "compose/prod/arkgate.kdl"] {
        let config = Config::load(&deploy(file)).unwrap_or_else(|error| panic!("{file}: {error}"));
        assert!(!config.listeners.is_empty(), "{file}");
    }
}

#[test]
fn the_process_file_of_the_helm_chart_loads() {
    // The same lines that `templates/configmap.yaml` renders for the test values.
    let rendered = r#"policy "/policy/policy.kdl"
state "/state"
metrics "127.0.0.1:9090"
store "10.96.0.20:6379"
replicas 2
listener bind="0.0.0.0:8443" mode="waf" fixed="app" cert="/tls/tls.crt" key="/tls/tls.key" ca="/tls/ca.crt"
upstream name="app" address="192.0.2.10:8080" honeypot=#false
"#;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arkgate.kdl");
    std::fs::write(&path, rendered).unwrap();
    let config = Config::load(&path).unwrap();
    assert_eq!(config.replicas, Some(2));
    // Without the client authority a listener on every address is refused.
    std::fs::write(&path, rendered.replace(r#" ca="/tls/ca.crt""#, "")).unwrap();
    assert!(Config::load(&path).is_err());
}

#[test]
fn http2_helm_values_are_opt_in_and_renderable() {
    let values = std::fs::read_to_string(deploy("helm/arkgate/values.yaml")).unwrap();
    assert!(values.contains("http2: false"));
    let template =
        std::fs::read_to_string(deploy("helm/arkgate/templates/configmap.yaml")).unwrap();
    assert!(template.contains(".Values.listener.http2"));
    for name in [
        "http2MaxStreams",
        "http2MaxResets",
        "http2MaxHeaderBytes",
        "http2IdleTimeout",
    ] {
        assert!(template.contains(&format!("(int .Values.listener.{name})")));
    }

    let settings = "http2=#true http2-max-streams=7 http2-max-resets=8 http2-max-header-bytes=2048 http2-idle-timeout=9";
    let rendered = format!(
        "policy \"/policy/policy.kdl\"\nstate \"/state\"\nmetrics \"127.0.0.1:9090\"\n\
         listener bind=\"127.0.0.1:8443\" mode=\"waf\" fixed=\"app\" cert=\"/tls/tls.crt\" key=\"/tls/tls.key\" {settings}\n\
         upstream name=\"app\" address=\"192.0.2.10:8080\"\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arkgate.kdl");
    std::fs::write(&path, &rendered).unwrap();
    let config = Config::load(&path).unwrap();
    let listener = &config.listeners[0];
    assert!(listener.http2);
    assert_eq!(listener.http2_max_streams(), 7);
    assert_eq!(listener.http2_max_resets(), 8);
    assert_eq!(listener.http2_max_header_bytes(), 2048);
    assert_eq!(listener.http2_idle_timeout(), 9);

    std::fs::write(&path, rendered.replace(settings, "")).unwrap();
    let config = Config::load(&path).unwrap();
    assert!(!config.listeners[0].http2);
    assert_eq!(config.listeners[0].http2_max_streams(), 100);
    assert_eq!(config.listeners[0].http2_max_resets(), 20);
    assert_eq!(config.listeners[0].http2_max_header_bytes(), 65536);
    assert_eq!(config.listeners[0].http2_idle_timeout(), 60);
}

#[test]
fn worker_threads_are_configurable_and_positive() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arkgate.kdl");
    let base = "policy \"policy.kdl\"\nstate \"state\"\nmetrics \"127.0.0.1:9090\"\n\
                listener bind=\"127.0.0.1:8080\" mode=\"waf\" fixed=\"app\"\n\
                upstream name=\"app\" address=\"192.0.2.10:8080\"\n";
    std::fs::write(&path, base).unwrap();
    assert_eq!(Config::load(&path).unwrap().threads, None);
    std::fs::write(&path, format!("{base}threads 6\n")).unwrap();
    assert_eq!(Config::load(&path).unwrap().threads, Some(6));
    std::fs::write(&path, format!("{base}threads 0\n")).unwrap();
    assert!(Config::load(&path).is_err());
    std::fs::write(&path, format!("{base}threads 2\nthreads 3\n")).unwrap();
    assert!(Config::load(&path).is_err());
}
