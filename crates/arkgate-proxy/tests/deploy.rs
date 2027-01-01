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
    for file in ["compose/prod/arkgate.kdl", "compose/managed/arkgate.kdl"] {
        let config = Config::load(&deploy(file)).unwrap_or_else(|error| panic!("{file}: {error}"));
        assert!(!config.listeners.is_empty(), "{file}");
    }
}

/// The two proxies of the dev profile count together, so each file names
/// the store, the key and the number of proxies. The key is a file of a
/// volume, which the service `accounts` makes: here a file of this test
/// stands in its place, and the loader checks it as it checks the real one.
#[test]
fn the_two_process_files_of_the_dev_profile_load_and_differ_in_their_addresses() {
    use std::os::unix::fs::PermissionsExt;
    const KEY: &str = "behavior-key \"/fleet/behavior.key\"";
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("behavior.key");
    std::fs::write(&key, [7u8; 48]).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let load = |file: &str| {
        let text = std::fs::read_to_string(deploy(file)).unwrap();
        assert_eq!(text.matches(KEY).count(), 1, "{file}");
        // Without the key of the volume the file does not load: the loader
        // looks at the file that the setting names.
        let path = dir.path().join("arkgate.kdl");
        std::fs::write(&path, &text).unwrap();
        let error = Config::load(&path).unwrap_err().to_string();
        assert_eq!(error, "the behavior-key file cannot be read", "{file}");
        let named = format!("behavior-key {:?}", key.to_str().unwrap());
        std::fs::write(&path, text.replace(KEY, &named)).unwrap();
        Config::load(&path).unwrap_or_else(|error| panic!("{file}: {error}"))
    };
    let first = load("compose/dev/arkgate.kdl");
    let second = load("compose/dev/arkgate-b.kdl");
    for config in [&first, &second] {
        assert_eq!(config.store, Some("172.28.191.4:6379".parse().unwrap()));
        assert_eq!(config.replicas, Some(2));
        assert_eq!(config.behavior_key.as_deref(), Some(key.as_path()));
        assert_eq!(config.listeners.len(), 3);
    }
    // One policy and one store for both, and no address in common.
    assert_ne!(first.metrics, second.metrics);
    for (one, other) in first.listeners.iter().zip(&second.listeners) {
        assert_ne!(one.bind, other.bind);
        assert_eq!(one.bind.port(), other.bind.port());
        assert_eq!(one.mode, other.mode);
    }
    // Apart from the addresses the second file is the first one.
    let lines = |file: &str| -> Vec<String> {
        std::fs::read_to_string(deploy(file))
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("//"))
            .map(|line| {
                line.replace("172.28.190.4", "172.28.190.2")
                    .replace("172.28.194.4", "172.28.194.2")
            })
            .collect()
    };
    assert_eq!(
        lines("compose/dev/arkgate.kdl"),
        lines("compose/dev/arkgate-b.kdl")
    );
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

/// With `keys.flowSecretName` and `keys.behaviorSecretName` the chart adds
/// one line for each key, and its init container leaves each key as a file
/// of the user of the proxy with the mode 400.
#[test]
fn the_keys_of_the_helm_chart_load_as_the_init_container_leaves_them() {
    use std::os::unix::fs::PermissionsExt;
    let template =
        std::fs::read_to_string(deploy("helm/arkgate/templates/configmap.yaml")).unwrap();
    assert!(template.contains(r#"{{ . }}-key "/keys/{{ . }}.key""#));
    let dir = tempfile::tempdir().unwrap();
    let mut rendered = String::from(
        "policy \"/policy/policy.kdl\"\nstate \"/state\"\nmetrics \"127.0.0.1:9090\"\n\
         store \"10.96.0.20:6379\"\nreplicas 2\n\
         listener bind=\"0.0.0.0:8443\" mode=\"waf\" fixed=\"app\" cert=\"/tls/tls.crt\" key=\"/tls/tls.key\" ca=\"/tls/ca.crt\"\n\
         upstream name=\"app\" address=\"192.0.2.10:8080\" honeypot=#false\n",
    );
    for name in ["flow", "behavior"] {
        let key = dir.path().join(format!("{name}.key"));
        std::fs::write(&key, [9u8; 48]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        // The line of the template, with the directory of this test for `/keys`.
        rendered += &format!("{name}-key {:?}\n", key.to_str().unwrap());
    }
    let path = dir.path().join("arkgate.kdl");
    std::fs::write(&path, &rendered).unwrap();
    let config = Config::load(&path).unwrap();
    assert_eq!(config.flow_key, Some(dir.path().join("flow.key")));
    assert_eq!(config.behavior_key, Some(dir.path().join("behavior.key")));
    // What a secret volume gives is no key: a file that the group reads.
    let key = dir.path().join("behavior.key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o440)).unwrap();
    let error = Config::load(&path).unwrap_err().to_string();
    assert_eq!(
        error,
        "the behavior-key file must be readable by its owner only, mode 600"
    );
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
