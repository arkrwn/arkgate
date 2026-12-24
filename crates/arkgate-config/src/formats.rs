//! Reading and writing the model in each supported format.

use crate::SCHEMA_VERSION;
use crate::error::ConfigError;
use crate::model::Policy;

/// A configuration serialization format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Kdl,
    Json,
    Toml,
}

impl Format {
    /// Picks a format from a file extension without the dot, case-insensitive.
    pub fn from_extension(extension: &str) -> Result<Self, ConfigError> {
        match extension.to_ascii_lowercase().as_str() {
            "kdl" => Ok(Self::Kdl),
            "json" => Ok(Self::Json),
            "toml" => Ok(Self::Toml),
            _ => Err(ConfigError::UnsupportedFormat(extension.to_string())),
        }
    }
}

/// Parses a policy. Errors carry a line and column when the format provides one.
pub fn parse(format: Format, input: &str) -> Result<Policy, ConfigError> {
    let policy = match format {
        Format::Kdl => crate::kdl::from_str(input)?,
        Format::Json => serde_json::from_str::<Policy>(input).map_err(|error| {
            // serde_json reports line 0 for errors that have no position.
            let known = error.line() > 0;
            ConfigError::Invalid {
                message: error.to_string(),
                line: known.then(|| to_u32(error.line())),
                column: known.then(|| to_u32(error.column().max(1))),
            }
        })?,
        Format::Toml => toml::from_str::<Policy>(input).map_err(|error| {
            let position = error.span().map(|span| line_and_column(input, span.start));
            ConfigError::Invalid {
                message: error.message().to_string(),
                line: position.map(|(line, _)| line),
                column: position.map(|(_, column)| column),
            }
        })?,
    };
    if policy.schema_version != SCHEMA_VERSION {
        return Err(ConfigError::Invalid {
            message: format!(
                "unsupported schema-version {}, this build reads schema-version {SCHEMA_VERSION}",
                policy.schema_version
            ),
            line: None,
            column: None,
        });
    }
    Ok(policy)
}

/// Serializes a policy. The output of each format parses back to an equal policy.
pub fn serialize(format: Format, policy: &Policy) -> Result<String, ConfigError> {
    let invalid = |message: String| ConfigError::Invalid {
        message,
        line: None,
        column: None,
    };
    match format {
        Format::Kdl => crate::kdl::to_string(policy),
        Format::Json => {
            let mut text =
                serde_json::to_string_pretty(policy).map_err(|error| invalid(error.to_string()))?;
            text.push('\n');
            Ok(text)
        }
        Format::Toml => toml::to_string_pretty(policy).map_err(|error| invalid(error.to_string())),
    }
}

/// Converts a byte offset into a 1-based line and column, counting columns in characters.
fn line_and_column(input: &str, offset: usize) -> (u32, u32) {
    let offset = offset.min(input.len());
    let before = &input.as_bytes()[..offset];
    let line = before.iter().filter(|byte| **byte == b'\n').count() + 1;
    let line_start = before
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |position| position + 1);
    let column = String::from_utf8_lossy(&before[line_start..])
        .chars()
        .count()
        + 1;
    (to_u32(line), to_u32(column))
}

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::*;

    fn action(kind: ActionKind, status: Option<u16>, reason: &str) -> Action {
        Action {
            kind,
            status,
            body: None,
            to: None,
            strip_credentials: None,
            reason: reason.into(),
        }
    }

    /// A policy that uses every type in the model.
    pub(crate) fn full_policy() -> Policy {
        Policy {
            schema_version: SCHEMA_VERSION,
            cidr_lists: vec![],
            trust: vec![
                Ingress {
                    id: "edge".into(),
                    peer_cidrs: PeerCidrs::Inline(vec![
                        "192.0.2.0/24".into(),
                        "2001:db8::/32".into(),
                    ]),
                    mtls_required: true,
                    client_ip: ClientIpSource::Header("CF-Connecting-IP".into()),
                },
                Ingress {
                    id: "internal-lb".into(),
                    peer_cidrs: PeerCidrs::Inline(vec!["198.51.100.0/24".into()]),
                    mtls_required: false,
                    client_ip: ClientIpSource::ForwardedFor { trusted_hops: 1 },
                },
            ],
            routes: vec![Route {
                id: "auth-login".into(),
                matcher: RouteMatch {
                    host: Some("api.example.com".into()),
                    methods: vec!["POST".into()],
                    path: Some("/v1/auth/login".into()),
                    path_prefix: None,
                },
                upstream: "krakend".into(),
                on_engine_error: FailPolicy::FailClosed,
                body: Some(Body {
                    content_type: "application/json".into(),
                    max_bytes: 8192,
                    max_keys: None,
                    max_depth: Some(8),
                    max_inspect_time: "5ms".into(),
                    on_oversize: BodyFailure::Block { status: 413 },
                    on_unparseable: BodyFailure::Pass,
                    schema: Some("schemas/login.json".into()),
                }),
                rules: vec![Rule {
                    id: "login-shape".into(),
                    mode: Mode::Shadow,
                    when: Condition::All(vec![
                        Condition::Json {
                            pointer: "/username".into(),
                            matcher: JsonMatch::Absent,
                        },
                        Condition::Json {
                            pointer: "/size".into(),
                            matcher: JsonMatch::Gt(100.0),
                        },
                        Condition::Json {
                            pointer: "/kind".into(),
                            matcher: JsonMatch::In(vec![
                                Scalar::String("match".into()),
                                Scalar::Number(2.0),
                                Scalar::Bool(true),
                            ]),
                        },
                        Condition::JsonKeyAnywhere(vec!["script".into()]),
                    ]),
                    action: action(ActionKind::Block, Some(422), "LOGIN_SHAPE"),
                }],
                rate_limits: vec![RateLimit {
                    id: "login-per-ip".into(),
                    mode: Mode::Enforce,
                    key: vec![
                        KeyPart::ClientIp,
                        KeyPart::ClientPrefix { v4: 24, v6: 64 },
                        KeyPart::Host,
                        KeyPart::Method,
                        KeyPart::Header("x-tenant".into()),
                        KeyPart::Json {
                            pointer: "/username".into(),
                            lowercase: true,
                            hash: true,
                        },
                    ],
                    limit: 10,
                    per: "1m".into(),
                    burst: 5,
                    scope: LimitScope::Global,
                    on_store_error: StoreErrorPolicy::Local,
                    action: action(ActionKind::Block, Some(429), "RL_LOGIN_IP"),
                }],
                cors: None,
                crs: None,
                crs_off: false,
                rewrite: Some(Rewrite {
                    request_headers: vec![
                        HeaderEdit {
                            name: "X-Forwarded-User".into(),
                            set: Some("gateway".into()),
                            remove: false,
                        },
                        HeaderEdit {
                            name: "X-Client-Secret".into(),
                            set: None,
                            remove: true,
                        },
                    ],
                    host: Some("api.internal".into()),

                    ..Rewrite::default()
                }),
                transform_response: Some(TransformResponse {
                    max_bytes: Some(262144),
                    json: TransformJson {
                        operations: vec![
                            TransformOp::Remove {
                                pointer: "/data/internal_id".into(),
                            },
                            TransformOp::Rename {
                                pointer: "/data/user_name".into(),
                                to: "name".into(),
                            },
                            TransformOp::Keep {
                                pointers: vec![
                                    "/data/items/*/id".into(),
                                    "/data/items/*/name".into(),
                                ],
                            },
                        ],
                    },
                }),
                cache_response: Some(CacheResponse {
                    ttl: 60,
                    max_bytes: Some(4096),
                    content_types: vec!["application/json".into(), "text/plain".into()],
                    vary: vec!["accept-language".into()],
                }),
                aggregate_response: None,
                ws_message: None,
                behavior: Some(RouteBehavior {
                    role: BehaviorRole::Login,
                    account: Some(BehaviorAccount {
                        json: "/username".into(),
                        lowercase: true,
                    }),
                    failure_status: vec![401, 403],
                }),
            }],
            behavior: Some(Behavior {
                mode: Some(Mode::Shadow),
                on_store_error: BehaviorStoreError::LocalFull,
                on_error: BehaviorError::Route,
                signals: vec![
                    BehaviorSignal {
                        id: BehaviorSignalId::CredentialStuffing,
                        window: Some("10m".into()),
                        min_samples: Some(10),
                        distinct: Some(5),
                        weight: 80,
                    },
                    BehaviorSignal {
                        id: BehaviorSignalId::Enumeration,
                        window: None,
                        min_samples: None,
                        distinct: None,
                        weight: 50,
                    },
                ],
                scores: vec![
                    BehaviorScore {
                        id: BehaviorScoreId::Auth,
                        half_life: Some("10m".into()),
                        stages: vec![BehaviorStage {
                            enter: 150,
                            leave: 50,
                            action: BehaviorAction {
                                kind: BehaviorActionKind::Detect,
                                reason: "BHV_AUTH_SEEN".into(),
                            },
                        }],
                    },
                    BehaviorScore {
                        id: BehaviorScoreId::Bot,
                        half_life: None,
                        stages: vec![],
                    },
                ],
            }),
            rules: vec![Rule {
                id: "admin-geo-ua".into(),
                mode: Mode::Enforce,
                when: Condition::All(vec![
                    Condition::Path(StrMatch::Prefix("/admin".into())),
                    Condition::Any(vec![
                        Condition::Not(Box::new(Condition::Country(vec![
                            "ID".into(),
                            "SG".into(),
                        ]))),
                        Condition::Asn(vec![64496, 64511]),
                        Condition::Ip(vec!["203.0.113.0/24".into()]),
                        Condition::Host(StrMatch::Suffix(".example.com".into())),
                        Condition::Method(vec!["TRACE".into()]),
                        Condition::Header {
                            name: "User-Agent".into(),
                            matcher: ValueMatch::Regex(r"(?i)\b(sqlmap|nikto)\b".into()),
                        },
                        Condition::Header {
                            name: "User-Agent".into(),
                            matcher: ValueMatch::Absent,
                        },
                        Condition::Query {
                            name: "debug".into(),
                            matcher: ValueMatch::Present,
                        },
                    ]),
                ]),
                action: Action {
                    kind: ActionKind::Divert,
                    status: None,
                    body: None,
                    to: Some("honeypot".into()),
                    strip_credentials: Some(true),
                    reason: "ADMIN_GEO_UA".into(),
                },
            }],
            exceptions: vec![Exception {
                id: "vendor-pentest".into(),
                rule: "admin-geo-ua".into(),
                when: Condition::Ip(vec!["203.0.113.0/28".into()]),
                expires: "2027-01-31".into(),
                owner: "infosec".into(),
            }],
            tests: vec![TestCase {
                name: "login passes".into(),
                request: TestRequest {
                    method: "POST".into(),
                    host: Some("api.example.com".into()),
                    path: "/v1/auth/login?x=1".into(),
                    ip: Some("198.51.100.7".into()),
                    country: Some("ID".into()),
                    asn: Some(64500),
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: Some(r#"{"username":"a"}"#.into()),
                },
                expect: Expect {
                    action: ExpectAction::Allow,
                    reason: None,
                },
            }],
            crs: None,
            crs_default: None,
        }
    }

    #[test]
    fn extension_maps_to_format() {
        assert_eq!(Format::from_extension("kdl"), Ok(Format::Kdl));
        assert_eq!(Format::from_extension("JSON"), Ok(Format::Json));
        assert_eq!(Format::from_extension("Toml"), Ok(Format::Toml));
        for other in ["", "yaml", "yml", ".json", "json5"] {
            assert_eq!(
                Format::from_extension(other),
                Err(ConfigError::UnsupportedFormat(other.to_string()))
            );
        }
    }

    #[test]
    fn json_round_trip() {
        let policy = full_policy();
        let text = serialize(Format::Json, &policy).unwrap();
        assert_eq!(parse(Format::Json, &text), Ok(policy));
    }

    #[test]
    fn toml_round_trip() {
        let policy = full_policy();
        let text = serialize(Format::Toml, &policy).unwrap();
        assert_eq!(parse(Format::Toml, &text), Ok(policy));
    }

    #[test]
    fn json_error_has_line_and_column() {
        let input = "{\n  \"schema-version\": 1,\n  \"surprise\": true\n}";
        match parse(Format::Json, input) {
            Err(ConfigError::Invalid {
                message,
                line,
                column,
            }) => {
                assert!(message.contains("surprise"), "{message}");
                assert_eq!(line, Some(3));
                assert!(column.is_some_and(|column| column >= 1));
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn toml_error_has_line_and_column() {
        let input = "schema-version = 1\n\n[[routes]]\nid = 7\n";
        match parse(Format::Toml, input) {
            Err(ConfigError::Invalid { line, column, .. }) => {
                assert_eq!(line, Some(4));
                assert_eq!(column, Some(6));
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn toml_syntax_error_is_reported() {
        assert!(matches!(
            parse(Format::Toml, "schema-version = \n"),
            Err(ConfigError::Invalid { line: Some(1), .. })
        ));
    }

    #[test]
    fn wrong_schema_version_is_rejected() {
        for (format, input) in [
            (Format::Json, r#"{"schema-version": 2}"#),
            (Format::Toml, "schema-version = 0\n"),
        ] {
            match parse(format, input) {
                Err(ConfigError::Invalid { message, .. }) => {
                    assert!(message.contains("schema-version"), "{message}")
                }
                other => panic!("unexpected result: {other:?}"),
            }
        }
    }

    #[test]
    fn kdl_is_delegated() {
        // Until the KDL task lands, the delegate reports that it is not implemented.
        // After it lands, an empty document is missing its schema version.
        assert!(parse(Format::Kdl, "").is_err());
    }

    #[test]
    fn line_and_column_counts_characters() {
        assert_eq!(line_and_column("abc", 0), (1, 1));
        assert_eq!(line_and_column("a\nbc", 3), (2, 2));
        assert_eq!(line_and_column("\u{e9}x", 2), (1, 2));
        assert_eq!(line_and_column("a", 99), (1, 2));
    }
}
