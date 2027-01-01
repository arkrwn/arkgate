//! What the Settings area of the web UI shows.
//!
//! Three read-only answers: the inventory of every setting of the process
//! files and of the policy outside routes, what the admin server knows about
//! each proxy, and one document for support. Nothing here changes a setting.
//! The one setting that changes at run time is in `api.rs`.
//! No answer holds the content of a secret, and the export holds no path of
//! a key or a secret either.

use super::{Answer, Api, Caller, Reply, failed};
use crate::{accounts::Permission, config::Config, fleet::Replica, now};
use serde_json::{Map, Value, json};
use std::{net::IpAddr, path::Path};

/// How a setting changes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    /// From the Settings page, at run time, with a password.
    Page,
    /// By a change of the policy: proposal and approval.
    Policy,
    /// In the process file on the host, with a restart.
    File,
}

impl How {
    fn word(self) -> &'static str {
        match self {
            Self::Page => "page",
            Self::Policy => "policy",
            Self::File => "file",
        }
    }
}

/// One setting as the inventory describes it.
struct Spec {
    section: &'static str,
    name: &'static str,
    what: &'static str,
    default: &'static str,
    how: How,
    /// The line to put in the file, or where to change it.
    line: &'static str,
    /// Why a page must not change it. Empty when it can or when the file
    /// simply is not the admin server's to write.
    why: &'static str,
}

const fn spec(
    section: &'static str,
    name: &'static str,
    what: &'static str,
    default: &'static str,
    how: How,
    line: &'static str,
    why: &'static str,
) -> Spec {
    Spec {
        section,
        name,
        what,
        default,
        how,
        line,
        why,
    }
}

const REACH: &str = "It decides what the process reaches. A page that could change it would be a way to take over the host.";
const WHO: &str = "It decides who reaches the process. A wrong value could lock every admin out with no way back from the page.";
const KEY: &str = "It names a key, a certificate or a secret on the host. A page that could change the path would let a session read or replace a file.";
const STATE: &str = "It decides where the process keeps its state and its signing key.";
const OTHER_HOST: &str = "The process file of a proxy is read at start on the host of that proxy. The admin server does not read or write it.";

/// The process file of the admin server.
const ADMIN: &[Spec] = &[
    spec(
        "Storage",
        "state",
        "Directory with the accounts, the versions, the signing key and the audit log.",
        "none, required",
        How::File,
        "state \"admin\"",
        STATE,
    ),
    spec(
        "Storage",
        "store",
        "Directory of the signed snapshots that the proxies read.",
        "none, required",
        How::File,
        "store \"store\"",
        STATE,
    ),
    spec(
        "Storage",
        "files",
        "Directory of the files that a policy refers to, such as a CRS report.",
        "none, required",
        How::File,
        "files \"policy\"",
        STATE,
    ),
    spec(
        "Storage",
        "initial",
        "Policy that is published as version 1 when the store is empty.",
        "none",
        How::File,
        "initial \"policy/policy.kdl\"",
        STATE,
    ),
    spec(
        "Storage",
        "public-key",
        "Where a copy of the public signing key is put, for proxies that cannot read the state directory.",
        "none",
        How::File,
        "public-key \"trust/signing.pub\"",
        KEY,
    ),
    spec(
        "Storage",
        "snapshot-token",
        "File with the token that proxies on other hosts fetch snapshots with.",
        "none, proxies on other hosts cannot fetch",
        How::File,
        "snapshot-token \"token\"",
        KEY,
    ),
    spec(
        "Access",
        "bind",
        "The address of the web UI and the API. A loopback or a private address.",
        "none, required",
        How::File,
        "bind \"127.0.0.1:443\"",
        WHO,
    ),
    spec(
        "Access",
        "any-address",
        "Allows 0.0.0.0 or [::] as the address, for a container whose port is published on a private address.",
        "false",
        How::File,
        "any-address #true",
        WHO,
    ),
    spec(
        "Access",
        "name",
        "Extra names or addresses in the self-signed certificate. One line for each.",
        "none",
        How::File,
        "name \"waf.example.com\"",
        WHO,
    ),
    spec(
        "Access",
        "tls",
        "Certificate chain of your own, in PEM form. Without it the certificate is self-signed and kept in the state directory.",
        "self-signed",
        How::File,
        "tls cert=\"tls.crt\" key=\"tls.key\"",
        KEY,
    ),
    spec(
        "Access",
        "tls-key",
        "Private key of that certificate.",
        "none",
        How::File,
        "tls cert=\"tls.crt\" key=\"tls.key\"",
        KEY,
    ),
    spec(
        "Access",
        "tls-hsts",
        "Also sends Strict-Transport-Security for a year, so that browsers use HTTPS only for this host name on every port.",
        "false",
        How::File,
        "tls cert=\"tls.crt\" key=\"tls.key\" hsts=#true",
        WHO,
    ),
    spec(
        "Sign-in",
        "oidc-issuer",
        "The issuer of the OpenID Connect provider.",
        "none, sign-in with OpenID Connect is off",
        How::File,
        "oidc issuer=\"https://id.example.com\" ...",
        WHO,
    ),
    spec(
        "Sign-in",
        "oidc-client-id",
        "The client that this admin server is registered as at the provider.",
        "none",
        How::File,
        "oidc client-id=\"arkgate\" ...",
        WHO,
    ),
    spec(
        "Sign-in",
        "oidc-redirect",
        "The exact HTTPS callback that is registered at the provider.",
        "none",
        How::File,
        "oidc redirect=\"https://admin.example.com/oidc/callback\" ...",
        WHO,
    ),
    spec(
        "Sign-in",
        "oidc-claim",
        "The claim of the ID token that holds the groups of a person.",
        "none",
        How::File,
        "oidc claim=\"groups\" ...",
        WHO,
    ),
    spec(
        "Sign-in",
        "oidc-scope",
        "The scopes that are asked for. A space-separated list with openid.",
        "openid",
        How::File,
        "oidc scope=\"openid email groups\" ...",
        WHO,
    ),
    spec(
        "Sign-in",
        "oidc-secret",
        "File with the client secret of the provider. Its content is never shown.",
        "none",
        How::File,
        "oidc secret=\"private/client-secret\" ...",
        KEY,
    ),
    spec(
        "Sign-in",
        "oidc-ca",
        "File with the authorities that the provider endpoints are verified against.",
        "none",
        How::File,
        "oidc ca=\"trust/provider.pem\" ...",
        KEY,
    ),
    spec(
        "Sign-in",
        "oidc-roles",
        "The values of the claim that give the roles viewer, editor and approver.",
        "the role names",
        How::File,
        "oidc viewer=\"waf-viewers\" editor=\"waf-editors\" approver=\"waf-approvers\" ...",
        WHO,
    ),
    spec(
        "Sign-in",
        "oidc-group",
        "A value of the claim that puts a person into a group of your own making. At most 64.",
        "none",
        How::File,
        "oidc-group claim=\"sec-oncall\" group=\"oncall\"",
        WHO,
    ),
    spec(
        "Analytics",
        "history-days",
        "Days that requests stay in the history, 1 to 366. Fewer days remove the older requests for good.",
        "31",
        How::Page,
        "history-days 31",
        "",
    ),
    spec(
        "Analytics",
        "clickhouse-url",
        "Address of the ClickHouse server that also receives the stored requests.",
        "none, ClickHouse is off",
        How::File,
        "clickhouse url=\"https://clickhouse.internal:8443/\" ...",
        REACH,
    ),
    spec(
        "Analytics",
        "clickhouse-user",
        "The user that the admin server writes and reads as.",
        "none",
        How::File,
        "clickhouse user=\"arkgate\" ...",
        REACH,
    ),
    spec(
        "Analytics",
        "clickhouse-password-file",
        "File with the password of that user. Its content is never shown.",
        "none",
        How::File,
        "clickhouse password-file=\"clickhouse.pass\" ...",
        KEY,
    ),
    spec(
        "Analytics",
        "clickhouse-ca",
        "File with the authority that signed the certificate of the server.",
        "none",
        How::File,
        "clickhouse ca=\"clickhouse-ca.pem\" ...",
        KEY,
    ),
    spec(
        "Webhooks and upstreams",
        "webhook-private",
        "Lets webhooks go to private addresses, for a receiver in the same network. Not to loopback.",
        "false",
        How::File,
        "webhook-private #true",
        REACH,
    ),
    spec(
        "Webhooks and upstreams",
        "webhook-network",
        "A network whose addresses are receivers of webhooks, with an optional port. At most 64 lines. The only way to a receiver on loopback.",
        "none",
        How::File,
        "webhook-network \"127.0.0.1/32\" port=8443",
        REACH,
    ),
    spec(
        "Webhooks and upstreams",
        "webhook-ca",
        "File with extra certificate authorities for the receivers of webhooks.",
        "none, the system roots hold",
        How::File,
        "webhook-ca \"trust/hooks.pem\"",
        KEY,
    ),
    spec(
        "Webhooks and upstreams",
        "syslog",
        "A syslog server that gets events and, when the Integrations page says so, the audit log. At most 4 lines. The web UI only names it. TLS is the default and the certificate is always checked.",
        "none",
        How::File,
        "syslog name=\"siem\" address=\"siem.example:6514\" transport=\"tls\" form=\"json\"",
        REACH,
    ),
    spec(
        "Webhooks and upstreams",
        "upstream-network",
        "A network that an upstream in a proposal may be in. At most 64 lines. Without one, no proposal can carry upstreams.",
        "none",
        How::File,
        "upstream-network \"10.0.0.0/8\"",
        REACH,
    ),
    spec(
        "Proxies of the fleet",
        "proxy",
        "A proxy whose status the dashboard shows, by its metrics address or by a name and port to look up.",
        "none",
        How::File,
        "proxy name=\"proxy-a\" metrics=\"127.0.0.1:9090\"",
        REACH,
    ),
    spec(
        "Proxies of the fleet",
        "proxy-place",
        "Where a proxy stands on the earth, for the live map of the Traffic map page. The name is a proxy of the file, the latitude and longitude are degrees in quotes, and the label is at most 48 characters. A proxy without a place is drawn at a hub at the edge of the map.",
        "none, a hub at the edge",
        How::File,
        "proxy-place name=\"proxy-a\" latitude=\"1.29\" longitude=\"103.85\" label=\"Singapore\"",
        REACH,
    ),
];

/// The process file of a proxy. The admin server does not read it.
const PROXY: &[Spec] = &[
    spec(
        "Policy source",
        "policy",
        "The policy file, when files are the source of truth.",
        "none",
        How::File,
        "policy \"policy.kdl\"",
        OTHER_HOST,
    ),
    spec(
        "Policy source",
        "managed",
        "Where the signed snapshots of an admin server are found: a directory on the same host, or an address with a certificate authority and a token file.",
        "none",
        How::File,
        "managed store=\"store\" key=\"admin/signing.pub\"",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "listener bind",
        "The address of one listener.",
        "none, at least one listener",
        How::File,
        "listener bind=\"0.0.0.0:8080\" mode=\"waf\" fixed=\"app\"",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "listener mode",
        "waf inspects and sends every request to one upstream, waf+gateway lets the route choose, gateway only routes.",
        "none, required",
        How::File,
        "listener bind=\"0.0.0.0:8080\" mode=\"waf+gateway\"",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "listener cert, key, ca",
        "Certificate, key and client authority of a TLS listener.",
        "none, plain HTTP",
        How::File,
        "listener ... cert=\"/tls/tls.crt\" key=\"/tls/tls.key\" ca=\"/tls/ca.crt\"",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "http2",
        "Offers experimental HTTP/2 to clients over TLS.",
        "false",
        How::File,
        "listener ... http2=#true",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "http2-max-streams",
        "Concurrent streams that a client may start, 1 to 1000.",
        "100",
        How::File,
        "listener ... http2-max-streams=100",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "http2-max-resets",
        "Remotely reset streams that wait in the accept queue of one connection, 1 to 1000.",
        "20",
        How::File,
        "listener ... http2-max-resets=20",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "http2-max-header-bytes",
        "Decoded header list size, 1024 to 1048576.",
        "65536",
        How::File,
        "listener ... http2-max-header-bytes=65536",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "http2-idle-timeout",
        "Seconds with no active stream before the connection closes, 1 to 3600.",
        "60",
        How::File,
        "listener ... http2-idle-timeout=60",
        OTHER_HOST,
    ),
    spec(
        "Listeners",
        "alt-svc",
        "The Alt-Svc header that the listener sends, for a front that serves HTTP/3 on the same host. The header of an upstream is always removed.",
        "none",
        How::File,
        "listener ... alt-svc=\"h3=\\\":443\\\"; ma=3600\"",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "head-timeout",
        "Seconds until a whole request head must be complete, 1 to 60.",
        "10",
        How::File,
        "listener ... head-timeout=10",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "max-connections",
        "Most connections served at the same time on one listener. Zero is no limit.",
        "0",
        How::File,
        "listener ... max-connections=1024",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "cache-memory",
        "Mebibytes for all entries of the response cache together, 1 to 4096.",
        "none, the cache needs it",
        How::File,
        "cache-memory 64",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "aggregate-memory",
        "Mebibytes held for aggregate answers at one time, 1 to 4096.",
        "64",
        How::File,
        "aggregate-memory 64",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "behavior-cells",
        "Cells of the table of clients of the behavior analysis, 1024 to 1048576.",
        "65536",
        How::File,
        "behavior-cells 65536",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "flow-journeys",
        "Journeys that the table of sequence flows holds, 1024 to 1048576.",
        "65536",
        How::File,
        "flow-journeys 65536",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "threads",
        "Worker threads of each listener.",
        "one for each available CPU",
        How::File,
        "threads 4",
        OTHER_HOST,
    ),
    spec(
        "Limits",
        "store, replicas",
        "A private Redis-compatible store for global rate limits and the last known number of replicas.",
        "none, one replica",
        How::File,
        "store \"127.0.0.1:6379\"",
        OTHER_HOST,
    ),
    spec(
        "Logging",
        "log_details",
        "Includes request details in the audit log.",
        "true",
        How::File,
        "log_details #true",
        OTHER_HOST,
    ),
    spec(
        "Logging",
        "log_headers",
        "Names of request headers that the audit log also records. At most 8, never a secret.",
        "none",
        How::File,
        "log_headers \"x-app\"",
        OTHER_HOST,
    ),
    spec(
        "Network",
        "metrics",
        "The metrics listener of the proxy, without authentication. A loopback or a private address.",
        "none, required",
        How::File,
        "metrics \"127.0.0.1:9090\"",
        OTHER_HOST,
    ),
    spec(
        "Network",
        "any_metrics_address",
        "Accepts an unspecified metrics address, for a pod.",
        "false",
        How::File,
        "any_metrics_address #true",
        OTHER_HOST,
    ),
    spec(
        "Upstreams",
        "upstream",
        "A named place that requests go to, with an optional TLS block. Upstreams can also come with a snapshot.",
        "none",
        How::File,
        "upstream name=\"app\" address=\"127.0.0.1:3000\"",
        OTHER_HOST,
    ),
    spec(
        "Upstreams",
        "upstream-network",
        "A network that an upstream of a snapshot may be in. Without one, a snapshot with upstreams is refused.",
        "none",
        How::File,
        "upstream-network \"10.0.0.0/8\"",
        OTHER_HOST,
    ),
    spec(
        "Upstreams",
        "pool, split, split-key",
        "Upstreams with several endpoints, names that stand for several upstreams with weights, and the key that assigns clients.",
        "none",
        How::File,
        "split-key \"split.key\"",
        OTHER_HOST,
    ),
    spec(
        "Identity",
        "jwt",
        "A route whose bearer tokens are verified, with a local JWKS file.",
        "none",
        How::File,
        "jwt route=\"orders\" issuer=\"https://id.example\" audience=\"api\" jwks=\"keys.json\"",
        OTHER_HOST,
    ),
    spec(
        "Identity",
        "geo",
        "Country and ASN databases for rules that name them.",
        "none",
        How::File,
        "geo country=\"country.mmdb\" asn=\"asn.mmdb\" max_age=2592000",
        OTHER_HOST,
    ),
    spec(
        "Identity",
        "flow-key",
        "File with the key that signs the tickets of sequence flows.",
        "drawn at the start",
        How::File,
        "flow-key \"flow.key\"",
        OTHER_HOST,
    ),
    spec(
        "Identity",
        "behavior-key",
        "File with the key of what the proxies of a fleet count together: behavior analysis and combined scoring with the scope global.",
        "drawn at the start, each proxy counts alone",
        How::File,
        "behavior-key \"behavior.key\"",
        OTHER_HOST,
    ),
];

/// The policy outside the routes. A change goes through proposal and
/// approval, as every change of the policy does.
const POLICY: &[Spec] = &[
    spec(
        "Trusted ingress",
        "trust",
        "The proxies and load balancers whose headers say who the client is, with the network they connect from and where the client address is read.",
        "none, no header about the client is trusted",
        How::Policy,
        "trust { ingress \"edge\" { peer-cidrs \"192.0.2.0/24\"; client-ip header=\"CF-Connecting-IP\" } }",
        "",
    ),
    spec(
        "Trusted ingress",
        "cidr-list",
        "A named list of networks that an ingress can refer to.",
        "none",
        How::Policy,
        "cidr-list \"edges\" \"192.0.2.0/24\"",
        "",
    ),
    spec(
        "CRS",
        "crs",
        "The report of imported CRS rules. Its program becomes part of the policy.",
        "none, CRS is off",
        How::Policy,
        "crs \"crs/report.json\"",
        "",
    ),
    spec(
        "CRS",
        "crs mode",
        "enforce answers 403 when the score is reached, shadow records and forwards.",
        "enforce",
        How::Policy,
        "crs \"crs/report.json\" mode=\"shadow\" { ... }",
        "",
    ),
    spec(
        "CRS",
        "crs max-bytes",
        "Largest body that is buffered. A larger body is not inspected.",
        "none, required with the block",
        How::Policy,
        "max-bytes 65536",
        "",
    ),
    spec(
        "CRS",
        "crs max-inspect-time",
        "Time limit for reading the body.",
        "none, required with the block",
        How::Policy,
        "max-inspect-time \"50ms\"",
        "",
    ),
    spec(
        "CRS",
        "crs on-incomplete",
        "What happens to a request that could not be inspected in full: block with a status, or pass.",
        "none, required with the block",
        How::Policy,
        "on-incomplete \"block\" status=400",
        "",
    ),
    spec(
        "CRS",
        "crs inspect-responses",
        "Also holds each response body back and runs the response rules. Not for streaming endpoints.",
        "false",
        How::Policy,
        "inspect-responses #true",
        "",
    ),
    spec(
        "CRS",
        "crs detection-level",
        "Experimental. Rules of the report up to this paranoia level run and are logged, 1 to 4.",
        "1",
        How::Policy,
        "detection-level 2",
        "",
    ),
    spec(
        "CRS",
        "crs blocking-level",
        "Experimental. Only the scores up to this paranoia level can block, 1 to 4, not above the detection level.",
        "1",
        How::Policy,
        "blocking-level 2",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior mode",
        "Experimental. Only shadow is accepted: the proxy counts and records.",
        "shadow",
        How::Policy,
        "behavior { mode \"shadow\" }",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior on-store-error",
        "What a replica does while the shared store is away: local, local-full or detect.",
        "local",
        How::Policy,
        "on-store-error \"local\"",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior on-error",
        "What happens to a request when the layer itself fails: allow, or route.",
        "allow",
        How::Policy,
        "on-error \"allow\"",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior entity",
        "Whom the layer counts: ip, network with a factor of 1 to 16, or subject. A block that names none counts the address alone.",
        "ip",
        How::Policy,
        "entity \"network\" factor=4",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior signal",
        "Turns one signal on, with a window, a least number of samples, a distinct count and a weight. A signal that is not named is off.",
        "all off",
        How::Policy,
        "signal \"auth-failure-burst\" window=\"5m\" min-samples=10 weight=60",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior score",
        "Sets the half-life and the stages of the score auth, bot or recon.",
        "none",
        How::Policy,
        "score \"auth\" half-life=\"10m\" { stage enter=150 leave=50 { action \"detect\" reason=\"BHV_AUTH_SEEN\" } }",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior given",
        "Remembers which client the answers of the application gave which object, so that a request for an object of another client is seen: for how long, in how much memory, how much of an answer is read and what tells one client from another. The routes say where their answers name objects.",
        "off",
        How::Policy,
        "given keep=\"24h\" memory=16 max-bytes=262144 { holder cookie=\"session\" }",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior shapes",
        "Notes what the connection of a client looks like below HTTP, the ciphers that it offers and how it opens HTTP/2, beside what its User-Agent says: learns which shapes the clients of a browser come with, follows the shape of a session, and knows the shapes that the policy lists. Behind a trusted ingress the shape is the one that the ingress names in a header.",
        "off",
        How::Policy,
        "shapes keep=\"1h\" many=50 share=5 header=\"x-client-shape\" { holder cookie=\"session\"; listed \"3f9a0c1d22b4e6f8\" }",
        "",
    ),
    spec(
        "Behavior analysis",
        "behavior prompts",
        "For an application with a language model behind it. Reads the text that a route with a prompt node carries for the model and keeps none of it: sees text that no reader sees and the marks that separate the turns of a conversation inside a model, follows a client that sends one prompt again and again with a part of it changed, counts the bytes that each client has the model read and write within a window, and looks in the answers for the marks of the node, which the application wrote into the instructions of its model. over=\"refuse\" answers 429 to a client over a budget, and leak=\"cut\" ends an answer at a mark. The inputs prompt-injected, prompt-varied, prompt-over and prompt-leaked of the client score count what was found.",
        "off",
        How::Policy,
        "prompts keep=\"30m\" tries=8 window=\"1m\" asked=200000 over=\"refuse\" leak=\"cut\" { holder cookie=\"session\"; marks \"kept-apart-7f3a9c41d2e8\" }",
        "",
    ),
    spec(
        "Client score",
        "scoring mode",
        "Experimental. One score for each client from what a request did. shadow records the stages, enforce lets a stage refuse or divert.",
        "off, the policy has no block",
        How::Policy,
        "scoring { mode \"shadow\" }",
        "",
    ),
    spec(
        "Client score",
        "scoring half-life",
        "The time in which a score halves, 1m to 24h.",
        "10m",
        How::Policy,
        "half-life \"10m\"",
        "",
    ),
    spec(
        "Client score",
        "scoring scope",
        "Who scores a client: local, each proxy what it sees, or global, all proxies together through the store.",
        "local",
        How::Policy,
        "scope \"global\"",
        "",
    ),
    spec(
        "Client score",
        "scoring input",
        "Turns one input on with a weight of 1 to 100: what a request of that kind adds to the score of its client.",
        "all off",
        How::Policy,
        "input \"rule-block\" weight=30",
        "",
    ),
    spec(
        "Client score",
        "scoring stage",
        "Up to 4 stages, the steps of a ladder. Each has the score at which a client enters and leaves it, and what it does: detect, slow, challenge, respond, divert or block.",
        "none",
        How::Policy,
        "stage enter=500 leave=200 { action \"block\" reason=\"SCORE_BLOCK\" status=429 hold=\"10m\" }",
        "",
    ),
    spec(
        "Client score",
        "scoring network",
        "Also scores the network of an address. With whole a stage of a network holds every address of it.",
        "off",
        How::Policy,
        "network whole=#true",
        "",
    ),
    spec(
        "Client score",
        "scoring subject",
        "Also scores the subject of a verified token. With spares a subject that no stage holds goes on from a held address.",
        "off",
        How::Policy,
        "subject spares=#true",
        "",
    ),
    spec(
        "Client score",
        "scoring campaign",
        "Sees clients of many addresses that are one program, and gives their requests the input campaign: a window, the fewest addresses, the fewest requests with an input and their least share in percent.",
        "off",
        How::Policy,
        "campaign window=\"10m\" clients=5 min-samples=20 share=50",
        "",
    ),
    spec(
        "Client score",
        "scoring rhythm",
        "Sees a client that sends one request at a time with pauses to think between them, and gives its requests that have another input the input rhythm: the fewest pauses in a row, the shortest and the longest pause, and by how many percent they differ.",
        "off",
        How::Policy,
        "rhythm run=12 pause=\"500ms\" idle=\"60s\" spread=30",
        "",
    ),
    spec(
        "Signed agents",
        "agents agent",
        "Experimental. A program that signs its requests, with the Ed25519 public keys that it signs with. A request with a signature of one of them that is good is from that agent, whatever its address and its User-Agent. An agent can be refused, or kept out of the client score.",
        "none",
        How::Policy,
        "agent \"example-crawler\" { key \"<x of the JWK>\" }",
        "",
    ),
    spec(
        "Signed agents",
        "agents impostor",
        "What a request gets whose User-Agent has a word of an agent of the block and that has no signature of that agent: detect records it, block refuses it.",
        "detect",
        How::Policy,
        "impostor \"block\" status=403",
        "",
    ),
    spec(
        "Signed agents",
        "agents scheme",
        "The scheme of the address that an agent asked for, which its signature can cover: https, or http when nothing ends TLS before the proxy and the listener has none.",
        "https",
        How::Policy,
        "scheme \"https\"",
        "",
    ),
    spec(
        "Signed agents",
        "agents skew",
        "How far the clock of an agent may be off, 1s to 5m.",
        "1m",
        How::Policy,
        "skew \"1m\"",
        "",
    ),
    spec(
        "Signed agents",
        "agents max-age",
        "The longest that a signature may say it is good for, 1m to 168h.",
        "24h",
        How::Policy,
        "max-age \"24h\"",
        "",
    ),
    spec(
        "Signed agents",
        "agents forward",
        "The request header in which an upstream gets the name of a verified agent. The proxy takes the header out of every other request. The name starts with x-.",
        "off",
        How::Policy,
        "forward \"x-verified-agent\"",
        "",
    ),
    spec(
        "Upstreams",
        "upstreams",
        "The named places that requests go to, which proxies take from the snapshot. Changed on the Policy page.",
        "none",
        How::Policy,
        "Policy page, upstreams of the proxies",
        "",
    ),
    spec(
        "Limits",
        "rate limits",
        "A rate limit belongs to a route and has no policy-wide block. Edit it in the text of the route on the Policy page.",
        "none",
        How::Policy,
        "route \"app\" { rate-limit \"login-per-ip\" { ... } }",
        "",
    ),
];

/// Names whose value is a path to a key, a secret or the state of the
/// process, or an address that can hold a credential. Both the catalog and
/// the export say only that they are set: one list for both.
const SECRET_PATHS: [&str; 16] = [
    "state",
    "store",
    "files",
    "initial",
    "public-key",
    "snapshot-token",
    "tls",
    "tls-key",
    "oidc-secret",
    "oidc-ca",
    "clickhouse-url",
    "clickhouse-password-file",
    "clickhouse-ca",
    "webhook-ca",
    "flow-key",
    "behavior-key",
];

/// Whether the value of a setting is hidden. The name may have a space where
/// the process file has a nested name (`oidc secret`).
pub(super) fn is_secret(name: &str) -> bool {
    SECRET_PATHS.contains(&name.replace(' ', "-").as_str())
}

/// The item as the pages and the export may show it: for a name of
/// `SECRET_PATHS` the value is `["set"]` or empty, never the path.
fn masked(item: &Value) -> Value {
    let name = item["name"].as_str().unwrap_or("");
    let mut shown = item.clone();
    let set = item["value"].as_array().is_some_and(|v| !v.is_empty())
        || item["value"].as_str().is_some_and(|v| !v.is_empty());
    if SECRET_PATHS.contains(&name) && set {
        shown["value"] = json!(["set"]);
    }
    shown
}

/// What the process file of the admin server says, ready to show.
pub(super) struct Inventory {
    values: Vec<Vec<String>>,
    proxies: Vec<Place>,
    networks: Vec<String>,
}

struct Place {
    name: String,
    place: String,
}

fn path(path: &Path) -> String {
    path.display().to_string()
}

fn some(flag: bool, text: &str) -> Vec<String> {
    if flag {
        vec![text.to_owned()]
    } else {
        Vec::new()
    }
}

/// The value of a setting in the file, one text for each line that holds it.
/// Nothing of a secret is read, only the path of its file.
fn current(config: &Config, name: &str) -> Vec<String> {
    let oidc = |value: fn(&crate::oidc::Settings) -> String| -> Vec<String> {
        config.oidc.iter().map(value).collect()
    };
    let click = |value: fn(&crate::clickhouse::Settings) -> String| -> Vec<String> {
        config.clickhouse.iter().map(value).collect()
    };
    match name {
        "state" => vec![path(&config.state)],
        "store" => vec![path(&config.store)],
        "files" => vec![path(&config.files)],
        "initial" => config.initial.iter().map(|p| path(p)).collect(),
        "public-key" => config.public_key.iter().map(|p| path(p)).collect(),
        "snapshot-token" => config.snapshot_token.iter().map(|p| path(p)).collect(),
        "bind" => vec![config.bind.to_string()],
        "any-address" => some(config.any_address, "true"),
        "name" => config.names.clone(),
        "tls" => config.tls.iter().map(|t| path(&t.cert)).collect(),
        "tls-key" => config.tls.iter().map(|t| path(&t.key)).collect(),
        "tls-hsts" => config.tls.iter().map(|t| t.hsts.to_string()).collect(),
        "oidc-issuer" => oidc(|o| o.issuer.clone()),
        "oidc-client-id" => oidc(|o| o.client_id.clone()),
        "oidc-redirect" => oidc(|o| o.redirect.clone()),
        "oidc-claim" => oidc(|o| o.claim.clone()),
        "oidc-scope" => oidc(|o| o.scope.clone()),
        "oidc-secret" => oidc(|o| path(&o.secret)),
        "oidc-ca" => oidc(|o| path(&o.ca)),
        "oidc-roles" => oidc(|o| {
            let one = |role: &str, value: &Option<String>| {
                value.as_ref().map(|value| format!("{role}={value}"))
            };
            [
                one("viewer", &o.viewer),
                one("editor", &o.editor),
                one("approver", &o.approver),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ")
        })
        .into_iter()
        .filter(|text| !text.is_empty())
        .collect(),
        "oidc-group" => config
            .oidc
            .iter()
            .flat_map(|o| {
                o.groups
                    .iter()
                    .map(|g| format!("{} gives {}", g.claim, g.group))
            })
            .collect(),
        "history-days" => vec![config.history_days.to_string()],
        "clickhouse-url" => click(|c| c.url.clone()),
        "clickhouse-user" => click(|c| c.user.clone()),
        "clickhouse-password-file" => click(|c| path(&c.password_file)),
        "clickhouse-ca" => config
            .clickhouse
            .iter()
            .filter_map(|c| c.ca.as_deref().map(path))
            .collect(),
        "webhook-private" => vec![config.webhook_private.to_string()],
        "webhook-network" => config
            .webhook_networks
            .iter()
            .map(|n| n.to_string())
            .collect(),
        "webhook-ca" => config.webhook_ca.iter().map(|p| path(p)).collect(),
        "syslog" => config
            .syslog
            .iter()
            .map(|s| {
                let (transport, form) = (serde_json::json!(s.transport), serde_json::json!(s.form));
                format!(
                    "{} at {} ({}, {})",
                    s.name,
                    s.address,
                    transport.as_str().unwrap_or(""),
                    form.as_str().unwrap_or("")
                )
            })
            .collect(),
        "upstream-network" => config
            .upstream_networks
            .iter()
            .map(|n| n.to_string())
            .collect(),
        "proxy" => config
            .proxies
            .iter()
            .map(|proxy| format!("{} at {}", proxy.name, place(proxy)))
            .collect(),
        "proxy-place" => config
            .proxy_places
            .iter()
            .map(|one| {
                format!(
                    "{} at {}, {} ({})",
                    one.name, one.latitude, one.longitude, one.label
                )
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn place(proxy: &crate::config::Proxy) -> String {
    match (&proxy.metrics, &proxy.find) {
        (Some(address), _) => address.to_string(),
        (None, Some(service)) => format!("{service} (every address behind the name)"),
        (None, None) => String::new(),
    }
}

impl Inventory {
    pub(super) fn open(config: &Config) -> Self {
        Self {
            values: ADMIN.iter().map(|one| current(config, one.name)).collect(),
            proxies: config
                .proxies
                .iter()
                .map(|proxy| Place {
                    name: proxy.name.clone(),
                    place: place(proxy),
                })
                .collect(),
            networks: config
                .upstream_networks
                .iter()
                .map(|n| n.to_string())
                .collect(),
        }
    }

    /// Every setting, with its value where the admin server knows one.
    /// `days` is the value that was set on the page, if any.
    fn items(&self, days: Option<u16>, model: &Value, sequence: u64) -> Vec<Value> {
        let mut items = Vec::new();
        for (one, found) in ADMIN.iter().zip(&self.values) {
            let mut value = found.clone();
            let mut source = if value.is_empty() || value == [one.default.to_owned()] {
                "default"
            } else {
                "file"
            };
            if one.name == "history-days"
                && let Some(days) = days
            {
                value = vec![days.to_string()];
                source = "set here";
            }
            let mut item = describe("admin", one, &value, source);
            if one.name == "history-days" {
                item["min"] = json!(1);
                item["max"] = json!(366);
                item["file_value"] = json!(found.first());
            }
            items.push(item);
        }
        for one in PROXY {
            items.push(describe("proxy", one, &[], "host"));
        }
        for one in POLICY {
            let value = policy_value(model, one.name);
            let source = if value.is_empty() {
                "default"
            } else {
                "policy"
            };
            let mut item = describe("policy", one, &value, source);
            item["version"] = json!(sequence);
            items.push(item);
        }
        items
    }
}

fn describe(area: &str, one: &Spec, value: &[String], source: &str) -> Value {
    json!({
        "id": format!("{area}.{}", one.name),
        "area": area,
        "section": one.section,
        "name": one.name,
        "what": one.what,
        "default": one.default,
        "value": value,
        "source": source,
        "change": one.how.word(),
        "restart": one.how == How::File,
        "safe": one.how != How::File,
        "line": one.line,
        "why": one.why,
    })
}

/// What the policy says about a setting outside its routes.
fn policy_value(model: &Value, name: &str) -> Vec<String> {
    let text = |value: &Value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    };
    let default = &model["crs-default"];
    let behavior = &model["behavior"];
    let scoring = &model["scoring"];
    let agents = &model["agents"];
    // A value of the agents block, or what the proxy takes when the block
    // does not say. A policy without the block has no value.
    let agents_or = |name: &str, usual: &str| match agents.is_object() {
        true => vec![text(&agents[name]).unwrap_or_else(|| usual.to_owned())],
        false => Vec::new(),
    };
    // A node of the block that has a flag: its name alone, or with the flag.
    let node = |one: &Value, flag: &str| match (one.is_object(), one[flag].as_bool()) {
        (false, _) => Vec::new(),
        (true, Some(true)) => vec![format!("on, {flag}")],
        (true, _) => vec!["on".to_owned()],
    };
    let list = |value: &Value| -> Vec<Value> { value.as_array().cloned().unwrap_or_default() };
    match name {
        "trust" => list(&model["trust"])
            .iter()
            .map(|one| {
                let id = one["id"].as_str().unwrap_or("");
                let from = match one["peer-cidrs"].as_array() {
                    Some(nets) => format!("{} networks", nets.len()),
                    None => format!("list {}", one["peer-cidrs"]["list"].as_str().unwrap_or("")),
                };
                let client = &one["client-ip"];
                let source = match client["header"].as_str() {
                    Some(header) => format!("client in {header}"),
                    None => {
                        let hops = client["forwarded-for"]["trusted_hops"]
                            .as_u64()
                            .or_else(|| client["forwarded-for"]["trusted-hops"].as_u64())
                            .unwrap_or(0);
                        format!("{hops} trusted hops")
                    }
                };
                let mtls = if one["mtls-required"].as_bool() == Some(true) {
                    ", mtls required"
                } else {
                    ""
                };
                format!("{id}: {from}, {source}{mtls}")
            })
            .collect(),
        "cidr-list" => list(&model["cidr-lists"])
            .iter()
            .map(|one| {
                let count = one["networks"].as_array().map_or(0, Vec::len);
                format!("{}: {count} networks", one["id"].as_str().unwrap_or(""))
            })
            .collect(),
        "crs" => text(&model["crs"]).into_iter().collect(),
        "crs mode" => text(&default["mode"]).into_iter().collect(),
        "crs max-bytes" => text(&default["max-bytes"]).into_iter().collect(),
        "crs max-inspect-time" => text(&default["max-inspect-time"]).into_iter().collect(),
        "crs on-incomplete" => text(&default["on-incomplete"]).into_iter().collect(),
        "crs inspect-responses" => text(&default["inspect-responses"]).into_iter().collect(),
        "crs detection-level" => text(&default["detection-level"]).into_iter().collect(),
        "crs blocking-level" => text(&default["blocking-level"]).into_iter().collect(),
        "behavior mode" => text(&behavior["mode"]).into_iter().collect(),
        "behavior on-store-error" => text(&behavior["on-store-error"]).into_iter().collect(),
        "behavior on-error" => text(&behavior["on-error"]).into_iter().collect(),
        "behavior entity" => list(&behavior["entities"])
            .iter()
            .filter_map(|one| {
                let kind = one["kind"].as_str()?;
                Some(match one["factor"].as_u64() {
                    Some(factor) => format!("{kind}, factor {factor}"),
                    None => kind.to_owned(),
                })
            })
            .collect(),
        "behavior signal" => list(&behavior["signals"])
            .iter()
            .filter_map(|one| text(&one["id"]))
            .collect(),
        "behavior score" => list(&behavior["scores"])
            .iter()
            .filter_map(|one| text(&one["id"]))
            .collect(),
        "behavior given" => match &behavior["given"] {
            one if one.is_object() => {
                let keep = text(&one["keep"]).unwrap_or_else(|| "24h".to_owned());
                let memory = one["memory"].as_u64().unwrap_or(16);
                let holder = &one["holder"];
                let by = match (text(&holder["cookie"]), text(&holder["header"])) {
                    (Some(cookie), _) => format!("cookie {cookie}"),
                    (_, Some(header)) => format!("header {header}"),
                    _ => "address".to_owned(),
                };
                vec![format!("{keep} in {memory} MiB, a client by {by}")]
            }
            _ => Vec::new(),
        },
        "behavior shapes" => match &behavior["shapes"] {
            one if one.is_object() => {
                let keep = text(&one["keep"]).unwrap_or_else(|| "1h".to_owned());
                let holder = &one["holder"];
                let session = match (text(&holder["cookie"]), text(&holder["header"])) {
                    (Some(cookie), _) => format!("a session by cookie {cookie}"),
                    (_, Some(header)) => format!("a session by header {header}"),
                    _ => "no session".to_owned(),
                };
                let listed = list(&one["listed"]).len();
                let from = match text(&one["header"]) {
                    Some(header) => format!(", behind an ingress from {header}"),
                    None => String::new(),
                };
                vec![format!("{keep}, {session}, {listed} listed{from}")]
            }
            _ => Vec::new(),
        },
        "behavior prompts" => match &behavior["prompts"] {
            one if one.is_object() => {
                let tries = one["tries"].as_u64().unwrap_or(8);
                let window = text(&one["window"]).unwrap_or_else(|| "1m".to_owned());
                let budget = |name: &str, what: &str| {
                    let bytes = one[name].as_u64()?;
                    Some(format!("{bytes} bytes {what}"))
                };
                let budgets: Vec<String> = [("asked", "asked"), ("answered", "answered")]
                    .into_iter()
                    .filter_map(|(name, what)| budget(name, what))
                    .collect();
                let budgets = match (budgets.is_empty(), text(&one["over"]).as_deref()) {
                    (true, _) => "no budget".to_owned(),
                    (false, Some("refuse")) => {
                        format!("{} in {window}, refused", budgets.join(" and "))
                    }
                    (false, _) => format!("{} in {window}, recorded", budgets.join(" and ")),
                };
                let marks = match (list(&one["marks"]).len(), text(&one["leak"]).as_deref()) {
                    (0, _) => "no marks".to_owned(),
                    (count, Some("cut")) => format!("{count} marks, cut"),
                    (count, _) => format!("{count} marks, recorded"),
                };
                vec![format!("{tries} tries, {budgets}, {marks}")]
            }
            _ => Vec::new(),
        },
        // A block without a mode is in shadow, and the row says so only
        // when the policy has the block.
        "scoring mode" if scoring.is_object() => {
            vec![text(&scoring["mode"]).unwrap_or_else(|| "shadow".to_owned())]
        }
        "scoring half-life" => text(&scoring["half-life"]).into_iter().collect(),
        "scoring scope" => text(&scoring["scope"]).into_iter().collect(),
        "scoring input" => list(&scoring["inputs"])
            .iter()
            .filter_map(|one| {
                let id = one["id"].as_str()?;
                Some(match one["weight"].as_u64() {
                    Some(weight) => format!("{id}, {weight}"),
                    None => id.to_owned(),
                })
            })
            .collect(),
        "scoring stage" => list(&scoring["stages"])
            .iter()
            .filter_map(|one| {
                let kind = one["action"]["kind"].as_str()?;
                let enter = one["enter"].as_u64()?;
                Some(format!("{kind} from {enter}"))
            })
            .collect(),
        "scoring network" => node(&scoring["network"], "whole"),
        "scoring subject" => node(&scoring["subject"], "spares"),
        "scoring campaign" => match &scoring["campaign"] {
            one if one.is_object() => {
                let number = |name: &str, usual: u64| one[name].as_u64().unwrap_or(usual);
                let window = text(&one["window"]).unwrap_or_else(|| "10m".to_owned());
                vec![format!(
                    "{} addresses, {} requests, {}% in {window}",
                    number("clients", 5),
                    number("min-samples", 20),
                    number("share", 50)
                )]
            }
            _ => Vec::new(),
        },
        "agents agent" => list(&agents["agents"])
            .iter()
            .filter_map(|one| {
                let name = one["name"].as_str()?;
                let keys = one["keys"].as_array().map_or(0, Vec::len);
                let mut line = format!("{name}, {keys} {}", if keys == 1 { "key" } else { "keys" });
                if one["action"].as_str() == Some("block") {
                    line.push_str(", refused");
                }
                if one["scored"].as_bool() == Some(false) {
                    line.push_str(", not scored");
                }
                Some(line)
            })
            .collect(),
        "agents impostor" if agents.is_object() => {
            let impostor = &agents["impostor"];
            vec![match impostor["action"].as_str() {
                Some("block") => format!("block, {}", impostor["status"].as_u64().unwrap_or(403)),
                _ => "detect".to_owned(),
            }]
        }
        "agents scheme" => agents_or("scheme", "https"),
        "agents skew" => agents_or("skew", "1m"),
        "agents max-age" => agents_or("max-age", "24h"),
        "agents forward" => text(&agents["forward"]).into_iter().collect(),
        "scoring rhythm" => match &scoring["rhythm"] {
            one if one.is_object() => {
                let number = |name: &str, usual: u64| one[name].as_u64().unwrap_or(usual);
                let time =
                    |name: &str, usual: &str| text(&one[name]).unwrap_or_else(|| usual.to_owned());
                vec![format!(
                    "{} pauses of {} to {}, {}% apart",
                    number("run", 12),
                    time("pause", "500ms"),
                    time("idle", "60s"),
                    number("spread", 30)
                )]
            }
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// The host and the port of an address, and nothing else of it: a path or
/// a query of a webhook can carry a token.
fn host(url: &str) -> String {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return String::new();
    };
    let Some(authority) = uri.authority() else {
        return String::new();
    };
    let scheme = uri.scheme_str().unwrap_or("https");
    format!("{scheme}://{}", authority.host())
        + &authority
            .port_u16()
            .map_or_else(String::new, |p| format!(":{p}"))
}

impl Api {
    fn needs_settings(caller: &Caller) -> Result<(), Reply> {
        caller.needs(Permission::Settings, "Only an admin can see the settings.")
    }

    /// The active version and its model, for the policy rows.
    fn active_model(&self) -> Result<(Value, u64), Reply> {
        let version = self.policies.active()?;
        let model = self
            .policies
            .check(&version.text)
            .ok()
            .and_then(|checked| serde_json::to_value(checked.policy).ok())
            .unwrap_or(Value::Null);
        Ok((model, version.sequence))
    }

    /// `GET /settings/catalog`: every setting that the pages may show, with
    /// value, default, source and what it does.
    pub(super) fn settings_catalog(&self, caller: &Caller) -> Answer {
        Self::needs_settings(caller)?;
        let days = self.runtime.read().map_err(failed)?.history_days;
        let (model, sequence) = self.active_model()?;
        let items: Vec<Value> = self
            .inventory
            .items(days, &model, sequence)
            .iter()
            .map(masked)
            .collect();
        Ok(Reply::new(200, json!({ "items": items })))
    }

    fn fleet_view(&self) -> Result<Value, Reply> {
        let replicas = self.fleet.replicas();
        let version = self.policies.active()?;
        let proxies: Vec<Value> = self
            .inventory
            .proxies
            .iter()
            .map(|proxy| {
                let mine: Vec<&Replica> = replicas
                    .iter()
                    .filter(|r| {
                        r.name == proxy.name
                            || r.name
                                .strip_prefix(proxy.name.as_str())
                                .is_some_and(|rest| rest.starts_with(' '))
                    })
                    .collect();
                let shown: Vec<Value> = mine
                    .iter()
                    .map(|r| {
                        json!({"name": r.name, "up": r.up, "seen": r.seen, "version": r.version,
                            "sequence": r.sequence, "reload_failing": r.reload_failing})
                    })
                    .collect();
                json!({"name": proxy.name, "place": proxy.place,
                    "up": mine.iter().filter(|r| r.up).count(), "replicas": shown})
            })
            .collect();
        let upstreams = version
            .settings
            .as_ref()
            .map(|s| s.upstreams.clone())
            .unwrap_or_default();
        let upstreams: Vec<Value> = upstreams
            .iter()
            .map(|u| json!({"name": u.name, "address": u.address.to_string(), "honeypot": u.honeypot}))
            .collect();
        Ok(json!({
            "proxies": proxies,
            "version": {"sequence": version.sequence, "hash": version.hash},
            "upstreams": upstreams,
            "upstream_networks": self.inventory.networks,
            "note": "Listeners, limits and certificates of a proxy are in its own process file. The admin server does not read that file, so the lines for them are in the list of settings.",
        }))
    }

    /// `GET /settings/fleet`: what the admin server knows about each proxy.
    pub(super) fn settings_fleet(&self, caller: &Caller) -> Answer {
        Self::needs_settings(caller)?;
        Ok(Reply::new(200, self.fleet_view()?))
    }

    /// `GET /settings/export`: the configuration that is safe to show, as
    /// one document for support. The audit log gets an entry.
    pub(super) fn settings_export(&self, caller: &Caller, peer: IpAddr) -> Answer {
        Self::needs_settings(caller)?;
        let days = self.runtime.read().map_err(failed)?.history_days;
        let (model, sequence) = self.active_model()?;
        let items: Vec<Value> = self
            .inventory
            .items(days, &model, sequence)
            .iter()
            .map(masked)
            .map(|item| {
                json!({"area": item["area"], "name": item["name"], "value": item["value"],
                    "default": item["default"], "source": item["source"], "change": item["change"]})
            })
            .collect();
        let mut document = Map::new();
        document.insert("format".into(), json!("arkgate-settings"));
        document.insert("arkgate".into(), json!(env!("CARGO_PKG_VERSION")));
        document.insert("exported".into(), json!(now()));
        document.insert(
            "note".into(),
            json!("No secret, no token and no path of a key or a secret is in this file. Webhooks show their host only."),
        );
        document.insert("settings".into(), json!(items));
        document.insert("fleet".into(), self.fleet_view()?);
        if caller.permissions.contains(&Permission::Notify) {
            let all = self.hooks.list().map_err(failed)?;
            let hooks: Vec<Value> = all["webhooks"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .map(|h| {
                            json!({"name": h["name"], "receiver": host(h["url"].as_str().unwrap_or("")),
                                "events": h["events"], "enabled": h["enabled"], "waiting": h["waiting"]})
                        })
                        .collect()
                })
                .unwrap_or_default();
            let alerts: Vec<Value> = all["alerts"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .map(|a| {
                            json!({"name": a["name"], "filters": a["filters"], "limit": a["limit"],
                                "minutes": a["minutes"], "enabled": a["enabled"]})
                        })
                        .collect()
                })
                .unwrap_or_default();
            document.insert("webhooks".into(), json!(hooks));
            document.insert("alerts".into(), json!(alerts));
        }
        let logged = self
            .journal
            .write(&caller.name, Some(peer), "settings-export", "", "");
        logged.map_err(failed)?;
        Ok(Reply::new(200, Value::Object(document)))
    }
}

#[cfg(test)]
mod entity_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_kinds_of_client_of_the_behavior_block_are_listed_with_the_factor() {
        let model = json!({"behavior": {"entities": [
            {"kind": "ip"}, {"kind": "network", "factor": 6}, {"kind": "subject"}, {"factor": 2}, 7
        ]}});
        assert_eq!(
            policy_value(&model, "behavior entity"),
            ["ip", "network, factor 6", "subject"]
        );
        // A block that names none shows nothing, and the list says the default.
        let bare = json!({"behavior": {"signals": [{"id": "enumeration"}]}});
        assert!(policy_value(&bare, "behavior entity").is_empty());
        assert_eq!(policy_value(&bare, "behavior signal"), ["enumeration"]);
        let known = POLICY
            .iter()
            .find(|spec| spec.name == "behavior entity")
            .unwrap();
        assert_eq!(known.default, "ip");
    }

    #[test]
    fn the_node_of_the_given_objects_is_listed_with_what_tells_a_client() {
        let of = |given: serde_json::Value| {
            policy_value(&json!({"behavior": {"given": given}}), "behavior given")
        };
        assert_eq!(of(json!({})), ["24h in 16 MiB, a client by address"]);
        let cookie = json!({"keep": "12h", "memory": 8, "holder": {"cookie": "session"}});
        assert_eq!(of(cookie), ["12h in 8 MiB, a client by cookie session"]);
        let header = json!({"holder": {"header": "x-session"}});
        assert_eq!(of(header), ["24h in 16 MiB, a client by header x-session"]);
        // A block without the node shows nothing, and the list says off.
        let bare = json!({"behavior": {"signals": [{"id": "enumeration"}]}});
        assert!(policy_value(&bare, "behavior given").is_empty());
        let known = POLICY
            .iter()
            .find(|spec| spec.name == "behavior given")
            .unwrap();
        assert_eq!(known.default, "off");
    }

    #[test]
    fn the_node_of_the_prompts_is_listed_with_its_budgets_and_marks() {
        let of = |prompts: serde_json::Value| {
            policy_value(
                &json!({"behavior": {"prompts": prompts}}),
                "behavior prompts",
            )
        };
        assert_eq!(of(json!({})), ["8 tries, no budget, no marks"]);
        let full = json!({
            "tries": 5,
            "window": "5m",
            "asked": 200_000,
            "answered": 2_000_000,
            "over": "refuse",
            "leak": "cut",
            "marks": ["kept-apart-7f3a9c41d2e8", "another-mark-of-the-policy-0001"],
        });
        assert_eq!(
            of(full),
            ["5 tries, 200000 bytes asked and 2000000 bytes answered in 5m, refused, 2 marks, cut"]
        );
        let detect = json!({"answered": 4096, "marks": ["kept-apart-7f3a9c41d2e8"]});
        assert_eq!(
            of(detect),
            ["8 tries, 4096 bytes answered in 1m, recorded, 1 marks, recorded"]
        );
        // A policy without the node has no row to show.
        let none = policy_value(&json!({"behavior": {}}), "behavior prompts");
        assert!(none.is_empty());
    }

    #[test]
    fn the_node_of_the_shapes_is_listed_with_what_it_follows() {
        let of = |shapes: serde_json::Value| {
            policy_value(&json!({"behavior": {"shapes": shapes}}), "behavior shapes")
        };
        assert_eq!(of(json!({})), ["1h, no session, 0 listed"]);
        let full = json!({
            "keep": "2h",
            "header": "x-client-shape",
            "holder": {"cookie": "session"},
            "listed": ["3f9a0c1d22b4e6f8", "00000000000000ff"],
        });
        assert_eq!(
            of(full),
            ["2h, a session by cookie session, 2 listed, behind an ingress from x-client-shape"]
        );
        let header = json!({"holder": {"header": "x-session"}});
        assert_eq!(of(header), ["1h, a session by header x-session, 0 listed"]);
        let bare = json!({"behavior": {"signals": [{"id": "enumeration"}]}});
        assert!(policy_value(&bare, "behavior shapes").is_empty());
        let known = POLICY
            .iter()
            .find(|spec| spec.name == "behavior shapes")
            .unwrap();
        assert_eq!(known.default, "off");
    }

    #[test]
    fn the_block_of_the_signed_agents_is_listed_by_its_nodes() {
        let model = json!({"agents": {
            "max-age": "1h",
            "forward": "x-verified-agent",
            "impostor": {"action": "block"},
            "agents": [
                {"name": "crawler", "keys": ["a", "b"], "user-agents": ["ExampleCrawler/"]},
                {"name": "scraper", "keys": ["c"], "action": "block", "status": 403},
                {"name": "monitor", "keys": ["d"], "scored": false},
                {"keys": ["e"]}
            ]
        }});
        let of = |name: &str| policy_value(&model, name);
        assert_eq!(
            of("agents agent"),
            [
                "crawler, 2 keys",
                "scraper, 1 key, refused",
                "monitor, 1 key, not scored"
            ]
        );
        assert_eq!(of("agents impostor"), ["block, 403"]);
        assert_eq!(of("agents scheme"), ["https"]);
        assert_eq!(of("agents skew"), ["1m"]);
        assert_eq!(of("agents max-age"), ["1h"]);
        assert_eq!(of("agents forward"), ["x-verified-agent"]);
        // A block that says nothing of an impostor records one.
        let bare = json!({"agents": {"agents": []}});
        assert_eq!(policy_value(&bare, "agents impostor"), ["detect"]);
        assert!(policy_value(&bare, "agents forward").is_empty());
        // And a policy without the block shows nothing in any of its rows.
        let without = json!({"scoring": {}});
        let rows = POLICY.iter().filter(|spec| spec.section == "Signed agents");
        assert_eq!(rows.clone().count(), 6);
        for spec in rows {
            assert!(
                policy_value(&without, spec.name).is_empty(),
                "{}",
                spec.name
            );
        }
    }

    #[test]
    fn the_block_of_the_client_score_is_listed_by_its_nodes() {
        let model = json!({"scoring": {
            "mode": "enforce",
            "half-life": "5m",
            "scope": "global",
            "inputs": [{"id": "rule-block", "weight": 30}, {"id": "campaign", "weight": 100}, {"weight": 3}],
            "stages": [
                {"enter": 200, "leave": 80, "action": {"kind": "detect", "reason": "SCORE_WATCH"}},
                {"enter": 500, "leave": 200, "action": {"kind": "block", "reason": "SCORE_BLOCK"}},
                {"enter": 800}
            ],
            "network": {"whole": true},
            "subject": {},
            "campaign": {"clients": 4, "share": 60},
            "rhythm": {"run": 20, "idle": "2m"}
        }});
        let of = |name: &str| policy_value(&model, name);
        assert_eq!(of("scoring mode"), ["enforce"]);
        assert_eq!(of("scoring half-life"), ["5m"]);
        assert_eq!(of("scoring scope"), ["global"]);
        assert_eq!(of("scoring input"), ["rule-block, 30", "campaign, 100"]);
        assert_eq!(of("scoring stage"), ["detect from 200", "block from 500"]);
        assert_eq!(of("scoring network"), ["on, whole"]);
        assert_eq!(of("scoring subject"), ["on"]);
        assert_eq!(
            of("scoring campaign"),
            ["4 addresses, 20 requests, 60% in 10m"]
        );
        // A block that says no mode is in shadow, and a policy without the
        // block shows nothing in any of its rows.
        let bare = json!({"scoring": {"inputs": [{"id": "trap", "weight": 50}]}});
        assert_eq!(policy_value(&bare, "scoring mode"), ["shadow"]);
        assert_eq!(
            of("scoring rhythm"),
            ["20 pauses of 500ms to 2m, 30% apart"]
        );
        assert!(policy_value(&bare, "scoring campaign").is_empty());
        assert!(policy_value(&bare, "scoring rhythm").is_empty());
        assert!(policy_value(&bare, "scoring network").is_empty());
        let without = json!({"behavior": {}});
        for spec in POLICY.iter().filter(|spec| spec.section == "Client score") {
            assert!(
                policy_value(&without, spec.name).is_empty(),
                "{}",
                spec.name
            );
        }
        assert_eq!(
            POLICY
                .iter()
                .filter(|spec| spec.section == "Client score")
                .count(),
            9
        );
    }
}
