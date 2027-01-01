# Attribution

Arkgate exists because other people share their work. Thank you to everyone
who writes, reviews and maintains the projects below.

The names belong to their owners. Being listed here does not mean that a
project endorses Arkgate.

## Foundation

| Project | License | What it does for Arkgate |
| --- | --- | --- |
| [Pingora](https://github.com/cloudflare/pingora) by Cloudflare | Apache-2.0 | The proxy framework that Arkgate is built on: connections, HTTP and TLS. `vendor/pingora-proxy` is its crate `pingora-proxy` 0.9.1 with one change of ours, described in the file `ARKGATE.md` there |
| [libinjection](https://github.com/libinjection/libinjection) by Nick Galbreath and contributors | [BSD-3-Clause](licenses/libinjection.txt) | The detection of SQL injection and XSS is a Rust port of it. Its test corpus is in this repository |
| [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) | Apache-2.0 | `arkgate import-crs` reads its rules. The rules are not part of this repository or of a release |

## References

Arkgate contains no code of these projects.

| Project | License | What we owe to it |
| --- | --- | --- |
| [Coraza](https://github.com/corazawaf/coraza) | Apache-2.0 | The reference for correct rule results. Tests and benchmarks run it next to Arkgate. Where its [libinjection-go](https://github.com/corazawaf/libinjection-go) and the C library differ in the names of HTML attributes, Arkgate gives the same answer as the Go version |
| [KrakenD](https://github.com/krakend/krakend-ce) | Apache-2.0 | A gateway that Arkgate is designed to run in front of, and a reference for what an API gateway offers |

## Modules in the binary

| Module | License | Used for |
| --- | --- | --- |
| [aho-corasick](https://github.com/BurntSushi/aho-corasick) | MIT or Unlicense | Search for many words at once |
| [arc-swap](https://github.com/vorner/arc-swap) | MIT or Apache-2.0 | Replace the policy without stopping traffic |
| [async-trait](https://github.com/dtolnay/async-trait) | MIT or Apache-2.0 | Interfaces of Pingora |
| [bytes](https://github.com/tokio-rs/bytes) | MIT | Request and response bodies |
| [clap](https://github.com/clap-rs/clap) | MIT or Apache-2.0 | Command line |
| [flate2](https://github.com/rust-lang/flate2-rs) | MIT or Apache-2.0 | Read a compressed body within a bound, through [zlib-ng](https://github.com/zlib-ng/zlib-ng), which is built into the binary under the zlib license |
| [http](https://github.com/hyperium/http) | MIT or Apache-2.0 | Types for HTTP messages |
| [idna](https://github.com/servo/rust-url) | MIT or Apache-2.0 | The ASCII form of a host name in the SSRF check |
| [ipnet](https://github.com/krisprice/ipnet) | MIT or Apache-2.0 | Networks and address ranges |
| [jsonwebtoken](https://github.com/Keats/jsonwebtoken) | MIT | Verify tokens of clients |
| [kdl](https://github.com/kdl-org/kdl-rs) | Apache-2.0 | Policies and process files in KDL |
| [lru](https://github.com/jeromefroe/lru-rs) | MIT | Bounded rate limit counters |
| [maxminddb](https://github.com/oschwald/maxminddb-rust) | ISC | Country lookup |
| [nix](https://github.com/nix-rust/nix) | MIT | Effective user of the `split-key` file |
| [openssl](https://github.com/rust-openssl/rust-openssl) | Apache-2.0 | TLS, signatures and password hashes through [OpenSSL](https://github.com/openssl/openssl), which is built into the binary under Apache-2.0 |
| [prometheus](https://github.com/tikv/rust-prometheus) | Apache-2.0 | Metrics |
| [redis](https://github.com/redis-rs/redis-rs) | BSD-3-Clause | Rate limits shared between proxies |
| [regex and regex-automata](https://github.com/rust-lang/regex) | MIT or Apache-2.0 | Regular expressions in linear time |
| [roxmltree](https://github.com/RazrFalcon/roxmltree) | MIT or Apache-2.0 | Read XML bodies |
| [serde](https://github.com/serde-rs/serde) and [serde_json](https://github.com/serde-rs/json) | MIT or Apache-2.0 | Structured data and JSON |
| [sha2](https://github.com/RustCrypto/hashes) | MIT or Apache-2.0 | Identity of a policy version |
| [thiserror](https://github.com/dtolnay/thiserror) | MIT or Apache-2.0 | Error types |
| [tokio](https://github.com/tokio-rs/tokio) | MIT | Asynchronous runtime |
| [toml](https://github.com/toml-rs/toml) | MIT or Apache-2.0 | Policies and process files in TOML |

These modules bring further ones. Every release carries the license texts of
everything in the binary in `THIRD-PARTY.txt`, and a list of all components.

## Data and formulas

| Source | License | What it does for Arkgate |
| --- | --- | --- |
| [Natural Earth](https://www.naturalearthdata.com/) `ne_110m_admin_0_countries`, downloaded on 2026-12-27 | Public domain | The land and the centres of the countries on the live map. `tools/geo/build-map-data.mjs` reads the file once and writes `crates/arkgate-admin/ui/mapdata.js`. The file itself is not in this repository |
| Equal Earth projection by Bojan Savric, Tom Patterson and Bernhard Jenny (2018) | Published formula | The flat view of the live map, written from the public formula |

## Development

[tempfile](https://github.com/Stebalien/tempfile) (MIT or Apache-2.0) serves
the tests. [h2](https://github.com/hyperium/h2) (MIT) and
[tokio-openssl](https://github.com/tokio-rs/tokio-openssl) (MIT or Apache-2.0)
drive the HTTP/2 wire tests. [libfuzzer-sys](https://github.com/rust-fuzz/libfuzzer)
serves the fuzz targets, and [cargo-deny](https://github.com/EmbarkStudios/cargo-deny)
and [cargo-about](https://github.com/EmbarkStudios/cargo-about) check and collect
the licenses. The Compose files start [Valkey](https://github.com/valkey-io/valkey).

Is something missing or wrong? Please
[open an issue](https://github.com/arkrwn/arkgate/issues).
