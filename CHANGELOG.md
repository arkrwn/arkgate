# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Versioning starts with the first release that contains code.

## [Unreleased]

No release yet.

### Added

- Engine: path and query normalization, linear time string matching, bounded JSON body parsing with duplicate key rejection, JSON Schema subset validation, and policy evaluation with shadow mode and expiring exceptions
- Configuration: one model serialized as KDL 2.0.0, JSON, or TOML, with strict parsing and line and column on errors
- Policy compiler: validation that reports every problem with its location, compilation to the engine representation, and a content hash that is identical across formats
- Embedded policy tests that run through the same normalization as real requests
- `arkgate` command line tool with `check`, `test`, and `explain`
- Example policies for login rate limiting, admin geo and header filtering, and search body validation
- Architecture design, decision records, build plan, and contributor workflow
