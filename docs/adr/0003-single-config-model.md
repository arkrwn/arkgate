# 0003. One configuration model, three formats, one active write source

- Status: Accepted
- Date: 2026-12-15

## Context

Operators want to write configuration in KDL, JSON, or TOML, and to change policy from a web UI. Several formats and several write paths normally lead to drift, format specific features, and conflicting versions.

## Decision

There is exactly one configuration schema. KDL 2.0.0, JSON, and TOML are three serializations of it. No feature exists in only one format.

Files and the admin API go through the same validation, compilation, and embedded test steps. Nothing writes to a running process directly.

Each deployment has one active write source:

- `file`: files are the source of truth. The UI can view and export proposed changes.
- `managed`: the admin API is the source of truth. Files are used for import and export.

## Consequences

- CI must prove format equivalence by round trip: the same configuration in each format compiles to the same hash.
- The schema must avoid constructs that one of the three formats cannot express cleanly.
- Two way sync between files and the UI is not supported.
- The compiled form is the only thing a proxy ever loads.
