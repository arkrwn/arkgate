# Contributing to Arkgate

Thank you for considering a contribution. This document describes how work moves through this repository.

Every change follows the [secure coding rules](docs/secure-coding.md). They come before everything else here.

Automated contributors must follow [AGENTS.md](AGENTS.md), which defines how tasks are claimed and who merges.

## Before you start

- Read [DESIGN.md](DESIGN.md) and the records in [docs/adr/](docs/adr/).
- Check [BUILD.md](BUILD.md) to see which milestone is active.
- For anything larger than a small fix, open an issue first so the approach can be agreed before code is written.
- A change to the architecture needs a new architecture decision record. Do not edit an accepted record, supersede it with a new one.

## Branching

The project uses trunk-based development.

- `main` is protected and always releasable.
- Work happens on short-lived branches created from `main`.
- Branch names start with a type prefix:

| Prefix | Use |
| --- | --- |
| `feat/` | New capability |
| `fix/` | Bug fix |
| `docs/` | Documentation only |
| `chore/` | Tooling, CI, dependencies |
| `release/` | Release preparation |

A branch that implements a task uses the exact name written in that task, in the form `<type>/<issue number>-<short-name>`.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) and are written in English.

```
feat(engine): add GCRA limiter
fix(proxy): reject requests with duplicate Content-Length
docs: add ADR for policy snapshot distribution
```

A breaking change is marked with `!` after the type or scope and explained in the commit body.

## Pull requests

- Every change to `main` goes through a pull request, including documentation.
- One pull request carries one logical change.
- CI must pass before review.
- Pull requests are merged with squash merge. The pull request title becomes the commit subject, so it must follow the commit convention.
- New behavior needs tests. A bug fix needs a test that fails without the fix.

## Writing style

- Do not use the em dash character in documentation, comments, commit messages, or pull requests. CI rejects it in Markdown files.
- Do not add tool signatures or generated-by lines to commits, pull requests, comments, or files.
- State limitations plainly. Do not add performance or compatibility claims without a published report to link to.

## Testing

All tests must be hermetic. They run in GitHub Actions without live systems, outbound network access, or secrets. Use synthetic traffic and local fixtures only. Do not add tests that send traffic to systems you do not own.

## Versioning and releases

- Releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html), starting with the first release that contains code.
- While the version is `0.y.z`, a breaking change increases `y`.
- The configuration schema carries its own version number.
- Documents are not versioned. Their history is the git history.
- A release is cut by tagging `vX.Y.Z` on `main`. [CHANGELOG.md](CHANGELOG.md) follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Security issues

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not include secrets, tokens, or customer data in issues, pull requests, or test fixtures.

## License

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
