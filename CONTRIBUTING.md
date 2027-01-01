# Contributing to Arkgate

Thank you for considering a contribution. This document describes how a change reaches this repository.

Every change follows the [secure coding rules](docs/secure-coding.md). They come before everything else here.

## How a change gets in

The maintainer develops Arkgate and publishes each version to this repository. That is why its history has few commits.

- Open an [issue](https://github.com/arkrwn/arkgate/issues) for a bug, a question or an idea.
- Open a pull request for a change. When it is accepted, the maintainer applies it, and it appears here with the next version. The changelog names you.
- For anything larger than a small fix, open an issue first, so that the approach can be agreed before code is written.

## Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) and are written in English.

```
feat(engine): add GCRA limiter
fix(proxy): reject requests with duplicate Content-Length
docs: say how a policy is tested
```

A breaking change is marked with `!` after the type or scope and explained in the commit body.

## Pull requests

- One pull request carries one logical change.
- The title follows the commit convention.
- New behavior needs tests. A bug fix needs a test that fails without the fix.
- Run the [tests of the project](README.md#run-the-tests-of-the-project) before you send it.

## Writing style

- Do not use the em dash character in documentation, comments, commit messages or pull requests. `scripts/check-docs.py` rejects it in Markdown files.
- State limitations plainly. Do not add a performance or compatibility claim without a published report to link to.

## Testing

All tests must be hermetic. They run without live systems, outbound network access or secrets. Use synthetic traffic and local fixtures only. Do not add tests that send traffic to systems you do not own.

## Versioning and releases

- Releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).
- While the version is `0.y.z`, a breaking change increases `y`.
- The configuration schema carries its own version number.
- [CHANGELOG.md](CHANGELOG.md) follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Security issues

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not include secrets, tokens or customer data in issues, pull requests or test fixtures.

## License

By contributing, you agree to section 7 of the [Arkgate License](LICENSE): you keep your copyright, and you grant the licensor the right to use your change and to license it as part of Arkgate. A rule pack for [rules/community](rules/community/) is contributed under Apache-2.0.
