# Security Policy

## Supported versions

Security fixes are provided for the latest minor version and shipped as patch releases. Until the first release only `main` is maintained. [How releases are built and verified](docs/release.md) explains how to check what you installed.

## Reporting a vulnerability

Please do not open a public issue, pull request, or discussion for a suspected vulnerability.

Report it privately through GitHub: open the [Security tab](https://github.com/arkrwn/arkgate/security) of the repository, choose **Report a vulnerability** and fill in the form. Only the maintainers can read such a report. If that option is not available, open a public issue that only asks the maintainers for a private contact channel, without any technical detail.

Include as much of the following as you can:

- The affected version or commit
- The deployment mode and relevant configuration, with secrets removed
- A description of the impact
- Steps to reproduce using a local setup

## What to expect

- An acknowledgement of your report
- An assessment of severity and affected versions
- A fix developed in private and released as a patch, followed by a public advisory
- Credit in the advisory if you want it

## Scope

In scope:

- Bypass of a rule, rate limit, or block decision
- Request smuggling or parsing differences between Arkgate and an upstream
- Spoofing of client identity
- Compromise of the admin API, web UI, or policy distribution
- Leakage of secrets into logs or metrics
- Denial of service through crafted requests or configuration

Out of scope:

- Findings that require testing against systems you do not own or operate
- Volumetric network layer attacks
- Issues in third party dependencies without a demonstrated impact on Arkgate

## Safe testing

Test only against your own local deployment. Do not test against production systems of other parties.
