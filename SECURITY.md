# Security Policy

Report vulnerabilities privately so maintainers can fix them before public disclosure.
Maintainers handle a confirmed report as a GitHub draft security advisory.

## Supported Versions

| Version                         | Supported          |
| ------------------------------- | ------------------ |
| latest commit on `master`       | :white_check_mark: |

This module has no tagged release.
Security fixes land on `master`.
Upgrade to the latest commit on `master` when a fix is published.

## Reporting a Vulnerability

Report security vulnerabilities privately.
Use a private channel.
Public issues, pull requests, and discussions stay closed for a suspected vulnerability.

Preferred channels, in order:

1. **GitHub Private Vulnerability Reporting** on [italia/spid-go](https://github.com/italia/spid-go/security/advisories/new), when the repository offers the **Report a vulnerability** button.
2. **Email** to `team-developers@teamdigitale.governo.it` if private reporting is unavailable or you cannot use GitHub.

Include as much of the following as you can:

- Affected component and commit (`github.com/italia/spid-go`).
- Steps to reproduce, or a proof of concept.
- Impact on confidentiality, integrity, or availability, and who is affected.
- Optional suggested fix.

Keep the report and any proof of concept private until the maintainers publish a security advisory.

The maintainers will verify the issue and contact you on how it will be handled.

## Scope

This policy covers the Go package in this repository, including:

- Identity Provider metadata parsing.
- SP metadata generation.
- AuthnRequest generation and Response or Assertion validation.
- SP-initiated and third-party-initiated logout.
- XML signature verification used by those flows.

Out of scope: vulnerabilities that exist only in a third-party dependency with no exploit path through this package, and issues that exist only because a deployment uses weak key material or skips signature checks.
A dependency CVE that affects users of this project may still be reported so the pin can be tightened.
The `example/` demo is in scope when the issue is in this repository's code.

## Handling a report

When a report is accepted, maintainers open a draft GitHub security advisory.
Discussion and the fix stay in that draft and, when needed, in a temporary private fork.
The reporter is credited on the advisory.
GitHub may assign a CVE identifier.

When the fix is ready, maintainers publish the advisory and name the patched commit.
Users should upgrade to that commit.
If a tagged release exists at publication time, the advisory names that release as the patched version.

## Coordinated disclosure

Please wait for the published advisory before sharing details of the vulnerability.
If a vulnerability is being exploited, maintainers cooperate with the competent CSIRT under coordinated disclosure.
