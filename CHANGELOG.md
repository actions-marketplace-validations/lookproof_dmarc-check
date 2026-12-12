# Changelog

## Unreleased

### Added

- Action input `summary-footer` (default `true`): `false` leaves out the one-line Senderward link at the end of the job
  summary. The README says the line is there and how to turn it off.

### Changed

- README: the workflow examples and the local command come before the table of checks, and an empty
  `dkim-selectors` is stated to skip DKIM.

## 1.2.0 - 2026-12-12

### Changed

- Severities and messages come from the Lookproof findings catalog (`src/dmarc_check/catalog.json`), the one the
  Lookproof API uses. Three deliberate exceptions stay errors (the catalog says warning): `spf-not-found` and
  `dmarc-not-found`, so the default `--fail-on error` still fails a build for a domain without SPF or DMARC;
  `dkim-not-found`, because you named the selector; and DNS timeouts and failures and internal errors, so a check
  that could not run never passes. `dkim-weak-key` and `dmarc-rua-external-destination` are not in the catalog and
  keep their own severity and message.
- Severity changes:
  - `dkim-key-too-short`: error → warn
  - `spf-no-all`, `mtasts-mode-testing`: info → warn
  - `dmarc-policy-none`, `dmarc-partial-pct`, `dmarc-testing-mode`, `mtasts-mode-none`: warn → info

  With the default `--fail-on error`, a DKIM key under 1024 bits no longer fails the build. `spf-no-all` and
  `mtasts-mode-testing` now fail a build that uses `--fail-on warn`; `dmarc-policy-none`, `dmarc-partial-pct`,
  `dmarc-testing-mode` and `mtasts-mode-none` no longer do. Use `--fail-on warn,dmarc-policy-none` (or any other
  finding id) to keep a finding failing.
- `message` is the catalog text; what the check found (values, names) is the new `detail` field, shown under the
  message in text output and after it in the job summary and annotations. JSON also has the catalog `code`.
- The `pct` text follows RFC 9989: receivers that follow it ignore `pct`.

### Added

- `spf-softfail-all` (info): the SPF record ends in `~all`.

## 1.1.1 - 2026-12-12

### Fixed

- A domain must be a hostname: letters, digits and hyphens in each label (after IDNA), and not an IP address.
  Anything else is rejected as invalid arguments before a DNS query is made.
- An error message quotes at most the first 80 characters of a rejected value.
- `--timeout` must be a finite number above 0 and at most 30 seconds.
- An invalid `--resolver` (or the action's `resolver` input) is reported as invalid arguments (exit code `2`) instead
  of a traceback.

## 1.1.0 - 2026-12-04

### Changed

- SPF is evaluated like a receiver does (RFC 7208): the first `all` wins and terms after it are followed but not
  counted. `+all` reached through `include` or `redirect`, and `ip4`/`ip6` with a `/0` prefix, are reported as
  `spf-pass-all`. A `?all` inside an include is not a finding.
- SPF: `mx` with more than 10 MX names is a permerror, void lookups are counted per term (also for MX hosts without
  an address), and `exists` only looks up A records.
- DMARC: the policy is found with the tree walk from RFC 9989 section 4.10 (`sp` for subdomains).
- DMARC: `rua`/`ruf` addresses outside the organizational domain need an authorization record at
  `<domain>._report._dmarc.<host>` (RFC 9990, RFC 9991).
- MX: a null MX counts only with preference 0 (RFC 7505).
- MTA-STS: a repeated policy field keeps its first value (RFC 8461).

### Security

- GitHub Action: `github-token` is only passed to the check when `create-issue` is on, and the GitHub API URL must
  use https because the token is sent in the `Authorization` header.
- GitHub Action: only the hash-pinned `dnspython` (`action-requirements.txt`) is installed, and `dmarc_check` runs
  from the action checkout, so nothing else is resolved from PyPI at run time.

## 1.0.0 - 2026-11-16

First release: CLI and GitHub Action for SPF, DMARC, DKIM, MX, MTA-STS and TLS-RPT checks.
