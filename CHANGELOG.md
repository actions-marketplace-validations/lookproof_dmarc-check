# Changelog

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
