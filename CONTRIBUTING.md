# Contributing

Thanks for helping improve dmarc-check.

## Issues

Open an issue for bugs, wrong results or ideas. For a wrong result, include
the DNS records involved (copied as text) and the output you got. Use
example.com, example.net or example.org in place of real domains.

Security issues go by email instead; see [SECURITY.md](SECURITY.md).

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep the change small and focused on one thing.
3. Add or update tests for the behaviour you change.
4. Update `README.md` and `CHANGELOG.md` if users will notice the change.
5. Open a pull request that explains what changed and why.

## Tests

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest
```

Unit tests use mocked DNS and must not depend on the network.

## No real domains

Tests, examples, issues and documentation use only example.com,
example.net and example.org (and their subdomains). Do not add real
domain names or real DNS records copied from someone else's domain.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
