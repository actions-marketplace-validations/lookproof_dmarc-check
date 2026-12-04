# Dependency licenses

Scan date: 2026-12-04. Scanned commit: `eb310ee` (`main`).

## Method

- Tool: `pip-licenses 6.0.1` (`--from=mixed --format=markdown --with-urls`), installed in a throw-away virtual
  environment next to `pip install -e ".[dev]"`. It is not part of `pyproject.toml`, and no dependency was changed.
- Only package metadata was read. The only network access was the package index during installation.
- There is no `package.json`, so no npm scan applies. The GitHub Action is a composite action that installs the
  hash-pinned `action-requirements.txt` and runs `dmarc_check` from the action checkout.
- Flagged: GPL, AGPL, LGPL, SSPL, BUSL, Commons Clause, unknown or missing license.

## Runtime dependencies (shipped to users)

| Package | Version | License | Used how | Obligation |
|---|---|---|---|---|
| dnspython | 2.9.2 (Python 3.11+), 2.8.0 (Python 3.10) | ISC | Installed from PyPI as a dependency of the CLI, or from `action-requirements.txt` by the Action | Keep the copyright and permission notice when redistributing it. We do not vendor or bundle it. |

dnspython is the only runtime dependency (`dependencies = ["dnspython>=2.6,<3"]`). Both pinned versions in
`action-requirements.txt` are ISC-licensed, which is permissive and compatible with MIT.

## Development and test dependencies (never distributed)

| Package | Version | License | Flag |
|---|---|---|---|
| pytest | 9.2.0 | MIT | – |
| pytest-cov | 7.1.0 | MIT | – |
| coverage | 7.18.0 | Apache-2.0 | – |
| pluggy | 1.7.0 | MIT | – |
| iniconfig | 2.3.1 | MIT | – |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | – |
| Pygments | 2.21.0 | BSD-2-Clause | – |
| ruff | 0.17.6 | MIT | – |
| mypy | 2.4.1 | MIT | – |
| mypy_extensions | 1.2.0 | MIT | – |
| ast_serialize | 0.13.1 | MIT | – |
| librt | 0.17.0 | MIT | – |
| typing_extensions | 4.16.0 | PSF-2.0 | – |
| pathspec | 1.1.1 | MPL-2.0 | Weak copyleft (see below) |

### Findings

Only one package matched the flag list.

- **pathspec 1.1.1, MPL-2.0.** It is a transitive dependency of `mypy`, used only in CI and local type checks.
  It is not in the wheel, the sdist or the Action, so nothing is distributed. Even if it were, MPL-2.0 is
  file-level copyleft and only applies to modified MPL files. No action is required, and no replacement issue is
  needed.

No package is GPL, AGPL, LGPL, SSPL, BUSL, Commons Clause, unlicensed or of unknown license.

## The project's own license

- `LICENSE` exists (MIT, copyright 2026 Lookproof).
- `pyproject.toml` declares `license = "MIT"` and `license-files = ["LICENSE"]`, which matches the file.
- The sdist includes `LICENSE` (`[tool.hatch.build.targets.sdist]`).
- MIT is compatible with the only runtime dependency (ISC).

## Conclusion

The distributed code (the package and the Action) depends on one ISC-licensed library, and the project is MIT.
There are no copyleft obligations from anything we ship. The single weak-copyleft package (pathspec, MPL-2.0) is a
dev-only transitive dependency. To our knowledge no dependency imposes terms that conflict with the MIT license.

Re-run the scan when `dependencies` or `action-requirements.txt` change:

```
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]" pip-licenses
pip-licenses --from=mixed --format=markdown --with-urls
```
