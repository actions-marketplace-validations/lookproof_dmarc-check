"""Finding model and the registry of every finding id this tool can emit."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from importlib.resources import files

FINDINGS_BASE_URL = "https://lookproof.dev/findings/"


class Severity(str, Enum):
    ERROR = "error"
    WARN = "warn"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "warn": 1, "error": 2}[self.value]


# Finding id -> slug of the page on lookproof.dev/findings/ that explains it.
# Only slugs that exist in https://lookproof.dev/sitemap.xml may be used here;
# tests/test_links.py verifies that against the live sitemap.
REGISTRY: dict[str, str] = {
    # DNS / engine
    "dns-domain-not-found": "dns-domain-not-found",
    "dns-resolver-failure": "dns-resolver-failure",
    "dns-resolver-timeout": "dns-resolver-timeout",
    "check-internal-error": "check-internal-error",
    # SPF
    "spf-not-found": "spf-not-found",
    "spf-multiple-records": "spf-multiple-records",
    "spf-syntax-error": "spf-syntax-error",
    "spf-too-many-lookups": "spf-too-many-lookups",
    "spf-too-many-void-lookups": "spf-too-many-void-lookups",
    "spf-mx-too-many-records": "spf-too-many-lookups",
    "spf-pass-all": "spf-pass-all",
    "spf-neutral-all": "spf-neutral-all",
    "spf-softfail-all": "spf-softfail-all",
    "spf-no-all": "spf-no-all",
    "spf-include-not-found": "spf-include-not-found",
    "spf-include-loop": "spf-include-loop",
    "spf-ptr-mechanism": "spf-ptr-mechanism",
    "spf-macro-not-evaluated": "spf-macro-not-evaluated",
    # DMARC
    "dmarc-not-found": "dmarc-not-found",
    "dmarc-multiple-records": "dmarc-multiple-records",
    "dmarc-syntax-error": "dmarc-syntax-error",
    "dmarc-invalid-policy": "dmarc-invalid-policy",
    "dmarc-policy-none": "dmarc-policy-none",
    "dmarc-subdomain-policy-none": "spoof-subdomains-unprotected",
    "dmarc-partial-pct": "dmarc-partial-pct",
    "dmarc-testing-mode": "dmarc-testing-mode",
    "dmarc-no-rua": "dmarc-no-rua",
    "dmarc-invalid-report-uri": "dmarc-invalid-report-uri",
    "dmarc-unknown-tag": "dmarc-unknown-tag",
    "dmarc-inherited": "dmarc-inherited",
    "dmarc-rua-external-destination": "dmarc-rua-external-destination",
    # DKIM
    "dkim-not-found": "dkim-not-found",
    "dkim-multiple-records": "dkim-multiple-records",
    "dkim-syntax-error": "dkim-syntax-error",
    "dkim-invalid-key": "dkim-invalid-key",
    "dkim-key-revoked": "dkim-key-revoked",
    "dkim-weak-key": "dkim-weak-key",
    "dkim-key-too-short": "dkim-weak-key",
    "dkim-testing-mode": "dkim-testing-mode",
    # MX
    "mx-not-found": "mx-not-found",
    "mx-null": "mx-null",
    "mx-null-with-others": "mx-null-with-others",
    "mx-target-is-ip": "mx-target-is-ip",
    "mx-target-unresolvable": "mx-target-unresolvable",
    # MTA-STS
    "mtasts-not-found": "mtasts-not-found",
    "mtasts-multiple-records": "mtasts-multiple-records",
    "mtasts-invalid-record": "mtasts-invalid-record",
    "mtasts-policy-unavailable": "mtasts-policy-unavailable",
    "mtasts-invalid-policy": "mtasts-invalid-policy",
    "mtasts-mode-none": "mtasts-mode-none",
    "mtasts-mode-testing": "mtasts-mode-testing",
    "mtasts-low-max-age": "mtasts-low-max-age",
    "mtasts-mx-not-covered": "mtasts-mx-not-covered",
    "mtasts-mx-not-covered-testing": "mtasts-mx-not-covered-testing",
    # TLS-RPT
    "tlsrpt-not-found": "tlsrpt-not-found",
    "tlsrpt-invalid": "tlsrpt-invalid",
}


# Severity and message of every finding come from Lookproof's findings catalog (the same catalog the
# Lookproof API uses), copied into catalog.json. The check's own text, with the values it found, is the
# finding's detail.
_CATALOG = json.loads(files(__package__).joinpath("catalog.json").read_text(encoding="utf-8"))
CATALOG: dict[str, dict[str, str]] = _CATALOG["findings"]

# Deliberately stricter than the catalog (which says warning), so the default --fail-on error fails a
# CI build for a domain without SPF or DMARC.
CI_ERRORS: frozenset[str] = frozenset({"spf-not-found", "dmarc-not-found"})

# The user named the DKIM selector, so a missing key for it is a real error (the catalog says warning).
USER_SELECTOR_ERRORS: frozenset[str] = frozenset({"dkim-not-found"})

# A check that could not run (DNS timeout or failure, internal error) is an error here, so it never
# passes silently; the catalog says warning.
INCOMPLETE_ERRORS: frozenset[str] = frozenset({"dns-resolver-timeout", "dns-resolver-failure", "check-internal-error"})

# Findings this tool has and the catalog does not: severity and message are kept here.
LOCAL: dict[str, dict[str, str]] = {
    # The catalog's DKIM_WEAK_KEY is a key under 1024 bits (dkim-key-too-short here); this one is 1024 to 2047.
    "dkim-weak-key": {"severity": "warn", "message": "The RSA key is shorter than 2048 bits."},
    "dmarc-rua-external-destination": {
        "severity": "warn",
        "message": "A DMARC report address on another domain has not authorised reports, so receivers ignore it.",
    },
}


def severity_of(fid: str) -> Severity:
    if fid in CI_ERRORS or fid in USER_SELECTOR_ERRORS or fid in INCOMPLETE_ERRORS:
        return Severity.ERROR
    return Severity((LOCAL.get(fid) or CATALOG[fid])["severity"])


def message_of(fid: str) -> str:
    return (LOCAL.get(fid) or CATALOG[fid])["message"]


def code_of(fid: str) -> str | None:
    """The finding's code in the Lookproof catalog and API (e.g. MX_NULL for mx-null), if it has one."""
    entry = CATALOG.get(fid)
    return entry["code"] if entry else None


@dataclass(frozen=True)
class Finding:
    id: str
    severity: Severity
    check: str
    message: str
    domain: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.id not in REGISTRY:
            raise ValueError(f"unregistered finding id: {self.id}")

    @property
    def text(self) -> str:
        """Message and detail on one line."""
        return f"{self.message} {self.detail}".strip()

    @property
    def url(self) -> str:
        return FINDINGS_BASE_URL + REGISTRY[self.id]

    def to_dict(self) -> dict[str, str | None]:
        return {
            "id": self.id,
            "code": code_of(self.id),
            "severity": self.severity.value,
            "check": self.check,
            "domain": self.domain,
            "message": self.message,
            "detail": self.detail,
            "url": self.url,
        }
