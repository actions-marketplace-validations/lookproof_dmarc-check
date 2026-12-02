"""DMARC (RFC 9989): policy discovery, uniqueness, policy, pct and reporting.

The record that applies comes from the DNS tree walk of RFC 9989 4.10: _dmarc at the domain,
then at each parent, at most eight queries. Report addresses outside the organizational domain
are checked for the authorisation record of RFC 9990 4 (rua) and RFC 9991 5 (ruf).
"""

from __future__ import annotations

import re

from ..findings import Severity
from . import Context, parse_tags

MAX_WALK_QUERIES = 8  # RFC 9989 4.10
MAX_NAME_LENGTH = 253

CHECK = "dmarc"
POLICIES = {"none", "quarantine", "reject"}
KNOWN_TAGS = {"v", "p", "sp", "np", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "t", "psd"}
_MAILTO = re.compile(r"^mailto:[^@\s]+@[^@\s]+\.[^@\s]+(?:!\d+[kmgt]?)?$", re.IGNORECASE)


def _is_dmarc(txt: str) -> bool:
    first = txt.split(";", 1)[0].replace(" ", "").lower()
    return first == "v=dmarc1"


def walk_targets(domain: str) -> list[str]:
    """The names a tree walk queries below _dmarc, longest first (RFC 9989 4.10)."""
    labels = domain.split(".")
    rest = labels[1:] if len(labels) <= MAX_WALK_QUERIES else labels[-(MAX_WALK_QUERIES - 1) :]
    targets = [domain]
    while rest:
        targets.append(".".join(rest))
        rest = rest[1:]
    return targets


def _records(ctx: Context, domain: str) -> list[str]:
    name = "_dmarc." + domain
    if len(name) > MAX_NAME_LENGTH:
        return []  # cannot exist in DNS
    return [t for t in ctx.resolver.txt(name).records if _is_dmarc(t)]


def _first_values(record: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for key, value in parse_tags(record)[0]:
        values.setdefault(key.lower(), value)
    return values


def check_dmarc(ctx: Context) -> None:
    domain = ctx.domain
    found: list[tuple[str, str, str | None]] = []  # (domain, record, psd y/n)
    own_discarded = False
    for target in walk_targets(domain):
        records = _records(ctx, target)
        if len(records) > 1:
            # RFC 9989 4.10 step 2: all of them are discarded, and the walk goes on.
            if target == domain:
                own_discarded = True
                ctx.add(
                    CHECK,
                    "dmarc-multiple-records",
                    Severity.ERROR,
                    f"{len(records)} DMARC records at _dmarc.{domain}; receivers ignore all of them",
                )
            continue
        if records:
            psd = _first_values(records[0]).get("psd", "").lower()
            found.append((target, records[0], psd if psd in ("y", "n") else None))
            if psd in ("y", "n"):
                break  # the walk stops at a psd tag

    org = _organizational_domain(domain, found)
    chosen = _policy_record(domain, org, found)
    if chosen is None:
        if not own_discarded:
            where = f"_dmarc.{domain}" if domain == org else f"_dmarc.{domain} or any parent domain"
            ctx.add(CHECK, "dmarc-not-found", Severity.ERROR, f"No DMARC record at {where}")
        return
    _check_record(ctx, chosen[0], chosen[1], org)


def _organizational_domain(domain: str, found: list[tuple[str, str, str | None]]) -> str:
    """RFC 9989 4.10.2; the walk stops at a psd tag, so only the last record can carry one."""
    if not found:
        return domain
    last_domain, _, psd = found[-1]
    if psd == "y" and last_domain != domain:
        labels = domain.split(".")
        return ".".join(labels[-(len(last_domain.split(".")) + 1) :])
    return last_domain


def _policy_record(domain: str, org: str, found: list[tuple[str, str, str | None]]) -> tuple[str, str] | None:
    """RFC 9989 4.10.1: the domain's record, else the organizational domain's, else the PSD's."""
    by_domain = {d: r for d, r, _ in found}
    for name in (domain, org):
        if name in by_domain:
            return name, by_domain[name]
    if found and found[-1][2] == "y":
        return found[-1][0], found[-1][1]
    return None


def _within(host: str, org: str) -> bool:
    return host == org or host.endswith("." + org)


def _check_external(ctx: Context, tag: str, uri: str, record_domain: str, org: str) -> None:
    """RFC 9990 4 (rua) and RFC 9991 5 (ruf): an external destination must authorise the domain."""
    address = uri.split(":", 1)[1].split("!", 1)[0]
    host = address.rsplit("@", 1)[1].rstrip(".").lower()
    if _within(host, org):
        return
    name = f"{record_domain}._report._dmarc.{host}"
    if len(name) > MAX_NAME_LENGTH:
        ctx.add(
            CHECK,
            "dmarc-rua-external-destination",
            Severity.WARN,
            f"{tag} destination {address} is outside {org}, and {name} is too long for DNS, "
            "so receivers cannot verify it and ignore this address",
        )
        return
    authorised = [t for t in ctx.resolver.txt(name).records if _is_dmarc(t)]
    if not authorised:
        ctx.add(
            CHECK,
            "dmarc-rua-external-destination",
            Severity.WARN,
            f"{tag} destination {address} is outside {org}, and {host} has not authorised reports "
            f"for {record_domain}: no v=DMARC1 record at {name}. Receivers ignore this address",
        )
        return
    override = _first_values(authorised[0]).get(tag, "")
    for other in filter(None, (u.strip() for u in override.split(","))):
        other_host = other.split("!", 1)[0].rsplit("@", 1)[-1].rstrip(".").lower()
        if other_host != host:
            ctx.add(
                CHECK,
                "dmarc-rua-external-destination",
                Severity.WARN,
                f"{name} replaces {tag} with {other} on another host ({other_host}); "
                f"receivers send no report to {address} or to the replacement",
            )


def _check_record(ctx: Context, record_domain: str, record: str, org: str) -> None:
    name = "_dmarc." + record_domain
    inherited = record_domain != ctx.domain
    if inherited:
        ctx.add(
            CHECK,
            "dmarc-inherited",
            Severity.INFO,
            f"No DMARC record at _dmarc.{ctx.domain}; the record at {name} applies to it",
        )
    tags, bad = parse_tags(record)
    keys = [k.lower() for k, _ in tags]
    values = {k.lower(): v for k, v in tags}
    problems = [f"malformed tag {b!r}" for b in bad]
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    problems += [f"duplicate tag {k}=" for k in dupes]
    for tag in ("adkim", "aspf"):
        if tag in values and values[tag].lower() not in ("r", "s"):
            problems.append(f"{tag}={values[tag]} must be r or s")
    pct: int | None = None
    if "pct" in values:
        try:
            pct = int(values["pct"])
            if not 0 <= pct <= 100:
                raise ValueError
        except ValueError:
            problems.append(f"pct={values['pct']} must be an integer from 0 to 100")
            pct = None
    if problems:
        message = f"DMARC record at {name} is invalid: " + "; ".join(problems)
        ctx.add(CHECK, "dmarc-syntax-error", Severity.ERROR, message)

    p = values.get("p", "").lower()
    if "p" not in values:
        ctx.add(CHECK, "dmarc-invalid-policy", Severity.ERROR, "DMARC record has no p= tag")
    elif p not in POLICIES:
        ctx.add(
            CHECK,
            "dmarc-invalid-policy",
            Severity.ERROR,
            f"p={values['p']} is not none, quarantine or reject",
        )
    elif p == "none" and not inherited:
        ctx.add(
            CHECK,
            "dmarc-policy-none",
            Severity.WARN,
            "DMARC policy is p=none: spoofed mail is reported but still delivered",
        )
    if inherited and p in POLICIES:
        # RFC 9989 4.10.1: for an existing subdomain, sp applies, else p.
        applied = "sp" if values.get("sp", "").lower() in POLICIES else "p"
        if values[applied].lower() == "none":
            ctx.add(
                CHECK,
                "dmarc-policy-none",
                Severity.WARN,
                f"The policy that applies to {ctx.domain} is {applied}=none (from {name}): "
                "spoofed mail is reported but still delivered",
            )

    for tag in ("sp", "np"):
        if tag not in values or (inherited and tag == "sp"):
            continue
        value = values[tag].lower()
        if value not in POLICIES:
            ctx.add(
                CHECK,
                "dmarc-invalid-policy",
                Severity.ERROR,
                f"{tag}={values[tag]} is not none, quarantine or reject",
            )
        elif value == "none" and p in ("quarantine", "reject"):
            what = "subdomains" if tag == "sp" else "non-existent subdomains"
            ctx.add(
                CHECK,
                "dmarc-subdomain-policy-none",
                Severity.WARN,
                f"{tag}=none leaves {what} unprotected although p={p}",
            )

    if pct is not None and pct < 100:
        ctx.add(
            CHECK,
            "dmarc-partial-pct",
            Severity.WARN,
            f"pct={pct}: the policy only applies to {pct}% of failing mail",
        )
    if values.get("t", "").lower() == "y":
        ctx.add(
            CHECK,
            "dmarc-testing-mode",
            Severity.WARN,
            "t=y: receivers are asked to apply a less strict policy (testing mode)",
        )

    if not values.get("rua"):
        ctx.add(
            CHECK,
            "dmarc-no-rua",
            Severity.INFO,
            "No rua= tag: you will not receive aggregate DMARC reports",
        )
    for tag in ("rua", "ruf"):
        for uri in filter(None, (u.strip() for u in values.get(tag, "").split(","))):
            if not _MAILTO.match(uri):
                ctx.add(
                    CHECK,
                    "dmarc-invalid-report-uri",
                    Severity.WARN,
                    f"{tag} URI {uri!r} is not a valid mailto: address",
                )
            else:
                _check_external(ctx, tag, uri, record_domain, org)

    unknown = [k for k in dict.fromkeys(keys) if k not in KNOWN_TAGS]
    if unknown:
        ctx.add(
            CHECK,
            "dmarc-unknown-tag",
            Severity.INFO,
            "Unknown DMARC tag(s) ignored by receivers: " + ", ".join(unknown),
        )
