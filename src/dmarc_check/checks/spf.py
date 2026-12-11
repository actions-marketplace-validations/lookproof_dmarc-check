"""SPF (RFC 7208): presence, uniqueness, syntax, lookup limits and ``all``."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from ..dns_client import normalize
from ..findings import Severity
from . import Context

CHECK = "spf"
MAX_LOOKUPS = 10
MAX_VOID_LOOKUPS = 2
# RFC 7208 4.6.4: an mx mechanism may cause at most 10 address lookups.
MAX_MX_NAMES = 10
FAMILIES = ("ip4", "ip6")
# Keep resolving past the limit so the report can say how far over it is,
# but stop eventually so a hostile record cannot make us walk forever.
HARD_CAP = 40

MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
LOOKUP_TERMS = {"include", "a", "mx", "ptr", "exists", "redirect"}
_MODIFIER = re.compile(r"^([a-z][a-z0-9_.\-]*)=(.*)$", re.IGNORECASE)
_MACRO = re.compile(r"%(?:\{[slodiphcrtv]\d*r?[.\-+,/_=]*\}|%|_|-)", re.IGNORECASE)
_LABEL = re.compile(r"^(?!-)[a-z0-9_\-]{1,63}(?<!-)$", re.IGNORECASE)
_CIDR = re.compile(r"^(?P<spec>.*?)(?:/(?P<c4>\d+))?(?://(?P<c6>\d+))?$")


def is_spf(txt: str) -> bool:
    lowered = txt.strip().lower()
    return lowered == "v=spf1" or lowered.startswith("v=spf1 ")


def _valid_domain_spec(spec: str) -> bool:
    if "%" in spec:
        # Strip valid macros and make sure nothing malformed is left.
        return "%" not in _MACRO.sub("", spec)
    labels = spec.rstrip(".").split(".")
    return len(labels) >= 2 and all(_LABEL.match(label) for label in labels)


@dataclass
class _State:
    ctx: Context
    lookups: int = 0
    void: int = 0
    stack: list[str] = field(default_factory=list)
    macros_seen: bool = False

    def report(self, fid: str, severity: Severity, message: str) -> None:
        self.ctx.add(CHECK, fid, severity, message)


@dataclass
class _Term:
    qualifier: str
    name: str
    arg: str | None


def _parse(record: str, where: str, st: _State) -> tuple[list[_Term], dict[str, str]] | None:
    """Parse an SPF record. Reports a syntax error and returns None on failure."""
    terms: list[_Term] = []
    modifiers: dict[str, str] = {}
    errors: list[str] = []
    for raw in record.split()[1:]:
        mod = _MODIFIER.match(raw)
        if mod and mod.group(1).lower() not in MECHANISMS:
            name, value = mod.group(1).lower(), mod.group(2)
            if name in modifiers and name in ("redirect", "exp"):
                errors.append(f"duplicate {name}= modifier")
            elif name in ("redirect", "exp") and not _valid_domain_spec(value):
                errors.append(f"invalid domain in {raw!r}")
            modifiers[name] = value
            continue
        qualifier = "+"
        body = raw
        if body[:1] in "+-~?":
            qualifier, body = body[0], body[1:]
        name, sep, arg = body.partition(":")
        name = name.lower()
        if "/" in name and name.split("/", 1)[0] in ("a", "mx"):
            # a/24 or mx//64 without a domain-spec
            name, cidr = name.split("/", 1)
            arg, sep = "/" + cidr, ""
        if name not in MECHANISMS:
            errors.append(f"unknown mechanism {raw!r}")
            continue
        problem = _check_arg(name, arg if (sep or arg) else None)
        if problem:
            errors.append(f"{problem} in {raw!r}")
            continue
        terms.append(_Term(qualifier, name, arg if (sep or arg) else None))
    if errors:
        st.report(
            "spf-syntax-error",
            Severity.ERROR,
            f"SPF record{where} is invalid: " + "; ".join(errors),
        )
        return None
    return terms, modifiers


def _check_arg(name: str, arg: str | None) -> str | None:
    if name == "all":
        return "all takes no argument" if arg else None
    if name in ("include", "exists"):
        if not arg:
            return f"{name} needs a domain"
        return None if _valid_domain_spec(arg) else "invalid domain"
    if name in ("a", "mx"):
        if not arg:
            return None
        m = _CIDR.match(arg)
        assert m is not None
        if m.group("c4") is not None and not 0 <= int(m.group("c4")) <= 32:
            return "invalid IPv4 prefix length"
        if m.group("c6") is not None and not 0 <= int(m.group("c6")) <= 128:
            return "invalid IPv6 prefix length"
        spec = m.group("spec")
        if spec and not _valid_domain_spec(spec):
            return "invalid domain"
        return None
    if name == "ptr":
        return None if not arg or _valid_domain_spec(arg) else "invalid domain"
    if name in ("ip4", "ip6"):
        if not arg:
            return f"{name} needs an address"
        try:
            net = ipaddress.ip_network(arg, strict=False)
        except ValueError:
            return "invalid address"
        if (name == "ip4") != (net.version == 4):
            return "address family does not match mechanism"
        return None
    return None  # pragma: no cover


def _target(arg: str | None, domain: str) -> str:
    if not arg:
        return domain
    m = _CIDR.match(arg)
    spec = m.group("spec") if m else arg
    return normalize(spec) if spec else domain


def _every_address(name: str, arg: str | None) -> bool:
    """An ip4 or ip6 term whose range is /0, so it covers every address of its family."""
    try:
        net = ipaddress.ip_network(arg or "", strict=False)
    except ValueError:
        return False
    return net.prefixlen == 0


@dataclass(frozen=True)
class _PassSource:
    """A term that lets every sender of an address family pass, and how the root reaches it."""

    domain: str
    term: str | None  # the ip4/ip6 term; None for an all mechanism
    via: str  # "root" (the record itself or a redirect target) or "include"


@dataclass
class _Verdict:
    """What a record (with its includes and redirect) does to every sender of a family."""

    results: dict[str, str] = field(default_factory=dict)  # family -> qualifier
    passes: list[_PassSource] = field(default_factory=list)
    reaches_end: bool = False  # some family is still undecided at the all, redirect or the end
    ending: str | None = None  # qualifier of the all that ends the record, own or via redirect
    complete: bool = True  # False when a redirect on the way could not be followed

    def decide(self, families: tuple[str, ...], qualifier: str, source: _PassSource) -> None:
        """The first term that matches every sender of a family gives that family's result."""
        open_families = [f for f in families if f not in self.results]
        for family in open_families:
            self.results[family] = qualifier
        if open_families and qualifier == "+":
            self.passes.append(source)

    def include(self, inner: _Verdict, qualifier: str) -> None:
        """RFC 7208 5.2: an include matches only where its target returns pass."""
        open_families = [f for f in FAMILIES if inner.results.get(f) == "+" and f not in self.results]
        for family in open_families:
            self.results[family] = qualifier
        if open_families and qualifier == "+":
            self.passes.extend(_PassSource(p.domain, p.term, "include") for p in inner.passes)

    def redirect(self, inner: _Verdict) -> None:
        """RFC 7208 6.1: the redirect target's result is the record's result."""
        open_families = [f for f in FAMILIES if f not in self.results]
        for family in open_families:
            if family in inner.results:
                self.results[family] = inner.results[family]
        if any(inner.results.get(f) == "+" for f in open_families):
            self.passes.extend(inner.passes)
        self.reaches_end = bool(open_families) and inner.reaches_end
        self.ending = inner.ending
        self.complete = inner.complete


def _fetch_spf(st: _State, target: str, via: str) -> str | None:
    """Fetch the single SPF record of an include/redirect target."""
    ans = st.ctx.resolver.txt(target)
    records = [t for t in ans.records if is_spf(t)]
    if ans.status != "ok" or not ans.records:
        st.void += 1
    if not records:
        st.report(
            "spf-include-not-found",
            Severity.ERROR,
            f"{via}:{target} has no SPF record (this is a permanent error)",
        )
        return None
    if len(records) > 1:
        st.report(
            "spf-multiple-records",
            Severity.ERROR,
            f"{via}:{target} publishes {len(records)} SPF records",
        )
        return None
    return records[0]


def _mx_term(st: _State, target: str, raw: str) -> None:
    """Count void lookups of an mx term and enforce its 10 address lookups (RFC 7208 4.6.4)."""
    ans = st.ctx.resolver.mx(target)
    hosts = [host for _, host in ans.records]
    if ans.status != "ok" or not hosts:
        st.void += 1
    elif len(hosts) > MAX_MX_NAMES:
        st.report(
            "spf-mx-too-many-records",
            Severity.ERROR,
            f"SPF {raw} points to {target}, which has {len(hosts)} MX names; an mx mechanism may "
            f"look up at most {MAX_MX_NAMES} (RFC 7208 4.6.4), so receivers return permerror",
        )
    # Void lookups limit terms, so an mx term with dead MX hosts counts once.
    elif any(not host or st.ctx.resolver.addresses(host).status != "ok" for host in hosts):
        st.void += 1


def _evaluate(st: _State, domain: str, record: str) -> _Verdict:
    """Evaluate a record left to right for every sender at once (not for one IP)."""
    where = "" if not st.stack else f" of {domain} (via {' -> '.join(st.stack)})"
    verdict = _Verdict()
    parsed = _parse(record, where, st)
    if parsed is None:
        return verdict  # a permerror decides nothing for any sender
    terms, modifiers = parsed
    # RFC 7208 5.1: a redirect is ignored when the record has an all, wherever it stands.
    has_all = any(t.name == "all" for t in terms)
    st.stack.append(domain)
    try:
        for term in terms:
            if term.name == "all":
                # The all is used only by senders that earlier terms left undecided.
                verdict.reaches_end = len(verdict.results) < len(FAMILIES)
                verdict.decide(FAMILIES, term.qualifier, _PassSource(domain, None, "root"))
                verdict.ending = term.qualifier
                # RFC 7208 5.1: mechanisms after all are never evaluated and MUST be ignored.
                return verdict
            if term.name in ("ip4", "ip6"):
                if _every_address(term.name, term.arg):
                    source = _PassSource(domain, f"{term.name}:{term.arg}", "root")
                    verdict.decide((term.name,), term.qualifier, source)
                continue
            if term.name not in LOOKUP_TERMS:
                continue
            st.lookups += 1
            if term.name == "ptr" and len(st.stack) == 1:
                st.report(
                    "spf-ptr-mechanism",
                    Severity.WARN,
                    "SPF uses the ptr mechanism, which is slow and deprecated (RFC 7208 5.5)",
                )
            if st.lookups > HARD_CAP:
                return verdict
            target = _target(term.arg, domain)
            if "%" in target:
                st.macros_seen = True
                continue
            if term.name == "include":
                inner = _descend(st, target, "include")
                if inner is not None:
                    verdict.include(inner, term.qualifier)
            elif term.name == "a":
                if st.ctx.resolver.addresses(target).status != "ok":
                    st.void += 1
            elif term.name == "exists":
                # RFC 7208 5.7: an A lookup, even when the connection is IPv6.
                if st.ctx.resolver.ipv4(target).status != "ok":
                    st.void += 1
            elif term.name == "mx":
                _mx_term(st, target, f"{term.qualifier if term.qualifier != '+' else ''}mx:{target}")
        redirect = modifiers.get("redirect")
        if redirect and not has_all:
            st.lookups += 1
            if st.lookups > HARD_CAP:
                verdict.complete = False
                return verdict
            if "%" in redirect:
                st.macros_seen = True
                verdict.complete = False
            else:
                inner = _descend(st, normalize(redirect), "redirect")
                if inner is None:
                    verdict.complete = False
                else:
                    verdict.redirect(inner)
                    return verdict
        # No all, or a redirect that was not followed: undecided senders get neutral.
        verdict.reaches_end = len(verdict.results) < len(FAMILIES)
        return verdict
    finally:
        st.stack.pop()


def _descend(st: _State, target: str, via: str) -> _Verdict | None:
    if target in st.stack:
        st.report(
            "spf-include-loop",
            Severity.ERROR,
            f"SPF {via} loop: {' -> '.join([*st.stack, target])}",
        )
        return None
    record = _fetch_spf(st, target, via)
    if record is None:
        return None
    return _evaluate(st, target, record)


def _pass_all_message(root: str, source: _PassSource) -> str:
    if source.term is not None:
        family = "IPv4" if source.term.startswith("ip4") else "IPv6"
        where = "" if source.domain == root else f" in the SPF record of {source.domain} ({source.via})"
        return f"SPF term {source.term}{where} authorises every {family} server on the internet"
    if source.via == "include":
        return f"SPF includes {source.domain}, whose +all lets every server on the internet pass"
    if source.domain != root:
        return f"SPF redirects to {source.domain}, whose +all authorises every server on the internet"
    return "SPF ends in +all, which authorises every server on the internet"


def check_spf(ctx: Context) -> None:
    ans = ctx.resolver.txt(ctx.domain)
    records = [t for t in ans.records if is_spf(t)]
    if not records:
        ctx.add(CHECK, "spf-not-found", Severity.ERROR, f"No SPF record on {ctx.domain}")
        return
    if len(records) > 1:
        ctx.add(
            CHECK,
            "spf-multiple-records",
            Severity.ERROR,
            f"{len(records)} SPF records on {ctx.domain}; there must be exactly one",
        )
        return
    st = _State(ctx)
    verdict = _evaluate(st, ctx.domain, records[0])

    for source in verdict.passes:
        ctx.add(CHECK, "spf-pass-all", Severity.ERROR, _pass_all_message(ctx.domain, source))
    if st.lookups > MAX_LOOKUPS:
        count = f"more than {HARD_CAP}" if st.lookups > HARD_CAP else str(st.lookups)
        ctx.add(
            CHECK,
            "spf-too-many-lookups",
            Severity.ERROR,
            f"SPF needs {count} DNS lookups (limit {MAX_LOOKUPS})",
        )
    if st.void > MAX_VOID_LOOKUPS:
        ctx.add(
            CHECK,
            "spf-too-many-void-lookups",
            Severity.ERROR,
            f"SPF has {st.void} void lookups (limit {MAX_VOID_LOOKUPS})",
        )
    if st.macros_seen:
        ctx.add(
            CHECK,
            "spf-macro-not-evaluated",
            Severity.INFO,
            "SPF uses macros; macro targets were counted but not resolved",
        )

    if not verdict.reaches_end:
        return  # earlier terms decide every sender, so the ending is never used
    if verdict.ending == "?":
        ctx.add(
            CHECK,
            "spf-neutral-all",
            Severity.WARN,
            "SPF ends in ?all (neutral), which gives no protection",
        )
    elif verdict.ending is None and verdict.complete:
        ctx.add(
            CHECK,
            "spf-no-all",
            Severity.INFO,
            "SPF has no all mechanism; unmatched senders default to neutral",
        )
