"""MX records, including null MX (RFC 7505)."""

from __future__ import annotations

import ipaddress

from ..findings import Severity
from . import Context

CHECK = "mx"


class DomainNotFound(Exception):
    pass


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def check_mx(ctx: Context) -> None:
    ans = ctx.resolver.mx(ctx.domain)
    if ans.status == "nxdomain":
        ctx.add("dns", "dns-domain-not-found", Severity.ERROR, f"{ctx.domain} does not exist (NXDOMAIN)")
        raise DomainNotFound(ctx.domain)
    if not ans.records:
        ctx.add(
            CHECK,
            "mx-not-found",
            Severity.WARN,
            f"No MX records on {ctx.domain}; senders fall back to its A/AAAA record. "
            "Publish a null MX (0 .) if the domain receives no mail",
        )
        return
    # RFC 7505 3: a null MX is a single MX with preference 0 and the exchange ".".
    null = (0, "") in ans.records
    if null:
        if len(ans.records) > 1:
            ctx.add(
                CHECK,
                "mx-null-with-others",
                Severity.ERROR,
                "Null MX (0 .) is published together with other MX records",
            )
        else:
            ctx.null_mx = True
            ctx.add(
                CHECK,
                "mx-null",
                Severity.INFO,
                f"{ctx.domain} publishes a null MX and accepts no mail; MTA-STS and TLS-RPT are skipped",
            )
            return
    for preference, host in ans.records:
        if not host:
            if not null:
                ctx.add(
                    CHECK,
                    "mx-target-unresolvable",
                    Severity.ERROR,
                    f"MX {preference} . points to the root name. It is not a null MX, which needs "
                    "preference 0 (RFC 7505), and no mail can be delivered to it",
                )
            continue
        if _is_ip(host):
            ctx.add(CHECK, "mx-target-is-ip", Severity.ERROR, f"MX target {host} is an IP address, not a host name")
            continue
        ctx.mx_hosts.append(host)
        if ctx.resolver.addresses(host).status != "ok":
            ctx.add(
                CHECK,
                "mx-target-unresolvable",
                Severity.ERROR,
                f"MX host {host} has no A or AAAA record",
            )
