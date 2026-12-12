from __future__ import annotations

import pytest

from dmarc_check.checks.dmarc import check_dmarc
from dmarc_check.findings import Severity

from .conftest import ids

GOOD = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"


def run(dns, make_ctx, *records: str):
    dns.txt_records["_dmarc.example.com"] = list(records)
    ctx = make_ctx()
    check_dmarc(ctx)
    return ctx


def test_good_record(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, GOOD)) == []


def test_good_record_with_all_tags(dns, make_ctx) -> None:
    record = (
        "v=DMARC1; p=quarantine; sp=reject; np=reject; pct=100; adkim=s; aspf=r; fo=1; "
        "rua=mailto:a@example.com,mailto:b@example.net!10m; ruf=mailto:f@example.com"
    )
    dns.txt_records["example.com._report._dmarc.example.net"] = ["v=DMARC1"]
    assert ids(run(dns, make_ctx, record)) == []


def test_not_found(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, "v=spf1 -all")) == ["dmarc-not-found"]


def test_not_found_nxdomain(make_ctx) -> None:
    ctx = make_ctx()
    check_dmarc(ctx)
    assert ids(ctx) == ["dmarc-not-found"]


def test_multiple(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, GOOD, "v=DMARC1; p=none")) == ["dmarc-multiple-records"]


def test_missing_p(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, "v=DMARC1; rua=mailto:d@example.com")) == ["dmarc-invalid-policy"]


def test_invalid_p(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, "v=DMARC1; p=block; rua=mailto:d@example.com")) == ["dmarc-invalid-policy"]


@pytest.mark.parametrize("tag", ["sp", "np"])
def test_invalid_sp_np(dns, make_ctx, tag: str) -> None:
    assert ids(run(dns, make_ctx, f"{GOOD}; {tag}=maybe")) == ["dmarc-invalid-policy"]


def test_policy_none(dns, make_ctx) -> None:
    ctx = run(dns, make_ctx, "v=DMARC1; p=none; rua=mailto:d@example.com")
    assert ids(ctx) == ["dmarc-policy-none"]
    assert ctx.findings[0].severity is Severity.INFO


@pytest.mark.parametrize("tag", ["sp", "np"])
def test_subdomain_policy_none(dns, make_ctx, tag: str) -> None:
    ctx = run(dns, make_ctx, f"{GOOD}; {tag}=none")
    assert ids(ctx) == ["dmarc-subdomain-policy-none"]
    assert ctx.findings[0].url == "https://lookproof.dev/findings/spoof-subdomains-unprotected"


def test_sp_none_with_p_none_only_reports_p(dns, make_ctx) -> None:
    ctx = run(dns, make_ctx, "v=DMARC1; p=none; sp=none; rua=mailto:d@example.com")
    assert ids(ctx) == ["dmarc-policy-none"]


def test_partial_pct(dns, make_ctx) -> None:
    ctx = run(dns, make_ctx, f"{GOOD}; pct=25")
    assert ids(ctx) == ["dmarc-partial-pct"]
    assert ctx.findings[0].severity is Severity.INFO
    assert "RFC 9989" in ctx.findings[0].message and "only applies" not in ctx.findings[0].detail


@pytest.mark.parametrize("pct", ["abc", "101", "-1"])
def test_bad_pct(dns, make_ctx, pct: str) -> None:
    assert ids(run(dns, make_ctx, f"{GOOD}; pct={pct}")) == ["dmarc-syntax-error"]


def test_testing_mode(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, f"{GOOD}; t=y")) == ["dmarc-testing-mode"]


def test_no_rua(dns, make_ctx) -> None:
    ctx = run(dns, make_ctx, "v=DMARC1; p=reject")
    assert ids(ctx) == ["dmarc-no-rua"]
    assert ctx.findings[0].severity is Severity.INFO


@pytest.mark.parametrize("uri", ["https://example.com/report", "mailto:nope", "dmarc@example.com"])
def test_invalid_report_uri(dns, make_ctx, uri: str) -> None:
    assert ids(run(dns, make_ctx, f"v=DMARC1; p=reject; rua={uri}")) == ["dmarc-invalid-report-uri"]


@pytest.mark.parametrize(
    "record",
    ["v=DMARC1; p=reject; adkim=x; rua=mailto:d@example.com", f"{GOOD}; p=reject", f"{GOOD}; garbage"],
)
def test_syntax_errors(dns, make_ctx, record: str) -> None:
    assert "dmarc-syntax-error" in ids(run(dns, make_ctx, record))


def test_unknown_tag(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, f"{GOOD}; foo=bar")) == ["dmarc-unknown-tag"]


def test_whitespace_and_case_tolerated(dns, make_ctx) -> None:
    assert ids(run(dns, make_ctx, "v = DMARC1 ;p=Reject; rua=MAILTO:d@example.com;")) == []


def test_multiple_at_domain_does_not_also_report_not_found(dns, make_ctx) -> None:
    ctx = run(dns, make_ctx, GOOD, GOOD)
    assert ids(ctx) == ["dmarc-multiple-records"]


# RFC 9989 4.10: policy discovery walks up the tree when the domain has no record.


def sub(dns, make_ctx, *, domain: str = "mail.example.com"):
    ctx = make_ctx(domain=domain)
    check_dmarc(ctx)
    return ctx


def test_subdomain_inherits_organizational_policy(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.example.com"] = [GOOD]
    ctx = sub(dns, make_ctx)
    assert ids(ctx) == ["dmarc-inherited"]
    assert ctx.findings[0].severity is Severity.INFO
    assert "_dmarc.example.com" in ctx.findings[0].detail
    assert ctx.findings[0].url == "https://lookproof.dev/findings/dmarc-inherited"


def test_inherited_policy_uses_sp(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.example.com"] = [f"{GOOD}; sp=none"]
    ctx = sub(dns, make_ctx)
    assert ids(ctx) == ["dmarc-inherited", "dmarc-policy-none"]
    assert "sp=none" in ctx.findings[1].detail


def test_inherited_policy_falls_back_to_p(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=none; rua=mailto:d@example.com"]
    ctx = sub(dns, make_ctx)
    assert ids(ctx) == ["dmarc-inherited", "dmarc-policy-none"]


def test_inherited_sp_reject_overrides_p_none(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=none; sp=reject; rua=mailto:d@example.com"]
    assert ids(sub(dns, make_ctx)) == ["dmarc-inherited"]


def test_walk_skips_empty_levels_and_queries_parents(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.example.com"] = [GOOD]
    ctx = sub(dns, make_ctx, domain="a.b.c.example.com")
    assert ids(ctx) == ["dmarc-inherited"]
    queried = [name for rdtype, name in dns.queries if rdtype == "TXT"]
    assert queried[:4] == [
        "_dmarc.a.b.c.example.com",
        "_dmarc.b.c.example.com",
        "_dmarc.c.example.com",
        "_dmarc.example.com",
    ]


def test_walk_makes_at_most_eight_queries(dns, make_ctx) -> None:
    domain = "l1.l2.l3.l4.l5.l6.l7.l8.l9.example.com"
    ctx = sub(dns, make_ctx, domain=domain)
    assert ids(ctx) == ["dmarc-not-found"]
    queried = [name for rdtype, name in dns.queries if rdtype == "TXT"]
    assert len(queried) == 8
    assert queried[0] == f"_dmarc.{domain}"
    # From more than eight labels the walk jumps to the last seven.
    assert queried[1] == "_dmarc.l5.l6.l7.l8.l9.example.com"


def test_own_record_wins_over_parent(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.mail.example.com"] = ["v=DMARC1; p=none; rua=mailto:d@example.com"]
    dns.txt_records["_dmarc.example.com"] = [GOOD]
    assert ids(sub(dns, make_ctx)) == ["dmarc-policy-none"]


def test_multiple_records_are_discarded_and_walk_goes_on(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.mail.example.com"] = [GOOD, GOOD]
    dns.txt_records["_dmarc.example.com"] = [GOOD]
    assert ids(sub(dns, make_ctx)) == ["dmarc-multiple-records", "dmarc-inherited"]


def test_walk_stops_at_psd_n(dns, make_ctx) -> None:
    # psd=n marks example.com as the organizational domain; nothing above it is asked.
    dns.txt_records["_dmarc.example.com"] = [f"{GOOD}; psd=n"]
    ctx = sub(dns, make_ctx)
    assert ids(ctx) == ["dmarc-inherited"]
    assert ("TXT", "_dmarc.com") not in dns.queries


def test_psd_policy_applies_below_organizational_domain(dns, make_ctx) -> None:
    # A public suffix operator's record (psd=y) applies when the org domain has none.
    dns.txt_records["_dmarc.example"] = ["v=DMARC1; p=reject; psd=y; rua=mailto:d@psd.example"]
    ctx = sub(dns, make_ctx, domain="mail.org.example")
    assert ids(ctx)[0] == "dmarc-inherited"
    assert "_dmarc.example" in ctx.findings[0].detail


def test_parent_without_dmarc_is_not_found(dns, make_ctx) -> None:
    assert ids(sub(dns, make_ctx)) == ["dmarc-not-found"]


# RFC 9990 4 / RFC 9991 5: report addresses outside the organizational domain
# must authorise the domain with <domain>._report._dmarc.<host>.


def test_external_rua_authorised(dns, make_ctx) -> None:
    dns.txt_records["example.com._report._dmarc.reports.example.net"] = ["v=DMARC1"]
    ctx = run(dns, make_ctx, "v=DMARC1; p=reject; rua=mailto:d@reports.example.net")
    assert ids(ctx) == []


def test_external_rua_not_authorised(dns, make_ctx) -> None:
    ctx = run(dns, make_ctx, "v=DMARC1; p=reject; rua=mailto:d@reports.example.net!10m")
    assert ids(ctx) == ["dmarc-rua-external-destination"]
    assert ctx.findings[0].severity is Severity.WARN
    assert "example.com._report._dmarc.reports.example.net" in ctx.findings[0].detail


def test_external_ruf_not_authorised(dns, make_ctx) -> None:
    ctx = run(dns, make_ctx, f"{GOOD}; ruf=mailto:f@example.net")
    assert ids(ctx) == ["dmarc-rua-external-destination"]
    assert "ruf" in ctx.findings[0].detail


def test_external_authorisation_needs_dmarc1_first(dns, make_ctx) -> None:
    dns.txt_records["example.com._report._dmarc.example.net"] = ["hello; v=DMARC1"]
    ctx = run(dns, make_ctx, "v=DMARC1; p=reject; rua=mailto:d@example.net")
    assert ids(ctx) == ["dmarc-rua-external-destination"]


def test_report_address_inside_organizational_domain_is_not_external(dns, make_ctx) -> None:
    dns.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=reject; rua=mailto:d@reports.example.com"]
    ctx = sub(dns, make_ctx)
    assert ids(ctx) == ["dmarc-inherited"]
    assert not any("_report._dmarc" in name for _, name in dns.queries)


def test_inherited_record_is_authorised_for_the_domain_that_published_it(dns, make_ctx) -> None:
    # The constructed name uses the domain the policy was retrieved from.
    dns.txt_records["_dmarc.example.com"] = ["v=DMARC1; p=reject; rua=mailto:d@example.net"]
    dns.txt_records["example.com._report._dmarc.example.net"] = ["v=DMARC1;"]
    assert ids(sub(dns, make_ctx)) == ["dmarc-inherited"]


def test_external_override_to_another_host(dns, make_ctx) -> None:
    # An overriding rua must use the same destination host, else no report is sent.
    dns.txt_records["example.com._report._dmarc.example.net"] = ["v=DMARC1; rua=mailto:x@other.example.org"]
    ctx = run(dns, make_ctx, "v=DMARC1; p=reject; rua=mailto:d@example.net")
    assert ids(ctx) == ["dmarc-rua-external-destination"]
    assert "other.example.org" in ctx.findings[0].detail
