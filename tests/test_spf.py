from __future__ import annotations

import pytest

from dmarc_check.checks.spf import check_spf, is_spf
from dmarc_check.findings import Severity

from .conftest import SERVFAIL, ids


def test_is_spf() -> None:
    assert is_spf("v=spf1 -all")
    assert is_spf("V=SPF1")
    assert not is_spf("v=spf10 -all")
    assert not is_spf("google-site-verification=abc")


def test_valid_record_passes(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.net -all"]
    dns.txt_records["_spf.example.net"] = ["v=spf1 ip4:198.51.100.1 ~all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_not_found(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["some-verification=1"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-not-found"]
    assert ctx.findings[0].severity is Severity.ERROR


def test_not_found_nxdomain(make_ctx) -> None:
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-not-found"]


def test_multiple_records(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 -all", "v=spf1 mx -all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-multiple-records"]


@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 foo -all",
        "v=spf1 ip4:300.1.1.1 -all",
        "v=spf1 ip4:2001:db8::1 -all",
        "v=spf1 ip6:192.0.2.1 -all",
        "v=spf1 ip4 -all",
        "v=spf1 include: -all",
        "v=spf1 include:nodot -all",
        "v=spf1 a/33 -all",
        "v=spf1 mx//129 -all",
        "v=spf1 all:x",
        "v=spf1 redirect=a.example redirect=b.example",
        "v=spf1 exists:%{z} -all",
    ],
)
def test_syntax_errors(dns, make_ctx, record: str) -> None:
    dns.txt_records["example.com"] = [record]
    ctx = make_ctx()
    check_spf(ctx)
    assert "spf-syntax-error" in ids(ctx)


@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 a mx a/24 mx//64 a:mail.example.com/28//64 -all",
        "v=spf1 ip4:192.0.2.1 ip6:::1 unknown=thing -all",
        "v=spf1 -ip4:192.0.2.1 ~all exp=explain.example.com",
    ],
)
def test_valid_syntax(dns, make_ctx, record: str) -> None:
    dns.txt_records["example.com"] = [record]
    dns.addr_records["example.com"] = ["192.0.2.1"]
    dns.addr_records["mail.example.com"] = ["192.0.2.2"]
    dns.mx_records["example.com"] = [(10, "mail.example.com")]
    ctx = make_ctx()
    check_spf(ctx)
    assert [i for i in ids(ctx) if i != "spf-softfail-all"] == []


def test_syntax_error_in_include_is_reported(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:bad.example -all"]
    dns.txt_records["bad.example"] = ["v=spf1 bogus -all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-syntax-error"]
    assert "bad.example" in ctx.findings[0].detail


def _chain(dns, n: int) -> None:
    """example.com includes n domains, each with one SPF record and no lookups."""
    includes = " ".join(f"include:i{i}.example.net" for i in range(n))
    dns.txt_records["example.com"] = [f"v=spf1 {includes} -all"]
    for i in range(n):
        dns.txt_records[f"i{i}.example.net"] = ["v=spf1 ip4:192.0.2.1 -all"]


def test_ten_lookups_is_ok(dns, make_ctx) -> None:
    _chain(dns, 10)
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_too_many_lookups_counts_recursively(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:a.example.net include:b.example.net -all"]
    dns.txt_records["a.example.net"] = ["v=spf1 a mx include:c.example.net ~all"]
    dns.txt_records["b.example.net"] = ["v=spf1 a mx exists:x.example.net ptr ~all"]
    dns.txt_records["c.example.net"] = ["v=spf1 a mx a:z.example.net redirect=d.example.net"]
    dns.txt_records["d.example.net"] = ["v=spf1 ip4:192.0.2.1 -all"]
    for name in ["a.example.net", "b.example.net", "c.example.net", "x.example.net", "z.example.net"]:
        dns.addr_records[name] = ["192.0.2.1"]
        dns.mx_records[name] = [(10, "mx." + name)]
    ctx = make_ctx()
    check_spf(ctx)
    assert "spf-too-many-lookups" in ids(ctx)
    finding = next(f for f in ctx.findings if f.id == "spf-too-many-lookups")
    assert "13 DNS lookups" in finding.detail


def test_runaway_lookups_are_capped(dns, make_ctx) -> None:
    _chain(dns, 60)
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-too-many-lookups"]
    assert "more than 40" in ctx.findings[0].detail
    assert len(dns.queries) < 45


def test_void_lookups(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 a:gone1.example mx:gone2.example exists:gone3.example -all"]
    dns.mx_records["gone2.example"] = []  # NODATA counts as void too
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-too-many-void-lookups"]
    assert "3 void" in ctx.findings[0].detail


def test_two_void_lookups_ok(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 a:gone1.example a:gone2.example -all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_include_not_found(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:missing.example include:nospf.example -all"]
    dns.txt_records["nospf.example"] = ["hello"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-include-not-found", "spf-include-not-found"]


def test_include_with_multiple_records(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:dup.example -all"]
    dns.txt_records["dup.example"] = ["v=spf1 -all", "v=spf1 ~all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-multiple-records"]


def test_include_loop(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:a.example -all"]
    dns.txt_records["a.example"] = ["v=spf1 include:example.com -all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-include-loop"]


def test_redirect_followed(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 redirect=_spf.example.com"]
    dns.txt_records["_spf.example.com"] = ["v=spf1 ip4:192.0.2.1 -all"]
    ctx = make_ctx()
    check_spf(ctx)
    # Top-level has no all, but the redirect target's -all is the domain's ending.
    assert ids(ctx) == []


# RFC 7208 6.1: the redirect target's result is the domain's result.
def test_redirect_to_pass_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 redirect=open.example.net"]
    dns.txt_records["open.example.net"] = ["v=spf1 +all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all"]
    assert "open.example.net" in ctx.findings[0].detail


def test_redirect_to_neutral_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 redirect=n.example.net"]
    dns.txt_records["n.example.net"] = ["v=spf1 ip4:192.0.2.1 ?all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-neutral-all"]


# RFC 7208 5.2: an include matches where its target returns pass, and then the
# include's own qualifier is the result.
def test_include_of_pass_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:open.example.net -all"]
    dns.txt_records["open.example.net"] = ["v=spf1 +all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all"]
    assert "include" in ctx.findings[0].detail and "open.example.net" in ctx.findings[0].detail


def test_include_of_pass_all_two_levels_down(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:a.example.net -all"]
    dns.txt_records["a.example.net"] = ["v=spf1 ip4:192.0.2.1 include:b.example.net ~all"]
    dns.txt_records["b.example.net"] = ["v=spf1 all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all"]
    assert "b.example.net" in ctx.findings[0].detail


def test_include_of_pass_all_through_redirect(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 include:a.example.net -all"]
    dns.txt_records["a.example.net"] = ["v=spf1 redirect=b.example.net"]
    dns.txt_records["b.example.net"] = ["v=spf1 +all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all"]


def test_fail_include_of_pass_all_is_not_pass_all(dns, make_ctx) -> None:
    # -include matches every sender and gives fail, not pass.
    dns.txt_records["example.com"] = ["v=spf1 -include:open.example.net ~all"]
    dns.txt_records["open.example.net"] = ["v=spf1 +all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


@pytest.mark.parametrize("ending", ["?all", "~all", "-all"])
def test_include_ending_is_not_a_finding(dns, make_ctx, ending: str) -> None:
    # A non-pass result makes the include not match; its all is not the domain's.
    dns.txt_records["example.com"] = ["v=spf1 include:n.example.net -all"]
    dns.txt_records["n.example.net"] = [f"v=spf1 ip4:192.0.2.1 {ending}"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


# RFC 7208 5.1: the first all ends evaluation; later terms MUST be ignored.
def test_first_all_wins_pass(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 +all -all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all"]


def test_first_all_wins_fail(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 -all +all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_terms_after_all_are_not_followed(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 -all include:missing.example a:gone1.example a:gone2.example ptr"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []
    assert ("TXT", "missing.example") not in dns.queries


def test_terms_after_all_are_not_counted(dns, make_ctx) -> None:
    _chain(dns, 10)
    dns.txt_records["example.com"] = [dns.txt_records["example.com"][0] + " include:late.example.net"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_syntax_error_after_all_still_counts(dns, make_ctx) -> None:
    # RFC 7208 4.6: the whole record is parsed first; a bad term anywhere is a permerror.
    dns.txt_records["example.com"] = ["v=spf1 -all bogus"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-syntax-error"]


def test_every_address_range_is_pass_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 ip4:0.0.0.0/0 ip6:::/0 -all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all", "spf-pass-all"]
    assert "ip4:0.0.0.0/0" in ctx.findings[0].detail
    assert "ip6:::/0" in ctx.findings[1].detail


def test_every_ipv4_address_is_pass_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 ip4:10.0.0.0/0 ~all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all", "spf-softfail-all"]


def test_every_address_after_fail_all_is_ignored(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 -all ip4:0.0.0.0/0"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_ending_unused_when_every_sender_is_decided(dns, make_ctx) -> None:
    # Both families pass before ?all, so the ?all is never reached.
    dns.txt_records["example.com"] = ["v=spf1 ip4:0.0.0.0/0 ip6:::/0 ?all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all", "spf-pass-all"]


def test_fail_every_address_is_not_pass_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 -ip4:0.0.0.0/0 ip4:192.0.2.1 ~all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-softfail-all"]


# RFC 7208 4.6.4: an mx mechanism may need at most 10 address lookups.
def _mx(dns, name: str, count: int, with_addresses: bool = True) -> None:
    hosts = [f"mx{i}.{name}" for i in range(count)]
    dns.mx_records[name] = [(10, h) for h in hosts]
    if with_addresses:
        for h in hosts:
            dns.addr_records[h] = ["192.0.2.1"]


def test_mx_with_ten_names_is_ok(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 mx -all"]
    _mx(dns, "example.com", 10)
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_mx_with_more_than_ten_names(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 mx -all"]
    _mx(dns, "example.com", 11)
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-mx-too-many-records"]
    assert ctx.findings[0].severity is Severity.ERROR
    assert "11" in ctx.findings[0].detail


def test_mx_host_without_address_is_a_void_lookup(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 mx:a.example mx:b.example mx:c.example -all"]
    for name in ("a.example", "b.example", "c.example"):
        _mx(dns, name, 1, with_addresses=False)
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-too-many-void-lookups"]


def test_void_lookups_are_counted_per_term(dns, make_ctx) -> None:
    # Void lookups limit terms (RFC 7208 4.6.4): one mx with three dead hosts is one.
    dns.txt_records["example.com"] = ["v=spf1 mx:a.example -all"]
    _mx(dns, "a.example", 3, with_addresses=False)
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_exists_looks_up_a_only(dns, make_ctx) -> None:
    # RFC 7208 5.7: exists uses an A lookup even for IPv6 connections.
    dns.txt_records["example.com"] = ["v=spf1 exists:x1.example exists:x2.example exists:x3.example -all"]
    for name in ("x1.example", "x2.example", "x3.example"):
        dns.addr_records[name] = ["2001:db8::1"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-too-many-void-lookups"]
    assert ("A", "x1.example") in dns.queries


def test_redirect_ignored_when_all_present(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 -all redirect=missing.example"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == []


def test_redirect_to_missing_record(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 redirect=missing.example"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-include-not-found"]


def test_pass_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 +all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all"]


def test_bare_all_is_pass_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-pass-all"]


def test_neutral_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 ?all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-neutral-all"]
    assert ctx.findings[0].severity is Severity.WARN


def test_softfail_all_is_info(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 ip4:192.0.2.1 ~all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-softfail-all"]
    assert ctx.findings[0].severity is Severity.INFO
    assert ctx.findings[0].message == "The SPF policy ends with softfail (~all)."


def test_no_all(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 ip4:192.0.2.1"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-no-all"]


def test_ptr(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 ptr -all"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-ptr-mechanism"]


def test_macros_counted_not_resolved(dns, make_ctx) -> None:
    dns.txt_records["example.com"] = ["v=spf1 exists:%{i}._spf.example.com redirect=%{d}.example.net"]
    ctx = make_ctx()
    check_spf(ctx)
    assert ids(ctx) == ["spf-macro-not-evaluated"]
    assert ("TXT", "%{d}.example.net") not in dns.queries


def test_dns_error_propagates(dns, make_ctx) -> None:
    from dmarc_check.dns_client import DnsError

    dns.txt_records["example.com"] = ["v=spf1 include:broken.example -all"]
    dns.txt_records["broken.example"] = SERVFAIL
    with pytest.raises(DnsError):
        check_spf(make_ctx())
