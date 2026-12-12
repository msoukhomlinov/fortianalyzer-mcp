"""``posture_security`` (#27): offline, over the estate kit with per-test rows.

Documentation address space is not public by the stdlib flags, so the scenarios use real
public addresses (8.8.8.8, 1.1.1.1, ...) as plain test values; nothing here connects to them.
Not confirmed on a real appliance: the accepted ``action`` values, the AV ``action``
vocabulary, the traffic ``utmaction`` field and ``dstcountry`` spelling.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills import blocklists, posture_security
from fortianalyzer_mcp.skills.blocklists import BlocklistResult
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.posture_security import address_class
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import fortiview_tools, log_tools
from fortianalyzer_mcp.utils.config import Settings, get_settings
from tests.estate import EstateFaz, _row, epoch

__all__ = ["fortiview_tools", "log_tools"]

NOW = datetime(2024, 3, 2, 0, 0, tzinfo=UTC)
WINDOW = "2024-03-01 00:00:00|2024-03-02 00:00:00"
PREV_START = epoch("2024-02-29 00:00:00")
CUR_START = epoch("2024-03-01 00:00:00")
KEY = "2DE79D232DF5585D68CE47882AE256D6"
DEVS = ("FGT-ACME-01", "FGT-ACME-02")
PUBLIC, PUBLIC2, PRIVATE = "8.8.8.8", "1.1.1.1", "10.0.0.5"


def trow(t: int, src: str, action: str = "accept", dstport: int = 443, dev: str = DEVS[0], **kw):
    kw.setdefault("dstip", "192.0.2.80")
    return _row(t, "acme", dev, "traffic", srcip=src, action=action, dstport=dstport, **kw)


def beat(**kw: Any) -> list[dict[str, Any]]:
    """Both devices log every 30 minutes across both comparison windows: full coverage."""
    return [
        trow(t, "192.0.2.10", dev=d, **kw)
        for d in DEVS
        for t in range(PREV_START, CUR_START + 86400, 1800)
    ]


def many(n: int, t: int, src: str, **kw: Any) -> list[dict[str, Any]]:
    return [trow(t + i, src, **kw) for i in range(n)]


class SecFaz(EstateFaz):
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        super().__init__(rows)
        self.fields: Any = {"data": [{"field": [{"name": "utmaction"}], "private-field": []}]}
        self.fail: set[str] = set()

    async def get_logfields(self, adom: str, logtype: str, devtype: str = "FortiGate") -> Any:
        self._log("get_logfields", logtype=logtype)
        if "get_logfields" in self.fail:
            raise RuntimeError("get_logfields refused")
        return self.fields

    async def logsearch_start(self, *a: Any, **kw: Any) -> dict[str, int]:
        if "logsearch_start" in self.fail:
            raise RuntimeError("logsearch_start refused")
        return await super().logsearch_start(*a, **kw)


@pytest.fixture
def faz(monkeypatch: pytest.MonkeyPatch) -> SecFaz:
    fake = SecFaz(beat())
    for name, module in list(sys.modules.items()):
        if name.startswith("fortianalyzer_mcp") and hasattr(module, "get_faz_client"):
            monkeypatch.setattr(module, "get_faz_client", lambda: fake)
    monkeypatch.setattr(posture_security, "_utcnow", lambda: NOW)
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_POSTURE_MGMT_PORTS", [22, 23, 3389, 445, 5900, 8443])
    monkeypatch.setattr(s, "FAZ_POSTURE_WATCH_COUNTRIES", [])
    return fake


async def run(**kw: Any) -> dict[str, Any]:
    out = await run_skill("posture_security", {"adom": "acme", "window": WINDOW, **kw})
    assert out["status"] == "success", out
    return out["result"]


def check(res: dict[str, Any], cid: str) -> dict[str, Any]:
    return next(c for c in res["checks"] if c["id"] == cid)


def add(faz: SecFaz, rows: list[dict[str, Any]]) -> None:
    faz.rows = [*faz.rows, *rows]


T = CUR_START + 3600
IDS = (
    "mgmt_ports_public",
    "blocklist_destinations",
    "ips_av_not_blocked",
    "utm_coverage",
    "trend_vs_previous",
    "watch_countries",
)

# ------------------------------------------------------- public or private


@pytest.mark.parametrize(
    "value",
    ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "::ffff:8.8.8.8"],
)
def test_public_addresses(value: str) -> None:
    assert address_class(value) == "public"


@pytest.mark.parametrize(
    "value",
    [
        "10.1.2.3", "172.16.0.1", "192.168.1.1",  # RFC 1918
        "100.64.0.1", "100.127.255.254",  # CGNAT
        "169.254.1.1", "fe80::1",  # link-local
        "224.0.0.5", "239.1.1.1", "ff02::1",  # multicast
        "127.0.0.1", "::1", "0.0.0.0", "255.255.255.255",
        "fc00::1", "fd12:3456::1",  # IPv6 ULA
        "192.0.2.5", "198.51.100.7", "203.0.113.9", "2001:db8::1",  # documentation
        "::ffff:10.0.0.1",  # IPv4-mapped private
    ],
)  # fmt: skip
def test_non_public_addresses(value: str) -> None:
    assert address_class(value) == "non_public"


@pytest.mark.parametrize("value", ["", "abc", "10.0.0", "300.1.1.1", None])
def test_unparsable_is_never_public(value: Any) -> None:
    assert address_class(value) == "unparsable"


# ------------------------------------------------------- 1. management ports


async def test_public_source_to_a_management_port_fails_with_evidence(faz) -> None:
    add(faz, many(3, T, PUBLIC, dstport=22) + many(2, T + 10, PRIVATE, dstport=22))
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "fail" and c["exactness"] == "exact"
    assert c["evidence"] == [{"srcip": PUBLIC, "hits": 3, "address_class": "public"}]
    assert c["window"] == WINDOW
    assert "1 public, 1 non-public" in c["reason"]
    assert c["threshold"]["FAZ_POSTURE_MGMT_PORTS"] == [22, 23, 3389, 445, 5900, 8443]
    assert "dstport in ports" in c["query"]


async def test_only_private_sources_pass_exactly(faz) -> None:
    add(faz, many(4, T, PRIVATE, dstport=3389) + many(2, T, "100.64.0.9", dstport=22))
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "pass" and c["exactness"] == "exact" and c["evidence"] == []


async def test_no_matching_sessions_is_a_measured_pass(faz) -> None:
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "pass" and c["examined"] == 0


async def test_a_public_source_to_a_port_not_on_the_list_is_not_a_finding(faz) -> None:
    add(faz, many(3, T, PUBLIC, dstport=8080))
    assert check(await run(), "mgmt_ports_public")["status"] == "pass"


async def test_the_port_list_is_the_setting(faz, monkeypatch) -> None:
    add(faz, many(3, T, PUBLIC, dstport=8080))
    monkeypatch.setattr(get_settings(), "FAZ_POSTURE_MGMT_PORTS", [8080])
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "fail" and c["threshold"]["FAZ_POSTURE_MGMT_PORTS"] == [8080]


async def test_an_empty_port_list_is_skipped_not_pass(faz, monkeypatch) -> None:
    add(faz, many(3, T, PUBLIC, dstport=22))
    monkeypatch.setattr(get_settings(), "FAZ_POSTURE_MGMT_PORTS", [])
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "skipped" and "FAZ_POSTURE_MGMT_PORTS is empty" in c["reason"]
    assert not any(n == "logsearch_start" and "dstport" in str(k) for n, k in faz.calls)


async def test_a_truncated_sample_with_no_public_source_is_unknown(faz, monkeypatch) -> None:
    monkeypatch.setattr(posture_security, "MAX_SAMPLE_ROWS", 5)
    add(faz, many(9, T, PRIVATE, dstport=22))
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "unknown" and c["exactness"] == "bounded_sample"
    assert "did not cover them all" in c["reason"]


async def test_a_truncated_sample_with_a_public_source_is_a_lower_bound_fail(
    faz, monkeypatch
) -> None:
    monkeypatch.setattr(posture_security, "MAX_SAMPLE_ROWS", 5)
    add(faz, many(9, T, PUBLIC, dstport=22))
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "fail" and c["exactness"] == "lower_bound"
    assert "in a sample of 5 of 9 rows" in c["reason"]


async def test_an_unparsable_source_is_unknown_not_pass(faz) -> None:
    add(faz, many(2, T, "not-an-ip", dstport=22))
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "unknown" and "not IP addresses" in c["reason"]


async def test_a_failed_query_is_unknown_with_the_reason(faz) -> None:
    faz.fail.add("logsearch_start")
    res = await run()
    c = check(res, "mgmt_ports_public")
    assert c["status"] == "unknown" and c["reason"].startswith("query failed:")
    assert res["overall"] != "pass"


# ------------------------------------------------------- 2. blocklist seam


class FakeProvider:
    name = "fake"

    def __init__(self, result: BlocklistResult | Exception) -> None:
        self.result = result
        self.seen: Any = None

    async def accepted_to_listed(self, ctx: Any) -> BlocklistResult:
        self.seen = ctx
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def provider():
    registered: list[str] = []

    def reg(result: BlocklistResult | Exception) -> FakeProvider:
        p = FakeProvider(result)
        blocklists.register_provider(p)
        registered.append(p.name)
        return p

    yield reg
    for n in registered:
        blocklists.unregister_provider(n)


async def test_no_provider_is_skipped_with_the_reason_never_pass(faz) -> None:
    assert blocklists.providers() == []
    c = check(await run(), "blocklist_destinations")
    assert c["status"] == "skipped"
    assert c["reason"] == "no blocklist provider configured (#32)"


def test_the_registry_refuses_a_duplicate_name(provider) -> None:
    provider(BlocklistResult(0, True))
    with pytest.raises(ValueError, match="already registered"):
        blocklists.register_provider(FakeProvider(BlocklistResult(0, True)))


async def test_a_provider_hit_fails_and_zero_exact_passes(faz, provider) -> None:
    p = provider(BlocklistResult(3, True, [{"dstip": PUBLIC, "sessions": 3}], "q"))
    c = check(await run(), "blocklist_destinations")
    assert c["status"] == "fail" and c["exactness"] == "exact"
    assert c["evidence"] == [{"dstip": PUBLIC, "sessions": 3, "provider": "fake"}]
    assert p.seen.time_range == WINDOW and p.seen.adom == "acme"
    p.result = BlocklistResult(0, True)
    assert check(await run(), "blocklist_destinations")["status"] == "pass"


async def test_a_provider_that_cannot_measure_is_unknown(faz, provider) -> None:
    provider(BlocklistResult(None, False, error="feed missing"))
    c = check(await run(), "blocklist_destinations")
    assert c["status"] == "unknown" and "feed missing" in c["reason"]


async def test_a_provider_that_raises_is_unknown_and_inexact_zero_is_not_pass(
    faz, provider
) -> None:
    p = provider(RuntimeError("boom"))
    assert check(await run(), "blocklist_destinations")["status"] == "unknown"
    p.result = BlocklistResult(0, False)
    assert check(await run(), "blocklist_destinations")["status"] == "unknown"


# ------------------------------------------------------- 3. IPS and AV not blocked


def attack(n: int, severity: str, action: str = "detected") -> list[dict[str, Any]]:
    return [
        _row(T + i, "acme", DEVS[0], "attack", srcip=PUBLIC, action=action, severity=severity)
        for i in range(n)
    ]


def virus(n: int, action: str) -> list[dict[str, Any]]:
    return [_row(T + i, "acme", DEVS[0], "virus", srcip=PUBLIC, action=action) for i in range(n)]


async def test_a_detected_critical_ips_event_fails_by_severity(faz) -> None:
    add(faz, attack(2, "critical") + attack(3, "low") + attack(4, "high", "blocked"))
    c = check(await run(), "ips_av_not_blocked")
    assert c["status"] == "fail" and c["exactness"] == "exact"
    assert {(r["severity"], r["events"]) for r in c["evidence"] if r["source"] == "ips"} == {
        ("critical", 2),
        ("low", 3),
    }
    assert c["threshold"]["FAZ_POSTURE_THREAT_FAIL_COUNT"] == 0


async def test_only_low_severity_not_blocked_is_warn(faz) -> None:
    add(faz, attack(3, "medium", "pass"))
    c = check(await run(), "ips_av_not_blocked")
    assert c["status"] == "warn" and c["evidence"][0]["severity"] == "medium"


async def test_everything_blocked_passes_exactly(faz) -> None:
    add(faz, attack(3, "critical", "blocked") + virus(2, "blocked"))
    c = check(await run(), "ips_av_not_blocked")
    assert c["status"] == "pass" and c["exactness"] == "exact" and c["evidence"] == []


async def test_av_events_not_blocked_fail_and_the_threshold_moves_it(faz, monkeypatch) -> None:
    add(faz, virus(2, "monitored") + virus(1, "blocked"))
    c = check(await run(), "ips_av_not_blocked")
    assert c["status"] == "fail"
    assert {"source": "av", "action": "monitored", "events": 2, "is_exact": True} in c["evidence"]
    monkeypatch.setattr(get_settings(), "FAZ_POSTURE_THREAT_FAIL_COUNT", 2)
    moved = check(await run(), "ips_av_not_blocked")
    assert moved["status"] == "warn"  # 2 is not over 2
    assert moved["threshold"]["FAZ_POSTURE_THREAT_FAIL_COUNT"] == 2


async def test_unmeasured_ips_counts_are_unknown_never_pass(faz) -> None:
    faz.fail.add("logsearch_start")
    c = check(await run(), "ips_av_not_blocked")
    assert c["status"] == "unknown" and c["reason"].startswith("ips critical:")
    assert c["exactness"] == "lower_bound"


# ------------------------------------------------------- 4. UTM coverage (info)


async def test_utm_share_is_info_and_an_upper_bound(faz) -> None:
    faz.rows = [{**r, "utmaction": "allow"} if r["devname"] == DEVS[0] else r for r in faz.rows]
    res = await run()
    c = check(res, "utm_coverage")
    assert c["status"] == "info" and c["exactness"] == "lower_bound"
    row = c["evidence"][0]
    assert row["accepted_rows"] == 2 * row["with_utmaction_rows"]
    assert row["share_without_utm_percent_upper_bound"] == 50.0
    assert "never counted in overall" in c["reason"]
    assert res["counts"]["info"] == 1


async def test_an_absent_utmaction_field_is_unknown(faz) -> None:
    faz.fields = {"data": [{"field": [{"name": "srcip"}], "private-field": []}]}
    c = check(await run(), "utm_coverage")
    assert c["status"] == "unknown" and "utmaction is not among" in c["reason"]


async def test_an_unreadable_field_list_is_unknown(faz) -> None:
    faz.fields = {"data": []}
    c = check(await run(), "utm_coverage")
    assert c["status"] == "unknown" and "could not be read" in c["reason"]
    faz.fail.add("get_logfields")
    assert check(await run(), "utm_coverage")["status"] == "unknown"


async def test_no_accepted_sessions_is_a_measured_zero_not_a_missing_share(faz) -> None:
    faz.rows = []
    c = check(await run(), "utm_coverage")
    assert c["status"] == "info" and c["reason"] == "no accepted sessions in the window"
    assert c["examined"] == 0


async def test_info_never_moves_the_rollup(faz) -> None:
    res = await run()
    assert check(res, "utm_coverage")["status"] == "info"
    counting = {c["status"] for c in res["checks"] if c["status"] not in ("skipped", "info")}
    assert "info" not in counting


# ------------------------------------------------------- 5. trend (compare_windows)


async def test_a_large_significant_rise_in_denies_fails(faz) -> None:
    add(faz, many(5, PREV_START + 100, "192.0.2.77", action="deny"))
    add(faz, many(250, T, "192.0.2.77", action="deny"))
    c = check(await run(), "trend_vs_previous")
    assert c["status"] == "fail" and c["exactness"] in ("exact", "lower_bound")
    deny = next(r for r in c["evidence"] if r["metric"] == "deny_rate")
    assert deny["state"] == "fail" and deny["significance"] == "significant"
    assert deny["after"] > deny["before"]
    assert c["window"].startswith("2024-02-29 00:00:00|2024-03-01 00:00:00 against 2024-03-01")
    assert c["threshold"]["FAZ_POSTURE_TREND_FAIL_PCT"] == 200.0


async def test_a_steady_estate_passes_the_trend(faz) -> None:
    add(faz, many(5, PREV_START + 100, "192.0.2.77", action="deny"))
    add(faz, many(5, T, "192.0.2.77", action="deny"))
    c = check(await run(), "trend_vs_previous")
    assert c["status"] == "pass", c


async def test_a_fall_is_not_a_finding(faz) -> None:
    add(faz, many(250, PREV_START + 100, "192.0.2.77", action="deny"))
    add(faz, many(5, T, "192.0.2.77", action="deny"))
    assert check(await run(), "trend_vs_previous")["status"] == "pass"


async def test_a_rise_below_the_warn_threshold_is_pass_and_between_is_warn(
    faz, monkeypatch
) -> None:
    add(faz, many(100, PREV_START + 100, "192.0.2.77", action="deny"))
    add(faz, many(170, T, "192.0.2.77", action="deny"))
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_POSTURE_TREND_WARN_PCT", 5000)
    monkeypatch.setattr(s, "FAZ_POSTURE_TREND_FAIL_PCT", 9000)
    c = check(await run(), "trend_vs_previous")
    assert c["status"] == "pass"
    monkeypatch.setattr(s, "FAZ_POSTURE_TREND_WARN_PCT", 10)
    monkeypatch.setattr(s, "FAZ_POSTURE_TREND_FAIL_PCT", 9000)
    assert check(await run(), "trend_vs_previous")["status"] == "warn"


async def test_a_gap_in_the_baseline_makes_the_trend_unknown_not_a_rise(faz) -> None:
    add(faz, many(5, PREV_START + 100, "192.0.2.77", action="deny"))
    add(faz, many(250, T, "192.0.2.77", action="deny"))
    # Device 2 sends nothing for most of the previous window: an increase could be that gap.
    faz.rows = [
        r
        for r in faz.rows
        if not (r["devname"] == DEVS[1] and PREV_START <= r["itime"] < PREV_START + 86400)
    ]
    c = check(await run(), "trend_vs_previous")
    assert c["status"] == "unknown" and "coverage gap" in c["reason"]


async def test_the_trend_calls_compare_windows_with_a_reduced_metric_set(faz, monkeypatch) -> None:
    seen: dict[str, Any] = {}
    real = posture_security.run_compare_windows

    async def spy(params: Any) -> Any:
        seen["params"] = params
        return await real(params)

    monkeypatch.setattr(posture_security, "run_compare_windows", spy)
    res = await run(query_budget=60)
    p = seen["params"]
    assert p.metrics == ["deny_rate", "threat_counts"]
    assert p.query_budget == 24 and p.windows.mode == "around_change"
    assert p.windows.change_time == "2024-03-01 00:00:00" and p.windows.length_hours == 24
    assert p.adom == "acme"
    assert res["queries_used"] >= check(res, "trend_vs_previous")["examined"]


async def test_the_trend_share_is_half_the_budget_up_to_24(faz, monkeypatch) -> None:
    seen: list[int] = []
    real = posture_security.run_compare_windows

    async def spy(params: Any) -> Any:
        seen.append(params.query_budget)
        return await real(params)

    monkeypatch.setattr(posture_security, "run_compare_windows", spy)
    await run(query_budget=40)
    await run(query_budget=16)
    assert seen == [20, 8]


async def test_a_compare_failure_is_unknown_not_a_raise(faz, monkeypatch) -> None:
    async def boom(params: Any) -> Any:
        raise RuntimeError("compare broke")

    monkeypatch.setattr(posture_security, "run_compare_windows", boom)
    res = await run()
    c = check(res, "trend_vs_previous")
    assert c["status"] == "unknown" and "compare broke" in c["reason"]
    assert check(res, "mgmt_ports_public")["status"] == "pass"  # the others still ran


# ------------------------------------------------------- 6. watched countries


async def test_watched_country_hit_warns_and_zero_passes(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_POSTURE_WATCH_COUNTRIES", ["Atlantis", "Freedonia"])
    add(faz, many(4, T, "192.0.2.10", dstcountry="Atlantis"))
    add(faz, many(2, T, "192.0.2.10", dstcountry="Atlantis", action="deny"))
    c = check(await run(), "watch_countries")
    assert c["status"] == "warn" and c["exactness"] == "exact"
    assert c["evidence"] == [{"dstcountry": "Atlantis", "sessions": 4, "is_exact": True}]
    assert c["threshold"]["FAZ_POSTURE_WATCH_COUNTRIES"] == ["Atlantis", "Freedonia"]
    faz.rows = [r for r in faz.rows if r.get("dstcountry") != "Atlantis"]
    assert check(await run(), "watch_countries")["status"] == "pass"


async def test_an_empty_country_list_is_skipped(faz) -> None:
    c = check(await run(), "watch_countries")
    assert c["status"] == "skipped" and "FAZ_POSTURE_WATCH_COUNTRIES is empty" in c["reason"]


async def test_unmeasured_countries_are_unknown_never_pass(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_POSTURE_WATCH_COUNTRIES", ["Atlantis"])
    faz.fail.add("logsearch_start")
    c = check(await run(), "watch_countries")
    assert c["status"] == "unknown" and "unmeasured" in c["reason"]


# ------------------------------------------------------- rollup, budget, cap


async def test_rollup_excludes_skipped_and_info_and_unknown_outranks_pass(faz) -> None:
    res = await run()
    by = {c["id"]: c["status"] for c in res["checks"]}
    assert by["blocklist_destinations"] == by["watch_countries"] == "skipped"
    assert by["utm_coverage"] == "info"
    assert {by[i] for i in ("mgmt_ports_public", "ips_av_not_blocked")} == {"pass"}
    assert res["overall"] == "pass" and res["checks_measured"] == 3
    assert res["counts"] == {"fail": 0, "warn": 0, "unknown": 0, "pass": 3, "skipped": 2, "info": 1}
    assert (
        "skipped, not run: blocklist_destinations, watch_countries; this is not a pass."
        in res["summary"]
    )
    assert "unknown outranks pass" not in res["rollup_rule"]  # the rule is stated as an order
    assert "fail, warn, unknown, pass" in res["rollup_rule"]


async def test_an_unknown_check_keeps_overall_from_reading_healthy(faz) -> None:
    faz.fields = {"data": []}  # info check unknown, others pass
    res = await run(device="FGT-ACME-01")
    assert check(res, "utm_coverage")["status"] == "unknown"
    assert res["overall"] == "unknown" and res["overall_known"] == "pass"


async def test_a_fail_dominates_and_counts_add_up(faz) -> None:
    add(faz, many(3, T, PUBLIC, dstport=22) + attack(1, "low"))
    res = await run()
    assert res["overall"] == "fail" and res["overall_known"] == "fail"
    assert sum(res["counts"].values()) == len(res["checks"]) == 6
    assert [c["id"] for c in res["checks"]] == list(IDS)
    assert res["summary"][0].startswith("overall fail (measured checks: fail; 3 of 6")


async def test_a_small_budget_is_partial_and_never_overspent(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_POSTURE_WATCH_COUNTRIES", ["A", "B", "C", "D", "E"])
    res = await run(query_budget=16)
    assert res["queries_max"] == 16 and res["queries_used"] <= 16
    assert res["partial"] is True
    reasons = " ".join(c["reason"] or "" for c in res["checks"] if c["status"] == "unknown")
    assert "budget_exhausted" in reasons
    assert res["overall"] != "pass"
    assert res["summary"][-1].endswith("partial.")


async def test_the_device_scope_reaches_the_queries(faz) -> None:
    add(faz, many(3, T, PUBLIC, dstport=22, dev=DEVS[1]))
    res = await run(device="FGT-ACME-01")
    assert check(res, "mgmt_ports_public")["status"] == "pass"
    assert res["scope"] == {"device_scoped": True, "adom_fan_out": False}
    assert "FGT-ACME-01" not in json.dumps(res)
    assert check(await run(), "mgmt_ports_public")["status"] == "fail"


async def test_last_hours_and_window_are_exclusive_and_validated(faz) -> None:
    out = await run_skill("posture_security", {"adom": "acme", "window": WINDOW, "last_hours": 6})
    assert out["status"] == "error" and "mutually exclusive" in json.dumps(out)
    out = await run_skill("posture_security", {"adom": "acme", "window": "24-hour"})
    assert out["status"] == "error" and "start|end" in json.dumps(out)
    res = await run_skill("posture_security", {"adom": "acme", "last_hours": 6})
    assert res["result"]["window"]["start"] == "2024-03-01 18:00:00"
    assert res["result"]["window"]["elapsed_hours"] == 6.0
    default = await run_skill("posture_security", {"adom": "acme"})
    assert default["result"]["window"]["elapsed_hours"] == 24.0


async def test_the_result_cap_trims_evidence_and_everything_derived_agrees(
    faz, monkeypatch
) -> None:
    for i in range(50):
        add(faz, many(1, T + i, f"8.8.{i}.{i + 1}", dstport=22))
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 0)
    full = await run()
    assert check(full, "mgmt_ports_public")["evidence_total"] == 50
    assert check(full, "mgmt_ports_public")["evidence_trimmed"] == 0
    base = len(json.dumps(full, separators=(",", ":")))
    cap = int(base / 0.8) - 1500
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", cap)
    res = await run()
    c = check(res, "mgmt_ports_public")
    assert len(json.dumps(res, separators=(",", ":"))) <= int(cap * 0.8)
    assert c["evidence_total"] == 50 and c["evidence_trimmed"] == 50 - len(c["evidence"]) > 0
    assert c["status"] == "fail"  # trimming never changes a status
    assert res["partial"] is True
    assert any("FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])
    assert any(line.startswith("evidence_trimmed: mgmt_ports_public") for line in res["summary"])
    assert "mgmt_ports_public: fail (50 finding(s), exact)." in res["summary"]


async def test_the_skill_issues_no_write(faz) -> None:
    await run()
    assert {n for n, _ in faz.calls} <= {
        "logsearch_start",
        "logsearch_fetch",
        "logsearch_cancel",
        "get_logfields",
        "get_logstats",
        "get_logfiles_state",
        "fortiview_run",
        "fortiview_fetch",
    }


# ------------------------------------------------------- masking


def _token_public(engine: FPEEngine, plain: str) -> bool:
    return address_class(engine.mask_ip(plain)) == "public"


async def test_classification_uses_plaintext_even_when_the_masked_token_looks_otherwise(
    faz,
) -> None:
    engine = FPEEngine(KEY)
    # A private source whose masked token LOOKS public, and a public one whose token looks private.
    private_looks_public = next(
        f"10.0.{i // 250}.{i % 250 + 1}"
        for i in range(2000)
        if _token_public(engine, f"10.0.{i // 250}.{i % 250 + 1}")
    )
    public_looks_private = next(
        f"8.8.{i // 250}.{i % 250 + 1}"
        for i in range(2000)
        if not _token_public(engine, f"8.8.{i // 250}.{i % 250 + 1}")
    )
    add(
        faz,
        many(2, T, private_looks_public, dstport=22)
        + many(3, T + 5, public_looks_private, dstport=22),
    )
    res = await run()
    c = check(res, "mgmt_ports_public")
    assert [r["srcip"] for r in c["evidence"]] == [public_looks_private]  # only the public one
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(res)
    flat = json.dumps(masked)
    assert public_looks_private not in flat and private_looks_public not in flat
    mrow = check(masked, "mgmt_ports_public")["evidence"][0]
    assert mrow["srcip"] != public_looks_private
    embedded = re.search(r"\d+\.\d+\.\d+\.\d+", mrow["srcip"]).group(0)
    assert embedded == engine.mask_ip(public_looks_private)
    # Classifying the masked values instead would have given the opposite answers.
    assert address_class(engine.mask_ip(private_looks_public)) == "public"
    assert address_class(embedded) == "non_public"
    # Statuses and thresholds stay readable.
    assert check(masked, "mgmt_ports_public")["status"] == "fail"
    assert masked["thresholds"] == res["thresholds"]


async def test_the_country_and_summary_carry_no_address(faz) -> None:
    add(faz, many(3, T, PUBLIC, dstport=22))
    res = await run()
    assert PUBLIC not in "\n".join(res["summary"]) and PUBLIC not in json.dumps(res["thresholds"])


# ------------------------------------------------------- settings


def test_settings_defaults() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local")
    assert s.FAZ_POSTURE_MGMT_PORTS == [22, 23, 3389, 445, 5900, 8443, 541, 10443]
    assert s.FAZ_POSTURE_WATCH_COUNTRIES == []
    assert (
        s.FAZ_POSTURE_THREAT_FAIL_COUNT,
        s.FAZ_POSTURE_TREND_WARN_PCT,
        s.FAZ_POSTURE_TREND_FAIL_PCT,
        s.FAZ_POSTURE_SECURITY_WINDOW_HOURS,
    ) == (0, 50.0, 200.0, 24)


def test_port_and_country_lists_parse_from_the_environment_format() -> None:
    s = Settings(
        FORTIANALYZER_HOST="x.local",
        FAZ_POSTURE_MGMT_PORTS=" 22, 2222,22 ",
        FAZ_POSTURE_WATCH_COUNTRIES="Russian Federation, China",
    )
    assert s.FAZ_POSTURE_MGMT_PORTS == [22, 2222]
    assert s.FAZ_POSTURE_WATCH_COUNTRIES == ["Russian Federation", "China"]
    assert (
        Settings(FORTIANALYZER_HOST="x.local", FAZ_POSTURE_MGMT_PORTS="").FAZ_POSTURE_MGMT_PORTS
        == []
    )


@pytest.mark.parametrize(
    ("name", "value", "match"),
    [
        ("FAZ_POSTURE_MGMT_PORTS", "0", "outside 1-65535"),
        ("FAZ_POSTURE_MGMT_PORTS", "22,70000", "outside 1-65535"),
        ("FAZ_POSTURE_MGMT_PORTS", "ssh", "FAZ_POSTURE_MGMT_PORTS"),
        ("FAZ_POSTURE_MGMT_PORTS", ",".join(str(p) for p in range(1, 52)), "more than 50"),
        ("FAZ_POSTURE_WATCH_COUNTRIES", "China;rm", "country names"),
        ("FAZ_POSTURE_WATCH_COUNTRIES", 'a"b', "country names"),
        (
            "FAZ_POSTURE_WATCH_COUNTRIES",
            ",".join(f"C{chr(97 + i)}" for i in range(21)),
            "more than 20",
        ),
        ("FAZ_POSTURE_SECURITY_WINDOW_HOURS", "0", "FAZ_POSTURE_SECURITY_WINDOW_HOURS"),
        ("FAZ_POSTURE_SECURITY_WINDOW_HOURS", "721", "FAZ_POSTURE_SECURITY_WINDOW_HOURS"),
        ("FAZ_POSTURE_THREAT_FAIL_COUNT", "-1", "FAZ_POSTURE_THREAT_FAIL_COUNT"),
        ("FAZ_POSTURE_TREND_WARN_PCT", "0", "FAZ_POSTURE_TREND_WARN_PCT"),
    ],
)
def test_bad_settings_are_refused(name: str, value: str, match: str) -> None:
    with pytest.raises(ValidationError, match=match):
        Settings(FORTIANALYZER_HOST="x.local", **{name: value})


def test_warn_must_be_below_fail() -> None:
    with pytest.raises(ValidationError, match="TREND_WARN_PCT must be less"):
        Settings(
            FORTIANALYZER_HOST="x.local",
            FAZ_POSTURE_TREND_WARN_PCT=200,
            FAZ_POSTURE_TREND_FAIL_PCT=200,
        )


def test_the_skill_is_a_read_with_one_adom_and_a_bounded_budget() -> None:
    spec = SKILLS["posture_security"]
    assert spec.effect == "read" and spec.tier == "analysis"
    # fan-out (#22) is `adoms`, handled by skills/fanout.py; there is no other list parameter
    assert "adom_list" not in spec.params_model.model_fields
    assert spec.params_model.model_fields["query_budget"].default == 60


@pytest.mark.parametrize("port", [22, 23, 3389, 445, 5900, 8443])
async def test_every_listed_port_is_matched_not_just_the_first(faz, port) -> None:
    add(faz, many(2, T, PUBLIC, dstport=port))
    c = check(await run(), "mgmt_ports_public")
    assert c["status"] == "fail" and c["evidence"][0]["hits"] == 2


async def test_the_global_thresholds_echo_every_setting_used(faz) -> None:
    assert (await run())["thresholds"] == {
        "FAZ_POSTURE_MGMT_PORTS": [22, 23, 3389, 445, 5900, 8443],
        "FAZ_POSTURE_WATCH_COUNTRIES": [],
        "FAZ_POSTURE_THREAT_FAIL_COUNT": 0,
        "FAZ_POSTURE_TREND_WARN_PCT": 50.0,
        "FAZ_POSTURE_TREND_FAIL_PCT": 200.0,
        "FAZ_POSTURE_SECURITY_WINDOW_HOURS": 24,
    }


async def test_an_incomplete_av_sample_with_no_hit_is_unknown_not_pass(faz, monkeypatch) -> None:
    monkeypatch.setattr(posture_security, "MAX_SAMPLE_ROWS", 5)
    add(faz, virus(9, "blocked"))
    c = check(await run(), "ips_av_not_blocked")
    assert c["status"] == "unknown"
    assert "av: the sample did not cover every virus row" in c["reason"]
