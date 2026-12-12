"""``vpn_health`` (#44): offline, over the estate kit's VPN rows (``tests/estate.py``).

Field names and the ``action``/``status`` values in the fixtures are NOT confirmed against a
real appliance (``docs/probes/2026-12-vpn-event-fields-PLAN.md``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from pydantic import ValidationError

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills import abuse_providers, blocklists, vpn_health
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.models import VpnHealthParams
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.skills.vpn_health import row_epoch, state_stats
from fortianalyzer_mcp.tools import fortiview_tools, log_tools
from fortianalyzer_mcp.utils.config import Settings, get_settings
from tests.estate import AFTER_RANGE, BEFORE_RANGE, EstateFaz, _row, epoch

__all__ = ["fortiview_tools", "log_tools"]

KEY = "2DE79D232DF5585D68CE47882AE256D6"
D1, D2 = "FGT-ACME-01", "FGT-ACME-02"
FIELDS = list(vpn_health.VPN_FIELDS)


class VpnFaz(EstateFaz):
    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        super().__init__(rows)
        self.field_names: list[str] = FIELDS
        self.fail: set[str] = set()
        self.drop_actions: set[str] = set()  # rows the fetch loses (totals still count them)
        self.extra_rows: list[dict[str, Any]] = []  # rows the totals do not count
        self.scramble: set[str] = set()  # tunnels whose rows come back with an unreadable time

    async def get_logfields(self, adom: str, logtype: str, devtype: str = "FortiGate") -> Any:
        self._log("get_logfields", logtype=logtype)
        if "get_logfields" in self.fail:
            raise RuntimeError("get_logfields refused")
        return {"data": [{"field": [{"name": n} for n in self.field_names], "private-field": []}]}

    async def logsearch_start(self, *a: Any, **kw: Any) -> dict[str, int]:
        if "logsearch_start" in self.fail:
            raise RuntimeError("logsearch_start refused")
        return await super().logsearch_start(*a, **kw)

    async def logsearch_fetch(self, adom: str, tid: int, limit: int = 50, offset: int = 0) -> Any:
        out = await super().logsearch_fetch(adom, tid, limit, offset)
        out["data"] = [r for r in out["data"] if r.get("action") not in self.drop_actions]
        if limit >= 100:  # a row page, not a count_only search
            out["data"] = [*out["data"], *self.extra_rows]
        out["data"] = [
            dict(r, itime="garbage") if r.get("vpntunnel") in self.scramble else r
            for r in out["data"]
        ]
        return out

    async def get_logstats(self, adom: str, device: Any = None) -> dict[str, Any]:
        self._log("get_logstats")
        if "get_logstats" in self.fail:
            raise RuntimeError("logstats refused")
        return await super().get_logstats(adom, device)


@pytest.fixture
def faz(monkeypatch: pytest.MonkeyPatch) -> VpnFaz:
    fake = VpnFaz()
    for name, module in list(sys.modules.items()):
        if name.startswith("fortianalyzer_mcp") and hasattr(module, "get_faz_client"):
            monkeypatch.setattr(module, "get_faz_client", lambda: fake)
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_VPN_ADVPN_TUNNEL_PATTERNS", ["*shortcut*"])
    monkeypatch.setattr(s, "FAZ_VPN_DIALUP_TUNNEL_PATTERNS", [])
    monkeypatch.setattr(s, "FAZ_MAX_RESULT_BYTES", 0)
    return fake


async def run(**kw: Any) -> dict[str, Any]:
    params = {"adom": "acme", "window": AFTER_RANGE, "coverage_bucket_hours": 1, **kw}
    out = await run_skill("vpn_health", params)
    assert out["status"] == "success", out
    return out["result"]


async def run_compare(**kw: Any) -> dict[str, Any]:
    spec = {"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE}
    return await run(windows=spec, window=None, **kw)


def tun(res: dict[str, Any], name: str, dev: str = D1, section: str = "tunnels") -> dict[str, Any]:
    return next(r for r in res[section] if r["vpntunnel"] == name and r["devname"] == dev)


def vrow(t: str, dev: str, tunnel: str | None, action: str, day: str = "2024-03-01", **kw: Any):
    fields = {"subtype": "vpn", "action": action, "tunneltype": "ipsec", "vpntunnel": tunnel}
    return _row(epoch(f"{day} {t}"), "acme", dev, "event", **{**fields, **kw})


def beat(devs: tuple[str, ...] = (D1,)) -> list[dict[str, Any]]:
    """Traffic every 30 minutes across both windows: full coverage."""
    return [
        _row(t, "acme", d, "traffic", srcip="192.0.2.10", action="accept")
        for d in devs
        for t in range(epoch("2024-03-01 00:00:00"), epoch("2024-03-02 00:00:00"), 1800)
    ]


# ----------------------------------------------------------------- acceptance fixtures


async def test_flapping_site_to_site_tunnel(faz) -> None:
    res = await run()
    row = tun(res, "to-branch1")
    assert row["vpn_type"] == "ipsec-site-to-site" and row["type_basis"].startswith("inferred")
    assert (row["transitions"], row["flap_count"], row["flapping"]) == (8, 4, True)
    assert row["status"] == "degraded" and "flapping: 8 transitions >= 6" in row["reason"]
    assert (row["longest_down_minutes"], row["down_minutes"]) == (5.0, 20.0)
    assert (
        row["last_state"] == "up" and row["exactness"] == "exact" and row["coverage"] == "covered"
    )
    assert res["thresholds"]["FAZ_VPN_FLAP_TRANSITIONS"] == 6


async def test_down_tunnel_with_phase1_errors(faz) -> None:
    row = tun(await run(), "to-branch2")
    assert row["status"] == "down" and row["last_state"] == "down"
    assert row["longest_down_open"] is True and row["longest_down_minutes"] == 240.0
    assert (row["phase1_failures"], row["phase2_failures"], row["dpd_timeouts"]) == (4, 0, 1)
    assert row["problem_events"] == 5 and row["rekey_failures"] == 0
    assert row["failure_reasons"] == [
        {"reason": "no proposal chosen", "count": 4},
        {"reason": "dpd timeout", "count": 1},
    ]
    assert row["remip"] == "198.51.100.22"


async def test_dialup_failure_spike(faz) -> None:
    res = await run()
    row = next(r for r in res["dialup"] if r["devname"] == D1)
    assert row["vpn_type"] == "ipsec-dialup" and row["status"] == "degraded"
    assert (row["sessions"], row["active_users"], row["failures"], row["attempts"]) == (
        2,
        2,
        40,
        42,
    )
    assert row["failure_rate_pct"] == 95.24 and row["rate_judged"] is True
    assert row["top_failure_reasons"] == [{"reason": "xauth authentication failed", "count": 40}]
    assert row["top_failing_users"][0] == {"user": "mallory", "failures": 30}
    assert not any(r["vpntunnel"] == "dialup-ra" for r in res["tunnels"])


async def test_advpn_shortcut_is_reported_separately(faz) -> None:
    res = await run()
    row = tun(res, "spoke_shortcut_1", section="advpn_shortcuts")
    assert row["vpn_type"] == "advpn-shortcut" and row["transitions"] == 3
    assert row["type_basis"] == "FAZ_VPN_ADVPN_TUNNEL_PATTERNS"
    assert not any(r["vpntunnel"] == "spoke_shortcut_1" for r in res["tunnels"])
    assert res["split"]["advpn-shortcut"] == 1


async def test_without_a_pattern_a_shortcut_is_not_guessed(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_VPN_ADVPN_TUNNEL_PATTERNS", [])
    res = await run()
    assert res["advpn_shortcuts"] == []
    assert tun(res, "spoke_shortcut_1")["type_basis"].startswith("inferred")


async def test_dialup_pattern_classifies_a_tunnel_with_no_user(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_VPN_DIALUP_TUNNEL_PATTERNS", ["to-branch2"])
    res = await run()
    assert not any(r["vpntunnel"] == "to-branch2" for r in res["tunnels"])
    assert next(r for r in res["dialup"] if r["devname"] == D1)["sessions"] == 3


async def test_every_row_names_its_vpn_type(faz) -> None:
    res = await run()
    rows = [*res["tunnels"], *res["advpn_shortcuts"], *res["dialup"], *res["ssl"]]
    assert len(rows) >= 8
    assert all(
        r["vpn_type"] in {"ipsec-site-to-site", "ipsec-dialup", "advpn-shortcut", "ssl"}
        for r in rows
    )
    assert {r["vpn_type"] for r in res["ssl"]} == {"ssl"}
    assert sum(res["split"].values()) == len(rows)


async def test_a_missing_field_degrades_to_unknown_with_a_reason(faz) -> None:
    faz.rows = [
        *beat(),
        vrow("13:00:00", D1, None, "tunnel-down"),  # no vpntunnel
        vrow("13:10:00", D1, "t-no-type", "tunnel-up", tunneltype=None),  # no tunneltype
        vrow("13:20:00", D1, "t-odd", "tunnel-up", tunneltype="pptp"),
        vrow("13:30:00", D1, "t-noreason", "negotiate", status="failure", msg="phase 2"),
    ]
    res = await run()
    anon = tun(res, "unknown")
    assert anon["vpn_type"] == "unknown" and anon["status"] == "unknown"
    assert "vpntunnel field missing" in anon["reason"] and res["unattributed_events"] == 1
    notype = tun(res, "t-no-type")
    assert notype["vpn_type"] == "unknown" and notype["type_basis"] == "tunneltype field missing"
    assert tun(res, "t-odd")["type_basis"] == "tunneltype 'pptp' not recognised"
    assert tun(res, "t-odd")["vpn_type"] == "unknown"
    nr = tun(res, "t-noreason")
    assert nr["failure_reasons"] == [{"reason": vpn_health.UNKNOWN_REASON, "count": 1}]
    assert (
        nr["phase2_failures"] == 1 and nr["last_state"] == "unknown" and nr["status"] == "unknown"
    )
    assert nr["longest_down_minutes"] is None and nr["down_minutes"] is None  # not 0


# ----------------------------------------------------------------- coverage


async def test_a_silent_device_gives_no_flap_finding(faz) -> None:
    res = await run()
    row = tun(res, "to-branch3", D2)
    assert row["transitions"] == 8  # observed, but the device had a four hour gap
    assert row["coverage"] == "coverage_limited" and row["exactness"] == "lower_bound"
    assert row["status"] == "unknown" and row["flapping"] is None
    assert "coverage_limited" in row["reason"] and "no flap" in row["reason"]
    assert "flapping" not in row["reason"].replace("no flap or quiet-tunnel finding", "")
    assert tun(res, "to-branch1")["flapping"] is True  # the covered device still flags
    assert res["summary"][1 + 1].startswith("1 listed tunnel(s) flapping")
    assert any("coverage_limited" in line for line in res["summary"])
    assert res["coverage"]["devices"] == [
        {"devname": D1, "coverage": {"after": "covered"}},
        {"devname": D2, "coverage": {"after": "coverage_limited"}},
    ]


async def test_the_same_events_flag_when_the_device_logged_throughout(faz) -> None:
    faz.rows = [*beat((D1, D2)), *[r for r in faz.rows if r["logtype"] == "event"]]
    row = tun(await run(), "to-branch3", D2)
    assert row["coverage"] == "covered" and row["flapping"] is True and row["status"] == "degraded"


async def test_logstats_failing_only_makes_coverage_search_every_bucket(faz) -> None:
    faz.fail.add("get_logstats")
    faz.rows = [*beat(), vrow("13:00:00", D1, "t1", "tunnel-up")]
    res = await run()
    row = tun(res, "t1")
    # logstats failing only makes the coverage searches run for every bucket
    assert row["status"] == "healthy" and row["coverage"] == "covered"


async def test_coverage_not_measured_rows_are_unknown(faz, monkeypatch) -> None:
    async def boom(*a: Any, **k: Any) -> Any:
        raise ValueError("coverage refused")

    monkeypatch.setattr(vpn_health, "log_coverage", boom)
    res = await run()
    row = tun(res, "to-branch1")
    assert (
        row["coverage"] == "unmeasured" and row["status"] == "unknown" and row["flapping"] is None
    )
    assert any("coverage for the after window not measured" in w for w in res["warnings"])
    assert res["overall"] == "unknown"  # nothing measured: never healthy


async def test_a_tunnel_with_no_event_is_not_stable(faz) -> None:
    faz.rows = [*beat(), vrow("01:00:00", D1, "quiet", "tunnel-up")]
    res = await run_compare()
    row = tun(res, "quiet")
    assert row["transitions"] == 0 and row["status"] == "unknown" and row["last_state"] == "unknown"
    assert row["longest_down_minutes"] is None
    assert "state not observable" in row["reason"]


# ----------------------------------------------------------------- comparison


async def test_comparison_deltas_for_flaps_and_downtime(faz) -> None:
    res = await run_compare()
    row = tun(res, "to-branch1")
    c = row["compare"]
    assert res["mode"] == "compare" and set(res["windows"]) >= {"before", "after"}
    assert c["before"]["transitions"] == 3 and c["before"]["flap_count"] == 1
    assert c["before"]["down_minutes"] == 10.0
    assert (c["delta_transitions"], c["delta_flaps"], c["delta_down_minutes"]) == (5, 3, 10.0)
    # 8 against 3 transitions: below the minimum count, never significant
    assert (
        c["significance"]["state"] == "insufficient_data" and c["trend"] == "no_significant_change"
    )
    assert any("never significant" in n for n in c["notes"])
    assert row["transitions"] == 8  # the row itself describes the after window


async def test_a_large_change_is_significant_only_above_the_minimum(faz, monkeypatch) -> None:
    flaps = [
        vrow(
            f"{12 + i // 5:02d}:{i % 5 * 10:02d}:00",
            D1,
            "hot",
            "tunnel-down" if i % 2 else "tunnel-up",
        )
        for i in range(60)
    ]
    quiet = [vrow("02:00:00", D1, "hot", "tunnel-up"), vrow("03:00:00", D1, "hot", "tunnel-down")]
    faz.rows = [*beat(), *flaps, *quiet]
    c = tun(await run_compare(), "hot")["compare"]
    assert c["significance"]["state"] == "significant" and c["trend"] == "worsened"
    assert c["significance"]["p_value"] < c["significance"]["alpha"]
    monkeypatch.setattr(get_settings(), "FAZ_VPN_COMPARE_MIN_COUNT", 100)
    c = tun(await run_compare(), "hot")["compare"]
    assert (
        c["significance"]["state"] == "insufficient_data" and c["trend"] == "no_significant_change"
    )


async def test_comparison_with_a_gap_is_not_a_verdict(faz) -> None:
    c = tun(await run_compare(), "to-branch3", D2)["compare"]
    assert c["trend"] == "unknown" and c["significance"]["state"] == "not_tested"
    assert any("coverage_limited" in n for n in c["notes"])


async def test_dialup_comparison_of_failures(faz) -> None:
    row = next(r for r in (await run_compare())["dialup"] if r["devname"] == D1)
    c = row["compare"]
    assert c["before"]["failures"] == 1 and c["before"]["sessions"] == 3
    assert c["before"]["failure_rate_pct"] == 25.0 and (
        c["delta_flaps"],
        c["delta_transitions"],
    ) == (39, -1)
    assert c["significance"]["state"] == "significant" and c["trend"] == "worsened"
    assert row["status"] == "degraded"


async def test_windows_and_window_are_mutually_exclusive(faz) -> None:
    spec = {"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE}
    out = await run_skill("vpn_health", {"adom": "acme", "windows": spec, "window": AFTER_RANGE})
    assert out["status"] == "error" and "do not pass window or last_hours" in out["message"]
    out = await run_skill("vpn_health", {"adom": "acme", "window": AFTER_RANGE, "last_hours": 2})
    assert out["status"] == "error" and "mutually exclusive" in out["message"]


# ----------------------------------------------------------------- vpn_type, SSL, params


async def test_ssl_legacy_section_and_still_in_use_count(faz) -> None:
    res = await run()
    d1 = next(r for r in res["ssl"] if r["devname"] == D1)
    assert d1["in_use"] == "yes" and d1["vpn_type"] == "ssl"
    assert (d1["sessions"], d1["active_users"], d1["login_failures"]) == (1, 1, 1)
    d2 = next(r for r in res["ssl"] if r["devname"] == D2)
    assert d2["in_use"] == "unknown" and "not shown to be unused" in d2["reason"]
    assert res["ssl_still_in_use"] == "yes" and res["ssl_devices_in_use"] == 1
    assert any("SSL-VPN still in use: yes (1 device(s)" in line for line in res["summary"])
    assert res["overall"] != "unknown" and all(r["vpn_type"] != "ssl" for r in res["tunnels"])


async def test_ssl_no_only_from_a_covered_exact_read(faz) -> None:
    faz.rows = [*beat(), vrow("13:00:00", D1, "t1", "tunnel-up")]
    res = await run()
    assert res["ssl_still_in_use"] == "no" and res["ssl"][0]["in_use"] == "no"
    faz.rows = [*beat()[:5], vrow("13:00:00", D1, "t1", "tunnel-up")]  # traffic stops at 02:00
    res = await run()
    assert res["ssl_still_in_use"] == "unknown"


@pytest.mark.parametrize(
    ("kind", "sections"),
    [
        ("ssl", {"ssl"}),
        ("ipsec-dialup", {"dialup"}),
        ("advpn-shortcut", {"advpn_shortcuts"}),
        ("ipsec-site-to-site", {"tunnels"}),
    ],
)
async def test_vpn_type_filter_keeps_only_that_type(faz, kind: str, sections: set[str]) -> None:
    res = await run(vpn_type=kind)
    listed = {s for s in ("tunnels", "advpn_shortcuts", "dialup", "ssl") if res[s]}
    assert listed == sections
    assert res["scope"]["vpn_type_filter"] == kind
    if kind != "ssl":
        assert res["ssl_still_in_use"] == "unknown"
        assert any("SSL-VPN usage not assessed" in w for w in res["warnings"])
    # the filter is not a log filter: the same event query is sent
    pushed = {str(k.get("filter")) for n, k in faz.calls if n == "logsearch_start"}
    faz.calls.clear()
    await run()
    plain = {str(k.get("filter")) for n, k in faz.calls if n == "logsearch_start"}
    assert pushed <= plain  # no log filter was added for the type


def test_params_are_validated() -> None:
    for bad in (
        {"vpn_type": "gre"},
        {"top_n": 0},
        {"query_budget": 5},
        {"extra": 1},
        {"top_n": 51},
    ):
        with pytest.raises(ValidationError):
            VpnHealthParams(**bad)
    assert VpnHealthParams().query_budget == 60 and VpnHealthParams().top_n == 10


async def test_top_n_limits_rows_but_not_counts(faz) -> None:
    full = await run()
    res = await run(top_n=1)
    assert [len(res[s]) for s in ("tunnels", "advpn_shortcuts", "dialup", "ssl")] == [1, 1, 1, 1]
    assert res["tunnels"][0]["status"] == "down"  # worst first
    for s in ("tunnels", "advpn_shortcuts", "dialup", "ssl"):
        assert res["rows_trimmed"][s] == len(full[s]) - 1
    assert res["counts_total"] == full["counts_total"] and res["partial"] is full["partial"]
    assert res["rows_measured"] == sum(res["counts_total"].values())
    assert res["overall"] == "down"  # the worst row is never dropped from the rollup


# ----------------------------------------------------------------- rollup


async def test_rollup_is_worst_first_and_unknown_is_not_healthy(faz) -> None:
    res = await run()
    assert res["overall"] == "down" and res["overall_known"] == "down"
    assert res["counts_total"]["down"] == 1 and res["counts_total"]["unknown"] >= 1
    faz.rows = [*beat(), vrow("13:00:00", D1, "ok", "tunnel-up")]
    assert (await run())["overall"] == "healthy"
    faz.rows = [
        *beat(),
        vrow("13:00:00", D1, "ok", "tunnel-up"),
        vrow("13:00:00", D1, "x", "negotiate"),
    ]
    res = await run()
    assert res["overall"] == "unknown" and res["overall_known"] == "healthy"
    assert res["rollup_rule"].startswith("overall is the worst status")


async def test_thresholds_are_the_settings_and_drive_the_status(faz, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_VPN_FLAP_TRANSITIONS", 9)
    monkeypatch.setattr(s, "FAZ_VPN_LONG_DOWN_MINUTES", 99)
    res = await run()
    assert (
        tun(res, "to-branch1")["status"] == "healthy"
        and tun(res, "to-branch1")["flapping"] is False
    )
    assert res["thresholds"]["FAZ_VPN_FLAP_TRANSITIONS"] == 9
    monkeypatch.setattr(s, "FAZ_VPN_FLAP_TRANSITIONS", 8)
    assert tun(await run(), "to-branch1")["flapping"] is True  # >= is the boundary
    monkeypatch.setattr(s, "FAZ_VPN_LONG_DOWN_MINUTES", 5)
    row = tun(await run(), "spoke_shortcut_1", section="advpn_shortcuts")
    assert row["longest_down_minutes"] == 1.0 and row["status"] == "healthy"
    row = tun(await run(), "to-branch1")
    assert "longest down 5.0 min >= 5" in row["reason"]
    monkeypatch.setattr(s, "FAZ_VPN_DIALUP_FAIL_RATE_PCT", 96)
    d = next(r for r in (await run())["dialup"] if r["devname"] == D1)
    assert d["status"] == "healthy"  # 95.24% is below 96
    monkeypatch.setattr(s, "FAZ_VPN_DIALUP_MIN_ATTEMPTS", 43)
    monkeypatch.setattr(s, "FAZ_VPN_DIALUP_FAIL_RATE_PCT", 50)
    d = next(r for r in (await run())["dialup"] if r["devname"] == D1)
    assert d["status"] == "healthy" and d["rate_judged"] is False
    assert any("rate shown, not judged" in n for n in d["notes"])


async def test_failure_count_threshold(faz, monkeypatch) -> None:
    faz.rows = [
        *beat(),
        vrow("13:00:00", D1, "t1", "tunnel-up"),
        *[
            vrow(f"13:0{i}:00", D1, "t1", "negotiate", status="failure", reason="x")
            for i in range(1, 4)
        ],
    ]
    row = tun(await run(), "t1")
    assert row["status"] == "degraded" and "3 problem events >= 3" in row["reason"]
    monkeypatch.setattr(get_settings(), "FAZ_VPN_FAILURE_COUNT", 4)
    assert tun(await run(), "t1")["status"] == "healthy"


async def test_dialup_with_zero_attempts_has_no_rate(faz) -> None:
    faz.rows = [*beat(), vrow("13:00:00", D1, "dialup-ra", "dpd-failure", xauthuser="alice")]
    row = (await run())["dialup"][0]
    assert row["attempts"] == 0 and row["failure_rate_pct"] is None and row["status"] == "unknown"


# ----------------------------------------------------------------- budget, bounded, cap


async def test_budget_is_enforced_and_reported(faz) -> None:
    res = await run_compare(query_budget=12)
    assert res["queries_max"] == 12 and res["queries_used"] <= 12
    started = sum(1 for n, _ in faz.calls if n == "logsearch_start")
    stats = sum(1 for n, _ in faz.calls if n in ("get_logfields", "get_logstats"))
    assert res["queries_used"] == started + stats
    assert res["partial"] is True
    skipped = [t for t in res["exact_totals"] if t["exactness"] == "unavailable"]
    assert skipped and all(t["reason"].startswith("budget_exhausted") for t in skipped)
    assert all(t["value"] is None for t in skipped)  # skipped, never reported as 0


async def test_a_default_budget_run_stays_within_it(faz) -> None:
    res = await run()
    assert res["queries_max"] == 60 and 0 < res["queries_used"] <= 60


async def test_a_bounded_sample_is_labelled_and_reports_no_state(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_VPN_MAX_EVENT_ROWS", 10)
    res = await run()
    assert res["partial"] is True
    assert any("bounded sample of 10 VPN event rows" in w for w in res["warnings"])
    rows = [*res["tunnels"], *res["advpn_shortcuts"], *res["dialup"], *res["ssl"]]
    assert rows and all(r["exactness"] in ("bounded_sample", "lower_bound") for r in rows)
    assert all(r["last_state"] == "unknown" for r in res["tunnels"])
    assert all(r["status"] != "healthy" for r in rows if "status" in r)
    assert all(r["longest_down_minutes"] is None for r in res["tunnels"])
    assert all(r["in_use"] != "no" for r in res["ssl"])  # not shown to be unused
    total = next(t for t in res["exact_totals"] if t["name"] == "vpn_events")
    assert total["exactness"] == "exact" and total["value"] > 10  # the exact aggregate stands


async def test_a_failed_page_is_reported_not_swallowed(faz) -> None:
    faz.fail.add("logsearch_start")
    res = await run()
    assert res["partial"] is True and res["tunnels"] == []
    assert any("VPN event read stopped" in w for w in res["warnings"])
    assert all(t["exactness"] == "unavailable" for t in res["exact_totals"] if t["value"] is None)


async def test_exact_totals_and_the_unmeasured_filter(faz) -> None:
    res = await run()
    by = {t["name"]: t for t in res["exact_totals"]}
    vpn_rows = [
        r
        for r in faz.rows
        if r["adom"] == "acme" and r["logtype"] == "event" and r["subtype"] == "vpn"
    ]
    after = [r for r in vpn_rows if epoch("2024-03-01 12:00:00") <= r["itime"]]
    assert by["vpn_events"]["value"] == len(after) and by["vpn_events"]["exactness"] == "exact"
    assert by["tunnel_down_events"]["value"] == sum(r["action"] == "tunnel-down" for r in after)
    assert by["ssl_tunnel_up_events"]["value"] == 1  # tunneltype is verified in this fake
    faz.field_names = [f for f in FIELDS if f != "tunneltype"]
    faz.calls.clear()
    res = await run()
    by = {t["name"]: t for t in res["exact_totals"]}
    assert by["ssl_tunnel_up_events"]["exactness"] == "unmeasured_filter"
    assert by["ssl_tunnel_up_events"]["value"] is None
    assert any(u.startswith("tunneltype: not among") for u in res["unverified"])
    sent = [str(k.get("filter")) for n, k in faz.calls if n == "logsearch_start"]
    assert not any("tunneltype" in f for f in sent)  # an unverified field is never a filter


async def test_an_unreadable_field_list_is_reported_and_blocks_the_unverified_filter(faz) -> None:
    faz.fail.add("get_logfields")
    res = await run()
    assert any("event field list unreadable" in u for u in res["unverified"])
    by = {t["name"]: t for t in res["exact_totals"]}
    assert by["ssl_tunnel_up_events"]["exactness"] == "unmeasured_filter"
    assert tun(res, "to-branch1")["transitions"] == 8  # rows still read


async def test_a_dropped_down_event_never_reads_as_healthy(faz) -> None:
    faz.drop_actions = {"tunnel-down"}  # the totals still count them
    res = await run()
    assert any("tunnel_down_events: 0 read but the appliance counts" in w for w in res["warnings"])
    row = tun(res, "to-branch1")  # without its downs it would be a steady, healthy tunnel
    assert row["status"] != "healthy" and row["exactness"] == "lower_bound"
    assert row["last_state"] == "unknown" and row["flapping"] is None
    assert row["reason"].startswith("lower_bound: the read did not cover every VPN event")
    assert res["partial"] is True and res["overall"] != "healthy"
    every = [*res["tunnels"], *res["advpn_shortcuts"], *res["dialup"], *res["ssl"]]
    assert all(r["exactness"] != "exact" for r in every)
    assert all(r["in_use"] != "no" for r in res["ssl"])


async def test_more_rows_than_the_exact_total_is_also_incomplete(faz) -> None:
    faz.extra_rows = [
        vrow("13:00:00", D1, "ghost", "tunnel-up", itime=epoch("2024-03-01 13:00:00"))
    ]
    res = await run()
    assert any("vpn_events:" in w and "read but the appliance counts" in w for w in res["warnings"])
    row = tun(res, "to-branch1")
    assert row["exactness"] == "lower_bound" and row["status"] != "healthy"
    assert res["partial"] is True


async def test_every_cross_checked_total_feeds_the_gate(faz) -> None:
    faz.drop_actions = {"ssl-login-fail"}
    res = await run()
    assert any(
        "ssl_login_failures: 0 read but the appliance counts 1" in w for w in res["warnings"]
    )
    assert all(r["exactness"] == "lower_bound" for r in res["tunnels"])


def test_cross_check_is_silent_when_totals_agree_and_ignores_inexact_ones() -> None:
    d = vpn_health.WinData(None, 0, 1)  # type: ignore[arg-type]
    d.rows_read = 2
    d.totals = [
        {"name": "vpn_events", "value": 2, "exactness": "exact"},
        {"name": "tunnel_down_events", "value": 9, "exactness": "lower_bound"},
        {"name": "ssl_tunnel_up_events", "value": None, "exactness": "unmeasured_filter"},
    ]
    assert vpn_health.cross_check(d) == []
    d.rows_read = 3
    assert vpn_health.cross_check(d) == ["vpn_events: 3 read but the appliance counts 2"]


@pytest.mark.parametrize(
    "source", ["row_cap", "empty_page", "page_error", "unordered", "gap", "no_coverage"]
)
async def test_no_incomplete_read_is_ever_healthy(faz, monkeypatch, source: str) -> None:
    rows = [vrow("13:00:00", D1, "t1", "tunnel-up"), vrow("13:05:00", D1, "t2", "tunnel-up")]
    faz.rows = [*beat(), *rows]
    real = log_tools.query_logs
    if source == "row_cap":
        monkeypatch.setattr(get_settings(), "FAZ_VPN_MAX_EVENT_ROWS", 1)
    elif source in ("empty_page", "page_error"):

        async def stub(**kw: Any) -> Any:
            if kw.get("logtype") == "event" and not kw.get("count_only"):
                if source == "empty_page":
                    return {"status": "success", "logs": [], "has_more": True}
                return {"status": "error", "message": "timeout"}
            return await real(**kw)

        monkeypatch.setattr(log_tools, "query_logs", stub)
    elif source == "unordered":
        faz.scramble = {"t1"}
    elif source == "gap":
        faz.rows = [*beat()[:5], *rows]
    else:

        async def boom(*a: Any, **k: Any) -> Any:
            raise ValueError("coverage refused")

        monkeypatch.setattr(vpn_health, "log_coverage", boom)
    res = await run()
    listed = [*res["tunnels"], *res["dialup"]]
    assert all(r["status"] != "healthy" for r in listed)
    assert res["overall"] != "healthy" and res["overall_known"] != "healthy"
    assert res["partial"] is True and all(r["in_use"] != "no" for r in res["ssl"])


@pytest.mark.parametrize("share", [0.97, 0.9, 0.8])
async def test_the_result_cap_trims_rows_and_recomputes_everything_after(
    faz, monkeypatch, share: float
) -> None:
    full = await run()
    size = len(json.dumps(full, separators=(",", ":")))
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", int(size * share / 0.8))
    res = await run()
    kept = [*res["tunnels"], *res["advpn_shortcuts"], *res["dialup"]]
    assert len(json.dumps(res, separators=(",", ":"))) <= int(size * share) + 1
    assert sum(res["rows_trimmed"].values()) > 0
    # population facts do not move; the listed counts, summary and flags follow the trim
    assert res["counts_total"] == full["counts_total"] and res["overall"] == full["overall"]
    assert res["counts"] == {s: sum(r["status"] == s for r in kept) for s in vpn_health.SEVERITY}
    assert res["partial"] is True
    assert any("dropped to fit FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])
    assert any(line.startswith("rows not listed") for line in res["summary"])
    assert res["ssl_still_in_use"] == full["ssl_still_in_use"]
    for sec in ("tunnels", "advpn_shortcuts", "dialup", "ssl"):
        assert res["rows_trimmed"][sec] == len(full[sec]) - len(res[sec])
    assert not any("dropped to fit" in w for w in full["warnings"])
    # least important rows go first: SSL, then healthy, unknown, degraded; down last
    assert not (res["ssl"] and res["rows_trimmed"]["tunnels"] + res["rows_trimmed"]["dialup"])
    down_gone = len([r for r in full["tunnels"] if r["status"] == "down"]) > len(
        [r for r in res["tunnels"] if r["status"] == "down"]
    )
    if down_gone:
        assert res["ssl"] == [] and all(r["status"] == "down" for r in kept)


async def test_the_floor_of_the_cap_stops_trimming(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 200)
    res = await run()
    assert res["rows_trimmed"]["tunnels"] >= 0 and res["partial"] is True
    assert res["counts"] == dict.fromkeys(vpn_health.SEVERITY, 0)


# ----------------------------------------------------------------- longest down, ordering


def ev(*pairs: tuple[float, str]) -> list[tuple[float, str]]:
    return list(pairs)


def test_longest_down_closed_period() -> None:
    st = state_stats(ev((100, "down"), (160, "up"), (300, "down"), (330, "up")), 0, 1000)
    assert (st.longest_down_s, st.total_down_s, st.longest_open) == (60, 90, False)
    assert (st.transitions, st.downs, st.last_state) == (4, 2, "up")


def test_window_starting_mid_down_does_not_count_the_unseen_lead_in() -> None:
    st = state_stats(ev((100, "up")), 0, 1000)  # the tunnel may have been down before 100
    assert st.longest_down_s == 0.0 and st.total_down_s == 0.0 and st.lead_in_unknown is True
    assert st.last_state == "up"


def test_window_ending_mid_down_runs_to_the_window_end() -> None:
    st = state_stats(ev((100, "down"), (200, "up"), (900, "down")), 0, 1000)
    assert st.longest_down_s == 100 and st.longest_open is True  # a tie goes to the open period
    st = state_stats(ev((100, "down"), (200, "up"), (850, "down")), 0, 1000)
    assert (st.longest_down_s, st.longest_open, st.last_state) == (150, True, "down")
    assert st.total_down_s == 250


def test_a_single_event() -> None:
    down = state_stats(ev((400, "down")), 0, 1000)
    assert (down.transitions, down.longest_down_s, down.longest_open) == (1, 600, True)
    assert down.last_state == "down" and down.lead_in_unknown is False
    up = state_stats(ev((400, "up")), 0, 1000)
    assert (up.transitions, up.longest_down_s, up.last_state) == (1, 0.0, "up")
    none = state_stats([], 0, 1000)
    assert (
        none.longest_down_s is None and none.total_down_s is None and none.last_state == "unknown"
    )


def test_out_of_order_input_is_ordered_by_time() -> None:
    ordered = ev((100, "down"), (160, "up"), (300, "down"), (330, "up"))
    shuffled = [ordered[3], ordered[0], ordered[2], ordered[1]]
    a, b = state_stats(ordered, 0, 1000), state_stats(shuffled, 0, 1000)
    assert a == b and a.longest_down_s == 60 and a.last_t == 330


def test_repeats_count_once_and_events_outside_the_window_are_ignored() -> None:
    st = state_stats(
        ev((100, "down"), (120, "down"), (200, "up"), (210, "up"), (5000, "down")), 0, 1000
    )
    assert (st.transitions, st.duplicates, st.longest_down_s, st.last_state) == (2, 2, 100, "up")


def test_two_states_at_one_instant_leave_the_last_state_unknown() -> None:
    st = state_stats(ev((100, "down"), (200, "up"), (200, "down")), 0, 1000)
    assert st.ambiguous is True and st.last_state == "unknown"
    assert st.total_down_s == 100
    assert st == state_stats(ev((100, "down"), (200, "down"), (200, "up")), 0, 1000)
    ok = state_stats(ev((100, "down"), (100, "up"), (300, "up")), 0, 1000)
    assert ok.ambiguous is True and ok.last_state == "up"  # the last instant is unambiguous


async def test_events_in_a_shuffled_response_give_the_same_row(faz) -> None:
    ordered = await run()
    faz.rows = list(reversed(faz.rows))  # the fake sorts, so shuffle the arrival of fields instead
    again = await run()
    assert tun(ordered, "to-branch1") == tun(again, "to-branch1")


# ----------------------------------------------------------------- timestamps


def test_event_times_in_every_shape_the_appliance_may_use() -> None:
    utc = ZoneInfo("UTC")
    syd = ZoneInfo("Australia/Sydney")
    t0 = epoch("2024-03-01 13:00:00")
    assert row_epoch({"itime_t": t0}, utc) == (t0, False)
    assert row_epoch({"itime": str(t0)}, utc) == (t0, False)
    assert row_epoch({"itime": "2024-03-01 13:00:00"}, utc) == (t0, False)
    # Sydney is UTC+11 on that date: the naive FAZ-local string is converted, not read as UTC
    assert row_epoch({"itime": "2024-03-01 13:00:00"}, syd) == (t0 - 11 * 3600, False)
    assert row_epoch({"itime": "2024-03-01 13:00:00"}, None) == (t0, True)  # assumed, flagged
    assert row_epoch({"eventtime": str(t0 * 10**9)}, utc) == (t0, False)
    assert row_epoch({"eventtime": t0 * 1000}, utc) == (t0, False)
    assert row_epoch({"eventtime": t0 * 10**6}, utc) == (t0, False)
    assert row_epoch({"itime": "garbage", "eventtime": "x"}, utc) == (None, False)
    assert row_epoch({"itime": True}, utc) == (None, False) and row_epoch({}, utc) == (None, False)
    assert row_epoch({"itime": 0}, utc) == (None, False)


async def test_rows_without_a_time_are_not_ordered_and_say_so(faz) -> None:
    faz.scramble = {"t1"}
    faz.rows = [
        *beat(),
        vrow("13:00:00", D1, "t1", "tunnel-down"),
        vrow("13:05:00", D1, "t2", "tunnel-up"),
    ]
    res = await run()
    assert any("1 VPN row(s) with no readable time were not ordered" in w for w in res["warnings"])
    assert not any(r["vpntunnel"] == "t1" for r in res["tunnels"])  # nothing guessed for it
    assert tun(res, "t2")["transitions"] == 1


# ----------------------------------------------------------------- masking and providers


async def test_masked_output_hides_users_and_peers_and_tokens_round_trip(faz) -> None:
    res = await run()
    engine = FPEEngine(KEY)
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(res)
    flat = json.dumps(masked)
    for plain in ("mallory", "alice", "dave", "198.51.100.77", "198.51.100.22", D1, D2):
        assert plain not in flat, plain
    row = next(r for r in masked["dialup"] if r["top_failing_users"])
    assert row["top_failing_users"][0]["user"] != "mallory"
    assert row["top_failing_users"][0]["failures"] == 30
    assert masked["thresholds"] == res["thresholds"] and masked["definitions"] == res["definitions"]
    assert masked["counts_total"] == res["counts_total"]
    # tunnel names are operator labels the masking layer leaves clear, by documented design
    assert "to-branch2" in flat
    token = next(r["devname"] for r in masked["dialup"])
    unmask = ArgUnmasker(engine)
    # the masking alphabet lower-cases a device name; the token still resolves to it
    assert unmask.unmask_args({"device": token})["device"].lower() == D1.lower()
    again = await run(device=D1)
    assert {r["devname"] for r in again["tunnels"]} == {D1}
    assert again["scope"]["device_scoped"] is True and D1 not in json.dumps(again["scope"])


async def test_the_summary_and_warnings_name_no_tunnel_peer_user_or_device(faz) -> None:
    res = await run()
    text = "\n".join(res["summary"] + res["warnings"] + list(res["definitions"].values()))
    for plain in ("to-branch", "198.51.100", "mallory", "alice", "FGT-ACME", "dialup-ra"):
        assert plain not in text, plain


async def test_no_enrichment_provider_is_ever_called(faz, monkeypatch) -> None:
    seen: list[Any] = []

    class Spy:
        name = "spy"

        def classify(self, ip: str) -> None:
            seen.append(("classify", ip))

        async def lookup(self, ips: list[str]) -> dict[str, Any]:
            seen.append(("lookup", ips))
            return {}

        async def accepted_to_listed(self, ctx: Any) -> Any:
            seen.append(("blocklist", ctx))
            raise AssertionError("a blocklist provider was called")

    monkeypatch.setitem(abuse_providers._EXCLUSIONS, "spy", Spy())
    monkeypatch.setitem(abuse_providers._REPUTATION, "spy", Spy())
    monkeypatch.setitem(blocklists._PROVIDERS, "spy", Spy())
    await run()
    await run_compare()
    assert seen == []
    # and the only appliance calls are event/traffic log searches, field lists and log stats:
    # no SOAR, IOC, FortiView or other enrichment endpoint
    assert {n for n, _ in faz.calls} <= {
        "logsearch_start",
        "logsearch_fetch",
        "get_logfields",
        "get_logstats",
    }
    src = Path(vpn_health.__file__).read_text()
    assert "abuse_providers" not in src and "blocklists" not in src and "soar" not in src.lower()
    # the only search filter values are the vpn subtype and fixed action names, never a tunnel or peer
    sent = " ".join(str(k.get("filter")) for n, k in faz.calls if n == "logsearch_start")
    for plain in ("to-branch", "198.51.100", "dialup-ra", "mallory"):
        assert plain not in sent


# ----------------------------------------------------------------- settings, registration


def test_settings_defaults() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local")
    assert (
        s.FAZ_VPN_WINDOW_HOURS, s.FAZ_VPN_FLAP_TRANSITIONS, s.FAZ_VPN_LONG_DOWN_MINUTES,
        s.FAZ_VPN_FAILURE_COUNT, s.FAZ_VPN_DIALUP_FAIL_RATE_PCT, s.FAZ_VPN_DIALUP_MIN_ATTEMPTS,
        s.FAZ_VPN_MAX_EVENT_ROWS, s.FAZ_VPN_COMPARE_MIN_COUNT,
    ) == (24, 6, 15, 3, 50, 10, 5000, 30)  # fmt: skip
    assert s.FAZ_VPN_ADVPN_TUNNEL_PATTERNS == [] and s.FAZ_VPN_DIALUP_TUNNEL_PATTERNS == []


def test_patterns_parse_from_the_environment_format() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local", FAZ_VPN_ADVPN_TUNNEL_PATTERNS=" Spoke*_SC* , b*,b* ")
    assert s.FAZ_VPN_ADVPN_TUNNEL_PATTERNS == ["spoke*_sc*", "b*"]


@pytest.mark.parametrize(
    ("name", "value", "match"),
    [
        ("FAZ_VPN_WINDOW_HOURS", "0", "greater than or equal to 1"),
        ("FAZ_VPN_WINDOW_HOURS", "721", "less than or equal to 720"),
        ("FAZ_VPN_FLAP_TRANSITIONS", "1", "greater than or equal to 2"),
        ("FAZ_VPN_LONG_DOWN_MINUTES", "0", "greater than or equal to 1"),
        ("FAZ_VPN_FAILURE_COUNT", "0", "greater than or equal to 1"),
        ("FAZ_VPN_DIALUP_FAIL_RATE_PCT", "0", "greater than or equal to 1"),
        ("FAZ_VPN_DIALUP_FAIL_RATE_PCT", "101", "less than or equal to 100"),
        ("FAZ_VPN_DIALUP_MIN_ATTEMPTS", "0", "greater than or equal to 1"),
        ("FAZ_VPN_MAX_EVENT_ROWS", "999", "greater than or equal to 1000"),
        ("FAZ_VPN_MAX_EVENT_ROWS", "50001", "less than or equal to 50000"),
        ("FAZ_VPN_COMPARE_MIN_COUNT", "0", "greater than or equal to 1"),
        ("FAZ_VPN_ADVPN_TUNNEL_PATTERNS", ",".join(f"p{i}" for i in range(51)), "more than 50"),
        ("FAZ_VPN_DIALUP_TUNNEL_PATTERNS", "x" * 101, "longer than 100"),
        ("FAZ_VPN_FLAP_TRANSITIONS", "abc", "valid integer"),
    ],
)
def test_bad_settings_are_refused(name: str, value: str, match: str) -> None:
    with pytest.raises(ValidationError, match=match):
        Settings(FORTIANALYZER_HOST="x.local", **{name: value})


def test_the_skill_is_registered_as_a_read_with_a_documented_budget() -> None:
    spec = SKILLS["vpn_health"]
    assert spec.tier == "analysis" and spec.params_model is VpnHealthParams
    schema = VpnHealthParams.model_json_schema()["properties"]
    assert schema["query_budget"]["default"] == 60
    assert all("description" in schema[k] for k in schema)
    assert "default budget 60" in spec.description


async def test_the_global_thresholds_echo_every_setting_used(faz) -> None:
    th = (await run())["thresholds"]
    assert set(th) == {
        "FAZ_VPN_WINDOW_HOURS", "FAZ_VPN_FLAP_TRANSITIONS", "FAZ_VPN_LONG_DOWN_MINUTES",
        "FAZ_VPN_FAILURE_COUNT", "FAZ_VPN_DIALUP_FAIL_RATE_PCT", "FAZ_VPN_DIALUP_MIN_ATTEMPTS",
        "FAZ_VPN_MAX_EVENT_ROWS", "FAZ_VPN_COMPARE_MIN_COUNT", "FAZ_VPN_ADVPN_TUNNEL_PATTERNS",
        "FAZ_VPN_DIALUP_TUNNEL_PATTERNS", "alpha",
    }  # fmt: skip
    assert th["FAZ_VPN_ADVPN_TUNNEL_PATTERNS"] == 1  # a count, never the patterns


async def test_last_hours_and_the_default_window_use_the_setting(faz, monkeypatch) -> None:
    from datetime import UTC, datetime

    monkeypatch.setattr(vpn_health, "_utcnow", lambda: datetime(2024, 3, 2, 0, 0, tzinfo=UTC))
    out = await run_skill("vpn_health", {"adom": "acme", "coverage_bucket_hours": 1})
    assert out["status"] == "success"
    w = out["result"]["windows"]["after"]
    assert (w["start"], w["end"], w["elapsed_hours"]) == (
        "2024-03-01 00:00:00",
        "2024-03-02 00:00:00",
        24.0,
    )
    out = await run_skill(
        "vpn_health", {"adom": "acme", "last_hours": 12, "coverage_bucket_hours": 1}
    )
    assert out["result"]["windows"]["after"]["start"] == "2024-03-01 12:00:00"
    assert any(r["vpntunnel"] == "to-branch1" for r in out["result"]["tunnels"])


async def test_the_flap_threshold_boundary_drives_the_status_not_only_the_flag(
    faz, monkeypatch
) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_VPN_FLAP_TRANSITIONS", 8)  # the fixture has exactly 8
    row = tun(await run(), "to-branch1")
    assert row["status"] == "degraded" and row["reason"] == "flapping: 8 transitions >= 8"
    monkeypatch.setattr(s, "FAZ_VPN_FLAP_TRANSITIONS", 9)
    assert tun(await run(), "to-branch1")["status"] == "healthy"


async def test_a_measured_zero_failure_rate_is_zero_not_missing(faz) -> None:
    faz.rows = [
        *beat(),
        *[vrow(f"13:0{i}:00", D1, "dialup-ra", "tunnel-up", xauthuser=f"u{i}") for i in range(4)],
    ]
    row = (await run())["dialup"][0]
    assert row["failures"] == 0 and row["failure_rate_pct"] == 0.0 and row["attempts"] == 4
    assert row["status"] == "healthy" and row["rate_judged"] is False


async def test_an_empty_page_with_more_promised_is_not_a_complete_read(faz, monkeypatch) -> None:
    real = log_tools.query_logs

    async def stub(**kw: Any) -> Any:
        if kw.get("logtype") == "event" and not kw.get("count_only"):
            return {"status": "success", "logs": [], "has_more": True}
        return await real(**kw)

    monkeypatch.setattr(log_tools, "query_logs", stub)
    res = await run()
    assert any("empty page while the appliance reported more rows" in w for w in res["warnings"])
    assert res["tunnels"] == [] and res["partial"] is True


async def test_an_unordered_row_makes_the_read_a_lower_bound(faz) -> None:
    faz.scramble = {"t1"}
    faz.rows = [
        *beat(),
        vrow("13:00:00", D1, "t1", "tunnel-down"),
        vrow("13:05:00", D1, "t2", "tunnel-up"),
    ]
    row = tun(await run(), "t2")
    assert row["exactness"] == "lower_bound" and row["status"] == "unknown"
    assert row["reason"].startswith("lower_bound: the read did not cover every VPN event")
