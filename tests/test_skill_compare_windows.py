"""``compare_windows`` (#25): offline, over the estate kit and rows built per test.

Rows are served by ``EstateFaz`` through the real ``query_logs`` / FortiView code, so a
filter the real code would refuse is refused here too.
"""

from __future__ import annotations

import json
import math
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills import compare
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import event_tools, fortiview_tools, incident_tools, log_tools
from fortianalyzer_mcp.utils.config import get_settings
from fortianalyzer_mcp.utils.rate_tests import (
    EXACT_MAX_N,
    NORMAL_MIN_EXPECTED,
    poisson_rate_test,
    two_proportion_test,
)
from tests.estate import (
    AFTER,
    AFTER_RANGE,
    BEFORE,
    BEFORE_RANGE,
    SCANNER,
    _device_names,
    _row,
    epoch,
)

# estate_faz patches a module only if it is already imported, so these imports are needed.
__all__ = ["event_tools", "fortiview_tools", "incident_tools"]

DEV = "FGT-ACME-01"
KEY = "2DE79D232DF5585D68CE47882AE256D6"


def build(
    before: dict[str, int] | None = None,
    after: dict[str, int] | None = None,
    *,
    window: tuple[dict[str, str], dict[str, str]] = (BEFORE, AFTER),
    action: str = "accept",
    logtype: str = "traffic",
    **extra: Any,
) -> list[dict[str, Any]]:
    """Rows on FGT-ACME-01: ``{srcip: n}`` per window, spread across it."""
    rows = []
    for win, spec in zip(window, (before or {}, after or {}), strict=True):
        lo, hi = epoch(win["start"]), epoch(win["end"])
        for src, n in spec.items():
            step = max(1, (hi - lo) // (n + 1))
            for i in range(n):
                rows.append(
                    _row(
                        lo + 1 + i * step,
                        "acme",
                        DEV,
                        logtype,
                        srcip=src,
                        dstip="203.0.113.80",
                        action=action,
                        policyid=10,
                        app="HTTPS",
                        **extra,
                    )
                )
    return rows


def heartbeat(window: tuple[dict[str, str], dict[str, str]] = (BEFORE, AFTER)) -> list[dict]:
    """One row per 30 min on the device, so log coverage sees no gap."""
    return [
        _row(t, "acme", DEV, "event", logid="1", subtype="system", level="information")
        for win in window
        for t in range(epoch(win["start"]), epoch(win["end"]), 1800)
    ]


def sources(prefix: str, counts: list[int]) -> dict[str, int]:
    return {f"{prefix}.{i + 1}": n for i, n in enumerate(counts)}


def params(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "adom": "acme",
        "device": DEV,
        "windows": {"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE},
        "query_budget": 200,
        "coverage_bucket_hours": 2,
    }
    base.update(kw)
    return base


async def run(**kw: Any) -> dict[str, Any]:
    out = await run_skill("compare_windows", params(**kw))
    assert out["status"] == "success", out
    return out["result"]


def metric(res: dict[str, Any], name: str) -> dict[str, Any]:
    return next(m for m in res["metrics"] if m["metric"] == name)


def entity(res: dict[str, Any], metric_name: str, key: str, value: Any) -> dict[str, Any]:
    group = next(e for e in res["entity_metrics"] if e["metric"] == metric_name)
    return next(r for r in group["entities"] if r[key] == value)


def calls(estate) -> list[tuple[str, dict]]:
    return [c for c in estate.calls if c[0] in ("logsearch_start", "fortiview_run")]


# --- the two tests ------------------------------------------------------------------------


def test_poisson_known_values() -> None:
    assert poisson_rate_test(10, 1, 20, 1) == pytest.approx(0.0987371467, abs=1e-9)
    assert poisson_rate_test(0, 1, 10, 1) == pytest.approx(2 * 0.5**10, abs=1e-12)
    assert poisson_rate_test(7, 3, 7, 3) == 1.0
    assert poisson_rate_test(0, 5, 0, 7) == 1.0


def test_poisson_unequal_exposure_is_the_binomial_with_p_t1_over_total() -> None:
    # 10 events in 1 h against 30 in 3 h: the same rate, so nothing to see.
    assert poisson_rate_test(10, 1, 30, 3) > 0.9
    # Same two counts with equal exposure are a 3x rate change.
    assert poisson_rate_test(10, 1, 30, 1) < 0.01
    # Independent sum of the binomial tail for k1=2, n=12, p=0.25 (two-sided).
    p = 0.25
    pmf = [math.comb(12, i) * p**i * (1 - p) ** (12 - i) for i in range(13)]
    expected = sum(x for x in pmf if x <= pmf[2] * (1 + 1e-9))
    assert poisson_rate_test(2, 1, 10, 3) == pytest.approx(expected, abs=1e-12)


def test_poisson_normal_branch_agrees_with_the_exact_one() -> None:
    n = EXACT_MAX_N
    exact = poisson_rate_test(n // 2 - 60, 1, n // 2 + 60, 1)
    approx = poisson_rate_test(n // 2 - 60 + 1, 1, n // 2 + 60 + 1, 1)  # n + 2: normal branch
    assert exact == pytest.approx(approx, rel=0.1)


def test_two_proportion_known_value() -> None:
    assert two_proportion_test(45, 100, 55, 100) == pytest.approx(0.1573, abs=1e-4)  # z = 1.414
    assert two_proportion_test(50, 200, 100, 200) == pytest.approx(2.4176e-7, rel=1e-3)  # z = 5.164
    assert two_proportion_test(10, 100, 10, 100) == 1.0
    assert two_proportion_test(0, 100, 0, 100) == 1.0


# --- acceptance criteria ------------------------------------------------------------------


async def test_different_lengths_are_normalised_per_hour_and_reported(estate_faz) -> None:
    after6 = {"start": AFTER["start"], "end": "2024-03-01 18:00:00"}
    estate_faz.rows = build({"192.0.2.9": 120}, {"192.0.2.9": 60}, window=(BEFORE, after6))
    estate_faz.rows += heartbeat((BEFORE, after6))
    res = await run(
        windows={
            "mode": "explicit",
            "before": BEFORE_RANGE,
            "after": f"{after6['start']}|{after6['end']}",
        },
        metrics=["sessions_by_action"],
    )
    m = metric(res, "sessions.accept")
    assert (m["before"], m["after"]) == (120, 60)
    assert m["rate_per_hour_before"] == m["rate_per_hour_after"] == 10
    assert m["significance"]["state"] == "not_significant"  # half the count, same rate
    assert res["length_mismatch"] is True
    assert "unequal_length" in m["caveats"]
    assert any("window lengths differ" in line for line in res["summary"])
    assert [w["elapsed_hours"] for w in res["windows"]] == [12, 6]


async def test_rank_11_before_and_3_after_is_rank_change_not_new(estate_faz) -> None:
    mover = "192.0.2.150"
    others = sources("192.0.2", [100, 95, 90, 85, 80, 75, 70, 65, 60, 55])  # ranks 1..10 before
    before = {**others, mover: 40}  # 11th
    after = {**sources("198.51.100", [100, 95]), mover: 90, **sources("203.0.113", [60, 50, 40])}
    estate_faz.rows = build(before, after) + heartbeat()
    res = await run(metrics=["top_sources"], top_n=10)
    row = entity(res, "top_sources", "srcip", mover)
    assert row["status"] == "rank_change"
    assert row["rank_before"] is None and row["beyond_top_n_before"] is True
    assert row["rank_after"] == 3
    assert (row["before"], row["after"]) == (40, 90)  # back-filled, exact
    assert row["backfill"] == "exact" and row["is_exact"] is True
    # The back-fill is a FortiView query filtered on the entity, not a guess.
    assert any(
        c[0] == "fortiview_run" and c[1]["filter"] and mover in c[1]["filter"]
        for c in estate_faz.calls
    )
    # An entity absent from one window really is new: an exact zero.
    new = entity(res, "top_sources", "srcip", "198.51.100.1")
    assert new["status"] == "new" and new["before"] == 0 and new["backfill"] == "exact"
    gone = entity(res, "top_sources", "srcip", "192.0.2.10")
    assert gone["status"] in ("rank_change", "vanished")


async def test_a_missing_entity_without_a_measured_filter_is_unverified(estate_faz) -> None:
    # top-applications has no measured filter pair: it cannot be looked up, so it is
    # never called new.
    rows = build({"192.0.2.9": 80}, {})  # HTTPS before
    rows += [{**r, "app": "SSH"} for r in build({}, {"192.0.2.9": 90})]  # SSH after
    estate_faz.rows = rows + heartbeat()
    res = await run(metrics=["top_apps"], top_n=1)
    ssh = entity(res, "top_apps", "app_group", "SSH")
    assert ssh["status"] == "unverified_new" and ssh["backfill"] == "unmeasured_filter"
    assert ssh["before"] is None and ssh["delta"] is None and ssh["is_exact"] is False
    assert ssh["significance"]["state"] == "not_tested"
    group = next(e for e in res["entity_metrics"] if e["metric"] == "top_apps")
    assert "unverified_entities" in group["caveats"] and "unmeasured_filter" in group["caveats"]
    assert res["partial"] is True
    assert any("not all looked up" in w for w in res["warnings"])


async def test_a_spent_budget_leaves_backfill_unverified_not_new(estate_faz) -> None:
    estate_faz.rows = build({"192.0.2.1": 60}, {"192.0.2.2": 60}) + heartbeat()
    # 8 = coverage (2 x (2 searches + logstats)) + the two rankings: nothing left to look up.
    res = await run(metrics=["top_sources"], top_n=1, query_budget=8, coverage_bucket_hours=6)
    assert res["queries_used"] == res["queries_max"] == 8
    rows = next(e for e in res["entity_metrics"] if e["metric"] == "top_sources")["entities"]
    assert {r["status"] for r in rows} == {"unverified_new", "unverified_vanished"}
    assert {r["backfill"] for r in rows} == {"budget_exhausted"}
    assert res["partial"] is True


async def test_counts_below_min_count_never_appear_significant(estate_faz) -> None:
    estate_faz.rows = build({"192.0.2.9": 20}, {"192.0.2.9": 5}, action="deny") + heartbeat()
    res = await run(metrics=["sessions_by_action", "deny_rate"])
    deny = metric(res, "sessions.deny")
    assert (deny["before"], deny["after"]) == (20, 5)  # a 75% drop, and still no verdict
    assert deny["significance"]["state"] == "insufficient_data"
    assert metric(res, "deny_rate")["significance"]["state"] == "insufficient_data"
    assert not any("sessions.deny" in line for line in res["summary"])
    # Reaching min_count on one side is enough to test it.
    estate_faz.rows = build({"192.0.2.9": 80}, {"192.0.2.9": 5}, action="deny") + heartbeat()
    res = await run(metrics=["sessions_by_action"], min_count=30)
    assert metric(res, "sessions.deny")["significance"]["state"] == "significant"
    res = await run(metrics=["sessions_by_action"], min_count=81)
    assert metric(res, "sessions.deny")["significance"]["state"] == "insufficient_data"


async def test_a_gap_in_either_window_marks_every_metric_and_is_named(estate_faz) -> None:
    # The estate: FGT-ACME-02 sends nothing 14:00-18:00, inside AFTER.
    res = await run(device=None, metrics=["sessions_by_action", "deny_rate", "top_sources"])
    assert res["blocks_drop_claim"] is True
    assert {m["coverage"] for m in res["metrics"]} == {"coverage_limited"}
    assert {e["coverage"] for e in res["entity_metrics"]} == {"coverage_limited"}
    gaps = res["coverage"]["after"]["gaps"]
    assert [(g["devname"], g["start"], g["end"]) for g in gaps] == [
        ("FGT-ACME-02", "2024-03-01 14:00:00", "2024-03-01 18:00:00")
    ]
    assert res["coverage"]["before"]["gaps"] == []
    text = "\n".join(res["summary"])
    assert "coverage_limited" in text and "2024-03-01 14:00:00 to 2024-03-01 18:00:00" in text
    # deny moved 48 -> 120 and is significant, yet it is withheld from the summary.
    assert metric(res, "sessions.deny")["significance"]["state"] == "significant"
    assert not any(line.startswith("sessions.deny") for line in res["summary"])
    assert any(c["code"] == "log_gap" and c["window"] == "after" for c in res["comparability"])
    # Scoped to the device that kept logging, the same change is covered and reported.
    res = await run(device=DEV, metrics=["sessions_by_action"])
    assert res["blocks_drop_claim"] is False
    assert metric(res, "sessions.deny")["coverage"] == "covered"
    assert any(line.startswith("sessions.deny: 24 -> 72") for line in res["summary"])


async def test_unmeasured_coverage_is_not_covered(estate_faz, monkeypatch) -> None:
    async def boom(*_a: Any, **_k: Any) -> Any:
        raise ValueError("no devices given and logstats listed none")

    monkeypatch.setattr(compare, "log_coverage", boom)
    res = await run(metrics=["sessions_by_action"])
    assert {m["coverage"] for m in res["metrics"]} == {"unmeasured"}
    assert res["blocks_drop_claim"] is True and res["partial"] is True
    assert res["coverage"]["before"]["measured"] is False
    assert not any(line.startswith("sessions.") for line in res["summary"])


async def test_nothing_is_labelled_exact_from_a_sample(estate_faz, monkeypatch) -> None:
    sent: list[dict] = []
    real = log_tools.query_logs

    async def spy(**kw: Any) -> dict[str, Any]:
        sent.append(kw)
        out = await real(**kw)
        # The appliance says a count is only a lower bound, and a ranking is not exact.
        if kw.get("count_only") and out.get("filter") and "deny" in out["filter"]:
            out["total_is_known"] = False
        if kw.get("group_by") == "srcip":
            out["is_exact"] = False
        return out

    monkeypatch.setattr(log_tools, "query_logs", spy)
    res = await run(metrics=["sessions_by_action", "deny_rate", "top_sources"])
    deny = metric(res, "sessions.deny")
    assert deny["is_exact"] is False and deny["exactness"] == "lower_bound"
    assert deny["significance"]["state"] == "not_tested" and "lower_bound" in deny["caveats"]
    rate = metric(res, "deny_rate")
    assert rate["is_exact"] is False and rate["significance"]["state"] == "not_tested"
    assert metric(res, "sessions.total")["is_exact"] is True
    group = next(e for e in res["entity_metrics"] if e["metric"] == "top_sources")
    assert "not_exact" in group["caveats"]
    assert all(r["is_exact"] is False for r in group["entities"])
    assert all(r["significance"]["state"] == "not_tested" for r in group["entities"])
    # And no route here is a sample.
    assert not any(kw.get("sample_by") for kw in sent)
    assert all(m["exactness"] != "bounded_sample" for m in res["metrics"])


async def test_budget_is_enforced_reported_and_partial_is_labelled(estate_faz) -> None:
    stats = 0
    real_stats = estate_faz.get_logstats

    async def counted(*a: Any, **k: Any) -> Any:
        nonlocal stats
        stats += 1
        return await real_stats(*a, **k)

    estate_faz.get_logstats = counted
    res = await run(query_budget=14, coverage_bucket_hours=12)
    made = len(calls(estate_faz)) + stats  # every search, FortiView call and logstats lookup
    assert res["queries_max"] == 14 and res["queries_used"] == made <= 14
    assert res["partial"] is True
    assert res["metrics_skipped"]
    assert {s["reason"] for s in res["metrics_skipped"]} <= {
        "budget_exhausted",
        "ranking unavailable: budget_exhausted",
    }
    assert any("query budget 14" in w for w in res["warnings"])
    assert res["summary"][-1].startswith("queries ") and "partial" in res["summary"][-1]
    # An ample budget finishes: nothing skipped, queries within it.
    full = await run(query_budget=200)
    assert full["queries_used"] <= 200 and not any(
        "budget" in s["reason"] for s in full["metrics_skipped"]
    )


async def test_concurrency_stays_within_the_logsearch_limit(estate_faz, monkeypatch) -> None:
    import asyncio

    live = peak = 0
    real = log_tools.query_logs

    async def slow(**kw: Any) -> dict[str, Any]:
        nonlocal live, peak
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.01)
        try:
            return await real(**kw)
        finally:
            live -= 1

    monkeypatch.setattr(log_tools, "query_logs", slow)
    await run(metrics=["sessions_by_action", "threat_counts"])
    assert 1 < peak <= log_tools.LOGSEARCH_CONCURRENCY_LIMIT


async def test_a_call_that_times_out_is_reported_not_raised(estate_faz, monkeypatch) -> None:
    real = log_tools.query_logs

    async def hang(**kw: Any) -> dict[str, Any]:
        if kw.get("count_only") and kw.get("filters"):
            import asyncio

            await asyncio.sleep(60)
        return await real(**kw)

    monkeypatch.setattr(log_tools, "query_logs", hang)
    monkeypatch.setattr(compare.Fetch, "__init__", _fast_fetch(compare.Fetch.__init__))
    res = await run(metrics=["sessions_by_action"])
    assert metric(res, "sessions.accept")["exactness"] == "unavailable"
    assert any(s["reason"] == "timeout" for s in res["metrics_skipped"])
    assert res["partial"] is True
    assert metric(res, "sessions.total")["exactness"] == "exact"


def _fast_fetch(init):
    def patched(self, budget, timeout, limit):
        init(self, budget, -14, limit)  # wait_for(timeout + 15) -> 1 s

    return patched


async def test_the_result_fits_the_cap_and_says_what_was_trimmed(estate_faz, monkeypatch) -> None:
    many = sources("192.0.2", [3] * 60)
    estate_faz.rows = build(many, {**many, **sources("198.51.100", [4] * 60)}) + heartbeat()
    full = await run(metrics=["top_sources"], top_n=50)
    size = len(json.dumps(full))
    assert size > 20_000  # the cap below really bites
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 20_000)
    res = await run(metrics=["top_sources"], top_n=50)
    assert len(json.dumps(res)) <= 20_000
    group = res["entity_metrics"][0]
    assert "rows_trimmed_for_result_cap" in group["caveats"] and res["partial"] is True
    assert len(group["entities"]) < len(full["entity_metrics"][0]["entities"])
    assert any("FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])


async def test_the_default_result_is_far_below_the_default_cap(estate_faz) -> None:
    res = await run(device=None, query_budget=200)
    assert len(json.dumps(res)) < get_settings().FAZ_MAX_RESULT_BYTES // 4


async def test_masking_round_trips_entities_and_the_summary_names_none(estate_faz) -> None:
    res = await run(metrics=["sessions_by_action", "top_sources"])
    engine = FPEEngine(KEY)
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(res)
    row = next(r for e in masked["entity_metrics"] for r in e["entities"] if r["status"])
    raws = {r["srcip"] for e in res["entity_metrics"] for r in e["entities"]}
    tokens = {r["srcip"] for e in masked["entity_metrics"] for r in e["entities"]}
    assert SCANNER in raws and not (raws & tokens) and row
    assert SCANNER not in json.dumps(masked)
    # Entity values come back through the argument unmasker (what a follow-up call sends).
    unmasker = ArgUnmasker(engine)
    back = {unmasker.resolve_scalar(t, "ip") for t in tokens}
    assert back == raws
    # The summary carries no entity: nothing in it needs masking.
    assert not any(raw in line for raw in raws for line in res["summary"])
    # Device names in the coverage block are keyed devname, so the device flag masks them.
    assert DEV not in json.dumps(masked["coverage"])


async def test_the_device_scope_reaches_every_query_unmasked(estate_faz) -> None:
    await run(metrics=["sessions_by_action", "top_sources", "top_apps", "threat_counts"])
    searches = calls(estate_faz)
    assert searches
    for name, kw in searches:
        assert _device_names(kw["device"]) == {DEV}, (name, kw)


@pytest.mark.parametrize(
    ("scope", "needle"),
    [
        ({"interface": "wan1"}, "scope filter 'interface' is not supported"),
        ({"src_subnet": "192.0.2.0/24"}, "scope filter 'src_subnet' is not supported"),
        ({"dst_subnet": "192.0.2.0/24"}, "scope filter 'dst_subnet' is not supported"),
        ({"policyid": [10]}, "scope 'policyid' cannot be applied to top_sources"),
    ],
)
async def test_an_unsupported_scope_filter_is_refused_not_dropped(
    estate_faz, scope: dict, needle: str
) -> None:
    out = await run_skill("compare_windows", params(metrics=["top_sources"], **scope))
    assert out["status"] == "error" and out["error"] == "invalid_skill_params"
    assert needle in out["message"]
    assert estate_faz.calls == []  # refused before anything reached the appliance


async def test_policyid_scope_is_applied_to_the_count_metrics(estate_faz) -> None:
    rows = build({"192.0.2.9": 40}, {"192.0.2.9": 40}) + [
        {**r, "policyid": 99} for r in build({"192.0.2.8": 50}, {"192.0.2.8": 50})
    ]
    estate_faz.rows = rows + heartbeat()
    res = await run(policyid=[10], metrics=["sessions_by_action"])
    assert metric(res, "sessions.total")["before"] == 40  # policy 99 left out
    assert res["scope"]["policyid"] == [10]


async def test_device_scope_with_alert_metrics_is_refused(estate_faz) -> None:
    out = await run_skill("compare_windows", params(metrics=["alerts_by_severity"]))
    assert (
        out["status"] == "error" and "scope 'device' cannot be applied to alerts" in out["message"]
    )


async def test_a_dst_straddling_pair_uses_elapsed_hours(estate_faz) -> None:
    ny = ZoneInfo("America/New_York")  # spring forward 2024-03-10 02:00

    async def tz() -> ZoneInfo:
        return ny

    estate_faz.get_system_timezone = tz
    win = (
        {"start": "2024-03-03 00:00:00", "end": "2024-03-10 00:00:00"},
        {"start": "2024-03-10 00:00:00", "end": "2024-03-17 00:00:00"},
    )
    estate_faz.rows = build({"192.0.2.9": 336}, {"192.0.2.9": 334}, window=win) + heartbeat(win)
    res = await run(
        windows={
            "mode": "explicit",
            "before": "2024-03-03 00:00:00|2024-03-10 00:00:00",
            "after": "2024-03-10 00:00:00|2024-03-17 00:00:00",
        },
        metrics=["sessions_by_action"],
        coverage_bucket_hours=24,
    )
    before, after = res["windows"]
    assert (before["elapsed_hours"], after["elapsed_hours"]) == (168, 167)
    assert (before["dst_shift_minutes"], after["dst_shift_minutes"]) == (0, 60)
    m = metric(res, "sessions.accept")
    assert m["rate_per_hour_before"] == round(336 / 168, 4)
    assert m["rate_per_hour_after"] == round(334 / 167, 4)
    assert "dst" in m["caveats"] and res["timezone"] == "America/New_York"
    assert any("clock change" in w for w in res["warnings"])
    assert res["windows"][1]["start"] == "2024-03-10 00:00:00"


async def test_a_window_endpoint_in_the_changeover_hour_is_refused(estate_faz) -> None:
    async def tz() -> ZoneInfo:
        return ZoneInfo("America/New_York")

    estate_faz.get_system_timezone = tz
    out = await run_skill(
        "compare_windows",
        params(
            windows={
                "mode": "explicit",
                "before": "2024-03-03 00:00:00|2024-03-10 02:30:00",
                "after": "2024-03-11 00:00:00|2024-03-12 00:00:00",
            }
        ),
    )
    assert out["status"] == "error" and "falls in a clock change" in out["message"]


@pytest.mark.parametrize(
    ("windows", "needle"),
    [
        (
            {"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE, "length_hours": 12},
            "length_hours not used by mode 'explicit'",
        ),
        (
            {
                "mode": "around_change",
                "change_time": "2024-03-01 12:00:00",
                "length_hours": 6,
                "before": BEFORE_RANGE,
            },
            "before not used by mode 'around_change'",
        ),
        (
            {
                "mode": "same_weekday",
                "change_time": "2024-03-08 12:00:00",
                "length_hours": 6,
                "gap_hours": 1,
            },
            "gap_hours not used by mode 'same_weekday'",
        ),
    ],
)
async def test_a_window_field_the_mode_ignores_is_refused(estate_faz, windows, needle) -> None:
    out = await run_skill("compare_windows", params(windows=windows))
    assert out["status"] == "error" and needle in out["message"]
    assert estate_faz.calls == []


async def test_around_change_uses_elapsed_length_and_gap(estate_faz) -> None:
    estate_faz.rows = build({"192.0.2.9": 40}, {"192.0.2.9": 40}) + heartbeat()
    res = await run(
        windows={
            "mode": "around_change",
            "change_time": "2024-03-01 12:00:00",
            "length_hours": 6,
            "gap_hours": 1,
        },
        metrics=["sessions_by_action"],
    )
    before, after = res["windows"]
    assert (before["start"], before["end"]) == ("2024-03-01 06:00:00", "2024-03-01 12:00:00")
    assert (after["start"], after["end"]) == ("2024-03-01 13:00:00", "2024-03-01 19:00:00")


async def test_same_weekday_compares_with_the_week_before(estate_faz) -> None:
    estate_faz.rows = build(
        {"192.0.2.9": 40}, {"192.0.2.9": 40}, window=(BEFORE, AFTER)
    ) + heartbeat((BEFORE, AFTER))
    res = await run(
        windows={
            "mode": "same_weekday",
            "change_time": "2024-03-08 12:00:00",
            "length_hours": 12,
            "baseline_weeks": 1,
        },
        metrics=["sessions_by_action"],
    )
    assert res["windows"][0] == {
        "role": "before",
        "start": "2024-03-01 12:00:00",
        "end": "2024-03-02 00:00:00",
        "elapsed_hours": 12,
        "dst_shift_minutes": 0,
    }
    assert res["windows"][1]["start"] == "2024-03-08 12:00:00"


async def test_alerts_and_incidents_use_the_count_endpoints(estate_faz, monkeypatch) -> None:
    asked: list[tuple[str, str]] = []

    def counter(kind: str, data: Any):
        async def count(**kw: Any) -> dict[str, Any]:
            asked.append((kind, kw["filter"]))
            n = 50 if kw["time_range"].startswith("2024-03-01 00") else 5
            return {"status": "success", "data": {"count": n} if data else "??"}

        return count

    monkeypatch.setattr(event_tools, "get_alert_count", counter("alerts", True))
    monkeypatch.setattr(incident_tools, "get_incident_count", counter("incidents", False))
    res = await run(device=None, metrics=["alerts_by_severity", "incidents_by_severity"])
    crit = metric(res, "alerts.critical")
    assert (crit["before"], crit["after"], crit["exactness"]) == (50, 5, "exact")
    assert "response_shape_unconfirmed" in crit["caveats"]
    assert ("alerts", "severity==critical") in asked
    assert metric(res, "incidents.high")["exactness"] == "unavailable"
    assert any(s["reason"] == "unreadable_count" for s in res["metrics_skipped"])


async def test_a_signature_seen_in_one_window_is_looked_up_in_the_other(estate_faz) -> None:
    res = await run(metrics=["top_ips_signatures", "top_countries"])
    ips = next(e for e in res["entity_metrics"] if e["metric"] == "top_ips_signatures")
    row = ips["entities"][0]
    assert row["attack"] == "SSH.Brute.Force" and row["status"] == "new" and row["before"] == 0
    assert ips["route"] == "fortiview:top-threats" and ips["dimension"] == "attack"
    # The estate has no destination country: the ranking is empty and nothing is invented.
    countries = next(e for e in res["entity_metrics"] if e["metric"] == "top_countries")
    assert countries["entities"] == []


async def test_default_metrics_are_the_issue_set_without_alerts() -> None:
    assert set(compare.DEFAULT_METRICS) == {
        "sessions_by_action",
        "deny_rate",
        "threat_counts",
        "top_sources",
        "top_destinations",
        "top_policies",
        "top_countries",
        "top_apps",
        "top_ips_signatures",
    }


def test_every_backfill_filter_is_a_measured_pair() -> None:
    from fortianalyzer_mcp.query.groups import VIEW_FILTER_FIELDS

    for spec in compare.ENTITY_SPECS.values():
        if spec.filter_field is not None:
            assert spec.filter_field in VIEW_FILTER_FIELDS[spec.view], spec.metric
    assert compare.ENTITY_SPECS["top_apps"].filter_field is None


async def test_the_skill_is_read_only_and_uses_no_write_route(estate_faz) -> None:
    await run(device=None)
    assert {c[0] for c in estate_faz.calls} <= {
        "logsearch_start",
        "logsearch_fetch",
        "logsearch_cancel",
        "fortiview_run",
        "fortiview_fetch",
        "get_logstats",
    }


async def test_a_measured_zero_total_does_not_discard_the_other_sides_deny_rate(
    estate_faz,
) -> None:
    # before: no sessions at all; after: 1000 sessions, 100 denied.
    estate_faz.rows = (
        build({}, {"192.0.2.9": 900}, action="accept")
        + build({}, {"192.0.2.8": 100}, action="deny")
        + heartbeat()
    )
    res = await run(metrics=["deny_rate"])
    m = metric(res, "deny_rate")
    assert m["before"] is None and m["after"] == 0.1
    assert "zero_sessions_before" in m["caveats"]
    assert "before_unmeasured" not in m["caveats"]
    assert m["significance"]["state"] == "not_tested"
    assert m["exactness"] == "lower_bound" and m["is_exact"] is False


async def test_a_zero_base_has_no_pct_change_and_says_so(estate_faz) -> None:
    estate_faz.rows = build({}, {"192.0.2.9": 80}, action="deny") + heartbeat()
    res = await run(metrics=["sessions_by_action"])
    m = metric(res, "sessions.deny")
    assert (m["before"], m["after"]) == (0, 80)
    assert m["pct_change"] is None and "zero_base" in m["caveats"]
    assert m["rate_per_hour_before"] == 0  # a zero rate is a rate, not a missing one


async def test_the_summary_is_built_after_the_cap_trims(estate_faz, monkeypatch) -> None:
    many = {**sources("192.0.2", [3] * 60), "192.0.2.250": 200}  # 200 keeps coverage dense
    estate_faz.rows = build(many, {**many, **sources("198.51.100", [40] * 60)}) + heartbeat()
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 20_000)
    res = await run(metrics=["top_sources"], top_n=50)
    assert res["partial"] is True
    assert "rows_trimmed_for_result_cap: top_sources" in "\n".join(res["summary"])
    assert res["summary"][-1].endswith("partial.")
    left = sum(
        r["significance"]["state"] == "significant" for r in res["entity_metrics"][0]["entities"]
    )
    line = next(x for x in res["summary"] if x.startswith("top_sources:"))
    assert f"{left} significant entity change" in line


def test_lopsided_exposure_uses_the_exact_tail_not_the_normal_approximation() -> None:
    # 10 events in 1 h against 3000 in 720 h: n = 3010 but n*p is only about 4.2.
    p = poisson_rate_test(10, 1, 3000, 720)
    assert p == pytest.approx(0.0108, abs=0.0005)
    assert p >= 0.01  # not significant; the normal approximation said 0.0044
    n, q = 3010, 1 / 721
    z = (10 - n * q) / math.sqrt(n * q * (1 - q))
    assert math.erfc(abs(z) / math.sqrt(2)) < 0.01  # what the removed shortcut claimed


def test_exact_tail_matches_an_independent_sum_for_large_n() -> None:
    n, p = 3010, 1 / 721
    pmf = [
        math.exp(
            math.lgamma(n + 1)
            - math.lgamma(i + 1)
            - math.lgamma(n - i + 1)
            + i * math.log(p)
            + (n - i) * math.log1p(-p)
        )
        for i in range(n + 1)
    ]
    expected = sum(x for x in pmf if x <= pmf[10] * (1 + 1e-9))
    assert poisson_rate_test(10, 1, 3000, 720) == pytest.approx(expected, rel=1e-6)
    # Mirror image: the longer window first.
    assert poisson_rate_test(3000, 720, 10, 1) == pytest.approx(expected, rel=1e-6)


def test_balanced_large_n_known_value_and_branches_agree_near_the_switch() -> None:
    # 2100 vs 2000 at equal exposure: z = 100/sqrt(4100) -> p = 0.1186 (normal branch).
    assert poisson_rate_test(2100, 5, 2000, 5) == pytest.approx(0.1186, abs=1e-3)
    # Just below and above n = EXACT_MAX_N the exact and normal branches agree.
    lo = poisson_rate_test(1000, 1, 1040, 1)  # n = 2040 > 2000: normal
    exact = poisson_rate_test(980, 1, 1020, 1)  # n = 2000: exact
    z = abs(980 - 1000) / math.sqrt(500)
    assert exact == pytest.approx(math.erfc(z / math.sqrt(2)), rel=0.06)
    z = abs(1000 - 1020) / math.sqrt(510)
    assert lo == pytest.approx(math.erfc(z / math.sqrt(2)), rel=0.06)
    assert NORMAL_MIN_EXPECTED == 10


def test_small_expected_cells_are_not_tested_for_deny_rate() -> None:
    from fortianalyzer_mcp.utils.rate_tests import proportions_are_testable

    assert not proportions_are_testable(30, 30, 0, 3000)  # the 30-session side expects 0.3
    assert proportions_are_testable(40, 1000, 0, 1000)
    assert proportions_are_testable(300, 1000, 500, 1000)


async def test_deny_rate_with_tiny_expected_cells_is_not_tested(estate_faz) -> None:
    # before: 30 sessions, all denied; after: 3000 sessions, none. min_count is met, but
    # the pooled rate (0.0099) expects 0.3 denials in the small window: no z-test.
    estate_faz.rows = (
        build({"192.0.2.8": 30}, {}, action="deny")
        + build({}, {"192.0.2.9": 3000}, action="accept")
        + heartbeat()
    )
    res = await run(metrics=["deny_rate"], min_count=30)
    m = metric(res, "deny_rate")
    assert (m["before"], m["after"]) == (1.0, 0)
    assert m["significance"]["state"] == "not_tested"
    assert "small_expected_counts" in m["caveats"]


async def test_a_trim_leaves_counts_summary_and_partial_consistent(estate_faz, monkeypatch) -> None:
    many = {**sources("192.0.2", [3] * 60), "192.0.2.250": 200}
    estate_faz.rows = build(many, {**many, **sources("198.51.100", [40] * 60)}) + heartbeat()
    cap = 20_000
    full = await run(metrics=["top_sources"], top_n=50)
    total = full["entity_metrics"][0]["counts"]
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", cap)
    res = await run(metrics=["top_sources"], top_n=50)
    group = res["entity_metrics"][0]
    kept: dict[str, int] = {}
    for r in group["entities"]:
        kept[r["status"]] = kept.get(r["status"], 0) + 1
    assert group["counts"] == kept  # what is returned
    assert group["counts_total"] == total  # what existed before the trim
    assert group["rows_trimmed"] and group["rows_trimmed"] == {
        k: v - kept.get(k, 0) for k, v in total.items() if v > kept.get(k, 0)
    }
    assert sum(group["rows_trimmed"].values()) == len(full["entity_metrics"][0]["entities"]) - len(
        group["entities"]
    )
    assert res["partial"] is True and res["summary"][-1].endswith("partial.")
    assert any(
        f"{sum(group['rows_trimmed'].values())} least-significant" in w for w in res["warnings"]
    )
    line = next(x for x in res["summary"] if x.startswith("top_sources:"))
    sig = sum(r["significance"]["state"] == "significant" for r in group["entities"])
    assert f"{sig} significant entity change" in line
    assert len(json.dumps(res)) <= cap
    # No trim: nothing is reported as dropped.
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 0)
    again = await run(metrics=["top_sources"], top_n=50)
    assert again["entity_metrics"][0]["rows_trimmed"] == {}
    assert again["entity_metrics"][0]["counts"] == again["entity_metrics"][0]["counts_total"]


async def test_drift_threshold_and_top_n(estate_faz, monkeypatch, tmp_path):
    import os

    settings = get_settings()
    monkeypatch.setattr(settings, "FAZ_ENRICH_DBIP", True)
    monkeypatch.setattr(settings, "FAZ_ENRICH_DATA_DIR", str(tmp_path))
    (tmp_path / "dbip_asn.csv").write_text(
        "1.1.1.1,1.1.1.1,64512,Example\n8.8.8.8,8.8.8.8,64513,Other\n"
    )
    estate_faz.rows = (
        heartbeat()
        + build(
            {"1.1.1.1": 100},
            {"1.1.1.1": 60},
            dstcountry="Australia",
            srccountry="Canada",
            srcintfrole="wan",
        )
        + build({}, {"8.8.8.8": 40}, dstcountry="France", srccountry="Japan", srcintfrole="wan")
        + build({}, {"8.8.8.8": 2}, dstcountry="Spain", srccountry="Mexico", srcintfrole="wan")
    )
    out = await run(metrics=["geo_drift"], min_count=2, min_share_pct=5)
    drift = out["geo_drift"]
    assert drift, out["metrics_skipped"]
    findings = drift["findings"]
    assert [r["dstcountry"] for r in findings if "dstcountry" in r] == ["France"], drift
    assert [r["srccountry"] for r in findings if "srccountry" in r] == ["Japan"]
    new = next(r for r in findings if r.get("asn") == 64513)
    assert "ASN of top-N" in new["basis"] and new["count"] == 42 and new["status"] == "new"
    assert drift["attribution"]
    assert drift["wan_samples"]["after"]["rows"] == 102
    assert any("accepted inbound" in r["basis"] and r.get("asn") == 64513 for r in findings)
    assert any(r.get("asn") == 64513 and "top-N srcip" in r["basis"] for r in findings)
    assert not (await run(metrics=["geo_drift"], min_count=50))["geo_drift"]["findings"]
    assert (await run(metrics=["top_countries"]))["geo_drift"] is None
    os.utime(tmp_path / "dbip_asn.csv", (1, 1))
    stale = (await run(metrics=["geo_drift"]))["geo_drift"]
    assert any("stale" in g for g in stale["gaps"])
    assert not any("asn" in r for r in stale["findings"])
    os.utime(tmp_path / "dbip_asn.csv")
    monkeypatch.setattr(settings, "FAZ_ABUSE_CDN_RANGES", ["8.8.8.8/32"])
    second = await run(metrics=["geo_drift"])
    assert not any("asn" in r for r in second["geo_drift"]["findings"])


async def test_geo_drift_no_comparable_coverage(estate_faz, monkeypatch):
    async def unavailable(*args, **kwargs):
        raise RuntimeError("no coverage")

    monkeypatch.setattr(compare, "log_coverage", unavailable)
    out = await run(metrics=["geo_drift"])
    assert out["geo_drift"] is None
    assert any(row["metric"] == "geo_drift" for row in out["metrics_skipped"])
