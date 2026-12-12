"""Comparison windows, log coverage and comparability caveats (#24). Fixed clocks only."""

from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from fortianalyzer_mcp.tools import log_tools
from fortianalyzer_mcp.utils import log_coverage as lc
from fortianalyzer_mcp.utils.comparability import blocks_drop_claim, comparability_caveats
from fortianalyzer_mcp.utils.comparison_windows import (
    build_comparison_windows,
    rate_per_hour,
    window_dicts,
)
from fortianalyzer_mcp.utils.log_coverage import log_coverage
from tests.estate import AFTER, BEFORE

NY = ZoneInfo("America/New_York")  # spring forward 2024-03-10 02:00
NOW = datetime(2024, 6, 1, 12, 0, 0)


def test_dst_week_is_167_hours_and_rates_use_elapsed_time() -> None:
    cw = build_comparison_windows(
        "explicit",
        faz_tz=NY,
        now=NOW,
        before="2024-03-03 00:00:00|2024-03-10 00:00:00",  # no change inside: 168 h
        after="2024-03-10 00:00:00|2024-03-17 00:00:00",  # spring forward: 167 h
    )
    b, a = cw.by_role("before"), cw.by_role("after")
    assert (b.elapsed_hours, a.elapsed_hours) == (168, 167)
    assert a.dst_shift_seconds == 3600 and b.dst_shift_seconds == 0
    assert rate_per_hour(1670, a) == 10 and rate_per_hour(1680, b) == 10
    assert any("clock change" in w for w in cw.warnings)
    assert cw.tz_known and cw.timezone == "America/New_York"
    assert window_dicts(cw)["after"] == {"start": a.start, "end": a.end}


def test_unequal_explicit_lengths_warn_and_equal_do_not() -> None:
    cw = build_comparison_windows(
        "explicit",
        faz_tz=ZoneInfo("UTC"),
        before="2024-03-01 00:00:00|2024-03-01 12:00:00",
        after="2024-03-01 12:00:00|2024-03-02 00:00:00",
    )
    assert not cw.warnings
    cw = build_comparison_windows(
        "explicit",
        faz_tz=ZoneInfo("UTC"),
        before="2024-03-01 00:00:00|2024-03-01 12:00:00",
        after="2024-03-01 12:00:00|2024-03-02 06:00:00",
    )
    assert any("more than 1%" in w for w in cw.warnings)


def test_same_weekday_k4_baselines_share_weekday_and_hours() -> None:
    t = datetime(2024, 3, 21, 9, 0, 0)  # a Thursday, after the DST change
    cw = build_comparison_windows(
        "same_weekday", faz_tz=NY, now=NOW, change_time=t, length=timedelta(hours=3)
    )
    base = [w for w in cw.windows if w.role.startswith("baseline_")]
    assert [w.role for w in base] == ["baseline_4", "baseline_3", "baseline_2", "baseline_1"]
    for i, w in zip(range(4, 0, -1), base, strict=True):
        s = datetime.strptime(w.start, "%Y-%m-%d %H:%M:%S")
        e = datetime.strptime(w.end, "%Y-%m-%d %H:%M:%S")
        assert s == t - timedelta(weeks=i) and s.weekday() == t.weekday()
        assert (s.hour, e.hour) == (9, 12)
    # baseline_2 is 2024-03-07 (before the change), 3 wall hours = 3 elapsed hours: all equal here
    assert {w.elapsed_hours for w in cw.windows} == {3.0}
    assert cw.by_role("after").start == "2024-03-21 09:00:00"


def test_same_weekday_across_dst_keeps_wall_hours_and_changes_elapsed() -> None:
    t = datetime(2024, 3, 10, 0, 0, 0)  # window spans the 02:00 change; baselines do not
    cw = build_comparison_windows(
        "same_weekday", faz_tz=NY, now=NOW, change_time=t, length=timedelta(hours=6)
    )
    after = cw.by_role("after")
    assert after.elapsed_hours == 6 and after.end == "2024-03-10 07:00:00"  # 6 elapsed = 7 wall
    assert cw.by_role("baseline_1").end == "2024-03-03 07:00:00"
    assert cw.by_role("baseline_1").elapsed_hours == 7  # wall hours kept, so elapsed differs
    assert any("more than 1%" in w for w in cw.warnings)


def test_around_change_with_gap() -> None:
    t = datetime(2024, 3, 1, 12, 0, 0)
    cw = build_comparison_windows(
        "around_change",
        faz_tz=ZoneInfo("UTC"),
        now=NOW,
        change_time=t,
        length=timedelta(hours=6),
        gap=timedelta(minutes=30),
    )
    assert cw.by_role("before").time_range == "2024-03-01 06:00:00|2024-03-01 12:00:00"
    assert cw.by_role("after").time_range == "2024-03-01 12:30:00|2024-03-01 18:30:00"
    assert not cw.warnings


def test_future_window_is_refused() -> None:
    with pytest.raises(ValueError, match="after the ingest clock"):
        build_comparison_windows(
            "around_change",
            faz_tz=ZoneInfo("UTC"),
            now=datetime(2024, 3, 1, 13, 0, 0),
            change_time=datetime(2024, 3, 1, 12, 0, 0),
            length=timedelta(hours=6),
        )


def test_window_across_spring_forward_is_one_elapsed_hour_for_two_wall_hours() -> None:
    cw = build_comparison_windows(
        "explicit",
        faz_tz=NY,
        now=datetime(2024, 3, 10, 3, 30, 0),
        before="2024-03-10 00:00:00|2024-03-10 01:00:00",
        after="2024-03-10 01:00:00|2024-03-10 03:00:00",  # 01:00 EST to 03:00 EDT
    )
    assert cw.by_role("after").elapsed_hours == 1


def test_unknown_timezone_falls_back_and_says_so() -> None:
    cw = build_comparison_windows(
        "explicit",
        faz_tz=None,
        now=NOW,
        before="2024-03-03 00:00:00|2024-03-10 00:00:00",
        after="2024-03-10 00:00:00|2024-03-17 00:00:00",
    )
    assert not cw.tz_known and cw.timezone == "unknown"
    assert cw.by_role("after").elapsed_hours == 168  # wall clock: DST not seen
    assert any("wall-clock arithmetic" in n for n in cw.notes)
    assert any(c.code == "tz_unknown" for c in comparability_caveats(cw))


def test_bad_arguments() -> None:
    with pytest.raises(ValueError):
        build_comparison_windows("nope")
    with pytest.raises(ValueError):
        build_comparison_windows("around_change", change_time=NOW)
    with pytest.raises(ValueError):
        build_comparison_windows("explicit", before="2024-03-01|2024-03-02")


# --- coverage over the estate fixture -------------------------------------------------


def _count(estate) -> Any:
    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        return await log_tools.query_logs(
            adom="acme",
            logtype=logtype,
            device=device,
            time_range=f"{win['start']}|{win['end']}",
            count_only=True,
        )

    return count


async def test_gap_in_after_window_names_the_device_and_lowers_coverage(estate_faz) -> None:
    rep = await log_coverage(
        "acme",
        AFTER,
        ["FGT-ACME-01", "FGT-ACME-02"],
        client=estate_faz,
        bucket_hours=1,
        faz_tz=ZoneInfo("UTC"),
        count=_count(estate_faz),
    )
    assert rep.coverage_ratio is not None and rep.coverage_ratio < 1
    assert [(g.device, g.start, g.end) for g in rep.gaps] == [
        ("FGT-ACME-02", "2024-03-01 14:00:00", "2024-03-01 18:00:00")
    ]
    assert rep.device_ratio["FGT-ACME-01"] == 1 and rep.device_ratio["FGT-ACME-02"] == 8 / 12
    assert rep.query_budget_used == 24 and rep.query_budget_max == 24 and not rep.partial
    assert not any(b.partial_bucket for b in rep.buckets)  # window is hour aligned


async def test_before_window_is_complete(estate_faz) -> None:
    rep = await log_coverage(
        "acme",
        BEFORE,
        None,
        client=estate_faz,
        bucket_hours=4,
        count=_count(estate_faz),
        faz_tz=ZoneInfo("UTC"),
    )
    assert rep.coverage_ratio == 1 and rep.gaps == []
    assert {b.device for b in rep.buckets} == {"FGT-ACME-01", "FGT-ACME-02"}


async def test_coarse_bucket_hides_a_short_gap_and_says_so(estate_faz) -> None:
    rep = await log_coverage(
        "acme",
        AFTER,
        ["FGT-ACME-02"],
        client=estate_faz,
        bucket_hours=4,
        faz_tz=ZoneInfo("UTC"),
        count=_count(estate_faz),
    )
    assert rep.gaps == []  # 14:00-18:00 straddles the 12-16 and 16-20 buckets


async def test_hourly_week_is_coarsened_not_fired(estate_faz) -> None:
    calls = []

    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        calls.append(win)
        return {"status": "success", "total": 1}

    week = {"start": "2024-03-01 00:00:00", "end": "2024-03-08 00:00:00"}
    rep = await log_coverage(
        "acme",
        week,
        ["FGT-ACME-01"],
        client=estate_faz,
        bucket_hours=1,
        faz_tz=ZoneInfo("UTC"),
        count=count,
        query_budget=48,
    )
    assert len(calls) == rep.query_budget_used <= 48
    assert rep.bucket_hours == 4 and any("coarsened from 1 h to 4 h" in n for n in rep.notes)


async def test_pairs_beyond_budget_are_refused(estate_faz) -> None:
    with pytest.raises(ValueError, match="exceed the query budget"):
        await log_coverage(
            "acme",
            AFTER,
            [f"d{i}" for i in range(5)],
            client=estate_faz,
            logtypes=("traffic", "event"),
            query_budget=8,
            count=_count(estate_faz),
        )


async def test_edge_buckets_are_marked_partial(estate_faz) -> None:
    w = {"start": "2024-03-01 12:30:00", "end": "2024-03-01 15:15:00"}
    rep = await log_coverage(
        "acme",
        w,
        ["FGT-ACME-01"],
        client=estate_faz,
        bucket_hours=1,
        faz_tz=ZoneInfo("UTC"),
        count=_count(estate_faz),
    )
    assert [b.partial_bucket for b in rep.buckets] == [True, False, False, True]


async def test_timeout_leaves_bucket_unmeasured_and_partial(estate_faz) -> None:
    n = 0

    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        nonlocal n
        n += 1
        if n == 2:
            return {"status": "error", "error": "search_timeout"}
        return {"status": "success", "total": 5}

    rep = await log_coverage(
        "acme",
        BEFORE,
        ["FGT-ACME-01"],
        client=estate_faz,
        bucket_hours=4,
        faz_tz=ZoneInfo("UTC"),
        count=count,
    )
    assert rep.partial and [b.error for b in rep.buckets] == [None, "search_timeout", None]
    assert rep.coverage_ratio == 1  # unmeasured time is excluded, not counted as covered
    caveats = comparability_caveats(
        build_comparison_windows(
            "explicit", faz_tz=ZoneInfo("UTC"), before=BEFORE_R, after=AFTER_R
        ),
        {"before": rep, "after": rep},
    )
    assert blocks_drop_claim(caveats)


async def test_deadline_skips_remaining_buckets(
    estate_faz, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = iter([0.0, 0.0])  # start, first bucket; then 1000 s on
    monkeypatch.setattr(lc, "time", SimpleNamespace(monotonic=lambda: next(clock, 1000.0)))

    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        return {"status": "success", "total": 1}

    rep = await log_coverage(
        "acme",
        BEFORE,
        ["FGT-ACME-01"],
        client=estate_faz,
        bucket_hours=4,
        faz_tz=ZoneInfo("UTC"),
        count=count,
        deadline_s=300,
    )
    assert rep.query_budget_used == 1 and rep.partial
    assert [b.error for b in rep.buckets][1:] == ["deadline_exceeded"] * 2


async def test_logstats_newest_time_skips_searches_after_it(estate_faz) -> None:
    calls = []

    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        calls.append(win)
        return {"status": "success", "total": 1}

    later = {"start": "2024-03-02 00:00:00", "end": "2024-03-02 04:00:00"}  # after every log
    rep = await log_coverage(
        "acme",
        later,
        ["FGT-ACME-01"],
        client=estate_faz,
        bucket_hours=1,
        faz_tz=ZoneInfo("UTC"),
        count=count,
    )
    assert calls == [] and rep.query_budget_used == 0
    assert rep.coverage_ratio == 0 and rep.buckets[0].source == "logstats"


BEFORE_R = f"{BEFORE['start']}|{BEFORE['end']}"
AFTER_R = f"{AFTER['start']}|{AFTER['end']}"


async def test_gap_blocks_a_drop_claim(estate_faz) -> None:
    cw = build_comparison_windows(
        "explicit", faz_tz=ZoneInfo("UTC"), now=NOW, before=BEFORE_R, after=AFTER_R
    )
    reports = {
        role: await log_coverage(
            "acme",
            {"start": w.start, "end": w.end},
            ["FGT-ACME-02"],
            client=estate_faz,
            bucket_hours=1,
            faz_tz=ZoneInfo("UTC"),
            count=_count(estate_faz),
        )
        for role, w in ((w.role, w) for w in cw.windows)
    }
    caveats = comparability_caveats(cw, reports)
    assert {(c.code, c.window) for c in caveats} >= {
        ("low_coverage", "after"),
        ("log_gap", "after"),
    }
    assert not [c for c in caveats if c.window == "before"]
    assert blocks_drop_claim(caveats)
    assert blocks_drop_claim(comparability_caveats(cw))  # no coverage checked: blocked
    clean = comparability_caveats(cw, {"before": reports["before"], "after": reports["before"]})
    assert not blocks_drop_claim(clean)


# --- DST changeover hours (review findings) ---------------------------------------------


def test_change_time_in_repeated_hour_is_refused_not_degenerate() -> None:
    for length in (timedelta(minutes=30), timedelta(hours=1)):
        with pytest.raises(ValueError, match="clock change"):
            build_comparison_windows(
                "around_change",
                faz_tz=NY,
                now=NOW,
                change_time=datetime(2024, 11, 3, 1, 30),
                length=length,
            )


def test_explicit_window_in_skipped_hour_is_refused_not_negative() -> None:
    with pytest.raises(ValueError, match="clock change"):
        build_comparison_windows(
            "explicit",
            faz_tz=NY,
            now=NOW,
            before="2024-03-09 00:00:00|2024-03-09 01:00:00",
            after="2024-03-10 02:30:00|2024-03-10 03:00:00",
        )


def test_zero_length_window_is_an_error() -> None:
    with pytest.raises(ValueError, match="no elapsed time"):
        build_comparison_windows(
            "explicit",
            faz_tz=NY,
            before="2024-03-01 00:00:00|2024-03-01 01:00:00",
            after="2024-03-02 05:00:00|2024-03-02 05:00:00",
        )


def test_fall_back_window_with_clean_endpoints_has_negative_shift() -> None:
    cw = build_comparison_windows(
        "around_change",
        faz_tz=NY,
        now=datetime(2024, 12, 1),
        change_time=datetime(2024, 11, 3, 3, 0),
        length=timedelta(hours=4),
    )
    b = cw.by_role("before")
    assert b.time_range == "2024-11-03 00:00:00|2024-11-03 03:00:00"
    assert (b.elapsed_hours, b.dst_shift_seconds) == (4, -3600)


def test_same_weekday_baseline_in_skipped_hour_is_refused() -> None:
    with pytest.raises(ValueError, match="baseline_1"):
        build_comparison_windows(
            "same_weekday",
            faz_tz=NY,
            now=NOW,
            change_time=datetime(2024, 3, 17, 2, 30),
            length=timedelta(hours=1),
            baselines=1,
        )


def test_rate_per_hour_refuses_no_elapsed_time() -> None:
    from fortianalyzer_mcp.utils.comparison_windows import Window

    with pytest.raises(ValueError):
        rate_per_hour(5, Window("x", "a", "b", 0.0))


class _NoStats:
    async def get_logstats(self, adom: str, **_kw: Any) -> dict[str, Any]:
        return {}


async def test_fall_back_buckets_are_unmeasurable_not_negative() -> None:
    searched: list[dict[str, str]] = []

    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        searched.append(win)
        return {"status": "success", "total": 1}

    w = {"start": "2024-11-03 00:00:00", "end": "2024-11-03 06:00:00"}  # 00:00 EDT to 06:00 EST
    rep = await log_coverage(
        "acme",
        w,
        ["FGT-ACME-01"],
        client=_NoStats(),
        bucket_hours=1,
        faz_tz=NY,
        count=count,
        query_budget=48,
    )
    assert all(b.seconds == 3600 for b in rep.buckets) and len(rep.buckets) == 7
    bad = [b for b in rep.buckets if b.error == "unmeasurable_dst"]
    assert len(bad) == 3 and all(b.count is None for b in bad)
    assert len(searched) == 4 and all(s["start"] < s["end"] for s in searched)
    assert rep.partial and rep.coverage_ratio == 1  # unmeasurable time is not in the denominator
    assert any("unmeasurable_dst" in n for n in rep.notes)


async def test_window_edge_in_repeated_hour_is_refused(estate_faz) -> None:
    with pytest.raises(ValueError, match="clock change"):
        await log_coverage(
            "acme",
            {"start": "2024-11-03 00:00:00", "end": "2024-11-03 01:30:00"},
            ["FGT-ACME-01"],
            client=estate_faz,
            faz_tz=NY,
        )


async def test_device_without_last_log_time_is_kept_and_searched() -> None:
    class Client:
        async def get_logstats(self, adom: str, **_kw: Any) -> dict[str, Any]:
            return {
                "data": {
                    "devs": [
                        {"devname": "A", "last_log_time": 1709294400},  # 2024-03-01 12:00 UTC
                        {"devname": "B"},
                    ]
                }
            }

    calls: list[str] = []

    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        calls.append(device)
        return {"status": "success", "total": 0}

    w = {"start": "2024-03-02 00:00:00", "end": "2024-03-02 04:00:00"}  # after A's newest
    rep = await log_coverage("x", w, None, client=Client(), faz_tz=ZoneInfo("UTC"), count=count)
    assert {b.device for b in rep.buckets} == {"A", "B"}
    assert calls == ["B"]  # A skipped by logstats, B must be searched
    assert any("no readable last_log_time for B" in n for n in rep.notes)
