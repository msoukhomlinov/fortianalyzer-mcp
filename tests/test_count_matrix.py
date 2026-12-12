"""query_logs(count_each=True): one exact count_only per candidate value (#23)."""

from __future__ import annotations

from typing import Any

import pytest

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.query.matrix import MATRIX_MAX_VALUES
from fortianalyzer_mcp.tools import log_tools
from tests.estate import BEFORE, BEFORE_RANGE, CDN, CLIENTS, SCANNER, epoch


def _in(field: str, values: list[Any]) -> FilterCondition:
    return FilterCondition(field=field, op="in", value=values)


def _truth(rows: list[dict[str, Any]], key: str, value: Any) -> int:
    lo, hi = epoch(BEFORE["start"]), epoch(BEFORE["end"])
    return sum(
        1
        for r in rows
        if r["adom"] == "acme"
        and r["logtype"] == "traffic"
        and lo <= r["itime"] < hi
        and r.get(key) == value
    )


async def _matrix(filters: list[FilterCondition], **kw: Any) -> dict[str, Any]:
    return await log_tools.query_logs(
        adom="acme",
        logtype="traffic",
        time_range=BEFORE_RANGE,
        filters=filters,
        count_each=True,
        **kw,
    )


async def test_exact_count_per_action(estate_faz) -> None:
    res = await _matrix([_in("action", ["accept", "deny", "close"])])
    got = {r["action"]: r for r in res["counts"]}
    assert got["accept"]["total"] == _truth(estate_faz.rows, "action", "accept") > 0
    assert got["deny"]["total"] == _truth(estate_faz.rows, "action", "deny") > 0
    assert got["close"]["total"] == 0  # a value with no rows is an exact zero, not an error
    assert all(r["is_exact"] is True for r in res["counts"])
    assert res["query_budget_used"] == 3 and res["query_budget_max"] == 20
    assert res["partial"] is False and res["is_exact"] is True


async def test_per_candidate_source_with_shared_condition(estate_faz) -> None:
    res = await _matrix(
        [
            FilterCondition(field="action", op="eq", value="deny"),
            _in("srcip", [SCANNER, *CLIENTS[:1], CDN]),
        ]
    )
    got = {r["srcip"]: r["total"] for r in res["counts"]}
    deny = [r for r in estate_faz.rows if r.get("action") == "deny"]
    assert got[SCANNER] == _truth(deny, "srcip", SCANNER) > 0
    assert got[CLIENTS[0]] == 0 and got[CDN] == 0  # the deny filter applied to every count
    assert all(r["is_exact"] for r in res["counts"])


async def test_budget_exhaustion_gives_labelled_partial_results(estate_faz) -> None:
    res = await _matrix([_in("action", ["accept", "deny", "close"])], query_budget=2)
    assert res["query_budget_used"] == 2 and res["query_budget_max"] == 2
    assert res["partial"] is True and res["is_exact"] is False
    first, second, third = res["counts"]
    assert first["is_exact"] and second["is_exact"]
    assert third["total"] is None and third["error"] == "query_budget_exhausted"
    assert res["warnings"] and "partial" in res["warnings"][0]
    assert len([c for c in estate_faz.calls if c[0] == "logsearch_start"]) == 2


async def test_one_candidate_timing_out_does_not_fail_the_call(estate_faz, monkeypatch) -> None:
    real = log_tools._run_logsearch_page

    async def flaky(client: Any, **kw: Any) -> dict[str, Any]:
        page = await real(client, **kw)
        if "deny" in (kw["filter"] or ""):
            page["timed_out"] = True
        return page

    monkeypatch.setattr(log_tools, "_run_logsearch_page", flaky)
    res = await _matrix([_in("action", ["accept", "deny"])])
    assert res["status"] == "success" and res["partial"] is True
    accept, deny = res["counts"]
    assert accept["total"] == _truth(estate_faz.rows, "action", "accept")
    assert accept["is_exact"] is True
    assert deny["total"] is None and deny["error"] == "search_timeout"
    assert deny["is_exact"] is False


async def test_over_cap_is_refused_without_querying(estate_faz) -> None:
    values = [f"192.0.2.{i}" for i in range(MATRIX_MAX_VALUES + 1)]
    res = await _matrix([_in("srcip", values)])
    assert res["status"] == "error" and res["error"] == "invalid_count_matrix"
    assert str(MATRIX_MAX_VALUES) in res["message"]
    assert estate_faz.calls == []


async def test_at_cap_is_accepted(estate_faz) -> None:
    res = await _matrix([_in("srcip", [f"192.0.2.{i}" for i in range(MATRIX_MAX_VALUES)])])
    assert res["status"] == "success" and len(res["counts"]) == MATRIX_MAX_VALUES


@pytest.mark.parametrize(
    "filters",
    [[_in("action", [])], [FilterCondition(field="action", op="eq", value="deny")], None],
    ids=["empty-candidates", "no-in-condition", "no-filters"],
)
async def test_missing_candidates_are_refused(estate_faz, filters) -> None:
    res = await _matrix(filters)
    assert res["status"] == "error"
    assert estate_faz.calls == []


async def test_relative_window_is_refused(estate_faz) -> None:
    res = await log_tools.query_logs(
        adom="acme", filters=[_in("action", ["accept"])], count_each=True, time_range="1-hour"
    )
    assert res["error"] == "matrix_needs_explicit_window"
    assert estate_faz.calls == []


async def test_exclusive_with_other_aggregations(estate_faz) -> None:
    res = await _matrix([_in("action", ["accept"])], count_only=True)
    assert res["error"] == "conflicting_aggregation"


async def test_masked_candidates_round_trip(estate_faz) -> None:
    key = "2DE79D232DF5585D68CE47882AE256D6"
    engine = FPEEngine(key)
    tokens = [engine.mask_ip(SCANNER), engine.mask_ip(CDN)]
    assert SCANNER not in tokens
    args = ArgUnmasker(engine).unmask_args(
        {"filters": [{"field": "srcip", "op": "in", "value": tokens}]}
    )
    res = await _matrix([FilterCondition(**c) for c in args["filters"]])
    assert [r["srcip"] for r in res["counts"]] == [SCANNER, CDN]
    assert res["counts"][0]["total"] == _truth(estate_faz.rows, "srcip", SCANNER) > 0
    # the appliance saw plaintext, the caller gets tokens back
    assert all(SCANNER in (c[1]["filter"] or "") for c in estate_faz.calls[:1])
    masked = OutputMasker(engine).mask_result(res)
    assert SCANNER not in str(masked) and CDN not in str(masked)


async def test_wall_clock_deadline_skips_the_rest() -> None:
    from fortianalyzer_mcp.query.matrix import run_count_matrix

    async def never(_conds: list[FilterCondition]) -> dict[str, Any]:
        raise AssertionError("no count may start after the deadline")

    res = await run_count_matrix(
        _in("action", ["accept", "deny"]),
        [],
        field="action",
        query_budget=20,
        count_one=never,
        deadline_s=0,
    )
    assert [r["error"] for r in res["counts"]] == ["matrix_deadline_exceeded"] * 2
    assert res["partial"] is True and res["query_budget_used"] == 0


# Every query_logs parameter must be accounted for by count_each. Adding a parameter
# fails test_every_parameter_is_accounted_for until it is placed in one of these.
FORWARDED = {"adom", "logtype", "device", "time_range", "filters", "timeout"}
REJECTED = {"filter": "x==1", "offset": 5, "group_by": "srcip", "sample_by": ["srcip"]}
INERT = {"fields", "top_n", "limit", "count_only", "count_each", "query_budget"}


def test_every_parameter_is_accounted_for() -> None:
    import inspect

    params = set(inspect.signature(log_tools.query_logs).parameters)
    accounted = FORWARDED | set(REJECTED) | INERT
    assert params == accounted, f"unaccounted: {params - accounted}, stale: {accounted - params}"


@pytest.mark.parametrize("name", sorted(REJECTED))
async def test_rejected_parameters_refuse_instead_of_widening(estate_faz, name) -> None:
    res = await _matrix([_in("action", ["accept"])], **{name: REJECTED[name]})
    assert res["status"] == "error"
    assert estate_faz.calls == []


async def test_raw_filter_alone_is_refused(estate_faz) -> None:
    res = await log_tools.query_logs(
        adom="acme", time_range=BEFORE_RANGE, filter="action==deny", count_each=True
    )
    assert res["status"] == "error" and estate_faz.calls == []


async def test_device_is_forwarded_to_every_count(estate_faz) -> None:
    res = await _matrix([_in("action", ["accept", "deny"])], device="FGT-ACME-01")
    starts = [c[1] for c in estate_faz.calls if c[0] == "logsearch_start"]
    assert len(starts) == 2 and all("FGT-ACME-01" in str(s["device"]) for s in starts)
    assert res["counts"][0]["total"] < _truth(estate_faz.rows, "action", "accept")


async def test_window_refused_once_before_candidate_counts(monkeypatch):
    monkeypatch.setattr(log_tools.settings, "FAZ_MAX_ALL_DEVICES_SEARCH_HOURS", 1)
    result = await log_tools.query_logs(
        time_range="2026-01-01|2026-01-02",
        filters=[_in("action", ["accept", "deny"])],
        count_each=True,
    )
    assert result["error"] == "invalid_count_matrix"
    assert "FAZ_MAX_ALL_DEVICES_SEARCH_HOURS" in result["message"]
