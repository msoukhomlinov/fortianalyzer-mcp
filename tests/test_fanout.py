"""Multi-ADOM fan-out (#22): ``adoms`` on a skill, run through ``skills/fanout.py``.

Two kinds of test. The end-to-end ones run real skills over the offline estate with three
ADOMs (``acme``, ``globex``, ``initech``) and assert on what reached the fake appliance.
The rest replace one skill's handler (``stub``) so a failure, a delay, a budget or an
``overall`` can be set per ADOM; the fan-out code in between is the real one.
"""

import asyncio
import dataclasses
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from fortianalyzer_mcp import adom_scope, result_cap
from fortianalyzer_mcp.skills import fanout
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.handlers import SkillExecutionError
from fortianalyzer_mcp.skills.models import (
    NetworkContextResult,
    PostureHealthParams,
    PostureHealthResult,
)
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import fortiview_tools, log_tools
from fortianalyzer_mcp.utils.config import Settings, get_settings
from tests import estate
from tests.estate import AFTER_RANGE, BEFORE_RANGE, Estate3Faz

__all__ = ["fortiview_tools"]  # estate patches a module only if it is imported
NOW = datetime(2024, 3, 2, 1, 0, tzinfo=UTC)
THREE = ["acme", "globex", "initech"]
WINDOW = AFTER_RANGE


# ---------------------------------------------------------------- fixtures


class CountingFaz(Estate3Faz):
    """Three ADOMs; counts the searches in flight and can hang one ADOM's searches."""

    def __init__(self) -> None:
        super().__init__()
        self.in_flight = 0
        self.max_in_flight = 0
        self.hang: set[str] = set()

    async def logsearch_start(self, adom: str, *a: Any, **kw: Any) -> dict[str, int]:
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        await asyncio.sleep(0.005)
        return await super().logsearch_start(adom, *a, **kw)

    async def logsearch_fetch(self, adom: str, tid: int, **kw: Any) -> dict[str, Any]:
        try:
            if adom in self.hang:
                await asyncio.Event().wait()
            await asyncio.sleep(0.005)
            return await super().logsearch_fetch(adom, tid, **kw)
        finally:
            self.in_flight -= 1

    async def logsearch_cancel(self, adom: str, tid: int) -> dict[str, Any]:
        out = await super().logsearch_cancel(adom, tid)
        if adom in self.hang:
            return out
        self.in_flight -= 1
        return out


def patch_client(monkeypatch: pytest.MonkeyPatch, fake: Any) -> None:
    for name, module in list(sys.modules.items()):
        if name.startswith("fortianalyzer_mcp") and hasattr(module, "get_faz_client"):
            monkeypatch.setattr(module, "get_faz_client", lambda: fake)


@pytest.fixture
def faz(monkeypatch: pytest.MonkeyPatch) -> CountingFaz:
    monkeypatch.setitem(estate.DEVICES, estate.EXTRA_ADOM, estate.EXTRA_DEVICES)
    fake = CountingFaz()
    patch_client(monkeypatch, fake)
    return fake


@pytest.fixture
def scope(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """``scope(allowed="acme", denied="")``: the operator's ADOM policy."""

    def apply(allowed: str = "", denied: str = "") -> None:
        ns = SimpleNamespace(FAZ_ALLOWED_ADOMS=allowed, FAZ_DENIED_ADOMS=denied)
        monkeypatch.setattr(adom_scope, "_settings", lambda: ns)

    return apply


@pytest.fixture
def cfg(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """``cfg(FAZ_FANOUT_MAX_ADOMS=2)``: settings as the fan-out reads them."""

    def apply(**values: Any) -> None:
        for name, value in values.items():
            monkeypatch.setattr(get_settings(), name, value)

    return apply


@pytest.fixture(autouse=True)
def _own_logsearch_semaphore(monkeypatch: pytest.MonkeyPatch) -> None:
    """A semaphore that waits binds to the loop it waited in; keep the process-wide one unbound."""
    monkeypatch.setattr(
        log_tools, "_LOGSEARCH_SEMAPHORE", asyncio.Semaphore(log_tools.LOGSEARCH_CONCURRENCY_LIMIT)
    )


@pytest.fixture(autouse=True)
def _audit_hook_reset() -> Any:
    fanout.set_audit_hook(None)
    yield
    fanout.set_audit_hook(None)


def posture_result(adom: str, overall: str = "pass", partial: bool = False) -> PostureHealthResult:
    check = {
        "id": "device_connectivity",
        "title": "Devices",
        "status": overall,
        "reason": None,
        "threshold": {},
        "query": "q",
        "exactness": "exact",
        "examined": 1,
        "evidence": [{"devname": f"dev-{adom}"}],
        "evidence_total": 1,
    }
    return PostureHealthResult(
        adom=adom, window={}, scope={}, thresholds={}, overall=overall,  # type: ignore[arg-type]
        overall_known=overall, counts={}, checks=[check], summary=[],  # type: ignore[list-item,arg-type]
        queries_used=1, queries_max=1, partial=partial,
    )  # fmt: skip


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[Any]]:
    """Replace a skill's handler: ``stub("posture_health", fn)``; returns the params it saw."""

    def apply(skill: str, fn: Callable[[Any], Any]) -> list[Any]:
        seen: list[Any] = []

        async def handler(params: Any) -> Any:
            seen.append(params)
            out = fn(params)
            return await out if asyncio.iscoroutine(out) else out

        monkeypatch.setitem(SKILLS, skill, dataclasses.replace(SKILLS[skill], handler=handler))
        return seen

    return apply


def walk_rows(node: Any, path: str = "result") -> list[str]:
    """Paths of every dict that is an element of a list and has no ``adom`` key."""
    bad: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            bad += walk_rows(value, f"{path}.{key}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            if isinstance(item, dict) and "adom" not in item:
                bad.append(f"{path}[{i}]")
            bad += walk_rows(item, f"{path}[{i}]")
    return bad


async def fan(skill: str = "network_context", **params: Any) -> dict[str, Any]:
    params.setdefault("adoms", THREE)
    if skill == "network_context":
        params.setdefault("time_range", WINDOW)
    return await run_skill(skill, params)


def refused_with(out: dict[str, Any], code: str) -> bool:
    return out.get("status") == "error" and out.get("error") == code


# ---------------------------------------------------------------- acceptance


async def test_three_adoms_give_three_sections_in_request_order(faz: CountingFaz) -> None:
    out = await fan(adoms=["initech", "acme", "globex"])
    assert out["status"] == "success" and out["skill"] == "network_context"
    res = out["result"]
    assert list(res["by_adom"]) == ["initech", "acme", "globex"]
    for adom, section in res["by_adom"].items():
        assert section["adom"] == adom and section["status"] == "ok"
        assert section["result"]["top_sources"], adom  # a real skill result, not a placeholder
    assert res["estate"]["adoms_contributed"] == ["initech", "acme", "globex"]
    assert res["estate"]["adoms_failed"] == [] and res["adoms_skipped"] == []
    assert res["partial"] is False
    # each ADOM's reads went to that ADOM only
    seen = {kw["adom"] for _, kw in faz.calls if "adom" in kw}
    assert seen == set(THREE)


async def test_every_row_and_aggregate_carries_adom(faz: CountingFaz) -> None:
    out = await fan()
    assert walk_rows(out["result"]) == []
    # the verbatim FortiView rows really were stamped (they have no adom of their own)
    row = out["result"]["by_adom"]["globex"]["result"]["top_sources"][0]
    assert row["adom"] == "globex"


async def test_a_row_without_adom_is_caught_by_the_walk() -> None:
    assert walk_rows({"a": [{"x": 1}, {"adom": "a"}]}) == ["result.a[0]"]


async def test_one_failing_adom_is_a_gap_not_a_failed_call(
    faz: CountingFaz, stub: Callable[..., Any]
) -> None:
    from fortianalyzer_mcp.skills import handlers

    real = handlers.run_network_context

    async def flaky(params: Any) -> Any:
        if params.adom == "globex":
            raise SkillExecutionError("boom at secret-host.internal:8443 Traceback (most recent")
        return await real(params)

    stub("network_context", flaky)
    out = await fan()
    assert out["status"] == "success"
    res = out["result"]
    gap = res["by_adom"]["globex"]
    assert gap == {
        "adom": "globex",
        "status": "gap",
        "error_code": "skill_failed",
        "detail": "the skill could not complete for this ADOM",
    }
    assert res["by_adom"]["acme"]["status"] == res["by_adom"]["initech"]["status"] == "ok"
    assert res["estate"]["adoms_failed"] == [{"adom": "globex", "error_code": "skill_failed"}]
    assert res["partial"] is True
    text = json.dumps(out)
    assert "secret-host" not in text and "Traceback" not in text


async def test_an_unexpected_exception_is_a_gap_without_its_text(
    faz: CountingFaz, stub: Callable[..., Any]
) -> None:
    def explode(params: Any) -> Any:
        raise RuntimeError("leaks 10.9.8.7")

    stub("network_context", explode)
    out = await fan()
    res = out["result"]
    assert out["status"] == "success" and res["partial"] is True
    assert {s["error_code"] for s in res["by_adom"].values()} == {"skill_error"}
    assert "10.9.8.7" not in json.dumps(out)


# ---------------------------------------------------------------- #18 policy


async def test_a_denied_name_in_an_explicit_list_refuses_the_whole_call(
    faz: CountingFaz, scope: Callable[..., None]
) -> None:
    scope(allowed="acme,globex")
    out = await fan(adoms=["acme", "initech", "globex"])
    assert refused_with(out, "ADOM_NOT_ALLOWED")
    assert out["adom"] == "initech" and out["adoms_refused"] == 1
    assert "by_adom" not in json.dumps(out)
    assert faz.calls == []  # not one request, for any ADOM: the permitted ones did not run


async def test_a_deny_listed_name_refuses_before_any_request(
    faz: CountingFaz, scope: Callable[..., None]
) -> None:
    scope(denied="globex")
    out = await fan(adoms=["acme", "globex"])
    assert refused_with(out, "ADOM_NOT_ALLOWED") and out["source"] == "FAZ_DENIED_ADOMS"
    assert faz.calls == []


async def test_a_permitted_list_runs_and_the_denied_adom_gets_no_request(
    faz: CountingFaz, scope: Callable[..., None]
) -> None:
    scope(allowed="acme,globex", denied="")
    out = await fan(adoms=["acme", "globex"])
    assert out["status"] == "success" and list(out["result"]["by_adom"]) == ["acme", "globex"]
    assert all(kw.get("adom") != "initech" for _, kw in faz.calls)


async def test_wildcard_is_refused_without_an_allowlist_or_the_operator_switch(
    faz: CountingFaz, scope: Callable[..., None], cfg: Callable[..., None]
) -> None:
    scope()
    cfg(FAZ_ALLOW_ALL_ADOMS=False)
    out = await fan(adoms="*")
    assert refused_with(out, "ADOMS_WILDCARD_REFUSED") and "FAZ_ALLOW_ALL_ADOMS" in out["message"]
    assert faz.calls == []  # not even the ADOM listing
    scope(denied="globex")  # a denylist alone is not an allowlist
    assert refused_with(await fan(adoms="*"), "ADOMS_WILDCARD_REFUSED")
    assert faz.calls == []


async def test_wildcard_with_the_operator_switch_runs_every_listed_adom(
    faz: CountingFaz, scope: Callable[..., None], cfg: Callable[..., None]
) -> None:
    scope()
    cfg(FAZ_ALLOW_ALL_ADOMS=True)
    out = await fan(adoms="*")
    res = out["result"]
    assert list(res["by_adom"]) == sorted(THREE) and res["scope"]["adoms"] == "*"
    assert res["scope"]["excluded_by_policy"] == 0


async def test_wildcard_expands_to_the_allowlist_only_and_counts_the_rest_without_names(
    faz: CountingFaz, scope: Callable[..., None], cfg: Callable[..., None]
) -> None:
    scope(allowed="acme,globex")
    cfg(FAZ_ALLOW_ALL_ADOMS=False)  # the switch is not needed, and not consulted, with a list
    out = await fan(adoms="*")
    res = out["result"]
    assert list(res["by_adom"]) == ["acme", "globex"]
    assert res["scope"]["excluded_by_policy"] == 1
    assert "initech" not in json.dumps(out)
    assert all(kw.get("adom") != "initech" for _, kw in faz.calls)


async def test_wildcard_honours_the_deny_list(
    faz: CountingFaz, scope: Callable[..., None], cfg: Callable[..., None]
) -> None:
    scope(allowed="acme,globex,initech", denied="globex")
    out = await fan(adoms="*")
    res = out["result"]
    assert list(res["by_adom"]) == ["acme", "initech"]
    assert res["scope"]["excluded_by_policy"] == 1 and "globex" not in json.dumps(out)


async def test_wildcard_matching_nothing_is_refused_not_an_empty_success(
    faz: CountingFaz, scope: Callable[..., None]
) -> None:
    scope(allowed="nosuch")
    out = await fan(adoms="*")
    assert refused_with(out, "no_adoms_permitted") and "nosuch" not in json.dumps(out)


async def test_one_adoms_refusal_inside_its_run_does_not_touch_the_others(
    faz: CountingFaz, scope: Callable[..., None], stub: Callable[..., Any]
) -> None:
    """The tool wrapper keeps one record per call; each ADOM must have its own."""
    scope(allowed="acme,globex")

    def refuse_globex(params: Any) -> NetworkContextResult:
        if params.adom == "globex":
            adom_scope.note_refusal(adom_scope.AdomNotAllowed("elsewhere", "FAZ_ALLOWED_ADOMS"))
        return NetworkContextResult(
            top_destinations=[], top_sources=[], top_countries=[], vpn_tunnels=[], counts={},
            time_range="x",
        )  # fmt: skip

    stub("network_context", refuse_globex)
    with adom_scope.scope_call() as outer:
        out = await fan(adoms=["acme", "globex"])
        assert outer["refusal"] is None
    res = out["result"]
    assert res["by_adom"]["acme"]["status"] == "ok"
    assert res["by_adom"]["globex"]["error_code"] == "ADOM_NOT_ALLOWED"
    assert "elsewhere" not in json.dumps(out)  # the name of an ADOM the caller did not ask for
    assert res["partial"] is True


# ---------------------------------------------------------------- parameters


async def test_adom_and_adoms_together_are_refused(faz: CountingFaz) -> None:
    out = await fan(adom="acme", adoms=["acme", "globex"])
    assert refused_with(out, "invalid_skill_params") and "adom and adoms" in out["message"]
    assert faz.calls == []


@pytest.mark.parametrize("skill", sorted(set(SKILLS) - set(fanout.SPECS)))
async def test_a_skill_that_cannot_fan_out_refuses_adoms_with_a_message(
    faz: CountingFaz, skill: str
) -> None:
    out = await run_skill(skill, {"adoms": ["acme", "globex"]})
    assert refused_with(out, "adoms_not_supported")
    assert skill in out["message"] and "network_context" in out["message"]
    assert faz.calls == []


@pytest.mark.parametrize(
    ("skill", "extra", "word"),
    [
        ("posture_health", {"devices": ["x"]}, "devices"),
        ("posture_security", {"device": "x"}, "device"),
        ("vpn_health", {"device": "x"}, "device"),
        ("auth_anomalies", {"device": "x"}, "device"),
        ("compare_windows", {"policyid": [1]}, "policyid"),
        ("abuse_candidates", {"export": "list"}, "export"),
        ("hunt", {"entity": "epid:5"}, "entity"),
        ("network_context", {"device": "x"}, "device"),
    ],
)
async def test_adom_specific_parameters_are_refused_with_adoms(
    faz: CountingFaz, skill: str, extra: dict[str, Any], word: str
) -> None:
    out = await run_skill(skill, {"adoms": ["acme", "globex"], **extra})
    assert refused_with(out, "invalid_skill_params") and word in out["message"]
    assert faz.calls == []


async def test_names_are_validated_deduplicated_and_kept_in_order(faz: CountingFaz) -> None:
    out = await fan(adoms=["globex", "acme", "globex", " acme "])
    assert list(out["result"]["by_adom"]) == ["globex", "acme"]
    assert out["result"]["scope"]["requested"] == ["globex", "acme"]


@pytest.mark.parametrize("bad", [[], ["a b"], ["../x"], [""], [1], "acme", "all", [None]])
async def test_bad_adoms_values_are_refused(faz: CountingFaz, bad: Any) -> None:
    out = await fan(adoms=bad)
    assert refused_with(out, "invalid_skill_params")
    assert faz.calls == []


async def test_an_explicit_list_over_the_cap_is_refused_whole(
    faz: CountingFaz, cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_MAX_ADOMS=2)
    out = await fan(adoms=THREE)
    assert refused_with(out, "adoms_over_cap") and "FAZ_FANOUT_MAX_ADOMS" in out["message"]
    assert faz.calls == []
    # duplicates do not count toward the cap
    assert (await fan(adoms=["acme", "acme", "globex"]))["status"] == "success"


async def test_a_wildcard_over_the_cap_runs_the_first_and_names_the_rest_as_skipped(
    faz: CountingFaz, scope: Callable[..., None], cfg: Callable[..., None]
) -> None:
    scope(allowed="acme,globex,initech")
    cfg(FAZ_FANOUT_MAX_ADOMS=2)
    res = (await fan(adoms="*"))["result"]
    assert list(res["by_adom"]) == ["acme", "globex"]
    assert res["adoms_skipped"] == [{"adom": "initech", "reason": "adom_cap"}]
    assert res["partial"] is True and res["estate"]["adoms_skipped_count"] == 1


async def test_a_bad_skill_parameter_is_one_error_not_n_gaps(faz: CountingFaz) -> None:
    out = await fan(top_limit=0)
    assert refused_with(out, "invalid_skill_params") and "top_limit" in out["message"]
    assert faz.calls == []


# ---------------------------------------------------------------- single ADOM unchanged

SINGLE = {
    "posture_health": {"window": WINDOW},
    "posture_security": {"window": WINDOW},
    "compare_windows": {
        "windows": {"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE}
    },
    "vpn_health": {"window": WINDOW},
    "auth_anomalies": {"window": WINDOW},
    "abuse_candidates": {"window": WINDOW},
    "hunt": {"filter": "srcip==198.51.100.66", "time_range": WINDOW},
    "network_context": {"time_range": WINDOW},
}


def test_every_fanout_skill_has_a_spec_and_a_params_field() -> None:
    assert set(SINGLE) == set(fanout.SPECS)
    for skill in fanout.SPECS:
        assert "adoms" in SKILLS[skill].params_model.model_fields, skill
    for skill in set(SKILLS) - set(fanout.SPECS):
        assert "adoms" not in SKILLS[skill].params_model.model_fields, skill


@pytest.mark.parametrize("skill", sorted(SINGLE))
async def test_without_adoms_a_call_is_unchanged(
    faz: CountingFaz, monkeypatch: pytest.MonkeyPatch, skill: str
) -> None:
    from fortianalyzer_mcp.skills import posture, posture_security

    for module in (posture, posture_security):
        monkeypatch.setattr(module, "_utcnow", lambda: NOW)
    params = {"adom": "acme", **SINGLE[skill]}
    plain = await run_skill(skill, params)
    nulled = await run_skill(skill, {**params, "adoms": None})
    assert json.dumps(plain, sort_keys=True) == json.dumps(nulled, sort_keys=True)
    assert plain["status"] == "success" and "fanout" not in plain["result"]
    assert "by_adom" not in plain["result"]


# ---------------------------------------------------------------- budget


async def test_estate_budget_is_split_evenly_and_never_exceeded(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_QUERY_BUDGET=45)
    seen = stub("posture_health", lambda p: posture_result(p.adom))
    res = (await fan("posture_health", query_budget="30"))["result"]
    assert [p.query_budget for p in seen] == [15, 15, 15]  # 45 // 3, not the asked 30
    assert res["limits"]["per_adom_query_budget"] == 15 and res["partial"] is False


async def test_what_does_not_fit_the_budget_is_skipped_and_named_never_dropped(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_QUERY_BUDGET=25)  # posture_health needs at least 10 per ADOM
    seen = stub("posture_health", lambda p: posture_result(p.adom))
    out = await fan("posture_health")
    res = out["result"]
    assert len(seen) == 2 and sum(p.query_budget for p in seen) <= 25
    assert list(res["by_adom"]) == ["acme", "globex"]
    assert res["adoms_skipped"] == [{"adom": "initech", "reason": "estate_query_budget"}]
    assert res["partial"] is True and res["estate"]["overall"] != "pass"
    assert "initech (estate_query_budget)" in " ".join(res["summary"])


async def test_a_budget_below_one_adoms_minimum_runs_nothing_and_says_so(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_QUERY_BUDGET=10)
    seen = stub("posture_security", lambda p: posture_result(p.adom))  # needs 16 per ADOM
    res = (await fan("posture_security"))["result"]
    assert seen == [] and res["by_adom"] == {}
    assert [s["reason"] for s in res["adoms_skipped"]] == ["estate_query_budget"] * 3
    assert res["partial"] is True and res["estate"]["overall"] == "unknown"


async def test_a_skill_without_a_budget_parameter_is_charged_its_nominal_cost(
    faz: CountingFaz, cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_QUERY_BUDGET=13)  # network_context counts 6 per ADOM
    res = (await fan())["result"]
    assert list(res["by_adom"]) == ["acme", "globex"]
    assert res["adoms_skipped"][0]["reason"] == "estate_query_budget"
    assert res["limits"]["budget_is_nominal"] is True


# ---------------------------------------------------------------- bounds


async def test_adom_concurrency_is_bounded_and_really_parallel(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_ADOM_CONCURRENCY=2)
    running = peak = 0

    async def slow(params: Any) -> Any:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.02)
        running -= 1
        return posture_result(params.adom)

    stub("posture_health", slow)
    out = await fan("posture_health", adoms=THREE + ["a1", "a2"])
    assert out["status"] == "success" and len(out["result"]["by_adom"]) == 5
    assert peak == 2


async def test_log_searches_stay_under_the_shared_logsearch_limit(
    faz: CountingFaz, cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_ADOM_CONCURRENCY=8)
    out = await run_skill(
        "hunt", {"adoms": THREE, "filter": "srcip==198.51.100.66", "time_range": WINDOW}
    )
    assert out["status"] == "success"
    assert 1 < faz.max_in_flight <= log_tools.LOGSEARCH_CONCURRENCY_LIMIT


async def test_fanout_goes_through_the_one_logsearch_semaphore(
    faz: CountingFaz, cfg: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Narrow the process-wide semaphore to one slot: the fan-out must obey it, which it
    can only do by using that same object and not a semaphore of its own."""
    cfg(FAZ_FANOUT_ADOM_CONCURRENCY=8)
    monkeypatch.setattr(log_tools, "_LOGSEARCH_SEMAPHORE", asyncio.Semaphore(1))
    out = await run_skill(
        "hunt", {"adoms": THREE, "filter": "srcip==198.51.100.66", "time_range": WINDOW}
    )
    assert out["status"] == "success" and faz.max_in_flight == 1


async def test_a_slow_adom_times_out_alone_and_its_searches_are_cancelled(
    faz: CountingFaz, cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_ADOM_TIMEOUT=0.3)
    faz.hang = {"globex"}
    out = await run_skill(
        "hunt", {"adoms": THREE, "filter": "srcip==198.51.100.66", "time_range": WINDOW}
    )
    res = out["result"]
    assert out["status"] == "success"
    assert res["by_adom"]["globex"]["status"] == "gap"
    assert res["by_adom"]["globex"]["error_code"] == "timeout"
    assert (
        res["by_adom"]["acme"]["status"] != "gap" and res["by_adom"]["initech"]["status"] != "gap"
    )
    assert res["partial"] is True
    cancelled = [kw for name, kw in faz.calls if name == "logsearch_cancel"]
    assert any(kw["adom"] == "globex" for kw in cancelled)  # the appliance search was closed


async def test_the_timeout_is_per_adom_not_for_the_whole_call(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_ADOM_TIMEOUT=0.25, FAZ_FANOUT_ADOM_CONCURRENCY=1)

    async def each_takes_a_while(params: Any) -> Any:
        await asyncio.sleep(0.15)  # 3 x 0.15 is over the timeout; each alone is under it
        return posture_result(params.adom)

    stub("posture_health", each_takes_a_while)
    res = (await fan("posture_health"))["result"]
    assert [s["status"] for s in res["by_adom"].values()] == ["ok"] * 3


# ---------------------------------------------------------------- roll-up


@pytest.mark.parametrize(
    ("overalls", "partials", "expected"),
    [
        (["pass", "pass", "pass"], [False] * 3, "pass"),
        (["pass", "warn", "pass"], [False] * 3, "warn"),
        (["pass", "fail", "warn"], [False] * 3, "fail"),
        (["pass", "unknown", "pass"], [False] * 3, "unknown"),
        (["pass", "pass", "pass"], [False, True, False], "unknown"),  # partial inside
        (["pass", "fail", "pass"], [False, True, False], "fail"),
    ],
)
async def test_posture_rollup_is_worst_of_and_partial_never_reads_pass(
    faz: CountingFaz,
    stub: Callable[..., Any],
    overalls: list[str],
    partials: list[bool],
    expected: str,
) -> None:
    results = dict(zip(THREE, zip(overalls, partials, strict=True), strict=True))
    stub("posture_health", lambda p: posture_result(p.adom, *results[p.adom]))
    res = (await fan("posture_health"))["result"]
    assert res["estate"]["overall"] == expected
    assert res["partial"] is any(partials)


async def test_a_gap_or_a_skip_makes_the_estate_unknown_at_best(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    def pass_unless_globex(p: Any) -> Any:
        if p.adom == "globex":
            raise SkillExecutionError("x")
        return posture_result(p.adom, "pass")

    stub("posture_health", pass_unless_globex)
    res = (await fan("posture_health"))["result"]
    assert res["estate"]["overall"] == "unknown" and res["estate"]["overall_known"] == "pass"
    assert res["partial"] is True
    assert "partial" in " ".join(res["summary"])
    rows = {r["adom"]: r for r in res["estate"]["per_adom"]}
    assert rows["globex"]["overall"] == "unknown" and rows["acme"]["overall"] == "pass"

    cfg(FAZ_FANOUT_MAX_ADOMS=2)
    stub("posture_health", lambda p: posture_result(p.adom, "pass"))
    res = (await fan("posture_health", adoms=["acme", "globex"] + ["initech"] * 0))["result"]
    assert res["estate"]["overall"] == "pass" and res["partial"] is False  # control: complete


async def test_a_skipped_adom_alone_keeps_the_estate_off_pass(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_FANOUT_QUERY_BUDGET=25)
    stub("posture_health", lambda p: posture_result(p.adom, "pass"))
    res = (await fan("posture_health"))["result"]
    assert res["estate"]["overall"] == "unknown" and res["partial"] is True


def test_the_vpn_rollup_uses_its_own_order() -> None:
    sections = {
        "a": {"status": "ok", "result": {"overall": "healthy"}},
        "b": {"status": "ok", "result": {"overall": "degraded"}},
        "c": {"status": "gap"},
    }
    roll = fanout._rollup(fanout.VPN_ORDER, sections, 0)  # type: ignore[arg-type]
    assert roll["overall"] == "degraded" and roll["overall_known"] == "degraded"
    sections["b"]["result"]["overall"] = "healthy"  # type: ignore[index]
    roll = fanout._rollup(fanout.VPN_ORDER, sections, 1)  # type: ignore[arg-type]
    assert roll["overall"] == "unknown" and roll["counts"]["unknown"] == 2


async def test_per_adom_only_skills_claim_no_estate_status(faz: CountingFaz) -> None:
    res = (await fan())["result"]
    assert "overall" not in res["estate"] and res["estate"]["rollup_rule"] == "per ADOM only"
    res = (
        await fan(
            "compare_windows",
            windows={"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE},
        )
    )["result"]
    assert "overall" not in res["estate"] and "never summed" in res["estate"]["rollup_rule"]


# ---------------------------------------------------------------- result cap


async def test_each_adom_is_given_its_share_of_the_cap(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_MAX_RESULT_BYTES=30000)
    shares: list[int] = []

    def read_cap(p: Any) -> Any:
        shares.append(result_cap.skill_cap(524288))
        return posture_result(p.adom)

    stub("posture_health", read_cap)
    await fan("posture_health")
    assert shares == [int(30000 * fanout.SECTION_SHARE / 3)] * 3
    assert result_cap.skill_cap(524288) == 524288  # the share does not leak out of the fan-out


async def test_an_oversized_aggregate_loses_whole_sections_and_every_derived_field_follows(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_MAX_RESULT_BYTES=24000)
    sizes = {"acme": 300, "globex": 80, "initech": 300}  # rows per ADOM; acme and initech are big

    def big(p: Any) -> NetworkContextResult:
        rows = [
            {"srcip": f"192.0.2.{i % 250}", "sessions": i, "pad": "x" * 40}
            for i in range(sizes[p.adom])
        ]
        return NetworkContextResult(
            top_destinations=[], top_sources=rows, top_countries=[], vpn_tunnels=[], counts={"top_sources": len(rows)},
            time_range="x",
        )  # fmt: skip

    stub("network_context", big)
    out = await fan()
    res = out["result"]
    assert result_cap.serialised_size(out) <= 24000  # re-measured on the final answer
    omitted = [a for a, s in res["by_adom"].items() if s["status"] == "gap"]
    assert omitted and "globex" not in omitted  # the largest went first, the small one stayed
    for a in omitted:
        assert res["by_adom"][a]["error_code"] == "RESULT_CAP_OMITTED"
    est = res["estate"]
    # counts, lists, summary and partial all describe what is left, not what was fetched
    assert est["adoms_contributed"] == [a for a in THREE if a not in omitted]
    assert [f["adom"] for f in est["adoms_failed"]] == omitted
    assert len(est["adoms_contributed"]) + len(est["adoms_failed"]) == est["adoms_requested"] == 3
    assert res["partial"] is True
    assert all(a in " ".join(res["summary"]) for a in omitted)
    assert walk_rows(res) == []
    before = json.dumps({k: res[k] for k in ("estate", "summary", "partial", "warnings")})
    fanout._derive(out, fanout.SPECS["network_context"])
    after = json.dumps({k: res[k] for k in ("estate", "summary", "partial", "warnings")})
    assert before == after  # nothing was derived before the last cut


async def test_a_result_that_fits_is_untouched(
    faz: CountingFaz, stub: Callable[..., Any], cfg: Callable[..., None]
) -> None:
    cfg(FAZ_MAX_RESULT_BYTES=524288)
    stub("posture_health", lambda p: posture_result(p.adom))
    res = (await fan("posture_health"))["result"]
    assert [s["status"] for s in res["by_adom"].values()] == ["ok"] * 3 and res["partial"] is False


# ---------------------------------------------------------------- masking


async def test_masked_output_keeps_adom_keys_and_hides_the_rows(
    faz: CountingFaz, cfg: Callable[..., None]
) -> None:
    from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
    from fortianalyzer_mcp.masking.unmask import ArgUnmasker
    from fortianalyzer_mcp.masking.wrapper import OutputMasker

    out = await fan()
    plain = json.dumps(out)
    assert "198.51.100.66" in plain
    engine = FPEEngine("0" * 32)
    masked = OutputMasker(engine).mask_result(out)
    text = json.dumps(masked)
    assert "198.51.100.66" not in text and "192.0.2.10" not in text
    assert list(masked["result"]["by_adom"]) == THREE  # ADOM names are not tokens
    assert walk_rows(masked["result"]) == []
    # an ADOM name sent back is never resolved as a token
    assert ArgUnmasker(engine).unmask_args({"adoms": THREE})["adoms"] == THREE


# ---------------------------------------------------------------- audit seam


async def test_the_audit_hook_is_called_once_with_the_sets_of_adoms(
    faz: CountingFaz, stub: Callable[..., Any], scope: Callable[..., None]
) -> None:
    scope(allowed="acme,globex,initech")

    def fail_globex(p: Any) -> Any:
        if p.adom == "globex":
            raise SkillExecutionError("x")
        return posture_result(p.adom)

    stub("posture_health", fail_globex)
    records: list[dict[str, Any]] = []
    fanout.set_audit_hook(records.append)
    out = await fan("posture_health")
    assert len(records) == 1
    rec = records[0]
    assert rec["skill"] == "posture_health" and rec["mode"] == "list"
    assert rec["requested"] == rec["permitted"] == THREE
    assert rec["succeeded"] == ["acme", "initech"] and rec["failed"] == ["globex"]
    assert rec["refused"] == [] and rec["skipped"] == [] and rec["outcome"] == "partial"
    assert out["result"]["audit"] == {"status": "recorded"}


async def test_the_audit_hook_sees_a_refused_call_once(
    faz: CountingFaz, scope: Callable[..., None]
) -> None:
    scope(allowed="acme")
    records: list[dict[str, Any]] = []
    fanout.set_audit_hook(records.append)
    out = await fan(adoms=["acme", "globex", "initech"])
    assert refused_with(out, "ADOM_NOT_ALLOWED")
    assert len(records) == 1
    rec = records[0]
    assert rec["refused"] == ["globex", "initech"] and rec["permitted"] == ["acme"]
    assert rec["succeeded"] == [] and rec["outcome"] == "refused"


async def test_the_audit_hook_sees_the_wildcard_and_the_skipped(
    faz: CountingFaz, scope: Callable[..., None], cfg: Callable[..., None]
) -> None:
    scope(allowed="acme,globex")
    cfg(FAZ_FANOUT_MAX_ADOMS=1)
    records: list[dict[str, Any]] = []
    fanout.set_audit_hook(records.append)
    await fan(adoms="*")
    assert len(records) == 1 and records[0]["mode"] == "*"
    assert records[0]["skipped"] == ["globex"] and records[0]["excluded_by_policy"] == 1


async def test_without_a_hook_audit_is_reported_unavailable_and_a_broken_hook_changes_nothing(
    faz: CountingFaz,
) -> None:
    out = await fan()
    assert out["result"]["audit"] == {"status": "unavailable"}

    def broken(_record: dict[str, Any]) -> None:
        raise RuntimeError("sink down")

    fanout.set_audit_hook(broken)
    out = await fan()
    assert out["status"] == "success" and out["result"]["audit"] == {"status": "failed"}
    assert len(out["result"]["by_adom"]) == 3


# ---------------------------------------------------------------- the real client


async def test_the_real_client_refuses_a_denied_adom_before_the_wire(
    monkeypatch: pytest.MonkeyPatch, mock_client: Any, scope: Callable[..., None]
) -> None:
    sent: list[Any] = []

    async def run_io(fn: Any, *a: Any, **kw: Any) -> Any:
        sent.append((a, kw))
        raise RuntimeError("reached the wire")

    mock_client._run_io = run_io
    patch_client(monkeypatch, mock_client)
    scope(allowed="acme")
    out = await fan(adoms=["acme", "globex"])
    assert refused_with(out, "ADOM_NOT_ALLOWED") and sent == []


# ---------------------------------------------------------------- settings


def test_settings_defaults_and_bounds() -> None:
    s = Settings(FORTIANALYZER_HOST="h")
    assert (s.FAZ_ALLOW_ALL_ADOMS, s.FAZ_FANOUT_MAX_ADOMS, s.FAZ_FANOUT_ADOM_CONCURRENCY) == (
        False, 25, 2,
    )  # fmt: skip
    assert (s.FAZ_FANOUT_ADOM_TIMEOUT, s.FAZ_FANOUT_QUERY_BUDGET) == (300, 150)
    assert Settings(FORTIANALYZER_HOST="h", FAZ_ALLOW_ALL_ADOMS="true").FAZ_ALLOW_ALL_ADOMS is True
    for name, bad in [
        ("FAZ_FANOUT_MAX_ADOMS", 0),
        ("FAZ_FANOUT_MAX_ADOMS", 201),
        ("FAZ_FANOUT_ADOM_CONCURRENCY", 0),
        ("FAZ_FANOUT_ADOM_CONCURRENCY", 9),
        ("FAZ_FANOUT_ADOM_TIMEOUT", 5),
        ("FAZ_FANOUT_QUERY_BUDGET", 5),
        ("FAZ_ALLOW_ALL_ADOMS", "maybe"),
    ]:
        with pytest.raises(ValidationError):
            Settings(FORTIANALYZER_HOST="h", **{name: bad})


def test_the_params_model_accepts_adoms_and_nothing_else_changed() -> None:
    assert PostureHealthParams(adoms=["a"]).adoms == ["a"]
    assert PostureHealthParams(adoms="*").adoms == "*"
    assert PostureHealthParams().adoms is None
    with pytest.raises(ValidationError):
        PostureHealthParams(adoms="acme")


# ---------------------------------------------------------------- IOC batches (#36)

IOC = {"type": "IP", "value": "203.0.113.199"}
BATCH = {"indicators": [IOC], "sweep_logtypes": ["traffic"], "time_range": WINDOW}


async def test_ioc_batch_counts_then_samples_only_positive_adoms(faz: CountingFaz) -> None:
    from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
    from fortianalyzer_mcp.masking.wrapper import OutputMasker

    start = estate.epoch(estate.AFTER["start"])
    faz.rows.extend(
        estate._traffic(start + t, "acme", "FGT-ACME-01", "10.1.2.3", IOC["value"], "accept")
        for t in (50, 100, 200)
    )
    result = (await fan("hunt", **BATCH, sweep_limit=1))["result"]
    assert result["estate"]["adoms_hit"] == ["acme"]
    assert result["estate"]["adoms_checked"] == THREE
    assert not result["partial"]
    assert result["limits"]["reserved_queries"] == 12
    assert not result["limits"]["budget_is_nominal"]
    for name, section in result["by_adom"].items():
        sweep = section["result"]["sweep"]
        assert sweep["coverage"]["traffic"] > 0
        match = sweep["hits_by_logtype"][0]
        offsets = [
            kw["offset"] for op, kw in faz.calls if op == "logsearch_start" and kw["adom"] == name
        ]
        assert offsets[:2] == [log_tools.COUNT_ONLY_OFFSET] * 2
        if name == "acme":
            assert offsets[2:] == [0, 2]
            assert match["hits"] == 3 and len(match["sample_rows"]) == 1
            assert match["first_seen"] == start + 50 and match["last_seen"] == start + 200
            assert match["top_internal_hosts"][0]["ip"] == "10.1.2.3"
        else:
            assert len(offsets) == 2 and match["hits"] == 0 and not match["sample_rows"]
    assert walk_rows(result) == []
    masked = OutputMasker(FPEEngine("0" * 32)).mask_result(result)
    assert "10.1.2.3" not in json.dumps(masked)


async def test_ioc_batch_preflights_budget_and_scope(
    faz: CountingFaz, cfg: Callable[..., None], scope: Callable[..., None]
) -> None:
    scope(allowed="acme,globex")
    assert refused_with(await fan("hunt", **BATCH), "ADOM_NOT_ALLOWED")
    assert not faz.calls
    cfg(FAZ_FANOUT_QUERY_BUDGET=10)
    batch = {**BATCH, "indicators": [IOC, {"type": "Domain", "value": "example.org"}]}
    result = (await fan("hunt", adoms="*", **batch))["result"]
    assert result["limits"]["per_adom_reserved_calls"] == 7
    assert result["adoms_skipped"] == [{"adom": "globex", "reason": "estate_query_budget"}]
    assert {kw["adom"] for _, kw in faz.calls} == {"acme"}
    assert result["partial"] and result["scope"]["excluded_by_policy"] == 1
    faz.calls.clear()
    result = (await fan("hunt", adoms=["acme"], **{**batch, "sweep_logtypes": ["traffic", "dns"]}))[
        "result"
    ]
    assert result["limits"]["reserved_queries"] == 0
    assert result["partial"] and not faz.calls


@pytest.mark.parametrize(
    "extra",
    [
        {"indicators": []},
        {"indicators": [IOC] * 21},
        {"indicator": IOC},
        {"filter": "foo"},
        {"indicators": [{"value": " ", "type": "Hash"}]},
    ],
)
async def test_invalid_batch_never_runs(faz: CountingFaz, extra: dict[str, Any]) -> None:
    assert refused_with(await fan("hunt", **{**BATCH, **extra}), "invalid_skill_params")
    assert not faz.calls


async def test_batch_missing_coverage_is_not_a_clean_negative(faz: CountingFaz) -> None:
    out = await fan(
        "hunt",
        adoms=["globex"],
        indicators=[{"type": "Domain", "value": "example.org"}],
        sweep_logtypes=["dns", "webfilter"],
        time_range=WINDOW,
    )
    result = out["result"]
    assert result["partial"] and not result["estate"]["adoms_checked"]
    assert result["estate"]["adoms_partial"] == ["globex"]
    filters = [kw["filter"] for op, kw in faz.calls if op == "logsearch_start" and kw["filter"]]
    assert filters[0].startswith("qname==") and filters[1].startswith("hostname==")


async def test_batch_unknown_count_and_unavailable_adom(
    monkeypatch: pytest.MonkeyPatch, faz: CountingFaz
) -> None:
    async def count(**kw: Any) -> dict[str, Any]:
        assert kw["count_only"]
        exact = not kw.get("filter")
        if kw["adom"] == "acme" and kw["logtype"] == "traffic":
            exact = True
        return {
            "status": "success",
            "total": 2 if not kw.get("filter") else 0,
            "total_is_known": exact,
        }

    monkeypatch.setattr(log_tools, "query_logs", count)
    out = await fan("hunt", **{**BATCH, "sweep_logtypes": ["traffic", "dns"]})
    result = out["result"]
    assert result["partial"] and not result["estate"]["adoms_checked"]
    assert result["estate"]["adoms_partial"] == ["acme"]
    assert result["by_adom"]["acme"]["result"]["sweep"]["hits_by_logtype"][1]["hits"] is None
    assert [f["adom"] for f in result["estate"]["adoms_failed"]] == THREE[1:]


@pytest.mark.parametrize(
    "known,total,partial", [(True, 2, True), (False, 2, True), (False, 1, False)]
)
async def test_ioc_page_drift(
    monkeypatch: pytest.MonkeyPatch, faz: CountingFaz, known: bool, total: int, partial: bool
) -> None:
    async def query(**kw: Any) -> dict[str, Any]:
        if kw.get("count_only"):
            return {"status": "success", "total": 1, "total_is_known": True}
        assert "*" not in kw["fields"]
        return {
            "status": "success",
            "total": total,
            "total_is_known": known,
            "logs": [{"itime": 1700000000}],
        }

    monkeypatch.setattr(log_tools, "query_logs", query)
    result = (await fan("hunt", **BATCH, adoms=["acme"], sweep_limit=1))["result"]
    assert result["partial"] is partial
    match = result["by_adom"]["acme"]["result"]["sweep"]["hits_by_logtype"][0]
    assert (match["first_seen"] is None and match["last_seen"] is None) is partial


async def test_batch_filtered_count_exceeds_coverage(
    monkeypatch: pytest.MonkeyPatch, faz: CountingFaz
) -> None:
    async def query(**kw: Any) -> dict[str, Any]:
        result = {
            "status": "success",
            "total": 2 if kw.get("filter") else 1,
            "total_is_known": True,
        }
        if not kw.get("count_only"):
            result["logs"] = [
                {"itime": t, "srcip": "10.1.1.1", "dstip": "10.1.1.1"} for t in (20, 10)
            ]
        return result

    monkeypatch.setattr(log_tools, "query_logs", query)
    result = (await fan("hunt", **BATCH, adoms=["acme"]))["result"]
    assert result["partial"] and result["estate"]["adoms_hit"] == ["acme"]
    assert result["estate"]["adoms_checked"] == []
    match = result["by_adom"]["acme"]["result"]["sweep"]["hits_by_logtype"][0]
    assert match["first_seen"] is None and match["last_seen"] is None
    assert match["top_internal_hosts"] == [{"ip": "10.1.1.1", "rows": 2, "adom": "acme"}]
