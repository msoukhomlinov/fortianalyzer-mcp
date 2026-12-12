"""``compare_windows``: did the traffic, threats and alerts change between two windows?

FortiAnalyzer returns counts, FortiView rankings and alert and incident statistics.
Exact counts require explicit appliance confirmation. The optional geo drift metric
also compares bounded accepted WAN samples and uses local files for ASN lookups.

Design points a reader should not have to rediscover:

* Windows are resolved once (``build_comparison_windows``) into absolute ``start|end``
  strings that every query reuses, so no preset can end at a different instant per tool.
* Every FAZ call goes through one budget (``queries_max``) and one semaphore
  (``LOGSEARCH_CONCURRENCY_LIMIT``); a call past the budget is not made and the metric is
  reported in ``metrics_skipped`` instead of dropped.
* A ranking is cut at ``top_n``, so an entity missing from one window's top-N is not
  "new": it is looked up in that window with a filtered FortiView query (only the
  ``VIEW_FILTER_FIELDS`` pairs measured to narrow a view). A count there makes it a
  ``rank_change``; an exact zero makes it ``new`` or ``vanished``; an unmeasured filter or
  a spent budget leaves it ``unverified_new`` / ``unverified_vanished``.
* Significance gates on ``min_count``: if neither window reaches it the metric is
  ``insufficient_data``, never significant. Above it, counts use the two-sample Poisson
  rate test and the deny rate the two-proportion z-test (``utils/rate_tests.py``).
* Coverage is the traffic-log coverage (``log_coverage``) of the devices in scope: a gap
  in either window marks every metric ``coverage_limited``, and such a metric is kept out
  of ``summary``.

FortiView column names (``sessions``, ``counts``) and the alert/incident count response
shape are not confirmed on a real appliance; an unreadable reply makes the metric
unavailable rather than guessed.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any
from zoneinfo import ZoneInfo

from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.query.groups import VIEW_FILTER_FIELDS, VIEW_SORT_DEFAULTS
from fortianalyzer_mcp.result_cap import skill_cap
from fortianalyzer_mcp.skills.handlers import SkillParamError, _call
from fortianalyzer_mcp.skills.models import (
    CompareEntityMetric,
    CompareMetricResult,
    CompareSignificance,
    CompareWindowInfo,
    CompareWindowsParams,
    CompareWindowsResult,
    CompareWindowsSpec,
)
from fortianalyzer_mcp.utils.comparability import (
    Caveat,
    blocks_drop_claim,
    comparability_caveats,
)
from fortianalyzer_mcp.utils.comparison_windows import (
    ComparisonWindows,
    Window,
    build_comparison_windows,
    rate_per_hour,
)
from fortianalyzer_mcp.utils.log_coverage import MAX_QUERY_BUDGET, CoverageReport, log_coverage
from fortianalyzer_mcp.utils.rate_tests import (
    ALPHA,
    POISSON_METHOD,
    PROPORTION_METHOD,
    poisson_rate_test,
    proportions_are_testable,
    two_proportion_test,
)
from fortianalyzer_mcp.utils.responses import redact

#: Metrics run when ``metrics`` is not given (alerts and incidents cost 8 queries each).
DEFAULT_METRICS = (
    "sessions_by_action",
    "deny_rate",
    "threat_counts",
    "top_sources",
    "top_destinations",
    "top_policies",
    "top_countries",
    "top_apps",
    "top_ips_signatures",
)
SEVERITIES = ("critical", "high", "medium", "low")
#: FortiView count columns tried in order. ``sessions`` is a documented sort column;
#: ``policy-hits`` ranks by ``counts``.
COUNT_COLUMNS = ("sessions", "counts", "count")
#: Share of ``query_budget`` that coverage may use per window (1/8).
COVERAGE_SHARE = 8
#: The result may use this fraction of FAZ_MAX_RESULT_BYTES before rows are trimmed.
CAP_HEADROOM = 0.8
#: Statuses that are a change in the ranking rather than a steady entity.
CHANGE_STATUSES = ("new", "vanished", "rank_change")


@dataclass(frozen=True)
class EntitySpec:
    metric: str
    dimension: str  # output key, canonical
    kind: str  # "group_by" (query_logs) | "fortiview" (get_fortiview_data)
    logtype: str
    view: str
    row_keys: tuple[str, ...]  # keys the view's rows may carry the entity under
    filter_field: str | None  # the filter field the view was measured to accept


ENTITY_SPECS: dict[str, EntitySpec] = {
    "top_sources": EntitySpec(
        "top_sources", "srcip", "group_by", "traffic", "top-sources", ("srcip",), "srcip"
    ),
    "top_destinations": EntitySpec(
        "top_destinations", "dstip", "group_by", "traffic", "top-destinations", ("dstip",), "dstip"
    ),
    "top_policies": EntitySpec(
        "top_policies", "policyid", "group_by", "traffic", "policy-hits", ("policyid",), "policyid"
    ),
    "top_countries": EntitySpec(
        "top_countries",
        "dstcountry",
        "group_by",
        "traffic",
        "top-countries",
        ("dstcountry",),
        "dstcountry",
    ),
    "top_ips_signatures": EntitySpec(
        "top_ips_signatures",
        "attack",
        "group_by",
        "attack",
        "top-threats",
        ("attack", "threat"),
        "threat",
    ),
    # top-applications labels its rows app_group (application groups, not applications) and
    # has no measured filter, so a missing entity cannot be looked up.
    "top_apps": EntitySpec(
        "top_apps",
        "app_group",
        "fortiview",
        "traffic",
        "top-applications",
        ("app_group", "app"),
        None,
    ),
}
#: (logtype, extra filter) per threat count.
THREATS = {
    "ips_events": ("attack", None),
    "av_events": ("virus", None),
    "webfilter_blocked": ("webfilter", FilterCondition(field="action", op="eq", value="blocked")),
}


@dataclass
class Meas:
    """One count in one window."""

    value: int | None
    exact: bool = False
    error: str | None = None


@dataclass
class Top:
    """One window's ranking from a view."""

    rows: list[tuple[Any, int]]  # (entity as the view returned it, count), in view order
    measure: str | None
    exact: bool
    truncated: bool
    error: str | None = None


class Budget:
    def __init__(self, maximum: int) -> None:
        self.max = maximum
        self.used = 0

    def take(self) -> bool:
        if self.used >= self.max:
            return False
        self.used += 1
        return True


class Fetch:
    """Every FAZ call: budgeted, concurrency-bounded and timed out."""

    def __init__(self, budget: Budget, timeout: int, limit: int) -> None:
        self.budget = budget
        self.timeout = timeout
        self.sem = asyncio.Semaphore(limit)

    async def __call__(self, fn: Any, **kw: Any) -> tuple[dict[str, Any] | None, str | None]:
        if not self.budget.take():
            return None, "budget_exhausted"
        async with self.sem:
            try:
                return await asyncio.wait_for(_call(fn, **kw), self.timeout + 15)
            except TimeoutError:
                return None, "timeout"


# --------------------------------------------------------------------- #
# comparison arithmetic                                                  #
# --------------------------------------------------------------------- #


def _pct(before: float | None, after: float | None) -> float | None:
    if before is None or after is None or before == 0:
        return None
    return round((after - before) / before * 100, 2)


def _rates(
    b: float | None, a: float | None, wb: Window, wa: Window
) -> tuple[float | None, float | None]:
    return (
        None if b is None else round(rate_per_hour(b, wb), 4),
        None if a is None else round(rate_per_hour(a, wa), 4),
    )


def count_significance(
    b: int | None,
    a: int | None,
    exact: bool,
    wb: Window,
    wa: Window,
    min_count: int,
    alpha: float = ALPHA,
) -> CompareSignificance:
    """Significance of a count change. ``min_count`` gates first, then exactness."""
    if b is None or a is None:
        return CompareSignificance(state="not_tested", method=POISSON_METHOD)
    if max(b, a) < min_count:
        return CompareSignificance(state="insufficient_data", method=POISSON_METHOD)
    if not exact:
        return CompareSignificance(state="not_tested", method=POISSON_METHOD)
    p = poisson_rate_test(b, wb.elapsed_hours, a, wa.elapsed_hours)
    return CompareSignificance(
        state="significant" if p < alpha else "not_significant",
        method=POISSON_METHOD,
        p_value=round(p, 6),
        alpha=alpha,
    )


def _exactness(b: Meas, a: Meas) -> str:
    if b.value is None or a.value is None:
        return "unavailable"
    return "exact" if b.exact and a.exact else "lower_bound"


def _metric(
    name: str,
    unit: str,
    route: str,
    b: Meas,
    a: Meas,
    wb: Window,
    wa: Window,
    min_count: int,
    coverage: str,
    caveats: list[str],
) -> CompareMetricResult:
    exactness = _exactness(b, a)
    delta = None if b.value is None or a.value is None else a.value - b.value
    rb, ra = _rates(b.value, a.value, wb, wa)
    notes = list(caveats)
    if exactness == "lower_bound":
        notes.append("lower_bound")
    for side, m in (("before", b), ("after", a)):
        if m.error:
            notes.append(f"{side}_unmeasured")
    if b.value == 0 and a.value is not None:
        notes.append("zero_base")  # pct_change is undefined, not 0
    return CompareMetricResult(
        metric=name,
        unit=unit,
        route=route,
        before=b.value,
        after=a.value,
        delta=delta,
        pct_change=_pct(b.value, a.value),
        rate_per_hour_before=rb,
        rate_per_hour_after=ra,
        is_exact=exactness == "exact",
        exactness=exactness,  # type: ignore[arg-type]
        significance=count_significance(b.value, a.value, exactness == "exact", wb, wa, min_count),
        coverage=coverage,  # type: ignore[arg-type]
        caveats=notes,
    )


def _deny_rate(
    deny: tuple[Meas, Meas],
    total: tuple[Meas, Meas],
    wb: Window,
    wa: Window,
    min_count: int,
    coverage: str,
    caveats: list[str],
) -> CompareMetricResult:
    (db, da), (tb, ta) = deny, total
    notes = list(caveats)
    rates: list[float | None] = []
    for side, d, t in (("before", db, tb), ("after", da, ta)):
        if d.value is None or t.value is None:
            notes.append(f"{side}_unmeasured")
            rates.append(None)
        elif t.value == 0:  # a measured zero is not a missing count
            notes.append(f"zero_sessions_{side}")
            rates.append(None)
        else:
            rates.append(d.value / t.value)
    rb, ra = rates
    exact = all(m.exact and m.value is not None for m in (db, da, tb, ta))
    if rb is None or ra is None:
        sig = CompareSignificance(state="not_tested", method=PROPORTION_METHOD)
    elif max(db.value, da.value) < min_count or min(tb.value, ta.value) < min_count:  # type: ignore[type-var,operator]
        sig = CompareSignificance(state="insufficient_data", method=PROPORTION_METHOD)
    elif not exact:
        sig = CompareSignificance(state="not_tested", method=PROPORTION_METHOD)
        notes.append("lower_bound")
    elif not proportions_are_testable(db.value, tb.value, da.value, ta.value):  # type: ignore[arg-type]
        sig = CompareSignificance(state="not_tested", method=PROPORTION_METHOD)
        notes.append("small_expected_counts")
    else:
        p = two_proportion_test(db.value, tb.value, da.value, ta.value)  # type: ignore[arg-type]
        sig = CompareSignificance(
            state="significant" if p < ALPHA else "not_significant",
            method=PROPORTION_METHOD,
            p_value=round(p, 6),
            alpha=ALPHA,
        )
    if rb == 0:
        notes.append("zero_base")
    have_any = rb is not None or ra is not None
    return CompareMetricResult(
        metric="deny_rate",
        unit="ratio",
        route="count_only deny / count_only total",
        before=None if rb is None else round(rb, 6),
        after=None if ra is None else round(ra, 6),
        delta=None if rb is None or ra is None else round(ra - rb, 6),
        pct_change=_pct(rb, ra),
        rate_per_hour_before=None,
        rate_per_hour_after=None,
        is_exact=bool(exact and rb is not None and ra is not None),
        exactness=(
            "unavailable"
            if not have_any
            else "exact"
            if exact and rb is not None and ra is not None
            else "lower_bound"
        ),
        significance=sig,
        coverage=coverage,  # type: ignore[arg-type]
        caveats=notes,
    )


# --------------------------------------------------------------------- #
# rankings                                                               #
# --------------------------------------------------------------------- #


def parse_rows(
    rows: Any, keys: tuple[str, ...], measure: str | None = None
) -> tuple[list[tuple[Any, int]], str | None, str | None]:
    """``(entries, measure, error)`` from FortiView rows. No readable count column: an error."""
    rows = [r for r in rows or [] if isinstance(r, dict)]
    if not rows:
        return [], measure, None
    col = measure or next(
        (c for c in COUNT_COLUMNS if any(isinstance(r.get(c), (int, float)) for r in rows)), None
    )
    if col is None:
        return [], None, "no_count_column"
    out = []
    for r in rows:
        key = next((k for k in keys if r.get(k) is not None), None)
        if key is None or not isinstance(r.get(col), (int, float)):
            return [], col, "unreadable_row"
        out.append((r[key], int(r[col])))
    return out, col, None


def _rank_table(top: Top) -> dict[str, tuple[int, int]]:
    """``str(entity) -> (rank, count)``, first occurrence wins."""
    out: dict[str, tuple[int, int]] = {}
    for i, (entity, n) in enumerate(top.rows, 1):
        out.setdefault(str(entity), (i, n))
    return out


async def _top(
    fetch: Fetch,
    spec: EntitySpec,
    adom: str,
    device: str | None,
    win: Window,
    top_n: int,
    timeout: int,
) -> Top:
    from fortianalyzer_mcp.tools.fortiview_tools import get_fortiview_data
    from fortianalyzer_mcp.tools.log_tools import query_logs

    if spec.kind == "group_by":
        res, err = await fetch(
            query_logs,
            adom=adom,
            logtype=spec.logtype,
            device=device,
            time_range=win.time_range,
            group_by=spec.dimension,
            limit=top_n,
            timeout=timeout,
        )
        if res is None:
            return Top([], None, False, False, err)
        rows, truncated, exact = (
            res.get("groups"),
            bool(res.get("groups_truncated")),
            res.get("is_exact"),
        )
    else:
        res, err = await fetch(
            get_fortiview_data,
            view_name=spec.view,
            adom=adom,
            device=device,
            time_range=win.time_range,
            limit=top_n,
            timeout=timeout,
            sort_by=VIEW_SORT_DEFAULTS.get(spec.view),
            fields=["*"],
        )
        if res is None:
            return Top([], None, False, False, err)
        rows = res.get("data")
        truncated, exact = isinstance(rows, list) and len(rows) >= top_n, True
    entries, measure, perr = parse_rows(rows, spec.row_keys)
    return Top(entries, measure, bool(exact), truncated, perr)


@dataclass
class Fill:
    """A back-filled count for an entity missing from one window's top-N."""

    value: int | None
    reason: str | None  # None when measured


async def _backfill(
    fetch: Fetch,
    spec: EntitySpec,
    adom: str,
    device: str | None,
    win: Window,
    entity: Any,
    measure: str | None,
    timeout: int,
) -> Fill:
    from fortianalyzer_mcp.tools.log_tools import query_logs

    # Only a (view, field) pair measured to narrow the view may filter it: anything else
    # could return the unfiltered ranking and read as this entity's count.
    if spec.filter_field is None or spec.filter_field not in VIEW_FILTER_FIELDS.get(
        spec.view, frozenset()
    ):
        return Fill(None, "unmeasured_filter")
    res, err = await fetch(
        query_logs,
        adom=adom,
        logtype=spec.logtype,
        device=device,
        time_range=win.time_range,
        group_by=spec.dimension,
        filters=[FilterCondition(field=spec.filter_field, op="eq", value=entity)],
        limit=5,
        timeout=timeout,
    )
    if res is None:
        return Fill(None, err or "failed")
    if not res.get("is_exact"):
        return Fill(None, "not_exact")
    entries, _, perr = parse_rows(res.get("groups"), spec.row_keys, measure)
    if perr:
        return Fill(None, perr)
    if not entries:
        return Fill(0, None)
    hit = next((n for e, n in entries if str(e) == str(entity)), None)
    # Rows without this entity mean the filter was not applied: not a zero.
    return Fill(None, "entity_row_not_found") if hit is None else Fill(hit, None)


def _entity_row(
    spec: EntitySpec,
    entity: Any,
    rb: tuple[int, int] | None,
    ra: tuple[int, int] | None,
    fb: Fill | None,
    fa: Fill | None,
    wb: Window,
    wa: Window,
    exact: bool,
) -> dict[str, Any]:
    """One entity across both windows; ``fb``/``fa`` are the back-fills for a missing side."""
    before = rb[1] if rb else (fb.value if fb else None)
    after = ra[1] if ra else (fa.value if fa else None)
    rank_b, rank_a = (rb[0] if rb else None), (ra[0] if ra else None)
    fill = fb if not rb else fa if not ra else None
    if rb and ra:
        status = "rank_unchanged" if rank_b == rank_a else "rank_change"
    elif before is None or after is None:
        status = "unverified_new" if rb is None else "unverified_vanished"
    elif before == 0:
        status = "new"
    elif after == 0:
        status = "vanished"
    else:
        status = "rank_change"  # was below the cut in one window: counted, not new
    rate_b, rate_a = _rates(before, after, wb, wa)
    row: dict[str, Any] = {
        spec.dimension: entity,
        "status": status,
        "rank_before": rank_b,
        "rank_after": rank_a,
        "beyond_top_n_before": rb is None and before is not None and before > 0,
        "beyond_top_n_after": ra is None and after is not None and after > 0,
        "before": before,
        "after": after,
        "delta": None if before is None or after is None else after - before,
        "pct_change": _pct(before, after),
        "rate_per_hour_before": rate_b,
        "rate_per_hour_after": rate_a,
        "is_exact": exact and before is not None and after is not None,
        "backfill": None if fill is None else ("exact" if fill.reason is None else fill.reason),
    }
    return row


def _grade_rows(rows: list[dict[str, Any]], wb: Window, wa: Window, min_count: int) -> float | None:
    """Fill each row's ``significance``; the level is ALPHA divided by the rows tested."""
    tested = [r for r in rows if r["is_exact"]]
    alpha = ALPHA / len(tested) if tested else None
    for r in rows:
        if not r["is_exact"]:
            r["significance"] = {"state": "not_tested", "p_value": None}
            continue
        sig = count_significance(r["before"], r["after"], True, wb, wa, min_count, alpha or ALPHA)
        r["significance"] = {"state": sig.state, "p_value": sig.p_value}
    return alpha


def _importance(row: dict[str, Any]) -> tuple[Any, ...]:
    count = max(row["before"] or 0, row["after"] or 0)
    return (
        row["significance"]["state"] != "significant",
        row["status"] not in CHANGE_STATUSES,
        -count,
    )


# --------------------------------------------------------------------- #
# the skill                                                              #
# --------------------------------------------------------------------- #


def _refuse_scope(params: CompareWindowsParams, metrics: list[str]) -> None:
    for name in ("interface", "src_subnet", "dst_subnet"):
        if getattr(params, name):
            raise SkillParamError(
                f"scope filter {name!r} is not supported: no log search or FortiView route "
                "for it has been measured to apply, so it would be dropped silently. Use "
                "'device' or 'policyid'."
            )
    if params.policyid:
        bad = [
            m
            for m in metrics
            if m in ENTITY_SPECS or m in ("alerts_by_severity", "incidents_by_severity")
        ]
        if bad:
            raise SkillParamError(
                f"scope 'policyid' cannot be applied to {', '.join(bad)}: no FortiView or "
                "alert filter on policyid is measured for them. Remove those metrics or the "
                "policyid scope."
            )
    if params.device:
        bad = [m for m in metrics if m in ("alerts_by_severity", "incidents_by_severity")]
        if bad:
            raise SkillParamError(
                f"scope 'device' cannot be applied to {', '.join(bad)}: the alert and incident "
                "counts take no measured device filter. Remove those metrics or the device scope."
            )


def _windows(spec: CompareWindowsSpec, tz: ZoneInfo | None) -> ComparisonWindows:
    # A field this mode does not read would be dropped silently: refuse it by name.
    unused = {
        "explicit": {"change_time", "length_hours", "gap_hours", "baseline_weeks"},
        "around_change": {"before", "after", "baseline_weeks"},
        "same_weekday": {"before", "after", "gap_hours"},
    }[spec.mode] & spec.model_fields_set
    if unused:
        raise SkillParamError(
            f"windows: {', '.join(sorted(unused))} not used by mode {spec.mode!r}; remove "
            "it or change the mode."
        )
    try:
        if spec.mode == "explicit":
            cw = build_comparison_windows(
                "explicit", faz_tz=tz, before=spec.before, after=spec.after
            )
        else:
            if spec.change_time is None or spec.length_hours is None:
                raise ValueError(f"{spec.mode} needs change_time and length_hours")
            cw = build_comparison_windows(
                spec.mode,
                faz_tz=tz,
                change_time=spec.change_time,
                length=timedelta(hours=spec.length_hours),
                gap=timedelta(hours=spec.gap_hours),
                baselines=spec.baseline_weeks,
            )
    except ValueError as exc:
        raise SkillParamError(f"windows: {exc}") from exc
    if spec.mode == "same_weekday":
        before = replace(cw.by_role(f"baseline_{spec.baseline_weeks}"), role="before")
        cw = replace(cw, windows=[before, cw.by_role("after")])
    return cw


def _coverage_block(reports: dict[str, CoverageReport], failures: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for role in ("before", "after"):
        rep = reports.get(role)
        if rep is None:
            out[role] = {"measured": False, "reason": failures.get(role, "not measured")}
            continue
        out[role] = {
            "measured": True,
            "coverage_ratio": None if rep.coverage_ratio is None else round(rep.coverage_ratio, 4),
            "bucket_hours": rep.bucket_hours,
            "partial": rep.partial,
            "queries_used": rep.query_budget_used,
            "devices": [
                {"devname": d, "ratio": round(r, 4)} for d, r in sorted(rep.device_ratio.items())
            ],
            "gaps": [
                {
                    "devname": g.device,
                    "logtype": g.logtype,
                    "start": g.start,
                    "end": g.end,
                    "hours": round(g.seconds / 3600, 2),
                }
                for g in rep.gaps
            ],
        }
    return out


def _coverage_state(caveats: list[Caveat]) -> str:
    codes = {c.code for c in caveats}
    if codes & {"log_gap", "low_coverage"}:
        return "coverage_limited"
    return "unmeasured" if "coverage_unmeasured" in codes else "covered"


async def run_compare_windows(params: CompareWindowsParams) -> CompareWindowsResult:
    """Compare two windows entirely through FortiAnalyzer queries; see the module docstring."""
    from fortianalyzer_mcp.tools import event_tools, incident_tools, log_tools
    from fortianalyzer_mcp.utils.config import get_settings
    from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

    metrics = list(dict.fromkeys(params.metrics or DEFAULT_METRICS))
    geo = "geo_drift" in metrics
    if geo:
        metrics = list(
            dict.fromkeys([*metrics, "top_countries", "top_destinations", "top_sources"])
        )
    actions = list(dict.fromkeys(a.strip() for a in params.actions if a.strip()))
    if not actions:
        raise SkillParamError("actions has no usable action name")
    _refuse_scope(params, metrics)

    client = log_tools._get_client()
    await client.ensure_connected()
    # The system timezone is cached by the client and, like the connect, is not counted.
    tz = await client.get_system_timezone()
    cw = _windows(params.windows, tz)
    wb, wa = cw.by_role("before"), cw.by_role("after")
    adom = validate_adom(params.adom or get_default_adom())
    device = params.device
    budget = Budget(params.query_budget)
    fetch = Fetch(budget, params.timeout, log_tools.LOGSEARCH_CONCURRENCY_LIMIT)
    warnings: list[str] = list(cw.warnings) + list(cw.notes)
    skipped: list[dict[str, Any]] = []

    # --- phase 1: log coverage of the devices in scope, both windows --------------------
    per_window = max(2, min(MAX_QUERY_BUDGET, params.query_budget // COVERAGE_SHARE - 1))
    reports: dict[str, CoverageReport] = {}
    failures: dict[str, str] = {}

    async def cover(win: Window) -> None:
        try:
            reports[win.role] = await log_coverage(
                adom,
                {"start": win.start, "end": win.end},
                [device] if device else None,
                client=client,
                bucket_hours=params.coverage_bucket_hours or 4,
                query_budget=per_window,
                faz_tz=tz,
                timeout=params.timeout,
            )
        except Exception as exc:  # noqa: BLE001 - unmeasured coverage is reported, not raised
            failures[win.role] = redact(f"{type(exc).__name__}: {exc}")
            warnings.append(
                f"coverage for the {win.role} window not measured: {failures[win.role]}"
            )

    await asyncio.gather(cover(wb), cover(wa))
    # Each window's coverage is its searches plus one logstats lookup.
    budget.used += sum(r.query_budget_used for r in reports.values()) + len(reports) + len(failures)
    for role, rep in reports.items():
        for note in rep.notes:
            if note.startswith("Bucket coarsened"):
                warnings.append(f"{role} coverage: {note}")
    caveats = comparability_caveats(cw, reports)
    blocked = blocks_drop_claim(caveats)
    cov = _coverage_state(caveats)
    base_caveats = sorted(
        {c.code for c in caveats if c.code in ("unequal_length", "dst", "tz_unknown")}
    )

    # --- phase 2: primary queries, in the order the metrics were asked ------------------
    scope_filters: list[FilterCondition] = (
        [FilterCondition(field="policyid", op="in", value=list(params.policyid))]
        if params.policyid
        else []
    )

    async def count(logtype: str, win: Window, extra: FilterCondition | None) -> Meas:
        conds = [*scope_filters, *([extra] if extra else [])]
        res, err = await fetch(
            log_tools.query_logs,
            adom=adom,
            logtype=logtype,
            device=device,
            time_range=win.time_range,
            filters=conds or None,
            count_only=True,
            timeout=params.timeout,
        )
        if res is None:
            return Meas(None, False, err)
        total = res.get("total")
        if total is None:
            return Meas(None, False, "no_total")
        return Meas(int(total), bool(res.get("total_is_known")))

    async def count_pair(logtype: str, extra: FilterCondition | None) -> tuple[Meas, Meas]:
        b, a = await asyncio.gather(count(logtype, wb, extra), count(logtype, wa, extra))
        return b, a

    action_filter = {x: FilterCondition(field="action", op="eq", value=x) for x in actions}
    if "deny_rate" in metrics:
        action_filter.setdefault("deny", FilterCondition(field="action", op="eq", value="deny"))
    wanted: dict[str, Any] = {}  # key -> pending count_pair task
    order: list[tuple[str, str, FilterCondition | None]] = []
    for m in metrics:
        if m in ("sessions_by_action", "deny_rate"):
            order.append(("total", "traffic", None))
            if m == "sessions_by_action":
                order += [
                    (f"action:{x}", "traffic", f) for x, f in action_filter.items() if x in actions
                ]
            else:
                order.append(("action:deny", "traffic", action_filter["deny"]))
        elif m == "threat_counts":
            order += [(f"threat:{k}", lt, f) for k, (lt, f) in THREATS.items()]
    for key, logtype, extra in order:
        if key not in wanted:
            wanted[key] = asyncio.ensure_future(count_pair(logtype, extra))

    alert_tasks: dict[str, Any] = {}

    async def sev_count(tool: Any, win: Window, sev: str) -> Meas:
        res, err = await fetch(
            tool, adom=adom, time_range=win.time_range, filter=f"severity=={sev}"
        )
        if res is None:
            return Meas(None, False, err)
        data = res.get("data")
        if isinstance(data, dict):
            data = next((data[k] for k in ("count", "total") if k in data), None)
        if isinstance(data, bool) or not isinstance(data, int):
            return Meas(None, False, "unreadable_count")
        return Meas(data, True)

    for m, tool in (
        ("alerts_by_severity", event_tools.get_alert_count),
        ("incidents_by_severity", incident_tools.get_incident_count),
    ):
        if m in metrics:
            for level in SEVERITIES:
                alert_tasks[f"{m}:{level}"] = asyncio.ensure_future(
                    asyncio.gather(sev_count(tool, wb, level), sev_count(tool, wa, level))
                )

    entity_tasks = {
        m: asyncio.ensure_future(
            asyncio.gather(
                *(
                    _top(fetch, ENTITY_SPECS[m], adom, device, w, params.top_n, params.timeout)
                    for w in (wb, wa)
                )
            )
        )
        for m in metrics
        if m in ENTITY_SPECS
    }
    counts = {k: await t for k, t in wanted.items()}
    sev = {k: await t for k, t in alert_tasks.items()}
    tops = {m: await t for m, t in entity_tasks.items()}

    results: list[CompareMetricResult] = []

    def add(name: str, unit: str, route: str, pair: tuple[Meas, Meas]) -> None:
        r = _metric(name, unit, route, *pair, wb, wa, params.min_count, cov, base_caveats)
        results.append(r)
        if r.exactness == "unavailable":
            skipped.append(
                {"metric": name, "reason": pair[0].error or pair[1].error or "unmeasured"}
            )

    for m in metrics:
        if m == "sessions_by_action":
            add("sessions.total", "sessions", "count_only", counts["total"])
            for x in actions:
                add(f"sessions.{x}", "sessions", "count_only", counts[f"action:{x}"])
            tb, ta = counts["total"]
            parts = [counts[f"action:{x}"] for x in actions]
            if (
                tb.value is not None
                and ta.value is not None
                and all(p[0].value is not None and p[1].value is not None for p in parts)
            ):
                other = (
                    Meas(
                        tb.value - sum(p[0].value for p in parts),
                        tb.exact and all(p[0].exact for p in parts),
                    ),
                    Meas(
                        ta.value - sum(p[1].value for p in parts),
                        ta.exact and all(p[1].exact for p in parts),
                    ),
                )
                add("sessions.other", "sessions", "count_only total minus listed actions", other)
        elif m == "deny_rate":
            r = _deny_rate(
                counts["action:deny"], counts["total"], wb, wa, params.min_count, cov, base_caveats
            )
            results.append(r)
            if r.exactness == "unavailable":
                errs = [
                    m.error
                    for p in (*counts["action:deny"], *counts["total"])
                    for m in [p]
                    if m.error
                ]
                skipped.append(
                    {"metric": "deny_rate", "reason": (errs or ["no sessions counted"])[0]}
                )
        elif m == "threat_counts":
            for k in THREATS:
                add(f"threat.{k}", "events", "count_only", counts[f"threat:{k}"])
        elif m in ("alerts_by_severity", "incidents_by_severity"):
            for sv in SEVERITIES:
                kind = m.split("_")[0]
                r = _metric(
                    f"{kind}.{sv}",
                    "events",
                    f"{kind} count endpoint",
                    sev[f"{m}:{sv}"][0],
                    sev[f"{m}:{sv}"][1],
                    wb,
                    wa,
                    params.min_count,
                    cov,
                    [*base_caveats, "response_shape_unconfirmed"],
                )
                results.append(r)
                if r.exactness == "unavailable":
                    pair = sev[f"{m}:{sv}"]
                    skipped.append(
                        {
                            "metric": r.metric,
                            "reason": pair[0].error or pair[1].error or "unmeasured",
                        }
                    )

    # --- phase 3: back-fill entities missing from one window's top-N --------------------
    entity_results: list[CompareEntityMetric] = []
    ranked: dict[str, tuple[dict[str, tuple[int, int]], dict[str, tuple[int, int]], Top, Top]] = {}
    jobs: list[
        tuple[int, int, str, Window, Any, Top]
    ] = []  # (rank, metric order, metric, window, entity, other)
    for mi, m in enumerate(x for x in metrics if x in ENTITY_SPECS):
        tb, ta = tops[m]
        bad = next((t for t in (tb, ta) if t.error), None)
        if bad is not None:
            skipped.append({"metric": m, "reason": f"ranking unavailable: {bad.error}"})
            continue
        tab_b, tab_a = _rank_table(tb), _rank_table(ta)
        ranked[m] = (tab_b, tab_a, tb, ta)
        for ent, (rank, _) in tab_b.items():
            if ent not in tab_a:
                jobs.append((rank, mi, m, wa, next(e for e, _n in tb.rows if str(e) == ent), tb))
        for ent, (rank, _) in tab_a.items():
            if ent not in tab_b:
                jobs.append((rank, mi, m, wb, next(e for e, _n in ta.rows if str(e) == ent), ta))
    jobs.sort(key=lambda j: (j[0], j[1]))
    fills: dict[tuple[str, str, str], Fill] = {}

    async def fill_one(job: tuple[int, int, str, Window, Any, Top]) -> None:
        _, _, m, win, ent, src = job
        fills[(m, win.role, str(ent))] = await _backfill(
            fetch, ENTITY_SPECS[m], adom, device, win, ent, src.measure, params.timeout
        )

    pending = [asyncio.ensure_future(fill_one(j)) for j in jobs]  # started in rank order
    if pending:
        await asyncio.gather(*pending)

    for m, (tab_b, tab_a, tb, ta) in ranked.items():
        spec = ENTITY_SPECS[m]
        by_str = {str(e): e for e, _ in [*tb.rows, *ta.rows]}
        rows = [
            _entity_row(
                spec,
                by_str[ent],
                tab_b.get(ent),
                tab_a.get(ent),
                fills.get((m, "before", ent)),
                fills.get((m, "after", ent)),
                wb,
                wa,
                tb.exact and ta.exact,
            )
            for ent in by_str
        ]
        alpha = _grade_rows(rows, wb, wa, params.min_count)
        rows.sort(key=_importance)
        statuses: dict[str, int] = {}
        for row in rows:
            statuses[row["status"]] = statuses.get(row["status"], 0) + 1
        notes = list(base_caveats)
        exact = tb.exact and ta.exact
        if not exact:
            notes.append("not_exact")
        if tb.truncated or ta.truncated:
            notes.append("ranking_truncated_at_top_n")
        reasons = {r["backfill"] for r in rows if r["backfill"] not in (None, "exact")}
        notes += sorted(reasons)
        if any(r["status"].startswith("unverified") for r in rows):
            notes.append("unverified_entities")
        entity_results.append(
            CompareEntityMetric(
                metric=m,
                dimension=spec.dimension,
                route=f"fortiview:{spec.view}",
                measure=tb.measure or ta.measure,
                top_n=params.top_n,
                rank_basis=f"view order (sort_by={VIEW_SORT_DEFAULTS.get(spec.view, 'appliance default')})",
                ranking_complete=not (tb.truncated or ta.truncated),
                significance_method=POISSON_METHOD + "; alpha divided by the rows tested",
                alpha_per_row=None if alpha is None else round(alpha, 6),
                coverage=cov,  # type: ignore[arg-type]
                entities=rows,
                counts=statuses,
                counts_total=dict(statuses),
                caveats=notes,
            )
        )
        if reasons:
            warnings.append(
                f"{m}: entities missing from one window's top {params.top_n} were not all "
                f"looked up ({', '.join(sorted(reasons))}); they are marked unverified."
            )

    drift_result = None
    if geo and cov == "covered" and not blocked:
        from fortianalyzer_mcp.skills.geo_drift import drift

        samples: list[list[dict[str, Any]]] = []
        receipt: dict[str, Any] = {}
        for window in (wb, wa):
            page, error = await fetch(
                log_tools.query_logs,
                adom=adom,
                device=device,
                time_range=window.time_range,
                logtype="traffic",
                filters=[FilterCondition(field="action", op="eq", value="accept")],
                fields=[
                    "srcintfrole",
                    "dstintfrole",
                    "srcip",
                    "dstip",
                    "srccountry",
                    "dstcountry",
                    "action",
                ],
                limit=500,
                timeout=params.timeout,
            )
            rows = (page or {}).get("logs") or []
            accepted = [r for r in rows if isinstance(r, dict) and r.get("action") == "accept"]
            samples.append(accepted)
            receipt[window.role] = {
                "rows": len(accepted),
                "complete": bool(
                    page
                    and page.get("total_is_known") is True
                    and page.get("total") == len(accepted)
                    and page.get("has_more") is False
                ),
                "available": error is None and page is not None,
            }
        drift_result = await drift(entity_results, params, adom, samples)
        drift_result["wan_samples"] = receipt
        if any(not side["complete"] for side in receipt.values()):
            drift_result["gaps"].append(
                "accepted traffic sample incomplete, changes apply only to observed rows"
            )
        if drift_result["gaps"]:
            skipped.append(
                {"metric": "geo_drift", "reason": "partial evidence, see geo_drift.gaps"}
            )
    elif geo:
        skipped.append(
            {"metric": "geo_drift", "reason": "windows not comparable or coverage incomplete"}
        )

    # --- result -------------------------------------------------------------------------
    queries_used = budget.used
    partial = (
        bool(skipped)
        or any(r["backfill"] not in (None, "exact") for e in entity_results for r in e.entities)
        or cov == "unmeasured"
    )
    if any(s["reason"] == "budget_exhausted" for s in skipped) or queries_used >= budget.max:
        warnings.append(
            f"query budget {budget.max} used ({queries_used}): anything not run is in "
            "metrics_skipped or marked unverified; raise query_budget or narrow metrics."
        )
    result = CompareWindowsResult(
        adom=adom,
        mode=params.windows.mode,
        timezone=cw.timezone,
        tz_known=cw.tz_known,
        windows=[
            CompareWindowInfo(
                role=w.role,
                start=w.start,
                end=w.end,
                elapsed_hours=round(w.elapsed_hours, 4),
                dst_shift_minutes=w.dst_shift_seconds // 60,
            )
            for w in (wb, wa)
        ],
        length_mismatch="unequal_length" in base_caveats,
        min_count=params.min_count,
        top_n=params.top_n,
        scope={"device": device, "policyid": params.policyid},
        coverage=_coverage_block(reports, failures),
        comparability=[
            {"code": c.code, "severity": c.severity, "window": c.window} for c in caveats
        ],
        blocks_drop_claim=blocked,
        metrics=results,
        geo_drift=drift_result,
        entity_metrics=entity_results,
        metrics_skipped=skipped,
        summary=[],
        queries_used=queries_used,
        queries_max=budget.max,
        partial=partial,
        warnings=warnings,
    )
    # Trim first: the summary reads the rows that remain and the final partial flag.
    _finalise(result, wb, wa, skill_cap(get_settings().FAZ_MAX_RESULT_BYTES))
    return result


def _summary(r: CompareWindowsResult, wb: Window, wa: Window) -> list[str]:
    """Deterministic lines: only significant AND covered metrics; names no entity."""
    lines = [
        f"before {wb.start} to {wb.end} ({wb.elapsed_hours:g} h), "
        f"after {wa.start} to {wa.end} ({wa.elapsed_hours:g} h); rates are per elapsed hour."
    ]
    if r.length_mismatch:
        lines.append("window lengths differ by more than 1%: compare rate_per_hour, not counts.")
    sig = False
    for m in r.metrics:
        if m.significance.state == "significant" and m.coverage == "covered":
            sig = True
            pct = "n/a" if m.pct_change is None else f"{m.pct_change:+.1f}%"
            lines.append(
                f"{m.metric}: {m.before:g} -> {m.after:g} ({pct}), significant "
                f"(p={m.significance.p_value:.2g})."
            )
    for e in r.entity_metrics:
        if e.coverage != "covered":
            continue
        hits = [x for x in e.entities if x["significance"]["state"] == "significant"]
        if hits:
            sig = True
            kinds: dict[str, int] = {}
            for x in hits:
                kinds[x["status"]] = kinds.get(x["status"], 0) + 1
            detail = ", ".join(f"{k}={v}" for k, v in sorted(kinds.items()))
            lines.append(f"{e.metric}: {len(hits)} significant entity change(s) ({detail}).")
    if not sig:
        lines.append("no metric is both significant and covered.")
    limited = [m.metric for m in r.metrics if m.coverage != "covered"] + [
        e.metric for e in r.entity_metrics if e.coverage != "covered"
    ]
    if limited:
        gaps = [(role, g) for role, c in r.coverage.items() if c.get("measured") for g in c["gaps"]]
        what = "; ".join(
            f"{role} window {g['start']} to {g['end']} ({g['hours']:g} h)" for role, g in gaps
        )
        lines.append(
            f"coverage_limited: {len(limited)} metric(s) withheld from this summary"
            + (f", log gap(s) in the {what}" if gaps else ", log coverage not fully measured")
            + "."
        )
    if r.blocks_drop_claim:
        lines.append("no drop or rise may be claimed: logs may be missing from a window.")
    trimmed = [e.metric for e in r.entity_metrics if "rows_trimmed_for_result_cap" in e.caveats]
    if trimmed:
        lines.append(
            f"rows_trimmed_for_result_cap: {', '.join(trimmed)} list only the most significant "
            "entities; lower top_n for a complete table."
        )
    lines.append(f"queries {r.queries_used}/{r.queries_max}" + (", partial." if r.partial else "."))
    return lines


def _derive(
    result: CompareWindowsResult,
    wb: Window,
    wa: Window,
    base_partial: bool,
    base_warnings: list[str],
) -> None:
    """Recompute everything that depends on the entity rows that remain.

    One place for every derived field (per-status counts, what was trimmed, caveat, partial,
    warnings, summary), so a trim cannot leave any of them describing rows that are gone.
    """
    trimmed_total = 0
    for e in result.entity_metrics:
        e.counts = {}
        for row in e.entities:
            e.counts[row["status"]] = e.counts.get(row["status"], 0) + 1
        e.rows_trimmed = {
            k: v - e.counts.get(k, 0) for k, v in e.counts_total.items() if v > e.counts.get(k, 0)
        }
        gone = sum(e.rows_trimmed.values())
        trimmed_total += gone
        if gone and "rows_trimmed_for_result_cap" not in e.caveats:
            e.caveats.append("rows_trimmed_for_result_cap")
    result.warnings = list(base_warnings)
    if trimmed_total:
        result.warnings.append(
            f"{trimmed_total} least-significant entity row(s) were dropped to fit "
            "FAZ_MAX_RESULT_BYTES (see rows_trimmed per ranking); lower top_n for a complete table."
        )
    result.partial = base_partial or bool(trimmed_total)
    result.summary = _summary(result, wb, wa)


def _finalise(result: CompareWindowsResult, wb: Window, wa: Window, cap: int) -> None:
    """Trim the least interesting entity rows until the result fits, deriving after each cut.

    The size is measured on the fully derived result (summary and trim fields included), so
    nothing added afterwards can push it back over the cap.
    """
    base_partial, base_warnings = result.partial, list(result.warnings)
    _derive(result, wb, wa, base_partial, base_warnings)
    if not cap:
        return
    limit = int(cap * CAP_HEADROOM)
    while len(result.model_dump_json()) > limit:
        if result.geo_drift and result.geo_drift["findings"]:
            rows = result.geo_drift["findings"]
            del rows[-max(1, len(rows) // 4) :]
            result.geo_drift["trimmed"] = True
            base_partial = True
            _derive(result, wb, wa, base_partial, base_warnings)
            continue
        big = max(result.entity_metrics, key=lambda e: len(e.entities), default=None)
        if big is None or len(big.entities) <= 1:
            break
        del big.entities[-max(1, len(big.entities) // 4) :]
        _derive(result, wb, wa, base_partial, base_warnings)
