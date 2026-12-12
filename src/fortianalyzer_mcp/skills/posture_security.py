"""``posture_security``: what do the logs say about exposure? A read-only checklist.

Six fixed checks, each a named FortiAnalyzer query with a status, evidence rows, the
window, the query used, its exactness and the threshold it applied:

1. ``mgmt_ports_public``     accepted sessions from public sources to management ports
2. ``blocklist_destinations`` accepted sessions to blocklisted destinations (provider seam, #32)
3. ``ips_av_not_blocked``    IPS/AV events that were detected or passed, not blocked
4. ``utm_coverage``          share of accepted sessions with no UTM action (info only)
5. ``trend_vs_previous``     deny rate and IPS/AV counts against the previous equal window,
                             by calling ``compare_windows`` with a reduced metric set
6. ``watch_countries``       accepted outbound sessions to operator-watched countries

Rules a reader should not have to rediscover:

* ``unknown`` is never ``pass``: a failed or budget-starved query, an absent field or an
  unconfirmed vocabulary reports ``unknown`` with a reason. ``skipped`` (an empty setting,
  or no blocklist provider) is not ``pass`` either.
* Rollup (``overall``): the worst of the counting checks, ordered fail, warn, unknown,
  pass. ``skipped`` and ``info`` checks do not count; ``checks_measured`` says how many
  gave pass, warn or fail. ``overall_known`` leaves unknown out. No counting check: unknown.
* Public or private is decided here, on the plaintext address the appliance returned
  (``ipaddress``), before masking runs on the result. Masked IPv4 tokens are format
  preserving over all 32 bits and can look public, so a masked value is never classified.
* "Accepted" means traffic-log rows whose ``action`` is in ``ACCEPTED_ACTIONS``. A session
  logged at its start and its end is two rows: counts are log rows, not distinct sessions.
* Counts from ``count_only`` are exact when the appliance says so. Check 1 reads a bounded
  row sample (``sample_by``, at most 1000 rows) because no FortiView or log filter can
  select public addresses: a public source found is real, but an empty sample is only
  ``pass`` when it covered every matching row, otherwise ``unknown``.
* Not confirmed on a real appliance: the ``action`` values of accepted sessions, the AV
  ``action`` vocabulary (``monitored``, ``passthrough``), the traffic ``utmaction`` field
  and its values, and ``dstcountry`` spelling. The UTM check verifies the field with
  ``get_log_fields`` first and is ``unknown`` when it is absent.
* Every derived field is computed in one place (``_derive``) after the result is trimmed
  to ``FAZ_MAX_RESULT_BYTES``.
"""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.query.matrix import run_count_matrix
from fortianalyzer_mcp.result_cap import skill_cap
from fortianalyzer_mcp.skills import blocklists
from fortianalyzer_mcp.skills.compare import Budget, Fetch, Meas, run_compare_windows
from fortianalyzer_mcp.skills.handlers import SkillParamError
from fortianalyzer_mcp.skills.models import (
    AbuseCandidatesParams,
    AuthAnomaliesParams,
    CompareWindowsParams,
    CompareWindowsSpec,
    PostureSecurityCheck,
    PostureSecurityParams,
    PostureSecurityResult,
    VpnHealthParams,
)
from fortianalyzer_mcp.utils.comparison_windows import build_comparison_windows
from fortianalyzer_mcp.utils.rate_tests import ALPHA
from fortianalyzer_mcp.utils.responses import redact
from fortianalyzer_mcp.utils.time_range import parse_time_range

CAP_HEADROOM = 0.8
#: Worst first; ``skipped`` and ``info`` are not in it (they do not count).
SEVERITY = {"fail": 3, "warn": 2, "unknown": 1, "pass": 0}
ROLLUP_RULE = (
    "overall is the worst of the counting checks, ordered fail, warn, unknown, pass; "
    "skipped and info checks do not count (see checks_measured); overall_known leaves "
    "unknown out; no counting check gives unknown"
)
#: Traffic ``action`` values that mean the session was let through. Unconfirmed.
ACCEPTED_ACTIONS = ("accept", "close", "timeout")
#: IPS ``action`` values that mean the event was seen but not stopped.
DETECTED_ACTIONS = ("detected", "pass")
#: AV adds the FortiOS monitor and passthrough spellings (unconfirmed).
AV_NOT_BLOCKED = (*DETECTED_ACTIONS, "monitored", "passthrough")
IPS_SEVERITIES = ("critical", "high", "medium", "low")
HIGH_SEVERITIES = ("critical", "high")
#: ``utmaction`` values that show a security profile acted on the session (unconfirmed).
UTM_ACTIONS = ("allow", "block", "monitor", "quarantine")
MAX_SAMPLE_ROWS = 1000
MAX_EVIDENCE = 50
#: Most of ``query_budget`` the trend check may reserve for compare_windows.
TREND_BUDGET_MAX = 24
#: compare_windows refuses a budget below this.
TREND_BUDGET_MIN = 8
TREND_METRICS = {
    "deny_rate": "deny rate",
    "threat.ips_events": "IPS events",
    "threat.av_events": "AV events",
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------------------------- #
# address classification (plaintext only)                                #
# --------------------------------------------------------------------- #


def address_class(value: Any) -> str:
    """``public``, ``non_public`` or ``unparsable`` for a plaintext address.

    Non-public covers private, loopback, link-local, CGNAT (100.64/10), documentation,
    reserved, unspecified and multicast addresses, IPv6 ULA and link-local included, by
    the stdlib flags. An IPv4-mapped IPv6 address is classified as its IPv4 address.
    """
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return "unparsable"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_multicast or not ip.is_global:
        return "non_public"
    return "public"


# --------------------------------------------------------------------- #
# shared                                                                 #
# --------------------------------------------------------------------- #


def _check(
    id_: str,
    title: str,
    status: str,
    reason: str | None,
    threshold: dict[str, Any],
    query: str,
    window: str,
    exactness: str,
    examined: int | None,
    evidence: list[dict[str, Any]] | None = None,
    evidence_total: int | None = None,
) -> PostureSecurityCheck:
    rows = evidence or []
    return PostureSecurityCheck(
        id=id_,
        title=title,
        status=status,  # type: ignore[arg-type]
        reason=reason,
        threshold=threshold,
        query=query,
        window=window,
        exactness=exactness,  # type: ignore[arg-type]
        examined=examined,
        evidence=rows,
        evidence_total=len(rows) if evidence_total is None else evidence_total,
    )


@dataclass
class Ctx:
    adom: str
    device: str | None
    tr: str  # "start|end"
    timeout: int
    fetch: Fetch
    settings: Any


def _why(err: str | None) -> str:
    if err == "budget_exhausted":
        return "budget_exhausted: raise query_budget"
    return err or "unmeasured"


async def _count(ctx: Ctx, logtype: str, filters: list[FilterCondition]) -> Meas:
    from fortianalyzer_mcp.tools import log_tools

    res, err = await ctx.fetch(
        log_tools.query_logs,
        adom=ctx.adom,
        logtype=logtype,
        device=ctx.device,
        time_range=ctx.tr,
        filters=filters,
        count_only=True,
        timeout=ctx.timeout,
    )
    if res is None:
        return Meas(None, False, err)
    total = res.get("total")
    if total is None:
        return Meas(None, False, "no_total")
    return Meas(int(total), bool(res.get("total_is_known")))


async def _sample(
    ctx: Ctx, logtype: str, dimension: str, filters: list[FilterCondition] | None
) -> tuple[dict[str, Any] | None, str | None]:
    from fortianalyzer_mcp.tools import log_tools

    return await ctx.fetch(
        log_tools.query_logs,
        adom=ctx.adom,
        logtype=logtype,
        device=ctx.device,
        time_range=ctx.tr,
        filters=filters,
        sample_by=[dimension],
        top_n=0,
        limit=MAX_SAMPLE_ROWS,
        timeout=ctx.timeout,
    )


def _buckets(res: dict[str, Any], dimension: str) -> list[tuple[Any, int]] | None:
    rows = (res.get("breakdowns") or {}).get(dimension)
    if not isinstance(rows, list):
        return None
    out = []
    for r in rows:
        hits = r.get("hits") if isinstance(r, dict) else None
        if isinstance(hits, bool) or not isinstance(hits, int):
            return None
        out.append((r.get("value"), hits))
    return out


def _unknown(
    id_: str, title: str, reason: str, th: dict[str, Any], query: str, window: str
) -> PostureSecurityCheck:
    return _check(id_, title, "unknown", reason, th, query, window, "unavailable", None)


# --------------------------------------------------------------------- #
# 1. public sources to management ports                                  #
# --------------------------------------------------------------------- #

Q1 = "traffic sample_by srcip, filters: action in accepted, dstport in ports ({n} rows max)"


async def check_mgmt_ports(ctx: Ctx) -> PostureSecurityCheck:
    cid, title = "mgmt_ports_public", "Accepted sessions from public sources to management ports"
    ports = list(ctx.settings.FAZ_POSTURE_MGMT_PORTS)
    th = {"FAZ_POSTURE_MGMT_PORTS": ports, "accepted_actions": list(ACCEPTED_ACTIONS)}
    q = Q1.format(n=MAX_SAMPLE_ROWS)
    if not ports:
        return _check(
            cid, title, "skipped", "FAZ_POSTURE_MGMT_PORTS is empty: the check is off",
            th, q, ctx.tr, "unavailable", None,
        )  # fmt: skip
    res, err = await _sample(
        ctx,
        "traffic",
        "srcip",
        [
            FilterCondition(field="action", op="in", value=list(ACCEPTED_ACTIONS)),
            FilterCondition(field="dstport", op="in", value=ports),
        ],
    )
    if res is None:
        return _unknown(cid, title, f"query failed: {_why(err)}", th, q, ctx.tr)
    buckets = _buckets(res, "srcip")
    observed = res.get("observed_hits")
    if buckets is None or isinstance(observed, bool) or not isinstance(observed, int):
        return _unknown(cid, title, "reply has no readable srcip breakdown", th, q, ctx.tr)
    exact = bool(res.get("is_exact"))
    classes = {"public": [], "non_public": [], "unparsable": []}  # type: ignore[var-annotated]
    for value, hits in buckets:
        classes[address_class(value)].append((value, hits))
    public = sorted(classes["public"], key=lambda vh: -vh[1])
    rows = [{"srcip": v, "hits": h, "address_class": "public"} for v, h in public[:MAX_EVIDENCE]]
    counts = f"{len(public)} public, {len(classes['non_public'])} non-public source address(es)"
    if public:
        sample = "" if exact else f" in a sample of {observed} of {res.get('total_hits')} rows"
        return _check(
            cid, title, "fail", f"{counts}{sample}: accepted sessions to a management port",
            th, q, ctx.tr, "exact" if exact else "lower_bound", observed, rows, len(public),
        )  # fmt: skip
    if classes["unparsable"]:
        return _check(
            cid, title, "unknown",
            f"{len(classes['unparsable'])} source value(s) are not IP addresses, so they "
            "could not be classified",
            th, q, ctx.tr, "bounded_sample", observed,
        )  # fmt: skip
    if not exact:
        return _check(
            cid, title, "unknown",
            f"no public source in a sample of {observed} of {res.get('total_hits')} matching "
            "rows; the sample did not cover them all, so absence is not shown",
            th, q, ctx.tr, "bounded_sample", observed,
        )  # fmt: skip
    return _check(cid, title, "pass", counts or None, th, q, ctx.tr, "exact", observed)


# --------------------------------------------------------------------- #
# 2. blocklisted destinations (seam)                                     #
# --------------------------------------------------------------------- #


async def check_blocklist(ctx: Ctx) -> PostureSecurityCheck:
    cid, title = "blocklist_destinations", "Accepted sessions to blocklisted destinations"
    registered = blocklists.providers()
    th = {"providers": [p.name for p in registered], "accepted_actions": list(ACCEPTED_ACTIONS)}
    if not registered:
        return _check(
            cid, title, "skipped", "no blocklist provider configured (#32)",
            th, "none: no provider registered", ctx.tr, "unavailable", None,
        )  # fmt: skip
    bctx = blocklists.BlocklistContext(
        ctx.adom, ctx.tr, ctx.device, ctx.fetch, tuple(ACCEPTED_ACTIONS)
    )
    outs = await asyncio.gather(
        *(p.accepted_to_listed(bctx) for p in registered), return_exceptions=True
    )
    q = "; ".join(f"{p.name}: provider query" for p in registered)
    total, exact, rows, errors = 0, True, [], []
    for p, out in zip(registered, outs, strict=True):
        if isinstance(out, BaseException):
            errors.append(f"{p.name}: {redact(f'{type(out).__name__}: {out}')}")
            continue
        q = q.replace(f"{p.name}: provider query", f"{p.name}: {out.query or 'provider query'}")
        if out.total is None:
            errors.append(f"{p.name}: {_why(out.error)}")
            continue
        total += out.total
        exact = exact and out.exact
        rows += [{**r, "provider": p.name} for r in out.rows]
    if errors:
        status, reason = ("fail" if total else "unknown"), "; ".join(errors)
        if total:
            reason = f"{total} accepted session(s) to listed destinations; unmeasured: {reason}"
        return _check(
            cid, title, status, reason, th, q, ctx.tr, "lower_bound" if total else "unavailable",
            None, rows[:MAX_EVIDENCE], len(rows),
        )  # fmt: skip
    if total:
        return _check(
            cid, title, "fail", f"{total} accepted session(s) to listed destinations",
            th, q, ctx.tr, "exact" if exact else "lower_bound", None, rows[:MAX_EVIDENCE], len(rows),
        )  # fmt: skip
    if not exact:
        return _check(
            cid, title, "unknown", "no hit, but a provider's count is not exact",
            th, q, ctx.tr, "lower_bound", None,
        )  # fmt: skip
    return _check(cid, title, "pass", None, th, q, ctx.tr, "exact", None)


# --------------------------------------------------------------------- #
# 3. IPS and AV events that were not blocked                             #
# --------------------------------------------------------------------- #

Q3 = (
    "attack count_only per severity, action in detected|pass; virus sample_by action "
    f"({MAX_SAMPLE_ROWS} rows max)"
)


async def check_unblocked(ctx: Ctx) -> PostureSecurityCheck:
    cid, title = "ips_av_not_blocked", "IPS and AV events detected or passed, not blocked"
    fail_over = ctx.settings.FAZ_POSTURE_THREAT_FAIL_COUNT
    th = {
        "FAZ_POSTURE_THREAT_FAIL_COUNT": fail_over,
        "ips_actions": list(DETECTED_ACTIONS),
        "av_actions": list(AV_NOT_BLOCKED),
    }
    counts = await asyncio.gather(
        *(
            _count(
                ctx,
                "attack",
                [
                    FilterCondition(field="action", op="in", value=list(DETECTED_ACTIONS)),
                    FilterCondition(field="severity", op="eq", value=sev),
                ],
            )
            for sev in IPS_SEVERITIES
        )
    )
    av_res, av_err = await _sample(ctx, "virus", "action", None)
    rows: list[dict[str, Any]] = []
    unmeasured: list[str] = []
    high = low = 0
    exact = True
    for sev, m in zip(IPS_SEVERITIES, counts, strict=True):
        if m.value is None:
            unmeasured.append(f"ips {sev}: {_why(m.error)}")
            continue
        exact = exact and m.exact
        if m.value:
            rows.append({"source": "ips", "severity": sev, "events": m.value, "is_exact": m.exact})
            if sev in HIGH_SEVERITIES:
                high += m.value
            else:
                low += m.value
    av_buckets = None if av_res is None else _buckets(av_res, "action")
    av_hits = 0
    if av_res is None:
        unmeasured.append(f"av: {_why(av_err)}")
    elif av_buckets is None:
        unmeasured.append("av: reply has no readable action breakdown")
    else:
        av_exact = bool(av_res.get("is_exact"))
        exact = exact and av_exact
        for value, hits in av_buckets:
            if str(value) in AV_NOT_BLOCKED and hits:
                av_hits += hits
                rows.append({"source": "av", "action": value, "events": hits, "is_exact": av_exact})
        if not av_exact and not av_hits:
            unmeasured.append("av: the sample did not cover every virus row")
    reason: str | None = None
    if high + av_hits > fail_over:
        status = "fail"
        reason = f"{high} critical/high IPS and {av_hits} AV event(s) not blocked, over {fail_over}"
    elif high + av_hits + low:
        status, reason = "warn", f"{high + av_hits + low} event(s) detected or passed, not blocked"
    elif unmeasured:
        status = "unknown"
    elif not exact:
        status, reason = "unknown", "no event counted, but a count was not exact"
    else:
        status = "pass"
    if unmeasured:
        reason = "; ".join(filter(None, [reason, *unmeasured]))
    q, window = Q3, ctx.tr
    return _check(
        cid, title, status, reason, th, q, window,
        "exact" if exact and not unmeasured else "lower_bound", None, rows,
    )  # fmt: skip


# --------------------------------------------------------------------- #
# 4. UTM coverage (info)                                                 #
# --------------------------------------------------------------------- #


def _field_names(node: Any) -> set[str]:
    out: set[str] = set()
    if isinstance(node, dict):
        if isinstance(node.get("name"), str):
            out.add(node["name"])
        for v in node.values():
            out |= _field_names(v)
    elif isinstance(node, list):
        for v in node:
            out |= _field_names(v)
    return out


async def check_utm(ctx: Ctx) -> PostureSecurityCheck:
    from fortianalyzer_mcp.tools import log_tools

    cid, title = "utm_coverage", "Accepted sessions with no UTM action (information)"
    th = {"field": "utmaction", "utm_actions": list(UTM_ACTIONS)}
    q = "get_log_fields(traffic, utm); traffic count_only accepted; same with utmaction in values"
    fields, err = await ctx.fetch(
        log_tools.get_log_fields, adom=ctx.adom, logtype="traffic", name_filter="utm"
    )
    if fields is None:
        return _unknown(cid, title, f"field check failed: {_why(err)}", th, q, ctx.tr)
    names = _field_names(fields.get("fields"))
    total_fields = fields.get("total_field_count")  # before the name filter
    if isinstance(total_fields, bool) or not isinstance(total_fields, int) or total_fields <= 0:
        return _unknown(
            cid,
            title,
            "the appliance's field list could not be read, so utmaction is unverified",
            th,
            q,
            ctx.tr,
        )
    if "utmaction" not in names:
        return _unknown(
            cid,
            title,
            "utmaction is not among this appliance's traffic log fields (logging of security "
            "events may be off or the FortiOS version differs)",
            th,
            q,
            ctx.tr,
        )
    accepted = FilterCondition(field="action", op="in", value=list(ACCEPTED_ACTIONS))
    total, covered = await asyncio.gather(
        _count(ctx, "traffic", [accepted]),
        _count(
            ctx,
            "traffic",
            [accepted, FilterCondition(field="utmaction", op="in", value=list(UTM_ACTIONS))],
        ),
    )
    bad = next((m for m in (total, covered) if m.value is None), None)
    if bad is not None:
        return _unknown(cid, title, f"count failed: {_why(bad.error)}", th, q, ctx.tr)
    t, c = total.value, covered.value
    assert t is not None and c is not None
    if t == 0:  # a measured zero: nothing was accepted, there is no share
        return _check(
            cid, title, "info", "no accepted sessions in the window",
            th, q, ctx.tr, "exact" if total.exact else "lower_bound", 0,
        )  # fmt: skip
    without = max(t - c, 0)
    share = round(without / t * 100, 2)
    row = {
        "accepted_rows": t,
        "with_utmaction_rows": c,
        "without_utm_rows_upper_bound": without,
        "share_without_utm_percent_upper_bound": share,
    }
    reason = (
        "information only, never counted in overall. Rows with a listed utmaction are a lower "
        "bound of UTM-covered rows, so the share without UTM is an upper bound."
    )
    return _check(cid, title, "info", reason, th, q, ctx.tr, "lower_bound", t, [row])


# --------------------------------------------------------------------- #
# 5. trend against the previous equal window                             #
# --------------------------------------------------------------------- #


async def check_trend(
    ctx: Ctx, win: Any, budget: int, queries_used: list[int]
) -> PostureSecurityCheck:
    cid, title = "trend_vs_previous", "Deny rate and IPS/AV counts against the previous window"
    s = ctx.settings
    th = {
        "FAZ_POSTURE_TREND_WARN_PCT": s.FAZ_POSTURE_TREND_WARN_PCT,
        "FAZ_POSTURE_TREND_FAIL_PCT": s.FAZ_POSTURE_TREND_FAIL_PCT,
        "min_count": 30,
        "alpha": ALPHA,
    }
    q = "compare_windows(metrics=deny_rate,threat_counts) previous equal window against this one"
    if budget < TREND_BUDGET_MIN:
        return _unknown(
            cid, title, "budget_exhausted: query_budget leaves too little for the comparison",
            th, q, ctx.tr,
        )  # fmt: skip
    params = CompareWindowsParams(
        adom=ctx.adom,
        device=ctx.device,
        windows=CompareWindowsSpec(
            mode="around_change", change_time=win.start, length_hours=win.elapsed_hours
        ),
        metrics=["deny_rate", "threat_counts"],
        query_budget=budget,
        timeout=ctx.timeout,
    )
    try:
        cmp = await run_compare_windows(params)
    except Exception as exc:  # noqa: BLE001 - an unmeasured check is reported, not raised
        return _unknown(
            cid, title, redact(f"compare_windows failed: {type(exc).__name__}: {exc}"),
            th, q, ctx.tr,
        )  # fmt: skip
    queries_used[0] += cmp.queries_used
    before, after = cmp.windows[0], cmp.windows[1]
    window = f"{before.start}|{before.end} against {after.start}|{after.end}"
    rows: list[dict[str, Any]] = []
    states: list[str] = []
    all_exact = True
    for m in cmp.metrics:
        if m.metric not in TREND_METRICS:
            continue
        sig = m.significance
        state, note = "unknown", None
        if m.exactness == "unavailable":
            note = "unmeasured"
        elif m.coverage == "coverage_limited":
            note = "log coverage gap in a window: an increase may be a gap in the baseline"
        elif m.coverage == "unmeasured":
            note = "log coverage not measured"
        elif sig.state == "not_tested":
            note = "not tested: the count is a lower bound"
        elif sig.state in ("insufficient_data", "not_significant"):
            state, note = "pass", sig.state
        elif m.delta is not None and m.delta <= 0:
            state, note = "pass", "significant decrease"
        elif m.pct_change is None:  # significant rise from a measured zero: undefined percent
            state, note = "warn", "significant rise from zero (percent undefined)"
        elif m.pct_change >= s.FAZ_POSTURE_TREND_FAIL_PCT:
            state, note = "fail", "significant rise"
        elif m.pct_change >= s.FAZ_POSTURE_TREND_WARN_PCT:
            state, note = "warn", "significant rise"
        else:
            state, note = "pass", "significant rise below the warn threshold"
        all_exact = all_exact and m.exactness == "exact"
        states.append(state)
        rows.append(
            {
                "metric": m.metric,
                "before": m.before,
                "after": m.after,
                "pct_change": m.pct_change,
                "significance": sig.state,
                "p_value": sig.p_value,
                "exactness": m.exactness,
                "coverage": m.coverage,
                "state": state,
                "note": note,
            }
        )
    if not states:
        return _unknown(
            cid, title, "compare_windows returned none of the trend metrics", th, q, window
        )
    status = max(states, key=SEVERITY.__getitem__)
    reasons = sorted(
        {f"{TREND_METRICS[r['metric']]}: {r['note']}" for r in rows if r["state"] == status}
    )
    reason = "; ".join(reasons) or None
    if status == "pass":
        reason = None
    return _check(
        cid, title, status, reason, th, q, window,
        "exact" if all_exact and len(states) == len(TREND_METRICS) else "lower_bound",
        len(states), rows,
    )  # fmt: skip


# --------------------------------------------------------------------- #
# 6. watched countries                                                   #
# --------------------------------------------------------------------- #


async def check_watch_countries(ctx: Ctx) -> PostureSecurityCheck:
    from fortianalyzer_mcp.tools import log_tools

    cid, title = "watch_countries", "Accepted outbound sessions to watched countries"
    countries = list(ctx.settings.FAZ_POSTURE_WATCH_COUNTRIES)
    th = {"FAZ_POSTURE_WATCH_COUNTRIES": countries, "accepted_actions": list(ACCEPTED_ACTIONS)}
    q = "count_only per country: traffic, action in accepted, dstcountry == country"
    if not countries:
        return _check(
            cid, title, "skipped", "FAZ_POSTURE_WATCH_COUNTRIES is empty: the check is off",
            th, q, ctx.tr, "unavailable", None,
        )  # fmt: skip

    async def count_one(filters: list[FilterCondition]) -> dict[str, Any]:
        res, err = await ctx.fetch(
            log_tools.query_logs,
            adom=ctx.adom,
            logtype="traffic",
            device=ctx.device,
            time_range=ctx.tr,
            filters=filters,
            count_only=True,
            timeout=ctx.timeout,
        )
        return res if res is not None else {"status": "error", "error": err}

    out = await run_count_matrix(
        FilterCondition(field="dstcountry", op="in", value=countries),
        [FilterCondition(field="action", op="in", value=list(ACCEPTED_ACTIONS))],
        field="dstcountry",
        query_budget=len(countries),
        count_one=count_one,
    )
    rows = out["counts"]
    hits = [r for r in rows if r.get("total")]
    failed = [r for r in rows if "error" in r]
    exact = all(r.get("is_exact") for r in rows if "error" not in r) and not failed
    evidence = [
        {"dstcountry": r["dstcountry"], "sessions": r["total"], "is_exact": r["is_exact"]}
        for r in sorted(hits, key=lambda r: -r["total"])
    ]
    if hits:
        reason = f"accepted sessions to {len(hits)} of {len(countries)} watched countries"
        if failed:
            reason += f"; {len(failed)} country count(s) unmeasured: {_why(failed[0]['error'])}"
        return _check(
            cid, title, "warn", reason, th, q, ctx.tr,
            "exact" if exact else "lower_bound", len(rows), evidence,
        )  # fmt: skip
    if failed:
        return _check(
            cid, title, "unknown",
            f"{len(failed)} of {len(countries)} country count(s) unmeasured: "
            f"{_why(failed[0]['error'])}",
            th, q, ctx.tr, "lower_bound", len(rows),
        )  # fmt: skip
    if not exact:
        return _check(
            cid, title, "unknown", "no hit, but a count was not exact",
            th, q, ctx.tr, "lower_bound", len(rows),
        )  # fmt: skip
    return _check(cid, title, "pass", None, th, q, ctx.tr, "exact", len(rows))


# --------------------------------------------------------------------- #
# result assembly                                                        #
# --------------------------------------------------------------------- #


def _summary(r: PostureSecurityResult) -> list[str]:
    lines = [
        f"overall {r.overall} (measured checks: {r.overall_known}; {r.checks_measured} of "
        f"{len(r.checks)} checks gave pass, warn or fail): "
        + ", ".join(f"{r.counts[s]} {s}" for s in ("fail", "warn", "unknown", "pass"))
        + f", {r.counts['skipped']} skipped, {r.counts['info']} info."
    ]
    for c in r.checks:
        if c.status in ("fail", "warn"):
            lines.append(f"{c.id}: {c.status} ({c.evidence_total} finding(s), {c.exactness}).")
    unknown = [c.id for c in r.checks if c.status == "unknown"]
    if unknown:
        lines.append(f"unknown, not measured: {', '.join(unknown)}; see each check's reason.")
    skipped = [c.id for c in r.checks if c.status == "skipped"]
    if skipped:
        lines.append(f"skipped, not run: {', '.join(skipped)}; this is not a pass.")
    trimmed = [c.id for c in r.checks if c.evidence_trimmed]
    if trimmed:
        lines.append(f"evidence_trimmed: {', '.join(trimmed)} list only some rows.")
    lines.append(f"queries {r.queries_used}/{r.queries_max}" + (", partial." if r.partial else "."))
    return lines


def _derive(result: PostureSecurityResult, base_warnings: list[str]) -> None:
    """Everything that depends on the evidence rows that remain, in one place."""
    gone = 0
    for c in result.checks:
        c.evidence_trimmed = c.evidence_total - len(c.evidence)
        gone += c.evidence_trimmed
    counting: list[str] = [c.status for c in result.checks if c.status in SEVERITY]
    known: list[str] = [s for s in counting if s != "unknown"]
    result.overall = max(counting, key=SEVERITY.__getitem__) if counting else "unknown"  # type: ignore[arg-type]
    result.overall_known = max(known, key=SEVERITY.__getitem__) if known else "unknown"  # type: ignore[arg-type]
    result.checks_measured = len(known)
    result.counts = {
        s: sum(c.status == s for c in result.checks)
        for s in ("fail", "warn", "unknown", "pass", "skipped", "info")
    }
    result.warnings = list(base_warnings)
    if gone:
        result.warnings.append(
            f"{gone} evidence row(s) were dropped to fit FAZ_MAX_RESULT_BYTES "
            "(see evidence_trimmed per check)."
        )
    result.partial = bool(gone) or any(
        c.status == "unknown"
        or (c.status != "info" and c.exactness in ("lower_bound", "bounded_sample"))
        for c in result.checks
    )
    result.summary = _summary(result)


def _finalise(result: PostureSecurityResult, cap: int) -> None:
    """Trim the largest evidence list until the result fits, deriving after each cut."""
    base_warnings = list(result.warnings)
    _derive(result, base_warnings)
    if not cap:
        return
    limit = int(cap * CAP_HEADROOM)
    while len(result.model_dump_json()) > limit:
        big = max(result.checks, key=lambda c: len(c.evidence))
        if len(big.evidence) <= 1:
            break
        del big.evidence[-max(1, len(big.evidence) // 4) :]
        _derive(result, base_warnings)


def _window(
    params: PostureSecurityParams | VpnHealthParams | AuthAnomaliesParams | AbuseCandidatesParams,
    tz: Any,
    default_hours: int,
    now: datetime,
) -> Any:
    if params.window is not None and params.last_hours is not None:
        raise SkillParamError("window and last_hours are mutually exclusive: pass one")
    try:
        if params.window is not None:
            if "|" not in params.window:
                raise ValueError("window must be 'start|end'; use last_hours for a relative one")
            span = parse_time_range(params.window)
        else:
            hours = params.last_hours if params.last_hours is not None else default_hours
            conv = (lambda t: t.astimezone(tz)) if tz else (lambda t: t)
            fmt = "%Y-%m-%d %H:%M:%S"
            span = {
                "start": conv(now - timedelta(hours=hours)).strftime(fmt),
                "end": conv(now).strftime(fmt),
            }
        text = f"{span['start']}|{span['end']}"
        return build_comparison_windows("explicit", faz_tz=tz, before=text, after=text).by_role(
            "after"
        )
    except ValueError as exc:
        raise SkillParamError(f"window: {exc}") from exc


async def run_posture_security(params: PostureSecurityParams) -> PostureSecurityResult:
    """Run every security posture check for one ADOM; see the module docstring."""
    from fortianalyzer_mcp.tools import log_tools
    from fortianalyzer_mcp.utils.config import get_settings
    from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

    settings = get_settings()
    client = log_tools._get_client()
    await client.ensure_connected()
    tz = await client.get_system_timezone()
    adom = validate_adom(params.adom or get_default_adom())
    win = _window(params, tz, settings.FAZ_POSTURE_SECURITY_WINDOW_HOURS, _utcnow())

    trend_budget = min(TREND_BUDGET_MAX, params.query_budget // 2)
    budget = Budget(params.query_budget - trend_budget)
    ctx = Ctx(
        adom,
        params.device,
        win.time_range,
        params.timeout,
        Fetch(budget, params.timeout, log_tools.LOGSEARCH_CONCURRENCY_LIMIT),
        settings,
    )
    trend_used = [0]
    jobs = (
        ("mgmt_ports_public", check_mgmt_ports(ctx)),
        ("blocklist_destinations", check_blocklist(ctx)),
        ("ips_av_not_blocked", check_unblocked(ctx)),
        ("utm_coverage", check_utm(ctx)),
        ("trend_vs_previous", check_trend(ctx, win, trend_budget, trend_used)),
        ("watch_countries", check_watch_countries(ctx)),
    )
    outs = await asyncio.gather(*(j for _, j in jobs), return_exceptions=True)
    checks: list[PostureSecurityCheck] = []
    for (cid, _), out in zip(jobs, outs, strict=True):
        if isinstance(out, BaseException):  # one failing check never fails the rest
            out = _unknown(
                cid, cid, redact(f"{type(out).__name__}: {out}"), {}, "not run", win.time_range
            )
        checks.append(out)
    result = PostureSecurityResult(
        adom=adom,
        window={
            "start": win.start,
            "end": win.end,
            "elapsed_hours": round(win.elapsed_hours, 2),
            "timezone": str(tz) if tz else "unknown",
            "tz_known": tz is not None,
        },
        # Names are not echoed: with masking on, a caller's token would come back plaintext.
        scope={"device_scoped": params.device is not None, "adom_fan_out": False},
        thresholds={
            "FAZ_POSTURE_MGMT_PORTS": list(settings.FAZ_POSTURE_MGMT_PORTS),
            "FAZ_POSTURE_WATCH_COUNTRIES": list(settings.FAZ_POSTURE_WATCH_COUNTRIES),
            "FAZ_POSTURE_THREAT_FAIL_COUNT": settings.FAZ_POSTURE_THREAT_FAIL_COUNT,
            "FAZ_POSTURE_TREND_WARN_PCT": settings.FAZ_POSTURE_TREND_WARN_PCT,
            "FAZ_POSTURE_TREND_FAIL_PCT": settings.FAZ_POSTURE_TREND_FAIL_PCT,
            "FAZ_POSTURE_SECURITY_WINDOW_HOURS": settings.FAZ_POSTURE_SECURITY_WINDOW_HOURS,
        },
        rollup_rule=ROLLUP_RULE,
        overall="unknown",
        overall_known="unknown",
        checks_measured=0,
        counts={},
        checks=checks,
        summary=[],
        queries_used=budget.used + trend_used[0],
        queries_max=params.query_budget,
        partial=False,
        warnings=[],
    )
    _finalise(result, skill_cap(settings.FAZ_MAX_RESULT_BYTES))
    return result
