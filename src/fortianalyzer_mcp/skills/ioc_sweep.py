"""Count-first batch of defensive IOC searches in one ADOM (#36)."""

from collections import Counter
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fortianalyzer_mcp.skills.abuse_candidates import classify_address
from fortianalyzer_mcp.skills.compare import Budget
from fortianalyzer_mcp.skills.handlers import (
    SkillExecutionError,
    SkillParamError,
    _call,
    _sweep_pivot,
)
from fortianalyzer_mcp.skills.models import FeatureGap, HuntParams, HuntResult, IocMatch, IocSweep
from fortianalyzer_mcp.skills.vpn_health import row_epoch
from fortianalyzer_mcp.utils.config import get_settings
from fortianalyzer_mcp.utils.log_clock import resolve_time_window
from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

_TIMES = ["itime", "itime_t", "eventtime"]


def reservation(indicators: int, logtypes: int) -> int:
    # Coverage once per type, then count, newest sample and (if truncated) oldest row.
    return logtypes * (1 + 3 * indicators)


def _total(answer: dict[str, Any] | None) -> int | None:
    if not answer or not answer.get("total_is_known"):
        return None
    value = answer.get("total")
    return value if type(value) is int and value >= 0 else None


def _drift(page: dict[str, Any] | None, hits: int) -> bool:
    # A full page can report a lower bound smaller than the exact count.
    total = (page or {}).get("total")
    return isinstance(total, int) and (total > hits or _total(page) not in (None, hits))


async def run_batch(params: HuntParams, time_range: str, warnings: list[str]) -> HuntResult:
    from fortianalyzer_mcp.tools import log_tools

    indicators = params.indicators or []
    types = params.sweep_logtypes
    maximum = reservation(len(indicators), len(types))
    if maximum > get_settings().FAZ_FANOUT_QUERY_BUDGET:
        raise SkillParamError("batch exceeds FAZ_FANOUT_QUERY_BUDGET even for one ADOM")
    # Compile every literal before making any requests, including for later indicators.
    pivots = {
        (index, logtype): _sweep_pivot(HuntParams(indicator=ioc), logtype)
        for index, ioc in enumerate(indicators)
        for logtype in types
    }
    adom = validate_adom(params.adom or get_default_adom())
    try:
        window = await resolve_time_window(log_tools._get_client(), adom, time_range)
    except ValueError as exc:
        raise SkillParamError("invalid batch time range") from exc
    if window.warning:
        warnings.append(window.warning)
    fixed = f"{window.time_range['start']}|{window.time_range['end']}"
    budget = Budget(maximum)

    async def query(logtype: str, **kwargs: Any) -> dict[str, Any] | None:
        if not budget.take():
            raise SkillExecutionError("IOC search budget exhausted")
        answer, error = await _call(
            log_tools.query_logs, adom=adom, logtype=logtype, time_range=fixed, **kwargs
        )
        if error:
            warnings.append(f"{logtype}: {error}")
        return answer

    coverage = {t: _total(await query(t, count_only=True)) for t in types}
    partial = not all(coverage.values())
    if partial:
        warnings.append("Empty or unmeasured log types cannot establish a negative result.")
    matches = []
    for (index, logtype), clause in pivots.items():
        count = _total(await query(logtype, filter=clause, count_only=True))
        matches.append(IocMatch(indicator_index=index, logtype=logtype, hits=count))
        if count is None:
            warnings.append(f"Indicator {index}, {logtype}: no exact count.")
            partial = True
    if all(m.hits is None for m in matches):
        raise SkillExecutionError("No IOC counts available for this ADOM")

    try:
        zone = ZoneInfo(window.timezone)
    except (ZoneInfoNotFoundError, ValueError):
        zone = None
    for match in matches:
        if not match.hits:
            continue
        clause = pivots[match.indicator_index, match.logtype]
        sample = await query(
            match.logtype,
            filter=clause,
            fields=[*_TIMES, "srcip", "dstip", "action", "devname"],
            limit=params.sweep_limit,
        )
        rows = (sample or {}).get("logs") or []
        match.sample_rows = rows
        hosts: Counter[str] = Counter()
        for row in rows:
            src, dst = row.get("srcip"), row.get("dstip")
            for ip in (src,) if src == dst else (src, dst):
                if isinstance(ip, str) and classify_address(ip)[1] in ("private", "ula"):
                    hosts[ip] += 1
        match.top_internal_hosts = [{"ip": ip, "rows": n} for ip, n in hosts.most_common(5)]
        # LogView pages are newest first. The oldest match can be outside the sample.
        edges = rows[:]
        available = coverage[match.logtype]
        drift = _drift(sample, match.hits) or (available is not None and match.hits > available)
        if match.hits > params.sweep_limit:
            tail = await query(
                match.logtype, filter=clause, fields=_TIMES, limit=1, offset=match.hits - 1
            )
            edges += (tail or {}).get("logs") or []
            drift |= _drift(tail, match.hits)
        times = [row_epoch(row, zone) for row in edges]
        known = [t for t, assumed in times if t is not None and not assumed]
        if (
            drift
            or len(known) != min(params.sweep_limit + 1, match.hits)
            or len(rows) != min(params.sweep_limit, match.hits)
        ):
            partial = True
            warnings.append(
                f"Indicator {match.indicator_index}, {match.logtype}: inconsistent counts, sample or times."
            )
        else:
            match.first_seen, match.last_seen = min(known), max(known)

    hit = any(m.hits for m in matches)
    gap = FeatureGap(reason="Batch IOC sweep reads logs only")
    return HuntResult(
        subject_type="indicators",
        headline="IOC hits found"
        if hit
        else "Inconclusive sweep"
        if partial
        else "No IOC hits in searched logs",
        behavior=gap,
        estate=gap,
        time_range=fixed,
        warnings=warnings,
        sweep=IocSweep(
            coverage=coverage,
            hits_by_logtype=matches,
            queries_used=budget.used,
            queries_max=maximum,
            partial=partial,
            hit=hit,
        ),
    )
