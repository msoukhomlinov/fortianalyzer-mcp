"""Compare logged policies, never the configured rule base (#28)."""

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any, NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from fortianalyzer_mcp import adom_scope
from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.skills.compare import Budget, Fetch
from fortianalyzer_mcp.skills.handlers import SkillParamError
from fortianalyzer_mcp.skills.posture_security import ACCEPTED_ACTIONS
from fortianalyzer_mcp.utils.errors import ValidationError
from fortianalyzer_mcp.utils.time_range import (
    SUPPORTED_TIME_RANGES,
    parse_time_range,
    parse_time_range_bounds,
)
from fortianalyzer_mcp.utils.validation import (
    build_device_filter,
    get_default_adom,
    strip_device,
    validate_adom,
)

LIMIT = 1000


class PolicyHygieneParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    adom: str | None = None
    device: str | None = Field(
        None, description="Use a single device for the default 90-day baseline."
    )
    baseline: str = Field("90-day", description="Time preset immediately preceding recent.")
    recent: str = Field("30-day", description="Time preset ending now, or explicit start|end.")
    top_n: int = Field(10, ge=1, le=50, description="Maximum rows per list.")
    timeout: int = Field(60, ge=5, le=300)


class Policy(BaseModel):
    devid: str
    vdom: str
    policyid: int


class Hits(Policy):
    hits: int
    sessions: int | None
    bytes: int | None


class Source(Policy):
    srcip: str
    observations: int


class DominantService(Policy):
    service: str
    observations: int
    accepted_rows: int


class PolicyHygieneResult(BaseModel):
    adom: str
    baseline: dict[str, str]
    recent: dict[str, str]
    went_quiet: list[Hits] | None
    went_quiet_count: int | None
    top_sessions: list[Hits]
    top_bytes: list[Hits]
    implicit_deny: list[Hits]
    sampled_deny_sources: list[Source]
    sampled_dominant_services: list[DominantService]
    partial: bool
    warnings: list[str]
    caveats: list[str]


class Key(NamedTuple):
    devid: str
    vdom: str
    policyid: int


def _number(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    if isinstance(value, str) and value.isdecimal() and len(value) <= 20:
        return int(value)
    return None


def _key(row: dict[str, Any]) -> Key | None:
    devid, vdom, pid = (
        row.get("devid"),
        row.get("vd") or row.get("vdom"),
        _number(row.get("policyid")),
    )
    if (
        isinstance(devid, str)
        and devid.strip()
        and isinstance(vdom, str)
        and vdom.strip()
        and pid is not None
    ):
        return Key(devid, vdom, pid)
    return None


def _hits(reply: dict[str, Any], label: str, warnings: list[str]) -> tuple[dict[Key, Hits], bool]:
    rows = reply.get("groups")
    if not isinstance(rows, list) or reply.get("is_exact") is not True:
        warnings.append(f"{label} policy hits unavailable.")
        return {}, False
    complete = reply.get("groups_truncated") is False and len(rows) < LIMIT
    if not complete:
        warnings.append(f"{label} policy hits may be truncated.")
    result: dict[Key, Hits] = {}
    seen = set()
    for row in rows:
        key = _key(row) if isinstance(row, dict) else None
        if not key:
            continue
        if key in seen:
            result.pop(key, None)
            continue
        seen.add(key)
        sessions = _number(row.get("sessions"))
        hits = _number(row.get("counts", row.get("count", sessions)))
        if hits is not None:
            result[key] = Hits(
                **key._asdict(), hits=hits, sessions=sessions, bytes=_number(row.get("bytes"))
            )
    if len(result) != len(rows):
        warnings.append(
            f"{label} skipped duplicate or unreadable rows. Require device serial, VDOM, policy ID and count."
        )
        complete = False
    return result, complete


async def run_policy_hygiene(params: PolicyHygieneParams) -> PolicyHygieneResult:
    from fortianalyzer_mcp.tools import log_tools

    if params.baseline not in SUPPORTED_TIME_RANGES:
        raise SkillParamError("baseline must be a time preset")
    try:
        adom = validate_adom(params.adom or get_default_adom())
    except ValidationError as exc:
        raise SkillParamError("Invalid ADOM name") from exc
    try:
        adom_scope.check(adom)
    except adom_scope.AdomNotAllowed as exc:
        adom_scope.note_refusal(exc)
        raise
    client = log_tools._get_client()
    await client.ensure_connected()
    tz = await client.get_system_timezone()
    if tz is None:
        raise SkillParamError("Cannot compare windows without the appliance timezone.")
    try:
        device = strip_device(params.device)
        recent = parse_time_range(params.recent, tz)
        start, _ = parse_time_range_bounds(recent)
        baseline = parse_time_range(params.baseline, tz, anchor=start - timedelta(seconds=1))
        for window in (baseline, recent):
            parse_time_range(window["start"] + "|" + window["end"])
            log_tools.check_search_window(build_device_filter(device), window)
    except (ValueError, ValidationError, OverflowError) as exc:
        raise SkillParamError(str(exc)) from exc

    warnings: list[str] = []
    fetch = Fetch(Budget(4), params.timeout, 1)

    async def query(bounds: dict[str, str], **kwargs: Any) -> dict[str, Any]:
        reply, _ = await fetch(
            log_tools.query_logs,
            adom=adom,
            device=device,
            time_range=bounds["start"] + "|" + bounds["end"],
            limit=LIMIT,
            timeout=params.timeout,
            **kwargs,
        )
        return reply or {}

    before, baseline_complete = _hits(
        await query(baseline, group_by="policyid"), "Baseline", warnings
    )
    after, complete = _hits(await query(recent, group_by="policyid"), "Recent", warnings)
    n = params.top_n
    quiet = None
    if complete and (before or baseline_complete):
        scopes = {(k.devid, k.vdom) for k in after if after[k].hits}
        quiet = [
            v
            for k, v in before.items()
            if k.policyid
            and v.hits
            and (k.devid, k.vdom) in scopes
            and (k not in after or not after[k].hits)
        ]
        if any((k.devid, k.vdom) not in scopes for k in before):
            warnings.append("Excluded scopes without recent traffic evidence from went_quiet.")
        quiet.sort(key=lambda v: -v.hits)
    elif not complete:
        warnings.append("Cannot establish absence from incomplete recent hits.")

    def ranked(field: str) -> list[Hits]:
        available = [v for v in after.values() if getattr(v, field) is not None]
        if len(available) < len(after):
            warnings.append(f"Recent {field} ranking omits policies missing that column.")
        return sorted(available, key=lambda v: getattr(v, field), reverse=True)[:n]

    async def sample(field: str, condition: FilterCondition) -> dict[Key, Counter[str]]:
        reply = await query(recent, filters=[condition], fields=["devid", "vd", "policyid", field])
        counts: dict[Key, Counter[str]] = defaultdict(Counter)
        logs = reply.get("logs")
        if not isinstance(logs, list):
            warnings.append(f"{field} sample unavailable.")
            return counts
        # Row searches signal completeness through pagination and totals.
        # A partial page is still useful as a sample, never as a population.
        if (
            reply.get("is_exact") is False
            or reply.get("truncated")
            or reply.get("has_more") is not False
            or reply.get("total_is_known") is not True
            or reply.get("total_is_lower_bound")
            or reply.get("total") != len(logs)
            or len(logs) >= LIMIT
        ):
            warnings.append(
                f"{field} sample may be incomplete. Findings describe only the returned rows "
                "and may not represent the full window."
            )
        for row in logs:
            key = _key(row) if isinstance(row, dict) else None
            if key and isinstance(row.get(field), str) and row[field]:
                counts[key][row[field]] += 1
            else:
                warnings.append(f"{field} sample omitted incomplete rows.")
        return counts

    sources = await sample("srcip", FilterCondition(field="policyid", op="eq", value=0))
    denied = [
        Source(**k._asdict(), srcip=ip, observations=count)
        for k, c in sources.items()
        if k.policyid == 0
        for ip, count in c.items()
    ]
    services = await sample(
        "service", FilterCondition(field="action", op="in", value=list(ACCEPTED_ACTIONS))
    )
    dominant = []
    for key, counter in services.items():
        service, count = counter.most_common(1)[0]
        if key.policyid and count >= 2 and count >= 0.8 * counter.total():
            dominant.append(
                DominantService(
                    **key._asdict(),
                    service=service,
                    observations=count,
                    accepted_rows=counter.total(),
                )
            )
    return PolicyHygieneResult(
        adom=adom,
        baseline=baseline,
        recent=recent,
        went_quiet=quiet[:n] if quiet is not None else None,
        went_quiet_count=len(quiet) if quiet is not None else None,
        top_sessions=ranked("sessions"),
        top_bytes=ranked("bytes"),
        implicit_deny=sorted(
            (v for k, v in after.items() if k.policyid == 0), key=lambda v: -v.hits
        )[:n],
        sampled_deny_sources=sorted(denied, key=lambda v: -v.observations)[:n],
        sampled_dominant_services=sorted(dominant, key=lambda v: -v.observations)[:n],
        partial=bool(warnings),
        warnings=list(dict.fromkeys(warnings)),
        caveats=[
            "Policies with logging disabled or no hits are invisible to FortiAnalyzer. Logging gaps can mimic quiet policies.",
            f"Lists show up to {n} rows each. Quiet counts are baseline hits absent from recent logs in active scopes. Rankings cover returned recent policies only.",
            f"Sources and services use separate bounded samples of up to {LIMIT} recent rows each. Dominant means at least two observations and 80% of sampled accepted rows with service (accept, close, timeout).",
        ],
    )
