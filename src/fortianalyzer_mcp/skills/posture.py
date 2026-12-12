"""``posture_health``: is everything reporting and healthy? A read-only checklist.

Each check is ``pass | warn | fail | unknown`` with the evidence rows behind it, the
thresholds it used, the query it ran and how exact the data is. One ADOM per call
(fan-out over ADOMs is #22). Rules a reader should not have to rediscover:

* ``unknown`` is never ``pass``. A data source that failed, a field the appliance did not
  return, or a check the operator left off reports ``unknown`` with a reason.
* ``overall`` is the worst status of the enabled checks, ordered fail, warn, unknown,
  pass, so something unmeasured can never read as healthy. ``overall_known`` is the worst
  status among the measured checks.
* A measured zero is a measurement: ``last_log_time`` 0 means the device never logged, a
  missing value means it is unreadable (``is None`` tests, never truthiness).
* FortiGate HA member state, FortiGate licence or contract expiry and FortiAnalyzer
  disk or quota usage are NOT confirmed to be exposed by any tool here, and no field name
  for them is known from the code, so those checks answer ``unknown`` until the probe in
  ``docs/probes/2026-12-posture-health-fields-PLAN.md`` has been run.
* Not confirmed on a real appliance: the ``logstats`` reply shape (``data.devs[]`` with
  ``devname`` and ``last_log_time``), the ``/sys/ha/status`` keys (``mode``, ``peer``) and the
  ``/ioc/license/state`` keys (``licensed``, ``expiry`` as epoch seconds). Each is read
  defensively: an unreadable reply is ``unknown``.
* Every derived field (counts, partial, warnings, summary) is computed in one place
  (``_derive``) after the result is trimmed to ``FAZ_MAX_RESULT_BYTES``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from fortianalyzer_mcp.result_cap import skill_cap
from fortianalyzer_mcp.skills.compare import Budget, Fetch
from fortianalyzer_mcp.skills.handlers import SkillParamError, _call
from fortianalyzer_mcp.skills.models import (
    FeatureGap,
    LogHealthParams,
    LogHealthResult,
    LogReceipt,
    PostureCheck,
    PostureHealthParams,
    PostureHealthResult,
)
from fortianalyzer_mcp.utils.comparison_windows import build_comparison_windows
from fortianalyzer_mcp.utils.fos_version import (
    Version,
    device_version,
    format_version,
    parse_fos_version,
)
from fortianalyzer_mcp.utils.log_clock import _coerce_anchor_dt
from fortianalyzer_mcp.utils.log_coverage import (
    MAX_QUERY_BUDGET,
    CoverageReport,
    _utc,
    log_coverage,
)
from fortianalyzer_mcp.utils.responses import redact
from fortianalyzer_mcp.utils.time_range import parse_time_range

#: The result may use this fraction of FAZ_MAX_RESULT_BYTES before evidence is trimmed.
CAP_HEADROOM = 0.8
#: Worst first; used for ``overall``.
SEVERITY = {"fail": 3, "warn": 2, "unknown": 1, "pass": 0}
#: dvmdb fields requested. ``ha_mode`` is named in ``search_devices`` as reachable but not
#: enumerated; whether the appliance returns it is a probe item.
DEVICE_FIELDS = ["name", "sn", "os_ver", "mr", "patch", "conn_status", "ha_mode"]
CONN = {0: "unknown", 1: "up", 2: "down"}  # fields.py _CONN_STATUS_CODES
FG_FIELDS_NOTE = (
    "not confirmed to be exposed by any existing tool and no field name is known; run the "
    "probe in docs/probes/2026-12-posture-health-fields-PLAN.md"
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
        return int(value.strip())
    return None


def _check(
    id_: str,
    title: str,
    status: str,
    reason: str | None,
    threshold: dict[str, Any],
    query: str,
    exactness: str,
    examined: int | None,
    evidence: list[dict[str, Any]] | None = None,
    *,
    enabled: bool = True,
) -> PostureCheck:
    rows = evidence or []
    return PostureCheck(
        id=id_,
        title=title,
        status=status,  # type: ignore[arg-type]
        reason=reason,
        threshold=threshold,
        query=query,
        exactness=exactness,  # type: ignore[arg-type]
        examined=examined,
        evidence=rows,
        evidence_total=len(rows),
        enabled=enabled,
    )


def _unavailable(
    id_: str, title: str, reason: str, threshold: dict[str, Any], query: str
) -> PostureCheck:
    return _check(id_, title, "unknown", reason, threshold, query, "unavailable", None)


def _ident(d: dict[str, Any]) -> dict[str, Any]:
    return {"devname": d.get("name"), "sn": d.get("sn")}


def _worst(statuses: Sequence[str]) -> str:
    return max(statuses, key=SEVERITY.__getitem__)


# --------------------------------------------------------------------- #
# device checks (dvmdb)                                                  #
# --------------------------------------------------------------------- #

Q_DEVICES = "dvmdb device list, fields " + ", ".join(DEVICE_FIELDS)


def check_connectivity(devices: list[dict[str, Any]] | None, err: str | None) -> PostureCheck:
    th: dict[str, Any]
    cid, title, th = "device_connectivity", "Device connectivity (conn_status)", {}
    if devices is None:
        return _unavailable(cid, title, f"device list unavailable: {err}", th, Q_DEVICES)
    if not devices:
        return _unavailable(cid, title, "no devices in scope", th, Q_DEVICES)
    rows, up, down = [], 0, 0
    for d in devices:
        state = CONN.get(_int(d.get("conn_status")), "unknown")  # type: ignore[arg-type]
        up += state == "up"
        down += state == "down"
        if state != "up":
            rows.append({**_ident(d), "conn_status": state})
    unknown = len(rows) - down
    if down:
        status, reason = "fail", f"{down} device(s) report conn_status down"
    elif up == 0:
        status = "unknown"
        reason = (
            "no device reports conn_status up: FortiAnalyzer commonly stores 0 (unknown) for "
            "log-only devices, so the status carries no information here"
        )
    elif unknown:
        status, reason = "warn", f"{unknown} device(s) report conn_status unknown"
    else:
        status, reason = "pass", None
    return _check(cid, title, status, reason, th, Q_DEVICES, "exact", len(devices), rows)


def check_firmware_floor(
    devices: list[dict[str, Any]] | None, err: str | None, min_fos: str
) -> PostureCheck:
    cid, title = "firmware_floor", "Firmware at or above the configured minimum"
    th = {"FAZ_POSTURE_MIN_FOS": min_fos or None}
    if not min_fos:
        return _check(
            cid, title, "unknown", "FAZ_POSTURE_MIN_FOS is not set: the check is off", th,
            Q_DEVICES, "unavailable", None, enabled=False,
        )  # fmt: skip
    floor = parse_fos_version(min_fos)
    if floor is None:
        return _unavailable(
            cid, title, "FAZ_POSTURE_MIN_FOS is not a FortiOS version", th, Q_DEVICES
        )
    if devices is None:
        return _unavailable(cid, title, f"device list unavailable: {err}", th, Q_DEVICES)
    if not devices:
        return _unavailable(cid, title, "no devices in scope", th, Q_DEVICES)
    rows, below, unreadable = [], 0, 0
    for d in devices:
        v = device_version(d)
        if v is None:
            unreadable += 1
            rows.append({**_ident(d), "kind": "version_unreadable", "minimum": min_fos})
        elif v < floor:
            below += 1
            rows.append(
                {
                    **_ident(d),
                    "kind": "below_minimum",
                    "version": format_version(v),
                    "minimum": min_fos,
                }
            )
    if below:
        status, reason = "fail", f"{below} device(s) below {min_fos}"
        if unreadable:
            reason += f"; {unreadable} with no readable version"
    elif unreadable:
        status = "unknown"
        reason = f"{unreadable} device(s) have no readable version (os_ver 0 or missing)"
    else:
        status, reason = "pass", None
    return _check(cid, title, status, reason, th, Q_DEVICES, "exact", len(devices), rows)


def check_version_spread(
    devices: list[dict[str, Any]] | None, err: str | None, max_spread: int
) -> PostureCheck:
    cid, title = "version_spread", "FortiOS release spread across the fleet"
    th = {"FAZ_POSTURE_MAX_VERSION_SPREAD": max_spread}
    if devices is None:
        return _unavailable(cid, title, f"device list unavailable: {err}", th, Q_DEVICES)
    trains: dict[str, int] = {}
    unreadable = 0
    for d in devices:
        v: Version | None = device_version(d)
        if v is None:
            unreadable += 1
        else:
            key = f"{v[0]}.{v[1]}"
            trains[key] = trains.get(key, 0) + 1
    if not trains:
        return _unavailable(cid, title, "no device has a readable version", th, Q_DEVICES)
    rows = [{"release": k, "devices": n} for k, n in sorted(trains.items())]
    if len(trains) > max_spread:
        status = "warn"
        reason = f"{len(trains)} releases in use, more than {max_spread}"
    elif unreadable:
        status = "unknown"
        reason = f"{unreadable} device(s) have no readable version, so the spread is a lower bound"
    else:
        status, reason, rows = "pass", None, []
    return _check(cid, title, status, reason, th, Q_DEVICES, "exact", len(devices), rows)


def check_fortigate_ha(devices: list[dict[str, Any]] | None, err: str | None) -> PostureCheck:
    cid, title = "fortigate_ha_members", "FortiGate HA member state"
    if devices is None:
        return _unavailable(cid, title, f"device list unavailable: {err}", {}, Q_DEVICES)
    seen: dict[str, int] = {}
    for d in devices:
        if d.get("ha_mode") is not None:
            seen[str(d["ha_mode"])] = seen.get(str(d["ha_mode"]), 0) + 1
    if not seen:
        reason = (
            "dvmdb returned no ha_mode on any device in scope; member state is " + FG_FIELDS_NOTE
        )
        rows: list[dict[str, Any]] = []
    else:
        reason = (
            "ha_mode is present but what its values say about member health is not confirmed; "
            "see the probe plan"
        )
        rows = [{"ha_mode": k, "devices": n} for k, n in sorted(seen.items())]
    return _check(cid, title, "unknown", reason, {}, Q_DEVICES, "unavailable", len(devices), rows)


def check_fortigate_license() -> PostureCheck:
    return _unavailable(
        "fortigate_license",
        "FortiGate licence and contract expiry",
        "licence and contract expiry for FortiGates is " + FG_FIELDS_NOTE,
        {},
        "none: no dvmdb field is known to carry it",
    )


# --------------------------------------------------------------------- #
# log checks (logstats, count_only buckets)                              #
# --------------------------------------------------------------------- #

Q_LOGSTATS = "logview logstats"


def _logstats_devs(stats: Any) -> list[Any] | None:
    data = stats.get("data") if isinstance(stats, dict) else None
    devs = data.get("devs") if isinstance(data, dict) else data
    return devs if isinstance(devs, list) else None


def _receipt_time(raw: Any) -> int | str | FeatureGap:
    if isinstance(raw, str):
        raw = raw.strip()
    if (type(raw) is int and raw == 0) or raw == "0":
        return 0
    stamp = _coerce_anchor_dt(raw, None)
    if stamp is None:
        return FeatureGap(reason="Missing or unreadable last_log_time")
    if isinstance(raw, str) and not raw.isdigit():
        return stamp.isoformat(sep=" ")
    return int(raw)


async def run_log_health(params: LogHealthParams) -> LogHealthResult:
    """Use posture's logstats shape without assuming receipt times by log type."""
    from fortianalyzer_mcp.tools.log_tools import get_log_stats
    from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

    try:
        adom = validate_adom(params.adom or get_default_adom())
    except ValueError as exc:
        raise SkillParamError(str(exc)) from exc
    response, _ = await _call(get_log_stats, adom=adom)
    devices = _logstats_devs(response.get("stats")) if isinstance(response, dict) else None
    rows = []
    partial = False
    for device in devices or []:
        if not isinstance(device, dict):
            partial = True
            continue
        name, serial = device.get("devname"), device.get("devid")
        name = name.strip() if isinstance(name, str) else None
        serial = serial.strip() if isinstance(serial, str) else None
        if not name and not serial:
            partial = True
            continue
        if (
            params.device
            and params.device != serial
            and params.device.casefold() != (name or "").casefold()
        ):
            continue
        rows.append(
            LogReceipt(
                devname=name,
                devid=serial,
                last_log_time=_receipt_time(device.get("last_log_time")),
            )
        )
    return LogHealthResult(
        adom=adom,
        receipts=rows
        or FeatureGap(
            reason="Logstats unavailable or unreadable"
            if devices is None
            else "No matching device in logstats"
        ),
        by_logtype=FeatureGap(reason="Logstats receipt times by log type are unverified"),
        partial=partial or not rows or any(isinstance(r.last_log_time, FeatureGap) for r in rows),
    )


def check_log_freshness(
    names: list[str],
    stats: dict[str, Any] | None,
    err: str | None,
    tz: Any,
    now: datetime,
    warn_h: int,
    fail_h: int,
) -> PostureCheck:
    cid, title = "log_freshness", "Newest log received per device"
    th = {"FAZ_POSTURE_LOG_WARN_HOURS": warn_h, "FAZ_POSTURE_LOG_FAIL_HOURS": fail_h}
    if stats is None:
        return _unavailable(cid, title, f"logstats unavailable: {err}", th, Q_LOGSTATS)
    devs = _logstats_devs(stats.get("stats"))
    if devs is None:
        return _unavailable(
            cid, title, "logstats reply has no readable device list", th, Q_LOGSTATS
        )
    if not names:
        return _unavailable(cid, title, "no devices in scope", th, Q_LOGSTATS)
    raw_by_name = {
        str(d["devname"]): d.get("last_log_time")
        for d in devs
        if isinstance(d, dict) and d.get("devname")
    }
    rows: list[dict[str, Any]] = []
    for name in sorted(names):
        row: dict[str, Any] = {"devname": name}
        if name not in raw_by_name:
            rows.append({**row, "kind": "not_in_logstats", "status": "warn"})
            continue
        raw = raw_by_name[name]
        if _int(raw) == 0:  # a measured zero: the appliance says it never logged
            rows.append({**row, "kind": "never_logged", "status": "fail"})
            continue
        naive = _coerce_anchor_dt(raw, tz)
        if naive is None:
            rows.append({**row, "kind": "last_log_time_unreadable", "status": "unknown"})
            continue
        newest = _utc(naive, tz)
        age_h = (now - newest).total_seconds() / 3600
        if age_h > fail_h:
            state = "fail"
        elif age_h > warn_h:
            state = "warn"
        else:
            continue
        rows.append(
            {
                **row,
                "kind": "stale",
                "status": state,
                "last_log": newest.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "age_hours": round(age_h, 2),
            }
        )
    status = _worst([r["status"] for r in rows] + ["pass"])
    counts = {s: sum(r["status"] == s for r in rows) for s in ("fail", "warn", "unknown")}
    reason = None
    if rows:
        reason = ", ".join(f"{n} {s}" for s, n in counts.items() if n) + " device(s)"
    return _check(
        cid, title, status, reason, th, Q_LOGSTATS, "appliance_reported", len(names), rows
    )


def check_log_gaps(
    report: CoverageReport | None,
    reason: str | None,
    logtypes: list[str],
    not_measured: int,
    bucket_hours: float | None = None,
) -> PostureCheck:
    cid, title = "log_gaps", "Logs received in the window, per device and log type"
    th = {"logtypes": logtypes, "bucket_hours": bucket_hours}
    q = "count_only log search per bucket (logstats short-circuits buckets after the newest log)"
    if report is None:
        return _unavailable(cid, title, reason or "not measured", th, q)
    by_pair: dict[tuple[str, str], list[Any]] = {}
    for b in report.buckets:
        by_pair.setdefault((b.device, b.logtype), []).append(b)
    rows: list[dict[str, Any]] = []
    worst = "pass"
    for (dev, ltype), buckets in sorted(by_pair.items()):
        measured = [b for b in buckets if b.count is not None]
        live = [b for b in measured if b.count > 0]
        last = max((b.end for b in live), default=None)
        base = {"devname": dev, "logtype": ltype, "last_log_bucket_end": last}
        if not measured:
            state, kind = "unknown", "not_measured"
        elif not live and len(measured) == len(buckets):
            state, kind = "fail", "no_logs_in_window"
        elif not live:
            state, kind = "warn", "no_logs_in_measured_buckets"
        elif any(b.count == 0 for b in measured):
            state, kind = "warn", "gap"
        else:
            continue
        worst = _worst([worst, state])
        gaps = [g for g in report.gaps if (g.device, g.logtype) == (dev, ltype)]
        rows.append(
            {
                **base,
                "kind": kind,
                "status": state,
                "gaps": [
                    {"start": g.start, "end": g.end, "hours": round(g.seconds / 3600, 2)}
                    for g in gaps
                ],
                "buckets_unmeasured": len(buckets) - len(measured),
            }
        )
    th["bucket_hours"] = report.bucket_hours
    why = None
    if rows:
        why = f"{len(rows)} device/log-type pair(s) with a gap or no logs"
    if not_measured and worst == "pass":
        worst, why = "unknown", f"{not_measured} device(s) not measured: query budget"
    elif report.partial and worst == "pass":
        worst, why = "unknown", "some buckets were not measured"
    return _check(cid, title, worst, why, th, q, "bucket_resolution", len(by_pair), rows)


# --------------------------------------------------------------------- #
# FortiAnalyzer's own health                                             #
# --------------------------------------------------------------------- #


def check_faz_ha(res: dict[str, Any] | None, err: str | None) -> PostureCheck:
    cid, title, q = "faz_ha", "FortiAnalyzer HA", "GET /sys/ha/status"
    if res is None:
        return _unavailable(cid, title, f"HA status unavailable: {err}", {}, q)
    data = res.get("data")
    mode = data.get("mode") if isinstance(data, dict) else None
    if not isinstance(data, dict) or not isinstance(mode, str) or not mode.strip():
        return _unavailable(cid, title, "HA status has no readable mode", {}, q)
    flat = mode.lower().replace(" ", "").replace("-", "").replace("_", "")
    if flat == "standalone":
        return _check(cid, title, "pass", "standalone: HA is not configured", {}, q, "exact", 1)
    peers = data.get("peer")
    rows = [{"mode": mode, "peers": len(peers) if isinstance(peers, list) else None}]
    return _check(
        cid, title, "unknown",
        "HA is configured but the peer state fields are not confirmed; see the probe plan",
        {}, q, "exact", 1, rows,
    )  # fmt: skip


def check_ioc_license(
    res: dict[str, Any] | None, err: str | None, now: datetime, warn_days: int
) -> PostureCheck:
    cid, title, q = "faz_ioc_license", "FortiAnalyzer IOC licence", "GET /ioc/license/state"
    th = {"FAZ_POSTURE_LICENSE_WARN_DAYS": warn_days}
    if res is None:
        return _unavailable(cid, title, f"IOC licence state unavailable: {err}", th, q)
    data = res.get("data")
    licensed = data.get("licensed") if isinstance(data, dict) else None
    if not isinstance(data, dict) or not isinstance(licensed, bool):
        return _unavailable(cid, title, "licence state has no readable licensed flag", th, q)
    expiry = _int(data.get("expiry"))
    days = None
    if expiry is not None and expiry > 0:
        try:
            days = (datetime.fromtimestamp(expiry, UTC) - now).total_seconds() / 86400
        except (OverflowError, OSError, ValueError):
            days = None
    row = [{"licensed": licensed, "expires_in_days": None if days is None else round(days, 1)}]
    if days is not None and days <= 0:
        return _check(cid, title, "fail", "the IOC licence has expired", th, q, "exact", 1, row)
    if not licensed:
        return _check(cid, title, "warn", "IOC is not licensed", th, q, "exact", 1, row)
    if days is None:
        reason = "licensed, but no readable expiry to test against the warning threshold"
        return _check(cid, title, "unknown", reason, th, q, "exact", 1, row)
    if days <= warn_days:
        reason = f"licence expires in {days:.0f} day(s)"
        return _check(cid, title, "warn", reason, th, q, "exact", 1, row)
    return _check(cid, title, "pass", None, th, q, "exact", 1)


def check_faz_disk() -> PostureCheck:
    return _unavailable(
        "faz_disk_quota",
        "FortiAnalyzer disk and log quota",
        "no existing tool is confirmed to expose disk or quota usage (get_system_status and "
        "get_log_stats shapes carry no known field for it); run the probe plan",
        {},
        "none",
    )


# --------------------------------------------------------------------- #
# result assembly                                                        #
# --------------------------------------------------------------------- #


def _summary(r: PostureHealthResult) -> list[str]:
    lines = [
        f"overall {r.overall} (measured checks: {r.overall_known}): "
        + ", ".join(f"{r.counts[s]} {s}" for s in ("fail", "warn", "unknown", "pass"))
        + "."
    ]
    for c in r.checks:
        if c.status in ("fail", "warn"):
            lines.append(f"{c.id}: {c.status} ({c.evidence_total} finding(s)).")
    unknown = [c.id for c in r.checks if c.status == "unknown"]
    if unknown:
        lines.append(f"unknown, not measured: {', '.join(unknown)}; see each check's reason.")
    trimmed = [c.id for c in r.checks if c.evidence_trimmed]
    if trimmed:
        lines.append(
            f"evidence_trimmed_for_result_cap: {', '.join(trimmed)} list only some rows; "
            "narrow `devices` for the rest."
        )
    lines.append(f"queries {r.queries_used}/{r.queries_max}" + (", partial." if r.partial else "."))
    return lines


def _derive(result: PostureHealthResult, base_partial: bool, base_warnings: list[str]) -> None:
    """Everything that depends on the evidence rows that remain, in one place."""
    gone = 0
    for c in result.checks:
        c.evidence_trimmed = c.evidence_total - len(c.evidence)
        gone += c.evidence_trimmed
    enabled = [c.status for c in result.checks if c.enabled]
    measured = [s for s in enabled if s != "unknown"]
    result.overall = _worst(enabled) if enabled else "unknown"  # type: ignore[assignment]
    result.overall_known = _worst(measured) if measured else "unknown"  # type: ignore[assignment]
    result.counts = {s: sum(c.status == s for c in result.checks) for s in SEVERITY}
    result.warnings = list(base_warnings)
    if gone:
        result.warnings.append(
            f"{gone} evidence row(s) were dropped to fit FAZ_MAX_RESULT_BYTES "
            "(see evidence_trimmed per check); narrow `devices` for the rest."
        )
    result.partial = base_partial or bool(gone)
    result.summary = _summary(result)


def _finalise(result: PostureHealthResult, cap: int) -> None:
    """Trim the largest evidence list until the result fits, deriving after each cut."""
    base_partial, base_warnings = result.partial, list(result.warnings)
    _derive(result, base_partial, base_warnings)
    if not cap:
        return
    limit = int(cap * CAP_HEADROOM)
    while len(result.model_dump_json()) > limit:
        big = max(result.checks, key=lambda c: len(c.evidence))
        if len(big.evidence) <= 1:
            break
        del big.evidence[-max(1, len(big.evidence) // 4) :]
        _derive(result, base_partial, base_warnings)


async def run_posture_health(params: PostureHealthParams) -> PostureHealthResult:
    """Run every posture check for one ADOM; see the module docstring."""
    from fortianalyzer_mcp.tools import dvm_tools, ioc_tools, log_tools, system_tools
    from fortianalyzer_mcp.utils.config import get_settings
    from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

    settings = get_settings()
    thresholds = {
        "FAZ_POSTURE_MIN_FOS": settings.FAZ_POSTURE_MIN_FOS or None,
        "FAZ_POSTURE_LOG_WARN_HOURS": settings.FAZ_POSTURE_LOG_WARN_HOURS,
        "FAZ_POSTURE_LOG_FAIL_HOURS": settings.FAZ_POSTURE_LOG_FAIL_HOURS,
        "FAZ_POSTURE_MAX_VERSION_SPREAD": settings.FAZ_POSTURE_MAX_VERSION_SPREAD,
        "FAZ_POSTURE_LICENSE_WARN_DAYS": settings.FAZ_POSTURE_LICENSE_WARN_DAYS,
    }
    client = log_tools._get_client()
    await client.ensure_connected()
    tz = await client.get_system_timezone()
    adom = validate_adom(params.adom or get_default_adom())

    # The window is resolved once; the explicit builder validates it (DST, order).
    try:
        span = parse_time_range(params.window or "24-hour", faz_tz=tz)
        text = f"{span['start']}|{span['end']}"
        win = build_comparison_windows("explicit", faz_tz=tz, before=text, after=text).by_role(
            "after"
        )
    except ValueError as exc:
        raise SkillParamError(f"window: {exc}") from exc

    now = _utcnow()
    budget = Budget(params.query_budget)
    fetch = Fetch(budget, params.timeout, log_tools.LOGSEARCH_CONCURRENCY_LIMIT)
    warnings: list[str] = []

    (dev_res, dev_err), (stats, stats_err), (ha, ha_err), (ioc, ioc_err) = await asyncio.gather(
        fetch(dvm_tools.search_devices, adom=adom, fields=DEVICE_FIELDS),
        fetch(log_tools.get_log_stats, adom=adom),
        fetch(system_tools.get_ha_status),
        fetch(ioc_tools.get_ioc_license_state),
    )
    devices: list[dict[str, Any]] | None = None
    if dev_res is not None:
        listed = dev_res.get("devices")
        devices = [d for d in listed if isinstance(d, dict)] if isinstance(listed, list) else None
        if devices is None:
            dev_err = "device list reply has no devices list"
    if devices is not None and params.devices:
        wanted = set(params.devices)
        known = {str(d.get(k)) for d in devices for k in ("name", "sn")}
        missing = sorted(wanted - known)
        if missing:
            raise SkillParamError(f"devices not found in ADOM {adom}: {', '.join(missing)}")
        devices = [d for d in devices if {str(d.get("name")), str(d.get("sn"))} & wanted]
    names = sorted({str(d["name"]) for d in devices or [] if d.get("name")})

    # --- log gaps: whatever budget is left, one logstats lookup included ---------------
    report: CoverageReport | None = None
    gap_reason: str | None = None
    not_measured = 0
    cover_budget = min(MAX_QUERY_BUDGET, budget.max - budget.used - 1)
    per_type = max(1, len(params.logtypes))
    if devices is None:
        gap_reason = f"device list unavailable: {dev_err}"
    elif not names:
        gap_reason = "no devices in scope"
    elif cover_budget < per_type:
        gap_reason = "budget_exhausted: raise query_budget or lower logtypes"
    else:
        take = min(len(names), cover_budget // per_type)
        not_measured = len(names) - take
        if not_measured:
            warnings.append(
                f"log gaps measured for {take} of {len(names)} device(s) within the query "
                "budget; raise query_budget or narrow `devices` for the rest."
            )
        try:
            report = await log_coverage(
                adom,
                {"start": win.start, "end": win.end},
                names[:take],
                client=client,
                logtypes=tuple(params.logtypes),
                bucket_hours=params.coverage_bucket_hours or 4,
                query_budget=cover_budget,
                faz_tz=tz,
                timeout=params.timeout,
            )
            budget.used += report.query_budget_used + 1
            warnings.extend(
                f"gap check: {n}" for n in report.notes if n.startswith("Bucket coarsened")
            )
        except Exception as exc:  # noqa: BLE001 - an unmeasured check is reported, not raised
            gap_reason = redact(f"{type(exc).__name__}: {exc}")
            budget.used += 1

    checks = [
        check_connectivity(devices, dev_err),
        check_log_freshness(
            names,
            stats,
            stats_err,
            tz,
            now,
            settings.FAZ_POSTURE_LOG_WARN_HOURS,
            settings.FAZ_POSTURE_LOG_FAIL_HOURS,
        ),  # fmt: skip
        check_log_gaps(
            report, gap_reason, list(params.logtypes), not_measured, params.coverage_bucket_hours
        ),
        check_firmware_floor(devices, dev_err, settings.FAZ_POSTURE_MIN_FOS),
        check_version_spread(devices, dev_err, settings.FAZ_POSTURE_MAX_VERSION_SPREAD),
        check_faz_ha(ha, ha_err),
        check_ioc_license(ioc, ioc_err, now, settings.FAZ_POSTURE_LICENSE_WARN_DAYS),
        check_faz_disk(),
        check_fortigate_ha(devices, dev_err),
        check_fortigate_license(),
    ]
    partial = bool(not_measured) or (report is not None and report.partial)
    result = PostureHealthResult(
        adom=adom,
        window={
            "start": win.start,
            "end": win.end,
            "elapsed_hours": round(win.elapsed_hours, 2),
            "timezone": str(tz) if tz else "unknown",
            "tz_known": tz is not None,
            "applies_to": "log_gaps only; the other checks read current state",
        },
        # The names are not echoed: with masking on, a caller's token would come back as
        # its plaintext. The counts say the scope was applied.
        scope={
            "devices_requested": len(params.devices) if params.devices else None,
            "devices_examined": len(names),
            "logtypes": list(params.logtypes),
            "adom_fan_out": False,
        },
        thresholds=thresholds,
        overall="unknown",
        overall_known="unknown",
        counts={},
        checks=checks,
        summary=[],
        queries_used=budget.used,
        queries_max=budget.max,
        partial=partial,
        warnings=warnings,
    )
    _finalise(result, skill_cap(settings.FAZ_MAX_RESULT_BYTES))
    return result
