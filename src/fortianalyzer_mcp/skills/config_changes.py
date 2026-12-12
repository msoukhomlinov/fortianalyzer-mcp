"""Bounded, read-only configuration change candidates from FortiGate system events."""

import re
from datetime import datetime
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict

from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.utils.log_clock import resolve_time_window
from fortianalyzer_mcp.utils.time_range import _TIMESTAMP_FMT
from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

_FIELDS = (
    "subtype", "devname", "vd", "user", "ui", "cfgpath", "cfgobj", "action",
    "logid", "sessionid", "eventtime", "itime_t", "itime",
)  # fmt: skip
_MAX_EVENTS = 1000
_MAX_CHANGES = 100


class ConfigChangesParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    adom: str | None = None
    device: str | None = None
    time_range: str = "7-day"


class ConfigChange(BaseModel):
    """Pass the row as windows.change_ref in the same ADOM and FAZ time zone."""

    model_config = ConfigDict(extra="forbid")
    adom: str
    change_time: str
    timestamp: float
    timezone: str
    time_basis: Literal["eventtime", "itime_t", "itime"]
    devname: str | None
    vd: str | None
    user: str | None
    method: str | None
    cfgpath: str
    cfgobj: str | None
    action: str | None
    logid: str | None
    session_group: int | None = None


class ConfigChangesResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    adom: str
    time_range: str
    status: Literal["observed", "unknown"]
    partial: bool
    events_read: int
    changes: list[ConfigChange]
    warnings: list[str]


def _value(row: dict[str, Any], key: str) -> str | None:
    raw = row.get(key)
    text = str(raw).strip() if type(raw) in (int, str) else ""
    if (
        text.lower() in ("", "n/a", "none", "null", "-")
        or len(text) > 160
        or not text.isprintable()
    ):
        return None
    return text


def _change(row: dict[str, Any], adom: str, zone: ZoneInfo) -> ConfigChange | None:
    from fortianalyzer_mcp.skills.vpn_health import row_epoch

    path = _value(row, "cfgpath")
    if not path or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", path):
        return None
    for key in ("eventtime", "itime_t", "itime"):
        epoch, _ = row_epoch({key: row.get(key)}, zone)
        if epoch is not None:
            break
    else:
        return None
    # The UI field can include an administrator's address. Only return the access method.
    method = (_value(row, "ui") or "").partition("(")[0].strip().lower()
    return ConfigChange(
        adom=adom,
        change_time=datetime.fromtimestamp(epoch, zone).strftime(_TIMESTAMP_FMT),
        timestamp=epoch,
        timezone=str(zone),
        time_basis=key,
        devname=_value(row, "devname"),
        vd=_value(row, "vd"),
        user=_value(row, "user"),
        method=method
        if method
        in {"gui", "cli", "https", "http", "ssh", "console", "fortimanager", "fgfm", "api"}
        else None,
        cfgpath=path,
        cfgobj=_value(row, "cfgobj"),
        action=_value(row, "action"),
        logid=_value(row, "logid"),
    )


async def run_config_changes(params: ConfigChangesParams) -> ConfigChangesResult:
    from fortianalyzer_mcp.skills.handlers import SkillParamError, _call
    from fortianalyzer_mcp.skills.posture_security import _field_names
    from fortianalyzer_mcp.tools import log_tools

    try:
        adom = validate_adom(params.adom or get_default_adom())
        window = await resolve_time_window(
            log_tools._get_client(), adom, params.time_range, params.device
        )
    except ValueError as exc:
        raise SkillParamError("Invalid configuration audit ADOM or time range") from exc
    fixed = f"{window.time_range['start']}|{window.time_range['end']}"
    result = ConfigChangesResult(
        adom=adom,
        time_range=fixed,
        status="unknown",
        partial=True,
        events_read=0,
        changes=[],
        warnings=[
            "System events with a configuration path are candidates. Logging may be disabled or summarized."
        ],
    )
    if window.warning:
        result.warnings.append(window.warning)
    try:
        zone = ZoneInfo(window.timezone)
    except (ZoneInfoNotFoundError, ValueError):
        result.warnings.append("FAZ time zone unavailable. Cannot resolve comparison markers.")
        return result

    fields, _ = await _call(log_tools.get_log_fields, adom=adom, logtype="event")
    known = _field_names((fields or {}).get("fields"))
    missing = sorted(set(_FIELDS) - known)
    if missing:
        result.warnings.append("Unverified event fields on this appliance: " + ", ".join(missing))
    page, _ = await _call(
        log_tools.query_logs,
        adom=adom,
        device=params.device,
        time_range=fixed,
        logtype="event",
        filters=[FilterCondition(field="subtype", value="system")],
        fields=list(_FIELDS),
        limit=_MAX_EVENTS,
    )
    if not page:
        result.warnings.append("System event read unavailable.")
        return result
    rows = page.get("logs") or []
    result.events_read = len(rows)
    result.partial = not {"subtype", "cfgpath"} <= known
    if (
        page.get("has_more")
        or page.get("total_is_known") is not True
        or page.get("total_is_lower_bound")
        or type(page.get("total")) is not int
        or page["total"] != len(rows)
    ):
        result.partial = True
        result.warnings.append(
            "Incomplete or unverified system event count. Narrow the time range."
        )
    candidates = []
    for row in rows:
        if row.get("subtype") != "system" or not row.get("cfgpath"):
            continue
        change = _change(row, adom, zone)
        if change:
            candidates.append((change, _value(row, "sessionid")))
        else:
            result.partial = True
            result.warnings.append("A configuration path or time could not be read.")
    candidates.sort(key=lambda pair: pair[0].timestamp)
    if len(candidates) > _MAX_CHANGES:
        result.partial = True
        result.warnings.append(
            "Showing the newest 100 configuration events. Narrow the time range."
        )
    groups: dict[tuple[str, str, str, str], int] = {}
    for change, session in candidates[-_MAX_CHANGES:]:
        if session and session != "0" and change.devname and change.vd and change.user:
            group = (change.devname, change.vd, change.user, session)
            change.session_group = groups.setdefault(group, len(groups) + 1)
        result.changes.append(change)
    if result.changes:
        result.status = "observed"
    else:
        result.partial = True
        result.warnings.append("No identifiable configuration events. Change activity is unknown.")
    result.warnings = list(dict.fromkeys(result.warnings))
    return result
