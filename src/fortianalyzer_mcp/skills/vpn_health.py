"""``vpn_health``: which IPsec tunnels flap or are down, which dial-up users fail? Read-only.

VPN event logs (``logtype=event``, ``subtype==vpn``) are read as bounded pages of rows and
reduced here; three exact ``count_only`` totals per window sit beside them. Nothing is
written anywhere and no enrichment provider is called: tunnel names and peer addresses are
internal identifiers and never leave this module.

Definitions (echoed in the result under ``definitions``):

* State events: ``action==tunnel-up`` and ``action==tunnel-down``. Events are ordered by
  their timestamp (``itime_t``, ``itime``, then ``eventtime``; a naive time is read in the
  FortiAnalyzer zone), never by the order the appliance returned them. A repeat of the same
  state with no opposite event between is a duplicate and counts once.
* ``transitions``: state events left after that de-duplication. ``flap_count``: how many of
  them are ``down``. A tunnel is ``flapping`` when ``transitions >= FAZ_VPN_FLAP_TRANSITIONS``.
* Longest down: a down period runs from a ``tunnel-down`` to the next ``tunnel-up``. A down
  with no later up runs to the window end and is marked ``longest_down_open``. When the first
  event of the window is an up, the time before it is NOT counted (the tunnel may have been
  up): ``down_minutes`` and ``longest_down_minutes`` are then lower bounds, and a note says so.
  A tunnel with no state event has ``None`` for both, not 0.
* Type: ``ssl`` (``tunneltype`` starts ``ssl`` or the action starts ``ssl-``); ``advpn-shortcut``
  (name matches ``FAZ_VPN_ADVPN_TUNNEL_PATTERNS``: no log field marks a shortcut); ``ipsec-dialup``
  (name matches ``FAZ_VPN_DIALUP_TUNNEL_PATTERNS`` or the event carries a user);
  ``ipsec-site-to-site`` (IPsec with neither, an INFERENCE named in ``type_basis``); otherwise
  ``unknown`` with the reason. A row never carries a guessed type.
* Status per tunnel: ``unknown`` when the device is ``coverage_limited`` or coverage was not
  measured (a log gap is never read as a quiet or stable tunnel, and no flap finding is made
  for such a device); ``down`` when the last state is down; ``degraded`` when flapping, a
  longest down of ``FAZ_VPN_LONG_DOWN_MINUTES`` or more, or ``FAZ_VPN_FAILURE_COUNT`` or more
  problem events (negotiation failures, DPD, rekey failures); ``healthy`` only from an exact,
  covered read whose last state is up; everything else ``unknown``. A bounded sample reports
  counts as lower bounds and never ``down`` or ``healthy`` from state.
* Rollup: worst of the IPsec rows (down, degraded, unknown, healthy); unknown is never healthy.

Not confirmed on a real appliance: every field name, ``action`` and ``status`` value and the
phase, DPD and rekey wording below; see ``docs/probes/2026-12-vpn-event-fields-PLAN.md``. Only
fields the vocabulary layer knows (``subtype``, ``action``) are used in filters; a field
verified through ``get_log_fields`` is the only other kind, else the total is ``unmeasured_filter``.
All derived output is computed in ``_derive`` after the result is trimmed to the size cap.
"""

from __future__ import annotations

import asyncio
import fnmatch
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.result_cap import skill_cap
from fortianalyzer_mcp.skills.compare import Budget, Fetch, _windows, count_significance
from fortianalyzer_mcp.skills.handlers import SkillParamError
from fortianalyzer_mcp.skills.models import (
    CompareSignificance,
    VpnCompare,
    VpnDialupRow,
    VpnHealthParams,
    VpnHealthResult,
    VpnReasonCount,
    VpnSslRow,
    VpnTunnelRow,
    VpnUserCount,
)
from fortianalyzer_mcp.skills.posture_security import CAP_HEADROOM, _field_names, _why
from fortianalyzer_mcp.skills.posture_security import _window as _resolve_window
from fortianalyzer_mcp.utils.comparison_windows import Window
from fortianalyzer_mcp.utils.ipcanon import safe_text
from fortianalyzer_mcp.utils.log_clock import _instant
from fortianalyzer_mcp.utils.log_coverage import MAX_QUERY_BUDGET, CoverageReport, log_coverage
from fortianalyzer_mcp.utils.rate_tests import ALPHA, POISSON_METHOD
from fortianalyzer_mcp.utils.responses import redact

SEVERITY = {"down": 3, "degraded": 2, "unknown": 1, "healthy": 0}
ROLLUP_RULE = (
    "overall is the worst status over every IPsec row (site-to-site, ADVPN shortcut, dial-up), "
    "ordered down, degraded, unknown, healthy; unknown is never healthy; SSL-VPN rows are "
    "legacy usage information and do not count; overall_known leaves unknown out"
)
DEFINITIONS = {
    "transitions": "tunnel-up and tunnel-down events after dropping a repeat of the same state",
    "flap_count": "the tunnel-down events among the transitions",
    "flapping": "transitions >= FAZ_VPN_FLAP_TRANSITIONS; not assessed (null) on a device with "
    "a log gap or unmeasured coverage",
    "longest_down": "tunnel-down to the next tunnel-up, or to the window end (longest_down_open); "
    "time before the first event is not counted, so it is a lower bound when the window "
    "starts with an up",
    "failure_rate": "failure events / (tunnel-up events + failure events), log events not "
    "distinct attempts; judged only from FAZ_VPN_DIALUP_MIN_ATTEMPTS attempts",
    "coverage": "traffic-log coverage of the device in the window (log_coverage, 4 h buckets): "
    "coverage_limited when a bucket is empty",
    "ssl_in_use": "yes on any SSL tunnel-up event; no only from an exact, covered read with none",
}

#: Event vocabulary. Unconfirmed on a real appliance (see the probe plan).
UP_ACTIONS = ("tunnel-up",)
DOWN_ACTIONS = ("tunnel-down",)
FAIL_STATUS = ("failure", "failed", "negotiate_error", "error")
SSL_FAIL_ACTIONS = ("ssl-login-fail",)
NO_USER = ("", "n/a", "none", "null")
UNKNOWN_REASON = "unknown: reason field missing"
VPN_FIELDS = (
    "devname", "vpntunnel", "tunneltype", "action", "status", "reason", "msg", "user",
    "xauthuser", "remip", "itime", "itime_t", "eventtime",
)  # fmt: skip
#: Fields a row is read from; only these two are ever used as a server-side filter
#: without a ``get_log_fields`` check.
KNOWN_FILTER_FIELDS = ("subtype", "action")
PAGE = 1000
MAX_REASONS = 5
SECTIONS = ("tunnels", "advpn_shortcuts", "dialup", "ssl")
UNKNOWN_TUNNEL = "unknown"


def _utcnow() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------------------------- #
# events                                                                #
# --------------------------------------------------------------------- #


def _digits(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isascii() and v.strip().isdigit() and len(v.strip()) <= 19:
        return int(v.strip())
    return None


def row_epoch(row: dict[str, Any], tz: Any) -> tuple[float | None, bool]:
    """``(UTC epoch seconds, zone_assumed)`` of an event row, or ``(None, False)``.

    ``itime_t`` and an epoch ``itime`` are instants. A naive ``itime`` string is FAZ-local;
    with no zone known it is read as UTC (``zone_assumed``). ``eventtime`` is read by its
    digit count (10 s, 13 ms, 16 us, 19 ns).
    """
    for key in ("itime_t", "itime"):
        v = row.get(key)
        n = _digits(v)
        if n is not None:
            if 0 < n < 10**11:
                return float(n), False
            continue
        if isinstance(v, str):
            try:
                naive = datetime.strptime(v.strip(), "%Y-%m-%d %H:%M:%S")
                aware = _instant(naive, tz) if tz else naive.replace(tzinfo=UTC)
                return aware.timestamp(), tz is None
            except (ValueError, OverflowError):
                continue
    n = _digits(row.get("eventtime"))
    if n is not None and n > 0:
        for digits, div in ((10, 1), (13, 1e3), (16, 1e6), (19, 1e9)):
            if len(str(n)) == digits:
                return n / div, False
    return None, False


def _text(v: Any) -> str:
    return v.strip() if isinstance(v, str) else ""


@dataclass
class Ev:
    t: float
    dev: str
    tunnel: str | None
    vpn_type: str
    basis: str
    state: str | None  # up | down | None
    failure: bool
    phase: int | None
    dpd: bool
    rekey: bool
    reason: str
    user: str | None
    remip: str | None
    ssl_fail: bool = False
    action: str = ""
    status: str = ""
    ttype: str = ""
    country: str | None = None  # srccountry when the row carries one (unverified on VPN events)
    text: str = ""  # lower-cased msg, reason and action

    @property
    def problem(self) -> bool:
        return self.failure or self.dpd or self.rekey


def _matches(name: str, patterns: list[str]) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatchcase(low, p) for p in patterns)


def classify(row: dict[str, Any], t: float, settings: Any) -> Ev:
    """Reduce one event row to an ``Ev``. A missing field degrades to ``unknown``."""
    action, status = _text(row.get("action")).lower(), _text(row.get("status")).lower()
    ttype = _text(row.get("tunneltype")).lower()
    tunnel = _text(row.get("vpntunnel")) or None
    user = next(
        (u for u in (_text(row.get("xauthuser")), _text(row.get("user"))) if u.lower() not in NO_USER),
        None,
    )  # fmt: skip
    if ttype.startswith("ssl") or action.startswith("ssl-"):
        vpn_type, basis = "ssl", "tunneltype" if ttype.startswith("ssl") else "action prefix ssl-"
    elif tunnel and _matches(tunnel, settings.FAZ_VPN_ADVPN_TUNNEL_PATTERNS):
        vpn_type, basis = "advpn-shortcut", "FAZ_VPN_ADVPN_TUNNEL_PATTERNS"
    elif (
        ttype in ("", "ipsec")
        and tunnel
        and _matches(tunnel, settings.FAZ_VPN_DIALUP_TUNNEL_PATTERNS)
    ):
        vpn_type, basis = "ipsec-dialup", "FAZ_VPN_DIALUP_TUNNEL_PATTERNS"
    elif ttype == "ipsec" and user is not None:
        vpn_type, basis = "ipsec-dialup", "user field present"
    elif ttype == "ipsec":
        vpn_type = "ipsec-site-to-site"
        basis = "inferred: tunneltype ipsec, no user, no dial-up or ADVPN pattern"
    elif ttype == "":
        vpn_type, basis = "unknown", "tunneltype field missing"
    else:
        vpn_type, basis = "unknown", f"tunneltype {ttype[:40]!r} not recognised"
    if vpn_type in ("ipsec-site-to-site", "advpn-shortcut") and tunnel is None:
        vpn_type, basis = "unknown", "vpntunnel field missing"
    text = f"{_text(row.get('msg'))} {_text(row.get('reason'))} {action}".lower()
    failure = status in FAIL_STATUS or action in SSL_FAIL_ACTIONS
    phase = 1 if any(k in text for k in ("phase 1", "phase1", "phase-1")) else None
    if phase is None and any(k in text for k in ("phase 2", "phase2", "phase-2")):
        phase = 2
    return Ev(
        t=t,
        dev=_text(row.get("devname")) or "unknown",
        tunnel=tunnel,
        vpn_type=vpn_type,
        basis=basis,
        state="up" if action in UP_ACTIONS else "down" if action in DOWN_ACTIONS else None,
        failure=failure,
        phase=phase,
        dpd="dpd" in text,
        rekey="rekey" in text and (failure or "fail" in text),
        reason=_text(row.get("reason"))[:120] or UNKNOWN_REASON,
        user=user,
        remip=safe_text(row.get("remip")) if _text(row.get("remip")) else None,  # never echoed raw
        ssl_fail=action in SSL_FAIL_ACTIONS,
        action=action,
        status=status,
        ttype=ttype,
        country=_text(row.get("srccountry")) or None,
        text=text[:200],
    )


# --------------------------------------------------------------------- #
# state machine (pure)                                                  #
# --------------------------------------------------------------------- #


@dataclass
class StateStats:
    transitions: int = 0
    downs: int = 0
    duplicates: int = 0
    last_state: str = "unknown"
    last_t: float | None = None
    longest_down_s: float | None = None
    longest_open: bool = False
    total_down_s: float | None = None
    ambiguous: bool = False  # two states share one timestamp
    lead_in_unknown: bool = False  # the first event is an up


def state_stats(events: list[tuple[float, str]], ws: float, we: float) -> StateStats:
    """Transitions, flaps and down periods from ``(epoch, 'up'|'down')`` events in any order."""
    ev = sorted((e for e in events if ws <= e[0] <= we), key=lambda e: e[0])  # stable sort
    out: list[tuple[float, str]] = []
    dup = 0
    by_t: dict[float, set[str]] = {}
    for t, s in ev:
        by_t.setdefault(t, set()).add(s)
    for t, states in by_t.items():
        if len(states) > 1:
            out.append((t, "unknown"))
            continue
        s = next(iter(states))
        if out and out[-1][1] == s:
            dup += 1
        else:
            out.append((t, s))
    dup = len(ev) - sum(map(len, by_t.values())) + dup
    st = StateStats(
        transitions=sum(s != "unknown" for _, s in out),
        downs=sum(s == "down" for _, s in out),
        duplicates=dup,
    )
    if not out:
        return st
    st.longest_down_s = st.total_down_s = 0.0
    for i, (t, s) in enumerate(out):
        if s != "down":
            continue
        last = i + 1 == len(out)
        span = max(0.0, (we if last else out[i + 1][0]) - t)
        st.total_down_s += span
        if span > st.longest_down_s or (last and span == st.longest_down_s):
            st.longest_down_s = span
            st.longest_open = last
    st.last_t = ev[-1][0]  # the latest state event, a repeat of the state included
    st.ambiguous = any(len(v) > 1 for v in by_t.values())
    st.last_state = "unknown" if len(by_t[st.last_t]) > 1 else ev[-1][1]
    st.lead_in_unknown = out[0][1] == "up"
    return st


# --------------------------------------------------------------------- #
# per-window reading                                                    #
# --------------------------------------------------------------------- #


@dataclass
class WinData:
    win: Window
    ws: float
    we: float
    events: list[Ev] = field(default_factory=list)
    rows_read: int = 0
    complete: bool = False
    mismatches: list[str] = field(default_factory=list)
    error: str | None = None
    unordered: int = 0
    out_of_window: int = 0
    zone_assumed: bool = False
    totals: list[dict[str, Any]] = field(default_factory=list)
    pages: int = 0


def _utc_epoch(text: str, tz: Any) -> float:
    naive = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    return (_instant(naive, tz) if tz else naive.replace(tzinfo=UTC)).timestamp()


async def read_pages(
    fetch: Fetch, adom: str, device: str | None, win: Window, filters: list[FilterCondition],
    fields: list[str], cap: int, timeout: int,
) -> tuple[list[dict[str, Any]], int, str | None, bool]:  # fmt: skip
    """Event rows in pages: ``(rows, pages, error, more)``; ``more`` is True when the cap or
    an error stopped the read before the appliance ran out of rows."""
    from fortianalyzer_mcp.tools import log_tools

    rows: list[dict[str, Any]] = []
    offset = pages = 0
    error: str | None = None
    more = True
    while more and len(rows) < cap:
        res, err = await fetch(
            log_tools.query_logs,
            adom=adom, logtype="event", device=device, time_range=win.time_range,
            filters=filters, fields=fields, limit=min(PAGE, cap - len(rows)),
            offset=offset, timeout=timeout,
        )  # fmt: skip
        if res is None:
            error = _why(err)
            break
        page = res.get("logs") or []
        rows += page
        pages += 1
        more = bool(res.get("has_more"))
        offset += len(page)
        if more and not page:  # more rows promised, none delivered: not a complete read
            error = "empty page while the appliance reported more rows"
            break
    return rows, pages, error, more


async def read_window(
    fetch: Fetch, adom: str, device: str | None, win: Window, tz: Any, settings: Any,
    role: str, verified: set[str] | None, timeout: int,
) -> WinData:  # fmt: skip
    from fortianalyzer_mcp.tools import log_tools

    data = WinData(win, _utc_epoch(win.start, tz), _utc_epoch(win.end, tz))
    vpn = FilterCondition(field="subtype", op="eq", value="vpn")
    rows, data.pages, data.error, more = await read_pages(
        fetch,
        adom,
        device,
        win,
        [vpn],
        list(VPN_FIELDS),
        int(settings.FAZ_VPN_MAX_EVENT_ROWS),
        timeout,
    )
    data.complete = data.error is None and not more
    data.rows_read = len(rows)
    for r in rows:
        t, assumed = row_epoch(r, tz)
        data.zone_assumed = data.zone_assumed or assumed
        if t is None:
            data.unordered += 1
        elif not data.ws <= t <= data.we:
            data.out_of_window += 1
        else:
            data.events.append(classify(r, t, settings))

    async def total(name: str, conds: list[FilterCondition]) -> None:
        res, err = await fetch(
            log_tools.query_logs,
            adom=adom, logtype="event", device=device, time_range=win.time_range,
            filters=conds, count_only=True, timeout=timeout,
        )  # fmt: skip
        entry: dict[str, Any] = {"window": role, "name": name, "value": None}
        if res is None or res.get("total") is None:
            entry.update(exactness="unavailable", reason=_why(err) if res is None else "no_total")
        else:
            exact = bool(res.get("total_is_known"))
            entry.update(value=int(res["total"]), exactness="exact" if exact else "lower_bound")
        data.totals.append(entry)

    act = lambda *v: FilterCondition(field="action", op="in", value=list(v))  # noqa: E731
    jobs = [
        total("vpn_events", [vpn]),
        total("tunnel_down_events", [vpn, act(*DOWN_ACTIONS)]),
        total("ssl_login_failures", [vpn, act(*SSL_FAIL_ACTIONS)]),
    ]
    if verified is not None and "tunneltype" in verified:
        jobs.append(
            total(
                "ssl_tunnel_up_events",
                [vpn, act(*UP_ACTIONS), FilterCondition(field="tunneltype", op="in", value=["ssl-web", "ssl-tunnel"])],
            )
        )  # fmt: skip
    else:
        data.totals.append(
            {"window": role, "name": "ssl_tunnel_up_events", "value": None,
             "exactness": "unmeasured_filter",
             "reason": "tunneltype is not verified among this appliance's event fields"}
        )  # fmt: skip
    await asyncio.gather(*jobs)
    # The one completeness gate: rows read must equal every exact total, in both directions.
    # A mismatch makes the read incomplete, so exactness, state and status all degrade.
    if data.complete:
        data.mismatches = cross_check(data)
        data.complete = not data.mismatches
    return data


async def field_check(
    fetch: Fetch, adom: str, wanted: tuple[str, ...]
) -> tuple[set[str] | None, list[str]]:
    """``(verified field names or None, unverified notes)`` from one ``get_log_fields`` call."""
    from fortianalyzer_mcp.tools import log_tools

    fields, ferr = await fetch(log_tools.get_log_fields, adom=adom, logtype="event")
    total_fields = None if fields is None else fields.get("total_field_count")
    if (
        fields is None
        or isinstance(total_fields, bool)
        or not isinstance(total_fields, int)
        or total_fields <= 0
    ):
        return None, [
            f"all VPN fields: event field list unreadable ({_why(ferr) if fields is None else 'no field count'})"
        ]
    verified = _field_names(fields.get("fields"))
    return verified, [
        f"{f}: not among this appliance's event log fields"
        for f in wanted
        if f not in verified and f not in ("itime_t", "eventtime")
    ]


def cross_check(d: WinData) -> list[str]:
    """Where an exact appliance total disagrees with the rows read."""
    raw = {
        "vpn_events": d.rows_read,
        "tunnel_down_events": sum(e.state == "down" for e in d.events),
        "ssl_login_failures": sum(e.ssl_fail for e in d.events),
        "ssl_tunnel_up_events": sum(e.vpn_type == "ssl" and e.state == "up" for e in d.events),
    }
    return [
        f"{t['name']}: {raw[t['name']]} read but the appliance counts {t['value']}"
        for t in d.totals
        if t["name"] in raw and t["exactness"] == "exact" and t["value"] != raw[t["name"]]
    ]


# --------------------------------------------------------------------- #
# coverage                                                              #
# --------------------------------------------------------------------- #


async def measure_coverage(
    client: Any, adom: str, wins: dict[str, Window], devices: list[str], cov_each: int,
    bucket_hours: float, tz: Any, timeout: int, warnings: list[str],
) -> tuple[dict[str, CoverageReport], dict[str, str], set[str], int]:  # fmt: skip
    """Traffic-log coverage per window for the named devices, within ``cov_each`` calls a
    window: ``(reports, failures, devices_beyond_budget, queries_used)``."""
    reports: dict[str, CoverageReport] = {}
    failures: dict[str, str] = {}
    skipped: set[str] = set()
    named = [d for d in devices if d != "unknown"]  # "unknown": the row had no devname
    if named:
        searches = cov_each - 1  # one call of the window's allowance is its logstats lookup
        limit_devs = max(1, searches // 2)
        skipped = set(named[limit_devs:])
        asked = named[:limit_devs]

        async def cover(role: str) -> None:
            try:
                reports[role] = await log_coverage(
                    adom, {"start": wins[role].start, "end": wins[role].end}, asked,
                    client=client, bucket_hours=bucket_hours, query_budget=searches, faz_tz=tz,
                    timeout=timeout,
                )  # fmt: skip
            except Exception as exc:  # noqa: BLE001 - unmeasured coverage is reported, not raised
                failures[role] = redact(f"{type(exc).__name__}: {exc}")
                warnings.append(f"coverage for the {role} window not measured: {failures[role]}")

        await asyncio.gather(*(cover(r) for r in wins))
    used = sum(r.query_budget_used for r in reports.values()) + len(reports) + len(failures)
    return reports, failures, skipped, used


def device_coverage(
    dev: str, rep: CoverageReport | None, failure: str | None, skipped: set[str]
) -> tuple[str, str | None]:
    """``(covered | coverage_limited | unmeasured, reason)`` for one device in one window."""
    if rep is None:
        return "unmeasured", failure or "coverage not measured"
    if dev == "unknown":
        return "unmeasured", "event rows carry no devname"
    if dev in skipped:
        return "unmeasured", "beyond the coverage query budget"
    mine = [b for b in rep.buckets if b.device == dev]
    gaps = [g for g in rep.gaps if g.device == dev]
    if gaps:
        hours = sum(g.seconds for g in gaps) / 3600
        return "coverage_limited", f"log gap of {hours:g} h in traffic logs"
    if not mine or any(b.count is None for b in mine):
        return "unmeasured", "some coverage buckets were not measured"
    return "covered", None


# --------------------------------------------------------------------- #
# rows                                                                  #
# --------------------------------------------------------------------- #


def _reasons(evs: list[Ev]) -> list[VpnReasonCount]:
    c = Counter(e.reason for e in evs if e.problem)
    return [VpnReasonCount(reason=r, count=n) for r, n in c.most_common(MAX_REASONS)]


def _min(sec: float | None) -> float | None:
    return None if sec is None else round(sec / 60, 2)


def _iso(t: float | None) -> str | None:
    return None if t is None else datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def tunnel_status(
    st: StateStats, problems: int, cov: str, exactness: str, cov_reason: str | None, s: Any
) -> tuple[str, str | None]:
    if cov != "covered":
        return "unknown", f"{cov}: {cov_reason}; no flap or quiet-tunnel finding is made"
    if exactness != "exact":
        if problems >= s.FAZ_VPN_FAILURE_COUNT or st.transitions >= s.FAZ_VPN_FLAP_TRANSITIONS:
            return (
                "degraded",
                f"at least {problems} problem event(s), {st.transitions} transition(s) ({exactness})",
            )
        return "unknown", f"{exactness}: the read did not cover every VPN event"
    if st.last_state == "down":
        mins = _min(st.total_down_s)
        return "down", f"last state is down; down {mins} min in the window"
    reasons = []
    if st.transitions >= s.FAZ_VPN_FLAP_TRANSITIONS:
        reasons.append(f"flapping: {st.transitions} transitions >= {s.FAZ_VPN_FLAP_TRANSITIONS}")
    if st.longest_down_s is not None and st.longest_down_s >= s.FAZ_VPN_LONG_DOWN_MINUTES * 60:
        reasons.append(
            f"longest down {_min(st.longest_down_s)} min >= {s.FAZ_VPN_LONG_DOWN_MINUTES}"
        )
    if problems >= s.FAZ_VPN_FAILURE_COUNT:
        reasons.append(f"{problems} problem events >= {s.FAZ_VPN_FAILURE_COUNT}")
    if reasons:
        return "degraded", "; ".join(reasons)
    if st.last_state == "up":
        return "healthy", None
    return (
        "unknown",
        "no up or down event in the window (or the last two share one time): state not observable",
    )


def _stats_dict(st: StateStats, problems: int, cov: str, exactness: str) -> dict[str, Any]:
    return {
        "transitions": st.transitions,
        "flap_count": st.downs,
        "down_minutes": _min(st.total_down_s),
        "longest_down_minutes": _min(st.longest_down_s),
        "problem_events": problems,
        "coverage": cov,
        "exactness": exactness,
    }


def _exactness(d: WinData, cov: str) -> str:
    if not d.complete:
        return "lower_bound" if d.mismatches else "bounded_sample"
    # a row with no readable time was read but could not be placed in the sequence
    return "exact" if cov == "covered" and not d.unordered else "lower_bound"


def compare_counts(
    b: dict[str, Any], a: dict[str, Any], key: str, wb: Window, wa: Window, min_count: int
) -> tuple[CompareSignificance, str, list[str]]:
    """Significance and trend of one count between windows; small samples never significant."""
    notes: list[str] = []
    if "covered" != b["coverage"] or "covered" != a["coverage"]:
        notes.append("coverage_limited or unmeasured in a window: counts are lower bounds")
        return CompareSignificance(state="not_tested", method=POISSON_METHOD), "unknown", notes
    exact = b["exactness"] == "exact" and a["exactness"] == "exact"
    sig = count_significance(b[key], a[key], exact, wb, wa, min_count)
    if sig.state == "insufficient_data":
        notes.append(f"fewer than {min_count} events in both windows: never significant")
    if sig.state == "not_tested":
        return sig, "unknown", notes + ["not tested: a read was a bounded sample"]
    if sig.state == "significant":
        up = a[key] / wa.elapsed_hours > b[key] / wb.elapsed_hours
        return sig, "worsened" if up else "improved", notes
    return sig, "no_significant_change", notes


def _compare_block(
    before: dict[str, Any], after: dict[str, Any], key: str, wins: tuple[Window, Window], s: Any
) -> VpnCompare:
    sig, trend, notes = compare_counts(
        before, after, key, wins[0], wins[1], s.FAZ_VPN_COMPARE_MIN_COUNT
    )
    dm = (
        None
        if before.get("down_minutes") is None or after.get("down_minutes") is None
        else round(after["down_minutes"] - before["down_minutes"], 2)
    )
    return VpnCompare(
        before=before,
        delta_transitions=after["transitions"] - before["transitions"],
        delta_flaps=after["flap_count"] - before["flap_count"],
        delta_down_minutes=dm,
        significance=sig,
        trend=trend,  # type: ignore[arg-type]
        notes=notes,
    )


@dataclass
class Side:
    """One window's view of one tunnel."""

    d: WinData
    cov: str
    cov_reason: str | None
    evs: list[Ev]

    def stats(self) -> tuple[StateStats, int]:
        pairs = [(e.t, e.state) for e in self.evs if e.state]
        st = state_stats(pairs, self.d.ws, self.d.we)
        if not self.d.complete:  # a bounded sample cannot show the state
            st.last_state, st.longest_down_s, st.total_down_s = "unknown", None, None
        return st, sum(e.problem for e in self.evs)


def tunnel_row(
    key: tuple[str, str, str], sides: dict[str, Side], s: Any, wins: tuple[Window, Window] | None
) -> VpnTunnelRow:
    dev, tunnel, vpn_type = key
    after = sides["after"]
    st, problems = after.stats()
    cov = after.cov
    ex = _exactness(after.d, cov)
    status, reason = tunnel_status(st, problems, cov, ex, after.cov_reason, s)
    judged = cov == "covered"
    notes: list[str] = []
    if st.lead_in_unknown and ex == "exact":
        notes.append("first event is tunnel-up: time down before it is not counted (lower bound)")
    if st.duplicates:
        notes.append(f"{st.duplicates} repeated same-state event(s) counted once")
    if st.ambiguous:
        notes.append("two states share one timestamp: order within it is not known")
    if after.d.unordered:
        notes.append(f"{after.d.unordered} VPN row(s) had no readable time and were not ordered")
    if tunnel == UNKNOWN_TUNNEL:
        status, reason = (
            "unknown",
            "vpntunnel field missing on these events: tunnel not identifiable",
        )
    basis = next((e.basis for e in after.evs), "no event in this window")
    last_remip = next(
        (e.remip for e in sorted(after.evs, key=lambda e: e.t, reverse=True) if e.remip), None
    )
    compare = None
    if wins is not None:
        bst, bprob = sides["before"].stats()
        bcov = sides["before"].cov
        bdict = _stats_dict(bst, bprob, bcov, _exactness(sides["before"].d, bcov))
        adict = _stats_dict(st, problems, cov, ex)
        compare = _compare_block(bdict, adict, "transitions", wins, s)
    return VpnTunnelRow(
        devname=dev,
        vpntunnel=tunnel,
        vpn_type=vpn_type,  # type: ignore[arg-type]
        type_basis=basis,
        status=status,  # type: ignore[arg-type]
        reason=reason,
        coverage=cov,  # type: ignore[arg-type]
        exactness=ex,  # type: ignore[arg-type]
        last_state=st.last_state,  # type: ignore[arg-type]
        last_event_time=_iso(st.last_t),
        transitions=st.transitions,
        flap_count=st.downs,
        flapping=(st.transitions >= s.FAZ_VPN_FLAP_TRANSITIONS)
        if judged and ex == "exact"
        else None,
        longest_down_minutes=_min(st.longest_down_s),
        longest_down_open=st.longest_open,
        down_minutes=_min(st.total_down_s),
        dpd_timeouts=sum(e.dpd for e in after.evs),
        rekey_failures=sum(e.rekey for e in after.evs),
        phase1_failures=sum(e.failure and e.phase == 1 for e in after.evs),
        phase2_failures=sum(e.failure and e.phase == 2 for e in after.evs),
        unclassified_phase_failures=sum(e.failure and e.phase is None for e in after.evs),
        problem_events=problems,
        failure_reasons=_reasons(after.evs),
        remip=last_remip,
        notes=notes,
        compare=compare,
    )


def dialup_row(
    dev: str, sides: dict[str, Side], s: Any, wins: tuple[Window, Window] | None
) -> VpnDialupRow:
    def agg(side: Side) -> dict[str, Any]:
        ups = [e for e in side.evs if e.state == "up"]
        fails = [e for e in side.evs if e.failure]
        attempts = len(ups) + len(fails)
        return {
            "ups": ups, "fails": fails, "attempts": attempts,
            "rate": None if attempts == 0 else round(len(fails) / attempts * 100, 2),
            "transitions": len(ups), "flap_count": len(fails), "down_minutes": None,
            "coverage": side.cov, "exactness": _exactness(side.d, side.cov),
        }  # fmt: skip

    a = agg(sides["after"])
    after = sides["after"]
    judged = a["attempts"] >= s.FAZ_VPN_DIALUP_MIN_ATTEMPTS
    over = a["rate"] is not None and a["rate"] >= s.FAZ_VPN_DIALUP_FAIL_RATE_PCT
    notes: list[str] = []
    if after.cov != "covered":
        status, reason = (
            "unknown",
            f"{after.cov}: {after.cov_reason}; no failure-rate finding is made",
        )
    elif a["attempts"] == 0:
        status, reason = "unknown", "no dial-up attempt in the window"
    elif judged and over:
        status, reason = (
            "degraded",
            f"failure rate {a['rate']}% >= {s.FAZ_VPN_DIALUP_FAIL_RATE_PCT}%",
        )
    elif a["exactness"] != "exact":
        status, reason = "unknown", f"{a['exactness']}: the read did not cover every VPN event"
    else:
        status, reason = "healthy", None
        if not judged:
            notes.append(
                f"{a['attempts']} attempts < {s.FAZ_VPN_DIALUP_MIN_ATTEMPTS}: rate shown, not judged"
            )
    if a["exactness"] == "bounded_sample" and status == "degraded":
        notes.append("rate from a bounded sample")
    users = Counter(e.user for e in a["fails"] if e.user)
    compare = None
    if wins is not None:
        b = agg(sides["before"])
        bd = {
            k: b[k] for k in ("transitions", "flap_count", "down_minutes", "coverage", "exactness")
        }
        bd.update(
            failure_rate_pct=b["rate"],
            attempts=b["attempts"],
            failures=len(b["fails"]),
            sessions=len(b["ups"]),
        )
        ad = {
            k: a[k] for k in ("transitions", "flap_count", "down_minutes", "coverage", "exactness")
        }
        compare = _compare_block(bd, ad, "flap_count", wins, s)  # flap_count here = failures
        compare.delta_transitions = len(a["ups"]) - len(b["ups"])
        compare.delta_flaps = len(a["fails"]) - len(b["fails"])
        compare.notes.append(
            "significance is of failure events; delta_flaps is the change in failures"
        )
    return VpnDialupRow(
        devname=dev,
        status=status,  # type: ignore[arg-type]
        reason=reason,
        coverage=after.cov,  # type: ignore[arg-type]
        exactness=a["exactness"],
        active_users=len({e.user for e in a["ups"] if e.user}),
        sessions=len(a["ups"]),
        attempts=a["attempts"],
        failures=len(a["fails"]),
        failure_rate_pct=a["rate"],
        rate_judged=judged,
        top_failure_reasons=_reasons(a["fails"]),
        top_failing_users=[
            VpnUserCount(user=u, failures=n) for u, n in users.most_common(MAX_REASONS)
        ],
        notes=notes,
        compare=compare,
    )


def ssl_row(dev: str, side: Side) -> VpnSslRow:
    ups = [e for e in side.evs if e.state == "up"]
    ex = _exactness(side.d, side.cov)
    users = {e.user for e in ups if e.user}
    if ups:
        use, reason = "yes", None
    elif side.cov == "covered" and ex == "exact":
        use, reason = "no", None
    else:
        use = "unknown"
        reason = f"no SSL-VPN event seen but the read is {ex} and coverage {side.cov}: not shown to be unused"
    return VpnSslRow(
        devname=dev,
        in_use=use,  # type: ignore[arg-type]
        reason=reason,
        coverage=side.cov,  # type: ignore[arg-type]
        exactness=ex,  # type: ignore[arg-type]
        sessions=len(ups),
        active_users=len(users),
        login_failures=sum(e.ssl_fail for e in side.evs),
    )


# --------------------------------------------------------------------- #
# finalise                                                              #
# --------------------------------------------------------------------- #


def _priority(section: str, row: Any) -> int:
    return 0 if section == "ssl" else 1 + SEVERITY[row.status]


def _sort_rows(section: str, rows: list[Any]) -> list[Any]:
    if section == "ssl":
        return sorted(rows, key=lambda r: ({"yes": 0, "unknown": 1, "no": 2}[r.in_use], r.devname))
    return sorted(rows, key=lambda r: (-SEVERITY[r.status], r.devname, getattr(r, "vpntunnel", "")))


def _summary(r: VpnHealthResult) -> list[str]:
    c = r.counts_total
    lines = [
        f"overall {r.overall} (known rows only: {r.overall_known}); {r.rows_measured} IPsec row(s): "
        + ", ".join(f"{c[s]} {s}" for s in ("down", "degraded", "unknown", "healthy"))
        + ". unknown is not healthy."
    ]
    lines.append(
        "split: " + ", ".join(f"{n} {k}" for k, n in r.split.items() if n)
        if any(r.split.values())
        else "no VPN event rows were attributed to any tunnel or user."
    )
    flapping = sum(bool(t.flapping) for t in (*r.tunnels, *r.advpn_shortcuts))
    if flapping:
        lines.append(
            f"{flapping} listed tunnel(s) flapping (>= {r.thresholds['FAZ_VPN_FLAP_TRANSITIONS']} transitions)."
        )
    limited = [
        d for d in r.coverage.get("devices", [])
        if any(v != "covered" for v in d["coverage"].values())
    ]  # fmt: skip
    if limited:
        lines.append(
            f"{len(limited)} device(s) coverage_limited or unmeasured: their tunnels are unknown, no flap or quiet finding."
        )
    lines.append(
        f"SSL-VPN still in use: {r.ssl_still_in_use} ({r.ssl_devices_in_use} device(s) with sessions)."
    )
    if any(r.rows_trimmed.values()):
        lines.append(
            "rows not listed (top_n or size cap): "
            + ", ".join(f"{k} {n}" for k, n in r.rows_trimmed.items() if n)
            + "."
        )
    lines.append(f"queries {r.queries_used}/{r.queries_max}" + (", partial." if r.partial else "."))
    return lines


def _derive(r: VpnHealthResult, base: dict[str, Any]) -> None:
    """Everything that depends on the rows that remain, in one place."""
    listed = {s: getattr(r, s) for s in SECTIONS}
    r.rows_trimmed = {s: base["totals"][s] - len(listed[s]) for s in SECTIONS}
    cap_trimmed = sum(base["planned"][s] - len(listed[s]) for s in SECTIONS)
    rows: list[VpnTunnelRow | VpnDialupRow] = [*r.tunnels, *r.advpn_shortcuts, *r.dialup]
    r.counts = {s: sum(x.status == s for x in rows) for s in SEVERITY}
    r.warnings = list(base["warnings"])
    if cap_trimmed:
        r.warnings.append(
            f"{cap_trimmed} row(s) were dropped to fit FAZ_MAX_RESULT_BYTES (see rows_trimmed)."
        )
    everything: list[VpnTunnelRow | VpnDialupRow | VpnSslRow] = [*rows, *r.ssl]
    r.partial = bool(
        cap_trimmed
        or base["fetch_partial"]
        or base["population_partial"]
        or any(x.exactness != "exact" or x.coverage != "covered" for x in everything)
    )
    r.summary = _summary(r)


def _finalise(r: VpnHealthResult, base: dict[str, Any], cap: int) -> None:
    """Drop the least important listed row until the result fits, deriving after each cut."""
    _derive(r, base)
    if not cap:
        return
    limit = int(cap * CAP_HEADROOM)
    while len(r.model_dump_json()) > limit:
        tails = [(s, getattr(r, s)[-1]) for s in SECTIONS if getattr(r, s)]
        if not tails:
            break
        sec, _ = min(tails, key=lambda sr: (_priority(*sr), -len(getattr(r, sr[0]))))
        getattr(r, sec).pop()
        _derive(r, base)


# --------------------------------------------------------------------- #
# run                                                                   #
# --------------------------------------------------------------------- #


def _check_params(params: VpnHealthParams) -> None:
    if params.windows is not None and (params.window is not None or params.last_hours is not None):
        raise SkillParamError(
            "windows is comparison mode: do not pass window or last_hours with it"
        )
    if params.window is not None and params.last_hours is not None:
        raise SkillParamError("window and last_hours are mutually exclusive: pass one")


async def run_vpn_health(params: VpnHealthParams) -> VpnHealthResult:
    """Read VPN events for one ADOM and report tunnel, dial-up and SSL-VPN health."""
    from fortianalyzer_mcp.tools import log_tools
    from fortianalyzer_mcp.utils.config import get_settings
    from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

    _check_params(params)
    s = get_settings()
    client = log_tools._get_client()
    await client.ensure_connected()
    tz = await client.get_system_timezone()
    adom = validate_adom(params.adom or get_default_adom())
    wins_info: dict[str, Any] = {}
    if params.windows is not None:
        cw = _windows(params.windows, tz, adom)
        wb, wa = cw.by_role("before"), cw.by_role("after")
        wins: dict[str, Window] = {"before": wb, "after": wa}
        pair: tuple[Window, Window] | None = (wb, wa)
        warnings = list(cw.warnings) + list(cw.notes)
    else:
        wa = _resolve_window(params, tz, s.FAZ_VPN_WINDOW_HOURS, _utcnow())
        wins, pair, warnings = {"after": wa}, None, []
    for role, w in wins.items():
        wins_info[role] = {
            "start": w.start,
            "end": w.end,
            "elapsed_hours": round(w.elapsed_hours, 2),
        }
    wins_info.update(timezone=str(tz) if tz else "unknown", tz_known=tz is not None)

    n = len(wins)
    # Half the budget is coverage (a window's searches plus its one logstats call).
    cov_each = max(3, min(MAX_QUERY_BUDGET, params.query_budget // (2 * n)))
    budget = Budget(max(1, params.query_budget - cov_each * n))
    fetch = Fetch(budget, params.timeout, log_tools.LOGSEARCH_CONCURRENCY_LIMIT)

    # Fields the filter layer does not know are used as a filter only when verified here.
    verified, unverified = await field_check(fetch, adom, VPN_FIELDS)
    unverified.append(
        "action values (tunnel-up, tunnel-down, ssl-login-fail), status values, and the phase, DPD "
        "and rekey wording are unconfirmed: docs/probes/2026-12-vpn-event-fields-PLAN.md"
    )

    data = dict(
        zip(
            wins,
            await asyncio.gather(
                *(
                    read_window(
                        fetch, adom, params.device, w, tz, s, role, verified, params.timeout
                    )
                    for role, w in wins.items()
                )
            ),
            strict=True,
        )
    )

    # Coverage for every device that logged a VPN event in either window.
    devices = sorted({e.dev for d in data.values() for e in d.events})
    reports, failures, skipped, cov_used = await measure_coverage(
        client, adom, wins, devices, cov_each, params.coverage_bucket_hours or 4, tz,
        params.timeout, warnings,
    )  # fmt: skip

    cov_map: dict[str, dict[str, tuple[str, str | None]]] = {
        role: {
            dev: device_coverage(dev, reports.get(role), failures.get(role), skipped)
            for dev in devices
        }
        for role in wins
    }

    def side(role: str, dev: str, evs: list[Ev]) -> Side:
        cov, why = cov_map[role][dev]
        return Side(data[role], cov, why, evs)

    # Group events: tunnels per (device, tunnel, type); dial-up and SSL per device.
    groups: dict[tuple[str, str, str], dict[str, list[Ev]]] = {}
    dial: dict[str, dict[str, list[Ev]]] = {}
    ssl: dict[str, dict[str, list[Ev]]] = {}
    unattributed = 0
    for role, d in data.items():
        for e in d.events:
            if e.vpn_type == "ipsec-dialup":
                dial.setdefault(e.dev, {r: [] for r in wins})[role].append(e)
            elif e.vpn_type == "ssl":
                ssl.setdefault(e.dev, {r: [] for r in wins})[role].append(e)
            else:
                name = e.tunnel or UNKNOWN_TUNNEL
                unattributed += e.tunnel is None
                groups.setdefault((e.dev, name, e.vpn_type), {r: [] for r in wins})[role].append(e)
    for dev in devices:  # every device gets an SSL answer: in use, not in use, or unknown
        ssl.setdefault(dev, {r: [] for r in wins})

    want = params.vpn_type
    tunnels: list[VpnTunnelRow] = []
    advpn: list[VpnTunnelRow] = []
    for key, per in groups.items():
        if want is not None and key[2] != want:
            continue
        row = tunnel_row(key, {r: side(r, key[0], per[r]) for r in wins}, s, pair)
        (advpn if key[2] == "advpn-shortcut" else tunnels).append(row)
    dialup = (
        [
            dialup_row(dev, {r: side(r, dev, per[r]) for r in wins}, s, pair)
            for dev, per in dial.items()
        ]
        if want in (None, "ipsec-dialup")
        else []
    )
    ssl_rows = (
        [ssl_row(dev, side("after", dev, per["after"])) for dev, per in ssl.items()]
        if want in (None, "ssl")
        else []
    )
    if want is not None and want != "ssl":
        warnings.append(f"vpn_type={want}: SSL-VPN usage not assessed (ssl_still_in_use unknown)")

    sections = {
        "tunnels": _sort_rows("tunnels", tunnels),
        "advpn_shortcuts": _sort_rows("advpn_shortcuts", advpn),
        "dialup": _sort_rows("dialup", dialup),
        "ssl": _sort_rows("ssl", ssl_rows),
    }
    population = [*sections["tunnels"], *sections["advpn_shortcuts"], *sections["dialup"]]
    counts_total = {st: sum(x.status == st for x in population) for st in SEVERITY}
    present = [st for st in SEVERITY if counts_total[st]]
    known = [st for st in present if st != "unknown"]
    overall = max(present, key=SEVERITY.__getitem__) if present else "unknown"
    overall_known = max(known, key=SEVERITY.__getitem__) if known else "unknown"
    ssl_all = sections["ssl"]
    ssl_state = (
        "yes" if any(x.in_use == "yes" for x in ssl_all)
        else "no" if ssl_all and all(x.in_use == "no" for x in ssl_all)
        else "unknown"
    )  # fmt: skip

    fetch_partial = False
    for role, d in data.items():
        if d.error:
            warnings.append(f"{role} window: VPN event read stopped: {d.error}")
            fetch_partial = True
        elif not d.complete and not d.mismatches:
            warnings.append(
                f"{role} window: bounded sample of {d.rows_read} VPN event rows "
                f"(FAZ_VPN_MAX_EVENT_ROWS={s.FAZ_VPN_MAX_EVENT_ROWS}); counts are lower bounds and "
                "state is not reported. Narrow the window or device for an exact read."
            )
        if d.zone_assumed:
            warnings.append(f"{role} window: FAZ time zone unknown, naive event times read as UTC")
        if d.unordered:
            warnings.append(
                f"{role} window: {d.unordered} VPN row(s) with no readable time were not ordered"
            )
        if d.out_of_window:
            warnings.append(
                f"{role} window: {d.out_of_window} row(s) outside the window were ignored"
            )
        for m in d.mismatches:
            warnings.append(f"{role} window: {m}: rows may be missing; read treated as incomplete")
            fetch_partial = True

    top = params.top_n
    base = {
        "totals": {k: len(v) for k, v in sections.items()},
        "planned": {k: min(top, len(v)) for k, v in sections.items()},
        "warnings": warnings,
        "fetch_partial": fetch_partial,
        "population_partial": any(
            x.exactness != "exact" or x.coverage != "covered" for x in [*population, *ssl_all]
        ),
    }
    result = VpnHealthResult(
        adom=adom,
        mode="compare" if pair else "single",
        windows=wins_info,
        scope={"device_scoped": params.device is not None, "vpn_type_filter": want},
        thresholds={
            k: getattr(s, k)
            for k in (
                "FAZ_VPN_WINDOW_HOURS",
                "FAZ_VPN_FLAP_TRANSITIONS",
                "FAZ_VPN_LONG_DOWN_MINUTES",
                "FAZ_VPN_FAILURE_COUNT",
                "FAZ_VPN_DIALUP_FAIL_RATE_PCT",
                "FAZ_VPN_DIALUP_MIN_ATTEMPTS",
                "FAZ_VPN_MAX_EVENT_ROWS",
                "FAZ_VPN_COMPARE_MIN_COUNT",
            )
        }  # fmt: skip
        | {
            "FAZ_VPN_ADVPN_TUNNEL_PATTERNS": len(s.FAZ_VPN_ADVPN_TUNNEL_PATTERNS),
            "FAZ_VPN_DIALUP_TUNNEL_PATTERNS": len(s.FAZ_VPN_DIALUP_TUNNEL_PATTERNS),
            "alpha": ALPHA,
        },
        definitions=DEFINITIONS,
        rollup_rule=ROLLUP_RULE,
        overall=overall,  # type: ignore[arg-type]
        overall_known=overall_known,  # type: ignore[arg-type]
        rows_measured=len(population),
        counts_total=counts_total,
        counts={},
        split={
            t: sum(getattr(x, "vpn_type", None) == t for x in [*population, *ssl_all])
            for t in ("ipsec-site-to-site", "ipsec-dialup", "advpn-shortcut", "ssl", "unknown")
        },
        tunnels=sections["tunnels"][:top],
        advpn_shortcuts=sections["advpn_shortcuts"][:top],
        dialup=sections["dialup"][:top],
        ssl=sections["ssl"][:top],
        ssl_still_in_use=ssl_state,  # type: ignore[arg-type]
        ssl_devices_in_use=sum(x.in_use == "yes" for x in ssl_all),
        rows_trimmed={},
        coverage={
            "logtype": "traffic",
            "devices": [
                {"devname": dev, "coverage": {r: cov_map[r][dev][0] for r in wins}}
                for dev in devices
            ],
            "queries_used": cov_used,
        },
        exact_totals=[t for d in data.values() for t in d.totals],
        unattributed_events=unattributed,
        unverified=unverified,
        summary=[],
        queries_used=budget.used + cov_used,
        queries_max=params.query_budget,
        partial=False,
    )
    _finalise(result, base, skill_cap(s.FAZ_MAX_RESULT_BYTES))
    return result
