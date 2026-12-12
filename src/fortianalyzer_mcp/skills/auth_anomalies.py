"""``auth_anomalies``: brute force and credential abuse against remote-access VPN and admin
logins, and logins that look wrong. Read-only.

IPsec dial-up (IKE, XAuth, EAP) is the primary target; SSL-VPN (``ssl-web``, ``ssl-tunnel``,
``ssl-unspecified`` when the event names neither) is the legacy path; FortiGate admin logins are
``admin``. Every row names its ``vpn_type``: there is no single "VPN" bucket. Site-to-site and
ADVPN events are ``vpn_health``'s (#44) and are counted under ``scope.excluded_events``, not
analysed here. Event classification, field handling, paging, the unverified-field check and
coverage are ``vpn_health``'s; source classification and exclusions are ``abuse_candidates``'s.

Reads (each paged, then cross-checked against one exact ``count_only`` total): VPN events and
admin login events in the window, and VPN ``tunnel-up`` events in a baseline window before it.
A read is **complete** only when no page failed, the row cap was not reached, the exact total
equals the rows read and every row had a readable time. That is decided in ONE place
(``read_set``); a read that is not complete degrades exactness and status of every check that
used it. A ``pass`` needs a complete read AND every device it saw covered (``device_coverage``).
A logging gap, an unmeasured device or an empty read is never a "no failures" claim.

Checks (status ``pass | warn | fail | unknown | skipped | info``):

* ``failed_login_sources``: failures per (vpn_type, source), distinct usernames (bounded),
  label ``spray`` (>= FAZ_AUTH_MIN_FAILURES failures and >= FAZ_AUTH_SPRAY_MIN_USERS users),
  ``brute_force`` (>= FAZ_AUTH_MIN_FAILURES) or ``below_threshold``: a small sample is never
  called a spray or a brute force. ``warn`` on any spray or brute force.
* ``spray_then_success``: ONE finding per (vpn_type, source): a success from a source that
  had >= FAZ_AUTH_MIN_FAILURES failures in the FAZ_AUTH_SUCCESS_WINDOW_MINUTES up to it.
  Events are ordered by time; failures at the same instant as the success are counted and
  flagged (``tied_failures``, ``order_ambiguous``). ``fail``.
* ``user_failures``: XAuth, EAP, IKE and password failures per user across sources.
* ``half_open_ike``: IPsec failures that carry no user (the exchange never got as far as a
  user) from one source, >= FAZ_AUTH_HALF_OPEN_MIN: scan or DoS style. ``warn``.
* ``new_country``: a successful login from a country the user did not log in from in the
  baseline. A user with fewer than FAZ_AUTH_BASELINE_MIN_LOGINS baseline logins with a country
  is ``insufficient_baseline``, never an anomaly; so is every user when ANY in-scope device
  (one with login events in either window) was not covered in the baseline, because the user's
  history may sit on it. A login with no ``srccountry`` (``country_unknown`` row) or no username
  is counted in ``unassessed_events``. Any unassessed login makes the check ``unknown`` with
  exactness ``lower_bound``; ``info`` (a new country alone) needs nothing unassessable, and
  ``warn`` is a new country with failures from the same source. No country field on any event
  is ``unknown``: no offline country source exists (#32).
* ``concurrent_sessions``: a dial-up user with a second session from a different source while
  one is open. Needs ``tunnel-down`` events carrying user and source, else ``unknown``.
* ``admin_non_management``: admin logins from outside the management ranges
  (``FAZ_AUTH_MGMT_RANGES`` plus the call's ``management_ranges``). Empty: ``skipped``.
  ``fail`` for a success, ``warn`` for failures only.

Rollup: worst of the counting checks, ordered fail, warn, unknown, pass. ``info`` and
``skipped`` do not count and are never clean; unknown is never pass.

``abuse_feed`` lists failed-login source addresses as ``abuse_candidates`` signals (the
``AbuseSignal`` model): address class and exclusions are decided here on the plaintext address,
before masking runs on the result; a non-public or excluded address is never ``eligible``.
Hand the eligible ``srcip`` values to ``abuse_candidates`` as ``sources``. Usernames never
leave this module: the only values handed to an enrichment provider are addresses.

Not confirmed on a real appliance: see ``docs/probes/2026-12-vpn-event-fields-PLAN.md``
(section for #38). All derived output is computed in ``_derive`` after the result is trimmed.
"""

from __future__ import annotations

import asyncio
import bisect
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.result_cap import skill_cap
from fortianalyzer_mcp.skills import abuse_providers
from fortianalyzer_mcp.skills.abuse_candidates import ExclusionRules, Nets, classify_address
from fortianalyzer_mcp.skills.compare import Budget, Fetch
from fortianalyzer_mcp.skills.handlers import SkillParamError
from fortianalyzer_mcp.skills.models import (
    AbuseSignal,
    AuthAnomaliesParams,
    AuthAnomaliesResult,
    AuthCheck,
    AuthStatus,
)
from fortianalyzer_mcp.skills.posture_security import CAP_HEADROOM, _why
from fortianalyzer_mcp.skills.posture_security import _window as _resolve_window
from fortianalyzer_mcp.skills.vpn_health import (
    UP_ACTIONS,
    VPN_FIELDS,
    Ev,
    _iso,
    _utc_epoch,
    classify,
    device_coverage,
    field_check,
    measure_coverage,
    read_pages,
    row_epoch,
)
from fortianalyzer_mcp.utils.comparison_windows import Window, build_comparison_windows
from fortianalyzer_mcp.utils.ipcanon import parse_address, parse_network, safe_text
from fortianalyzer_mcp.utils.log_coverage import MAX_QUERY_BUDGET

SEVERITY: dict[AuthStatus, int] = {"fail": 3, "warn": 2, "unknown": 1, "pass": 0}
ROLLUP_RULE = (
    "overall is the worst status of the counting checks, ordered fail, warn, unknown, pass; "
    "info and skipped checks do not count and are never clean; unknown is never pass (a pass "
    "needs a complete read and covered devices); overall_known leaves unknown out"
)
DEFINITIONS = {
    "complete_read": "no failed page, row cap not reached, the exact appliance total equals the "
    "rows read, every row has a readable time; anything else makes the read incomplete",
    "pass": "an exact, covered, complete read in which the check found nothing; never from a "
    "gap, an empty read or a read that could not be cross-checked",
    "spray": "failures >= FAZ_AUTH_MIN_FAILURES from one source against >= "
    "FAZ_AUTH_SPRAY_MIN_USERS distinct usernames",
    "brute_force": "failures >= FAZ_AUTH_MIN_FAILURES from one source or against one user",
    "failures_without_user": "failures >= FAZ_AUTH_MIN_FAILURES from one source with no username on "
    "any of them (an IKE exchange that never reached authentication): not called a guessing attack",
    "below_threshold": "fewer failures than FAZ_AUTH_MIN_FAILURES: listed, never called a "
    "spray or brute force",
    "spray_then_success": "a success from a source with >= FAZ_AUTH_MIN_FAILURES failures in the "
    "FAZ_AUTH_SUCCESS_WINDOW_MINUTES up to it; failures at the success's own instant are counted "
    "and flagged",
    "half_open_ike": "an IPsec failure event with no user, from one source",
    "insufficient_baseline": "the user has fewer than FAZ_AUTH_BASELINE_MIN_LOGINS baseline logins "
    "with a country, or an in-scope device was not covered in the baseline (the history may be "
    "there): not an anomaly, and not a clean result either",
    "unassessed_events": "new_country: successful logins that could not be assessed (no username, "
    "no srccountry, insufficient baseline); any makes the check unknown, never pass or info",
    "distinct_users": "usernames seen in the rows read (a lower bound on an incomplete read); "
    "users lists at most 5, labelled by users_listed_cap",
    "vpn_type": "ipsec-dialup, ssl-web, ssl-tunnel, ssl-unspecified (an SSL-VPN event naming "
    "neither), admin, unknown (an event the VPN type could not be read from); site-to-site and "
    "ADVPN events belong to vpn_health",
}

#: Event vocabulary. Unconfirmed on a real appliance (see the probe plan).
ADMIN_FAIL = ("failed", "failure", "locked_out")  # the first two measured in identity_profile
ADMIN_OK = ("success", "succeeded")
ADMIN_FIELDS = (
    "devname", "user", "srcip", "ui", "action", "status", "reason", "msg", "itime", "itime_t",
    "eventtime",
)  # fmt: skip
AUTH_FIELDS = (*VPN_FIELDS, "srccountry")
OPTIONAL_FIELDS = ("srccountry", "ui")  # asked for only when the appliance lists them
VPN_TYPES = ("ipsec-dialup", "ssl-web", "ssl-tunnel", "ssl-unspecified", "unknown")
NO_COUNTRY = ("", "reserved", "unknown", "n/a", "none")
USERS_LISTED_CAP = 5
FEED_CAP = 50
EXCLUDED_TYPES = ("ipsec-site-to-site", "advpn-shortcut")
APPLIES = {
    "half_open_ike": ("ipsec-dialup", "unknown"),
    "new_country": VPN_TYPES,
    "concurrent_sessions": ("ipsec-dialup",),
    "admin_non_management": ("admin",),
}
Q = {
    "failed_login_sources": "event subtype==vpn (+ subtype==system action==login) rows, failures "
    "grouped by type and source",
    "spray_then_success": "the same rows: a success preceded by failures from its source",
    "user_failures": "the same rows: failures grouped by type and user",
    "half_open_ike": "VPN event rows: IPsec failures with no user, grouped by source",
    "new_country": "VPN event rows in the window and tunnel-up rows (action==tunnel-up) in the "
    "baseline, by user and srccountry",
    "concurrent_sessions": "VPN event rows: tunnel-up and tunnel-down by user and source",
    "admin_non_management": "event subtype==system action==login rows, source against the "
    "management ranges",
}
TITLES = {
    "failed_login_sources": "Failed-login sources by type, with distinct usernames tried",
    "spray_then_success": "Success after a spray or brute force from the same source",
    "user_failures": "XAuth, EAP, IKE and password failures per user",
    "half_open_ike": "Repeated half-open IKE from one source",
    "new_country": "Successful logins from a country new to the user",
    "concurrent_sessions": "Dial-up user sessions from different sources at once",
    "admin_non_management": "Admin logins from outside the management ranges",
}
_UI_ADDR = re.compile(r"\(([0-9A-Fa-f:.]+)\)")


def _utcnow() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------------------------- #
# events                                                                #
# --------------------------------------------------------------------- #


@dataclass
class AEv:
    t: float
    dev: str
    vtype: str
    outcome: str  # success | failure | other
    user: str | None
    src: str | None
    method: str  # xauth | eap | ike | password | admin
    reason: str
    country: str | None
    tunnel: str | None
    state: str | None  # up | down | None
    half_open: bool


def _method(e: Ev, vtype: str) -> str:
    if re.search(r"\beap\b", e.text):
        return "eap"
    if "xauth" in e.text:
        return "xauth"
    return "password" if vtype.startswith("ssl") else "ike"


def from_vpn(e: Ev) -> AEv | None:
    """An ``Ev`` as an auth event; None for site-to-site and ADVPN (``vpn_health``'s)."""
    if e.vpn_type in EXCLUDED_TYPES:
        return None
    if e.vpn_type == "ssl":
        vtype = e.ttype if e.ttype in ("ssl-web", "ssl-tunnel") else "ssl-unspecified"
    else:
        vtype = e.vpn_type  # ipsec-dialup | unknown
    outcome = "failure" if e.failure else "success" if e.state == "up" else "other"
    return AEv(
        t=e.t, dev=e.dev, vtype=vtype, outcome=outcome, user=e.user, src=e.remip,
        method=_method(e, vtype), reason=e.reason, country=e.country, tunnel=e.tunnel,
        state=e.state,
        half_open=outcome == "failure" and e.user is None and not vtype.startswith("ssl"),
    )  # fmt: skip


def admin_source(row: dict[str, Any]) -> str | None:
    """``srcip``, else the address in ``ui`` (``https(192.0.2.5)``); None when neither parses."""
    for raw in (row.get("srcip"), (_UI_ADDR.search(str(row.get("ui") or "")) or [None, None])[1]):
        try:
            return str(parse_address(raw))
        except ValueError:
            continue
    return None


def from_admin(row: dict[str, Any], t: float) -> AEv:
    status = str(row.get("status") or "").strip().lower()
    user = str(row.get("user") or "").strip() or None
    return AEv(
        t=t, dev=str(row.get("devname") or "").strip() or "unknown", vtype="admin",
        outcome="failure" if status in ADMIN_FAIL else "success" if status in ADMIN_OK else "other",
        user=user, src=admin_source(row), method="admin",
        reason=str(row.get("reason") or "").strip()[:120] or "unknown: reason field missing",
        country=None, tunnel=None, state=None, half_open=False,
    )  # fmt: skip


# --------------------------------------------------------------------- #
# reads: the one place completeness is decided                          #
# --------------------------------------------------------------------- #


@dataclass
class Read:
    name: str
    role: str  # main | baseline
    win: Window
    events: list[AEv] = field(default_factory=list)
    rows_read: int = 0
    pages: int = 0
    total: int | None = None
    incomplete: list[str] = field(default_factory=list)
    errored: bool = False
    excluded: Counter[str] = field(default_factory=Counter)
    out_of_window: int = 0
    zone_assumed: bool = False


async def read_set(
    fetch: Fetch, adom: str, device: str | None, win: Window, name: str, role: str,
    filters: list[FilterCondition], fields: list[str], cap: int, timeout: int, tz: Any,
    convert: Any,
) -> Read:  # fmt: skip
    """Page the rows, convert them, cross-check the exact total. Every reason the read is not
    complete is appended to ``incomplete`` here and nowhere else."""
    from fortianalyzer_mcp.tools import log_tools

    r = Read(name, role, win)
    ws, we = _utc_epoch(win.start, tz), _utc_epoch(win.end, tz)
    rows, r.pages, err, more = await read_pages(
        fetch, adom, device, win, filters, fields, cap, timeout
    )
    r.rows_read = len(rows)
    unordered = 0
    for row in rows:
        t, assumed = row_epoch(row, tz)
        r.zone_assumed = r.zone_assumed or assumed
        if t is None:
            unordered += 1
        elif not ws <= t <= we:
            r.out_of_window += 1
        else:
            ev = convert(row, t)
            if ev is None:
                r.excluded[str(row.get("tunneltype") or "unclassified")] += 1
            else:
                r.events.append(ev)
    if err:
        r.errored = True
        r.incomplete.append(f"read stopped: {err}")
    elif more:
        r.incomplete.append(f"row cap {cap} reached: the appliance has more rows than were read")
    else:
        res, terr = await fetch(
            log_tools.query_logs, adom=adom, logtype="event", device=device,
            time_range=win.time_range, filters=filters, count_only=True, timeout=timeout,
        )  # fmt: skip
        if res is None or res.get("total") is None:
            why = _why(terr) if res is None else "no total"
            r.incomplete.append(
                f"exact total unavailable ({why}): the rows read were not cross-checked"
            )
        elif not res.get("total_is_known"):
            r.incomplete.append(
                "the appliance total is a lower bound: the rows read were not cross-checked"
            )
        else:
            r.total = int(res["total"])
            if r.total != r.rows_read:
                r.incomplete.append(
                    f"{r.rows_read} rows read but the appliance counts {r.total}: rows may be missing"
                )
    if unordered:
        r.incomplete.append(f"{unordered} row(s) had no readable time and could not be ordered")
    return r


@dataclass
class Quality:
    ok: bool  # complete AND covered: the only state a pass may come from
    coverage: str
    why: str | None
    exactness: str


Cov = dict[str, dict[str, tuple[str, str | None]]]


def quality(reads: list[Read], cov: Cov) -> Quality:
    if not reads:
        return Quality(False, "not_applicable", "no read was made", "unavailable")
    problems = [f"{r.name}: {m}" for r in reads for m in r.incomplete]
    states: list[tuple[str, str | None]] = []
    for r in reads:
        devs = {e.dev for e in r.events}
        if not devs:
            states.append(("unmeasured", f"{r.name}: no events read, logging cannot be shown"))
        states += [
            cov.get(r.role, {}).get(d, ("unmeasured", "coverage not measured")) for d in devs
        ]
    bad = [(s, w) for s, w in states if s != "covered"]
    if any(s == "coverage_limited" for s, _ in bad):
        label = "coverage_limited"
    elif bad:
        label = "unmeasured"
    else:
        label = "covered"
    problems += sorted({f"{s}: {w}" for s, w in bad})
    ok = not problems
    nothing = all(r.errored and not r.events for r in reads)
    return Quality(
        ok,
        label,
        "; ".join(problems) or None,
        "exact" if ok else "unavailable" if nothing else "lower_bound",
    )


def settle(hit: str | None, q: Quality) -> tuple[str, str | None]:
    """A hit stands on a partial read; a pass needs a complete, covered one."""
    if hit:
        return hit, None if q.ok else f"lower bound: {q.why}"
    return ("pass", None) if q.ok else ("unknown", q.why)


# --------------------------------------------------------------------- #
# checks (pure over the events)                                         #
# --------------------------------------------------------------------- #


@dataclass
class Ctx:
    s: Any
    main: Window
    vpn: Read | None
    admin: Read | None
    base: Read | None
    base_note: str | None
    cov: Cov
    mgmt: Nets
    want: str | None
    top_n: int
    evs: list[AEv] = field(default_factory=list)  # main-window events in scope, time ordered
    full: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # every row, pre-trim


def _users(c: Counter[str]) -> list[dict[str, Any]]:
    return [
        {"user": u, "failures": n} for u, n in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))
    ][:USERS_LISTED_CAP]


def _devs(evs: list[AEv]) -> list[dict[str, str]]:
    """Device names under ``devname`` so masking, which works by field name, sees them."""
    return [{"devname": d} for d in sorted({e.dev for e in evs})[:3]]


def _span(evs: list[AEv]) -> dict[str, Any]:
    return {"first_seen": _iso(min(e.t for e in evs)), "last_seen": _iso(max(e.t for e in evs))}


def addr_class(src: str) -> dict[str, str]:
    kind, why = classify_address(src)  # plaintext, before any masking
    return {"classification": kind, "non_public_reason": why}


def label_for(failures: int, users: int, s: Any) -> str:
    if failures < s.FAZ_AUTH_MIN_FAILURES:
        return "below_threshold"
    if users == 0:  # no username on any failure: not a guessing pattern, see half_open_ike
        return "failures_without_user"
    return "spray" if users >= s.FAZ_AUTH_SPRAY_MIN_USERS else "brute_force"


LABEL_ORDER = {"spray": 0, "brute_force": 1, "failures_without_user": 2, "below_threshold": 3}


def failure_groups(evs: list[AEv]) -> tuple[dict[tuple[str, str], list[AEv]], Counter[str]]:
    by: dict[tuple[str, str], list[AEv]] = {}
    unattributed: Counter[str] = Counter()
    for e in evs:
        if e.outcome != "failure":
            continue
        if e.src is None:
            unattributed[e.vtype] += 1
        else:
            by.setdefault((e.vtype, e.src), []).append(e)
    return by, unattributed


def source_rows(evs: list[AEv], s: Any) -> tuple[list[dict[str, Any]], Counter[str]]:
    groups, unattributed = failure_groups(evs)
    rows = []
    for (vt, src), fs in groups.items():
        users = Counter(e.user for e in fs if e.user)
        label = label_for(len(fs), len(users), s)
        rows.append(
            {
                "vpn_type": vt, "srcip": src, **addr_class(src), "failures": len(fs),
                "distinct_users": len(users), "users": _users(users),
                "users_listed_cap": USERS_LISTED_CAP, "label": label,
                "methods": dict(Counter(e.method for e in fs)),
                "devices": _devs(fs), **_span(fs),
            }
        )  # fmt: skip
    rows.sort(key=lambda r: (LABEL_ORDER[r["label"]], -r["failures"], r["vpn_type"], r["srcip"]))
    return rows, unattributed


def spray_then_success(evs: list[AEv], s: Any) -> tuple[list[dict[str, Any]], int]:
    """One row per (vpn_type, source); the second value is successes that could not be joined
    because they carry no source."""
    groups, _ = failure_groups(evs)
    window_s = s.FAZ_AUTH_SUCCESS_WINDOW_MINUTES * 60
    succ: dict[tuple[str, str], list[AEv]] = {}
    nosrc = 0
    for e in evs:
        if e.outcome == "success":
            if e.src is None:
                nosrc += 1
            else:
                succ.setdefault((e.vtype, e.src), []).append(e)
    rows = []
    for key, fs in groups.items():
        fs = sorted(fs, key=lambda e: e.t)  # by time, never by response order
        times = [e.t for e in fs]
        hits = []
        for ok in sorted(succ.get(key, []), key=lambda e: (e.t, e.user or "")):
            lo, hi = bisect.bisect_left(times, ok.t - window_s), bisect.bisect_right(times, ok.t)
            before = fs[lo:hi]
            if len(before) >= s.FAZ_AUTH_MIN_FAILURES:
                hits.append((ok, before))
        if not hits:
            continue
        ok, before = hits[0]
        users = Counter(e.user for e in before if e.user)
        tied = sum(e.t == ok.t for e in before)
        rows.append(
            {
                "vpn_type": key[0], "srcip": key[1], **addr_class(key[1]),
                "label": "spray_then_success"
                if len(users) >= s.FAZ_AUTH_SPRAY_MIN_USERS
                else "brute_force_then_success",
                "failures_before_success": len(before), "distinct_users_failed": len(users),
                "users": _users(users), "users_listed_cap": USERS_LISTED_CAP,
                "lookback_minutes": s.FAZ_AUTH_SUCCESS_WINDOW_MINUTES,
                "first_failure": _iso(before[0].t), "last_failure": _iso(before[-1].t),
                "total_failures_from_source": len(fs),
                "success": {
                    "user": ok.user, "time": _iso(ok.t), "devname": ok.dev, "tunnel": ok.tunnel,
                },
                "success_user_was_targeted": ok.user in users if ok.user else None,
                "successes_after_failures": len(hits),
                "tied_failures": tied,
                "order_ambiguous": tied > 0 and len(before) - tied < s.FAZ_AUTH_MIN_FAILURES,
            }
        )  # fmt: skip
    rows.sort(key=lambda r: (-r["failures_before_success"], r["vpn_type"], r["srcip"]))
    return rows, nosrc


def user_rows(evs: list[AEv], s: Any) -> list[dict[str, Any]]:
    by: dict[tuple[str, str], list[AEv]] = {}
    for e in evs:
        if e.outcome == "failure" and e.user:
            by.setdefault((e.vtype, e.user), []).append(e)
    rows = []
    for (vt, user), fs in by.items():
        srcs = Counter(e.src for e in fs if e.src)
        rows.append(
            {
                "vpn_type": vt, "user": user, "failures": len(fs), "distinct_sources": len(srcs),
                "sources": [{"srcip": a, "failures": n} for a, n in srcs.most_common(USERS_LISTED_CAP)],
                "sources_listed_cap": USERS_LISTED_CAP, "methods": dict(Counter(e.method for e in fs)),
                "label": "brute_force" if len(fs) >= s.FAZ_AUTH_MIN_FAILURES else "below_threshold",
                **_span(fs),
            }
        )  # fmt: skip
    rows.sort(key=lambda r: (LABEL_ORDER[r["label"]], -r["failures"], r["vpn_type"], r["user"]))
    return rows


def half_open_rows(evs: list[AEv], s: Any) -> list[dict[str, Any]]:
    by: dict[tuple[str, str], list[AEv]] = {}
    for e in evs:
        if e.half_open and e.src:
            by.setdefault((e.vtype, e.src), []).append(e)
    rows = []
    for (vt, src), fs in by.items():
        rows.append(
            {
                "vpn_type": vt, "srcip": src, **addr_class(src), "half_open_failures": len(fs),
                "label": "half_open" if len(fs) >= s.FAZ_AUTH_HALF_OPEN_MIN else "below_threshold",
                "devices": _devs(fs), **_span(fs),
            }
        )  # fmt: skip
    rows.sort(key=lambda r: (r["label"] != "half_open", -r["half_open_failures"], r["srcip"]))
    return rows


def _country(c: str | None) -> str | None:
    return None if c is None or c.strip().casefold() in NO_COUNTRY else c.strip()


UNASSESSED = ("insufficient_baseline", "country_unknown")


def new_country_rows(ctx: Ctx, evs: list[AEv]) -> tuple[list[dict[str, Any]], int, int]:
    """``(rows, users_judged_not_new, unassessed_events)``; only called with a complete
    baseline read.

    A user's history can have come from any in-scope device, so one device that was not
    covered in the baseline window makes every user's history unassessable (the devices
    are all those with login events in either window, ``ctx.cov["baseline"]``). A successful
    login with no country, or with no username, is counted in ``unassessed_events`` and never
    dropped: a user with such a login also gets a ``country_unknown`` row."""
    s = ctx.s
    base_bad = sorted(
        d for d, (state, _) in ctx.cov.get("baseline", {}).items() if state != "covered"
    )
    unassessed = 0
    hist: dict[str, Counter[str]] = {}
    shown: dict[str, str] = {}
    for e in ctx.base.events if ctx.base else []:
        c = _country(e.country)
        if e.outcome == "success" and e.user and c:
            hist.setdefault(e.user, Counter())[c.casefold()] += 1
            shown.setdefault(c.casefold(), c)
    failed = {(e.vtype, e.src) for e in evs if e.outcome == "failure" and e.src}
    by_user: dict[str, list[AEv]] = {}
    no_country: dict[str, list[AEv]] = {}
    for e in evs:
        if e.outcome != "success" or e.vtype == "admin":
            continue
        if not e.user:
            unassessed += 1
        elif _country(e.country):
            by_user.setdefault(e.user, []).append(e)
        else:
            no_country.setdefault(e.user, []).append(e)
    rows: list[dict[str, Any]] = []
    for user, lost in no_country.items():
        unassessed += len(lost)
        for vt in sorted({e.vtype for e in lost}):
            n_vt = sum(e.vtype == vt for e in lost)
            rows.append(
                {
                    "vpn_type": vt, "user": user, "label": "country_unknown",
                    "reason": f"{n_vt} successful login(s) carry no srccountry: not assessable",
                    "unassessed_logins": n_vt,
                }
            )  # fmt: skip
    not_new = 0
    for user, logins in by_user.items():
        h = hist.get(user, Counter())
        n = sum(h.values())
        types = sorted({e.vtype for e in logins})
        if n < s.FAZ_AUTH_BASELINE_MIN_LOGINS or base_bad:
            unassessed += len(logins)
            why = (
                f"{n} baseline login(s) with a country, {s.FAZ_AUTH_BASELINE_MIN_LOGINS} needed"
                if n < s.FAZ_AUTH_BASELINE_MIN_LOGINS
                else "baseline logging not covered on "
                + ", ".join(base_bad[:5])
                + ("..." if len(base_bad) > 5 else "")
                + ": the user's history may be on a device that was not logging"
            )
            for vt in types:
                rows.append(
                    {
                        "vpn_type": vt, "user": user, "label": "insufficient_baseline",
                        "reason": why, "baseline_logins": n,
                        "countries_now": sorted({_country(e.country) or "" for e in logins if e.vtype == vt}),
                    }
                )  # fmt: skip
            continue
        new_any = False
        for vt in types:
            fresh = [e for e in logins if e.vtype == vt and _country(e.country).casefold() not in h]  # type: ignore[union-attr]
            if not fresh:
                continue
            new_any = True
            rows.append(
                {
                    "vpn_type": vt, "user": user, "label": "new_country",
                    "new_countries": sorted({_country(e.country) or "" for e in fresh}),
                    "baseline_countries": sorted(shown[k] for k in h)[:10], "baseline_logins": n,
                    "first_new_login": _iso(min(e.t for e in fresh)),
                    "failures_from_same_source": any((e.vtype, e.src) in failed for e in fresh),
                    "devices": _devs(fresh),
                }
            )  # fmt: skip
        not_new += not new_any
    rows.sort(
        key=lambda r: (
            r["label"] != "new_country",
            not r.get("failures_from_same_source"),
            r["user"],
            r["vpn_type"],
        )
    )
    return rows, not_new, unassessed


def concurrent_rows(evs: list[AEv]) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Users with two open sessions from different sources, or ``(None, why)`` when session
    ends are not observable from the fields."""
    dial = [e for e in evs if e.vtype == "ipsec-dialup" and e.state in ("up", "down")]
    downs = [e for e in dial if e.state == "down"]
    if not any(e.user and e.src for e in downs):
        return (
            None,
            "no tunnel-down event carries both user and remip: session end is not observable",
        )
    lacking = sum(not (e.user and e.src) for e in downs)
    if lacking or any(e.state == "up" and not (e.user and e.src) for e in dial):
        return (
            None,
            "some tunnel-up/tunnel-down events lack user or remip: sessions cannot be paired",
        )
    open_: dict[str, set[tuple[str, str | None, str]]] = {}
    found: dict[str, dict[str, Any]] = {}
    # a down at the same instant as an up closes first: no concurrency is invented from a tie
    for e in sorted(dial, key=lambda e: (e.t, e.state != "down")):
        sess = open_.setdefault(e.user or "", set())
        key = (e.dev, e.tunnel, e.src or "")
        if e.state == "down":
            if key not in sess and any(
                dev == e.dev and src == e.src and (not tunnel or not e.tunnel)
                for dev, tunnel, src in sess
            ):
                return None, "missing tunnel name prevents pairing a disconnect"
            sess.discard(key)
            continue
        others = {src for _, _, src in sess if src != e.src}
        if others:
            row = found.setdefault(
                e.user or "",
                {
                    "vpn_type": "ipsec-dialup",
                    "user": e.user,
                    "label": "concurrent_sources",
                    "sources": set(),
                    "first_overlap": _iso(e.t),
                    "devices": set(),
                },
            )
            row["sources"] |= {e.src, *others}
            row["devices"].update(dev for dev, _, _ in sess)
            row["devices"].add(e.dev)
        sess.add(key)
    rows = []
    for row in found.values():
        row["sources"] = [{"srcip": a} for a in sorted(row["sources"])][:USERS_LISTED_CAP]
        row["devices"] = [{"devname": d} for d in sorted(row["devices"])[:3]]
        rows.append(row)
    return sorted(rows, key=lambda r: (r["first_overlap"], r["user"])), None


def admin_rows(evs: list[AEv], mgmt: Nets) -> tuple[list[dict[str, Any]], int, int]:
    """``(rows outside the ranges, logins read, logins whose source could not be placed)``."""
    by: dict[tuple[str, str], list[AEv]] = {}
    logins = unplaced = 0
    for e in evs:
        if e.vtype != "admin" or e.outcome == "other":
            continue
        logins += 1
        if e.src is None:
            unplaced += 1
        elif not mgmt.hit(e.src):
            by.setdefault((e.src, e.outcome), []).append(e)
    rows = []
    for (src, outcome), es in by.items():
        users = Counter(e.user for e in es if e.user)
        rows.append(
            {
                "vpn_type": "admin", "srcip": src, **addr_class(src), "outcome": outcome,
                "logins": len(es), "users": _users(users), "users_listed_cap": USERS_LISTED_CAP,
                "devices": _devs(es), **_span(es),
            }
        )  # fmt: skip
    rows.sort(key=lambda r: (r["outcome"] != "success", -r["logins"], r["srcip"]))
    return rows, logins, unplaced


# --------------------------------------------------------------------- #
# check assembly                                                        #
# --------------------------------------------------------------------- #


def _check(
    cid: str, ctx: Ctx, status: str, reason: str | None, threshold: dict[str, Any], q: Quality,
    rows: list[dict[str, Any]], examined: int | None, window: str | None = None,
) -> AuthCheck:  # fmt: skip
    skipped = status == "skipped"
    ctx.full[cid] = rows
    return AuthCheck(
        id=cid, title=TITLES[cid], status=status,  # type: ignore[arg-type]
        reason=reason, threshold=threshold, query=Q[cid], window=window or ctx.main.time_range,
        exactness="unavailable" if skipped else q.exactness,  # type: ignore[arg-type]
        coverage="not_applicable" if skipped else q.coverage,  # type: ignore[arg-type]
        examined=examined, evidence=rows[: ctx.top_n], evidence_total=len(rows),
    )  # fmt: skip


def _skip(cid: str, ctx: Ctx, why: str, th: dict[str, Any]) -> AuthCheck:
    return _check(
        cid, ctx, "skipped", why, th, Quality(False, "not_applicable", why, "unavailable"), [], None
    )


def _applies(cid: str, ctx: Ctx) -> str | None:
    if ctx.want is not None and ctx.want not in APPLIES.get(cid, (ctx.want,)):
        return f"vpn_type={ctx.want}: this check does not apply to that type"
    return None


def build_checks(ctx: Ctx) -> tuple[list[AuthCheck], dict[str, Any]]:
    """Every check and the data the feed and summary need (full, before any trimming)."""
    s, evs = ctx.s, ctx.evs
    reads = [r for r in (ctx.vpn, ctx.admin) if r is not None]
    q_all = quality(reads, ctx.cov)
    n_all = sum(r.rows_read for r in reads)
    out: list[AuthCheck] = []
    extra: dict[str, Any] = {"q": q_all}

    # 1. failed-login sources
    th1 = {
        "FAZ_AUTH_MIN_FAILURES": s.FAZ_AUTH_MIN_FAILURES,
        "FAZ_AUTH_SPRAY_MIN_USERS": s.FAZ_AUTH_SPRAY_MIN_USERS,
    }
    rows, unattributed = source_rows(evs, s)
    extra["sources"] = rows
    flagged = [r for r in rows if r["label"] != "below_threshold"]
    status, why = settle("warn" if flagged else None, q_all)
    if unattributed:
        note = f"{sum(unattributed.values())} failure(s) carry no source address and are not in any row"
        if status == "pass":
            status, why = "unknown", note
        why = "; ".join(filter(None, [why, note]))
    out.append(_check("failed_login_sources", ctx, status, why, th1, q_all, rows, n_all))

    # 2. spray then success
    rows2, nosrc = spray_then_success(evs, s)
    th2 = {**th1, "FAZ_AUTH_SUCCESS_WINDOW_MINUTES": s.FAZ_AUTH_SUCCESS_WINDOW_MINUTES}
    status, why = settle("fail" if rows2 else None, q_all)
    if nosrc and status == "pass":
        status, why = (
            "unknown",
            f"{nosrc} success event(s) carry no source address: they could not be joined to failures",
        )
    out.append(_check("spray_then_success", ctx, status, why, th2, q_all, rows2, n_all))

    # 3. user failures
    rows3 = user_rows(evs, s)
    status, why = settle("warn" if any(r["label"] == "brute_force" for r in rows3) else None, q_all)
    out.append(
        _check(
            "user_failures",
            ctx,
            status,
            why,
            {"FAZ_AUTH_MIN_FAILURES": s.FAZ_AUTH_MIN_FAILURES},
            q_all,
            rows3,
            n_all,
        )
    )

    # 4. half-open IKE
    th4 = {"FAZ_AUTH_HALF_OPEN_MIN": s.FAZ_AUTH_HALF_OPEN_MIN}
    if (why := _applies("half_open_ike", ctx)) or ctx.vpn is None:
        out.append(_skip("half_open_ike", ctx, why or "no VPN read", th4))
    else:
        q = quality([ctx.vpn], ctx.cov)
        rows4 = half_open_rows(evs, s)
        status, why = settle("warn" if any(r["label"] == "half_open" for r in rows4) else None, q)
        nosrc4 = sum(e.half_open and not e.src for e in evs)
        if nosrc4:  # counted, never dropped: a pass cannot stand on events that have no row
            note = f"{nosrc4} half-open failure(s) carry no source address and are not in any row"
            status, why = (
                ("unknown", note)
                if status == "pass"
                else (status, f"{why}; {note}" if why else note)
            )
        out.append(_check("half_open_ike", ctx, status, why, th4, q, rows4, ctx.vpn.rows_read))

    # 5. new country
    th5 = {"FAZ_AUTH_BASELINE_MIN_LOGINS": s.FAZ_AUTH_BASELINE_MIN_LOGINS}
    if why := _applies("new_country", ctx):
        out.append(_skip("new_country", ctx, why, th5))
    elif ctx.vpn is None:
        out.append(_skip("new_country", ctx, "no VPN read", th5))
    else:
        out.append(_new_country(ctx, evs, th5))

    # 6. concurrent sessions
    if why := _applies("concurrent_sessions", ctx):
        out.append(_skip("concurrent_sessions", ctx, why, {}))
    elif ctx.vpn is None:
        out.append(_skip("concurrent_sessions", ctx, "no VPN read", {}))
    else:
        q = quality([ctx.vpn], ctx.cov)
        rows6, unobs = concurrent_rows(evs)
        if rows6 is None:
            out.append(
                _check("concurrent_sessions", ctx, "unknown", unobs, {}, q, [], ctx.vpn.rows_read)
            )
        else:
            status, why = settle("warn" if rows6 else None, q)
            out.append(
                _check("concurrent_sessions", ctx, status, why, {}, q, rows6, ctx.vpn.rows_read)
            )

    # 7. admin outside management ranges
    th7 = {"management_ranges": len(ctx.mgmt)}
    if why := _applies("admin_non_management", ctx):
        out.append(_skip("admin_non_management", ctx, why, th7))
    elif not len(ctx.mgmt):
        out.append(
            _skip(
                "admin_non_management",
                ctx,
                "no management ranges configured "
                "(FAZ_AUTH_MGMT_RANGES or management_ranges): nothing to compare against",
                th7,
            )
        )
    elif ctx.admin is None:
        out.append(_skip("admin_non_management", ctx, "no admin read", th7))
    else:
        q = quality([ctx.admin], ctx.cov)
        rows7, logins, unplaced = admin_rows(evs, ctx.mgmt)
        hit = "fail" if any(r["outcome"] == "success" for r in rows7) else "warn" if rows7 else None
        status, why = settle(hit, q)
        if unplaced:
            note = f"{unplaced} of {logins} admin login(s) carry no readable source address"
            if status == "pass":
                status, why = "unknown", note
            else:
                why = "; ".join(filter(None, [why, note]))
        out.append(
            _check("admin_non_management", ctx, status, why, th7, q, rows7, ctx.admin.rows_read)
        )
    return out, extra


def _new_country(ctx: Ctx, evs: list[AEv], th: dict[str, Any]) -> AuthCheck:
    assert ctx.vpn is not None
    win = (
        f"{ctx.main.time_range} against baseline {ctx.base.win.time_range}"
        if ctx.base
        else ctx.main.time_range
    )
    reads = [ctx.vpn, *([ctx.base] if ctx.base else [])]
    q = quality(reads, ctx.cov)
    succ = [e for e in evs if e.outcome == "success" and e.vtype != "admin"]
    if ctx.base is None:
        return _check(
            "new_country",
            ctx,
            "unknown",
            ctx.base_note or "no baseline window",
            th,
            q,
            [],
            ctx.vpn.rows_read,
            win,
        )
    if ctx.base.incomplete:
        return _check(
            "new_country", ctx, "unknown",
            "the baseline read is not complete, so a country missing from it proves nothing: "
            + "; ".join(ctx.base.incomplete),
            th, q, [], ctx.vpn.rows_read, win,
        )  # fmt: skip
    if succ and not any(_country(e.country) for e in succ):
        chk = _check(
            "new_country", ctx, "unknown",
            f"no srccountry on the {len(succ)} successful login event(s): a new country cannot "
            "be judged (field not verified on VPN events; no offline country source is built, #32)",
            th, replace(q, ok=False, exactness="lower_bound"), [], ctx.vpn.rows_read, win,
        )  # fmt: skip
        chk.unassessed_events = len(succ)
        return chk
    rows, not_new, unassessed = new_country_rows(ctx, evs)
    new = [r for r in rows if r["label"] == "new_country"]
    users = {r["user"] for r in rows if r["label"] in UNASSESSED}
    note = (
        f"{unassessed} successful login(s) could not be assessed"
        + (f" ({len(users)} user(s): insufficient baseline or no srccountry)" if users else "")
        if unassessed
        else ""
    )
    if unassessed:  # an unassessable login is never a clean one
        q = replace(
            q,
            ok=False,
            why=q.why or note,
            exactness="lower_bound" if q.exactness == "exact" else q.exactness,
        )
    why: str | None
    if any(r["failures_from_same_source"] for r in new):
        status, why = "warn", "new country together with failures from the same source"
    elif unassessed:
        status = "unknown"
        why = (
            f"{len(new)} user(s) with a new country (advisory); {note}"
            if new
            else f"no new country found among the logins that could be assessed; {note}"
        )
    elif new:
        status, why = "info", "advisory: a new country alone is not a finding (travelling users)"
    else:
        status, why = settle(None, q)
        if status == "pass" and not succ:
            why = "no successful VPN login with a user in the window"
    if note and status == "warn":
        why = f"{why}; {note}"
    if not q.ok and status in ("warn", "info"):
        why = f"{why}; lower bound: {q.why}"
    chk = _check("new_country", ctx, status, why, th, q, rows, ctx.vpn.rows_read, win)
    chk.unassessed_events = unassessed
    return chk


def by_type_counts(full: dict[str, list[dict[str, Any]]]) -> dict[str, dict[str, int]]:
    """Totals per VPN type from the full row sets (not the listed rows, so top_n and the
    result cap never change them)."""
    zero = {"failed_logins": 0, "failed_sources": 0, "flagged_sources": 0,
            "successes_after_failures": 0, "new_country": 0}  # fmt: skip
    out: dict[str, dict[str, int]] = {}
    for row in full.get("failed_login_sources", []):
        t = out.setdefault(row["vpn_type"], dict(zero))
        t["failed_logins"] += row["failures"]
        t["failed_sources"] += 1
        t["flagged_sources"] += row["label"] != "below_threshold"
    for row in full.get("spray_then_success", []):
        out.setdefault(row["vpn_type"], dict(zero))["successes_after_failures"] += 1
    for row in full.get("new_country", []):
        if row["label"] == "new_country":
            out.setdefault(row["vpn_type"], dict(zero))["new_country"] += 1
    return out


# --------------------------------------------------------------------- #
# the abuse feed                                                        #
# --------------------------------------------------------------------- #


def build_feed(
    rows: list[dict[str, Any]], q: Quality, ctx: Ctx, rules: ExclusionRules
) -> list[dict[str, Any]]:
    """Failed-login sources as ``abuse_candidates`` signals, one entry per address. The
    classification is on the plaintext address; only addresses ever reach a provider."""
    by: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by.setdefault(safe_text(r["srcip"]), []).append(r)  # never echo an unparsable value
    out: list[dict[str, Any]] = []
    for ip, rs in by.items():
        failures = sum(r["failures"] for r in rs)
        users = sum(r["distinct_users"] for r in rs)  # per type; the same user may recur
        flagged = any(r["label"] != "below_threshold" for r in rs)
        excl = rules.reason(ip)
        reason = excl[0] if excl else None if flagged else "below_threshold"
        sig = AbuseSignal(
            id="auth_failures", kind="auth", available=True,
            value={
                "failures": failures, "distinct_users_max_per_type": max(r["distinct_users"] for r in rs),
                "distinct_users_sum_over_types": users,
                "by_vpn_type": {r["vpn_type"]: r["failures"] for r in rs},
                "labels": {r["vpn_type"]: r["label"] for r in rs},
            },
            exactness="exact" if q.ok else "lower_bound",
            coverage=q.coverage if q.coverage in ("covered", "coverage_limited", "unmeasured") else "unmeasured",  # type: ignore[arg-type]
            query=Q["failed_login_sources"], window=ctx.main.time_range, subscore=None, weight=0,
            points=0.0, fired=flagged and reason is None,
        )  # fmt: skip
        out.append(
            {
                "srcip": ip,
                **addr_class(ip),
                "eligible": reason is None,
                "ineligible_reason": reason,
                "vpn_types": sorted({r["vpn_type"] for r in rs}),
                "signal": sig.model_dump(),
            }
        )
    out.sort(key=lambda f: (not f["eligible"], -f["signal"]["value"]["failures"], f["srcip"]))
    return out


# --------------------------------------------------------------------- #
# finalise                                                              #
# --------------------------------------------------------------------- #


def _derive(r: AuthAnomaliesResult, base: dict[str, Any]) -> None:
    """Everything that depends on the rows that remain, in one place."""
    cap_cut = 0
    for c in r.checks:
        c.evidence_total = base["totals"][c.id]
        c.evidence_trimmed = c.evidence_total - len(c.evidence)
        cap_cut += base["planned"][c.id] - len(c.evidence)
    feed = r.abuse_feed
    feed["sources_total"] = base["feed_total"]
    feed["sources_listed"] = len(feed["sources"])
    feed["eligible_total"] = base["feed_eligible"]
    feed["eligible_listed"] = sum(f["eligible"] for f in feed["sources"])
    cap_cut += base["feed_planned"] - len(feed["sources"])
    counting = [c for c in r.checks if c.status not in ("skipped", "info")]
    r.counts = {
        s: sum(c.status == s for c in r.checks)
        for s in ("fail", "warn", "unknown", "pass", "info", "skipped")
    }
    present = [s for s in SEVERITY if any(c.status == s for c in counting)]
    known = [s for s in present if s != "unknown"]
    r.overall = max(present, key=SEVERITY.__getitem__) if present else "unknown"
    r.overall_known = max(known, key=SEVERITY.__getitem__) if known else "unknown"
    r.checks_measured = sum(c.status in ("pass", "warn", "fail") for c in r.checks)
    r.warnings = list(base["warnings"])
    if cap_cut:
        r.warnings.append(
            f"{cap_cut} row(s) were dropped to fit FAZ_MAX_RESULT_BYTES (see evidence_trimmed and "
            "abuse_feed.sources_total)."
        )
    r.partial = bool(
        cap_cut
        or base["fetch_partial"]
        or any(
            c.status != "skipped" and (c.exactness != "exact" or c.coverage != "covered")
            for c in r.checks
        )
    )
    lines = [
        f"overall {r.overall} (known checks only: {r.overall_known}); "
        + ", ".join(f"{n} {s}" for s, n in r.counts.items() if n)
        + ". unknown, info and skipped are not clean."
    ]
    for c in r.checks:
        if c.status in ("fail", "warn") or (c.status == "info" and c.evidence_total):
            lines.append(
                f"{c.id}: {c.status}, {c.evidence_total} row(s)"
                + (f" ({c.reason})" if c.reason else "")
            )
    lines.append(
        f"abuse_feed: {feed['eligible_total']} eligible of {feed['sources_total']} failed-login "
        "source(s); non-public and excluded addresses are never eligible."
    )
    if r.partial:
        lines.append(
            "partial: a read was incomplete, a device was not covered, or rows were trimmed."
        )
    idle = [c.id for c in r.checks if c.status == "skipped"]
    if idle:
        lines.append("skipped, not assessed: " + ", ".join(idle) + ".")
    lines.append(f"queries {r.queries_used}/{r.queries_max}.")
    r.summary = lines


def _finalise(r: AuthAnomaliesResult, base: dict[str, Any], cap: int) -> None:
    """Drop the longest evidence list's last row until the result fits, deriving after each cut."""
    _derive(r, base)
    if not cap:
        return
    limit = int(cap * CAP_HEADROOM)
    while len(r.model_dump_json()) > limit:
        lists = [c.evidence for c in r.checks if c.evidence]
        if r.abuse_feed["sources"]:
            lists.append(r.abuse_feed["sources"])
        if not lists:
            break
        max(lists, key=len).pop()
        _derive(r, base)


# --------------------------------------------------------------------- #
# run                                                                   #
# --------------------------------------------------------------------- #


def _check_params(params: AuthAnomaliesParams) -> Nets:
    if params.window is not None and params.last_hours is not None:
        raise SkillParamError("window and last_hours are mutually exclusive: pass one")
    items = []
    for i, raw in enumerate(params.management_ranges):
        try:
            items.append(str(parse_network(raw)))
        except ValueError as exc:
            raise SkillParamError(f"management_ranges[{i}] is not an IP address or CIDR") from exc
    return Nets(items)


async def run_auth_anomalies(params: AuthAnomaliesParams) -> AuthAnomaliesResult:
    """Read VPN and admin login events for one ADOM and report authentication anomalies."""
    from fortianalyzer_mcp.tools import log_tools
    from fortianalyzer_mcp.utils.config import get_settings
    from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

    extra_mgmt = _check_params(params)
    s = get_settings()
    client = log_tools._get_client()
    await client.ensure_connected()
    tz = await client.get_system_timezone()
    adom = validate_adom(params.adom or get_default_adom())
    main = _resolve_window(params, tz, s.FAZ_AUTH_WINDOW_HOURS, _utcnow())
    want = params.vpn_type
    need_vpn, need_admin = want != "admin", want in (None, "admin")
    warnings: list[str] = []

    # The baseline: explicit, or the FAZ_AUTH_BASELINE_HOURS before the window.
    base_win: Window | None = None
    base_note: str | None = None
    base_source = "explicit" if params.baseline else "default"
    if not need_vpn:
        base_note = "vpn_type=admin: no VPN logins are read"
    else:
        try:
            if params.baseline:
                base_win = build_comparison_windows(
                    "explicit", faz_tz=tz, before=params.baseline, after=main.time_range
                ).by_role("before")
                if _utc_epoch(base_win.end, tz) > _utc_epoch(main.start, tz):
                    raise SkillParamError(
                        "baseline must end at or before the window start, or the logins being "
                        "judged would be part of their own history"
                    )
            else:
                base_win = build_comparison_windows(
                    "around_change", faz_tz=tz, change_time=main.start,
                    length=timedelta(hours=s.FAZ_AUTH_BASELINE_HOURS),
                ).by_role("before")  # fmt: skip
        except ValueError as exc:
            if params.baseline:
                raise SkillParamError(f"baseline: {exc}") from exc
            base_note = f"the default baseline window could not be built: {exc}"

    wins = {"main": main, **({"baseline": base_win} if base_win else {})}
    n = len(wins)
    cov_each = max(3, min(MAX_QUERY_BUDGET, params.query_budget // (2 * n)))
    budget = Budget(max(1, params.query_budget - cov_each * n))
    fetch = Fetch(budget, params.timeout, log_tools.LOGSEARCH_CONCURRENCY_LIMIT)

    verified, unverified = await field_check(fetch, adom, (*AUTH_FIELDS, "ui"))
    unverified += [
        "action and status values: tunnel-up, ssl-login-fail, XAuth/EAP/IKE wording in reason and "
        "msg; admin login action login with status success|failed|locked_out (only failed and "
        "locked_out come from identity_profile): docs/probes/2026-12-vpn-event-fields-PLAN.md",
        "IKEv1 and IKEv2 events may differ in field and wording: not measured",
    ]
    skip_opt = set() if verified is None else {f for f in OPTIONAL_FIELDS if f not in verified}
    vfields = [f for f in AUTH_FIELDS if f not in skip_opt]
    afields = [f for f in ADMIN_FIELDS if f not in skip_opt]
    cap = int(s.FAZ_AUTH_MAX_EVENT_ROWS)
    vpn_f = FilterCondition(field="subtype", op="eq", value="vpn")
    jobs: dict[str, Any] = {}
    if need_vpn:
        jobs["vpn"] = read_set(
            fetch, adom, params.device, main, "vpn_events", "main", [vpn_f], vfields, cap,
            params.timeout, tz, lambda row, t: from_vpn(classify(row, t, s)),
        )  # fmt: skip
        if base_win:
            jobs["base"] = read_set(
                fetch, adom, params.device, base_win, "baseline_logins", "baseline",
                [vpn_f, FilterCondition(field="action", op="in", value=list(UP_ACTIONS))],
                vfields, cap, params.timeout, tz, lambda row, t: from_vpn(classify(row, t, s)),
            )  # fmt: skip
    if need_admin:
        jobs["admin"] = read_set(
            fetch, adom, params.device, main, "admin_logins", "main",
            [
                FilterCondition(field="subtype", op="eq", value="system"),
                FilterCondition(field="action", op="eq", value="login"),
            ],
            afields, cap, params.timeout, tz, from_admin,
        )  # fmt: skip
    got = dict(zip(jobs, await asyncio.gather(*jobs.values()), strict=True))

    # Coverage for every device that logged a login event, per window.
    devices_by_role: dict[str, set[str]] = {"main": set(), "baseline": set()}
    for r in got.values():
        devices_by_role[r.role] |= {e.dev for e in r.events}
    devices = sorted(set().union(*devices_by_role.values()))
    reports, failures, skipped, cov_used = await measure_coverage(
        client, adom, wins, devices, cov_each, params.coverage_bucket_hours or 4, tz,
        params.timeout, warnings
    )  # fmt: skip
    cov: Cov = {
        role: {
            d: device_coverage(d, reports.get(role), failures.get(role), skipped)
            for d in sorted(devices_by_role[role] | (set(devices) if role == "baseline" else set()))
        }
        for role in wins
    }

    evs: list[AEv] = []
    for key in ("vpn", "admin"):
        if key in got:
            evs += got[key].events
    if want is not None:
        evs = [e for e in evs if e.vtype == want]
    evs.sort(key=lambda e: e.t)  # stable: ties keep response order, and every check handles ties
    mgmt = Nets([*s.FAZ_AUTH_MGMT_RANGES, *[str(n_) for n_ in extra_mgmt.nets]])
    ctx = Ctx(
        s,
        main,
        got.get("vpn"),
        got.get("admin"),
        got.get("base"),
        base_note,
        cov,
        mgmt,
        want,
        params.top_n,
        evs,
    )
    checks, extra = build_checks(ctx)

    rules = ExclusionRules(
        Nets([]), Nets(s.FAZ_ABUSE_ALLOWLIST), Nets(s.FAZ_ABUSE_OWN_RANGES),
        Nets(s.FAZ_ABUSE_CUSTOMER_RANGES), Nets(s.FAZ_ABUSE_PARTNER_RANGES),
        Nets(s.FAZ_ABUSE_CDN_RANGES), abuse_providers.exclusion_providers(), set(),
    )  # fmt: skip
    feed_all = build_feed(extra["sources"], extra["q"], ctx, rules)
    if rules.failed_providers:
        warnings.append(
            f"{len(rules.failed_providers)} exclusion provider(s) failed: shared infrastructure may "
            "not be fully excluded from abuse_feed"
        )

    fetch_partial = False
    for r in got.values():
        if r.errored:
            fetch_partial = True
        for m in r.incomplete:
            warnings.append(f"{r.name}: {m}; read treated as incomplete")
            fetch_partial = True
        if r.zone_assumed:
            warnings.append(f"{r.name}: FAZ time zone unknown, naive event times read as UTC")
        if r.out_of_window:
            warnings.append(f"{r.name}: {r.out_of_window} row(s) outside the window were ignored")
    excluded = Counter[str]()
    for r in got.values():
        if r.role == "main":
            excluded += r.excluded
    by_type = by_type_counts(ctx.full)

    base = {
        "totals": {c.id: c.evidence_total for c in checks},
        "planned": {c.id: len(c.evidence) for c in checks},
        "feed_total": len(feed_all),
        "feed_eligible": sum(f["eligible"] for f in feed_all),
        "feed_planned": min(FEED_CAP, len(feed_all)),
        "warnings": warnings,
        "fetch_partial": fetch_partial,
    }
    result = AuthAnomaliesResult(
        adom=adom,
        window={
            "start": main.start,
            "end": main.end,
            "elapsed_hours": round(main.elapsed_hours, 2),
            "timezone": str(tz) if tz else "unknown",
            "tz_known": tz is not None,
        },
        baseline=(
            {
                "start": base_win.start,
                "end": base_win.end,
                "elapsed_hours": round(base_win.elapsed_hours, 2),
                "source": base_source,
            }
            if base_win
            else {"status": "not_read", "reason": base_note}
        ),
        scope={
            "device_scoped": params.device is not None,
            "adom_fan_out": False,
            "vpn_type_filter": want,
            "excluded_events": dict(excluded),
            "excluded_events_note": "site-to-site and ADVPN events are vpn_health's, not analysed here",
        },
        thresholds={
            k: getattr(s, k)
            for k in (
                "FAZ_AUTH_WINDOW_HOURS",
                "FAZ_AUTH_BASELINE_HOURS",
                "FAZ_AUTH_MIN_FAILURES",
                "FAZ_AUTH_SPRAY_MIN_USERS",
                "FAZ_AUTH_HALF_OPEN_MIN",
                "FAZ_AUTH_SUCCESS_WINDOW_MINUTES",
                "FAZ_AUTH_BASELINE_MIN_LOGINS",
                "FAZ_AUTH_MAX_EVENT_ROWS",
            )
        }
        | {"top_n": params.top_n, "management_ranges": len(mgmt)},  # fmt: skip
        definitions=DEFINITIONS,
        rollup_rule=ROLLUP_RULE,
        overall="unknown",
        overall_known="unknown",
        checks_measured=0,
        counts={},
        by_vpn_type=by_type,
        checks=checks,
        abuse_feed={
            "format": "abuse_candidates AbuseSignal (id auth_failures, kind auth, weight 0)",
            "handoff": "pass the srcip of eligible entries to abuse_candidates as `sources`; they "
            "still go through its exclusions and denied-traffic threshold",
            "sources": feed_all[:FEED_CAP],
        },
        reads=[
            {
                "name": r.name,
                "window": r.win.time_range,
                "rows_read": r.rows_read,
                "pages": r.pages,
                "appliance_total": r.total,
                "complete": not r.incomplete,
                "incomplete": r.incomplete,
            }
            for r in got.values()
        ],
        not_available=[
            {
                "input": "asn",
                "reason": "ASN enrichment is not built (#32): new ASN is not assessed",
            },
            {
                "input": "country_source",
                "reason": "country comes only from srccountry on the event rows; no offline country source exists",
            },
            {"input": "adom_fan_out", "reason": "one ADOM per call (#22)"},
            {
                "input": "enrichment_providers",
                "reason": "only exclusion providers see addresses; no username is ever sent to a provider",
            },
        ],
        unverified=unverified,
        summary=[],
        queries_used=budget.used + cov_used,
        queries_max=params.query_budget,
        partial=False,
    )
    _finalise(result, base, skill_cap(s.FAZ_MAX_RESULT_BYTES))
    return result


__all__ = ["run_auth_anomalies"]
