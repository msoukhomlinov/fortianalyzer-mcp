"""``abuse_candidates``: which public sources are good block-list candidates? Read-only.

A ranked, evidence-backed list of public source addresses from one ADOM's logs. Nothing is
written to any device. ``export`` renders the final candidates as text (``abuse_export``, #30).

Pipeline, in order:

1. **Coverage.** ``log_coverage`` over the window. A gap labels every affected count
   ``coverage_limited`` and the persistence check never reads a zero in a gap as absence.
2. **Discovery.** One bounded ``sample_by srcip`` read (at most 1000 rows) of denied traffic.
   The exact route does not exist: FortiView ``top-sources`` only filters on ``srcip``
   (``VIEW_FILTER_FIELDS``, ``docs/probes/2026-07-fortiview-surface.md``), so "top denied
   sources" cannot be asked of it. The sample is labelled bounded and the result is
   ``partial`` when it did not cover every denied row.
3. **Exclusions, before any scoring and before any per-candidate query.** Non-public
   addresses (private, CGNAT, loopback, link-local, multicast, bogon, reserved,
   documentation, ULA; IPv4-mapped, 6to4 and NAT64 are read as the IPv4 address they
   carry), the caller's ``exclude``, the operator allow-list, own, customer and partner
   ranges, CDN and cloud ranges (operator list and provider seam). Each is reported under
   ``excluded`` with its reason. Classification is done on the plaintext address the
   appliance returned, before masking runs on the result; a masked token is never
   classified. A final guard re-checks every candidate and drops a non-public one.
4. **Exact denied count** per surviving top-N source (the count matrix), then **signals**
   per candidate in rank order, each under the one query budget.
5. **Score**: ``weight * subscore`` per available signal, summed, weights echoed in the
   output. An unavailable signal contributes nothing and is listed: it neither lowers nor
   raises any other signal, and the bands compare the absolute score, never a share of
   what was available.
6. **Bands.** ``high`` needs the score and at least two independent signal classes
   (volume, breadth, persistence, threat). Reputation and the accepted-session context are
   not classes. No class: ``low``. UDP-only single-port evidence: ``low`` (source addresses
   on UDP can be spoofed).
7. One finalise step after result-cap trimming recomputes everything derived (counts,
   summary, partial, warnings) from the structure that remains.

Not confirmed on a real appliance: the denied ``action`` value (``deny``), the traffic
``proto`` field values (``17`` is UDP), attack ``severity`` spellings, and the ``srcip``
filter on the ``attack`` log type.
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.query.matrix import MATRIX_MAX_VALUES, run_count_matrix
from fortianalyzer_mcp.result_cap import skill_cap
from fortianalyzer_mcp.skills import abuse_providers
from fortianalyzer_mcp.skills.compare import Budget, Fetch, Meas
from fortianalyzer_mcp.skills.handlers import SkillParamError
from fortianalyzer_mcp.skills.models import (
    AbuseCandidate,
    AbuseCandidatesParams,
    AbuseCandidatesResult,
    AbuseExcluded,
    AbuseNotAssessed,
    AbuseSignal,
)
from fortianalyzer_mcp.skills.posture_security import (
    ACCEPTED_ACTIONS,
    CAP_HEADROOM,
    MAX_SAMPLE_ROWS,
    Ctx,
    _buckets,
    _count,
    _why,
)
from fortianalyzer_mcp.skills.posture_security import _window as _resolve_window
from fortianalyzer_mcp.utils.comparison_windows import is_unambiguous
from fortianalyzer_mcp.utils.ipcanon import parse_address, parse_network, safe_text
from fortianalyzer_mcp.utils.log_clock import _instant
from fortianalyzer_mcp.utils.log_coverage import CoverageReport, log_coverage
from fortianalyzer_mcp.utils.responses import redact

#: Traffic ``action`` values counted as denied. Unconfirmed beyond ``deny``.
DENIED_ACTIONS = ("deny",)
TS_FMT = "%Y-%m-%d %H:%M:%S"

# --------------------------------------------------------------------- #
# scoring constants (echoed in every result under ``scoring``)           #
# --------------------------------------------------------------------- #

W_DENIED, W_DESTINATIONS, W_PERSISTENCE, W_IPS, W_ACCEPTED, W_REPUTATION = 25, 20, 20, 20, 5, 10
WEIGHTS = {
    "denied_sessions": W_DENIED,
    "destinations": W_DESTINATIONS,
    "persistence": W_PERSISTENCE,
    "ips_events": W_IPS,
    "accepted_sessions": W_ACCEPTED,
    "reputation": W_REPUTATION,
}
KINDS = {
    "denied_sessions": "volume",
    "destinations": "breadth",
    "persistence": "persistence",
    "ips_events": "threat",
    "accepted_sessions": "context",
    "reputation": "reputation",
}
#: Independent signal classes; the two-class rule counts these only.
CLASSES = ("volume", "breadth", "persistence", "threat")
#: A class fires at this subscore.
FIRES_AT = 0.5
#: Denied rows per elapsed hour at which the volume subscore reaches 1.
VOLUME_FULL_PER_HOUR = 5.0
#: Distinct destination addresses / ports at which the breadth subscore reaches 1.
BREADTH_FULL_DSTIPS, BREADTH_FULL_DSTPORTS = 20, 5
SEVERITY_SCORE = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.25, "info": 0.1}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
#: Scored when events exist but their severity could not be read.
UNKNOWN_SEVERITY_SCORE = SEVERITY_SCORE["low"]
#: Persistence needs this many measured sub-windows, and at least half of them.
PERSISTENCE_MIN_SUBWINDOWS = 3
MIN_SUBWINDOW_HOURS = 1.0
MAX_EVIDENCE = 50
COVERAGE_BUCKET_HOURS = 1
TOP_DST = 5
UDP_VALUES = ("17", "udp")
TCP_VALUES = ("6", "tcp")
UNAVAILABLE_RULE = (
    "An unavailable signal contributes 0 points and is listed under not_assessed or in the "
    "candidate's signals; it does not change any other signal's points and the bands compare "
    "the absolute score, so a signal becoming available later only adds its own points."
)
RULES = [
    "high needs score >= FAZ_ABUSE_BAND_HIGH and at least two independent signal classes "
    "(volume, breadth, persistence, threat); with one class the band is medium",
    "no signal class fired: the band is low (reputation and accepted sessions are never classes)",
    "UDP-only evidence on a single destination port: the band is capped at low (spoofing risk)",
    "an exclusion provider that failed: the band is capped at medium (shared infrastructure unchecked)",
]

# --------------------------------------------------------------------- #
# address classification (plaintext only)                                #
# --------------------------------------------------------------------- #

_BOGONS: tuple[tuple[Any, str], ...] = tuple(
    (ipaddress.ip_network(n), why)
    for n, why in (
        ("0.0.0.0/8", "unspecified"),
        ("10.0.0.0/8", "private"),
        ("100.64.0.0/10", "cgnat"),
        ("127.0.0.0/8", "loopback"),
        ("169.254.0.0/16", "link_local"),
        ("172.16.0.0/12", "private"),
        ("192.0.0.0/24", "reserved"),
        ("192.0.2.0/24", "documentation"),
        ("192.88.99.0/24", "reserved"),
        ("192.168.0.0/16", "private"),
        ("198.18.0.0/15", "reserved"),
        ("198.51.100.0/24", "documentation"),
        ("203.0.113.0/24", "documentation"),
        ("224.0.0.0/4", "multicast"),
        ("240.0.0.0/4", "reserved"),
        ("::1/128", "loopback"),
        ("::/128", "unspecified"),
        ("::/8", "reserved"),
        ("2001::/32", "reserved"),
        ("2001:db8::/32", "documentation"),
        ("3fff::/20", "documentation"),
        ("64:ff9b:1::/48", "reserved"),
        ("fc00::/7", "ula"),
        ("fe80::/10", "link_local"),
        ("fec0::/10", "reserved"),
        ("ff00::/8", "multicast"),
    )
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _unwrap(ip: Any) -> Any:
    """The IPv4 address an IPv4-mapped, 6to4 or NAT64 IPv6 address carries, else the address."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def _parse(value: Any) -> Any | None:
    try:
        return parse_address(value)
    except ValueError:
        return None


def classify_address(value: Any) -> tuple[str, str]:
    """``("public", "")``, ``("non_public", why)`` or ``("unparsable", "")``.

    ``why`` is private, cgnat, loopback, link_local, multicast, unspecified, documentation,
    ula or reserved. Anything the stdlib does not call globally routable is non-public.
    """
    ip = _parse(value)
    if ip is None:
        return "unparsable", ""
    ip = _unwrap(ip)
    for net, why in _BOGONS:
        if ip.version == net.version and ip in net:
            return "non_public", why
    if ip.is_multicast or not ip.is_global:
        return "non_public", "reserved"
    return "public", ""


class Nets:
    """A list of addresses and CIDRs; ``hit`` says whether an address is inside one."""

    def __init__(self, items: list[str]) -> None:
        self.nets = [parse_network(i) for i in items]

    def __len__(self) -> int:
        return len(self.nets)

    def hit(self, value: Any) -> bool:
        ip = _parse(value)
        if ip is None:
            return False
        for cand in {ip, _unwrap(ip)}:
            if any(cand.version == n.version and cand in n for n in self.nets):
                return True
        return False


def _utcnow() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------------------------- #
# exclusions                                                              #
# --------------------------------------------------------------------- #


@dataclass
class ExclusionRules:
    caller: Nets
    allowlist: Nets
    own: Nets
    customer: Nets
    partner: Nets
    cdn: Nets
    providers: list[Any]
    failed_providers: set[str]

    def reason(self, value: str) -> tuple[str, str] | None:
        """``(reason, detail)`` when the source must be left out, else None. Order matters:
        an address that cannot be a candidate at all is reported as such first."""
        kind, why = classify_address(value)
        if kind == "unparsable":
            return "unparsable", "not an IP address"
        if kind == "non_public":
            return "non_public", why
        for reason, nets in (
            ("caller_exclude", self.caller),
            ("allowlist", self.allowlist),
            ("own_range", self.own),
            ("customer_range", self.customer),
            ("partner", self.partner),
            ("cdn", self.cdn),
        ):
            if nets.hit(value):
                return reason, "operator list" if reason == "cdn" else ""
        for p in self.providers:
            try:
                hit = p.classify(value)
            except Exception:  # noqa: BLE001 - one provider failing never fails the run
                self.failed_providers.add(str(getattr(p, "name", "provider")))
                continue
            if hit is not None:
                return "cdn", f"{hit.reason}: {hit.list_name or p.name}"
        return None


def build_rules(s: Any, caller: Nets) -> ExclusionRules:
    """The one rule set, for scoring and for export."""
    return ExclusionRules(
        caller,
        Nets(s.FAZ_ABUSE_ALLOWLIST),
        Nets(s.FAZ_ABUSE_OWN_RANGES),
        Nets(s.FAZ_ABUSE_CUSTOMER_RANGES),
        Nets(s.FAZ_ABUSE_PARTNER_RANGES),
        Nets(s.FAZ_ABUSE_CDN_RANGES),
        abuse_providers.exclusion_providers(),
        set(),
    )


# --------------------------------------------------------------------- #
# windows                                                                 #
# --------------------------------------------------------------------- #


@dataclass(frozen=True)
class Sub:
    start: str
    end: str
    measurable: bool  # False: a boundary falls in a clock change

    @property
    def time_range(self) -> str:
        return f"{self.start}|{self.end}"


def split_window(start: str, end: str, n: int, tz: Any) -> list[Sub]:
    """``n`` equal sub-windows of the UTC span between two FAZ-local naive strings."""
    s_naive, e_naive = datetime.strptime(start, TS_FMT), datetime.strptime(end, TS_FMT)
    s_utc, e_utc = _instant(s_naive, tz), _instant(e_naive, tz)
    step = (e_utc - s_utc) / n
    edges: list[tuple[str, bool]] = [(start, True)]
    for i in range(1, n):
        at = (s_utc + step * i).replace(microsecond=0)
        local = (at.astimezone(tz) if tz else at).replace(tzinfo=None)
        edges.append((local.strftime(TS_FMT), is_unambiguous(local, tz)))
    edges.append((end, True))
    return [Sub(edges[i][0], edges[i + 1][0], edges[i][1] and edges[i + 1][1]) for i in range(n)]


def _overlaps_gap(sub: Sub, report: CoverageReport | None) -> bool:
    if report is None:
        return True
    lo, hi = datetime.strptime(sub.start, TS_FMT), datetime.strptime(sub.end, TS_FMT)
    for g in report.gaps:
        try:
            g_lo, g_hi = datetime.strptime(g.start, TS_FMT), datetime.strptime(g.end, TS_FMT)
        except ValueError:
            return True  # an unreadable gap is treated as covering the sub-window
        if g_lo < hi and g_hi > lo:
            return True
    return False


# --------------------------------------------------------------------- #
# queries                                                                 #
# --------------------------------------------------------------------- #

DENIED = FilterCondition(field="action", op="in", value=list(DENIED_ACTIONS))
ACCEPTED = FilterCondition(field="action", op="in", value=list(ACCEPTED_ACTIONS))

Q_DISCOVERY = (
    f"traffic sample_by srcip, filters: action in denied ({MAX_SAMPLE_ROWS} rows max); "
    "FortiView top-sources cannot be filtered on action"
)
Q_DENIED = "traffic count_only per source (count matrix): srcip == <candidate>, action in denied"
Q_DST = (
    f"traffic sample_by dstip,dstport,proto ({MAX_SAMPLE_ROWS} rows max): srcip == <candidate>, "
    "action in denied"
)
Q_ATTACK = "attack count_only: srcip == <candidate>"
Q_SEVERITY = f"attack sample_by severity ({MAX_SAMPLE_ROWS} rows max): srcip == <candidate>"
Q_ACCEPTED = "traffic count_only: srcip == <candidate>, action in accepted"
Q_SUB = "traffic count_only per sub-window: srcip == <candidate>, action in denied"


def _src(ip: str) -> FilterCondition:
    return FilterCondition(field="srcip", op="eq", value=ip)


async def _sample_dims(
    ctx: Ctx, logtype: str, dims: list[str], filters: list[FilterCondition] | None
) -> tuple[dict[str, Any] | None, str | None]:
    from fortianalyzer_mcp.tools import log_tools

    return await ctx.fetch(
        log_tools.query_logs,
        adom=ctx.adom,
        logtype=logtype,
        device=ctx.device,
        time_range=ctx.tr,
        filters=filters,
        sample_by=dims,
        top_n=0,
        limit=MAX_SAMPLE_ROWS,
        timeout=ctx.timeout,
    )


# --------------------------------------------------------------------- #
# per-candidate signals                                                   #
# --------------------------------------------------------------------- #


@dataclass
class Frame:
    """What every candidate's signals share."""

    ctx: Ctx
    elapsed_hours: float
    coverage_state: str  # covered | coverage_limited | unmeasured
    report: CoverageReport | None
    subs: list[Sub]
    persistence_note: str | None


def _sig(
    id_: str, frame: Frame, query: str, *, window: str | None = None, **kw: Any
) -> AbuseSignal:
    kw.setdefault("available", True)
    kw.setdefault("exactness", "unavailable")
    return AbuseSignal(
        id=id_,
        kind=KINDS[id_],
        coverage=frame.coverage_state,  # type: ignore[arg-type]
        query=query,
        window=window or frame.ctx.tr,
        weight=WEIGHTS[id_],
        **kw,
    )


def _unavailable(id_: str, frame: Frame, query: str, reason: str, **kw: Any) -> AbuseSignal:
    return _sig(id_, frame, query, available=False, reason=reason, **kw)


def _exactness(m: Meas) -> str:
    return "exact" if m.exact else "lower_bound"


def sig_denied(frame: Frame, total: int | None, exact: bool, err: str | None) -> AbuseSignal:
    if total is None:
        return _unavailable("denied_sessions", frame, Q_DENIED, f"count failed: {_why(err)}")
    hours = max(frame.elapsed_hours, 1e-6)
    rate = total / hours
    sub = min(1.0, rate / VOLUME_FULL_PER_HOUR)
    note = None
    if frame.coverage_state != "covered":
        note = f"{frame.coverage_state}: the rate is over elapsed hours and may understate it"
    return _sig(
        "denied_sessions", frame, Q_DENIED,
        value={"denied_rows": total, "per_hour": round(rate, 4), "elapsed_hours": round(hours, 2)},
        exactness="exact" if exact else "lower_bound", subscore=round(sub, 4), reason=note,
    )  # fmt: skip


def sig_destinations(
    frame: Frame, res: dict[str, Any] | None, err: str | None
) -> tuple[AbuseSignal, bool]:
    """The destinations signal and whether the evidence is UDP-only on a single port."""
    if res is None:
        return _unavailable("destinations", frame, Q_DST, f"query failed: {_why(err)}"), False
    ips, ports = _buckets(res, "dstip"), _buckets(res, "dstport")
    if ips is None or ports is None:
        return _unavailable(
            "destinations", frame, Q_DST, "reply has no readable dstip/dstport breakdown"
        ), False
    protos = _buckets(res, "proto") or []
    udp = sum(h for v, h in protos if str(v).strip().lower() in UDP_VALUES)
    tcp = sum(h for v, h in protos if str(v).strip().lower() in TCP_VALUES)
    other = sum(h for v, h in protos) - udp - tcp
    udp_only = bool(protos) and udp > 0 and tcp == 0 and other == 0 and len(ports) == 1
    sub = max(
        min(1.0, len(ips) / BREADTH_FULL_DSTIPS), min(1.0, len(ports) / BREADTH_FULL_DSTPORTS)
    )
    exact = bool(res.get("is_exact"))

    def top(rows: list[tuple[Any, int]], key: str) -> list[dict[str, Any]]:
        return [{key: v, "hits": h} for v, h in sorted(rows, key=lambda vh: -vh[1])[:TOP_DST]]

    note = None if exact else "bounded sample: distinct counts are lower bounds"
    if not protos:
        note = "; ".join(filter(None, [note, "protocol not readable: UDP-only not assessed"]))
    return (
        _sig(
            "destinations",
            frame,
            Q_DST,
            value={
                "distinct_dstips": len(ips),
                "distinct_dstports": len(ports),
                "protocol_rows": {"udp": udp, "tcp": tcp, "other": other},
                "top_dstips": top(ips, "dstip"),
                "top_dstports": top(ports, "dstport"),
                "rows_examined": res.get("observed_hits"),
                "rows_total": res.get("total_hits"),
            },
            exactness="exact" if exact else "bounded_sample",
            subscore=round(sub, 4),
            reason=note,
        ),  # fmt: skip
        udp_only,
    )


def sig_ips(
    frame: Frame, count: Meas, sev_res: dict[str, Any] | None, sev_err: str | None
) -> AbuseSignal:
    if count.value is None:
        return _unavailable("ips_events", frame, Q_ATTACK, f"count failed: {_why(count.error)}")
    value: dict[str, Any] = {"events": count.value, "max_severity": None}
    if count.value == 0:  # a measured zero
        return _sig(
            "ips_events", frame, Q_ATTACK, value=value, exactness=_exactness(count), subscore=0.0
        )
    sev_note: str | None = None
    max_sev = None
    buckets = None if sev_res is None else _buckets(sev_res, "severity")
    if buckets is None:
        sev_note = (
            f"severity not read ({_why(sev_err) if sev_res is None else 'unreadable reply'}): "
            f"scored as {UNKNOWN_SEVERITY_SCORE}"
        )
    else:
        seen = {str(v).strip().lower() for v, h in buckets if h}
        max_sev = next((s for s in SEVERITY_ORDER if s in seen), None)
        value["severity_rows"] = {str(v): h for v, h in buckets}
        if max_sev is None:
            sev_note = f"no known severity in the reply: scored as {UNKNOWN_SEVERITY_SCORE}"
        elif not sev_res.get("is_exact"):  # type: ignore[union-attr]
            sev_note = "severity read from a bounded sample: at least this severity"
    value["max_severity"] = max_sev
    sub = SEVERITY_SCORE[max_sev] if max_sev else UNKNOWN_SEVERITY_SCORE
    return _sig(
        "ips_events", frame, Q_ATTACK + "; " + Q_SEVERITY, value=value,
        exactness=_exactness(count), subscore=sub, reason=sev_note,
    )  # fmt: skip


def sig_accepted(frame: Frame, m: Meas) -> AbuseSignal:
    if m.value is None:
        return _unavailable(
            "accepted_sessions", frame, Q_ACCEPTED, f"count failed: {_why(m.error)}"
        )
    return _sig(
        "accepted_sessions", frame, Q_ACCEPTED, value={"accepted_rows": m.value},
        exactness=_exactness(m), subscore=None,
    )  # fmt: skip


def sig_persistence(frame: Frame, counts: list[Meas]) -> AbuseSignal:
    qwin = f"{frame.subs[0].start}|{frame.subs[-1].end}" if frame.subs else frame.ctx.tr
    if not frame.subs:
        return _unavailable(
            "persistence", frame, Q_SUB, frame.persistence_note or "no sub-windows", window=qwin
        )
    rows = []
    present = absent = limited = unmeasured = 0
    for sub, m in zip(frame.subs, counts, strict=True):
        if m.value is None or not sub.measurable:
            state = "unmeasured"
            unmeasured += 1
        elif m.value > 0:
            state = "present"
            present += 1
        elif _overlaps_gap(sub, frame.report) or frame.coverage_state == "unmeasured":
            state = "no_logs_to_show_absence"  # a zero here may be a silent device
            limited += 1
        elif not m.exact:
            state = "unmeasured"
            unmeasured += 1
        else:
            state = "absent"
            absent += 1
        rows.append({"window": sub.time_range, "denied_rows": m.value, "state": state})
    measured = present + absent
    value = {
        "present": present, "measured": measured, "of": len(frame.subs),
        "absent": absent, "coverage_limited": limited, "unmeasured": unmeasured,
        "subwindows": rows,
    }  # fmt: skip
    need = max(PERSISTENCE_MIN_SUBWINDOWS, math.ceil(len(frame.subs) / 2))
    if measured < need:
        return _unavailable(
            "persistence", frame, Q_SUB,
            f"only {measured} of {len(frame.subs)} sub-windows could be read as present or "
            f"absent (need {need}); {limited} had no logs to show absence, {unmeasured} unmeasured",
            value=value, window=qwin,
        )  # fmt: skip
    exact = all(m.exact for m in counts if m.value is not None and m.value > 0)
    exact = exact and unmeasured == 0
    note = None
    if limited or unmeasured:
        note = f"{limited} sub-window(s) with a logging gap and {unmeasured} unmeasured are left out of n"
    return _sig(
        "persistence", frame, Q_SUB, value=value, window=qwin,
        exactness="exact" if exact else "lower_bound",
        subscore=round(present / measured, 4), reason=note,
    )  # fmt: skip


def sig_reputation(frame: Frame, verdict: Any | None, reason: str) -> AbuseSignal:
    q = "reputation providers: " + ", ".join(p.name for p in abuse_providers.reputation_providers())
    if verdict is None or verdict.score is None:
        return _unavailable("reputation", frame, q or "none registered", reason)
    return _sig(
        "reputation", frame, q, value={"label": verdict.label, "score": verdict.score},
        exactness="exact", subscore=round(min(1.0, max(0.0, float(verdict.score))), 4),
    )  # fmt: skip


async def gather_signals(
    frame: Frame, ip: str, denied: tuple[int | None, bool, str | None]
) -> tuple[dict[str, AbuseSignal], bool]:
    """Every signal for one source; the second value is UDP-only single-port evidence."""
    ctx = frame.ctx
    src = _src(ip)
    tasks: dict[str, Any] = {
        "attack": _count(ctx, "attack", [src]),
        "dst": _sample_dims(ctx, "traffic", ["dstip", "dstport", "proto"], [src, DENIED]),
    }
    for i, sub in enumerate(frame.subs):
        tasks[f"sub{i}"] = (
            _count(replace(ctx, tr=sub.time_range), "traffic", [src, DENIED])
            if sub.measurable
            else _skipped(sub)
        )
    tasks["accepted"] = _count(ctx, "traffic", [src, ACCEPTED])
    results = dict(zip(tasks, await asyncio.gather(*tasks.values()), strict=True))
    sev_res = sev_err = None
    attack: Meas = results["attack"]
    if attack.value is not None and attack.value > 0:
        sev_res, sev_err = await _sample_dims(ctx, "attack", ["severity"], [src])
    dst_sig, udp_only = sig_destinations(frame, *results["dst"])
    sigs = {
        "denied_sessions": sig_denied(frame, *denied),
        "destinations": dst_sig,
        "persistence": sig_persistence(frame, [results[f"sub{i}"] for i in range(len(frame.subs))]),
        "ips_events": sig_ips(frame, attack, sev_res, sev_err),
        "accepted_sessions": sig_accepted(frame, results["accepted"]),
    }
    return sigs, udp_only


async def _skipped(sub: Sub) -> Meas:
    return Meas(None, False, "sub-window start or end falls in a clock change")


# --------------------------------------------------------------------- #
# scoring                                                                 #
# --------------------------------------------------------------------- #


def score_candidate(
    ip: str,
    sigs: dict[str, AbuseSignal],
    *,
    udp_only: bool,
    high: int,
    medium: int,
    providers_failed: bool,
) -> AbuseCandidate:
    """Points, classes and band. Pure: the same signals always give the same candidate."""
    fired: list[str] = []
    for s in sigs.values():
        s.fired = bool(s.available and s.kind in CLASSES and (s.subscore or 0) >= FIRES_AT)
        if s.fired and s.kind not in fired:
            fired.append(s.kind)
    acc = sigs["accepted_sessions"]
    if acc.available:  # abuse that got through raises severity, but only next to a class
        got = (acc.value.get("accepted_rows") or 0) > 0
        acc.subscore = 1.0 if got and fired else 0.0
        if got and not fired:
            acc.reason = "accepted sessions count only when another signal class fired"
    for s in sigs.values():
        s.points = round(s.weight * s.subscore, 2) if s.available and s.subscore else 0.0
    score = round(sum(s.points for s in sigs.values()), 2)
    possible = sum(s.weight for s in sigs.values() if s.available)
    reasons: list[str] = []
    if not fired:
        band = "low"
        if score >= medium:
            reasons.append("no independent signal class fired, so the band is low")
    elif score >= high:
        if len(fired) >= 2:
            band = "high"
        else:
            band = "medium"
            reasons.append(
                f"score reaches the high threshold with one signal class ({fired[0]}); high "
                "needs at least two independent classes"
            )
    elif score >= medium:
        band = "medium"
    else:
        band = "low"
    if udp_only and band != "low":
        band = "low"
        reasons.append("UDP-only evidence on a single destination port: source addresses on "
                       "UDP can be spoofed, confidence capped at low")  # fmt: skip
    elif udp_only:
        reasons.append("UDP-only evidence on a single destination port: spoofing risk")
    if providers_failed and band == "high":
        band = "medium"
        reasons.append("an exclusion provider failed: shared infrastructure was not fully "
                       "checked, confidence capped at medium")  # fmt: skip
    if not reasons:
        reasons.append(f"{len(fired)} signal class(es) fired: {', '.join(fired) or 'none'}")
    return AbuseCandidate(
        srcip=ip, rank=0, band=band,  # type: ignore[arg-type]
        score=score, score_possible=possible, classes_fired=fired, reasons=reasons,
        udp_single_port=udp_only, signals=list(sigs.values()),
    )  # fmt: skip


# --------------------------------------------------------------------- #
# result assembly                                                         #
# --------------------------------------------------------------------- #


def _cap_cut(r: AbuseCandidatesResult) -> int:
    """Excluded rows dropped for the result cap (not the fixed listing limit)."""
    return r.excluded_trimmed - max(0, r.excluded_total - MAX_EVIDENCE)


def _summary(r: AbuseCandidatesResult) -> list[str]:
    c = r.counts
    lines = [
        f"{len(r.candidates)} candidate(s) ranked: {c['high']} high, {c['medium']} medium, "
        f"{c['low']} low; {r.excluded_total} source(s) excluded, {r.below_threshold['count']} "
        f"below {r.thresholds['FAZ_ABUSE_MIN_DENIED']} denied rows. Read-only: nothing was "
        "written anywhere."
    ]
    if r.excluded_counts:
        lines.append(
            "excluded by reason: "
            + ", ".join(f"{k} {v}" for k, v in sorted(r.excluded_counts.items()))
            + "."
        )
    if r.discovery.get("bounded"):
        lines.append(
            "discovery read a bounded sample of denied rows: more sources may exist "
            f"({r.discovery.get('rows_examined')} of {r.discovery.get('rows_total')} rows)."
        )
    if r.discovery.get("exactness") == "unavailable":
        lines.append("discovery failed: no ranking was possible, this is not 'no abusive sources'.")
    if r.coverage.get("status") != "covered":
        lines.append(
            f"coverage {r.coverage.get('status')}: counts are labelled and a source's absence "
            "in a window with no logs is not used."
        )
    lines.append("not assessed: " + ", ".join(n.signal for n in r.not_assessed) + ".")
    if r.candidates_trimmed or _cap_cut(r) > 0:
        lines.append(
            f"trimmed to the result cap: {r.candidates_trimmed} candidate(s), "
            f"{_cap_cut(r)} excluded row(s) not listed."
        )
    lines.append(f"queries {r.queries_used}/{r.queries_max}" + (", partial." if r.partial else "."))
    return lines


def _degraded(c: AbuseCandidate) -> bool:
    return any(
        not s.available and (s.kind != "reputation" or (s.reason or "").startswith("provider"))
        for s in c.signals
    )


def _derive(r: AbuseCandidatesResult, base_warnings: list[str]) -> None:
    """Everything that depends on the rows that remain, in one place."""
    r.candidates_trimmed = r.candidates_total - len(r.candidates)
    r.excluded_trimmed = r.excluded_total - len(r.excluded)
    for i, cand in enumerate(r.candidates, 1):
        cand.rank = i
    r.counts = {b: sum(c.band == b for c in r.candidates) for b in ("high", "medium", "low")}
    r.warnings = list(base_warnings)
    if r.excluded_total > MAX_EVIDENCE:
        r.warnings.append(
            f"excluded lists at most {MAX_EVIDENCE} rows (most denied first); excluded_counts "
            "has every reason's total."
        )
    if r.candidates_trimmed or _cap_cut(r) > 0:
        r.warnings.append(
            f"{r.candidates_trimmed} candidate(s) and {_cap_cut(r)} excluded row(s) were "
            "dropped to fit FAZ_MAX_RESULT_BYTES (lowest-ranked candidates first); narrow "
            "the window or device for the rest."
        )
    r.partial = bool(
        r.candidates_trimmed
        or _cap_cut(r) > 0
        or r.discovery.get("bounded")
        or r.discovery.get("exactness") == "unavailable"
        or r.coverage.get("status") != "covered"
        or any(_degraded(c) for c in r.candidates)
    )
    r.summary = _summary(r)


def _finalise(r: AbuseCandidatesResult, cap: int, base_warnings: list[str]) -> None:
    """Trim until the result fits, deriving after each cut."""
    _derive(r, base_warnings)
    if not cap:
        return
    limit = int(cap * CAP_HEADROOM)
    while len(r.model_dump_json()) > limit:
        if len(r.excluded) > 5:
            del r.excluded[-max(1, len(r.excluded) // 4) :]
        elif len(r.candidates) > 1:
            del r.candidates[-max(1, len(r.candidates) // 4) :]
        elif r.excluded:
            r.excluded.clear()
        else:
            break
        _derive(r, base_warnings)


def _validate_exclude(items: list[str]) -> Nets:
    out = []
    for i, raw in enumerate(items):
        try:
            out.append(str(parse_network(raw)))
        except ValueError as exc:
            raise SkillParamError(f"exclude[{i}] is not an IP address or CIDR") from exc
    return Nets(out)


def _validate_sources(items: list[str]) -> set[str]:
    out = set()
    for i, raw in enumerate(items):
        try:
            out.add(str(parse_address(raw)))
        except ValueError as exc:
            raise SkillParamError(f"sources[{i}] is not an IP address") from exc
    return out


def _coverage_state(report: CoverageReport | None) -> str:
    if report is None or report.partial:
        return "unmeasured"
    return "coverage_limited" if report.gaps else "covered"


async def run_abuse_candidates(params: AbuseCandidatesParams) -> AbuseCandidatesResult:
    """Rank public source addresses as block-list candidates; see the module docstring."""
    from fortianalyzer_mcp.tools import log_tools
    from fortianalyzer_mcp.utils.config import get_settings
    from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom

    if params.group != "ip":
        raise SkillParamError(
            f"group {params.group!r} is not supported: no measured FortiAnalyzer filter "
            "selects a subnet, so its signals could not be counted exactly. Use group='ip'."
        )
    s = get_settings()
    caller = _validate_exclude(params.exclude)
    client = log_tools._get_client()
    await client.ensure_connected()
    tz = await client.get_system_timezone()
    adom = validate_adom(params.adom or get_default_adom())
    win = _resolve_window(params, tz, s.FAZ_ABUSE_WINDOW_HOURS, _utcnow())
    hours = win.elapsed_hours
    if hours <= 0:
        raise SkillParamError("window: the window has no elapsed time")

    budget = Budget(params.query_budget)
    fetch = Fetch(budget, params.timeout, log_tools.LOGSEARCH_CONCURRENCY_LIMIT)
    ctx = Ctx(adom, params.device, win.time_range, params.timeout, fetch, s)
    warnings: list[str] = []

    # --- 1. coverage ---------------------------------------------------------------
    report: CoverageReport | None = None
    try:
        report = await log_coverage(
            adom,
            {"start": win.start, "end": win.end},
            [params.device] if params.device else None,
            client=client,
            bucket_hours=COVERAGE_BUCKET_HOURS,  # coarsened by log_coverage to fit the budget
            query_budget=min(48, max(8, params.query_budget // 4)),
            faz_tz=tz,
            timeout=params.timeout,
        )
        budget.used += report.query_budget_used + 1  # its searches plus the logstats lookup
    except Exception as exc:  # noqa: BLE001 - unmeasured coverage is reported, not raised
        budget.used += 1
        warnings.append(redact(f"coverage not measured: {type(exc).__name__}: {exc}"))
    cov_state = _coverage_state(report)
    coverage = {
        "status": cov_state,
        "measured": report is not None,
        "coverage_ratio": None
        if report is None or report.coverage_ratio is None
        else round(report.coverage_ratio, 4),
        "bucket_hours": None if report is None else report.bucket_hours,
        "gaps": [
            {
                "start": g.start,
                "end": g.end,
                "hours": round(g.seconds / 3600, 2),
            }
            for g in (report.gaps if report else [])
        ],
        "applies_to": "every count: traffic-log coverage is used for the attack log too",
    }

    # --- 2. discovery --------------------------------------------------------------
    disc_res, disc_err = await _sample_dims(ctx, "traffic", ["srcip"], [DENIED])
    discovery: dict[str, Any] = {
        "route": "bounded sample_by srcip over denied traffic rows",
        "query": Q_DISCOVERY,
        "why_not_exact": "FortiView top-sources filters only on srcip, not on action",
        "exactness": "unavailable",
        "bounded": True,
        "rows_examined": None,
        "rows_total": None,
        "sources_seen": 0,
    }
    found: list[tuple[str, int]] = []
    buckets = None if disc_res is None else _buckets(disc_res, "srcip")
    if disc_res is None:
        warnings.append(f"discovery failed: {_why(disc_err)}")
    elif buckets is None:
        warnings.append("discovery: reply has no readable srcip breakdown")
    else:
        exact = bool(disc_res.get("is_exact"))
        found = [(str(v), h) for v, h in buckets if v is not None]
        discovery.update(
            exactness="exact" if exact else "bounded_sample",
            bounded=not exact,
            rows_examined=disc_res.get("observed_hits"),
            rows_total=disc_res.get("total_hits"),
            sources_seen=len(found),
        )

    # Addresses handed over by another skill (auth_anomalies abuse_feed) join discovery ahead
    # of its ranking; they take the same exclusions and the same denied-count test below.
    seeds = _validate_sources(params.sources)
    seen = {ip for ip, _ in found}
    found += [(ip, 0) for ip in seeds if ip not in seen]
    discovery["seeded_sources"] = len(seeds)

    # --- 3. exclusions, before any scoring and any per-candidate query ---------------
    rules = build_rules(s, caller)
    excluded: list[AbuseExcluded] = []
    survivors: list[tuple[str, int]] = []
    for ip, hits in sorted(found, key=lambda t: (t[0] not in seeds, -t[1], t[0])):
        why = rules.reason(ip)
        if why is None:
            survivors.append((ip, hits))
        else:
            excluded.append(
                AbuseExcluded(
                    srcip=safe_text(ip),  # an unparsable value is never echoed back
                    reason=why[0],
                    detail=why[1],
                    denied_rows_sampled=hits,
                )
            )
    if rules.failed_providers:
        warnings.append(
            "an exclusion provider failed: shared infrastructure may not be fully excluded "
            f"({len(rules.failed_providers)} provider(s)); confidence capped at medium"
        )
    chosen = survivors[: params.top_n]

    # --- 4. exact denied counts (count matrix), then signals ------------------------
    denied: dict[str, tuple[int | None, bool, str | None]] = {}

    async def count_one(filters: list[FilterCondition]) -> dict[str, Any]:
        res, err = await fetch(
            log_tools.query_logs,
            adom=adom,
            logtype="traffic",
            device=params.device,
            time_range=win.time_range,
            filters=filters,
            count_only=True,
            timeout=params.timeout,
        )
        return res if res is not None else {"status": "error", "error": err}

    for i in range(0, len(chosen), MATRIX_MAX_VALUES):
        chunk: list[str | bool | int] = [ip for ip, _ in chosen[i : i + MATRIX_MAX_VALUES]]
        out = await run_count_matrix(
            FilterCondition(field="srcip", op="in", value=chunk),
            [DENIED],
            field="srcip",
            query_budget=len(chunk),
            count_one=count_one,
        )
        for row in out["counts"]:
            denied[row["srcip"]] = (row["total"], bool(row["is_exact"]), row.get("error"))

    n_sub = min(
        s.FAZ_ABUSE_PERSISTENCE_SUBWINDOWS,
        int(hours // MIN_SUBWINDOW_HOURS),
    )
    subs: list[Sub] = []
    persistence_note = None
    if n_sub >= PERSISTENCE_MIN_SUBWINDOWS:
        subs = split_window(win.start, win.end, n_sub, tz)
    else:
        persistence_note = (
            f"window of {hours:.1f} h is too short for {PERSISTENCE_MIN_SUBWINDOWS} sub-windows "
            f"of at least {MIN_SUBWINDOW_HOURS:g} h"
        )
    frame = Frame(ctx, hours, cov_state, report, subs, persistence_note)

    below = 0
    gathered: list[tuple[str, int, dict[str, AbuseSignal], bool]] = []
    for ip, _hits in chosen:
        total, exact, err = denied.get(ip, (None, False, "no count"))
        if total is not None and total < s.FAZ_ABUSE_MIN_DENIED:  # a measured count, maybe 0
            below += 1
            continue
        sigs, udp_only = await gather_signals(frame, ip, (total, exact, err))
        gathered.append((ip, total or 0, sigs, udp_only))

    # --- reputation seam: points only, never a class -------------------------------
    rep_providers = abuse_providers.reputation_providers()
    verdicts: dict[str, Any] = {}
    rep_reason = "no reputation provider registered (#31, #33)"
    if rep_providers:
        rep_reason = "no verdict from the registered provider(s) for this address"
        for p in rep_providers if gathered else []:
            try:
                got = await p.lookup([ip for ip, *_ in gathered])
            except Exception as exc:  # noqa: BLE001 - a provider failing never fails the run
                rep_reason = redact(f"provider failed: {p.name}: {type(exc).__name__}")
                continue
            for ip, v in got.items():
                if v.score is not None and (ip not in verdicts or v.score > verdicts[ip].score):
                    verdicts[ip] = v
    scored: list[tuple[AbuseCandidate, int]] = []
    for ip, total, sigs, udp_only in gathered:
        sigs["reputation"] = sig_reputation(frame, verdicts.get(ip), rep_reason)
        scored.append(
            (
                score_candidate(
                    ip, sigs, udp_only=udp_only, high=s.FAZ_ABUSE_BAND_HIGH,
                    medium=s.FAZ_ABUSE_BAND_MEDIUM, providers_failed=bool(rules.failed_providers),
                ),
                total,
            )
        )  # fmt: skip
    band_rank = {"high": 0, "medium": 1, "low": 2}
    scored.sort(key=lambda ct: (band_rank[ct[0].band], -ct[0].score, -ct[1], ct[0].srcip))
    candidates: list[AbuseCandidate] = []
    # Last line of defence: a non-public address is never a candidate, whatever happened above.
    for c, _total in scored:
        if classify_address(c.srcip)[0] == "public":
            candidates.append(c)
        else:  # pragma: no cover - the exclusion step already removed these
            excluded.append(
                AbuseExcluded(
                    srcip=c.srcip, reason="non_public", detail="guard", denied_rows_sampled=0
                )
            )
    excluded_counts: dict[str, int] = {}
    for e in excluded:
        excluded_counts[e.reason] = excluded_counts.get(e.reason, 0) + 1

    not_assessed = [
        AbuseNotAssessed(
            signal="cross_tenant_breadth",
            reason="unavailable: one ADOM per call; multi-ADOM fan-out is #22",
        ),
        AbuseNotAssessed(signal="asn_geo", reason="no provider (#33)"),
        AbuseNotAssessed(signal="offline_blocklists", reason="no provider (#32)"),
        AbuseNotAssessed(
            signal="stored_verdicts",
            reason="stored SOAR/FortiGuard verdicts were not queried; "
            "fortianalyzer_get_indicator_enrichment covers indicators FortiAnalyzer already enriched",
        ),
    ]
    if not rep_providers:
        not_assessed.insert(0, AbuseNotAssessed(signal="reputation", reason=rep_reason))
    elif not verdicts:
        not_assessed.insert(0, AbuseNotAssessed(signal="reputation", reason=rep_reason))
    if not s.FAZ_ABUSE_CDN_RANGES and not rules.providers:
        not_assessed.append(
            AbuseNotAssessed(
                signal="cdn_cloud_ranges",
                reason="no operator list (FAZ_ABUSE_CDN_RANGES) and no provider (#32): shared "
                "infrastructure is excluded only when listed",
            )
        )
    if persistence_note:
        not_assessed.append(AbuseNotAssessed(signal="persistence", reason=persistence_note))

    def listed(nets: list[str]) -> dict[str, int]:
        return {"entries": len(nets)}  # the ranges themselves are operator data, not echoed

    result = AbuseCandidatesResult(
        adom=adom,
        window={
            "start": win.start,
            "end": win.end,
            "elapsed_hours": round(hours, 2),
            "timezone": str(tz) if tz else "unknown",
            "tz_known": tz is not None,
            "subwindows": len(subs),
        },
        scope={
            "device_scoped": params.device is not None,
            "adom_fan_out": False,
            "group": params.group,
        },
        discovery=discovery,
        thresholds={
            "top_n": params.top_n,
            "FAZ_ABUSE_MIN_DENIED": s.FAZ_ABUSE_MIN_DENIED,
            "FAZ_ABUSE_WINDOW_HOURS": s.FAZ_ABUSE_WINDOW_HOURS,
            "FAZ_ABUSE_PERSISTENCE_SUBWINDOWS": s.FAZ_ABUSE_PERSISTENCE_SUBWINDOWS,
            "FAZ_ABUSE_BAND_HIGH": s.FAZ_ABUSE_BAND_HIGH,
            "FAZ_ABUSE_BAND_MEDIUM": s.FAZ_ABUSE_BAND_MEDIUM,
            "denied_actions": list(DENIED_ACTIONS),
            "accepted_actions": list(ACCEPTED_ACTIONS),
            "FAZ_ABUSE_OWN_RANGES": listed(s.FAZ_ABUSE_OWN_RANGES),
            "FAZ_ABUSE_CUSTOMER_RANGES": listed(s.FAZ_ABUSE_CUSTOMER_RANGES),
            "FAZ_ABUSE_PARTNER_RANGES": listed(s.FAZ_ABUSE_PARTNER_RANGES),
            "FAZ_ABUSE_ALLOWLIST": listed(s.FAZ_ABUSE_ALLOWLIST),
            "FAZ_ABUSE_CDN_RANGES": listed(s.FAZ_ABUSE_CDN_RANGES),
            "caller_exclude": {"entries": len(params.exclude)},
            "exclusion_providers": [p.name for p in rules.providers],
            "reputation_providers": [p.name for p in rep_providers],
        },
        scoring={
            "weights": WEIGHTS,
            "kinds": KINDS,
            "classes": list(CLASSES),
            "fires_at": FIRES_AT,
            "volume_full_per_hour": VOLUME_FULL_PER_HOUR,
            "breadth_full": {"dstips": BREADTH_FULL_DSTIPS, "dstports": BREADTH_FULL_DSTPORTS},
            "severity_scores": SEVERITY_SCORE,
            "unknown_severity_score": UNKNOWN_SEVERITY_SCORE,
            "persistence": {
                "min_subwindows": PERSISTENCE_MIN_SUBWINDOWS,
                "needs_at_least_half_measured": True,
                "min_subwindow_hours": MIN_SUBWINDOW_HOURS,
            },
            "bands": {"high": s.FAZ_ABUSE_BAND_HIGH, "medium": s.FAZ_ABUSE_BAND_MEDIUM},
            "max_score": sum(WEIGHTS.values()),
            "rules": RULES,
            "unavailable_signals": UNAVAILABLE_RULE,
        },
        coverage=coverage,
        candidates=candidates,
        candidates_total=len(candidates),
        counts={},
        excluded=excluded[:MAX_EVIDENCE],
        excluded_total=len(excluded),
        excluded_counts=excluded_counts,
        below_threshold={"count": below, "min_denied": s.FAZ_ABUSE_MIN_DENIED},
        not_assessed=not_assessed,
        summary=[],
        queries_used=budget.used,
        queries_max=params.query_budget,
        partial=False,
    )
    # An export is never cut to fit: with one requested nothing is trimmed here, and a result
    # over FAZ_MAX_RESULT_BYTES is refused whole by the result cap (RESULT_TOO_LARGE).
    _finalise(result, 0 if params.export != "none" else skill_cap(s.FAZ_MAX_RESULT_BYTES), warnings)
    if params.export != "none":
        from fortianalyzer_mcp.skills.abuse_export import build_export

        masking = "off"
        if s.MASKING_ENABLED:
            masking = "unmasked_by_setting" if s.FAZ_EXPORT_UNMASKED else "masked"
        result.export = build_export(
            result,
            rules,
            fmt=params.export,
            min_confidence=params.export_min_confidence,
            max_entries=params.export_max_entries,
            aggregate=params.export_aggregate,
            prefix=s.FAZ_EXPORT_NAME_PREFIX,
            masking=masking,
            now=_utcnow(),
        )
    return result


__all__ = [
    "DENIED_ACTIONS",
    "WEIGHTS",
    "build_rules",
    "classify_address",
    "run_abuse_candidates",
]
