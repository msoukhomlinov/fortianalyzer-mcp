"""Did FortiAnalyzer receive logs for a window? Per device and log type, per bucket.

A quiet "after" window reads as a traffic drop when a device simply stopped logging.
``log_coverage`` counts logs per time bucket (one exact ``count_only`` search each,
bounded by a query budget) and reports empty buckets, partial edge buckets, a named
gap list and a coverage ratio.

Only a gap that spans at least one whole bucket is seen: a 4 h bucket cannot show a
2 h outage. Buckets are aligned to multiples of their length on the UTC timeline,
so the first and last are clipped (``partial_bucket``) unless the window is aligned.
``logstats`` is used where it answers: its newest log time per device means every
bucket starting after it is empty without a search. Its response shape
(``data.devs[]`` with ``devname`` and ``last_log_time``) is not confirmed on every
appliance version; when it is unreadable the searches run for every bucket. A device
whose ``last_log_time`` is missing is kept and its buckets are searched (noted).

Durations and the ratio come from the UTC bucket edges. A bucket whose local start or
end falls in the repeated or skipped hour of a clock change cannot be written as an
unambiguous naive ``start|end``, so it is not searched: it is reported as an
``unmeasurable_dst`` bucket (``count`` None, so ``partial`` is set, a note names it, and
its time is left out of the ``coverage_ratio`` denominator).
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

from fortianalyzer_mcp.utils.comparison_windows import is_unambiguous
from fortianalyzer_mcp.utils.log_clock import _coerce_anchor_dt, _instant
from fortianalyzer_mcp.utils.time_range import _TIMESTAMP_FMT

DEFAULT_BUCKET_HOURS = 4
DEFAULT_QUERY_BUDGET = 24
MAX_QUERY_BUDGET = 48
DEADLINE_S = 300

#: ``(device, logtype, {"start","end"}) -> query_logs count_only result``
CountFn = Callable[[str, str, dict[str, str]], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class Bucket:
    device: str
    logtype: str
    start: str
    end: str
    count: int | None  # None: not measured (error, timeout or budget)
    partial_bucket: bool  # clipped by the window edge
    source: str  # count_only | logstats | skipped
    seconds: float = 0.0  # elapsed length, from the UTC edges
    error: str | None = None

    @property
    def empty(self) -> bool:
        return self.count == 0


@dataclass(frozen=True)
class Gap:
    device: str
    logtype: str
    start: str
    end: str
    seconds: float


@dataclass
class CoverageReport:
    adom: str
    window: dict[str, str]
    bucket_hours: float
    tz_known: bool
    buckets: list[Bucket] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    coverage_ratio: float | None = None  # non-empty seconds / measured seconds
    device_ratio: dict[str, float] = field(default_factory=dict)
    query_budget_used: int = 0
    query_budget_max: int = 0
    partial: bool = False
    notes: list[str] = field(default_factory=list)


def _local(utc: datetime, tz: ZoneInfo | None) -> datetime:
    return (utc.astimezone(tz) if tz else utc).replace(tzinfo=None)


def _utc(naive: datetime, tz: ZoneInfo | None) -> datetime:
    # No zone: the naive value is treated as UTC for alignment only.
    return _instant(naive, tz) if tz else naive.replace(tzinfo=UTC)


def _edges(start: datetime, end: datetime, step_s: int, tz: ZoneInfo | None) -> list[tuple]:
    """``(start_utc, end_utc, clipped)`` buckets aligned to ``step_s`` on the UTC timeline."""
    s, e = _utc(start, tz), _utc(end, tz)
    out = []
    cur = s
    while cur < e:
        nxt_epoch = (int(cur.timestamp()) // step_s + 1) * step_s
        nxt = min(datetime.fromtimestamp(nxt_epoch, UTC), e)
        full = int(cur.timestamp()) % step_s == 0 and nxt_epoch == int(nxt.timestamp())
        out.append((cur, nxt, not full))
        cur = nxt
    return out


def _newest_by_device(stats: Any, tz: ZoneInfo | None) -> dict[str, datetime | None]:
    """``devname -> newest log time`` (UTC) from a logstats reply; None when the device
    is listed without a readable time; {} when the reply is unreadable."""
    data = stats.get("data") if isinstance(stats, dict) else None
    devs = data.get("devs") if isinstance(data, dict) else data
    out: dict[str, datetime | None] = {}
    for d in devs if isinstance(devs, list) else []:
        if not isinstance(d, dict) or not d.get("devname"):
            continue
        t = _coerce_anchor_dt(d.get("last_log_time"), tz)
        out[str(d["devname"])] = _utc(t, tz) if t is not None else None
    return out


def _default_count(adom: str, timeout: int) -> CountFn:
    from fortianalyzer_mcp.tools import log_tools  # lazy: tools import utils

    async def count(device: str, logtype: str, win: dict[str, str]) -> dict[str, Any]:
        return await log_tools.query_logs(
            adom=adom,
            logtype=logtype,
            device=device,
            time_range=f"{win['start']}|{win['end']}",
            count_only=True,
            timeout=timeout,
        )

    return count


async def log_coverage(
    adom: str,
    window: dict[str, str],
    devices: list[str] | None = None,
    *,
    client: Any,
    logtypes: tuple[str, ...] = ("traffic",),
    bucket_hours: float = DEFAULT_BUCKET_HOURS,
    query_budget: int = DEFAULT_QUERY_BUDGET,
    faz_tz: ZoneInfo | None = None,
    count: CountFn | None = None,
    timeout: int = 60,
    deadline_s: float = DEADLINE_S,
) -> CoverageReport:
    """Per device and log type, logs received per bucket across ``window``.

    ``window`` is a ``{"start","end"}`` dict (``Window`` of the comparison builder:
    ``{"start": w.start, "end": w.end}``). ``devices`` names devices; None takes every
    device ``logstats`` lists. Needs one search per bucket per device and log type; when
    that exceeds ``query_budget`` (max 48) the bucket is doubled until it fits and a
    note says so; if even one bucket per device and type does not fit, ``ValueError``.
    A search that fails or times out leaves its bucket unmeasured and sets ``partial``.
    """
    budget = max(1, min(query_budget, MAX_QUERY_BUDGET))
    start = datetime.strptime(window["start"], _TIMESTAMP_FMT)
    end = datetime.strptime(window["end"], _TIMESTAMP_FMT)
    if _utc(end, faz_tz) <= _utc(start, faz_tz):
        raise ValueError("window must end after it starts")
    for label, dt in (("start", start), ("end", end)):
        if not is_unambiguous(dt, faz_tz):
            raise ValueError(
                f"window {label} {dt:{_TIMESTAMP_FMT}} falls in a clock change of {faz_tz}: "
                "move it outside the repeated or skipped hour."
            )
    notes: list[str] = []
    stats = None
    try:
        stats = await client.get_logstats(adom=adom)
    except Exception as exc:
        notes.append(f"logstats unavailable ({type(exc).__name__}): every bucket is searched.")
    newest = _newest_by_device(stats, faz_tz)
    names = list(devices) if devices else sorted(newest)
    for n in names:
        if n in newest and newest[n] is None:
            notes.append(
                f"logstats gave no readable last_log_time for {n}: its buckets are searched."
            )
    if not names:
        raise ValueError("no devices given and logstats listed none")
    pairs = [(d, t) for d in names for t in logtypes]
    if len(pairs) > budget:
        raise ValueError(
            f"{len(pairs)} device/log-type pairs exceed the query budget of {budget}: "
            "narrow devices or logtypes."
        )

    step = max(1, int(bucket_hours * 3600))
    edges = _edges(start, end, step, faz_tz)
    asked = step
    while len(pairs) * len(edges) > budget:
        step *= 2
        edges = _edges(start, end, step, faz_tz)
    if step != asked:
        notes.append(
            f"Bucket coarsened from {asked / 3600:g} h to {step / 3600:g} h to stay within "
            f"{budget} searches; a gap shorter than one bucket is not visible."
        )

    count = count or _default_count(adom, timeout)
    report = CoverageReport(
        adom, dict(window), step / 3600, faz_tz is not None, query_budget_max=budget, notes=notes
    )
    started = time.monotonic()
    for dev, ltype in pairs:
        for b_start, b_end, clipped in edges:
            lo, hi = _local(b_start, faz_tz), _local(b_end, faz_tz)
            ok = is_unambiguous(lo, faz_tz) and is_unambiguous(hi, faz_tz)
            row = {
                "device": dev,
                "logtype": ltype,
                "start": lo.strftime(_TIMESTAMP_FMT),
                "end": hi.strftime(_TIMESTAMP_FMT),
                "partial_bucket": clipped,
                "seconds": (b_end - b_start).total_seconds(),
            }
            if not ok:
                report.buckets.append(
                    Bucket(**row, count=None, source="skipped", error="unmeasurable_dst")
                )
                continue
            seen = newest.get(dev)
            if seen is not None and b_start > seen:
                report.buckets.append(Bucket(**row, count=0, source="logstats"))
                continue
            if time.monotonic() - started >= deadline_s:
                report.buckets.append(
                    Bucket(**row, count=None, source="skipped", error="deadline_exceeded")
                )
                continue
            report.query_budget_used += 1
            res = await count(dev, ltype, {"start": row["start"], "end": row["end"]})
            total = res.get("total") if res.get("status") == "success" else None
            if total is None:
                report.buckets.append(
                    Bucket(
                        **row,
                        count=None,
                        source="count_only",
                        error=str(res.get("error") or "count_failed"),
                    )
                )
            else:
                report.buckets.append(Bucket(**row, count=int(total), source="count_only"))

    report.partial = any(b.count is None for b in report.buckets)
    if report.partial:
        notes.append("partial: some buckets were not measured (see each bucket's `error`).")
    dst = sorted({b.start for b in report.buckets if b.error == "unmeasurable_dst"})
    if dst:
        notes.append(
            "Buckets starting " + ", ".join(dst) + " touch a clock change (repeated or skipped "
            "hour) and cannot be searched unambiguously: unmeasurable_dst, left out of the ratio."
        )
    _summarise(report)
    return report


def _secs(b: Bucket) -> float:
    return b.seconds


def _summarise(report: CoverageReport) -> None:
    """Fill ratios and gaps. A gap is a run of empty buckets for one device and type."""
    per_dev: dict[str, list[float]] = {}  # device -> [covered, measured]
    run: list[Bucket] = []

    def close() -> None:
        if run:
            report.gaps.append(
                Gap(run[0].device, run[0].logtype, run[0].start, run[-1].end, sum(map(_secs, run)))
            )
            run.clear()

    for b in report.buckets:
        if run and (b.device, b.logtype) != (run[0].device, run[0].logtype):
            close()
        if b.count is None:
            close()
            continue
        acc = per_dev.setdefault(b.device, [0.0, 0.0])
        acc[1] += _secs(b)
        if b.empty:
            run.append(b)
        else:
            acc[0] += _secs(b)
            close()
    close()
    covered = sum(a[0] for a in per_dev.values())
    measured = sum(a[1] for a in per_dev.values())
    report.coverage_ratio = covered / measured if measured else None
    report.device_ratio = {d: a[0] / a[1] for d, a in per_dev.items() if a[1]}
