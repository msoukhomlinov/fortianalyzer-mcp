"""Comparable before/after windows, resolved once, as plain importable helpers.

Every window is an absolute FAZ-local ``start|end`` pair, so each sub-query (logs,
FortiView, alerts, incidents) can be passed the very same custom range. Durations
are elapsed time: with the FAZ zone known they are measured in UTC, so a week
across a daylight saving change is 167 or 169 hours, not 168. With ``faz_tz`` None
the arithmetic is wall clock and the result says so (``tz_known`` False).

Order and elapsed time come from UTC instants, never from naive wall times. A
window whose naive ``start`` or ``end`` falls in the repeated hour of a fall-back
change, or the skipped hour of a spring-forward one, cannot be written as a naive
``start|end`` that FortiAnalyzer reads as we do, so it is refused with a
``ValueError`` naming the endpoint (no silent shifting). Pick endpoints outside the
changeover hour; a window that merely spans a change is fine and carries
``dst_shift_seconds``. A window with zero or negative elapsed time is an error.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from fortianalyzer_mcp.utils.log_clock import _AHEAD_WARNING_SECONDS, _instant
from fortianalyzer_mcp.utils.time_range import _TIMESTAMP_FMT, parse_time_range

#: Windows whose elapsed lengths differ by more than this fraction are flagged.
LENGTH_TOLERANCE = 0.01
MODES = ("explicit", "around_change", "same_weekday")


@dataclass(frozen=True)
class Window:
    role: str  # before | after | baseline_1 .. baseline_k
    start: str  # naive FAZ-local "YYYY-MM-DD HH:MM:SS"
    end: str
    elapsed_seconds: float
    dst_shift_seconds: int = 0  # utc offset at end minus at start (0 when tz unknown)

    @property
    def time_range(self) -> str:
        """The ``start|end`` string every tool accepts."""
        return f"{self.start}|{self.end}"

    @property
    def elapsed_hours(self) -> float:
        return self.elapsed_seconds / 3600


@dataclass(frozen=True)
class ComparisonWindows:
    mode: str
    windows: list[Window]
    tz_known: bool
    timezone: str
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def by_role(self, role: str) -> Window:
        return next(w for w in self.windows if w.role == role)


def rate_per_hour(count: float, window: Window) -> float:
    """Events per elapsed hour: the number to compare when lengths differ (DST)."""
    if window.elapsed_seconds <= 0:
        raise ValueError(f"window {window.role!r} has no elapsed time: no rate")
    return count / window.elapsed_hours


def is_unambiguous(dt: datetime, tz: ZoneInfo | None) -> bool:
    """True when the naive FAZ-local time names exactly one instant.

    False in the repeated hour of a fall-back change (two instants) and in the skipped
    hour of a spring-forward change (none). With no zone nothing can be said: True.
    """
    if tz is None:
        return True
    naive = dt.replace(tzinfo=None)
    return (
        naive.replace(tzinfo=tz, fold=0).utcoffset() == naive.replace(tzinfo=tz, fold=1).utcoffset()
    )


def _dt(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    return datetime.strptime(parse_time_range(f"{value}|{value}")["start"], _TIMESTAMP_FMT)


def _plus(dt: datetime, delta: timedelta, tz: ZoneInfo | None) -> datetime:
    """``dt`` plus elapsed time: through UTC when the zone is known, else wall clock."""
    if tz is None:
        return dt + delta
    return (_instant(dt, tz) + delta).astimezone(tz).replace(tzinfo=None)


def _window(role: str, start: datetime, end: datetime, tz: ZoneInfo | None) -> Window:
    # A naive FAZ-local endpoint in a repeated or skipped hour names two instants or
    # none, so the appliance would read the range differently from us: refuse it.
    for label, dt in (("start", start), ("end", end)):
        if not is_unambiguous(dt, tz):
            raise ValueError(
                f"window {role!r} {label} {dt:{_TIMESTAMP_FMT}} falls in a clock change of "
                f"{tz} (the hour is repeated or skipped), so FortiAnalyzer cannot read it "
                "unambiguously: move that endpoint outside the changeover hour."
            )
    elapsed = (_instant(end, tz) - _instant(start, tz)).total_seconds()
    if elapsed <= 0:
        raise ValueError(f"window {role!r} has no elapsed time: {start} to {end}")
    shift = 0
    if tz is not None:
        off_end = end.replace(tzinfo=tz).utcoffset()  # unambiguous: checked above
        off_start = start.replace(tzinfo=tz).utcoffset()
        shift = int((off_end - off_start).total_seconds())  # type: ignore[operator]
    return Window(
        role,
        start.strftime(_TIMESTAMP_FMT),
        end.strftime(_TIMESTAMP_FMT),
        elapsed,
        shift,
    )


def build_comparison_windows(
    mode: str,
    *,
    faz_tz: ZoneInfo | None = None,
    now: datetime | None = None,
    before: str | None = None,
    after: str | None = None,
    change_time: datetime | str | None = None,
    length: timedelta | None = None,
    gap: timedelta = timedelta(0),
    baselines: int = 4,
) -> ComparisonWindows:
    """Build absolute, comparable windows.

    ``explicit``: ``before`` and ``after`` are ``"start|end"`` strings.
    ``around_change``: before = [T-L, T), after = [T+gap, T+gap+L) for ``change_time`` T
    and elapsed ``length`` L. ``same_weekday``: after = [T, T+L) and ``baselines``
    (default 4) windows on the same weekday and wall-clock hours 1..k weeks earlier.

    ``now`` is the naive FAZ-local ingest clock (``AnchorResult.anchor`` from
    ``log_clock.detect_logview_anchor``, whose plausibility guard has already vetted
    it); a window ending more than a minute past it raises ``ValueError``. With
    ``now`` None that check is skipped and a note says so.
    Raises ``ValueError`` on a bad mode or missing arguments.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, got {mode!r}")
    tz = faz_tz
    warnings: list[str] = []
    notes: list[str] = []
    if mode == "explicit":
        if not before or not after:
            raise ValueError("explicit mode needs before and after as 'start|end' strings")
        wins = []
        for role, text in (("before", before), ("after", after)):
            r = parse_time_range(text)
            wins.append(
                _window(
                    role,
                    datetime.strptime(r["start"], _TIMESTAMP_FMT),
                    datetime.strptime(r["end"], _TIMESTAMP_FMT),
                    tz,
                )
            )
    else:
        if change_time is None or length is None or length <= timedelta(0):
            raise ValueError(f"{mode} mode needs change_time and a positive length")
        t = _dt(change_time)
        if not is_unambiguous(t, tz):
            raise ValueError(
                f"change_time {t:{_TIMESTAMP_FMT}} falls in a clock change of {tz} (the hour "
                "is repeated or skipped): it names no single instant."
            )
        if mode == "around_change":
            if gap < timedelta(0):
                raise ValueError("gap must not be negative")
            a0 = _plus(t, gap, tz)
            wins = [
                _window("before", _plus(t, -length, tz), t, tz),
                _window("after", a0, _plus(a0, length, tz), tz),
            ]
        else:
            if not 1 <= baselines <= 12:
                raise ValueError("baselines must be 1 to 12")
            a_end = _plus(t, length, tz)
            # Same weekday and wall-clock hours: shift the naive times by whole weeks.
            wins = [
                _window(f"baseline_{i}", t - timedelta(weeks=i), a_end - timedelta(weeks=i), tz)
                for i in range(baselines, 0, -1)
            ] + [_window("after", t, a_end, tz)]
            notes.append(
                "Baselines keep the weekday and wall-clock hours, so a baseline across a "
                "clock change has a different elapsed length: compare rates per elapsed hour."
            )

    if tz is None:
        notes.append(
            "FAZ timezone unknown: windows use wall-clock arithmetic, so a daylight saving "
            "change inside a window is not corrected for."
        )
    if now is None:
        notes.append("No ingest clock given: windows were not checked against the future.")
    else:
        limit = now.replace(tzinfo=None) + timedelta(seconds=_AHEAD_WARNING_SECONDS)
        for w in wins:
            if _instant(datetime.strptime(w.end, _TIMESTAMP_FMT), tz) > _instant(limit, tz):
                raise ValueError(
                    f"window {w.role!r} ends {w.end}, after the ingest clock {now:{_TIMESTAMP_FMT}}"
                )
    lengths = [w.elapsed_seconds for w in wins]
    if (max(lengths) - min(lengths)) / max(lengths) > LENGTH_TOLERANCE:
        warnings.append(
            "Window lengths differ by more than 1%: compare rates per elapsed hour "
            "(rate_per_hour), not raw counts. Elapsed hours: "
            + ", ".join(f"{w.role}={w.elapsed_hours:.2f}" for w in wins)
        )
    for w in wins:
        if w.dst_shift_seconds:
            warnings.append(
                f"Window {w.role!r} spans a clock change ({w.dst_shift_seconds // 60:+d} min): "
                f"it is {w.elapsed_hours:.0f} elapsed hours."
            )
    return ComparisonWindows(
        mode, wins, tz is not None, str(tz) if tz else "unknown", warnings, notes
    )


def window_dicts(cw: ComparisonWindows) -> dict[str, dict[str, Any]]:
    """Role -> the ``{"start", "end"}`` dict the appliance APIs take."""
    return {w.role: {"start": w.start, "end": w.end} for w in cw.windows}
