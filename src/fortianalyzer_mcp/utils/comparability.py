"""Comparability caveats for a window pair: structured, so a claim can be refused.

A "traffic dropped" statement is only as good as the windows behind it. These
caveats say when it is not supported: unequal or clock-shifted windows, or logs
missing from a window (``log_coverage``). ``blocks_drop_claim`` is true when the
data itself, not just the arithmetic, is in doubt.
"""

from __future__ import annotations

from dataclasses import dataclass

from fortianalyzer_mcp.utils.comparison_windows import LENGTH_TOLERANCE, ComparisonWindows
from fortianalyzer_mcp.utils.log_coverage import CoverageReport

DEFAULT_MIN_COVERAGE = 0.95
#: Codes that mean logs were missing or unmeasured: no drop claim without them.
DATA_CODES = frozenset({"low_coverage", "log_gap", "coverage_unmeasured"})


@dataclass(frozen=True)
class Caveat:
    code: str
    severity: str  # "warning" | "blocking"
    message: str
    window: str | None = None


def comparability_caveats(
    cw: ComparisonWindows,
    coverage: dict[str, CoverageReport] | None = None,
    *,
    min_coverage: float = DEFAULT_MIN_COVERAGE,
) -> list[Caveat]:
    """Caveats for ``cw``; ``coverage`` maps window role -> its ``CoverageReport``.

    No coverage given is itself a caveat: nothing shows logs were received.
    """
    out: list[Caveat] = []
    secs = [w.elapsed_seconds for w in cw.windows]
    if max(secs) and (max(secs) - min(secs)) / max(secs) > LENGTH_TOLERANCE:
        out.append(
            Caveat(
                "unequal_length",
                "warning",
                "Windows differ in elapsed length by more than 1%: use rates per elapsed hour.",
            )
        )
    for w in cw.windows:
        if w.dst_shift_seconds:
            shift = f"{w.dst_shift_seconds // 60:+d} min"
            out.append(
                Caveat(
                    "dst",
                    "warning",
                    f"Window spans a clock change ({shift}), {w.elapsed_hours:.0f} elapsed hours.",
                    w.role,
                )
            )
    if not cw.tz_known:
        out.append(
            Caveat(
                "tz_unknown",
                "warning",
                "FAZ timezone unknown: wall-clock arithmetic, DST not corrected.",
            )
        )
    if coverage is None:
        out.append(
            Caveat(
                "coverage_unmeasured",
                "blocking",
                "No log coverage was checked, so a drop cannot be told from missing logs.",
            )
        )
        return out
    for w in cw.windows:
        rep = coverage.get(w.role)
        if rep is None:
            out.append(
                Caveat(
                    "coverage_unmeasured", "blocking", "No coverage report for this window.", w.role
                )
            )
            continue
        if rep.partial or rep.coverage_ratio is None:
            out.append(
                Caveat(
                    "coverage_unmeasured",
                    "blocking",
                    "Coverage is partial: some buckets were not measured.",
                    w.role,
                )
            )
        if rep.coverage_ratio is not None and rep.coverage_ratio < min_coverage:
            msg = f"Coverage ratio {rep.coverage_ratio:.2f} is below {min_coverage:.2f}."
            out.append(Caveat("low_coverage", "blocking", msg, w.role))
        for g in rep.gaps:
            msg = f"{g.device} ({g.logtype}) logged nothing {g.start} to {g.end} ({g.seconds / 3600:g} h)."
            out.append(Caveat("log_gap", "blocking", msg, w.role))
    return out


def blocks_drop_claim(caveats: list[Caveat]) -> bool:
    """True when a "traffic dropped" claim must be refused or caveated."""
    return any(c.code in DATA_CODES for c in caveats)
