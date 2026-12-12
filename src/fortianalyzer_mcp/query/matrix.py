"""Count matrix: one exact ``count_only`` per candidate value, under a query budget.

Pure logic, no client. The caller passes ``filters`` holding exactly one ``in``
condition (the candidates) plus any number of other conditions (applied to every
count). Each candidate is counted by its own ``count_only`` search, so each count
is the appliance's own total for that value (exact for that value only; it says
nothing about values not listed). A failed or skipped candidate is reported on its
own row and never fails the call.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.utils.validation import ValidationError

#: Most candidates one call accepts; above it the call is refused.
MATRIX_MAX_VALUES = 20
#: Default and ceiling for ``query_budget`` (one logsearch per value counted).
MATRIX_DEFAULT_BUDGET = 20
#: Wall-clock cap for the whole matrix, so N slow counts cannot hold the call for N timeouts.
MATRIX_DEADLINE_S = 300


def split_matrix_filters(
    filters: Sequence[FilterCondition] | None,
) -> tuple[FilterCondition, list[FilterCondition]]:
    """Return ``(candidates_condition, other_conditions)`` or raise ``ValidationError``."""
    ins = [c for c in filters or [] if c.op == "in"]
    if len(ins) != 1:
        raise ValidationError(
            "count_each needs exactly one `in` condition in `filters` holding the "
            f"candidate values (got {len(ins)}); other conditions apply to every count."
        )
    values = ins[0].value
    if not isinstance(values, list) or not values:
        raise ValidationError("count_each: the `in` condition has no candidate values.")
    if len(values) > MATRIX_MAX_VALUES:
        raise ValidationError(
            f"count_each: {len(values)} candidates is above the cap of {MATRIX_MAX_VALUES}; "
            "split them across calls."
        )
    return ins[0], [c for c in filters or [] if c is not ins[0]]


async def run_count_matrix(
    candidates: FilterCondition,
    others: Sequence[FilterCondition],
    *,
    field: str,
    query_budget: int,
    count_one: Callable[[list[FilterCondition]], Awaitable[dict[str, Any]]],
    deadline_s: float = MATRIX_DEADLINE_S,
) -> dict[str, Any]:
    """Count each candidate with ``count_one`` (a ``count_only`` query_logs call).

    Rows are keyed by the canonical field name so the output masker types each
    value by its key, as it does for ``groups``.
    """
    values = list(candidates.value)  # type: ignore[arg-type]
    budget = max(0, min(query_budget, MATRIX_DEFAULT_BUDGET))
    started = time.monotonic()
    rows: list[dict[str, Any]] = []
    used = 0
    for value in values:
        row: dict[str, Any] = {field: value}
        if used >= budget:
            row.update(total=None, is_exact=False, error="query_budget_exhausted")
        elif time.monotonic() - started >= deadline_s:
            row.update(total=None, is_exact=False, error="matrix_deadline_exceeded")
        else:
            used += 1
            res = await count_one([*others, FilterCondition(field=field, op="eq", value=value)])
            if res.get("status") == "success" and res.get("total") is not None:
                row.update(total=res["total"], is_exact=bool(res.get("total_is_known")))
            else:
                row.update(total=None, is_exact=False, error=res.get("error") or "count_failed")
        rows.append(row)
    failed = [r for r in rows if "error" in r]
    return {
        "count_by": field,
        "counts": rows,
        "query_budget_used": used,
        "query_budget_max": budget,
        "partial": bool(failed),
        "is_exact": not failed and all(r["is_exact"] for r in rows),
        "warnings": (
            [
                f"partial: {len(failed)} of {len(rows)} values have no count "
                "(see each row's `error`); counts shown are exact for those values only."
            ]
            if failed
            else []
        ),
    }
