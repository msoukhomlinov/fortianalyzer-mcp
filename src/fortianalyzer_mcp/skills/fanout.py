"""Multi-ADOM fan-out: one bounded call that runs a read skill once per ADOM (issue #22).

``run_skill`` hands any call that carries ``adoms`` to :func:`run_fanout`. Each ADOM then
runs through ``run_skill`` itself with its own ``adom``, so the ADOM policy (#18), the
parameter model, the output validation, masking and the logsearch slots apply exactly as
for a single-ADOM call, and nothing here can widen them. See ``docs/fanout.md``.

Rules this module keeps:

* Every ADOM name is checked by the central policy before any request. A denied name in an
  explicit list refuses the whole call; ``"*"`` expands only to permitted ADOMs.
* Bounded: ADOM cap, ADOM-level concurrency (on top of the process-wide logsearch slots every
  search takes), a per-ADOM timeout and an estate-wide query budget split evenly.
* A failing, timed-out, refused or omitted ADOM is a gap marker in its own section; the call
  still succeeds and is ``partial``. An ADOM that was not run is listed under ``adoms_skipped``.
* Each ADOM keeps its own section; every dict that is an element of a list carries ``adom``.
* The estate roll-up never reads clean when anything is missing: a gap counts as unknown.
* One finalise step after the sections are known: trimming (omitting whole sections), then
  counts, roll-up, summary and ``partial`` are derived from what remains.
"""

import asyncio
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from fortianalyzer_mcp import adom_scope, result_cap
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.models import SCHEMA_VERSION
from fortianalyzer_mcp.utils.errors import ValidationError
from fortianalyzer_mcp.utils.responses import error_response

logger = logging.getLogger(__name__)

#: Worst first. A gap or an unmeasured ADOM counts as ``unknown``, which outranks the best.
POSTURE_ORDER = ("fail", "warn", "unknown", "pass")
VPN_ORDER = ("down", "degraded", "unknown", "healthy")
#: The fan-out result may use this share of FAZ_MAX_RESULT_BYTES before sections are omitted.
CAP_HEADROOM = 0.8
#: Share of the cap given to the ADOM results together (the rest is the envelope).
SECTION_SHARE = 0.7
_ERROR_CODE = re.compile(r"[A-Za-z_]{1,40}")

_DEVICE = "a device name or serial belongs to one ADOM, so it cannot scope a fan-out"


@dataclass(frozen=True)
class FanoutSpec:
    """How one skill takes part in a fan-out."""

    #: Statuses of the per-ADOM ``overall``, worst first; None: no estate status is claimed.
    order: tuple[str, ...] | None
    #: Parameters that are ADOM-specific: refused (with the reason) when ``adoms`` is set.
    refuse: dict[str, str] = field(default_factory=dict)
    #: Nominal calls per ADOM for a skill with no ``query_budget`` (counted, not enforced).
    cost: int = 0
    #: A caller-visible rule beyond ``refuse``: returns the reason to refuse, else None.
    check: Callable[[dict[str, Any]], str | None] | None = None
    rule: str = ""


def _abuse_check(params: dict[str, Any]) -> str | None:
    if params.get("export") not in (None, "none"):
        return "export builds one block list for one ADOM; run it per ADOM, never merged"
    return None


def _hunt_cost(params: dict[str, Any]) -> int:
    from fortianalyzer_mcp.skills.models import HuntParams

    if params.get("indicators"):
        from fortianalyzer_mcp.skills.ioc_sweep import reservation

        return reservation(len(params["indicators"]), len(params["sweep_logtypes"]))
    default = HuntParams.model_fields["max_sweep_searches"].default
    value = params.get("max_sweep_searches")
    return (value if isinstance(value, int) and not isinstance(value, bool) else default) + 6


#: The skills that accept ``adoms``. Anything else refuses it (see ``docs/fanout.md``).
SPECS: dict[str, FanoutSpec] = {
    "posture_health": FanoutSpec(
        POSTURE_ORDER, {"devices": _DEVICE}, rule="worst of the ADOMs' overall; a gap is unknown"
    ),
    "posture_security": FanoutSpec(
        POSTURE_ORDER, {"device": _DEVICE}, rule="worst of the ADOMs' overall; a gap is unknown"
    ),
    "vpn_health": FanoutSpec(
        VPN_ORDER, {"device": _DEVICE}, rule="worst of the ADOMs' overall; a gap is unknown"
    ),
    "auth_anomalies": FanoutSpec(
        POSTURE_ORDER, {"device": _DEVICE}, rule="worst of the ADOMs' overall; a gap is unknown"
    ),
    "compare_windows": FanoutSpec(
        None,
        {"device": _DEVICE, "policyid": "policy ids are numbered per ADOM"},
        rule="per ADOM only: significance is never summed or compared across ADOMs",
    ),
    "abuse_candidates": FanoutSpec(
        None,
        {"device": _DEVICE},
        check=_abuse_check,
        rule="per ADOM only; cross-ADOM breadth is not computed",
    ),  # fmt: skip
    "hunt": FanoutSpec(
        None,
        {"entity": "an epid/euid is numbered per ADOM and would match another customer's entity"},
        rule="per ADOM only",
    ),
    "network_context": FanoutSpec(None, {"device": _DEVICE}, cost=6, rule="per ADOM only"),
}

#: Why a skill outside ``SPECS`` refuses ``adoms``.
UNSUPPORTED = (
    "it works on handles, ids or verbatim records that belong to one ADOM (incidents, alerts, "
    "task ids, log rows), or is not tenant data"
)

# -- audit seam (#11) ---------------------------------------------------------

#: Called once per fan-out with the sets of ADOMs. None: no audit sink, reported as unavailable.
_AUDIT: Callable[[dict[str, Any]], None] | None = None


def set_audit_hook(hook: Callable[[dict[str, Any]], None] | None) -> None:
    """Install the audit sink (audit.py installs its own). ``None`` removes it."""
    global _AUDIT
    _AUDIT = hook


def _emit(record: dict[str, Any]) -> str:
    """Call the hook once. Returns the audit status for the result."""
    hook = _AUDIT
    if hook is None:
        return "unavailable"
    try:
        hook(record)
    except Exception:  # noqa: BLE001 - a broken sink must not change what the caller gets
        logger.exception("fan-out audit hook failed")
        return "failed"
    return "recorded"


# -- settings and helpers -------------------------------------------------------


def _settings() -> Any:
    from fortianalyzer_mcp.utils.config import get_settings

    return get_settings()


def _fail(operation: str, skill: str, error: str, message: str, **extra: Any) -> dict[str, Any]:
    return error_response(error=error, message=message, operation=operation, skill=skill, **extra)


_DETAIL = {
    "ADOM_NOT_ALLOWED": "not permitted by the operator ADOM policy; nothing was sent for it",
    "RESULT_CAP_OMITTED": "left out to fit FAZ_MAX_RESULT_BYTES; run it alone with adoms=[<name>]",
}


def gap(adom: str, code: str, detail: str | None = None) -> dict[str, Any]:
    """A section for an ADOM that gave no result. No inner message, no stack trace."""
    if _ERROR_CODE.fullmatch(code) is None:
        code = "skill_error"
    text = detail or _DETAIL.get(code) or "the skill could not complete for this ADOM"
    return {"adom": adom, "status": "gap", "error_code": code, "detail": text}


def stamp(node: Any, adom: str) -> None:
    """Give every dict that is an element of a list (a row) an ``adom``, at any depth."""
    if isinstance(node, dict):
        for value in node.values():
            stamp(value, adom)
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, dict) and item.get("adom") is None:
                item["adom"] = adom
            stamp(item, adom)


async def _expand(operation: str, skill: str) -> tuple[list[str], int] | dict[str, Any]:
    """``"*"``: the permitted ADOMs by name and the number left out (never named)."""
    allowed, _ = adom_scope.policy()
    if allowed is None and not _settings().FAZ_ALLOW_ALL_ADOMS:
        return _fail(
            operation, skill, "ADOMS_WILDCARD_REFUSED",
            "adoms='*' is refused: no FAZ_ALLOWED_ADOMS is set, so '*' would put every "
            "customer's data into one answer. The operator must set FAZ_ALLOWED_ADOMS (the "
            "allowlist bounds '*') or FAZ_ALLOW_ALL_ADOMS=true. Name the ADOMs in a list "
            "instead.",
            retryable=False,
        )  # fmt: skip
    from fortianalyzer_mcp.tools import system_tools

    try:
        rows = await system_tools._get_client().list_adoms(fields=["name", "state"])
    except Exception:  # noqa: BLE001
        logger.exception("fan-out could not list ADOMs")
        return _fail(operation, skill, "adoms_unavailable", "the ADOM list could not be read")
    hidden = adom_scope.take_hidden()  # the client may already have filtered
    kept, more = adom_scope.filter_rows(list(rows))
    names: list[str] = []
    for row in kept:
        name = row.get("name") if isinstance(row, dict) else None
        try:
            names.append(_valid(name))
        except ValidationError:
            more += 1
    return sorted(set(names)), hidden + more


def _valid(name: Any) -> str:
    from fortianalyzer_mcp.utils.validation import validate_adom

    if not isinstance(name, str):
        raise ValidationError("an ADOM name must be a string")
    return validate_adom(name)


def _budget_plan(
    skill: str, spec: FanoutSpec, base: dict[str, Any], count: int, total: int
) -> tuple[int, int | None, int]:
    """(ADOMs that fit, per-ADOM ``query_budget`` or None, calls reserved per ADOM).

    Allocation is by reservation, so the estate total can never exceed ``total``. The share
    is even; when it is below what one ADOM of the skill needs, fewer ADOMs run, each with its
    minimum or more, and the rest are skipped (named, with the reason). Spent calls are not
    handed back to later ADOMs: a conservative, deterministic split.
    """
    field_ = SKILLS[skill].params_model.model_fields.get("query_budget")
    if field_ is None:
        cost = _hunt_cost(base) if skill == "hunt" else spec.cost
        return min(count, total // cost), None, cost
    floor = next((m.ge for m in field_.metadata if hasattr(m, "ge")), 1)
    asked = base.get("query_budget", field_.default)
    run = min(count, total // floor)
    each = min(asked, total // run) if run else floor
    return run, each, each


async def run_fanout(skill: str, params: dict[str, Any], operation: str) -> dict[str, Any]:
    """The fan-out entry (``run_skill`` calls it when ``adoms`` is set)."""
    spec = SPECS.get(skill)
    if skill not in SKILLS:
        return _fail(operation, skill, "unknown_skill", f"unknown skill {skill!r}")
    if spec is None:
        return _fail(
            operation, skill, "adoms_not_supported",
            f"skill {skill!r} does not take adoms: {UNSUPPORTED}. Skills that do: "
            f"{', '.join(sorted(SPECS))}. Call it once per ADOM with adom.",
            retryable=False,
        )  # fmt: skip
    audit: dict[str, Any] = {
        "skill": skill, "mode": None, "requested": [], "permitted": [], "refused": [],
        "succeeded": [], "failed": [], "skipped": [], "excluded_by_policy": 0, "outcome": "invalid",
        "child_outcomes": {},
    }  # fmt: skip
    try:
        return await _run(skill, spec, params, operation, audit)
    finally:
        # a call that never produced a result still reports its sets, exactly once
        if audit["outcome"] not in ("partial", "complete"):
            _emit(dict(audit))


async def _run(
    skill: str, spec: FanoutSpec, params: dict[str, Any], operation: str, audit: dict[str, Any]
) -> dict[str, Any]:
    settings = _settings()
    adoms = params["adoms"]
    base = {k: v for k, v in params.items() if k != "adoms"}
    if base.get("adom") is not None:
        return _fail(
            operation, skill, "invalid_skill_params",
            "adom and adoms together are refused: pass one ADOM in adom, or several in adoms",
        )  # fmt: skip
    for name, reason in spec.refuse.items():
        if base.get(name) is not None:
            return _fail(
                operation, skill, "invalid_skill_params",
                f"{name} cannot be combined with adoms: {reason}. Call the skill once per ADOM.",
            )  # fmt: skip
    if spec.check is not None and (why := spec.check(base)):
        return _fail(operation, skill, "invalid_skill_params", f"not with adoms: {why}.")

    excluded = 0
    if adoms == "*":
        audit["mode"] = "*"
        expanded = await _expand(operation, skill)
        if isinstance(expanded, dict):
            audit["outcome"] = "refused"
            return expanded
        names, excluded = expanded
        audit["excluded_by_policy"] = excluded
        if not names:
            audit["outcome"] = "refused"
            return _fail(
                operation, skill, "no_adoms_permitted",
                f"adoms='*' matched no permitted ADOM ({excluded} excluded by the operator policy)",
                retryable=False,
            )  # fmt: skip
    elif isinstance(adoms, list) and adoms and all(isinstance(a, str) for a in adoms):
        audit["mode"] = "list"
        try:
            names = list(dict.fromkeys(_valid(a) for a in adoms))
        except ValidationError as exc:
            return _fail(operation, skill, "invalid_skill_params", f"adoms: {exc}")
        if len(names) > settings.FAZ_FANOUT_MAX_ADOMS:
            return _fail(
                operation, skill, "adoms_over_cap",
                f"{len(names)} ADOMs named, over the per-call cap of "
                f"{settings.FAZ_FANOUT_MAX_ADOMS} (FAZ_FANOUT_MAX_ADOMS). Nothing was run; "
                "split the list across calls.",
                retryable=False,
            )  # fmt: skip
        audit["requested"] = list(names)
        # An explicit list is a deliberate statement: one denied name refuses the whole call,
        # before anything is sent for any ADOM.
        denied = [(a, adom_scope.verdict(a)) for a in names]
        denied = [(a, why) for a, why in denied if why is not None]
        if denied:
            audit["outcome"], audit["refused"] = "refused", [a for a, _ in denied]
            audit["permitted"] = [a for a in names if a not in audit["refused"]]
            first, why = denied[0]
            return adom_scope.refusal(
                adom_scope.AdomNotAllowed(first, why or ""), operation, skill=skill,
                adoms_refused=len(denied),
                hint="the whole call was refused because a named ADOM is not permitted; "
                "nothing was run for any ADOM",
            )  # fmt: skip
    else:
        return _fail(
            operation, skill, "invalid_skill_params",
            "adoms must be a non-empty list of ADOM names, or '*'",
        )  # fmt: skip

    audit["requested"] = list(names)
    audit["permitted"] = list(names)
    # the ADOM cap: an expansion over it runs the first ones and names the rest as skipped
    skipped: list[dict[str, str]] = []
    run_names = names[: settings.FAZ_FANOUT_MAX_ADOMS]
    skipped += [{"adom": a, "reason": "adom_cap"} for a in names[settings.FAZ_FANOUT_MAX_ADOMS :]]

    # one parameter check for all ADOMs, so a bad parameter is one error, not N gaps
    from pydantic import ValidationError as ModelError

    from fortianalyzer_mcp.skills.runner import _refusal

    try:
        parsed = SKILLS[skill].params_model(**{**base, "adom": run_names[0]})
    except ModelError as exc:
        audit["outcome"] = "invalid"
        return _fail(operation, skill, "invalid_skill_params", _refusal(exc))

    fits, each, reserved = _budget_plan(
        skill, spec, parsed.model_dump(), len(run_names), settings.FAZ_FANOUT_QUERY_BUDGET
    )
    skipped += [{"adom": a, "reason": "estate_query_budget"} for a in run_names[fits:]]
    run_names = run_names[:fits]

    sections: dict[str, dict[str, Any]] = {}
    if run_names:
        share = None
        if settings.FAZ_MAX_RESULT_BYTES > 0:
            share = int(settings.FAZ_MAX_RESULT_BYTES * SECTION_SHARE / len(run_names))
        sections = await _run_all(skill, base, run_names, each, share, operation, settings)

    batch = skill == "hunt" and base.get("indicators") is not None
    envelope: dict[str, Any] = {
        "status": "success",
        "skill": skill,
        "schema_version": SCHEMA_VERSION,
        "result": {
            "fanout": True,
            "skill": skill,
            "scope": {
                "adoms": adoms if adoms == "*" else "list",
                "requested": list(names),
                "excluded_by_policy": excluded if adoms == "*" else None,
            },
            "limits": {
                "max_adoms": settings.FAZ_FANOUT_MAX_ADOMS,
                "adom_concurrency": settings.FAZ_FANOUT_ADOM_CONCURRENCY,
                "adom_timeout_seconds": settings.FAZ_FANOUT_ADOM_TIMEOUT,
                "estate_query_budget": settings.FAZ_FANOUT_QUERY_BUDGET,
                "per_adom_query_budget": each,
                "per_adom_reserved_calls": reserved,
                "budget_is_nominal": each is None and not batch,
            },
            "by_adom": sections,
            "adoms_skipped": skipped,
            "estate": {},
            "partial": True,
            "summary": [],
            "warnings": [],
            "audit": {"status": "unavailable"},
        },
    }
    if batch:
        envelope["result"]["limits"].update(
            indicator_count=len(base["indicators"]), reserved_queries=fits * reserved
        )
    _finalise(envelope, spec, settings.FAZ_MAX_RESULT_BYTES)
    out = envelope["result"]
    audit["succeeded"] = list(out["estate"]["adoms_contributed"])
    audit["failed"] = [row["adom"] for row in out["estate"]["adoms_failed"]]
    audit["refused"] = [
        row["adom"] for row in out["estate"]["adoms_failed"] if row["error_code"] == adom_scope.CODE
    ]
    audit["skipped"] = [row["adom"] for row in skipped]
    for sec in sections.values():  # counts of codes, no data
        key = sec["error_code"] if sec["status"] == "gap" else sec["status"]
        audit["child_outcomes"][key] = audit["child_outcomes"].get(key, 0) + 1
    audit["outcome"] = "partial" if out["partial"] else "complete"
    out["audit"] = {"status": _emit(dict(audit))}
    return envelope


async def _run_all(
    skill: str,
    base: dict[str, Any],
    names: list[str],
    each: int | None,
    share: int | None,
    operation: str,
    settings: Any,
) -> dict[str, dict[str, Any]]:
    """One task per ADOM, at most ``FAZ_FANOUT_ADOM_CONCURRENCY`` running; request order kept."""
    from fortianalyzer_mcp.skills.runner import run_skill

    sem = asyncio.Semaphore(settings.FAZ_FANOUT_ADOM_CONCURRENCY)
    timeout = settings.FAZ_FANOUT_ADOM_TIMEOUT

    async def one(adom: str) -> dict[str, Any]:
        adom_scope.detach_call()  # this ADOM's refusal is its own
        result_cap.SKILL_CAP_SHARE.set(share)
        call = {**base, "adom": adom}
        if each is not None:
            call["query_budget"] = each
        async with sem:
            try:
                env = await asyncio.wait_for(run_skill(skill, call, operation), timeout)
            except TimeoutError:
                return gap(
                    adom, "timeout", f"no result within {timeout}s; its searches were cancelled"
                )
            except Exception:  # noqa: BLE001 - one ADOM's fault is that ADOM's gap
                logger.exception("fan-out: skill %s failed for one ADOM", skill)
                return gap(adom, "skill_error")
        if env.get("status") != "success" or not isinstance(env.get("result"), dict):
            error = env.get("error")
            return gap(adom, error if isinstance(error, str) else "skill_error")
        inner = env["result"]
        stamp(inner, adom)
        partial = inner.get("partial") is True
        if inner.get("subject_type") == "indicators":
            partial = inner["sweep"]["partial"]
        status = "partial" if partial else "ok"
        return {"adom": adom, "status": status, "result": inner}

    tasks = [asyncio.create_task(one(a)) for a in names]
    try:
        done = await asyncio.gather(*tasks)
    finally:
        for task in tasks:  # a cancelled call must not leave ADOM runs (and searches) behind
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return dict(zip(names, done, strict=True))


# -- the single finalise step ---------------------------------------------------


def _rollup(
    order: tuple[str, ...], sections: dict[str, dict[str, Any]], skipped: int
) -> dict[str, Any]:
    """Worst-of over every ADOM asked for. Gaps and skipped ADOMs are ``unknown``; an ADOM that
    is itself partial cannot read as the best status."""
    rank = {s: i for i, s in enumerate(order)}
    best = order[-1]
    rows, statuses, known = [], [], []
    for adom, sec in sections.items():
        status = "unknown"
        if sec["status"] != "gap":
            value = sec["result"].get("overall")
            status = value if value in rank else "unknown"
            if status == best and sec["status"] == "partial":
                status = "unknown"
            if status != "unknown":
                known.append(status)
        statuses.append(status)
        rows.append({"adom": adom, "status": sec["status"], "overall": status})
    statuses += ["unknown"] * skipped

    def worst(items: list[str]) -> str:
        return min(items, key=rank.__getitem__) if items else "unknown"

    return {
        "overall": worst(statuses),
        "overall_known": worst(known),
        "counts": {s: statuses.count(s) for s in order},
        "per_adom": rows,
    }


def _derive(env: dict[str, Any], spec: FanoutSpec) -> None:
    """Everything that depends on which sections remain, in one place."""
    out = env["result"]
    sections, skipped = out["by_adom"], out["adoms_skipped"]
    contributed = [a for a, s in sections.items() if s["status"] != "gap"]
    failed = [
        {"adom": a, "error_code": s["error_code"]}
        for a, s in sections.items()
        if s["status"] == "gap"
    ]
    inner_partial = [a for a, s in sections.items() if s["status"] == "partial"]
    estate: dict[str, Any] = {
        "label": "estate-wide roll-up over the ADOMs in adoms_contributed only; "
        "adoms_failed and adoms_skipped are not in it",
        "adoms_requested": len(out["scope"]["requested"]),
        "adoms_contributed": contributed,
        "adoms_failed": failed,
        "adoms_skipped_count": len(skipped),
        "adoms_partial": inner_partial,
        "rollup_rule": spec.rule,
    }
    if spec.order is not None:
        estate.update(_rollup(spec.order, sections, len(skipped)))
    if out["skill"] == "abuse_candidates":
        estate["cross_adom_breadth"] = {
            "available": False,
            "reason": "not computed: candidates are per ADOM and a source seen in several ADOMs "
            "is not scored differently; the per-ADOM not_assessed text predates fan-out",
        }
    if "indicator_count" in out["limits"]:
        estate["adoms_checked"] = [a for a in contributed if a not in inner_partial]
        estate["adoms_hit"] = [a for a in contributed if sections[a]["result"]["sweep"]["hit"]]
        estate["rollup_rule"] = (
            "hits include partial results, checked requires measured counts and logs in each type"
        )
    out["estate"] = estate
    out["partial"] = bool(failed or skipped or inner_partial)
    lines = []
    if spec.order is not None:
        lines.append(
            f"estate overall {estate['overall']} over {len(contributed)} of "
            f"{estate['adoms_requested']} requested ADOM(s) (rule: {spec.rule})."
        )
    else:
        lines.append(
            f"{len(contributed)} of {estate['adoms_requested']} requested ADOM(s) have a result "
            f"(rule: {spec.rule})."
        )
    if failed:
        lines.append("gap: " + ", ".join(f"{f['adom']} ({f['error_code']})" for f in failed) + ".")
    if skipped:
        lines.append("skipped: " + ", ".join(f"{s['adom']} ({s['reason']})" for s in skipped) + ".")
    if inner_partial:
        lines.append(f"partial inside: {', '.join(inner_partial)}.")
    if out["partial"]:
        lines.append("partial: do not read any total here as covering every requested ADOM.")
    out["summary"] = lines
    excluded = out["scope"]["excluded_by_policy"]
    out["warnings"] = (
        [f"{excluded} ADOM(s) were left out by the operator policy and are not named."]
        if excluded
        else []
    )


def _finalise(env: dict[str, Any], spec: FanoutSpec, cap: int) -> None:
    """Derive, then omit the largest sections until the result fits, deriving after each cut.

    Each ADOM already trimmed itself to its share of the cap; this catches what is left (a
    skill with no trimming of its own, or a floor it cannot go below). An omitted section
    becomes a gap marker, so it is counted, named and makes the call partial.
    """
    _derive(env, spec)
    if cap <= 0:
        return
    out = env["result"]
    limit = int(cap * CAP_HEADROOM)
    while result_cap.serialised_size(env) > limit:
        live = {a: s for a, s in out["by_adom"].items() if s["status"] != "gap"}
        if not live:
            return
        big = max(live, key=lambda a: result_cap.serialised_size(live[a]))
        out["by_adom"][big] = gap(big, "RESULT_CAP_OMITTED")
        _derive(env, spec)
