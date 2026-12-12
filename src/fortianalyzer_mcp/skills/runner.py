"""Run one skill: the path shared by the ``fortianalyzer_skill`` tool and
the dispatch catalogue (``fortianalyzer_read`` / ``fortianalyzer_write``).

Kept free of the ``mcp`` singleton so importing it never registers a tool.
Parameters are validated against the skill's pydantic model, the handler
runs, and the output model is validated before anything is returned: a
validation failure is a skill error, never a malformed passthrough.
"""

import logging
from typing import Any

from pydantic import ValidationError

from fortianalyzer_mcp import adom_scope, audit
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.handlers import SkillExecutionError, SkillParamError
from fortianalyzer_mcp.skills.models import SCHEMA_VERSION
from fortianalyzer_mcp.utils.responses import error_response, redact

logger = logging.getLogger(__name__)

SKILL_IDS = ", ".join(sorted(SKILLS))


def _redact_warnings(node: Any) -> Any:
    """Redact every ``warnings`` list of strings in ``node``, at any depth.

    Reading the top-level key alone was enough while every skill returned a
    flat result. A skill that composes other skills is not flat: each
    composed section keeps its own ``warnings``, and the composing handler
    copies them upward with a section prefix. Only the copies were reaching
    the chokepoint, so each warning shipped twice, once scrubbed and once
    verbatim. Whichever of the two an operator reads is a coin toss, which
    is the same as not scrubbing at all.

    Only ``warnings`` is rewritten, and only its string elements, so no
    other field shape is touched. See issue #68 M4 for why this scrubbing
    exists at all.
    """
    if isinstance(node, dict):
        return {
            key: [redact(item) if isinstance(item, str) else item for item in value]
            if key == "warnings" and isinstance(value, list)
            else _redact_warnings(value)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [_redact_warnings(item) for item in node]
    return node


def _refusal(exc: ValidationError) -> str:
    """What pydantic refused and where, without what it was given.

    ``str(exc)`` quotes every offending input, cut to a head and a tail. With
    masking on, the params are resolved before the skill's model types them,
    so that quote was the plaintext of the caller's token: whole, or in
    pieces, which the output side cannot put back because it looks for a
    resolved value whole. On the output side the quote was the row a handler
    failed to model. The location, pydantic's message and the error type say
    what to fix, and none of them repeats the input.

    A location is joined with ``/``. One of its parts can be a key of the
    data, and the output side does not swap a value that follows a dot.
    """
    details = []
    for err in exc.errors(include_url=False, include_context=False, include_input=False):
        where = "/".join(str(part) for part in err["loc"])
        what = f"{err['msg']} [{err['type']}]"
        # An error about the model as a whole has no location.
        details.append(f"{where}: {what}" if where else what)
    count = exc.error_count()
    return (
        f"{count} validation error{'' if count == 1 else 's'} for {exc.title}: {'; '.join(details)}"
    )


def _default_adom() -> str:
    from fortianalyzer_mcp.utils.validation import get_default_adom

    return get_default_adom()


async def run_skill(
    skill: str, params: dict[str, Any] | None, operation: str = "fortianalyzer_skill"
) -> dict[str, Any]:
    """Run one skill under the ADOM policy; ``operation`` names the caller in errors.

    The skill's ADOM (its ``adom``, else the configured default) is checked before
    anything runs, and a refusal the client raises from inside the skill replaces
    the skill's own result, so a skill never reports success on partial data.
    """
    spec = SKILLS.get(skill)
    if spec is not None and audit.CALL.get() is not None:  # an unknown id is caller text
        given = params if isinstance(params, dict) else {}
        fanning = given.get("adoms") is not None
        audit.note_call(
            skill=skill,
            params=given,
            known=spec.params_model.model_fields,
            adom=None if fanning else given.get("adom") or _default_adom(),
        )
    if isinstance(params, dict) and params.get("adoms") is not None:
        # several ADOMs: each runs through this function with its own ``adom``
        from fortianalyzer_mcp.skills.fanout import run_fanout

        return await run_fanout(skill, params, operation)
    if not adom_scope.active():
        return await _run_skill(skill, params, operation)
    with adom_scope.scope_call() as holder:
        adom = (params or {}).get("adom") if isinstance(params, dict) else None
        if adom is None or (isinstance(adom, str) and not adom.strip()):
            from fortianalyzer_mcp.utils.validation import get_default_adom

            adom = get_default_adom()
        try:
            adom_scope.check(adom.strip() if isinstance(adom, str) else adom)
        except adom_scope.AdomNotAllowed as exc:
            adom_scope.note_refusal(exc)
        result = await _run_skill(skill, params, operation) if holder["refusal"] is None else None
        return adom_scope.settle(holder, result, operation, skill=skill)  # type: ignore[no-any-return]


async def _run_skill(skill: str, params: dict[str, Any] | None, operation: str) -> dict[str, Any]:
    """Validate, run and envelope one skill."""
    spec = SKILLS.get(skill)
    if spec is None:
        return error_response(
            error="unknown_skill",
            message=f"unknown skill {skill!r}; available: {SKILL_IDS} (or 'list')",
            operation=operation,
        )

    try:
        parsed = spec.params_model(**(params or {}))
    except ValidationError as exc:
        return error_response(
            error="invalid_skill_params",
            message=_refusal(exc),
            operation=operation,
            skill=skill,
        )

    try:
        result = await spec.handler(parsed)
    except SkillExecutionError as exc:
        return error_response(
            error="skill_failed",
            message=redact(str(exc)),
            operation=operation,
            skill=skill,
        )
    except SkillParamError as exc:
        # A caller-supplied value that no filter literal can hold (#164) is
        # the caller's input error, like a parameter pydantic refused. A
        # record value that cannot be written never raises: the handler
        # reports it as a gap, so anything else that raises is a fault.
        return error_response(
            error="invalid_skill_params",
            message=redact(str(exc)),
            operation=operation,
            skill=skill,
        )
    except ValidationError as exc:
        # The handler produced data that violates the documented output
        # contract — surface it as an error, never as a malformed result.
        logger.error("skill %s output failed schema validation: %s", skill, _refusal(exc))
        return error_response(
            error="skill_output_invalid",
            message=_refusal(exc),
            operation=operation,
            skill=skill,
        )
    except Exception as exc:
        logger.exception("skill %s raised unexpectedly", skill)
        return error_response(
            error="skill_error",
            message=redact(str(exc)),
            operation=operation,
            skill=skill,
        )

    # The success path does not go through error_response, so scrub the
    # caller-facing warnings here too: a degraded sub-call can carry raw FAZ
    # exception text (internal hostnames, session/token material) into a
    # warning. Redacting at the source covers today's warnings; this is the
    # belt-and-suspenders chokepoint for any warning shape. See issue #68 M4.
    dumped = _redact_warnings(result.model_dump())
    return {
        "status": "success",
        "skill": skill,
        "schema_version": SCHEMA_VERSION,
        "result": dumped,
    }
