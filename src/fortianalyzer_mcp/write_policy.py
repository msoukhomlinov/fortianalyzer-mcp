"""Write policy: one allow/gate/deny decision per write tool, enforced in code.

Every tool whose annotation is CREATES, UPDATES or DESTRUCTIVE is wrapped at
registration (``install_write_policy`` patches ``mcp.tool``, like the masking
wrapper). The module-level name of the tool is the wrapped function, so full
mode, ``fortianalyzer_execute_advanced_tool`` (dynamic mode) and the skills handlers, which
all call that name, pass the same check. The policy is derived from the
annotation, so a new write tool cannot ship unprotected, and it is independent
of any confirmation a client may show.

Environment (read at call time from the cached settings):

``FAZ_READ_ONLY=true``
    Every write resolves to ``deny``.
``FAZ_WRITE_POLICY=pattern:mode,...``
    ``pattern`` is ``*``, a category (``creates``, ``updates``,
    ``destructive``) or an exact tool name; ``mode`` is ``allow``, ``gate`` or
    ``deny``. Most specific wins: tool, category, ``*``. Unmatched: DESTRUCTIVE
    ``deny``, CREATES and UPDATES ``allow``.

A write tool also takes ``preview=true``: it returns a structured preview and
changes nothing. A ``gate`` write asks the person once through MCP form
elicitation; a caller that cannot be asked gets ``GATE_UNSUPPORTED`` and
nothing is sent. The server never asks on its own.

Imports nothing heavy at top level: ``utils.config`` imports this module to
validate the variable.
"""

import inspect
import json
from collections.abc import Callable
from functools import wraps
from typing import Annotated, Any

from pydantic import BaseModel, Field
from pydantic_core import to_jsonable_python

from fortianalyzer_mcp import audit
from fortianalyzer_mcp.naming import PREFIX, public_name
from fortianalyzer_mcp.result_cap import note_write_sent
from fortianalyzer_mcp.tool_annotations import CATEGORIES

MODES = ("allow", "gate", "deny")
#: Annotation category -> policy key. UNCONSTRAINED (``fortianalyzer_execute_advanced_tool``)
#: is not here on purpose: it enforces nothing itself, the tool it dispatches
#: to does.
WRITE_CATEGORIES = ("CREATES", "UPDATES", "DESTRUCTIVE")
_DEFAULT_MODE = {"CREATES": "allow", "UPDATES": "allow", "DESTRUCTIVE": "deny"}
#: Every wrapped write tool, name -> category. Filled as tools register.
WRITE_TOOLS: dict[str, str] = {}


def parse_rules(raw: str) -> tuple[dict[str, str], list[str]]:
    """``pattern:mode,...`` -> (rules, every problem found)."""
    rules: dict[str, str] = {}
    errors: list[str] = []
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry:
            if raw and raw.strip():
                errors.append("empty entry")
            continue
        pattern, _, mode = entry.rpartition(":")
        pattern, mode = pattern.strip(), mode.strip().lower()
        if pattern.upper() in WRITE_CATEGORIES:
            pattern = pattern.lower()
        if not pattern or mode not in MODES:
            errors.append(f"{entry!r}: expected pattern:{'|'.join(MODES)}")
        elif (
            pattern != "*"
            and pattern not in (c.lower() for c in WRITE_CATEGORIES)
            and not pattern.startswith(PREFIX)
        ):
            # 2.21.0 renamed every tool; an old name must fail loudly, not silently match nothing
            errors.append(f"{pattern!r} is not a served tool name: use {public_name(pattern)!r}")
        elif pattern in rules:
            errors.append(f"{pattern!r} appears twice")
        else:
            rules[pattern] = mode
    return rules, errors


def validate_rules() -> None:
    """Refuse a rule naming a tool that is not a registered write tool.

    Run once the tool modules are imported: full mode at start-up, dynamic
    mode on the first ``fortianalyzer_execute_advanced_tool`` call (modules load lazily).
    """
    rules, _ = parse_rules(_settings().FAZ_WRITE_POLICY)
    known = {"*", *(c.lower() for c in WRITE_CATEGORIES), *WRITE_TOOLS}
    unknown = sorted(set(rules) - known)
    if unknown:
        raise ValueError(f"FAZ_WRITE_POLICY names no write tool or category: {', '.join(unknown)}")


def _settings() -> Any:
    from fortianalyzer_mcp.utils.config import get_settings

    return get_settings()


def resolve(tool: str, category: str) -> tuple[str, str]:
    """(mode, source) for a write tool: what decided it."""
    settings = _settings()
    if settings.FAZ_READ_ONLY:
        return "deny", "FAZ_READ_ONLY"
    rules, _ = parse_rules(settings.FAZ_WRITE_POLICY)
    for key in (tool, category.lower(), "*"):
        if key in rules:
            return rules[key], f"FAZ_WRITE_POLICY[{key}]"
    return _DEFAULT_MODE[category], f"default for {category}"


def category_of(annotations: Any) -> str | None:
    """The write category of a tool's annotations, None for a reader.

    Anything that is not an approved read-only or dispatcher category counts
    as DESTRUCTIVE: an unrecognised annotation fails closed.
    """
    for name, approved in CATEGORIES.items():
        if annotations == approved:
            return name if name in WRITE_CATEGORIES else None
    if annotations is not None and getattr(annotations, "read_only_hint", False):
        return None
    return "DESTRUCTIVE"


def _denied(tool: str, code: str, message: str, **extra: Any) -> dict[str, Any]:
    from fortianalyzer_mcp.utils.responses import error_response

    return error_response(
        error=code, message=message, operation=tool, tool_name=tool,
        next="stop", retryable=False, **extra,
    )  # fmt: skip


_PREVIEW_LIMIT = 4000
_CONFIRM_LIMIT = 1500  # a person must see ALL of what will run, or the gate refuses


def _preview(
    fn: Callable[..., Any], category: str, mode: str, source: str, kwargs: dict[str, Any]
) -> dict[str, Any]:
    from fortianalyzer_mcp.utils.validation import sanitize_for_logging

    args = sanitize_for_logging(to_jsonable_python(kwargs, fallback=str))
    text = json.dumps(args, default=str)
    if len(text) > _PREVIEW_LIMIT:  # bound the display, never the executed arguments
        args = {"truncated": text[:_PREVIEW_LIMIT], "total_chars": len(text)}
    doc = (fn.__doc__ or "").strip().splitlines()
    return {
        "status": "preview",
        "preview_version": 1,
        "tool": public_name(fn.__name__),
        "effect": doc[0] if doc else public_name(fn.__name__),
        "category": category,
        "policy": {"mode": mode, "source": source},
        "requires_confirmation": mode == "gate",
        "arguments": args,
        "changed": False,
        "next": "call again without preview=true to apply",
    }  # fmt: skip


class _Confirm(BaseModel):
    confirm: bool = Field(description="Apply this change")


async def _confirm(preview: dict[str, Any], ctx: Any) -> dict[str, Any] | None:
    """None when a person confirmed, else the refusal. One ask, no code scheme."""
    from mcp_types import ClientCapabilities, ElicitationCapability

    tool = preview["tool"]
    unsupported = _denied(
        tool, "GATE_UNSUPPORTED",
        f"{tool} needs a person to confirm it and this caller cannot be asked. "
        "Nothing was sent. Set the policy to allow or deny for unattended use.",
    )  # fmt: skip
    if ctx is None:
        return unsupported
    try:
        session = ctx.request_context.session
        if not session.check_client_capability(
            ClientCapabilities(elicitation=ElicitationCapability())
        ):
            return unsupported
        shown = json.dumps(preview["arguments"], default=str)
        if "total_chars" in preview["arguments"] or len(shown) > _CONFIRM_LIMIT:
            return _denied(
                tool, "GATE_UNSUPPORTED",
                f"{tool} has arguments too large to show in full for confirmation. "
                "Nothing was sent. Use a smaller batch, or set the policy to allow or deny.",
            )  # fmt: skip
        text = f"Apply {tool}? {preview['effect']}\n{shown}"
        answer = await ctx.elicit(text, _Confirm)
    except Exception:
        return unsupported
    # a client may accept with no content; treat that as not confirmed, never as an error
    if answer.action == "accept" and bool(getattr(answer.data, "confirm", False)):
        return None
    return _denied(tool, "GATE_DECLINED", f"{tool} was not confirmed. Nothing was sent.")


def enforce(fn: Callable[..., Any], category: str) -> Callable[..., Any]:
    """Wrap one write tool in the policy. Adds ``preview`` and an injected ``ctx``."""
    from mcp.server.mcpserver import Context

    name = public_name(fn.__name__)
    WRITE_TOOLS[name] = category

    @wraps(fn)
    async def guarded(*args: Any, preview: bool = False, ctx: Any = None, **kwargs: Any) -> Any:
        mode, source = resolve(name, category)
        if mode == "deny":
            audit.note_write(name, category, mode, source, "refused")
            return _denied(
                name, "OP_NOT_ALLOWED",
                f"{name} ({category}) is denied by {source}. Nothing was sent. "
                "The operator changes this with FAZ_READ_ONLY / FAZ_WRITE_POLICY.",
                policy_mode="deny",
            )  # fmt: skip
        shown = _preview(fn, category, mode, source, kwargs)
        if preview:
            audit.note_write(name, category, mode, source, "preview")
            return shown
        if mode == "gate" and (refusal := await _confirm(shown, ctx)) is not None:
            gate = "declined" if refusal["error"] == "GATE_DECLINED" else "unsupported"
            audit.note_write(name, category, mode, source, "refused", gate)
            return refusal
        audit.note_write(
            name, category, mode, source, "apply", "confirmed" if mode == "gate" else None
        )
        if (await audit.intent(name)) is not None:
            return _denied(
                name, audit.UNAVAILABLE,
                f"{name} needs its audit record written first and the audit log is not "
                "writable. Nothing was sent. The operator controls FAZ_AUDIT_REQUIRED_FOR_WRITES.",
            )  # fmt: skip
        note_write_sent()
        return await fn(*args, **kwargs)

    sig = inspect.signature(fn)
    flag = Annotated[bool, Field(description="Return a preview of the change and apply nothing")]
    extra = [
        inspect.Parameter("preview", inspect.Parameter.KEYWORD_ONLY, default=False, annotation=flag),
        inspect.Parameter("ctx", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=Context | None),
    ]  # fmt: skip
    guarded.__signature__ = sig.replace(parameters=[*sig.parameters.values(), *extra])  # type: ignore[attr-defined]
    guarded.__annotations__ = {**fn.__annotations__, "preview": flag, "ctx": Context | None}
    return guarded


def install_write_policy(mcp: Any) -> None:
    """Patch ``mcp.tool`` so every write tool registered afterwards is guarded.

    Call after ``install_masking`` and before any tool module is imported, so
    the policy sits inside the masking wrapper (a refusal is masked like any
    result).
    """
    original_tool = mcp.tool

    def patched_tool(*args: Any, **kwargs: Any) -> Any:
        category = category_of(kwargs.get("annotations"))

        def register(fn: Any) -> Any:
            guarded = fn if category is None else enforce(fn, category)
            return original_tool(*args, **kwargs)(guarded)

        return register

    mcp.tool = patched_tool
