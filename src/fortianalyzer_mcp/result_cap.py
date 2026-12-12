"""Hard cap on the serialised size of one tool result (``FAZ_MAX_RESULT_BYTES``).

Installed as the OUTERMOST layer of ``mcp.tool`` (before masking is installed),
so it sees what the client receives: output after masking, after the write
policy, whatever the mode. Full-mode tools, ``fortianalyzer_execute_advanced_tool``,
``fortianalyzer_read`` / ``fortianalyzer_write`` (``_run_operation``) and skills are
all registered tools, so one wrapper covers them. A tool called from inside
another (dispatch reaching a catalogue tool) runs bare: only the outermost call
is measured, once, on the final answer.

Over the cap a read returns a ``RESULT_TOO_LARGE`` error and nothing else of the
payload. A write that was already sent returns a small success marker instead
(``result_omitted``), because an error would invite a retry of a completed write.

Size is the UTF-8 length of the JSON the SDK emits as text content (indent 2,
the same serialiser). The structured copy a client may also receive is not
counted, so the wire total can be up to about twice the cap.
"""

import inspect
import json
from contextvars import ContextVar
from functools import wraps
from typing import Any

import pydantic_core

from fortianalyzer_mcp.naming import public_name
from fortianalyzer_mcp.utils.responses import error_response

# One mutable holder per outermost call; write_policy flips it when a write is sent.
_CALL: ContextVar[dict[str, Any] | None] = ContextVar("faz_result_cap_call", default=None)

_PAGING_TOOLS = {"fortianalyzer_query_logs", "fortianalyzer_fetch_more_logs"}


def note_write_sent() -> None:
    """Called by the write policy just before a write tool runs."""
    holder = _CALL.get()
    if holder is not None:
        holder["write_sent"] = True


def serialised_size(result: Any) -> int:
    try:
        return len(pydantic_core.to_json(result, fallback=str, indent=2))
    except pydantic_core.PydanticSerializationError:
        # A lone surrogate has no UTF-8 form; the cap must not change that failure into its own.
        text = json.dumps(result, default=str, indent=2, ensure_ascii=False)
        return len(text.encode("utf-8", "surrogatepass"))


def note_params(names: Any) -> None:
    """Called by the dispatchers with the parameter names of the operation they resolved."""
    holder = _CALL.get()
    if holder is not None:
        holder["params"] = set(names)


def _handle(target: str, result: Any) -> int | None:
    """The reusable log-search handle in a dropped result, else None.

    Only a log page from fortianalyzer_query_logs / fortianalyzer_fetch_more_logs carries one
    (guide: tid-families). A FortiView, report or rescan id is one-shot or another family and
    is never carried, because the paging advice would not apply to it.
    """
    if not isinstance(result, dict):
        return None
    tid = result.get("tid")
    if (
        target in _PAGING_TOOLS
        and "logs" in result
        and isinstance(tid, int)
        and not isinstance(tid, bool)
    ):
        return tid
    return None


def _advice(params: set[str], tid: int | None) -> list[str]:
    """Narrowing steps the tool can follow: only parameters it really has."""
    advice = []
    if "time_range" in params:
        advice.append("use a shorter time_range")
    if "fields" in params:
        advice.append("request fewer fields (fields=[...])")
    for name in ("limit", "top_n"):
        if name in params:
            advice.append(f"lower {name}")
    if tid is not None:
        advice.append(
            f"page with fortianalyzer_fetch_more_logs(tid={tid}, limit=<lower>, offset=<n>); "
            f"{tid} is the reusable log-search handle of the search that just ran and stays valid"
        )
    if {"group_by", "count_only"} <= params:
        advice.append("or aggregate instead of reading rows (group_by, count_only)")
    return advice or ["narrow the request's scope or filters; this tool has no size parameter"]


def overflow_error(
    operation: str, target: str, size: int, cap: int, params: set[str], result: Any
) -> dict[str, Any]:
    tid = _handle(target, result)
    extra: dict[str, Any] = {"tid": tid} if tid is not None else {}
    return error_response(
        error="RESULT_TOO_LARGE",
        message=(
            f"{target} produced {size} bytes, over the {cap}-byte cap "
            "(FAZ_MAX_RESULT_BYTES). Nothing is returned. Narrow the request and call again."
        ),
        operation=operation,
        attempted_bytes=size,
        cap_bytes=cap,
        next="narrow the request and call again",
        narrowing=_advice(params, tid),
        retryable=False,
        **extra,
    )


def omitted_write(operation: str, target: str, size: int, cap: int) -> dict[str, Any]:
    return {
        "status": "success",
        "result_omitted": True,
        "operation": operation,
        "attempted_bytes": size,
        "cap_bytes": cap,
        "message": (
            f"{target} was applied. Its result was {size} bytes, over the {cap}-byte cap "
            "(FAZ_MAX_RESULT_BYTES), so it is not returned. Do not repeat the write."
        ),
        "next": "verify with a read; do not repeat the write",
    }


def install_result_cap(mcp: Any, max_bytes: int | None = None) -> None:
    """Patch ``mcp.tool`` so every tool registered afterwards is size-capped.

    Must run before ``install_masking`` so this wrapper is the outermost one.
    ``max_bytes`` defaults to ``FAZ_MAX_RESULT_BYTES``; 0 installs nothing.
    """
    if max_bytes is None:
        from fortianalyzer_mcp.utils.config import get_settings

        max_bytes = get_settings().FAZ_MAX_RESULT_BYTES
    if max_bytes <= 0:
        return
    cap = max_bytes
    original_tool = mcp.tool

    def check(fn: Any, kwargs: dict[str, Any], result: Any, holder: dict[str, Any]) -> Any:
        from fortianalyzer_mcp import audit

        call = audit.CALL.get()
        # Reserve audit_status too, since the final sink write can still fail.
        size = serialised_size(audit.stamp(result, call, False) if call else result)
        if size <= cap:
            return result
        name = public_name(fn.__name__)
        # the dispatch tools carry the real operation in tool_name
        given = kwargs.get("tool_name")
        target = given if isinstance(given, str) else name
        if holder["write_sent"]:
            return omitted_write(name, target, size, cap)
        params = holder.get("params")
        if params is None:  # a direct call: the tool's own signature
            params = set() if "tool_name" in kwargs else set(inspect.signature(fn).parameters)
        return overflow_error(name, target, size, cap, params, result)

    def patched_tool(*args: Any, **kwargs: Any) -> Any:
        decorator = original_tool(*args, **kwargs)

        def register(fn: Any) -> Any:
            if inspect.iscoroutinefunction(fn):

                @wraps(fn)
                async def async_capped(*fa: Any, **fk: Any) -> Any:
                    if _CALL.get() is not None:
                        return await fn(*fa, **fk)
                    holder = {"write_sent": False}
                    token = _CALL.set(holder)
                    try:
                        return check(fn, fk, await fn(*fa, **fk), holder)
                    finally:
                        _CALL.reset(token)

                return decorator(async_capped)

            @wraps(fn)
            def sync_capped(*fa: Any, **fk: Any) -> Any:
                if _CALL.get() is not None:
                    return fn(*fa, **fk)
                holder = {"write_sent": False}
                token = _CALL.set(holder)
                try:
                    return check(fn, fk, fn(*fa, **fk), holder)
                finally:
                    _CALL.reset(token)

            return decorator(sync_capped)

        return register

    mcp.tool = patched_tool


#: Bytes one skill may use when it runs as one ADOM of a fan-out (set per ADOM task).
SKILL_CAP_SHARE: ContextVar[int | None] = ContextVar("faz_skill_cap_share", default=None)


def skill_cap(configured: int) -> int:
    """The cap a skill trims itself to: ``FAZ_MAX_RESULT_BYTES``, or its share inside a fan-out.

    0 (cap disabled) stays 0. The share only ever lowers the cap, so one ADOM's result
    cannot be larger than the single-ADOM call would have allowed.
    """
    share = SKILL_CAP_SHARE.get()
    if share is None or configured <= 0:
        return configured
    return min(configured, share)
