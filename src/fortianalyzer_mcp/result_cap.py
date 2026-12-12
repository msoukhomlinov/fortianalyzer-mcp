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
_CALL: ContextVar[dict[str, bool] | None] = ContextVar("faz_result_cap_call", default=None)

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


def _advice(target: str) -> list[str]:
    advice = [
        "use a shorter time window",
        "request fewer fields (fields=[...])",
        "lower limit or top_n",
    ]
    if target in _PAGING_TOOLS:
        advice.append(
            "to page, call fortianalyzer_fetch_more_logs with the same tid, a lower limit "
            "and an offset; the tid stays valid"
        )
        advice.append("or aggregate instead of reading rows (group_by, count_only)")
    return advice


def overflow_error(operation: str, target: str, size: int, cap: int) -> dict[str, Any]:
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
        narrowing=_advice(target),
        retryable=False,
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

    def check(fn: Any, kwargs: dict[str, Any], result: Any, holder: dict[str, bool]) -> Any:
        size = serialised_size(result)
        if size <= cap:
            return result
        name = public_name(fn.__name__)
        # the dispatch tools carry the real operation in tool_name
        given = kwargs.get("tool_name")
        target = given if isinstance(given, str) else name
        if holder["write_sent"]:
            return omitted_write(name, target, size, cap)
        return overflow_error(name, target, size, cap)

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
