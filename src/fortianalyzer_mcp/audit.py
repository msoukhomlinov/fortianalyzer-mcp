"""Per-call audit log (``FAZ_AUDIT_LOG``): who ran what, against which ADOM, with what outcome.

One JSON line per OUTERMOST tool call, written by a wrapper that is the outermost layer
of ``mcp.tool`` (installed before the result cap). Full-mode tools, the dynamic
``fortianalyzer_execute_advanced_tool``, the dispatch ``fortianalyzer_read`` /
``fortianalyzer_write``, ``fortianalyzer_skill`` and the skill operations are all registered
tools, so one wrapper covers every mode. A tool, skill or fan-out child run from inside
another call finds the call's record already open and runs bare: it never writes a record.

What is never written: results, filters, free text, argument values that are strings,
tokens, credentials, exception or error messages. Arguments are reduced to a strict
allowlist (:func:`summarise`): parameter names the operation really has, booleans, numbers
of a few budget-like parameters, string lengths, collection sizes. Everything else is
dropped. ADOM names are recorded (an audit trail needs the tenant). See docs/audit.md.

A write that is about to be applied writes an ``intent`` record first (same ``audit_id``),
then the ``final`` record. With ``FAZ_AUDIT_REQUIRED_FOR_WRITES`` a write whose intent
cannot be written is refused before it runs.

Imports nothing heavy at top level: ``write_policy`` imports this module.
"""

import asyncio
import atexit
import inspect
import json
import logging
import logging.handlers
import math
import os
import re
import sys
import time
import uuid
from collections.abc import Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from typing import Any

from fortianalyzer_mcp.naming import public_name

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
#: Refusal code of a write whose intent record could not be written (required mode).
UNAVAILABLE = "AUDIT_UNAVAILABLE"
#: Seconds between two "the audit sink is failing" warnings.
WARN_INTERVAL = 60.0

#: One mutable record per outermost call, shared by every task the call starts.
_REQUEST: ContextVar[dict[str, str] | None] = ContextVar("audit_request", default=None)
CALL: ContextVar[dict[str, Any] | None] = ContextVar("faz_audit_call", default=None)
#: Identity of the caller as the transport delivered it (set by the HTTP middleware).
CALLER: ContextVar[tuple[str, str] | None] = ContextVar("faz_audit_caller", default=None)
#: ``none`` (not authenticated) or ``token:configured``, set by the server.
PRINCIPAL: ContextVar[str] = ContextVar("faz_audit_principal", default="none")

_STATE: dict[str, Any] = {"writer": None, "required": False, "transport": "unknown"}

# -- the allowlist ------------------------------------------------------------

#: Numbers are written for these parameter names only (limits, budgets, windows in hours).
#: Identifiers (tid, epid, euid, ports, policy ids, session ids) are customer-adjacent: not here.
NUMERIC_ALLOWLIST = frozenset(
    {
        "limit", "offset", "top_n", "top_limit", "max_alerts", "max_downloads",
        "max_lateral_searches", "max_logs_per_alert", "max_sweep_searches", "min_count",
        "query_budget", "timeout", "poll_interval", "activity_limit", "alerts_scan_limit",
        "dlp_limit", "lateral_limit", "sweep_limit", "export_max_entries", "anomaly_percentile",
        "coverage_bucket_hours", "last_hours", "read_limit", "write_limit",
    }
)  # fmt: skip
_RELATIVE_WINDOW = re.compile(r"\d{1,5}-(?:minute|hour|day|week|month)s?")
_ADOM = re.compile(r"[A-Za-z0-9_-]{1,64}")
#: A machine code (``RESULT_TOO_LARGE``, ``skill_failed``); anything else is not trusted.
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,47}")
_MAX_LISTED_ADOMS = 200


#: Write-policy category -> the ``effect`` of the record.
EFFECTS = {"CREATES": "create", "UPDATES": "update", "DESTRUCTIVE": "destructive"}


def adom_name(value: Any) -> str | None:
    """A plain ADOM name, ``<invalid>`` for text that is not one, None for nothing."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, str) and _ADOM.fullmatch(value.strip()):
        return value.strip()
    return "<invalid>"


def code_of(value: Any) -> str:
    return value if isinstance(value, str) and _CODE.fullmatch(value) else "unspecified"


def summarise(values: Mapping[str, Any], known: Any = None) -> dict[str, Any]:
    """The loggable shape of arguments. Values are dropped unless the allowlist keeps them.

    ``known`` is the set of parameter names the operation really has: a caller-chosen key
    outside it is counted, never written (a key of a ``parameters`` dict is caller text).
    """
    out: dict[str, Any] = {
        "names": [], "numbers": {}, "flags": {}, "windows": {}, "string_lengths": {},
        "collections": {},
    }  # fmt: skip
    unknown = 0
    for key, value in values.items():
        if value is None or key == "ctx":
            continue
        if not isinstance(key, str) or (known is not None and key not in known):
            unknown += 1
            continue
        out["names"].append(key)
        if isinstance(value, bool):
            out["flags"][key] = value
        elif isinstance(value, int | float):
            if key in NUMERIC_ALLOWLIST and math.isfinite(value):
                out["numbers"][key] = value
        elif isinstance(value, str):
            if key == "time_range" and _RELATIVE_WINDOW.fullmatch(value.strip()):
                out["windows"][key] = value.strip()
            elif key == "time_range" and "|" in value:
                out["windows"][key] = "custom"
            else:
                out["string_lengths"][key] = len(value)
        elif isinstance(value, list | tuple | set | dict):
            out["collections"][key] = len(value)
    out["names"].sort()
    if known is not None:
        out["unknown_names"] = unknown
    return out


# -- the sink -----------------------------------------------------------------


class _Strict:
    """A handler that lets a failed write reach the caller instead of printing it."""

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802
        raise  # noqa: PLE0704 - called from emit's except block: re-raises the write failure


class _FileHandler(_Strict, logging.handlers.RotatingFileHandler):
    def _open(self) -> Any:
        # owner-only: the file names tenants
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        return os.fdopen(fd, "a", encoding=self.encoding)


class _StreamHandler(_Strict, logging.StreamHandler):
    pass


class Writer:
    """Single-thread writer: lines are written in order, off the event loop, and a failing
    sink is counted (``failures``) and warned about once per interval, never raised."""

    def __init__(self, handler: logging.Handler) -> None:
        self._handler = handler
        self._pool = ThreadPoolExecutor(1, thread_name_prefix="faz-audit")
        self.failures = 0
        self._last_warning = -math.inf

    def _write(self, line: str) -> bool:
        try:
            self._handler.handle(logging.makeLogRecord({"msg": line}))
        except Exception as exc:  # noqa: BLE001 - the sink must never break a call
            self.failures += 1
            now = time.monotonic()
            if now - self._last_warning >= WARN_INTERVAL:
                self._last_warning = now
                logger.warning(
                    "audit sink unavailable (%s): %d record(s) not written since start",
                    type(exc).__name__, self.failures,
                )  # fmt: skip
            return False
        return True

    def submit(self, line: str) -> "Future[bool]":
        try:
            return self._pool.submit(self._write, line)
        except RuntimeError:  # closed
            self.failures += 1
            done: Future[bool] = Future()
            done.set_result(False)
            return done

    def flush(self) -> None:
        self._pool.submit(lambda: None).result()

    def close(self) -> None:
        """Write what is queued, then close the sink."""
        self._pool.shutdown(wait=True)
        self._handler.close()


def open_sink(spec: str, max_bytes: int, backups: int) -> Writer:
    """``stderr`` / ``stdout`` / a file path (size-capped, ``backups`` rotated files kept)."""
    low = spec.strip().lower()
    if low in ("stderr", "stdout"):
        return Writer(_StreamHandler(sys.stderr if low == "stderr" else sys.stdout))
    path = Path(spec).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    return Writer(_FileHandler(path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8"))


# -- state --------------------------------------------------------------------


def configure(writer: Writer | None, required: bool = False) -> None:
    """Install (or, with None, remove) the sink. The previous one is flushed and closed."""
    old = _STATE["writer"]
    _STATE.update(writer=writer, required=required and writer is not None)
    if old is not None and old is not writer:
        old.close()


def active() -> bool:
    return _STATE["writer"] is not None


def set_transport(name: str) -> None:
    _STATE["transport"] = name


def stats() -> dict[str, Any]:
    writer = _STATE["writer"]
    return {"enabled": writer is not None, "audit_unavailable": writer.failures if writer else 0}


def flush() -> None:
    """Block until every queued line is written (shutdown, tests)."""
    writer = _STATE["writer"]
    if writer is not None:
        writer.flush()


def bind_caller(headers: Any, header: str, trust: bool = False) -> None:
    """Record what the HTTP request says about its caller (HTTP middleware).

    The identity header is client-settable: it is kept as ``claimed_identity`` and is
    ``gateway`` trust only when the operator asserts a gateway sets it
    (``FAZ_AUDIT_TRUST_IDENTITY_HEADER``). The value is reduced to printable ASCII and
    128 characters, so it cannot split or forge a line. The principal starts as ``none``.
    """
    PRINCIPAL.set("none")
    CALLER.set(None)
    if not header:
        return
    wanted = header.lower().encode()
    for key, value in headers:
        if key.lower() == wanted:
            text = value.decode("latin-1")[:128]
            claimed = "".join(c if " " <= c <= "~" else "?" for c in text).strip()
            if claimed:
                CALLER.set((claimed, "gateway" if trust else "unverified"))
            return


def bind_principal() -> None:
    """After the server itself accepted its one ``MCP_AUTH_TOKEN``: the fixed label
    ``token:configured``. Nothing is derived from the credential, because a hash of it in a
    log is an offline guessing oracle, and one token cannot tell its holders apart anyway."""
    PRINCIPAL.set("token:configured")


# -- the record ---------------------------------------------------------------


def note_call(
    *,
    skill: str | None = None,
    operation: str | None = None,
    params: Mapping[str, Any] | None = None,
    known: Any = None,
    adom: Any = "",
) -> None:
    """Add what a dispatcher resolved to the running call. The first note of a field wins,
    so a fan-out child (or a skill run from a catalogue operation) cannot overwrite it."""
    call = CALL.get()
    if call is None:
        return
    if skill is not None and call["skill_id"] is None:
        call["skill_id"] = skill
    if operation is not None and call["operation"] is None:
        call["operation"] = operation
    if params is not None and call["params"] is None:
        call["params"] = summarise(params, known)
    if adom != "" and call["adom_noted"] is False:
        call["adom"], call["adom_noted"] = adom_name(adom), True


def note_provider(name: str) -> None:
    """Only the registered provider identifier, never the lookup target."""
    call = CALL.get()
    if call is not None:
        names = call.setdefault("providers", [])
        if name not in names:
            names.append(name)


def note_write(
    tool: str, category: str, mode: str, source: str, phase: str, gate: str | None = None
) -> None:
    """Called by the write policy with its decision (``phase``: refused, preview, apply)."""
    call = CALL.get()
    if call is None:
        return
    call["effect"] = EFFECTS.get(category, "destructive")
    if len(call["writes"]) < 20:
        call["writes"].append(
            {"tool": tool, "decision": mode, "source": source, "phase": phase, "gate": gate}
        )


def _fanout_hook(record: dict[str, Any]) -> None:
    """The fan-out audit seam: the parent call's record carries the ADOM sets and the
    counts of child outcomes (codes only)."""
    call = CALL.get()
    if call is None:
        raise LookupError("fan-out ran outside an audited call")
    sets = {
        key: [a for a in record.get(key, [])[:_MAX_LISTED_ADOMS] if adom_name(a) == a]
        for key in ("requested", "permitted", "refused", "succeeded", "failed", "skipped")
    }
    call["fanout"] = {
        "mode": record.get("mode"),
        **{f"{k}_count": len(record.get(k, [])) for k in sets},
        **sets,
        "excluded_by_policy": record.get("excluded_by_policy") or 0,
        "child_outcomes": {code_of(k): v for k, v in (record.get("child_outcomes") or {}).items()},
    }
    call["adom"], call["adom_noted"] = None, True


_REFUSED = frozenset(
    {
        "ADOM_NOT_ALLOWED", "OP_NOT_ALLOWED", "GATE_DECLINED", "GATE_UNSUPPORTED",
        "NOT_A_READ_OPERATION", "NOT_A_WRITE_OPERATION", UNAVAILABLE, "no_adoms_permitted",
        "adoms_over_cap", "adoms_not_supported",
    }
)  # fmt: skip


def classify(result: Any) -> tuple[str, str | None]:
    """(outcome, code) of a finished result: ok, partial, refused, overflow or error."""
    if not isinstance(result, dict):
        return "ok", None
    if result.get("result_omitted") is True:
        return "overflow", "result_omitted"
    if result.get("status") == "error" or (
        result.get("status") is None and isinstance(result.get("error"), str)
    ):
        code = code_of(result.get("error"))
        if code == "RESULT_TOO_LARGE":
            return "overflow", code
        return ("refused" if code in _REFUSED else "error"), code
    inner = result.get("result")
    if result.get("partial") is True or (isinstance(inner, dict) and inner.get("partial") is True):
        return "partial", None
    return "ok", None


def _queries_used(result: Any) -> int | None:
    if not isinstance(result, dict):
        return None
    inner = result.get("result")
    for node in (result, inner):
        value = node.get("queries_used") if isinstance(node, dict) else None
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _result_size(result: Any) -> int | None:
    from fortianalyzer_mcp.result_cap import serialised_size

    try:
        return serialised_size(result)
    except Exception:  # noqa: BLE001 - a size is a nicety, the record is not
        return None


def build(
    call: dict[str, Any], phase: str, result: Any = None, exc: BaseException | None = None
) -> dict[str, Any]:
    """One record. ``phase``: ``intent`` (before a write is applied) or ``final``."""
    rec: dict[str, Any] = {
        "audit_id": call["audit_id"],
        "schema": SCHEMA_VERSION,
        "phase": phase,
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "server_version": call["server_version"],
        "transport": _STATE["transport"],
        "mode": call["mode"],
        "tool": call["tool"],
        "skill_id": call["skill_id"],
        "operation": call["operation"],
        "effect": call["effect"],
        "caller": {
            "principal": call["principal"],
            "claimed_identity": call["identity"][0] if call["identity"] else None,
            "identity_trust": call["identity"][1] if call["identity"] else "none",
        },
        "adom": call["adom"],
        "fanout": call["fanout"],
        "args": call["args"],
        "params": call["params"],
        "write": call["writes"] or None,
    }
    if call.get("providers"):
        rec["providers"] = call["providers"]
    if phase == "intent":
        rec["outcome"] = None
        return rec
    rec["duration_ms"] = round((time.monotonic() - call["t0"]) * 1000)
    code: str | None
    if exc is not None:
        cancelled = isinstance(exc, asyncio.CancelledError)
        outcome, code = "error", "cancelled" if cancelled else code_of(type(exc).__name__)
    else:
        outcome, code = classify(result)
    rec.update(
        outcome=outcome,
        code=code,
        intent_recorded=call["intent"],
        queries_used=_queries_used(result),
        result_bytes=_result_size(stamp(result, call, True)) if exc is None else None,
        cap_applied=outcome == "overflow",
    )
    attempted = result.get("attempted_bytes") if isinstance(result, dict) else None
    rec["attempted_bytes"] = (
        attempted if isinstance(attempted, int) and not isinstance(attempted, bool) else None
    )
    return rec


def _line(rec: dict[str, Any]) -> str:
    return json.dumps(rec, separators=(",", ":"), ensure_ascii=True, default=str)


def _begin(name: str, effect: str, sig: inspect.Signature, fa: tuple, fk: dict) -> dict[str, Any]:
    from fortianalyzer_mcp import __version__
    from fortianalyzer_mcp.utils.config import get_settings

    adom = None
    args: dict[str, Any] | None = None
    try:
        bound = sig.bind_partial(*fa, **fk).arguments
    except TypeError:  # malformed call: the tool's own signature refuses it
        bound = None
    if bound is not None:
        args = summarise(bound)
        key = "name" if name == "fortianalyzer_get_adom" else "adom"
        if key in sig.parameters:
            adom = adom_name(bound.get(key, sig.parameters[key].default))
            if adom is None:
                from fortianalyzer_mcp.utils.validation import get_default_adom

                adom = adom_name(get_default_adom())
    audit_id = str(uuid.uuid4())
    request = _REQUEST.get()
    if request is not None:
        request["audit_id"] = audit_id
    return {
        "audit_id": audit_id,
        "t0": time.monotonic(),
        "server_version": __version__,
        "mode": get_settings().FAZ_TOOL_MODE,
        "tool": name,
        "effect": effect,
        "skill_id": None,
        "operation": None,
        "adom": adom,
        "adom_noted": False,
        "args": args,
        "params": None,
        "writes": [],
        "fanout": None,
        "intent": False,
        "identity": CALLER.get(),
        "principal": PRINCIPAL.get(),
    }


def _submit(
    call: dict[str, Any], result: Any = None, exc: BaseException | None = None
) -> "Future[bool]":
    writer = _STATE["writer"]
    try:
        line = _line(build(call, "final", result, exc))
    except Exception as err:  # noqa: BLE001 - never let a record break the call
        logger.warning("audit record could not be built (%s)", type(err).__name__)
        done: Future[bool] = Future()
        done.set_result(False)
        if writer is not None:
            writer.failures += 1
        return done
    return writer.submit(line)  # type: ignore[no-any-return]


def stamp(result: Any, call: dict[str, Any], recorded: bool) -> Any:
    """The response with its ``audit_id`` (only a dict can carry one)."""
    if not isinstance(result, dict):
        return result
    out = {**result, "audit_id": call["audit_id"]}
    if not recorded or call.get("intent_failed"):
        out["audit_status"] = "unavailable"
    return out


def _mark_unwritten(call: dict[str, Any]) -> None:
    if call["writes"]:
        call["writes"][-1]["phase"] = "refused"
        call["writes"][-1]["gate"] = "audit_unavailable"


async def intent(tool: str) -> str | None:
    """Before a write is applied: write its intent record. None to go on, else the refusal
    code (required mode only: otherwise a failing sink never stops a write)."""
    writer = _STATE["writer"]
    if writer is None:
        return None
    call = CALL.get()
    if call is None:
        return UNAVAILABLE if _STATE["required"] else None
    try:
        line = _line(build(call, "intent"))
        ok = await asyncio.shield(asyncio.wrap_future(writer.submit(line)))
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001
        ok = False
    call["intent"] = ok
    call["intent_failed"] = not ok
    if ok or not _STATE["required"]:
        return None
    _mark_unwritten(call)
    return UNAVAILABLE


def install_audit(mcp: Any, writer: Writer | None = None, required: bool | None = None) -> bool:
    """Patch ``mcp.tool`` so every tool registered afterwards is audited.

    Install FIRST (before the result cap) so this is the outermost wrapper. Without a sink
    (``FAZ_AUDIT_LOG`` unset) nothing is installed and every output is unchanged.
    """
    from fortianalyzer_mcp.skills import fanout
    from fortianalyzer_mcp.utils.config import get_settings
    from fortianalyzer_mcp.write_policy import category_of

    settings = get_settings()
    if writer is None:
        if not settings.FAZ_AUDIT_LOG:
            return False
        writer = open_sink(
            settings.FAZ_AUDIT_LOG, settings.FAZ_AUDIT_LOG_MAX_BYTES, settings.FAZ_AUDIT_LOG_BACKUPS
        )
        atexit.register(flush_and_close)
    configure(writer, settings.FAZ_AUDIT_REQUIRED_FOR_WRITES if required is None else required)
    fanout.set_audit_hook(_fanout_hook)
    original_tool = mcp.tool
    effects: dict[str, str] = {}

    async def audit_errors(ctx: Any, call_next: Any) -> Any:
        # SDK validation errors never enter the registered function.
        if ctx.method != "tools/call" or not active():
            return await call_next(ctx)

        request: dict[str, str] = {}
        token = _REQUEST.set(request)
        try:
            reply = await call_next(ctx)
            if isinstance(reply, dict) and reply.get("isError"):
                if "audit_id" not in request:
                    name = (ctx.params or {}).get("name")
                    name = name if isinstance(name, str) and name in effects else "unknown"
                    call = _begin(
                        name,
                        effects.get(name, "unknown"),
                        inspect.Signature(),
                        (),
                        {},
                    )
                    code = "validation_error" if name in effects else "unknown_tool"
                    await asyncio.shield(
                        asyncio.wrap_future(_submit(call, {"status": "error", "error": code}))
                    )
                reply["content"].append(
                    {"type": "text", "text": f"audit_id: {request['audit_id']}"}
                )
            return reply
        finally:
            _REQUEST.reset(token)

    mcp.middleware.append(audit_errors)

    def patched_tool(*args: Any, **kwargs: Any) -> Any:
        category = category_of(kwargs.get("annotations"))
        effect = EFFECTS[category] if category else "read"

        def register(fn: Any) -> Any:
            name = public_name(kwargs.get("name") or fn.__name__)
            effects[name] = effect
            sig = inspect.signature(fn)

            if inspect.iscoroutinefunction(fn):

                @wraps(fn)
                async def audited(*fa: Any, **fk: Any) -> Any:
                    if CALL.get() is not None or not active():
                        return await fn(*fa, **fk)
                    call = _begin(name, effect, sig, fa, fk)
                    token = CALL.set(call)
                    try:
                        try:
                            result = await fn(*fa, **fk)
                        finally:
                            CALL.reset(token)
                    except BaseException as exc:
                        _submit(call, exc=exc)  # queued, not awaited: survives cancellation
                        raise
                    recorded = await asyncio.shield(asyncio.wrap_future(_submit(call, result)))
                    return stamp(result, call, recorded)

                return original_tool(*args, **kwargs)(audited)

            @wraps(fn)
            def audited_sync(*fa: Any, **fk: Any) -> Any:
                if CALL.get() is not None or not active():
                    return fn(*fa, **fk)
                call = _begin(name, effect, sig, fa, fk)
                token = CALL.set(call)
                try:
                    result = fn(*fa, **fk)
                except BaseException as exc:
                    _submit(call, exc=exc)
                    raise
                finally:
                    CALL.reset(token)
                return stamp(result, call, _submit(call, result).result())

            return original_tool(*args, **kwargs)(audited_sync)

        return register

    mcp.tool = patched_tool
    return True


def flush_and_close() -> None:
    """Write what is queued and close the sink (process exit)."""
    configure(None)
