"""ADOM scope: an operator allowlist and denylist, enforced in code.

``FAZ_ALLOWED_ADOMS`` (comma list; unset or ``*`` = no restriction) and
``FAZ_DENIED_ADOMS`` (deny wins). Names are matched exactly and case-sensitively,
as the FortiAnalyzer API does: ``Acme`` and ``acme`` are two ADOMs and nothing
here folds them. While either setting is active a name that is not a plain ADOM
name (``ADOM_PATTERN``: no whitespace, no path characters, no lookalikes) is
refused too, because it cannot be proven to be a listed one.

Two layers, one decision (:func:`check`):

1. The tool wrapper (:func:`install_adom_scope`, patched into ``mcp.tool`` between
   masking and the write policy). It resolves the ADOM a call will use, its
   ``adom`` argument or the configured default, and refuses before the write
   policy previews or asks anyone to confirm. Every tool function is wrapped, so
   full mode, dynamic mode, dispatch and the skills' internal tool calls pass it.
2. The client (``FortiAnalyzerClient._raw_request`` / ``_generic_request``): every
   request URL and every ``adom`` key in the request body is checked before
   anything is sent. This covers what skills and tools build themselves, such as
   an ADOM inside a URL path, and refuses an endpoint that names no ADOM
   (``/task/...``, ``/logview/pcapfile``, ``/dvm/cmd/...`` without one) because
   it cannot be shown to stay inside the listed ADOMs.

A refusal found by the client inside a tool or skill is recorded for the call
(:func:`scope_call`), and the outermost wrapper returns it in place of whatever
the tool made of the failure: a half-answered call never reads as success.

Imports nothing heavy at top level: ``utils.config`` imports this module.
"""

import contextlib
import contextvars
import inspect
import re
from collections.abc import Callable, Iterator
from functools import lru_cache, wraps
from typing import Any

from fortianalyzer_mcp.naming import public_name
from fortianalyzer_mcp.utils.errors import FortiAnalyzerError

CODE = "ADOM_NOT_ALLOWED"
ALLOWED_SETTING = "FAZ_ALLOWED_ADOMS"
DENIED_SETTING = "FAZ_DENIED_ADOMS"
#: Same shape as ``utils.validation.ADOM_PATTERN``, matched with ``fullmatch`` (the
#: validator's ``$`` accepts a trailing newline).
_NAME = re.compile(r"[a-zA-Z0-9_-]{1,64}")


class AdomNotAllowed(FortiAnalyzerError):
    """A request named an ADOM the operator policy does not permit. Nothing was sent."""

    def __init__(self, adom: Any, source: str, detail: str = "") -> None:
        self.adom = adom
        self.source = source
        super().__init__(f"{CODE}: {detail or message(adom, source)}")


# -- settings -----------------------------------------------------------------


def parse_adoms(raw: str | None, setting: str) -> tuple[tuple[str, ...] | None, list[str]]:
    """``a,b`` -> (names, problems). ``None`` names means no list (unset or ``*``)."""
    text = (raw or "").strip()
    if not text:
        return None, []
    if text == "*":
        return None, (
            [f"{setting} cannot be '*'; leave it unset"] if setting == DENIED_SETTING else []
        )
    names: list[str] = []
    errors: list[str] = []
    for entry in text.split(","):
        entry = entry.strip()
        if not entry:
            errors.append("empty entry")
        elif entry == "*":
            errors.append("'*' cannot be combined with ADOM names")
        elif not _NAME.fullmatch(entry):
            errors.append(f"{entry!r} is not an ADOM name (1-64 of letters, digits, _ and -)")
        elif entry not in names:
            names.append(entry)
    return tuple(names), errors


def _settings() -> Any:
    from fortianalyzer_mcp.utils.config import get_settings

    return get_settings()


@lru_cache(maxsize=32)
def _parsed(raw: str, setting: str) -> tuple[str, ...] | None:
    return parse_adoms(raw, setting)[0]


def policy() -> tuple[tuple[str, ...] | None, tuple[str, ...]]:
    """(allowed or None for any, denied) as configured now."""
    s = _settings()
    allowed = _parsed(getattr(s, ALLOWED_SETTING, "") or "", ALLOWED_SETTING)
    denied = _parsed(getattr(s, DENIED_SETTING, "") or "", DENIED_SETTING) or ()
    return allowed, denied


def active() -> bool:
    allowed, denied = policy()
    return allowed is not None or bool(denied)


def describe_policy(names: bool = False) -> str:
    """One line for the operator log (``names``) or the health resource (counts only:
    a caller can read the resource, and the permitted names are not for callers)."""
    allowed, denied = policy()
    if allowed is None and not denied:
        return "ADOM scope: unrestricted"
    parts = []
    if allowed is not None:
        parts.append(f"{ALLOWED_SETTING}={','.join(allowed) if names else len(allowed)}")
    if denied:
        parts.append(f"{DENIED_SETTING}={','.join(denied) if names else len(denied)}")
    return "ADOM scope: " + " ".join(parts)


# -- the decision -------------------------------------------------------------


def verdict(adom: Any) -> str | None:
    """None when permitted, else the setting (or reason) that refuses it."""
    allowed, denied = policy()
    if allowed is None and not denied:
        return None
    if not isinstance(adom, str) or not _NAME.fullmatch(adom):
        return "an ADOM policy is set and this is not a plain ADOM name"
    if adom in denied:
        return DENIED_SETTING
    if allowed is not None and adom not in allowed:
        return ALLOWED_SETTING
    return None


def message(adom: Any, source: str) -> str:
    shown = str(adom)[:64]
    return (
        f"ADOM {shown!r} is not permitted by {source}. Nothing was sent to FortiAnalyzer. "
        "The operator controls the permitted ADOMs; the permitted list is not shown here."
    )


def check(adom: Any) -> None:
    """Raise :class:`AdomNotAllowed` unless ``adom`` is permitted."""
    source = verdict(adom)
    if source is not None:
        raise AdomNotAllowed(adom, source)


#: Request paths are matched only in this plain form. Percent-encoding, backslashes,
#: empty or dot segments, query strings and non-ASCII are refused, not decoded: a path
#: that needs normalising cannot be shown to name the ADOM it reaches.
_PLAIN_PATH = re.compile(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/?")
#: ADOM-less endpoints that carry no tenant data (any verb unless noted).
_GLOBAL_SAFE = frozenset({"/sys/status", "/sys/ha/status", "/ioc/license/state"})
_GLOBAL_SAFE_GET = frozenset({"/dvmdb/adom", "/cli/global/system/log/api-ratelimit"})
#: Endpoints that honour an ``adom`` in the request body (and have none in the URL).
_BODY_ADOM = frozenset(
    {"/dvm/cmd/add/device", "/dvm/cmd/del/device", "/dvm/cmd/add/dev-list", "/dvm/cmd/del/dev-list"}
)
#: ADOM-less endpoints refused under a policy whatever the body says (they ignore it).
_REFUSED_PREFIXES = ("/task/task", "/logview/pcapfile", "/cli/global/")
#: Upper bound on nodes walked in one request body; beyond it the body is not verified.
BODY_NODE_LIMIT = 20000


def classify(verb: str, path: str) -> str:
    """The scoping class of an endpoint, decided by the endpoint alone.

    ``url`` (names its ADOM in the path), ``body`` (honours a body ``adom``), ``global``
    (ADOM-less, no tenant data), ``refused`` (ADOM-less, refused under a policy) or
    ``unknown`` (unclassified: refused under a policy).
    """
    if not _PLAIN_PATH.fullmatch(path or "") or {".", ".."} & set(path.split("/")):
        return "unknown"
    parts = path.strip("/").lower().split("/")
    if "adom" in parts[:-1]:
        return "url"
    norm = "/" + "/".join(parts)
    if norm in _BODY_ADOM:
        return "body"
    if norm in _GLOBAL_SAFE or (norm in _GLOBAL_SAFE_GET and verb.lower() == "get"):
        return "global"
    if norm.startswith(_REFUSED_PREFIXES):
        return "refused"
    return "unknown"


def _body_adoms(root: Any) -> list[Any]:
    """Every value stored under an ``adom`` key (any case) anywhere in ``root``.

    Iterative, cycle-safe, no depth cap. Raises :class:`AdomNotAllowed` when the body has
    more than ``BODY_NODE_LIMIT`` nodes: a body that large cannot be verified.
    """
    found: list[Any] = []
    stack, seen, nodes = [root], set(), 0
    while stack:
        node = stack.pop()
        if isinstance(node, dict | list | tuple):
            if id(node) in seen:
                continue
            seen.add(id(node))
        nodes += 1
        if nodes > BODY_NODE_LIMIT:
            raise AdomNotAllowed(
                None, "an ADOM policy",
                "this request body is too large or deep to verify against the ADOM policy. "
                "Nothing was sent to FortiAnalyzer.",
            )  # fmt: skip
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str) and key.lower() == "adom":
                    found.append(value)
                stack.append(value)
        elif isinstance(node, list | tuple):
            stack.extend(node)
    return found


def _refuse_endpoint(path: str, why: str) -> AdomNotAllowed:
    return AdomNotAllowed(
        None, "an ADOM policy",
        f"{path[:80]!r} {why}, so it cannot be shown to stay inside the permitted ADOMs. "
        f"Nothing was sent to FortiAnalyzer. The operator controls the permitted ADOMs "
        f"({ALLOWED_SETTING} / {DENIED_SETTING}).",
    )  # fmt: skip


def check_request(verb: str, url: str, kwargs: dict[str, Any]) -> None:
    """Refuse a request that would reach an ADOM the policy does not permit.

    Called by the client before anything is sent. The endpoint's class decides how it is
    scoped (:func:`classify`); a body ``adom`` never turns an ADOM-less endpoint into a
    scoped one. Every ``adom`` anywhere in the body must be permitted as well.
    """
    if not active():
        return
    path = url if isinstance(url, str) else ""
    kind = classify(verb, path)
    if kind == "unknown":
        raise _refuse_endpoint(path, "is not a plain, classified endpoint")
    if kind == "refused":
        raise _refuse_endpoint(path, "names no ADOM")
    body = _body_adoms(kwargs)
    if kind == "url":
        parts = iter(path.strip("/").split("/"))
        for part in parts:
            if part.lower() == "adom" and (value := next(parts, None)) is not None:
                check(value)
    elif kind == "body":
        top = kwargs.get("adom")
        if not isinstance(top, str) or not top:
            raise _refuse_endpoint(path, "needs an adom in its body")
    for adom in body:
        check(adom)


def filter_rows(rows: list[Any]) -> tuple[list[Any], int]:
    """ADOM rows (dicts with ``name``) -> (permitted rows, number hidden). Unnamed rows are hidden."""
    if not active():
        return rows, 0
    kept = [r for r in rows if isinstance(r, dict) and verdict(r.get("name")) is None]
    return kept, len(rows) - len(kept)


# -- per-call record and the tool wrapper -------------------------------------

_CALL: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "adom_scope_call", default=None
)


_HIDDEN: contextvars.ContextVar[int] = contextvars.ContextVar("adom_scope_hidden", default=0)


def note_hidden(count: int) -> None:
    _HIDDEN.set(count)


def take_hidden() -> int:
    """ADOMs the last enumeration in this call hid (reset on read)."""
    count = _HIDDEN.get()
    _HIDDEN.set(0)
    return count


def note_refusal(exc: AdomNotAllowed) -> None:
    """Record the first refusal of the running call (called by the client)."""
    holder = _CALL.get()
    if holder is not None and holder.get("refusal") is None:
        holder["refusal"] = exc


def detach_call() -> None:
    """Start a fresh record for the calling task.

    A fan-out runs one skill per ADOM as separate tasks. Each must keep its own record,
    else one ADOM's refusal would replace the result of every other ADOM (and of the
    fan-out). Call it first thing inside the task: the task owns a copy of the context.
    """
    _CALL.set(None)


def refusal(exc: AdomNotAllowed, operation: str, **extra: Any) -> dict[str, Any]:
    from fortianalyzer_mcp.utils.responses import error_response

    return error_response(
        error=CODE,
        message=str(exc).removeprefix(f"{CODE}: "),
        operation=operation,
        adom=exc.adom[:64] if isinstance(exc.adom, str) else None,
        source=exc.source,
        next="use an ADOM the operator permits; do not retry this one",
        retryable=False,
        **extra,
    )


def settle(holder: dict[str, Any], result: Any, operation: str, **extra: Any) -> Any:
    """What a finished call returns: its result, or the refusal recorded while it ran.

    A result that already is a refusal (an inner tool or skill built it) is kept as is.
    """
    exc = holder["refusal"]
    if exc is None or (isinstance(result, dict) and result.get("error") == CODE):
        return result
    return refusal(exc, operation, **extra)


@contextlib.contextmanager
def scope_call() -> Iterator[dict[str, Any]]:
    """The record of one outermost call; nested calls share it."""
    holder = _CALL.get()
    if holder is not None:
        yield holder
        return
    holder = {"refusal": None}
    token = _CALL.set(holder)
    try:
        yield holder
    finally:
        _CALL.reset(token)


#: How each served tool selects its ADOM, and what is enforced. The audit table in
#: docs/adom-scoping.md is generated from the same facts; tests/test_adom_scope.py
#: fails when a registered tool is missing here.
#:   param    an ``adom`` argument (default: the configured DEFAULT_ADOM) is checked
#:   name     the ADOM is the ``name`` argument
#:   filter   ADOM enumeration: the result is filtered to permitted ADOMs
#:   global   appliance-level, no tenant data: allowed while a policy is active
#:   refused  cannot be shown to stay in scope: refused while a policy is active
#:   routed   a dispatcher; the operation it runs is checked as that operation
PARAM, NAME, FILTER, GLOBAL, REFUSED, ROUTED = (
    "param",
    "name",
    "filter",
    "global",
    "refused",
    "routed",
)
_P = "fortianalyzer_"
AUDIT: dict[str, str] = {
    **dict.fromkeys(
        (
            "get_system_status", "get_ha_status", "get_api_ratelimit", "get_ioc_license_state",
            "guide",
        ),
        GLOBAL,
    ),
    **dict.fromkeys(
        (
            "list_tasks", "get_task", "wait_for_task", "get_pcap_file", "download_pcap_by_url",
            "get_pcap_by_session", "search_and_download_pcaps", "update_api_ratelimit",
        ),
        REFUSED,
    ),
    **dict.fromkeys(
        ("find_tool", "execute_advanced_tool", "list_categories", "search", "describe",
         "read", "write", "skill"),
        ROUTED,
    ),
    "list_adoms": FILTER,
    "get_adom": NAME,
}  # fmt: skip
AUDIT = {_P + k: v for k, v in AUDIT.items()}

#: Tools that take an ``adom`` argument are PARAM without being listed above.
#: Anything else not listed is refused while a policy is active (fail closed).


def _kind(name: str, sig: inspect.Signature) -> str:
    if name in AUDIT:
        return AUDIT[name]
    return PARAM if "adom" in sig.parameters else REFUSED


def resolve(name: str, kind: str, bound: inspect.BoundArguments, sig: inspect.Signature) -> Any:
    """The ADOM this call will use: its argument, else the signature default, else DEFAULT_ADOM."""
    key = "name" if kind == NAME else "adom"
    value = bound.arguments.get(key, sig.parameters[key].default)
    if value is None or (isinstance(value, str) and not value.strip()):
        from fortianalyzer_mcp.utils.validation import get_default_adom

        return get_default_adom()
    return value.strip() if isinstance(value, str) else value


def install_adom_scope(mcp: Any) -> None:
    """Patch ``mcp.tool`` so every async tool registered afterwards is ADOM-scoped.

    Install after ``install_masking`` (arguments are already unmasked here) and
    before ``install_write_policy`` (a refusal precedes a preview or a prompt).
    """
    original_tool = mcp.tool

    def patched_tool(*args: Any, **kwargs: Any) -> Any:
        def register(fn: Any) -> Any:
            if not inspect.iscoroutinefunction(fn):
                return original_tool(*args, **kwargs)(fn)
            name = public_name(kwargs.get("name") or fn.__name__)
            sig = inspect.signature(fn)
            kind = _kind(name, sig)

            @wraps(fn)
            async def scoped(*fa: Any, **fk: Any) -> Any:
                if not active() or kind in (GLOBAL, ROUTED, FILTER):
                    return await _run(fn, name, fa, fk)
                with scope_call() as holder:
                    try:
                        if kind == REFUSED:
                            raise AdomNotAllowed(
                                None, "an ADOM policy",
                                f"{name} is not tied to one ADOM, so it cannot be shown to stay "
                                "inside the permitted ADOMs. Nothing was sent to FortiAnalyzer.",
                            )  # fmt: skip
                        try:
                            bound = sig.bind_partial(*fa, **fk)
                        except TypeError:  # a malformed call: the tool's own signature refuses it
                            bound = None
                        if bound is not None:
                            check(resolve(name, kind, bound, sig))
                    except AdomNotAllowed as exc:
                        note_refusal(exc)
                    result = await fn(*fa, **fk) if holder["refusal"] is None else None
                    return settle(holder, result, name)

            return original_tool(*args, **kwargs)(scoped)

        return register

    async def _run(fn: Callable[..., Any], name: str, fa: tuple, fk: dict) -> Any:
        # still recorded: a routed or filtering tool reaches the client too
        if not active():
            return await fn(*fa, **fk)
        with scope_call() as holder:
            return settle(holder, await fn(*fa, **fk), name)

    mcp.tool = patched_tool
