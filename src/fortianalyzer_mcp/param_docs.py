"""Lift the ``Args:`` section of a tool docstring into per-parameter schema descriptions.

Clients read a parameter's meaning from the JSON schema, not from the tool
description. Instead of hand-annotating every signature, ``install_param_docs``
wraps ``mcp.tool`` so each registered function gets its parameters described
from its own docstring, and the ``Args:`` block is dropped from the tool
description (it now lives in the schema, so the surface does not carry it twice).
"""

import inspect
import re
import typing
from collections.abc import Callable
from typing import Annotated, Any

from pydantic import Field

_SECTION = re.compile(r"^(Args|Arguments|Parameters):\s*$")
_ENTRY = re.compile(r"^(\w+)\s*(?:\([^)]*\))?:\s*(.*)$")
# Any other docstring section header at column 0 (Returns:, Raises:, Example:, ...).
_HEADER = re.compile(r"^[A-Z][A-Za-z ]*:\s*$")


def split_args(doc: str) -> tuple[str, dict[str, str]]:
    """Return ``(doc without its Args block, {param: description})``."""
    lines = inspect.cleandoc(doc).splitlines()
    start = next((i for i, ln in enumerate(lines) if _SECTION.match(ln)), None)
    if start is None:
        return doc, {}
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or lines[end][:1].isspace()):
        end += 1
    descs: dict[str, list[str]] = {}
    current: list[str] | None = None
    for ln in lines[start + 1 : end]:
        m = _ENTRY.match(ln.strip()) if ln.strip() and ln != ln.lstrip() else None
        indent = len(ln) - len(ln.lstrip())
        base = next((len(x) - len(x.lstrip()) for x in lines[start + 1 : end] if x.strip()), 0)
        if m and indent == base:
            current = descs.setdefault(m.group(1), [])
            if m.group(2):
                current.append(m.group(2))
        elif current is not None and ln.strip():
            current.append(ln.strip())
    rest = lines[:start] + lines[end:]
    return "\n".join(rest).rstrip() + "\n", {k: " ".join(v) for k, v in descs.items() if v}


def describe_params(fn: Callable[..., Any], descs: dict[str, str]) -> bool:
    """Return True only when EVERY documented parameter was described (all or nothing).

    Gives ``fn`` a ``__signature__`` whose parameters carry ``Field(description=...)``; on any
    miss (unresolvable annotation, documented name not in the signature) ``fn`` is left untouched.
    """
    if not descs:
        return False
    sig = inspect.signature(fn)
    if not set(descs) <= set(sig.parameters):
        return False
    try:
        hints = typing.get_type_hints(fn, include_extras=True)
    except Exception:  # noqa: BLE001 - unresolvable forward ref: leave the tool as written
        return False
    params = []
    for p in sig.parameters.values():
        if p.name in descs:
            p = p.replace(
                annotation=Annotated[hints.get(p.name, Any), Field(description=descs[p.name])]
            )
        params.append(p)
    fn.__signature__ = sig.replace(parameters=params)  # type: ignore[attr-defined]
    return True


def install_param_docs(mcp: Any) -> None:
    """Patch ``mcp.tool`` so every tool registered afterwards gets described parameters."""
    original_tool = mcp.tool

    def tool(*args: Any, **kwargs: Any) -> Any:
        def register(fn: Callable[..., Any]) -> Any:
            if fn.__doc__ and kwargs.get("description") is None:
                doc, descs = split_args(fn.__doc__)
                if descs and describe_params(fn, descs):
                    kwargs["description"] = doc
                else:
                    # 3.13 dedents docstrings at compile time, 3.12 does not: always dedent so
                    # the served description is the same on both.
                    tail = fn.__doc__[len(fn.__doc__.rstrip()) :]
                    kwargs["description"] = inspect.cleandoc(fn.__doc__) + (
                        "\n" if "\n" in tail else ""
                    )
            return original_tool(*args, **kwargs)(fn)

        return register

    mcp.tool = tool
