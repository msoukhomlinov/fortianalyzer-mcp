"""The one place a tool's served name is decided.

Every tool is served as ``fortianalyzer_<name>``. Python functions keep their
short names; ``install_prefix`` patches ``mcp.tool`` so a tool cannot register
without the prefix, in any mode. A leading ``faz_`` and an inner
``fortianalyzer_`` are dropped before prefixing so the word is never doubled
(``faz_search`` -> ``fortianalyzer_search``, ``find_fortianalyzer_tool`` ->
``fortianalyzer_find_tool``).

Client name limits: the MCP spec asks for 1-128 characters of
``[A-Za-z0-9_.-]``; some clients cap near 64 once they add their own server
prefix. Served names stay under MAX_NAME_LENGTH so that holds with room to spare.
"""

from typing import Any

PREFIX = "fortianalyzer_"
MAX_NAME_LENGTH = 48

#: served name -> Python function name, filled as tools register.
LEGACY: dict[str, str] = {}


def public_name(name: str) -> str:
    """Served name of a tool whose function is called ``name``."""
    if name.startswith(PREFIX):
        return name
    bare = name.removeprefix("faz_").replace("_fortianalyzer_", "_")
    served = PREFIX + bare
    if len(served) > MAX_NAME_LENGTH:
        raise ValueError(f"tool name {served!r} exceeds {MAX_NAME_LENGTH} characters")
    return served


def install_prefix(mcp: Any) -> None:
    """Patch ``mcp.tool`` so every tool registered afterwards is served prefixed.

    Install first, so it is the innermost patch and sees the final ``name``.
    """
    original_tool = mcp.tool

    def tool(*args: Any, **kwargs: Any) -> Any:
        def register(fn: Any) -> Any:
            served = public_name(kwargs.get("name") or fn.__name__)
            LEGACY[served] = fn.__name__
            return original_tool(*args, **{**kwargs, "name": served})(fn)

        return register

    mcp.tool = tool
