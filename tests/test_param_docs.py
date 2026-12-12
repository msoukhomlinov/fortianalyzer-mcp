"""Docstring Args blocks become schema parameter descriptions, on every registered tool."""

import asyncio
import os

os.environ.setdefault("FORTIANALYZER_HOST", "ci-dummy.local")

from mcp.server.mcpserver import MCPServer  # noqa: E402

from fortianalyzer_mcp.param_docs import describe_params, install_param_docs, split_args  # noqa: E402


def test_split_args_handles_continuations_types_and_trailing_sections():
    doc = """Do a thing.

    Args:
        a: first
            continued here
        b (int): second

    Returns:
        stuff
    """
    rest, descs = split_args(doc)
    assert descs == {"a": "first continued here", "b": "second"}
    assert "Args" not in rest and "Returns:" in rest and rest.startswith("Do a thing.")


def test_no_args_block_is_untouched():
    assert split_args("Just text.") == ("Just text.", {})


def test_registered_tool_gets_described_params_and_slim_description():
    server = MCPServer("t")
    install_param_docs(server)

    @server.tool()
    async def f(x: str, y: int | None = None) -> dict:
        """Summary.

        Args:
            x: the x
            y: the y
        """
        return {}

    tool = asyncio.run(server.list_tools())[0]
    props = tool.input_schema["properties"]
    assert props["x"]["description"] == "the x"
    assert props["y"]["description"] == "the y"
    assert "Args" not in tool.description


def test_every_served_tool_parameter_is_described():
    from fortianalyzer_mcp.server import mcp

    tools = asyncio.run(mcp.list_tools())
    missing = [
        f"{t.name}.{p}"
        for t in tools
        for p, spec in t.input_schema.get("properties", {}).items()
        if not spec.get("description")
        and not all(b.get("description") for b in spec.get("anyOf", [{}]))
    ]
    assert not missing, missing


def test_unresolvable_hints_leave_description_untouched():
    from typing import TYPE_CHECKING

    if TYPE_CHECKING:  # never imported at runtime: get_type_hints cannot resolve it
        from decimal import Decimal

    seen = {}

    class FakeMcp:
        def tool(self, *a, **kw):
            seen.update(kw)
            return lambda fn: fn

    mcp = FakeMcp()
    install_param_docs(mcp)

    def t(x: "Decimal") -> str:
        """Do it.

        Args:
            x: the x
        """
        return ""

    assert describe_params(t, {"x": "the x"}) is False
    mcp.tool()(t)
    # the whole docstring is kept (Args included), dedented the same on 3.12 and 3.13
    assert seen["description"] == "Do it.\n\nArgs:\n    x: the x\n"
    assert not hasattr(t, "__signature__")


def test_partial_apply_is_refused_and_description_kept():
    # documented 'ghost' is not a parameter: nothing is applied, Args stay in the description
    def f(a: int) -> None:
        pass

    assert describe_params(f, {"a": "A", "ghost": "G"}) is False
    assert not hasattr(f, "__signature__")

    def g(a: "Missing", b: int) -> None:  # noqa: F821
        pass

    assert describe_params(g, {"a": "A", "b": "B"}) is False
    assert not hasattr(g, "__signature__")


def test_install_keeps_args_block_when_not_every_param_applies():
    server = MCPServer("t")
    install_param_docs(server)

    @server.tool()
    async def h(a: int, b: str) -> dict:
        """Summary.

        Args:
            a: first
            ghost: not a parameter
        """
        return {}

    tool = asyncio.run(server.list_tools())[0]
    assert "Args:" in tool.description
    assert "description" not in tool.input_schema["properties"]["a"]


def test_unannotated_documented_param_is_described():
    def f(a, b: int) -> None:
        pass

    assert describe_params(f, {"a": "A", "b": "B"}) is True
