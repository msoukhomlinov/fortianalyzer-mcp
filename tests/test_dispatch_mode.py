"""Dispatch mode: fortianalyzer_read / fortianalyzer_write reach the tools through the write policy.

``fortianalyzer_write`` calls the same wrapped functions as full mode and dynamic mode, so
the policy (deny by default for destructive tools, gate, preview) is the one
tested in tests/test_write_policy.py. These tests pin that the dispatcher does
not bypass it and that each dispatcher refuses the other's operations.
"""

import json
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer

import fortianalyzer_mcp.tools.dvm_tools as dvm_tools
from fortianalyzer_mcp import server
from fortianalyzer_mcp.naming import install_prefix
from fortianalyzer_mcp.tool_annotations import READ_ONLY, READ_ONLY_LOCAL, UNCONSTRAINED

DELETE = {"adom": "root", "device": "FGT-01"}


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def delete_device(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append("fortianalyzer_delete_device")
        return {}

    async def list_adoms(self, **kwargs: Any) -> list[dict[str, Any]]:
        self.calls.append("fortianalyzer_list_adoms")
        return [{"name": "root"}]


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> FakeClient:
    import fortianalyzer_mcp.tools.system_tools as system_tools

    fake = FakeClient()
    monkeypatch.setattr(dvm_tools, "_get_client", lambda: fake)
    monkeypatch.setattr(system_tools, "_get_client", lambda: fake)
    return fake


@pytest.fixture
def tools() -> dict[str, Any]:
    private = MCPServer("dispatch-test")
    install_prefix(private)
    server.register_dispatch_tools(private)
    return {t.name: t for t in private._tool_manager.list_tools()}


class Ctx:
    def __init__(self, *, confirm: bool = True) -> None:
        self.asked: list[str] = []
        self._confirm = confirm
        self.request_context = SimpleNamespace(
            session=SimpleNamespace(check_client_capability=lambda _caps: True)
        )

    async def elicit(self, message: str, schema: Any) -> Any:
        self.asked.append(message)
        return SimpleNamespace(action="accept", data=SimpleNamespace(confirm=self._confirm))


def code(result: Any) -> str | None:
    return result.get("error") if isinstance(result, dict) else None


def test_the_four_tools_and_their_annotations(tools: dict[str, Any]) -> None:
    assert set(tools) == {
        "fortianalyzer_search",
        "fortianalyzer_describe",
        "fortianalyzer_read",
        "fortianalyzer_write",
    }
    assert tools["fortianalyzer_search"].annotations == READ_ONLY_LOCAL
    assert tools["fortianalyzer_describe"].annotations == READ_ONLY_LOCAL
    assert tools["fortianalyzer_read"].annotations == READ_ONLY
    # Reaches fortianalyzer_delete_device, so it must not look read-only or non-destructive.
    assert tools["fortianalyzer_write"].annotations == UNCONSTRAINED
    assert tools["fortianalyzer_write"].annotations.destructive_hint is True
    assert tools["fortianalyzer_write"].annotations.read_only_hint is False


async def test_read_runs_a_reader(tools: dict[str, Any], client: FakeClient) -> None:
    result = await tools["fortianalyzer_read"].fn(tool_name="fortianalyzer_list_adoms")
    assert result["status"] == "success"
    assert client.calls == ["fortianalyzer_list_adoms"]


async def test_read_refuses_a_write_op(tools: dict[str, Any], client: FakeClient) -> None:
    result = await tools["fortianalyzer_read"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE
    )
    assert code(result) == "NOT_A_READ_OPERATION"
    assert client.calls == []


async def test_write_refuses_a_read_op(tools: dict[str, Any], client: FakeClient) -> None:
    result = await tools["fortianalyzer_write"].fn(tool_name="fortianalyzer_list_adoms")
    assert code(result) == "NOT_A_WRITE_OPERATION"
    assert client.calls == []


async def test_a_denied_delete_via_write_sends_nothing(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy()  # default: DESTRUCTIVE is denied
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE
    )
    assert code(result) == "OP_NOT_ALLOWED"
    assert client.calls == []


async def test_read_only_switch_denies_write(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="*:allow", read_only=True)
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE
    )
    assert code(result) == "OP_NOT_ALLOWED"
    assert client.calls == []


async def test_an_allowed_delete_runs(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:allow")
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE
    )
    assert result["status"] == "success"
    assert client.calls == ["fortianalyzer_delete_device"]


async def test_a_gated_write_asks_once_through_the_call_context(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    ctx = Ctx()
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE, ctx=ctx
    )
    assert result["status"] == "success" and len(ctx.asked) == 1
    assert client.calls == ["fortianalyzer_delete_device"]


async def test_a_gated_write_without_a_person_is_unsupported(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE
    )
    assert code(result) == "GATE_UNSUPPORTED"
    assert client.calls == []


async def test_a_declined_gate_sends_nothing(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE, ctx=Ctx(confirm=False)
    )
    assert code(result) == "GATE_DECLINED"
    assert client.calls == []


async def test_preview_changes_nothing(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:allow")
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters=DELETE, preview=True
    )
    assert result["status"] == "preview" and result["changed"] is False
    assert result["tool"] == "fortianalyzer_delete_device"
    assert client.calls == []


async def test_unknown_arguments_are_refused_by_name(
    tools: dict[str, Any], client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:allow")
    result = await tools["fortianalyzer_write"].fn(
        tool_name="fortianalyzer_delete_device", parameters={"adomm": "root"}
    )
    assert code(result) == "validation_error"
    assert client.calls == []


async def test_describe_gives_the_contract_and_the_effect(tools: dict[str, Any]) -> None:
    write = await tools["fortianalyzer_describe"].fn(tool_name="fortianalyzer_delete_device")
    assert write["effect"] == "write" and write["call_with"] == "fortianalyzer_write"
    assert write["category"] == "DESTRUCTIVE"
    assert {"adom", "device", "preview"} <= set(write["input_schema"]["properties"])
    assert "ctx" not in write["input_schema"]["properties"]
    read = await tools["fortianalyzer_describe"].fn(tool_name="fortianalyzer_list_adoms")
    assert read["effect"] == "read" and read["call_with"] == "fortianalyzer_read"
    assert code(await tools["fortianalyzer_describe"].fn(tool_name="nope")) == "UNKNOWN_OPERATION"


async def test_search_marks_the_effect(tools: dict[str, Any]) -> None:
    found = await tools["fortianalyzer_search"].fn(query="remove a firewall from management")
    effects = {t["name"]: t["effect"] for t in found["tools"]}
    assert effects["fortianalyzer_delete_device"] == "write"
    assert effects.get("fortianalyzer_list_devices", "read") == "read"
    json.dumps(found)
