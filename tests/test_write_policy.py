"""Write policy: allow / gate / deny per write tool, one choke point.

The policy is derived from the tool annotation (CREATES, UPDATES, DESTRUCTIVE)
and enforced where the tool is registered, so full mode, ``fortianalyzer_execute_advanced_tool``
and the skills handlers (which call the tool by its module name) all pass it.
"""

import json
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer

import fortianalyzer_mcp.server as server
import fortianalyzer_mcp.tools.dvm_tools as dvm_tools
import fortianalyzer_mcp.tools.incident_tools as incident_tools
from fortianalyzer_mcp import write_policy as policy
from fortianalyzer_mcp.naming import install_prefix
from fortianalyzer_mcp.tool_annotations import CREATES, DESTRUCTIVE, READ_ONLY, UPDATES

DELETE = {"adom": "root", "device": "FGT-01"}
CREATE_INCIDENT = {"title": "t", "category": "cat1", "severity": "low"}


class FakeClient:
    """Records every vendor call; the policy must keep denied ones at zero."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def delete_device(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append("fortianalyzer_delete_device")
        return {}


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> FakeClient:
    fake = FakeClient()
    monkeypatch.setattr(dvm_tools, "_get_client", lambda: fake)
    return fake


def code(result: Any) -> str | None:
    return result.get("error") if isinstance(result, dict) else None


# -- coverage -----------------------------------------------------------------


async def test_every_registered_write_tool_is_covered() -> None:
    """A non-read-only tool that the policy does not guard fails here."""
    tools = await server.mcp.list_tools()
    writers = {t.name for t in tools if not (t.annotations and t.annotations.read_only_hint)}
    assert writers, "no write tools registered; the test would pass vacuously"
    assert writers == set(policy.WRITE_TOOLS)
    for name in writers:
        mode, _ = policy.resolve(name, policy.WRITE_TOOLS[name])
        assert mode in policy.MODES


async def test_every_write_tool_offers_preview_and_hides_ctx() -> None:
    for tool in await server.mcp.list_tools():
        if tool.name in policy.WRITE_TOOLS:
            props = tool.input_schema["properties"]
            assert "preview" in props and "ctx" not in props, tool.name


def test_category_follows_the_annotation() -> None:
    assert policy.category_of(READ_ONLY) is None
    assert policy.category_of(CREATES) == "CREATES"
    assert policy.category_of(UPDATES) == "UPDATES"
    assert policy.category_of(DESTRUCTIVE) == "DESTRUCTIVE"
    # Fails closed: an annotation nobody approved is not a reader.
    assert policy.category_of(None) == "DESTRUCTIVE"


# -- default posture, read-only switch, grammar -------------------------------


def test_default_posture(write_policy: Any) -> None:
    write_policy()
    assert policy.resolve("fortianalyzer_delete_device", "DESTRUCTIVE")[0] == "deny"
    assert policy.resolve("fortianalyzer_create_incident", "CREATES")[0] == "allow"
    assert policy.resolve("fortianalyzer_acknowledge_alerts", "UPDATES")[0] == "allow"
    # Owner decision 2026-12-12: fortianalyzer_update_incident is an update, not destructive.
    assert (
        policy.resolve(
            "fortianalyzer_update_incident", policy.WRITE_TOOLS["fortianalyzer_update_incident"]
        )[0]
        == "allow"
    )


def test_read_only_switch_denies_every_write_even_over_an_allow_rule(write_policy: Any) -> None:
    write_policy(rules="*:allow", read_only=True)
    for name, category in policy.WRITE_TOOLS.items():
        assert policy.resolve(name, category) == ("deny", "FAZ_READ_ONLY")


def test_most_specific_rule_wins(write_policy: Any) -> None:
    write_policy(rules="*:deny,creates:allow,fortianalyzer_add_device:gate")
    assert policy.resolve("fortianalyzer_add_device", "CREATES")[0] == "gate"
    assert policy.resolve("fortianalyzer_add_devices_bulk", "CREATES")[0] == "allow"
    assert policy.resolve("fortianalyzer_delete_device", "DESTRUCTIVE")[0] == "deny"


@pytest.mark.parametrize(
    "raw",
    [
        "fortianalyzer_delete_device",
        "fortianalyzer_delete_device:maybe",
        ":allow",
        "a:allow,a:deny",
        "a:allow,,",
    ],
)
def test_a_malformed_policy_is_a_boot_error(raw: str) -> None:
    from fortianalyzer_mcp.utils.config import Settings

    with pytest.raises(ValueError):
        Settings(FORTIANALYZER_HOST="h", FAZ_WRITE_POLICY=raw)  # type: ignore[call-arg]


def test_a_rule_naming_no_write_tool_is_refused(write_policy: Any) -> None:
    write_policy(rules="fortianalyzer_delete_devise:allow")
    with pytest.raises(ValueError, match="fortianalyzer_delete_devise"):
        policy.validate_rules()
    write_policy(rules="fortianalyzer_delete_device:allow,destructive:gate")
    policy.validate_rules()


def test_an_unprefixed_tool_name_in_a_rule_is_refused_with_the_new_name() -> None:
    _, errors = policy.parse_rules("delete_device:allow,get_*:deny")
    assert any("use 'fortianalyzer_delete_device'" in e for e in errors), errors


# -- allow / deny / gate, full mode -------------------------------------------


async def test_deny_refuses_before_any_vendor_call(client: FakeClient, write_policy: Any) -> None:
    write_policy()  # default: DESTRUCTIVE denies
    result = await dvm_tools.delete_device(**DELETE)
    assert code(result) == "OP_NOT_ALLOWED"
    assert result["next"] == "stop" and result["retryable"] is False
    assert client.calls == []


async def test_allow_runs_the_tool(client: FakeClient, write_policy: Any) -> None:
    write_policy(rules="fortianalyzer_delete_device:allow")
    assert (await dvm_tools.delete_device(**DELETE))["status"] == "success"
    assert client.calls == ["fortianalyzer_delete_device"]


async def test_deny_through_the_server_call_path(client: FakeClient, write_policy: Any) -> None:
    write_policy()
    answer = await server.mcp.call_tool("fortianalyzer_delete_device", DELETE)
    assert json.loads(answer.content[0].text)["error"] == "OP_NOT_ALLOWED"
    assert client.calls == []


async def test_preview_changes_nothing_and_is_structured(
    client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:allow")
    shown = await dvm_tools.delete_device(**DELETE, preview=True)
    assert shown["status"] == "preview" and shown["preview_version"] == 1
    assert shown["tool"] == "fortianalyzer_delete_device" and shown["changed"] is False
    assert shown["policy"]["mode"] == "allow" and shown["requires_confirmation"] is False
    assert shown["arguments"]["device"] == "FGT-01"
    assert client.calls == []


async def test_preview_of_a_denied_op_is_denied_and_a_secret_is_redacted(
    client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_add_device:deny")
    assert code(await dvm_tools.add_device(adom="root", name="n", preview=True)) == "OP_NOT_ALLOWED"
    write_policy(rules="fortianalyzer_add_device:allow")
    shown = await dvm_tools.add_device(
        adom="root", name="n", adm_pass="hunter2-secret", preview=True
    )
    assert "hunter2-secret" not in json.dumps(shown)


class Ctx:
    """The slice of the MCP request context the gate reads."""

    def __init__(self, *, elicitation: bool, action: str = "accept", confirm: bool = True) -> None:
        self.asked: list[str] = []
        self._action, self._confirm = action, confirm
        self.request_context = SimpleNamespace(
            session=SimpleNamespace(check_client_capability=lambda _caps: elicitation)
        )

    async def elicit(self, message: str, schema: Any) -> Any:
        self.asked.append(message)
        return SimpleNamespace(action=self._action, data=SimpleNamespace(confirm=self._confirm))


async def test_gate_without_a_context_is_unsupported(client: FakeClient, write_policy: Any) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    result = await dvm_tools.delete_device(**DELETE)
    assert code(result) == "GATE_UNSUPPORTED"
    assert client.calls == []


async def test_gate_for_a_client_without_elicitation_is_unsupported(
    client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    ctx = Ctx(elicitation=False)
    assert code(await dvm_tools.delete_device(**DELETE, ctx=ctx)) == "GATE_UNSUPPORTED"
    assert ctx.asked == [] and client.calls == []


async def test_gate_confirmed_asks_once_and_applies(client: FakeClient, write_policy: Any) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    ctx = Ctx(elicitation=True)
    assert (await dvm_tools.delete_device(**DELETE, ctx=ctx))["status"] == "success"
    assert len(ctx.asked) == 1 and "fortianalyzer_delete_device" in ctx.asked[0]
    assert client.calls == ["fortianalyzer_delete_device"]


async def test_gate_accept_without_content_is_declined_not_an_error(
    client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    ctx = Ctx(elicitation=True)

    async def no_content(message: str, schema: Any) -> Any:
        return SimpleNamespace(action="accept", data=None)

    ctx.elicit = no_content  # type: ignore[method-assign]
    assert code(await dvm_tools.delete_device(**DELETE, ctx=ctx)) == "GATE_DECLINED"
    assert client.calls == []


async def test_gate_refuses_when_arguments_cannot_be_shown_in_full(
    client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_devices_bulk:gate")
    ctx = Ctx(elicitation=True)
    many = [f"FGT-{i:04d}" for i in range(400)]
    result = await dvm_tools.delete_devices_bulk(adom="root", devices=many, ctx=ctx)
    assert code(result) == "GATE_UNSUPPORTED"
    assert ctx.asked == [] and client.calls == []


@pytest.mark.parametrize(
    "ctx", [Ctx(elicitation=True, action="decline"), Ctx(elicitation=True, confirm=False)]
)
async def test_gate_declined_sends_nothing(client: FakeClient, write_policy: Any, ctx: Ctx) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    assert code(await dvm_tools.delete_device(**DELETE, ctx=ctx)) == "GATE_DECLINED"
    assert client.calls == []


async def test_preview_of_a_gated_op_does_not_ask(client: FakeClient, write_policy: Any) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    ctx = Ctx(elicitation=True)
    shown = await dvm_tools.delete_device(**DELETE, preview=True, ctx=ctx)
    assert shown["requires_confirmation"] is True and ctx.asked == []


async def test_read_only_switch_refuses_a_create(write_policy: Any) -> None:
    write_policy(read_only=True)
    result = await incident_tools.create_incident(**CREATE_INCIDENT)
    assert code(result) == "OP_NOT_ALLOWED" and "FAZ_READ_ONLY" in result["message"]


# -- bypass: dynamic mode and skills ------------------------------------------


@pytest.fixture
def dynamic() -> MCPServer:
    """A server with the dynamic-mode tools, whose dispatcher runs the real code path."""
    dyn = MCPServer("dynamic")
    install_prefix(dyn)
    server.register_dynamic_tools(dyn)
    return dyn


async def test_denied_delete_via_execute_advanced_tool_is_refused(
    dynamic: MCPServer, client: FakeClient, write_policy: Any
) -> None:
    write_policy()
    answer = await dynamic.call_tool(
        "fortianalyzer_execute_advanced_tool",
        {"tool_name": "fortianalyzer_delete_device", "parameters": DELETE},
    )
    assert json.loads(answer.content[0].text)["error"] == "OP_NOT_ALLOWED"
    assert client.calls == []


async def test_read_only_switch_covers_every_write_via_execute_advanced_tool(
    dynamic: MCPServer, client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="*:allow", read_only=True)
    answer = await dynamic.call_tool(
        "fortianalyzer_execute_advanced_tool",
        {"tool_name": "fortianalyzer_delete_device", "parameters": DELETE},
    )
    assert json.loads(answer.content[0].text)["error"] == "OP_NOT_ALLOWED"
    assert client.calls == []


async def test_execute_advanced_tool_allowed_write_runs_and_gate_is_unsupported(
    dynamic: MCPServer, client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:allow")
    args = {"tool_name": "fortianalyzer_delete_device", "parameters": DELETE}
    assert (
        json.loads(
            (await dynamic.call_tool("fortianalyzer_execute_advanced_tool", args)).content[0].text
        )["status"]
        == "success"
    )
    write_policy(rules="fortianalyzer_delete_device:gate")
    answer = await dynamic.call_tool("fortianalyzer_execute_advanced_tool", args)
    assert json.loads(answer.content[0].text)["error"] == "GATE_UNSUPPORTED"
    assert client.calls == ["fortianalyzer_delete_device"]


async def test_execute_advanced_tool_cannot_be_handed_a_ctx(
    dynamic: MCPServer, client: FakeClient, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_device:gate")
    args = {"tool_name": "fortianalyzer_delete_device", "parameters": {**DELETE, "ctx": "yes"}}
    answer = await dynamic.call_tool("fortianalyzer_execute_advanced_tool", args)
    assert json.loads(answer.content[0].text)["error"] == "validation_error"
    assert client.calls == []


async def test_a_dynamic_policy_naming_no_tool_is_refused(
    dynamic: MCPServer, write_policy: Any
) -> None:
    write_policy(rules="fortianalyzer_delete_devise:allow")
    answer = await dynamic.call_tool(
        "fortianalyzer_execute_advanced_tool",
        {"tool_name": "fortianalyzer_delete_device", "parameters": DELETE},
    )
    assert json.loads(answer.content[0].text)["error"] == "invalid_write_policy"


def test_skills_and_tools_reach_writes_only_through_the_guarded_module_name() -> None:
    """The skills handlers import tools by module name; that name is the guard."""
    for module, name in ((dvm_tools, "delete_device"), (incident_tools, "update_incident")):
        assert hasattr(getattr(module, name), "__wrapped__"), name
        assert "preview" in getattr(module, name).__signature__.parameters  # type: ignore[attr-defined]


async def test_a_denied_write_from_a_skill_style_direct_call_is_refused(
    client: FakeClient, write_policy: Any
) -> None:
    write_policy()
    assert code(await dvm_tools.delete_device(**DELETE)) == "OP_NOT_ALLOWED"


# -- the real elicitation round trip ------------------------------------------


@pytest.mark.parametrize(
    ("action", "expected"), [("accept", "success"), ("decline", "GATE_DECLINED")]
)
async def test_gate_over_a_real_client_session(
    client: FakeClient, write_policy: Any, action: str, expected: str
) -> None:
    from mcp.client import Client
    from mcp_types import ElicitResult

    write_policy(rules="fortianalyzer_delete_device:gate")
    asked: list[str] = []

    async def answer(context: Any, params: Any) -> ElicitResult:
        asked.append(params.message)
        return ElicitResult(
            action=action, content={"confirm": True} if action == "accept" else None
        )

    async with Client(server.mcp, elicitation_callback=answer, mode="legacy") as session:
        result = await session.call_tool("fortianalyzer_delete_device", DELETE)
    body = json.loads(result.content[0].text)
    assert (body.get("status") if expected == "success" else body["error"]) == expected
    assert len(asked) == 1
    assert client.calls == (["fortianalyzer_delete_device"] if expected == "success" else [])


async def test_gate_over_a_client_that_cannot_elicit(client: FakeClient, write_policy: Any) -> None:
    from mcp.client import Client

    write_policy(rules="fortianalyzer_delete_device:gate")
    async with Client(server.mcp) as session:
        result = await session.call_tool("fortianalyzer_delete_device", DELETE)
    assert json.loads(result.content[0].text)["error"] == "GATE_UNSUPPORTED"
    assert client.calls == []


async def test_gate_over_a_modern_protocol_session_is_unsupported_not_applied(
    client: FakeClient, write_policy: Any
) -> None:
    """The 2026-07-28 input_required flow is not implemented: such a session has no
    back-channel to ask on, so a gated write is refused with nothing sent."""
    from mcp.client import Client
    from mcp_types import ElicitResult

    write_policy(rules="fortianalyzer_delete_device:gate")

    async def answer(context: Any, params: Any) -> ElicitResult:
        return ElicitResult(action="accept", content={"confirm": True})

    async with Client(server.mcp, elicitation_callback=answer) as session:
        result = await session.call_tool("fortianalyzer_delete_device", DELETE)
    assert json.loads(result.content[0].text)["error"] == "GATE_UNSUPPORTED"
    assert client.calls == []
