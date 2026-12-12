"""FAZ_MAX_RESULT_BYTES: one hard cap on the serialised size of any tool result.

Unit tests use a fresh MCPServer; the mode and masking tests run the real server
in a child process, because the wrappers are installed when the server module is
imported.
"""

import inspect
import json
import os
import subprocess
import sys
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from fortianalyzer_mcp import write_policy as policy
from fortianalyzer_mcp.result_cap import install_result_cap, serialised_size
from fortianalyzer_mcp.tool_annotations import CREATES
from fortianalyzer_mcp.tools import log_tools
from fortianalyzer_mcp.utils.config import Settings
from tests.estate import AFTER_RANGE

MASKING_KEY = "2DE79D232DF5585D68CE47882AE256D6"


def capped(cap: int, fn: Any, **tool_kwargs: Any) -> Any:
    server = MCPServer("t")
    install_result_cap(server, cap)
    return server.tool(**tool_kwargs)(fn)


# -- config -------------------------------------------------------------------


def test_default_is_512_kib() -> None:
    assert Settings(FORTIANALYZER_HOST="x.local").FAZ_MAX_RESULT_BYTES == 524288


def test_negative_is_rejected() -> None:
    with pytest.raises(ValidationError, match="FAZ_MAX_RESULT_BYTES"):
        Settings(FORTIANALYZER_HOST="x.local", FAZ_MAX_RESULT_BYTES=-1)


def test_zero_means_no_cap() -> None:
    assert Settings(FORTIANALYZER_HOST="x.local", FAZ_MAX_RESULT_BYTES=0).FAZ_MAX_RESULT_BYTES == 0


# -- the wrapper --------------------------------------------------------------


async def test_over_cap_returns_the_overflow_error_and_nothing_else() -> None:
    async def big() -> dict[str, Any]:
        return {"status": "success", "logs": [{"srcip": "198.51.100.7"}] * 200}

    size = serialised_size(await big())
    tool = capped(1000, big)
    result = await tool()
    assert result["status"] == "error"
    assert result["error"] == "RESULT_TOO_LARGE"
    assert result["attempted_bytes"] == size and result["cap_bytes"] == 1000
    assert "1000-byte cap" in result["message"] and "narrow" in result["next"]
    assert "tid" not in result  # no log-search handle in this result
    assert not any("fortianalyzer_fetch_more_logs" in line for line in result["narrowing"])
    assert "logs" not in result and "198.51.100.7" not in json.dumps(result)


async def test_a_result_exactly_at_the_cap_passes() -> None:
    async def small() -> dict[str, Any]:
        return {"a": "b"}

    tool = capped(serialised_size({"a": "b"}), small)
    assert await tool() == {"a": "b"}
    tool = capped(serialised_size({"a": "b"}) - 1, small)
    assert (await tool())["error"] == "RESULT_TOO_LARGE"


async def test_sync_tools_are_capped_too() -> None:
    def big() -> dict[str, Any]:
        return {"x": "y" * 5000}

    assert capped(1000, big)()["error"] == "RESULT_TOO_LARGE"


async def test_zero_installs_nothing() -> None:
    async def big() -> dict[str, Any]:
        return {"x": "y" * 5000}

    tool = capped(0, big)
    assert tool is big


async def test_overflowing_first_search_carries_a_usable_handle(estate_faz: Any) -> None:
    """The envelope names the tid of the search that ran; fetch_more_logs honours it."""
    bare = inspect.unwrap(log_tools.query_logs)
    tool = capped(500, bare, name="fortianalyzer_query_logs")
    kwargs = {"adom": "acme", "logtype": "traffic", "time_range": AFTER_RANGE, "fields": ["*"]}
    result = await tool(limit=200, **kwargs)
    assert result["error"] == "RESULT_TOO_LARGE" and "logs" not in result
    tid = result["tid"]
    assert isinstance(tid, int)
    paging = [line for line in result["narrowing"] if "fetch_more_logs" in line]
    assert len(paging) == 1 and f"tid={tid}" in paging[0]
    page = await log_tools.fetch_more_logs(tid=tid, limit=3, offset=0)
    assert page["status"] == "success" and page["tid"] == tid and page["count"] == 3


async def test_no_handle_in_the_result_means_no_tid_advice() -> None:
    async def fortianalyzer_query_logs(limit: int = 1) -> dict[str, Any]:
        return {"status": "success", "logs": [{"x": "y" * 5000}]}  # a page with no handle

    result = await capped(1000, fortianalyzer_query_logs)()
    assert "tid" not in result
    assert "tid" not in " ".join(result["narrowing"])


async def test_a_one_shot_task_id_is_never_carried() -> None:
    async def fortianalyzer_fetch_fortiview(limit: int = 1) -> dict[str, Any]:
        return {"status": "success", "tid": 77, "logs": ["y" * 5000]}

    result = await capped(1000, fortianalyzer_fetch_fortiview)()
    assert "tid" not in result and "77" not in json.dumps(result)


async def test_every_advice_names_only_parameters_the_tool_has() -> None:
    from fortianalyzer_mcp import server
    from fortianalyzer_mcp.result_cap import _advice

    named = ("time_range", "fields", "limit", "top_n", "group_by", "count_only")
    tools = await server.mcp.list_tools()
    assert len(tools) > 50
    for tool in tools:
        props = set(tool.input_schema["properties"]) if hasattr(tool, "input_schema") else set()
        text = " ".join(_advice(props, None))
        for name in named:
            assert name not in text or name in props, (tool.name, name)
    fetch = next(t for t in tools if t.name == "fortianalyzer_fetch_more_logs")
    assert {"tid", "limit", "offset"} <= set(fetch.input_schema["properties"])


async def test_under_cap_results_are_identical_to_the_bare_tool(estate_faz: Any) -> None:
    """Real tool results from the offline kit, with and without the wrapper."""
    bare = inspect.unwrap(log_tools.query_logs)
    tool = capped(10_000_000, bare, name="query_logs")
    for kwargs in (
        {"adom": "acme", "logtype": "traffic", "time_range": AFTER_RANGE, "limit": 50},
        {"adom": "acme", "logtype": "traffic", "time_range": AFTER_RANGE, "count_only": True},
        {"adom": "acme", "logtype": "traffic", "time_range": AFTER_RANGE, "group_by": "srcip"},
    ):
        expected = await bare(**kwargs)
        got = await tool(**kwargs)
        # the fake hands out a new tid per search; nothing else may differ
        expected.pop("tid", None), got.pop("tid", None)
        assert expected.get("status") != "error", expected
        assert got == expected
        assert json.dumps(got, sort_keys=False) == json.dumps(expected, sort_keys=False)


async def test_a_real_log_page_over_the_cap_is_refused(estate_faz: Any) -> None:
    bare = inspect.unwrap(log_tools.query_logs)
    tool = capped(500, bare, name="query_logs")
    result = await tool(
        adom="acme", logtype="traffic", time_range=AFTER_RANGE, limit=200, fields=["*"]
    )
    assert result["error"] == "RESULT_TOO_LARGE" and "logs" not in result


# -- writes -------------------------------------------------------------------


@pytest.fixture
def write_server(monkeypatch: pytest.MonkeyPatch, write_policy: Any) -> Any:
    monkeypatch.setattr(policy, "WRITE_TOOLS", {})
    write_policy(rules="creates:allow")
    server = MCPServer("w")
    install_result_cap(server, 1000)
    policy.install_write_policy(server)
    return server


async def test_a_sent_write_with_a_huge_result_reports_success(write_server: Any) -> None:
    sent: list[int] = []

    @write_server.tool(annotations=CREATES)
    async def fortianalyzer_make_thing() -> dict[str, Any]:
        """Make a thing."""
        sent.append(1)
        return {"status": "success", "data": "y" * 5000}

    result = await fortianalyzer_make_thing()
    assert sent == [1]
    assert result["status"] == "success" and result["result_omitted"] is True
    assert result["cap_bytes"] == 1000 and result["attempted_bytes"] > 5000
    assert "Do not repeat the write" in result["message"]
    assert "data" not in result and "error" not in result


async def test_a_refused_write_is_a_plain_error_not_a_success(
    write_server: Any, write_policy: Any
) -> None:
    write_policy(rules="creates:deny")

    @write_server.tool(annotations=CREATES)
    async def fortianalyzer_make_other() -> dict[str, Any]:
        """Make another thing."""
        raise AssertionError("must not run")

    result = await fortianalyzer_make_other()
    assert result["error"] == "OP_NOT_ALLOWED" and "result_omitted" not in result


async def test_a_preview_over_the_cap_is_an_error_not_a_sent_write(
    write_server: Any,
) -> None:
    @write_server.tool(annotations=CREATES)
    async def fortianalyzer_make_third(blob: str = "") -> dict[str, Any]:
        """Make a third thing."""
        raise AssertionError("must not run")

    result = await fortianalyzer_make_third(blob="z" * 5000, preview=True)
    assert result["error"] == "RESULT_TOO_LARGE" and "result_omitted" not in result


# -- modes and masking (real server, child process) ---------------------------

CHILD = r"""
import asyncio, json
import fortianalyzer_mcp.server as server

ROWS = [{"alertid": str(i), "epip": "198.51.100.7", "epname": "edge-fw-01"} for i in range(60)]


class Client:
    created = False

    async def get_alerts(self, **kwargs):
        return {"data": ROWS}

    async def create_incident(self, **kwargs):
        Client.created = True
        return {"blob": "x" * 6000}


def parse(answer):
    return json.loads(answer.content[0].text)


async def main():
    from fortianalyzer_mcp.tools import dvm_tools, event_tools, incident_tools
    client = Client()
    server.faz_client = client
    for mod in (dvm_tools, event_tools, incident_tools):
        mod._get_client = lambda: client
    args = {"time_range": "2024-01-01 00:00:00|2024-01-02 00:00:00"}
    mode = server.settings.FAZ_TOOL_MODE
    reader, writer = (
        ("fortianalyzer_execute_advanced_tool",) * 2 if mode == "dynamic"
        else ("fortianalyzer_read", "fortianalyzer_write")
    )
    if mode != "full":
        read = await server.mcp.call_tool(
            reader, {"tool_name": "fortianalyzer_get_alerts", "parameters": args}
        )
    else:
        read = await server.mcp.call_tool("fortianalyzer_get_alerts", args)
    out = {"read": parse(read)}
    if mode != "full":
        write = await server.mcp.call_tool(
            writer,
            {"tool_name": "fortianalyzer_create_incident",
             "parameters": {"endpoint": "192.0.2.10", "category": "1", "severity": "low"}},
        )
        out["write"] = parse(write)
        out["created"] = Client.created
    print(json.dumps(out))


asyncio.run(main())
"""


def run_child(mode: str, cap: int, masking: bool = False) -> dict[str, Any]:
    env = {
        **os.environ,
        "FAZ_TOOL_MODE": mode,
        "FORTIANALYZER_HOST": "ci-dummy.local",
        "MASKING_ENABLED": "true" if masking else "false",
        "FAZ_MASKING_KEY": MASKING_KEY,
        "FAZ_SKILLS_ENABLED": "false",
        "FAZ_WRITE_POLICY": "creates:allow",
        "FAZ_MAX_RESULT_BYTES": str(cap),
    }
    done = subprocess.run(
        [sys.executable, "-c", CHILD], env=env, capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr[-2000:]
    out: dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
    return out


@pytest.mark.parametrize("mode", ["full", "dispatch", "dynamic"])
def test_the_cap_covers_every_mode(mode: str) -> None:
    uncapped = run_child(mode, 0)["read"]
    assert uncapped["status"] != "error" and len(uncapped["data"]) == 60
    result = run_child(mode, 2000)["read"]
    assert result["error"] == "RESULT_TOO_LARGE"
    assert result["attempted_bytes"] == serialised_size(uncapped)
    assert "data" not in result
    from fortianalyzer_mcp.result_cap import _advice
    from fortianalyzer_mcp.tools import event_tools

    own = set(inspect.signature(event_tools.get_alerts).parameters)
    assert result["narrowing"] == _advice(own, None)  # the resolved tool's parameters, per mode


@pytest.mark.parametrize("mode", ["dispatch", "dynamic"])
def test_a_dispatched_write_keeps_the_fact_that_it_ran(mode: str) -> None:
    result = run_child(mode, 2000)
    assert result["created"] is True
    assert result["write"]["status"] == "success"
    assert result["write"]["result_omitted"] is True
    assert "error" not in result["write"]


def test_the_cap_measures_after_masking() -> None:
    """Masked tokens are longer than the plain values: plain fits, masked must not."""
    plain = serialised_size(run_child("full", 0)["read"])
    masked_ok = run_child("full", 0, masking=True)["read"]
    assert serialised_size(masked_ok) > plain
    assert run_child("full", plain)["read"]["status"] != "error"  # plain is at the cap
    refused = run_child("full", plain, masking=True)["read"]
    assert refused["error"] == "RESULT_TOO_LARGE"
    assert refused["attempted_bytes"] == serialised_size(masked_ok)


def test_a_lone_surrogate_is_measured_not_raised() -> None:
    assert serialised_size({"v": "a\ud800b"}) > serialised_size({"v": "ab"})


def test_the_cap_measures_after_masking_in_dispatch() -> None:
    plain = serialised_size(run_child("dispatch", 0)["read"])
    refused = run_child("dispatch", plain, masking=True)["read"]
    assert refused["error"] == "RESULT_TOO_LARGE" and refused["attempted_bytes"] > plain
