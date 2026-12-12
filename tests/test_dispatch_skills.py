"""Skills in the dispatch catalogue (#21): fortianalyzer_skill_<id> operations.

Reached through fortianalyzer_search / describe / read with no extra tool.
They appear only when FAZ_SKILLS_ENABLED is true (full mode keeps the
fortianalyzer_skill tool and its catalogue stays unchanged).
"""

import json
import os
import subprocess
import sys
from dataclasses import replace
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel

from fortianalyzer_mcp import server
from fortianalyzer_mcp.naming import install_prefix
from fortianalyzer_mcp.skills import catalog
from fortianalyzer_mcp.skills.catalog import SKILLS

LOG_SEARCH = "fortianalyzer_skill_log_search"


@pytest.fixture
def skills_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.settings, "FAZ_TOOL_MODE", "dispatch")
    monkeypatch.setattr(server.settings, "FAZ_SKILLS_ENABLED", True)


@pytest.fixture
def tools() -> dict[str, Any]:
    private = MCPServer("dispatch-skills-test")
    install_prefix(private)
    server.register_dispatch_tools(private)
    return {t.name: t.fn for t in private._tool_manager.list_tools()}


async def test_every_skill_is_a_catalogue_entry_under_the_prefix(skills_on) -> None:
    tool_map = await server._tool_map()
    assert {f"fortianalyzer_skill_{i}" for i in SKILLS} <= set(tool_map)
    assert all(len(n) <= 48 for n in server._skill_specs())


async def test_search_ranks_a_skill_in_the_top_five(skills_on, tools) -> None:
    out = await tools["fortianalyzer_search"](query="deep investigation of an incident")
    names = [t["name"] for t in out["tools"][:5]]
    assert "fortianalyzer_skill_investigate_deep" in names
    row = next(t for t in out["tools"] if t["name"] == "fortianalyzer_skill_investigate_deep")
    assert row["effect"] == "read" and row["category"] == "skills"


async def test_describe_returns_a_schema_under_the_cap_for_every_skill(skills_on, tools) -> None:
    for skill_id in SKILLS:
        out = await tools["fortianalyzer_describe"](tool_name=f"fortianalyzer_skill_{skill_id}")
        assert out["status"] == "success" and out["call_with"] == "fortianalyzer_read"
        assert len(json.dumps(out)) < 4096, skill_id
        assert out["input_schema"]["properties"], skill_id


async def test_a_large_schema_is_trimmed_not_dropped(skills_on, tools) -> None:
    full = len(json.dumps(SKILLS["hunt"].params_model.model_json_schema()))
    assert full > 4096  # the reason the trimming exists
    out = await tools["fortianalyzer_describe"](tool_name="fortianalyzer_skill_hunt")
    assert "x_trimmed" in out["input_schema"]
    assert "filter" in out["input_schema"]["properties"]
    assert all(out["input_schema"]["properties"].values())  # types kept, not just names


async def test_read_runs_a_skill_against_the_offline_estate(skills_on, tools, estate_faz) -> None:
    out = await tools["fortianalyzer_read"](
        tool_name=LOG_SEARCH,
        parameters={
            "adom": "acme",
            "logtype": "traffic",
            "filter": "srcip==198.51.100.66",
            "time_range": "2024-03-01 12:00:00|2024-03-02 00:00:00",
        },
    )
    assert out["status"] == "success" and out["skill"] == "log_search"
    assert out["result"]["rows"]


async def test_read_shares_the_skill_error_envelope(skills_on, tools) -> None:
    out = await tools["fortianalyzer_read"](tool_name=LOG_SEARCH, parameters={"nope": 1})
    assert out["error"] == "invalid_skill_params"
    assert out["operation"] == "fortianalyzer_read"


async def test_skills_off_means_no_skill_entries(monkeypatch, tools) -> None:
    monkeypatch.setattr(server.settings, "FAZ_TOOL_MODE", "dispatch")
    monkeypatch.setattr(server.settings, "FAZ_SKILLS_ENABLED", False)
    assert not [n for n in await server._tool_map() if "skill" in n]
    out = await tools["fortianalyzer_search"](query="deep investigation of an incident")
    assert not [t for t in out["tools"] if "skill" in t["name"]]
    out = await tools["fortianalyzer_describe"](tool_name=LOG_SEARCH)
    assert out["error"] == "UNKNOWN_OPERATION"


async def test_full_mode_keeps_the_tool_not_the_catalogue(monkeypatch) -> None:
    monkeypatch.setattr(server.settings, "FAZ_TOOL_MODE", "full")
    monkeypatch.setattr(server.settings, "FAZ_SKILLS_ENABLED", True)
    assert server._skill_specs() == {}
    assert "skills" not in server._catalogue()


class _Params(BaseModel):
    pass


async def _write_skill(params: _Params) -> _Params:
    return params


async def test_a_write_side_skill_is_refused_by_read_and_routed_by_write(
    skills_on, tools, monkeypatch
) -> None:
    synthetic = replace(
        SKILLS["alert_rules"],
        id="synthetic_write",
        params_model=_Params,
        output_model=_Params,
        handler=_write_skill,
        effect="write",
    )
    monkeypatch.setitem(catalog.SKILLS, "synthetic_write", synthetic)
    name = "fortianalyzer_skill_synthetic_write"

    refused = await tools["fortianalyzer_read"](tool_name=name)
    assert refused["error"] == "NOT_A_READ_OPERATION"

    described = await tools["fortianalyzer_describe"](tool_name=name)
    assert described["effect"] == "write" and described["call_with"] == "fortianalyzer_write"

    ran = await tools["fortianalyzer_write"](tool_name=name)
    assert ran["status"] == "success" and ran["skill"] == "synthetic_write"

    wrong = await tools["fortianalyzer_write"](tool_name=LOG_SEARCH)
    assert wrong["error"] == "NOT_A_WRITE_OPERATION"


async def test_dynamic_catalogue_lists_the_skills(skills_on, monkeypatch) -> None:
    monkeypatch.setattr(server.settings, "FAZ_TOOL_MODE", "dynamic")
    private = MCPServer("dynamic-skills-test")
    install_prefix(private)
    server.register_dynamic_tools(private)
    fns = {t.name: t.fn for t in private._tool_manager.list_tools()}
    found = await fns["fortianalyzer_find_tool"](operation="skill hunt")
    assert any(t["name"] == "fortianalyzer_skill_hunt" for t in found["tools"])
    cats = fns["fortianalyzer_list_categories"]()
    assert cats["categories"]["skills"]["tool_count"] == len(SKILLS)


CHILD = r"""
import asyncio, json
import fortianalyzer_mcp.server as server

REAL_IP, REAL_HOST = "198.51.100.7", "edge-fw-01"


class Client:
    async def get_endpoints(self, **kwargs):
        return [{"epid": 1, "epip": REAL_IP, "epname": REAL_HOST}]


async def main():
    from fortianalyzer_mcp.tools import ueba_tools
    ueba_tools._get_client = lambda: Client()
    listed = sorted(t.name for t in await server.mcp.list_tools())
    out = await server.mcp.call_tool(
        "fortianalyzer_read",
        {"tool_name": "fortianalyzer_skill_asset_lookup",
         "parameters": {"include_vulnerabilities": False}},
    )
    listed_after = sorted(t.name for t in await server.mcp.list_tools())
    print(json.dumps({"listed": listed, "after": listed_after,
                      "out": out.model_dump_json() if hasattr(out, "model_dump_json") else str(out)}))

asyncio.run(main())
"""


def _child(masking: bool) -> dict[str, Any]:
    env = {
        **os.environ,
        "FAZ_TOOL_MODE": "dispatch",
        "FORTIANALYZER_HOST": "ci-dummy.local",
        "MASKING_ENABLED": "true" if masking else "false",
        "FAZ_MASKING_KEY": "2DE79D232DF5585D68CE47882AE256D6",
        "FAZ_SKILLS_ENABLED": "true",
    }
    done = subprocess.run(
        [sys.executable, "-c", CHILD], env=env, capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_a_dispatched_skill_is_masked_and_adds_no_tool() -> None:
    masked, clear = _child(True), _child(False)
    assert "198.51.100.7" in clear["out"] and "edge-fw-01" in clear["out"]  # the skill ran
    assert "198.51.100.7" not in masked["out"] and "edge-fw-01" not in masked["out"]
    assert masked["listed"] == masked["after"] == clear["listed"]
    assert not [n for n in masked["listed"] if "skill" in n]
