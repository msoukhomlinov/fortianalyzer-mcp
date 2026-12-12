"""Masking and tid contract for dispatch mode, mirroring dynamic mode's.

A dispatched call must return what a direct call returns: masked output, and
masked tokens in its arguments read back to the real value before the tool
runs. Masking is installed when the server module is imported, and so is the
mode, so the server runs in a child process here.
"""

import json
import os
import subprocess
import sys
from typing import Any

import pytest

MASKING_KEY = "2DE79D232DF5585D68CE47882AE256D6"

CHILD = r"""
import asyncio
import json

import fortianalyzer_mcp.server as server

REAL_IP, REAL_HOST = "198.51.100.7", "edge-fw-01"


class Client:
    def __init__(self):
        self.filters = None

    async def get_alerts(self, **kwargs):
        return {"data": [{"alertid": "1", "epip": REAL_IP, "epname": REAL_HOST}]}

    async def list_devices(self, adom, filter=None, fields=None):
        self.filters = filter
        return []


def text(answer):
    return answer.model_dump_json() if hasattr(answer, "model_dump_json") else json.dumps(answer)


async def main():
    listed = sorted(t.name for t in await server.mcp.list_tools())
    client = Client()
    server.faz_client = client
    args = {"time_range": "2024-01-01 00:00:00|2024-01-02 00:00:00"}
    dispatched = await server.mcp.call_tool(
        "fortianalyzer_read", {"tool_name": "fortianalyzer_get_alerts", "parameters": args}
    )
    listed_after = sorted(t.name for t in await server.mcp.list_tools())

    from fortianalyzer_mcp.tools import dvm_tools, event_tools

    dvm_tools._get_client = lambda: client
    direct = await event_tools.get_alerts(**args)
    token = json.loads(dispatched.content[0].text)["data"][0]["epname"]

    await server.mcp.call_tool(
        "fortianalyzer_read",
        {
            "tool_name": "fortianalyzer_search_devices",
            "parameters": {"filters": [{"field": "name", "op": "eq", "value": token}]},
        },
    )
    print(json.dumps({
        "listed": listed,
        "listed_after": listed_after,
        "dispatched": text(dispatched),
        "direct": text(direct),
        "token": token,
        "filters": client.filters,
    }))


asyncio.run(main())
"""


def run(masking: bool) -> dict[str, Any]:
    env = {
        **os.environ,
        "FAZ_TOOL_MODE": "dispatch",
        "FORTIANALYZER_HOST": "ci-dummy.local",
        "MASKING_ENABLED": "true" if masking else "false",
        "FAZ_MASKING_KEY": MASKING_KEY,
        "FAZ_SKILLS_ENABLED": "false",
    }
    done = subprocess.run(
        [sys.executable, "-c", CHILD], env=env, capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr[-2000:]
    out: dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
    return out


@pytest.fixture(scope="module")
def masked() -> dict[str, Any]:
    return run(True)


def test_the_surface_is_the_meta_tools(masked: dict[str, Any]) -> None:
    assert masked["listed"] == [
        "fortianalyzer_describe",
        "fortianalyzer_guide",
        "fortianalyzer_read",
        "fortianalyzer_search",
        "fortianalyzer_write",
    ]


def test_dispatching_does_not_grow_the_surface(masked: dict[str, Any]) -> None:
    assert masked["listed_after"] == masked["listed"]


def test_a_dispatched_read_is_masked(masked: dict[str, Any]) -> None:
    assert "198.51.100.7" not in masked["dispatched"]
    assert "edge-fw-01" not in masked["dispatched"]
    assert masked["token"] != "edge-fw-01"


def test_a_dispatched_read_masks_like_a_direct_call(masked: dict[str, Any]) -> None:
    """Same tokens: the dispatcher adds no masking of its own and loses none."""
    assert "198.51.100.7" not in masked["direct"]
    assert masked["token"] in masked["direct"]


def test_a_token_in_arguments_is_read_back_before_the_tool_runs(masked: dict[str, Any]) -> None:
    assert masked["filters"] == [["name", "==", "edge-fw-01"]]


def test_with_masking_off_the_values_are_clear() -> None:
    clear = run(False)
    assert "198.51.100.7" in clear["dispatched"]
