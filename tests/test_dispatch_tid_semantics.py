"""A tid that came out of a dispatched start call keeps its direct-call semantics.

``fortianalyzer_read`` runs ``fortianalyzer_query_logs`` / ``fortianalyzer_run_fortiview`` / ``fortianalyzer_run_report`` and then
their consuming tools through the shared ``_run_operation``. Each family's
rule must survive that hop: a log handle is reusable, an appliance tid is
one-shot, a report tid is a uuid string that is never coerced to a number.
Masking of what comes back is pinned in a child process (masking is installed
at import time), in ``test_dispatch_masking_contract.py``'s way.
"""

import json
import os
import subprocess
import sys
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer

import fortianalyzer_mcp.tools.fortiview_tools as fortiview_tools
import fortianalyzer_mcp.tools.log_tools as log_tools
import fortianalyzer_mcp.tools.report_tools as report_tools
from fortianalyzer_mcp import server
from fortianalyzer_mcp.naming import install_prefix
from tests.test_log_pagination import CUSTOM_RANGE, FakeFaz, _rows

REPORT_TID = "97c1a1c2-d11a-11f0-9ae2-bc2411fc5515"


@pytest.fixture
def faz_read() -> Any:
    private = MCPServer("dispatch-tid-test")
    install_prefix(private)
    server.register_dispatch_tools(private)
    return {t.name: t for t in private._tool_manager.list_tools()}["fortianalyzer_read"].fn


@pytest.fixture(autouse=True)
def _isolated_log_state(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(log_tools, "_INITIAL_POLL_DELAY", 0)
    monkeypatch.setattr(log_tools, "POLL_INTERVAL", 0)
    log_tools._SEARCH_REGISTRY.clear()
    yield
    log_tools._SEARCH_REGISTRY.clear()


async def test_a_log_handle_from_query_logs_pages_through_faz_read(
    faz_read: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeFaz(_rows(25))
    monkeypatch.setattr(log_tools, "get_faz_client", lambda: fake)

    first = await faz_read(
        tool_name="fortianalyzer_query_logs",
        parameters={"adom": "root", "time_range": CUSTOM_RANGE, "limit": 10, "fields": ["*"]},
    )
    handle = first["tid"]
    assert first["status"] == "success" and handle in log_tools._SEARCH_REGISTRY

    page = {"tid": handle, "offset": 10, "limit": 10}
    second = await faz_read(tool_name="fortianalyzer_fetch_more_logs", parameters=page)
    # Reusable: the same handle pages again, and a direct call returns the same page.
    again = await faz_read(tool_name="fortianalyzer_fetch_more_logs", parameters=page)
    direct = await log_tools.fetch_more_logs(**page)

    assert [r["id"] for r in second["logs"]] == list(range(10, 20))
    assert again == second == direct
    assert handle in log_tools._SEARCH_REGISTRY
    # A fresh appliance search per page: the handle is ours, not the appliance's tid.
    assert len(fake.start_calls) == 4


async def test_an_unknown_log_handle_is_a_structured_error(faz_read: Any) -> None:
    result = await faz_read(tool_name="fortianalyzer_fetch_more_logs", parameters={"tid": 424242})
    assert result["status"] == "error" and result["error"] == "tid_invalid_or_expired"


class FortiViewFake:
    """An appliance tid is one-shot: the second fetch of it is invalid."""

    def __init__(self) -> None:
        self.live = {7}
        self.fetched: list[Any] = []

    async def get_system_timezone(self) -> None:
        return None

    async def fortiview_run(self, **kwargs: Any) -> dict[str, Any]:
        return {"tid": 7}

    async def fortiview_fetch(self, *, adom: str, view_name: str, tid: Any) -> dict[str, Any]:
        self.fetched.append(tid)
        if tid not in self.live:
            raise RuntimeError(f"Invalid tid {tid}")
        self.live.discard(tid)
        return {"percentage": 100, "data": [{"srcip": "10.0.0.1", "bandwidth": 5}]}


async def test_a_fortiview_tid_is_one_shot_through_faz_read(
    faz_read: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FortiViewFake()
    monkeypatch.setattr(fortiview_tools, "_get_client", lambda: fake)

    started = await faz_read(
        tool_name="fortianalyzer_run_fortiview", parameters={"view_name": "top-sources"}
    )
    assert started["status"] == "success" and started["tid"] == 7

    args = {"tid": started["tid"], "view_name": "top-sources"}
    first = await faz_read(tool_name="fortianalyzer_fetch_fortiview", parameters=args)
    assert first["status"] == "success" and first["complete"] is True
    assert first["data"] == [{"srcip": "10.0.0.1", "bandwidth": 5}]
    assert fake.fetched == [7]  # an int, as fortianalyzer_run_fortiview returned it

    # Spent: dispatching it again fails exactly as a direct call does.
    second = await faz_read(tool_name="fortianalyzer_fetch_fortiview", parameters=args)
    direct = await fortiview_tools.fetch_fortiview(**args)
    assert second["status"] == "error" and second == direct


class ReportFake:
    def __init__(self) -> None:
        self.fetched: list[Any] = []

    async def get_report_schedules(self, **kwargs: Any) -> dict[str, Any]:
        return {"data": []}

    async def report_run(self, **kwargs: Any) -> dict[str, Any]:
        return {"tid": REPORT_TID}

    async def report_fetch(self, *, adom: str, tid: Any) -> dict[str, Any]:
        self.fetched.append(tid)
        return {"state": "running", "percentage": 40}


async def test_a_report_tid_stays_a_uuid_string_through_faz_read(
    faz_read: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = ReportFake()
    monkeypatch.setattr(report_tools, "_get_client", lambda: fake)

    started = await faz_read(tool_name="fortianalyzer_run_report", parameters={"layout": "10042"})
    assert started["status"] == "success" and started["tid"] == REPORT_TID

    # Not one-shot: status can be polled repeatedly with the same string.
    for _ in range(2):
        out = await faz_read(
            tool_name="fortianalyzer_fetch_report", parameters={"tid": started["tid"]}
        )
        assert out["status"] == "success" and out["data"]["percentage"] == 40
    assert fake.fetched == [REPORT_TID, REPORT_TID]


MASKING_KEY = "2DE79D232DF5585D68CE47882AE256D6"

CHILD = r"""
import asyncio, json
import fortianalyzer_mcp.server as server
import fortianalyzer_mcp.tools.fortiview_tools as fv
import fortianalyzer_mcp.tools.log_tools as lt
import fortianalyzer_mcp.tools.report_tools as rt
from tests.test_log_pagination import FakeFaz

IP, HOST = "198.51.100.7", "edge-fw-01"
lt._INITIAL_POLL_DELAY = 0
lt.POLL_INTERVAL = 0


class Faz(FakeFaz):
    pass


class Fv:
    async def get_system_timezone(self): return None
    async def fortiview_run(self, **kw): return {"tid": 7}
    async def fortiview_fetch(self, **kw):
        return {"percentage": 100, "data": [{"srcip": IP, "dstip": "203.0.113.9", "epname": HOST}]}


class Rp:
    async def get_report_schedules(self, **kw): return {"data": []}
    async def report_run(self, **kw): return {"tid": "uuid-1"}
    async def report_fetch(self, **kw): return {"state": "running", "epname": HOST, "srcip": IP}


async def read(name, params):
    answer = await server.mcp.call_tool("fortianalyzer_read", {"tool_name": name, "parameters": params})
    return json.loads(answer.content[0].text)


async def main():
    rows = [{"id": i, "srcip": IP, "epname": HOST, "action": "accept"} for i in range(25)]
    lt.get_faz_client = lambda: Faz(rows)
    fv._get_client = lambda: Fv()
    rt._get_client = lambda: Rp()
    r = "2024-01-01 00:00:00|2024-01-02 00:00:00"
    first = await read("fortianalyzer_query_logs", {"adom": "root", "time_range": r, "limit": 10, "fields": ["*"]})
    more = await read("fortianalyzer_fetch_more_logs", {"tid": first["tid"], "offset": 10, "limit": 10})
    view = await read("fortianalyzer_fetch_fortiview", {"tid": (await read("fortianalyzer_run_fortiview", {"view_name": "top-sources"}))["tid"], "view_name": "top-sources"})
    started = await read("fortianalyzer_run_report", {"layout": "10042"})
    rep = await read("fortianalyzer_fetch_report", {"tid": started["tid"]})
    print(json.dumps({"first": first, "more": more, "view": view, "rep": rep, "rtid": started["tid"]}))

asyncio.run(main())
"""


def _run(masking: bool) -> dict[str, Any]:
    env = {
        **os.environ,
        "FAZ_TOOL_MODE": "dispatch",
        "FORTIANALYZER_HOST": "ci-dummy.local",
        "MASKING_ENABLED": "true" if masking else "false",
        "FAZ_MASKING_KEY": MASKING_KEY,
        "FAZ_SKILLS_ENABLED": "false",
        "PYTHONPATH": os.pathsep.join([os.getcwd(), os.environ.get("PYTHONPATH", "")]),
    }
    done = subprocess.run(
        [sys.executable, "-c", CHILD], env=env, capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr[-2000:]
    out: dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
    return out


def test_outputs_of_the_consuming_tools_are_masked_and_tids_are_not() -> None:
    masked = _run(True)
    for key in ("more", "view", "rep"):
        blob = json.dumps(masked[key])
        assert "198.51.100.7" not in blob, key
        assert "edge-fw-01" not in blob, key
    # Handles are not identifiers: they must come through untouched to be reusable.
    assert (
        isinstance(masked["first"]["tid"], int) and masked["more"]["tid"] == masked["first"]["tid"]
    )
    assert masked["rtid"] == "uuid-1"


def test_with_masking_off_the_same_flows_return_clear_values() -> None:
    clear = _run(False)
    for key in ("more", "view", "rep"):
        blob = json.dumps(clear[key])
        assert "198.51.100.7" in blob and "edge-fw-01" in blob, key
