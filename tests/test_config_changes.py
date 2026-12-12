"""Synthetic event evidence only. See the #39 field probe for appliance checks."""

import json
from datetime import datetime
from unittest.mock import AsyncMock
from zoneinfo import ZoneInfo

import pytest

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills.config_changes import _FIELDS
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import log_tools
from tests.estate import AFTER_RANGE, ROWS

BASE = next(row for row in ROWS if row.get("cfgpath"))
PARAMS = {"adom": "acme", "device": BASE["devname"], "time_range": AFTER_RANGE}


@pytest.fixture
def audit_faz(estate_faz, monkeypatch):
    fields = {"data": [{"field": [{"name": n} for n in _FIELDS]}]}
    monkeypatch.setattr(estate_faz, "get_logfields", AsyncMock(return_value=fields), raising=False)
    estate_faz.rows = [
        {
            **BASE,
            "itime": BASE["itime"] + seconds,
            "vd": "root",
            "user": user,
            "ui": "https(192.0.2.3)",
            "sessionid": 345,
            "cfgobj": "staff-access",
            "cfgattr": "sensitive change",
            "msg": "private log",
        }
        for seconds, user in [(0, "alice"), (10, "alice"), (20, "bob")]
    ]
    return estate_faz


async def audit():
    out = await run_skill("config_changes", PARAMS)
    assert out["status"] == "success", out
    return out["result"]


async def test_ordered_scoped_changes_masking_and_roundtrip(audit_faz):
    audit_faz.rows += [
        {**BASE, "devname": "FGT-ACME-02"},
        {**BASE, "adom": "globex"},
        {**BASE, "subtype": "vpn"},
        {**BASE, "cfgpath": None, "action": "login"},
    ]
    out = await audit()
    assert out["status"] == "observed" and not out["partial"]
    assert out["events_read"] == 4
    rows = out["changes"]
    assert [r["change_time"] for r in rows] == [
        "2024-03-01 12:00:00",
        "2024-03-01 12:00:10",
        "2024-03-01 12:00:20",
    ]
    assert [r["session_group"] for r in rows] == [1, 1, 2]
    assert rows[0]["method"] == "https" and rows[0]["cfgpath"] == "firewall.policy"
    assert all(s not in str(out) for s in ("private log", "sensitive change", "192.0.2.3"))
    engine = FPEEngine("0" * 32)
    masked = OutputMasker(engine).mask_result(out)
    assert all(raw not in json.dumps(masked) for raw in ("alice", "bob", "staff-access"))
    marker = masked["changes"][0]
    params = ArgUnmasker(engine).unmask_args(
        {
            "adom": "acme",
            "device": BASE["devname"],
            "metrics": ["sessions_by_action"],
            "windows": {"mode": "around_change", "change_ref": marker, "length_hours": 2},
        }
    )
    answer = await run_skill("compare_windows", params)
    assert answer["status"] == "success", answer
    before, after = answer["result"]["windows"]
    assert (before["start"], before["end"], after["start"], after["end"]) == (
        "2024-03-01 10:00:00",
        "2024-03-01 12:00:00",
        "2024-03-01 12:00:00",
        "2024-03-01 14:00:00",
    )


@pytest.mark.parametrize(
    "extra",
    [{"mode": "explicit"}, {"mode": "same_weekday"}, {"change_time": "2024-03-01 12:00:00"}],
)
async def test_reference_conflicts_refused(audit_faz, extra):
    row = (await audit())["changes"][0]
    call = {"mode": "around_change", "change_ref": row, "length_hours": 2, **extra}
    result = await run_skill("compare_windows", {"adom": "acme", "windows": call})
    assert result["error"] == "invalid_skill_params"


@pytest.mark.parametrize("extra", [{"adom": "globex"}, {"timezone": "Australia/Melbourne"}])
async def test_reference_scope_refused(audit_faz, extra):
    row = (await audit())["changes"][0]
    windows = {"mode": "around_change", "change_ref": {**row, **extra}, "length_hours": 2}
    answer = await run_skill("compare_windows", {"adom": "acme", "windows": windows})
    assert answer["error"] == "invalid_skill_params"
    assert "same ADOM" in answer["message"]


async def test_unobserved_activity_is_unknown(audit_faz, monkeypatch):
    audit_faz.rows = [{**BASE, "cfgpath": None, "action": "login"}]
    out = await audit()
    assert out["status"] == "unknown" and out["partial"] and not out["changes"]
    monkeypatch.setattr(log_tools, "query_logs", AsyncMock(return_value={"status": "error"}))
    assert (await audit())["status"] == "unknown"


async def test_unverified_fields_preferred_event_clock_and_invalid_row(audit_faz, monkeypatch):
    monkeypatch.setattr(audit_faz, "get_logfields", AsyncMock(return_value={}))
    audit_faz.rows = [dict(BASE, eventtime=(BASE["itime"] + 20) * 10**9)]
    out = await audit()
    assert out["changes"][0]["change_time"] == "2024-03-01 12:00:20"
    assert out["partial"] and "cfgpath" in str(out["warnings"])
    assert out["changes"][0]["session_group"] is None
    monkeypatch.setattr(
        log_tools,
        "query_logs",
        AsyncMock(return_value={"status": "success", "logs": [dict(BASE, itime="bad")]}),
    )
    assert (await audit())["status"] == "unknown"


async def test_limit_is_explicit_and_keeps_newest(audit_faz):
    audit_faz.rows = [dict(BASE, itime=BASE["itime"] + i) for i in range(101)]
    out = await audit()
    assert len(out["changes"]) == 100 and out["partial"]
    assert out["changes"][0]["change_time"] == "2024-03-01 12:00:01"


@pytest.mark.parametrize(
    "extra",
    [
        {"total_is_known": False},
        {"total_is_lower_bound": True},
        {"total": 0},
        {"total": 2},
        {"has_more": True},
    ],
)
async def test_unverified_totals_remain_partial(audit_faz, monkeypatch, extra):
    page = {"status": "success", "logs": [BASE], "total": 1, "total_is_known": True, **extra}
    monkeypatch.setattr(log_tools, "query_logs", AsyncMock(return_value=page))
    out = await audit()
    assert out["partial"] and out["status"] == "observed"
    assert "unverified system event count" in str(out["warnings"])


async def test_fall_back_order_uses_epoch_and_refuses_ambiguous_marker(audit_faz, monkeypatch):
    zone = ZoneInfo("America/New_York")
    first = datetime(2024, 11, 3, 1, 59, tzinfo=zone, fold=0)
    second = datetime(2024, 11, 3, 1, 1, tzinfo=zone, fold=1)
    monkeypatch.setattr(audit_faz, "get_system_timezone", AsyncMock(return_value=zone))
    rows = [dict(BASE, itime=int(t.timestamp())) for t in (second, first)]
    monkeypatch.setattr(
        log_tools,
        "query_logs",
        AsyncMock(
            return_value={
                "status": "success",
                "logs": rows,
                "total": 2,
                "total_is_known": True,
            }
        ),
    )
    out = await run_skill(
        "config_changes", {**PARAMS, "time_range": "2024-11-03 00:00:00|2024-11-03 03:00:00"}
    )
    early, late = out["result"]["changes"]
    assert early["timestamp"] < late["timestamp"]
    assert early["change_time"] > late["change_time"]
    windows = {"mode": "around_change", "change_ref": early, "length_hours": 1}
    answer = await run_skill("compare_windows", {"adom": "acme", "windows": windows})
    assert answer["error"] == "invalid_skill_params" and "clock change" in answer["message"]
