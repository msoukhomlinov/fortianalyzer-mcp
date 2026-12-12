"""Offline fixtures for #28."""

from unittest.mock import AsyncMock
from zoneinfo import ZoneInfo

import pytest

from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import log_tools


def row(pid, serial="FG1", vd="root", **kw):
    return dict(devid=serial, vd=vd, policyid=pid, counts="3", **kw)


@pytest.fixture
def queries(monkeypatch):
    client = AsyncMock()
    client.get_system_timezone.return_value = ZoneInfo("UTC")
    monkeypatch.setattr(log_tools, "_get_client", lambda: client)
    replies = [
        {
            "groups": [row(7), row(7, "FG2"), row(7, vd="guest"), row(0)],
            "is_exact": True,
            "groups_truncated": False,
        },
        {
            "groups": [
                row(7, "FG2", sessions=4, bytes="10"),
                row(7, vd="guest", sessions=3, bytes=100),
                row(0),
            ],
            "is_exact": True,
            "groups_truncated": False,
        },
        {
            "logs": [
                row(0, srcip="192.0.2.1"),
                row(0, srcip="192.0.2.1"),
                row(0, "FG2", srcip="192.0.2.1"),
            ]
        },
        {
            "logs": [
                row(7, "FG2", service="HTTPS"),
                row(7, "FG2", service="HTTPS"),
                row(7, vd="guest", service="DNS"),
            ]
        },
    ]
    query = AsyncMock(side_effect=[dict(status="success", **r) for r in replies])
    monkeypatch.setattr(log_tools, "query_logs", query)
    return query, replies


async def test_policy_scope_and_ranking(queries):
    query, _ = queries
    response = await run_skill(
        "policy_hygiene", {"baseline": "7-day", "recent": "2026-05-01|2026-05-02"}
    )
    data = response["result"]
    assert data["went_quiet_count"] == 1
    assert data["went_quiet"] == [
        {"devid": "FG1", "vdom": "root", "policyid": 7, "hits": 3, "sessions": None, "bytes": None}
    ]
    assert data["top_sessions"][0]["devid"] == "FG2"
    assert data["top_bytes"][0]["vdom"] == "guest"
    assert data["implicit_deny"][0]["hits"] == 3
    assert [x["observations"] for x in data["sampled_deny_sources"]] == [2, 1]
    assert [x["service"] for x in data["sampled_dominant_services"]] == ["HTTPS"]
    assert "invisible" in data["caveats"][0]
    assert query.await_count == 4
    assert (
        query.await_args_list[0].kwargs["time_range"] == "2026-04-23 23:59:59|2026-04-30 23:59:59"
    )
    assert len({c.kwargs["time_range"] for c in query.await_args_list[1:]}) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"groups_truncated": True},
        {"is_exact": False},
        {"groups": [row(7, vd=None)]},
        {"groups": [row(7), row(7)]},
        {"status": "error"},
    ],
)
async def test_incomplete_recent_is_not_absence(queries, change):
    query, replies = queries
    replies[1].update(change)
    query.side_effect = [{"status": "success", **r} for r in replies]
    data = (await run_skill("policy_hygiene", {"device": "FG1"}))["result"]
    assert data["went_quiet"] is None
    assert data["partial"]
    assert data["warnings"]
    assert "invisible" in data["caveats"][0]


async def test_window_cap_before_first_query(queries):
    query, _ = queries
    response = await run_skill("policy_hygiene", {})
    assert response["error"] == "invalid_skill_params"
    assert "FAZ_MAX_ALL_DEVICES_SEARCH_HOURS" in response["message"]
    query.assert_not_awaited()


async def test_unscoped_view_but_scoped_log_samples(estate_faz):
    from tests.estate import AFTER, AFTER_RANGE, epoch

    common = {
        "adom": "acme",
        "devname": "FGT-ACME-01",
        "itime": epoch(AFTER["start"]) + 30,
        "logtype": "traffic",
    }
    estate_faz.rows = [
        dict(common, **row(0, srcip="192.0.2.1", action="deny")),
        dict(common, **row(2, action="accept", service="HTTPS")),
        dict(common, **row(2, action="accept", service="HTTPS")),
    ]
    data = (
        await run_skill(
            "policy_hygiene", {"adom": "acme", "baseline": "12-hour", "recent": AFTER_RANGE}
        )
    )["result"]
    assert data["went_quiet"] is None
    assert any("VDOM" in w for w in data["warnings"])
    assert data["sampled_deny_sources"][0]["srcip"] == "192.0.2.1"
    assert data["sampled_dominant_services"][0]["service"] == "HTTPS"


@pytest.mark.parametrize(
    "change",
    [
        {"is_exact": False},
        {"has_more": True},
        {"truncated": True},
        {"total_is_lower_bound": True},
        {"total": 30},
        {"total_is_known": False},
        {},
    ],
)
async def test_sample_warns_about_incomplete_page(queries, change):
    query, replies = queries
    replies[1]["groups"][-1].update(sessions=1, bytes=2)
    for reply in replies[2:]:
        reply.update(total=3, has_more=False, total_is_known=True)
        reply.update(change)
    query.side_effect = [{"status": "success", **r} for r in replies]
    data = (await run_skill("policy_hygiene", {"device": "FG1"}))["result"]
    assert data["partial"] == bool(change)
    for field in ("srcip", "service"):
        assert any(f"{field} sample may be incomplete" in w for w in data["warnings"]) == bool(
            change
        )
