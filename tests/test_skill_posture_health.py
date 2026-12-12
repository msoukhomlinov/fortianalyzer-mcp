"""``posture_health`` (#26): offline, over the estate kit with per-test devices and rows.

The fake FortiAnalyzer serves the real ``search_devices``, ``get_log_stats``, HA, IOC and
log-search code paths, so a parameter the real code would refuse is refused here too.
Field names read from dvmdb (``name``, ``sn``, ``os_ver``, ``mr``, ``patch``, ``conn_status``)
come from ``query/fields.py``; ``ha_mode`` and the HA and IOC keys come from existing
docstrings and ``tests/conftest.py`` mocks and are NOT confirmed on a real appliance.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills import posture
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import dvm_tools, ioc_tools, log_tools, system_tools
from fortianalyzer_mcp.utils.config import Settings, get_settings
from fortianalyzer_mcp.utils.fos_version import device_version, parse_fos_version
from tests import estate
from tests.estate import EstateFaz, _row, epoch

__all__ = ["dvm_tools", "ioc_tools", "log_tools", "system_tools"]

NOW = datetime(2024, 3, 2, 0, 0, tzinfo=UTC)
WINDOW = "2024-03-01 00:00:00|2024-03-02 00:00:00"
KEY = "2DE79D232DF5585D68CE47882AE256D6"
HEALTHY, DOWN, SILENT, OLD = "FGT-ACME-01", "FGT-ACME-02", "FGT-ACME-03", "FGT-ACME-04"


def dev(name: str, sn: str, version: tuple[int, int, int] = (7, 6, 0), conn: int = 1, **kw: Any):
    return {
        "name": name,
        "sn": sn,
        "os_ver": version[0],
        "mr": version[1],
        "patch": version[2],
        "conn_status": conn,
        **kw,
    }


FLEET = [
    dev(HEALTHY, "FGT60F0000000001"),
    dev(DOWN, "FGT60F0000000002", (7, 4, 4), conn=2),  # exactly the floor: not below it
    dev(SILENT, "FGT60F0000000003", (7, 4, 6)),
    dev(OLD, "FGT60F0000000004", (7, 2, 5)),
]


def beat(name: str, lo: str, hi: str) -> list[dict[str, Any]]:
    return [
        _row(t, "acme", name, "traffic", srcip="192.0.2.10", dstip="203.0.113.80", action="accept")
        for t in range(epoch(lo), epoch(hi), 1800)
    ]


class PostureFaz(EstateFaz):
    """The estate plus the appliance calls a posture check makes."""

    def __init__(self, devices: list[dict[str, Any]], rows: list[dict[str, Any]]) -> None:
        super().__init__(rows)
        self.devs = devices
        self.ha: Any = {"mode": "standalone", "peer": []}
        self.ioc: Any = {"licensed": True, "expiry": int(NOW.timestamp()) + 200 * 86400}
        self.fail: set[str] = set()

    def _maybe(self, name: str) -> None:
        self._log(name)
        if name in self.fail:
            raise RuntimeError(f"{name} refused")

    async def list_devices(self, adom: str = "root", **kw: Any) -> list[dict[str, Any]]:
        self._maybe("list_devices")
        self._log("list_devices_fields", fields=kw.get("fields"))
        return self.devs

    async def get_logstats(self, adom: str, device: Any = None) -> dict[str, Any]:
        self._maybe("get_logstats")
        return await super().get_logstats(adom, device)

    async def get_ha_status(self) -> dict[str, Any]:
        self._maybe("get_ha_status")
        return self.ha

    async def get_ioc_license_state(self) -> dict[str, Any]:
        self._maybe("get_ioc_license_state")
        return self.ioc


@pytest.fixture
def faz(estate_faz, monkeypatch: pytest.MonkeyPatch) -> PostureFaz:
    """Four devices: healthy, disconnected, silent for more than 24 h, below the floor."""
    monkeypatch.setitem(estate.DEVICES, "acme", FLEET)
    rows = [
        *beat(HEALTHY, "2024-03-01 00:00:00", "2024-03-02 00:00:00"),
        *beat(DOWN, "2024-03-01 00:00:00", "2024-03-02 00:00:00"),
        *beat(SILENT, "2024-02-29 00:00:00", "2024-02-29 20:00:00"),  # newest 28.5 h before NOW
        *beat(OLD, "2024-03-01 00:00:00", "2024-03-02 00:00:00"),
    ]
    fake = PostureFaz(FLEET, rows)
    import sys

    for name, module in list(sys.modules.items()):
        if name.startswith("fortianalyzer_mcp") and hasattr(module, "get_faz_client"):
            monkeypatch.setattr(module, "get_faz_client", lambda: fake)
    monkeypatch.setattr(posture, "_utcnow", lambda: NOW)
    settings = get_settings()
    monkeypatch.setattr(settings, "FAZ_POSTURE_MIN_FOS", "7.4.4")
    return fake


async def run(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"adom": "acme", "window": WINDOW, "query_budget": 60}
    out = await run_skill("posture_health", {**base, **kw})
    assert out["status"] == "success", out
    return out["result"]


def check(res: dict[str, Any], cid: str) -> dict[str, Any]:
    return next(c for c in res["checks"] if c["id"] == cid)


def names(c: dict[str, Any]) -> set[str]:
    return {r["devname"] for r in c["evidence"]}


# ---------------------------------------------------------------- acceptance


async def test_one_down_one_silent_one_below_the_floor_are_exactly_the_findings(faz) -> None:
    res = await run()
    assert check(res, "device_connectivity")["status"] == "fail"
    assert names(check(res, "device_connectivity")) == {DOWN}
    assert check(res, "device_connectivity")["evidence"][0]["conn_status"] == "down"
    fresh = check(res, "log_freshness")
    assert fresh["status"] == "fail" and names(fresh) == {SILENT}
    assert fresh["evidence"][0]["kind"] == "stale" and fresh["evidence"][0]["age_hours"] == 28.5
    gaps = check(res, "log_gaps")
    assert gaps["status"] == "fail" and names(gaps) == {SILENT}
    assert gaps["evidence"][0]["kind"] == "no_logs_in_window"
    fw = check(res, "firmware_floor")
    assert fw["status"] == "fail" and names(fw) == {OLD}
    assert fw["evidence"][0]["version"] == "7.2.5" and fw["evidence"][0]["minimum"] == "7.4.4"
    # No finding names the healthy device, and the fail rows name exactly the three.
    failing = {n for c in res["checks"] if c["status"] == "fail" for n in names(c)}
    assert failing == {DOWN, SILENT, OLD}
    assert HEALTHY not in json.dumps(res["checks"])
    assert res["overall"] == "fail" and res["overall_known"] == "fail"


async def test_a_healthy_fleet_passes_every_measurable_check_and_overall_is_not_pass(
    faz, monkeypatch
) -> None:
    faz.devs = [dev(HEALTHY, "FGT60F0000000001"), dev(DOWN, "FGT60F0000000002", conn=1)]
    monkeypatch.setitem(estate.DEVICES, "acme", faz.devs)
    res = await run()
    by = {c["id"]: c["status"] for c in res["checks"]}
    assert by["device_connectivity"] == by["log_freshness"] == by["log_gaps"] == "pass"
    assert by["firmware_floor"] == by["version_spread"] == "pass"
    assert by["faz_ha"] == by["faz_ioc_license"] == "pass"
    # The checks no existing tool can answer stay unknown, so overall is unknown, not pass.
    assert {k for k, v in by.items() if v == "unknown"} == {
        "faz_disk_quota",
        "fortigate_ha_members",
        "fortigate_license",
    }
    assert res["overall"] == "unknown" and res["overall_known"] == "pass"
    assert res["counts"] == {"fail": 0, "warn": 0, "unknown": 3, "pass": 7}


async def test_thresholds_are_echoed_and_move_the_result(faz, monkeypatch) -> None:
    res = await run()
    assert res["thresholds"] == {
        "FAZ_POSTURE_MIN_FOS": "7.4.4",
        "FAZ_POSTURE_LOG_WARN_HOURS": 6,
        "FAZ_POSTURE_LOG_FAIL_HOURS": 24,
        "FAZ_POSTURE_MAX_VERSION_SPREAD": 2,
        "FAZ_POSTURE_LICENSE_WARN_DAYS": 30,
    }
    assert check(res, "firmware_floor")["threshold"] == {"FAZ_POSTURE_MIN_FOS": "7.4.4"}
    assert check(res, "log_freshness")["threshold"] == {
        "FAZ_POSTURE_LOG_WARN_HOURS": 6,
        "FAZ_POSTURE_LOG_FAIL_HOURS": 24,
    }
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_POSTURE_MIN_FOS", "7.6.0")
    monkeypatch.setattr(s, "FAZ_POSTURE_LOG_FAIL_HOURS", 48)
    monkeypatch.setattr(s, "FAZ_POSTURE_MAX_VERSION_SPREAD", 3)
    moved = await run()
    assert moved["thresholds"]["FAZ_POSTURE_MIN_FOS"] == "7.6.0"
    assert moved["thresholds"]["FAZ_POSTURE_LOG_FAIL_HOURS"] == 48
    assert moved["thresholds"]["FAZ_POSTURE_MAX_VERSION_SPREAD"] == 3
    assert names(check(moved, "firmware_floor")) == {DOWN, SILENT, OLD}  # 7.4.4 < 7.6.0 now
    fresh = check(moved, "log_freshness")  # 28 h is under 48 h: warn, not fail
    assert fresh["status"] == "warn" and fresh["threshold"]["FAZ_POSTURE_LOG_FAIL_HOURS"] == 48
    assert check(moved, "version_spread")["status"] == "pass"  # 3 releases, allowed 3


# ------------------------------------------------------------ per-check unit


def test_connectivity_pass_warn_fail_unknown() -> None:
    up = {"name": "a", "conn_status": 1}
    c = posture.check_connectivity
    assert c([up, up], None).status == "pass"
    assert c([up, {"name": "b", "conn_status": 0}], None).status == "warn"
    assert c([up, {"name": "b", "conn_status": 2}], None).status == "fail"
    assert c([up, {"name": "b"}], None).status == "warn"  # missing is unknown, not up
    all_zero = c([{"name": "a", "conn_status": 0}, {"name": "b", "conn_status": 0}], None)
    assert all_zero.status == "unknown" and "log-only" in (all_zero.reason or "")
    assert c(None, "boom").status == "unknown" and "boom" in (c(None, "boom").reason or "")
    assert c([], None).status == "unknown"


def test_firmware_floor_states_and_edges() -> None:
    f = posture.check_firmware_floor
    d = lambda v: dev("a", "s", v)  # noqa: E731
    assert f([d((7, 4, 4))], None, "7.4.4").status == "pass"  # equal is not below
    assert f([d((7, 4, 3))], None, "7.4.4").status == "fail"
    assert f([d((7, 10, 0))], None, "7.4.4").status == "pass"  # 10 > 4, not a string compare
    assert f([d((8, 0, 0))], None, "7.6.0 build3401").status == "pass"
    assert f([d((7, 4, 3))], None, "v7.4").status == "pass"  # floor 7.4.0
    unreadable = {"name": "a", "os_ver": 0, "mr": 0, "patch": 0}
    r = f([d((7, 6, 0)), unreadable], None, "7.4.4")
    assert r.status == "unknown" and r.evidence[0]["kind"] == "version_unreadable"
    both = f([d((7, 2, 0)), unreadable], None, "7.4.4")
    assert both.status == "fail" and {e["kind"] for e in both.evidence} == {
        "below_minimum",
        "version_unreadable",
    }
    off = f([d((7, 2, 0))], None, "")
    assert off.status == "unknown" and off.enabled is False
    assert f(None, "x", "7.4.4").status == "unknown"


def test_version_spread_states() -> None:
    s = posture.check_version_spread
    fleet = [dev("a", "1", (7, 6, 0)), dev("b", "2", (7, 4, 4)), dev("c", "3", (7, 2, 5))]
    assert s(fleet, None, 3).status == "pass"
    wide = s(fleet, None, 2)
    assert wide.status == "warn" and {e["release"] for e in wide.evidence} == {"7.6", "7.4", "7.2"}
    patches = [dev("a", "1", (7, 4, 0)), dev("b", "2", (7, 4, 9))]
    assert s(patches, None, 1).status == "pass"  # patch level does not widen the spread
    unreadable = {"name": "z", "os_ver": 0}
    assert s([*patches, unreadable], None, 1).status == "unknown"
    assert s([*fleet, unreadable], None, 2).status == "warn"  # exceeded regardless
    assert s([unreadable], None, 2).status == "unknown"


def _stats(**last: Any) -> dict[str, Any]:
    return {"stats": {"data": [{"devname": k, "last_log_time": v} for k, v in last.items()]}}


def _ago(hours: float) -> int:
    return int(NOW.timestamp() - hours * 3600)


def test_freshness_boundaries_and_measured_zero_is_not_missing() -> None:
    def run_(**last: Any) -> Any:
        return posture.check_log_freshness(sorted(last), _stats(**last), None, None, NOW, 6, 24)

    assert run_(a=_ago(6)).status == "pass"  # exactly the warn threshold: not older than it
    assert run_(a=_ago(6.01)).status == "warn"
    assert run_(a=_ago(24)).status == "warn"
    assert run_(a=_ago(24.01)).status == "fail"
    zero = run_(a=0)
    assert zero.status == "fail" and zero.evidence[0]["kind"] == "never_logged"
    assert run_(a=None).status == "unknown"  # missing is not zero
    assert run_(a="").status == "unknown"
    assert run_(a=_ago(1), b=_ago(30)).status == "fail"
    absent = posture.check_log_freshness(["x"], _stats(a=_ago(1)), None, None, NOW, 6, 24)
    assert absent.status == "warn" and absent.evidence[0]["kind"] == "not_in_logstats"
    assert posture.check_log_freshness(["a"], None, "down", None, NOW, 6, 24).status == "unknown"
    unreadable = posture.check_log_freshness(["a"], {"stats": "junk"}, None, None, NOW, 6, 24)
    assert unreadable.status == "unknown"
    assert posture.check_log_freshness([], _stats(), None, None, NOW, 6, 24).status == "unknown"


def test_faz_ha_states() -> None:
    h = posture.check_faz_ha
    assert h({"data": {"mode": "standalone"}}, None).status == "pass"
    assert h({"data": {"mode": "Stand Alone"}}, None).status == "pass"
    clustered = h({"data": {"mode": "a-p", "peer": [{"x": 1}]}}, None)
    assert clustered.status == "unknown" and clustered.evidence == [{"mode": "a-p", "peers": 1}]
    assert h({"data": {}}, None).status == "unknown"
    assert h({"data": {"mode": ""}}, None).status == "unknown"
    assert h(None, "nope").status == "unknown"


def test_ioc_licence_states() -> None:
    def lic(data: Any, days: int = 30) -> Any:
        return posture.check_ioc_license({"data": data}, None, NOW, days)

    soon = int(NOW.timestamp()) + 86400 * 10
    assert lic({"licensed": True, "expiry": soon + 86400 * 400}).status == "pass"
    assert lic({"licensed": True, "expiry": soon}).status == "warn"
    assert lic({"licensed": True, "expiry": int(NOW.timestamp()) + 86400 * 30}).status == "warn"
    assert lic({"licensed": True, "expiry": int(NOW.timestamp()) + 86400 * 31}).status == "pass"
    assert lic({"licensed": True, "expiry": int(NOW.timestamp()) - 5}).status == "fail"
    assert lic({"licensed": False}).status == "warn"
    assert lic({"licensed": False, "expiry": int(NOW.timestamp()) - 5}).status == "fail"
    assert lic({"licensed": True}).status == "unknown"  # no expiry to test: never pass
    assert lic({"licensed": True, "expiry": 0}).status == "unknown"
    assert lic({"status": "valid"}).status == "unknown"
    assert posture.check_ioc_license(None, "e", NOW, 30).status == "unknown"


def test_the_unprobed_checks_are_unknown_with_a_reason_and_never_pass() -> None:
    for c in (posture.check_faz_disk(), posture.check_fortigate_license()):
        assert c.status == "unknown" and c.reason and "probe" in c.reason
    absent = posture.check_fortigate_ha([dev("a", "1")], None)
    assert absent.status == "unknown" and "no ha_mode" in (absent.reason or "")
    present = posture.check_fortigate_ha([dev("a", "1", ha_mode=1), dev("b", "2", ha_mode=1)], None)
    assert present.status == "unknown" and present.evidence == [{"ha_mode": "1", "devices": 2}]
    assert posture.check_fortigate_ha(None, "x").status == "unknown"


# ---------------------------------------------------------- firmware parsing


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("7.4.4", (7, 4, 4)),
        (" v7.4.4 ", (7, 4, 4)),
        ("7.6.0 build3401", (7, 6, 0)),
        ("7.6.0-build3401", (7, 6, 0)),
        ("7.6.0 (build 3401)", (7, 6, 0)),
        ("v7.0.12-GA", (7, 0, 12)),
        ("7.4", (7, 4, 0)),
        ("", None),
        ("7", None),
        ("7.x", None),
        ("latest", None),
        ("7.4.4.1", None),
        ("0.0.0", None),
        ("7.4.4-beta", None),
        (None, None),
        (704, None),
    ],
)
def test_parse_fos_version(text: Any, expected: Any) -> None:
    assert parse_fos_version(text) == expected


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ({"os_ver": 7, "mr": 6, "patch": 7}, (7, 6, 7)),
        ({"os_ver": "7", "mr": "4", "patch": "0"}, (7, 4, 0)),
        ({"os_ver": 0, "mr": 0, "patch": 0}, None),  # no version recorded, not "0.0.0"
        ({"os_ver": 7, "mr": 4}, None),  # a missing part is unreadable, not 0
        ({"os_ver": 7, "mr": None, "patch": 1}, None),
        ({"os_ver": True, "mr": 1, "patch": 1}, None),
        ({"os_ver": -1, "mr": 1, "patch": 1}, None),
        ({"os_ver": "7.4", "mr": 1, "patch": 1}, None),
        ({}, None),
    ],
)
def test_device_version(record: dict[str, Any], expected: Any) -> None:
    assert device_version(record) == expected


# ----------------------------------------------------- unavailable sources


async def test_a_failing_data_source_is_unknown_with_its_reason_never_pass(faz) -> None:
    faz.fail = {"list_devices", "get_logstats", "get_ha_status", "get_ioc_license_state"}
    res = await run()
    for cid in (
        "device_connectivity",
        "firmware_floor",
        "version_spread",
        "log_freshness",
        "log_gaps",
        "faz_ha",
        "faz_ioc_license",
        "fortigate_ha_members",
    ):
        c = check(res, cid)
        assert c["status"] == "unknown" and c["reason"], cid
        assert c["exactness"] == "unavailable" and c["evidence"] == []
    assert "list_devices refused" in check(res, "device_connectivity")["reason"] or (
        "device list unavailable" in check(res, "device_connectivity")["reason"]
    )
    assert res["overall"] == "unknown" and res["overall_known"] == "unknown"
    assert res["counts"]["pass"] == 0 and res["counts"]["fail"] == 0


async def test_absent_dvmdb_fields_are_unknown_through_the_skill(faz) -> None:
    res = await run()
    assert check(res, "fortigate_ha_members")["status"] == "unknown"
    assert "no ha_mode" in check(res, "fortigate_ha_members")["reason"]
    assert check(res, "fortigate_license")["status"] == "unknown"
    # The fields asked of dvmdb are the projected few, not every field.
    asked = next(kw for n, kw in faz.calls if n == "list_devices_fields")["fields"]
    assert sorted(asked) == sorted(posture.DEVICE_FIELDS)


async def test_the_firmware_check_is_off_when_the_floor_is_unset(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_POSTURE_MIN_FOS", "")
    res = await run()
    fw = check(res, "firmware_floor")
    assert fw["status"] == "unknown" and fw["enabled"] is False and "not set" in fw["reason"]
    assert res["thresholds"]["FAZ_POSTURE_MIN_FOS"] is None
    # A check that is off does not decide the overall status.
    assert res["overall"] == "fail"


# ------------------------------------------------------------------- gaps


async def test_a_partial_gap_is_a_warning_with_its_hours_and_last_log(faz) -> None:
    faz.rows = [
        r
        for r in faz.rows
        if not (
            r["devname"] == HEALTHY
            and epoch("2024-03-01 08:00:00") <= r["itime"] < epoch("2024-03-01 16:00:00")
        )
    ]
    res = await run(coverage_bucket_hours=4)
    g = check(res, "log_gaps")
    row = next(r for r in g["evidence"] if r["devname"] == HEALTHY)
    assert row["kind"] == "gap" and g["status"] == "fail"  # the silent device still fails
    assert row["gaps"] == [
        {"start": "2024-03-01 08:00:00", "end": "2024-03-01 16:00:00", "hours": 8.0}
    ]
    assert row["last_log_bucket_end"] == "2024-03-02 00:00:00"
    assert g["exactness"] == "bucket_resolution"


async def test_log_types_are_counted_separately(faz) -> None:
    res = await run(logtypes=["traffic", "event"], devices=[HEALTHY], coverage_bucket_hours=12)
    g = check(res, "log_gaps")
    assert {(r["devname"], r["logtype"]) for r in g["evidence"]} == {(HEALTHY, "event")}
    assert g["status"] == "fail" and g["threshold"]["logtypes"] == ["traffic", "event"]


# ---------------------------------------------------------- scope, window


async def test_devices_scope_narrows_every_check_and_unknown_names_are_refused(faz) -> None:
    res = await run(devices=["FGT60F0000000004"])  # by serial
    assert check(res, "device_connectivity")["examined"] == 1
    assert check(res, "log_freshness")["examined"] == 1
    assert names(check(res, "firmware_floor")) == {OLD}
    assert res["scope"]["devices_requested"] == 1 and res["scope"]["devices_examined"] == 1
    assert "FGT60F0000000004" not in json.dumps(res["scope"])  # a token must not echo back
    out = await run_skill("posture_health", {"adom": "acme", "devices": ["FGT-NOPE"]})
    assert out["status"] == "error" and "FGT-NOPE" in out["message"]


async def test_the_window_is_echoed_and_a_bad_one_is_refused(faz) -> None:
    res = await run()
    assert res["window"]["start"] == "2024-03-01 00:00:00" and res["window"]["elapsed_hours"] == 24
    for bad in ("yesterday", "2024-03-02 00:00:00|2024-03-01 00:00:00"):
        out = await run_skill("posture_health", {"adom": "acme", "window": bad})
        assert out["status"] == "error" and "window" in out["message"], bad
    out = await run_skill("posture_health", {"adom": "acme", "extra": 1})
    assert out["status"] == "error" and out["error"] == "invalid_skill_params"
    out = await run_skill("posture_health", {"adom": "acme", "logtypes": ["nope"]})
    assert out["error"] == "invalid_skill_params" and "unknown log type" in out["message"]


# ---------------------------------------------------------------- budget


async def test_a_spent_budget_leaves_devices_unmeasured_and_says_so(faz) -> None:
    faz.devs = [dev(f"FGT-ACME-{i:02d}", f"FGT60F00000000{i:02d}") for i in range(1, 5)]
    res = await run(query_budget=10, logtypes=["traffic", "event"])
    # 10 calls: 4 fixed, 1 logstats lookup, leaving 5 searches = 2 devices x 2 log types.
    assert res["partial"] is True and res["queries_max"] == 10 and res["queries_used"] <= 10
    assert any("2 of 4" in w for w in res["warnings"])
    assert res["summary"][-1].endswith("partial.")
    g = check(res, "log_gaps")
    assert g["status"] != "pass" and {r["devname"] for r in g["evidence"]} <= {
        "FGT-ACME-01",
        "FGT-ACME-02",
    }


async def test_four_log_types_on_a_small_budget_measure_one_device(faz) -> None:
    res = await run(query_budget=10, logtypes=["traffic", "event", "attack", "virus"])
    assert res["partial"] is True and any("1 of 4" in w for w in res["warnings"])
    assert check(res, "log_gaps")["status"] != "pass"


async def test_no_budget_left_for_the_gap_check_is_unknown_not_pass(faz) -> None:
    # Below the schema minimum on purpose: the guard must hold if the minimum is ever lowered.
    p = posture.PostureHealthParams.model_construct(
        adom="acme", devices=None, window=WINDOW, logtypes=["traffic"],
        coverage_bucket_hours=None, query_budget=5, timeout=60,
    )  # fmt: skip
    res = await posture.run_posture_health(p)
    g = next(c for c in res.checks if c.id == "log_gaps")
    assert g.status == "unknown" and g.reason and "budget_exhausted" in g.reason
    assert res.queries_used <= res.queries_max == 5


async def test_devices_left_out_of_a_clean_gap_check_make_it_unknown_not_pass(
    faz, monkeypatch
) -> None:
    many = [dev(f"FGT-ACME-{i:02d}", f"FGT60F00000000{i:02d}") for i in range(1, 9)]
    faz.devs = many
    faz.rows = [
        r for d in many for r in beat(d["name"], "2024-03-01 00:00:00", "2024-03-02 00:00:00")
    ]
    monkeypatch.setitem(estate.DEVICES, "acme", many)
    res = await run(query_budget=10)
    g = check(res, "log_gaps")  # 5 of 8 devices measured, all clean
    assert g["evidence"] == [] and g["status"] == "unknown"
    assert "3 device(s) not measured" in g["reason"] and res["partial"] is True
    full = await run(query_budget=60)
    assert check(full, "log_gaps")["status"] == "pass" and full["partial"] is False


async def test_overall_ranks_warn_above_unknown_and_unknown_above_pass(faz, monkeypatch) -> None:
    ok = [dev(HEALTHY, "FGT60F0000000001"), dev(DOWN, "FGT60F0000000002", conn=0)]
    faz.devs = ok
    monkeypatch.setitem(estate.DEVICES, "acme", ok)
    res = await run()
    assert check(res, "device_connectivity")["status"] == "warn"
    assert res["overall"] == "warn" and res["overall_known"] == "warn"  # not unknown
    assert res["counts"]["unknown"] == 3


async def test_the_skill_never_uses_more_calls_than_its_budget(faz) -> None:
    res = await run(query_budget=60)
    assert res["queries_used"] <= res["queries_max"] == 60
    assert res["partial"] is False


# ------------------------------------------------------------ result cap


async def test_over_the_cap_evidence_is_trimmed_and_everything_derived_agrees(
    faz, monkeypatch
) -> None:
    many = [dev(f"FGT-ACME-{i:03d}", f"FGT60F0000{i:06d}", conn=2) for i in range(80)]
    faz.devs = many
    monkeypatch.setitem(estate.DEVICES, "acme", many)
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 0)
    full = await run(query_budget=10)
    total = check(full, "device_connectivity")["evidence_total"]
    assert total == 80 and check(full, "device_connectivity")["evidence_trimmed"] == 0
    assert full["partial"] is True  # 80 devices, budget for 5 pairs: not trim, budget
    assert not any("FAZ_MAX_RESULT_BYTES" in w for w in full["warnings"])
    cap = 9_000
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", cap)
    res = await run(query_budget=10)
    c = check(res, "device_connectivity")
    assert len(json.dumps(res)) <= cap
    assert c["evidence_total"] == 80 and c["evidence_trimmed"] == 80 - len(c["evidence"]) > 0
    assert c["status"] == "fail"  # trimming evidence never changes a status
    assert res["partial"] is True
    assert any("FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])
    assert any(
        line.startswith("evidence_trimmed_for_result_cap: device_connectivity")
        for line in res["summary"]
    )
    assert f"device_connectivity: fail ({total} finding(s))." in res["summary"]
    assert res["summary"][-1].endswith("partial.")


async def test_under_the_cap_nothing_is_trimmed(faz) -> None:
    res = await run()
    assert all(c["evidence_trimmed"] == 0 for c in res["checks"])
    assert not any("FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])
    assert len(json.dumps(res)) < get_settings().FAZ_MAX_RESULT_BYTES // 8


# --------------------------------------------------------------- summary


async def test_the_summary_is_deterministic_and_names_no_device(faz) -> None:
    a, b = await run(), await run()
    assert a["summary"] == b["summary"]
    text = "\n".join(a["summary"])
    assert not any(n in text for n in (HEALTHY, DOWN, SILENT, OLD))
    assert a["summary"][0].startswith("overall fail (measured checks: fail): 4 fail")
    assert "device_connectivity: fail (1 finding(s))." in a["summary"]
    assert any(line.startswith("unknown, not measured:") for line in a["summary"])


# --------------------------------------------------------------- masking


async def test_masking_round_trips_device_identity(faz) -> None:
    res = await run()
    engine = FPEEngine(KEY)
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(res)
    flat = json.dumps(masked)
    assert DOWN not in flat and "FGT60F0000000002" not in flat
    token = check(masked, "device_connectivity")["evidence"][0]["devname"]
    assert token != DOWN
    assert ArgUnmasker(engine).resolve_scalar(token, "hostname").lower() == DOWN.lower()
    # Checks, thresholds and statuses are not identifiers and stay readable.
    assert check(masked, "device_connectivity")["status"] == "fail"
    assert masked["thresholds"] == res["thresholds"]


# ------------------------------------------------------------ the skill


def test_the_skill_is_a_read_and_one_adom() -> None:
    spec = SKILLS["posture_health"]
    assert spec.effect == "read" and spec.tier == "analysis"
    assert "adom" in spec.params_model.model_fields
    # fan-out (#22) is `adoms`, handled by skills/fanout.py; there is no other list parameter
    assert "adom_list" not in spec.params_model.model_fields


async def test_the_skill_issues_no_write(faz) -> None:
    await run()
    assert {n for n, _ in faz.calls} <= {
        "list_devices",
        "list_devices_fields",
        "get_logstats",
        "get_ha_status",
        "get_ioc_license_state",
        "logsearch_start",
        "logsearch_fetch",
        "logsearch_cancel",
    }


# -------------------------------------------------------------- settings


def test_settings_defaults_and_bounds() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local")
    assert (
        s.FAZ_POSTURE_MIN_FOS,
        s.FAZ_POSTURE_LOG_WARN_HOURS,
        s.FAZ_POSTURE_LOG_FAIL_HOURS,
        s.FAZ_POSTURE_MAX_VERSION_SPREAD,
        s.FAZ_POSTURE_LICENSE_WARN_DAYS,
    ) == ("", 6, 24, 2, 30)
    assert (
        Settings(
            FORTIANALYZER_HOST="x.local", FAZ_POSTURE_MIN_FOS=" v7.6.0-build3401 "
        ).FAZ_POSTURE_MIN_FOS
        == "v7.6.0-build3401"
    )
    for bad in ({"FAZ_POSTURE_MIN_FOS": "latest"}, {"FAZ_POSTURE_MIN_FOS": "7"}):
        with pytest.raises(ValidationError, match="FAZ_POSTURE_MIN_FOS"):
            Settings(FORTIANALYZER_HOST="x.local", **bad)
    for bad in (
        {"FAZ_POSTURE_LOG_WARN_HOURS": 24},  # equal to fail
        {"FAZ_POSTURE_LOG_WARN_HOURS": 30},
        {"FAZ_POSTURE_LOG_FAIL_HOURS": 6},
    ):
        with pytest.raises(ValidationError, match="WARN_HOURS must be less"):
            Settings(FORTIANALYZER_HOST="x.local", **bad)
    for bad in (
        {"FAZ_POSTURE_LOG_WARN_HOURS": 0},
        {"FAZ_POSTURE_MAX_VERSION_SPREAD": 0},
        {"FAZ_POSTURE_LICENSE_WARN_DAYS": -1},
    ):
        with pytest.raises(ValidationError):
            Settings(FORTIANALYZER_HOST="x.local", **bad)


@pytest.mark.parametrize("device", [SILENT.lower(), "FGT60F0000000003"])
async def test_log_health_by_name_or_serial(faz, device) -> None:
    from fortianalyzer_mcp.skills.models import SCHEMA_VERSION

    out = await run_skill("log_health", {"adom": "acme", "device": device})
    assert out["status"] == "success" and out["schema_version"] == SCHEMA_VERSION
    result = out["result"]
    assert result["partial"] is False and not result["by_logtype"]["available"]
    assert result["receipts"] == [
        {
            "devname": SILENT,
            "devid": "FGT60F0000000003",
            "last_log_time": epoch("2024-02-29 19:30:00"),
        }
    ]
    assert [n for n, _ in faz.calls].count("get_logstats") == 1
    masked = OutputMasker(FPEEngine(KEY), mask_device_identity=True).mask_result(result)
    assert SILENT not in str(masked) and "FGT60F0000000003" not in str(masked)


async def test_log_health_gaps_and_zero(faz, monkeypatch) -> None:
    async def stats(adom, device=None):
        assert adom == "acme"
        return {
            "data": {
                "devs": [
                    {"devname": HEALTHY, "last_log_time": "2024-03-02 11:30:00"},
                    {"devname": SILENT, "last_log_time": "0"},
                    {"devid": "FGT60F0000000004", "last_log_time": False},
                    {"devname": DOWN},
                    {"devname": "bad", "last_log_time": "9" * 4500},
                    None,
                ]
            }
        }

    monkeypatch.setattr(faz, "get_logstats", stats)
    result = (await run_skill("log_health", {"adom": "acme"}))["result"]
    assert result["partial"] is True
    rows = result["receipts"]
    assert rows[0]["last_log_time"] == "2024-03-02 11:30:00"
    assert rows[1]["last_log_time"] == 0
    assert len(rows) == 5
    assert all(r["last_log_time"]["available"] is False for r in rows[2:])


async def test_log_health_no_match_and_failed_read_are_gaps(faz) -> None:
    params = {"adom": "acme", "device": "missing"}
    for failures in (set(), {"get_logstats"}):
        faz.fail = failures
        result = (await run_skill("log_health", params))["result"]
        assert result["partial"] and not result["receipts"]["available"]


@pytest.mark.parametrize("params", [{"device": " "}, {"adom": "../"}, {"adoms": ["acme"]}])
async def test_log_health_refuses_bad_scope_before_read(faz, params) -> None:
    assert (await run_skill("log_health", params))["status"] == "error"
    assert not faz.calls
