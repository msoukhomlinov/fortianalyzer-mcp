"""``auth_anomalies`` (#38): offline, over the estate kit's authentication scenario
(``auth_rows`` in ``tests/estate.py``, ADOM globex).

Field names and the ``action``/``status`` values in the fixtures, and ``srccountry`` on VPN events,
are NOT confirmed against a real appliance (``docs/probes/2026-12-vpn-event-fields-PLAN.md``).
The estate's documentation-space sources are non-public to the skill, so tests that need a public
source rewrite them with ``publicise``.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills import abuse_providers, auth_anomalies
from fortianalyzer_mcp.skills.abuse_providers import ExclusionHit
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.models import AbuseSignal, AuthAnomaliesParams
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import fortiview_tools, log_tools
from fortianalyzer_mcp.utils.config import Settings, get_settings
from tests import estate
from tests.estate import (
    AFTER_RANGE,
    BEFORE_RANGE,
    ROWS,
    EstateFaz,
    _auth,
    _fail,
    _login,
    _row,
    epoch,
)

__all__ = ["fortiview_tools", "log_tools"]

KEY = "2DE79D232DF5585D68CE47882AE256D6"
DEV = "FGT-GLX-01"
SPRAYER, HALF, EAP, SSLW, SSLT, FEW = (f"198.51.100.{n}" for n in (90, 91, 92, 93, 94, 95))
ADMIN_OUT, ADMIN_FAIL = "198.51.100.99", "198.51.100.98"
MGMT = ["192.0.2.0/24"]
PUBLIC = {f"198.51.100.{n}": f"45.33.32.{n}" for n in range(88, 125)}
USERS = ("victim1", "frank", "erin", "gina", "ivy", "hank", "u1", "sam", "tina", "uma", "root")
CURRENT: list[AuthFaz] = []


class AuthFaz(EstateFaz):
    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        super().__init__(rows)
        self.field_names = [*auth_anomalies.AUTH_FIELDS, "ui"]
        self.fail: set[str] = set()
        self.drop: set[str] = set()  # rows the fetch loses (the totals still count them)
        self.scramble_user: set[str] = set()  # rows whose time comes back unreadable
        self.fail_pages = False  # a row page (limit >= 100) fails; counts still work
        self.no_total = False  # a count_only search reports no total

    async def get_logfields(self, adom: str, logtype: str, devtype: str = "FortiGate") -> Any:
        self._log("get_logfields", logtype=logtype)
        if "get_logfields" in self.fail:
            raise RuntimeError("get_logfields refused")
        return {"data": [{"field": [{"name": n} for n in self.field_names], "private-field": []}]}

    async def logsearch_fetch(self, adom: str, tid: int, limit: int = 50, offset: int = 0) -> Any:
        if self.fail_pages and limit >= 100:
            raise RuntimeError("page refused")
        out = await super().logsearch_fetch(adom, tid, limit, offset)
        if (
            limit < 100
        ):  # a count_only search: the appliance's own total, rows the page loses included
            if self.no_total:
                out.pop("total-count", None)
            return out
        kept = [
            r for r in self._tasks[tid] if r.get("user") not in self.drop
        ]  # paging stays coherent
        page = [
            dict(r, itime="garbage") if r.get("user") in self.scramble_user else r
            for r in kept[offset : offset + limit]
        ]
        return {**out, "data": page, "return-lines": len(page), "total-count": len(kept)}


def install(monkeypatch: pytest.MonkeyPatch, fake: AuthFaz) -> AuthFaz:
    CURRENT[:] = [fake]
    for name, module in list(sys.modules.items()):
        if name.startswith("fortianalyzer_mcp") and hasattr(module, "get_faz_client"):
            monkeypatch.setattr(module, "get_faz_client", lambda: fake)
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_VPN_ADVPN_TUNNEL_PATTERNS", [])
    monkeypatch.setattr(s, "FAZ_VPN_DIALUP_TUNNEL_PATTERNS", ["dialup*"])
    monkeypatch.setattr(s, "FAZ_MAX_RESULT_BYTES", 0)
    monkeypatch.setattr(s, "FAZ_AUTH_MGMT_RANGES", [])
    return fake


@pytest.fixture
def faz(monkeypatch: pytest.MonkeyPatch) -> AuthFaz:
    return install(monkeypatch, AuthFaz())


def use(monkeypatch: pytest.MonkeyPatch, rows: list[dict[str, Any]]) -> AuthFaz:
    return install(monkeypatch, AuthFaz(rows))


async def run(**kw: Any) -> dict[str, Any]:
    params = {
        "adom": "globex", "window": AFTER_RANGE, "baseline": BEFORE_RANGE,
        "management_ranges": MGMT, **kw,
    }  # fmt: skip
    out = await run_skill("auth_anomalies", {k: v for k, v in params.items() if v is not None})
    assert out["status"] == "success", out
    return out["result"]


def chk(res: dict[str, Any], cid: str) -> dict[str, Any]:
    return next(c for c in res["checks"] if c["id"] == cid)


def rowf(c: dict[str, Any], **match: Any) -> dict[str, Any]:
    return next(r for r in c["evidence"] if all(r.get(k) == v for k, v in match.items()))


def statuses(res: dict[str, Any]) -> dict[str, str]:
    return {c["id"]: c["status"] for c in res["checks"]}


def publicise(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The estate's documentation-space sources as ordinary public addresses (test values only)."""
    return [
        {
            k: PUBLIC.get(v, v) if k in ("remip", "srcip") and r["logtype"] == "event" else v
            for k, v in r.items()
        }
        for r in rows
    ]


def beat() -> list[dict[str, Any]]:
    """Traffic every 30 minutes across both windows on FGT-GLX-01: full coverage."""
    return [
        _row(t, "globex", DEV, "traffic", srcip="192.0.2.10", action="accept")
        for t in range(epoch("2024-03-01 00:00:00"), epoch("2024-03-02 00:00:00"), 1800)
    ]


def admin_login(t: str, src: str, status: str = "success", user: str = "admin") -> dict[str, Any]:
    return _row(
        epoch(f"2024-03-01 {t}"), "globex", DEV, "event", subtype="system", action="login",
        status=status, user=user, srcip=src, ui=f"https({src})",
    )  # fmt: skip


def quiet() -> list[dict[str, Any]]:
    """A covered estate with nothing wrong: every check can honestly pass."""
    rows = beat()
    rows += [_login(f"0{i + 1}:00:00", "198.51.100.110", "nina", "Australia") for i in range(3)]
    rows += [
        _login("14:00:00", "198.51.100.110", "nina", "Australia"),
        _auth("15:00:00", "tunnel-down", xauthuser="nina", user="nina", remip="198.51.100.110"),
        _fail("16:00:00", "198.51.100.120", "nina", "xauth authentication failed"),
        admin_login("17:00:00", "192.0.2.50"),
    ]
    return rows


def xfail(i: int, src: str = "198.51.100.90", users: int = 6, minute: int = 13) -> dict[str, Any]:
    return _fail(f"{minute}:{i:02d}:00", src, f"u{i % users}", "xauth authentication failed")


# ----------------------------------------------------------------- IPsec and SSL-VPN by type


async def test_ipsec_ike_xauth_spray_and_eap_are_reported_as_ipsec_dialup(faz) -> None:
    res = await run()
    src = chk(res, "failed_login_sources")
    assert src["status"] == "warn" and src["exactness"] == "exact" and src["coverage"] == "covered"
    spray = rowf(src, srcip=SPRAYER)
    assert spray["vpn_type"] == "ipsec-dialup" and spray["label"] == "spray"
    assert (spray["failures"], spray["distinct_users"]) == (12, 6)
    assert spray["methods"] == {"xauth": 12}
    assert len(spray["users"]) == 5 and spray["users_listed_cap"] == 5
    eap = rowf(src, srcip=EAP)
    assert (eap["vpn_type"], eap["label"], eap["methods"]) == (
        "ipsec-dialup", "brute_force", {"eap": 12},
    )  # fmt: skip
    ike = rowf(src, srcip=HALF)  # IKE failures that never reached a user
    assert ike["vpn_type"] == "ipsec-dialup" and ike["label"] == "failures_without_user"
    assert ike["distinct_users"] == 0 and ike["failures"] == 25 and ike["methods"] == {"ike": 25}
    assert rowf(chk(res, "user_failures"), user="erin")["methods"] == {"eap": 12}


async def test_ssl_vpn_web_and_tunnel_are_separate_types_never_one_vpn_bucket(faz) -> None:
    res = await run()
    src = chk(res, "failed_login_sources")
    web, tun = rowf(src, srcip=SSLW), rowf(src, srcip=SSLT)
    assert (web["vpn_type"], web["label"], web["methods"]) == (
        "ssl-web",
        "brute_force",
        {"password": 11},
    )
    assert (tun["vpn_type"], tun["label"]) == ("ssl-tunnel", "below_threshold")
    assert set(res["by_vpn_type"]) == {"ipsec-dialup", "ssl-web", "ssl-tunnel", "admin"}
    assert res["by_vpn_type"]["ssl-web"]["failed_logins"] == 11
    assert res["by_vpn_type"]["ssl-tunnel"]["failed_logins"] == 3
    assert res["by_vpn_type"]["ssl-tunnel"]["flagged_sources"] == 0
    every = [r for c in res["checks"] for r in c["evidence"]]
    assert every and {r["vpn_type"] for r in every} <= {
        "ipsec-dialup",
        "ssl-web",
        "ssl-tunnel",
        "admin",
    }


async def test_an_ssl_event_naming_neither_type_is_ssl_unspecified(monkeypatch) -> None:
    rows = beat() + [
        _auth(f"13:{i:02d}:00", "ssl-login-fail", tunneltype=None, vpntunnel=None, user="sam", remip="198.51.100.93")
        for i in range(10)
    ]  # fmt: skip
    use(monkeypatch, rows)
    assert (
        rowf(chk(await run(), "failed_login_sources"), srcip=SSLW)["vpn_type"] == "ssl-unspecified"
    )


async def test_vpn_type_filter_keeps_one_type_and_skips_checks_that_do_not_apply(faz) -> None:
    res = await run(vpn_type="ssl-web")
    assert {r["vpn_type"] for c in res["checks"] for r in c["evidence"]} == {"ssl-web"}
    assert res["scope"]["vpn_type_filter"] == "ssl-web"
    st = statuses(res)
    assert st["admin_non_management"] == "skipped" and st["half_open_ike"] == "skipped"
    assert "does not apply" in chk(res, "admin_non_management")["reason"]
    admin = await run(vpn_type="admin")
    assert {r["vpn_type"] for c in admin["checks"] for r in c["evidence"]} == {"admin"}
    assert statuses(admin)["new_country"] == "skipped"
    assert all(r["name"] != "vpn_events" for r in admin["reads"])  # no VPN read for admin


async def test_site_to_site_events_are_not_analysed_here(monkeypatch) -> None:
    rows = beat() + [
        _fail(f"13:{i:02d}:00", "198.51.100.130", None, "negotiate failed", vpntunnel="to-branch9")
        for i in range(15)
    ]  # no user, a named tunnel, no dial-up pattern: inferred site-to-site
    use(monkeypatch, rows)
    res = await run()
    assert chk(res, "failed_login_sources")["evidence_total"] == 0
    assert res["scope"]["excluded_events"] == {"ipsec": 15}


# ----------------------------------------------------------------- spray then success


async def test_spray_then_success_is_one_finding_with_evidence(faz) -> None:
    res = await run()
    c = chk(res, "spray_then_success")
    assert c["status"] == "fail" and c["evidence_total"] == 1 and len(c["evidence"]) == 1
    f = c["evidence"][0]
    assert (f["vpn_type"], f["srcip"], f["label"]) == (
        "ipsec-dialup",
        SPRAYER,
        "spray_then_success",
    )
    assert (f["failures_before_success"], f["distinct_users_failed"]) == (12, 6)
    assert f["success"] == {
        "user": "victim1", "time": "2024-03-01 13:20:00Z", "devname": DEV, "tunnel": "dialup-ra",
    }  # fmt: skip
    assert (f["first_failure"], f["last_failure"]) == (
        "2024-03-01 13:00:00Z",
        "2024-03-01 13:11:00Z",
    )
    assert f["success_user_was_targeted"] is False and f["lookback_minutes"] == 60
    assert c["threshold"]["FAZ_AUTH_MIN_FAILURES"] == 10 and c["window"] == AFTER_RANGE


async def test_two_successes_after_one_spray_are_still_one_finding(monkeypatch) -> None:
    rows = beat() + [xfail(i) for i in range(12)]
    rows += [
        _login("13:20:00", "198.51.100.90", "v1", "Australia"),
        _login("13:30:00", "198.51.100.90", "v2", "Australia"),
    ]
    use(monkeypatch, rows)
    c = chk(await run(), "spray_then_success")
    assert c["evidence_total"] == 1
    assert (
        c["evidence"][0]["successes_after_failures"] == 2
        and c["evidence"][0]["success"]["user"] == "v1"
    )


async def test_the_join_orders_by_time_not_by_response_order(monkeypatch) -> None:
    ok = _login("13:20:00", "198.51.100.90", "v1", "Australia")
    fails = [xfail(i, users=10) for i in range(10)]
    late = _fail(
        "13:40:00", "198.51.100.90", "u0", "xauth authentication failed"
    )  # after the success
    use(monkeypatch, [ok, late, *reversed(fails), *beat()])
    f = chk(await run(), "spray_then_success")["evidence"][0]
    assert f["failures_before_success"] == 10 and f["total_failures_from_source"] == 11


async def test_a_failure_at_the_success_instant_is_counted_and_flagged(monkeypatch) -> None:
    fails = [xfail(i, users=10) for i in range(9)]
    tie = _fail("13:20:00", "198.51.100.90", "u9", "xauth authentication failed")
    ok = _login("13:20:00", "198.51.100.90", "v1", "Australia")
    use(monkeypatch, [*fails, ok, tie, *beat()])
    f = chk(await run(), "spray_then_success")["evidence"][0]
    assert f["failures_before_success"] == 10 and f["tied_failures"] == 1
    assert f["order_ambiguous"] is True
    use(monkeypatch, [*fails, ok, *beat()])  # 9 failures only: below the threshold, no finding
    assert chk(await run(), "spray_then_success")["evidence_total"] == 0


async def test_failures_older_than_the_lookback_do_not_count(monkeypatch) -> None:
    fails = [
        _fail(f"12:{i:02d}:00", "198.51.100.90", f"u{i}", "xauth authentication failed")
        for i in range(12)
    ]
    ok = _login("14:30:00", "198.51.100.90", "v1", "Australia")  # 2.5 h later: outside 60 minutes
    use(monkeypatch, [*fails, ok, *beat()])
    assert chk(await run(), "spray_then_success")["evidence_total"] == 0
    monkeypatch.setattr(get_settings(), "FAZ_AUTH_SUCCESS_WINDOW_MINUTES", 240)
    assert chk(await run(), "spray_then_success")["evidence_total"] == 1


async def test_a_success_without_a_source_cannot_be_joined_so_no_pass(monkeypatch) -> None:
    rows = quiet() + [
        _auth("18:00:00", "tunnel-up", xauthuser="nina", user="nina", srccountry="Australia")
    ]
    use(monkeypatch, rows)
    c = chk(await run(), "spray_then_success")
    assert c["status"] == "unknown" and "carry no source address" in c["reason"]


# ----------------------------------------------------------------- small samples and thresholds


async def test_counts_below_the_threshold_are_never_called_a_spray(faz, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_AUTH_MIN_FAILURES", 12)
    res = await run()
    assert rowf(chk(res, "failed_login_sources"), srcip=SPRAYER)["label"] == "spray"  # 12 >= 12
    assert chk(res, "spray_then_success")["evidence_total"] == 1
    monkeypatch.setattr(s, "FAZ_AUTH_MIN_FAILURES", 13)
    res = await run()
    row = rowf(chk(res, "failed_login_sources"), srcip=SPRAYER)
    assert row["label"] == "below_threshold" and row["failures"] == 12
    assert chk(res, "spray_then_success")["evidence_total"] == 0
    assert res["thresholds"]["FAZ_AUTH_MIN_FAILURES"] == 13
    assert chk(res, "spray_then_success")["threshold"]["FAZ_AUTH_MIN_FAILURES"] == 13
    assert not any(r["label"] == "brute_force" for r in chk(res, "user_failures")["evidence"])


async def test_spray_needs_enough_distinct_users_else_brute_force(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_AUTH_SPRAY_MIN_USERS", 6)
    row = rowf(chk(await run(), "failed_login_sources"), srcip=SPRAYER)
    assert row["distinct_users"] == 6 and row["label"] == "spray"  # 6 >= 6
    monkeypatch.setattr(get_settings(), "FAZ_AUTH_SPRAY_MIN_USERS", 7)
    row = rowf(chk(await run(), "failed_login_sources"), srcip=SPRAYER)
    assert row["distinct_users"] == 6 and row["label"] == "brute_force"


async def test_half_open_threshold_boundary(faz, monkeypatch) -> None:
    assert chk(await run(), "half_open_ike")["evidence"][0]["label"] == "half_open"
    monkeypatch.setattr(get_settings(), "FAZ_AUTH_HALF_OPEN_MIN", 26)
    c = chk(await run(), "half_open_ike")
    assert c["evidence"][0]["label"] == "below_threshold" and c["status"] == "pass"
    assert c["threshold"] == {"FAZ_AUTH_HALF_OPEN_MIN": 26}


# ----------------------------------------------------------------- new country and baseline


async def test_new_country_uses_the_baseline_and_hank_is_not_new(faz) -> None:
    res = await run()
    c = chk(res, "new_country")
    frank = rowf(c, user="frank")
    assert frank["label"] == "new_country" and frank["new_countries"] == ["Brazil"]
    assert frank["baseline_countries"] == ["Australia"] and frank["baseline_logins"] == 3
    assert frank["failures_from_same_source"] is False and frank["vpn_type"] == "ipsec-dialup"
    assert not any(r["user"] == "hank" for r in c["evidence"])  # same country as his history
    assert res["baseline"] == {
        "start": "2024-03-01 00:00:00", "end": "2024-03-01 12:00:00", "elapsed_hours": 12.0,
        "source": "explicit",
    }  # fmt: skip
    assert c["window"].endswith(BEFORE_RANGE)


async def test_a_user_with_no_history_is_insufficient_baseline_never_an_anomaly(faz) -> None:
    c = chk(await run(), "new_country")
    gina = rowf(c, user="gina")
    assert gina["label"] == "insufficient_baseline" and gina["baseline_logins"] == 0
    assert "0 baseline login(s)" in gina["reason"] and "3 needed" in gina["reason"]
    assert not any(r["label"] == "new_country" for r in c["evidence"] if r["user"] == "gina")


async def test_baseline_min_logins_is_the_gate_for_history(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_AUTH_BASELINE_MIN_LOGINS", 4)  # frank has 3
    assert rowf(chk(await run(), "new_country"), user="frank")["label"] == "insufficient_baseline"
    monkeypatch.setattr(get_settings(), "FAZ_AUTH_BASELINE_MIN_LOGINS", 3)
    assert rowf(chk(await run(), "new_country"), user="frank")["label"] == "new_country"


async def test_new_country_alone_is_info_and_with_failures_from_the_same_source_is_warn(
    faz, monkeypatch
) -> None:
    res = await run()
    assert chk(res, "new_country")["status"] == "warn"  # victim1: the spray source logged in
    assert rowf(chk(res, "new_country"), user="victim1")["failures_from_same_source"] is True
    rows = [r for r in faz.rows if r.get("user") not in ("victim1", "gina", "ivy")]
    use(monkeypatch, rows)  # frank alone is new; nobody else is unassessable
    res = await run()
    c = chk(res, "new_country")
    assert c["status"] == "info" and "advisory" in c["reason"] and c["unassessed_events"] == 0
    assert res["counts"]["info"] == 1


async def test_no_country_field_means_unknown_with_the_reason(monkeypatch) -> None:
    use(monkeypatch, [{k: v for k, v in r.items() if k != "srccountry"} for r in ROWS])
    c = chk(await run(), "new_country")
    assert c["status"] == "unknown" and c["evidence"] == []
    assert "no srccountry" in c["reason"] and "no offline country source" in c["reason"]


async def test_an_incomplete_baseline_makes_no_new_country_claim(faz) -> None:
    faz.drop = {"frank"}  # baseline rows lost; the exact total still counts them
    c = chk(await run(), "new_country")
    assert c["status"] == "unknown" and c["evidence"] == []
    assert "baseline read is not complete" in c["reason"] and "rows may be missing" in c["reason"]


async def test_a_baseline_with_a_logging_gap_is_insufficient_not_a_false_anomaly(
    monkeypatch,
) -> None:
    gap = (epoch("2024-03-01 04:00:00"), epoch("2024-03-01 10:00:00"))
    rows = [r for r in beat() if not gap[0] <= r["itime"] < gap[1]]
    rows += [_login(f"0{i + 1}:00:00", "198.51.100.110", "zed", "Australia") for i in range(3)]
    rows += [_login("15:00:00", "198.51.100.140", "zed", "Brazil")]
    use(monkeypatch, rows)
    row = rowf(chk(await run(), "new_country"), user="zed")
    assert (
        row["label"] == "insufficient_baseline" and "baseline logging not covered" in row["reason"]
    )


async def test_the_default_baseline_is_the_configured_hours_before_the_window(faz) -> None:
    res = await run(baseline=None)
    assert (
        res["baseline"]["source"] == "default" and res["baseline"]["end"] == "2024-03-01 12:00:00"
    )
    assert res["baseline"]["elapsed_hours"] == 720.0
    assert res["thresholds"]["FAZ_AUTH_BASELINE_HOURS"] == 720


async def test_a_baseline_overlapping_the_window_is_refused(faz) -> None:
    out = await run_skill(
        "auth_anomalies",
        {"adom": "globex", "window": AFTER_RANGE, "baseline": "2024-03-01 06:00:00|2024-03-01 18:00:00"},
    )  # fmt: skip
    assert out["status"] == "error"
    assert "baseline must end at or before the window start" in out["message"]


# ----------------------------------------------------------------- concurrent sessions


async def test_concurrent_dialup_sessions_from_two_sources(faz) -> None:
    c = chk(await run(), "concurrent_sessions")
    assert c["status"] == "warn" and c["evidence_total"] == 1
    row = c["evidence"][0]
    assert row["user"] == "ivy" and row["vpn_type"] == "ipsec-dialup"
    assert [s["srcip"] for s in row["sources"]] == ["198.51.100.101", "198.51.100.102"]
    assert row["first_overlap"] == "2024-03-01 18:10:00Z"


async def test_down_closes_only_the_matching_device(monkeypatch) -> None:
    first = _login("18:00:00", "198.51.100.101", "ivy", "Australia")
    use(
        monkeypatch,
        quiet()
        + [
            {**first, "devname": "A"},
            {**first, "devname": "B"},
            {
                **_auth("18:05:00", "tunnel-down", xauthuser="ivy", remip="198.51.100.101"),
                "devname": "B",
            },
            {**_login("18:10:00", "198.51.100.102", "ivy", "Australia"), "devname": "C"},
        ],
    )
    row = chk(await run(), "concurrent_sessions")["evidence"][0]
    assert row["devices"] == [{"devname": "A"}, {"devname": "C"}]


async def test_missing_tunnel_on_disconnect_is_inconclusive(monkeypatch) -> None:
    use(
        monkeypatch,
        quiet()
        + [
            _login("18:00:00", "198.51.100.101", "ivy", "Australia"),
            _auth(
                "18:05:00",
                "tunnel-down",
                xauthuser="ivy",
                user="ivy",
                remip="198.51.100.101",
                vpntunnel="",
            ),
            _login("18:10:00", "198.51.100.102", "ivy", "Australia"),
        ],
    )
    assert chk(await run(), "concurrent_sessions")["status"] == "unknown"


async def test_sessions_that_do_not_overlap_are_not_concurrent(monkeypatch) -> None:
    rows = quiet() + [
        _login("18:00:00", "198.51.100.101", "ivy", "Australia"),
        _auth("18:05:00", "tunnel-down", xauthuser="ivy", user="ivy", remip="198.51.100.101"),
        _login("18:10:00", "198.51.100.102", "ivy", "Australia"),
        _auth("18:20:00", "tunnel-down", xauthuser="ivy", user="ivy", remip="198.51.100.102"),
    ]
    use(monkeypatch, rows)
    c = chk(await run(), "concurrent_sessions")
    assert c["status"] == "pass" and c["evidence"] == []


async def test_a_down_at_the_instant_of_the_next_up_does_not_invent_concurrency(
    monkeypatch,
) -> None:
    rows = quiet() + [
        _login("18:00:00", "198.51.100.101", "ivy", "Australia"),
        _login("18:10:00", "198.51.100.102", "ivy", "Australia"),
        _auth("18:10:00", "tunnel-down", xauthuser="ivy", user="ivy", remip="198.51.100.101"),
        _auth("19:00:00", "tunnel-down", xauthuser="ivy", user="ivy", remip="198.51.100.102"),
    ]
    use(monkeypatch, rows)
    assert chk(await run(), "concurrent_sessions")["evidence_total"] == 0


async def test_without_tunnel_down_events_the_session_end_is_unknown(monkeypatch) -> None:
    use(monkeypatch, [r for r in ROWS if r.get("action") != "tunnel-down"])
    c = chk(await run(), "concurrent_sessions")
    assert c["status"] == "unknown" and c["evidence"] == []
    assert "session end is not observable" in c["reason"]


# ----------------------------------------------------------------- admin logins


async def test_admin_logins_from_outside_the_management_range(faz) -> None:
    res = await run()
    c = chk(res, "admin_non_management")
    assert c["status"] == "fail" and c["threshold"] == {"management_ranges": 1}
    ok = rowf(c, outcome="success")
    assert ok["vpn_type"] == "admin" and ok["srcip"] == ADMIN_OUT and ok["logins"] == 1
    assert rowf(c, outcome="failure")["srcip"] == ADMIN_FAIL
    assert not any(r["srcip"] == "192.0.2.50" for r in c["evidence"])  # the management host is fine
    sources = chk(res, "failed_login_sources")["evidence"]
    assert any(r["vpn_type"] == "admin" and r["srcip"] == ADMIN_FAIL for r in sources)


async def test_admin_failures_only_outside_the_range_are_warn(faz, monkeypatch) -> None:
    use(monkeypatch, [r for r in faz.rows if r.get("srcip") != ADMIN_OUT])
    assert chk(await run(), "admin_non_management")["status"] == "warn"


async def test_no_management_range_skips_the_admin_check_not_pass(faz) -> None:
    res = await run(management_ranges=[])
    c = chk(res, "admin_non_management")
    assert c["status"] == "skipped" and c["exactness"] == "unavailable"
    assert c["coverage"] == "not_applicable" and "FAZ_AUTH_MGMT_RANGES" in c["reason"]
    assert res["counts"]["skipped"] == 1 and res["checks_measured"] == 6
    assert any("skipped, not assessed: admin_non_management" in x for x in res["summary"])


async def test_the_setting_supplies_the_management_ranges(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_AUTH_MGMT_RANGES", ["198.51.100.0/24", "192.0.2.0/24"])
    c = chk(await run(management_ranges=[]), "admin_non_management")
    assert c["status"] == "pass" and c["threshold"] == {"management_ranges": 2}


async def test_the_admin_source_falls_back_to_ui_and_an_unplaceable_one_is_never_pass(
    monkeypatch,
) -> None:
    row = admin_login("17:00:00", "192.0.2.50")
    row.pop("srcip")  # only ui, https(192.0.2.50)
    odd = admin_login("17:10:00", "192.0.2.51")
    odd.pop("srcip")
    odd["ui"] = "console"
    use(monkeypatch, beat() + [row])
    assert chk(await run(), "admin_non_management")["status"] == "pass"
    use(monkeypatch, beat() + [row, odd])
    c = chk(await run(), "admin_non_management")
    assert c["status"] == "unknown"
    assert "1 of 2 admin login(s) carry no readable source address" in c["reason"]


# ----------------------------------------------------------------- feeds abuse_candidates (#29)


async def test_the_feed_uses_the_abuse_signal_format_and_non_public_is_never_eligible(faz) -> None:
    feed = (await run())["abuse_feed"]
    assert feed["sources_total"] == 7 and feed["eligible_total"] == 0
    for f in feed["sources"]:
        assert f["eligible"] is False and f["ineligible_reason"] == "non_public"
        assert f["classification"] == "non_public" and f["non_public_reason"] == "documentation"
        sig = AbuseSignal(**f["signal"])  # the very model abuse_candidates scores with
        assert (sig.id, sig.kind, sig.weight, sig.points, sig.fired) == (
            "auth_failures",
            "auth",
            0,
            0.0,
            False,
        )
        assert sig.exactness == "exact" and sig.coverage == "covered" and sig.window == AFTER_RANGE


@pytest.mark.parametrize(
    "ip",
    ["10.1.2.3", "100.64.1.2", "172.16.4.4", "192.168.1.9", "127.0.0.1", "169.254.1.1", "fd00::5"],
)
async def test_private_cgnat_and_other_non_public_sources_never_become_candidates(
    ip, monkeypatch
) -> None:
    rows = beat() + [
        _fail(f"13:{i:02d}:00", ip, f"u{i % 6}", "xauth authentication failed") for i in range(30)
    ]
    use(monkeypatch, rows)
    f = next(x for x in (await run())["abuse_feed"]["sources"] if x["srcip"] == ip)
    assert (
        f["eligible"] is False
        and f["ineligible_reason"] == "non_public"
        and f["classification"] == "non_public"
    )


async def test_public_failed_login_sources_are_eligible_once_over_the_threshold(
    monkeypatch,
) -> None:
    use(monkeypatch, publicise(ROWS))
    feed = (await run())["abuse_feed"]
    by = {f["srcip"]: f for f in feed["sources"]}
    spray = by[PUBLIC[SPRAYER]]
    assert spray["eligible"] is True and spray["classification"] == "public"
    assert spray["signal"]["fired"] is True and spray["signal"]["value"]["failures"] == 12
    assert spray["signal"]["value"]["labels"] == {"ipsec-dialup": "spray"}
    assert (
        by[PUBLIC[FEW]]["eligible"] is False
        and by[PUBLIC[FEW]]["ineligible_reason"] == "below_threshold"
    )
    assert by[PUBLIC[ADMIN_FAIL]]["ineligible_reason"] == "below_threshold"  # 4 admin failures
    assert feed["eligible_total"] == 4  # spray, failures without user, eap, ssl-web
    order = [f["eligible"] for f in feed["sources"]]
    assert order == sorted(order, reverse=True)
    assert "sources" in feed["handoff"] and "abuse_candidates" in feed["handoff"]


async def test_exclusions_apply_to_the_feed(monkeypatch) -> None:
    use(monkeypatch, publicise(ROWS))
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_ABUSE_ALLOWLIST", [PUBLIC[SPRAYER]])
    monkeypatch.setattr(s, "FAZ_ABUSE_CDN_RANGES", [f"{PUBLIC[EAP]}/32"])
    by = {f["srcip"]: f for f in (await run())["abuse_feed"]["sources"]}
    assert (
        by[PUBLIC[SPRAYER]]["eligible"] is False
        and by[PUBLIC[SPRAYER]]["ineligible_reason"] == "allowlist"
    )
    assert by[PUBLIC[EAP]]["ineligible_reason"] == "cdn"


async def test_the_feed_hands_over_to_abuse_candidates_through_sources(monkeypatch) -> None:
    p1, p2 = PUBLIC[SPRAYER], "45.33.32.200"

    def deny(ip: str, n: int) -> list[dict[str, Any]]:
        return [
            _row(epoch("2024-03-01 13:00:00") + i, "globex", DEV, "traffic", srcip=ip,
                 dstip="192.0.2.80", action="deny", dstport=22)
            for i in range(n)
        ]  # fmt: skip

    use(monkeypatch, publicise(ROWS) + deny(p1, 60) + deny(p2, 120))
    base = {"adom": "globex", "window": AFTER_RANGE, "top_n": 1}
    plain = await run_skill("abuse_candidates", base)
    assert plain["status"] == "success" and [c["srcip"] for c in plain["result"]["candidates"]] == [
        p2
    ]
    assert p1 in [f["srcip"] for f in (await run())["abuse_feed"]["sources"] if f["eligible"]]
    seeded = await run_skill("abuse_candidates", {**base, "sources": [p1]})
    assert seeded["status"] == "success", seeded
    res = seeded["result"]
    assert [c["srcip"] for c in res["candidates"]] == [p1] and res["discovery"][
        "seeded_sources"
    ] == 1
    bad = await run_skill("abuse_candidates", {**base, "sources": ["not-an-ip"]})
    assert bad["status"] == "error" and "sources[0] is not an IP address" in bad["message"]
    private = await run_skill("abuse_candidates", {**base, "sources": ["10.1.2.3"]})
    assert "10.1.2.3" in [
        e["srcip"] for e in private["result"]["excluded"]
    ]  # a private seed is excluded
    assert "10.1.2.3" not in [c["srcip"] for c in private["result"]["candidates"]]


# ----------------------------------------------------------------- masking and providers


async def test_masked_output_hides_users_and_sources_and_tokens_round_trip(monkeypatch) -> None:
    use(monkeypatch, publicise(ROWS))
    res = await run()
    engine = FPEEngine(KEY)
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(res)
    flat = json.dumps(masked)
    for plain in USERS:
        assert f'"{plain}"' not in flat, plain
    for plain in (*PUBLIC.values(), DEV):
        assert plain not in flat, plain
    assert masked["by_vpn_type"] == res["by_vpn_type"] and masked["thresholds"] == res["thresholds"]
    assert chk(masked, "spray_then_success")["evidence"][0]["failures_before_success"] == 12
    token = next(f["srcip"] for f in masked["abuse_feed"]["sources"] if f["eligible"])
    plain = next(f["srcip"] for f in res["abuse_feed"]["sources"] if f["eligible"])
    assert token != plain
    assert ArgUnmasker(engine).unmask_args({"sources": [token]})["sources"] == [plain]


async def test_the_summary_and_warnings_name_no_user_address_or_device(faz) -> None:
    res = await run()
    text = "\n".join(res["summary"] + res["warnings"] + list(res["definitions"].values()))
    for plain in USERS:
        assert not re.search(rf"\b{plain}\b", text), plain
    for plain in ("198.51.100", DEV):
        assert plain not in text, plain


async def test_no_username_reaches_any_provider_and_only_addresses_do(monkeypatch) -> None:
    faz = use(monkeypatch, publicise(ROWS))
    seen: list[tuple[str, Any]] = []

    class Spy:
        name = "spy"

        def classify(self, ip: str) -> None:
            seen.append(("classify", ip))

        async def lookup(self, ips: list[str]) -> dict[str, Any]:
            seen.append(("lookup", ips))
            return {}

    monkeypatch.setitem(abuse_providers._EXCLUSIONS, "spy", Spy())
    monkeypatch.setitem(abuse_providers._REPUTATION, "spy", Spy())
    await run()
    assert seen and all(k == "classify" for k, _ in seen)  # reputation is never asked
    got = {v for _, v in seen}
    assert all(ipaddress.ip_address(v) for v in got) and got <= set(PUBLIC.values())
    blob = json.dumps(seen)
    for user in (*USERS, "admin"):
        assert user not in blob
    # the log searches carry only fixed field values: never a user or a source
    sent = " ".join(str(k.get("filter")) for n, k in faz.calls if n == "logsearch_start")
    assert "subtype==vpn" in sent
    for plain in (*USERS, "45.33.32", "198.51.100"):
        assert plain not in sent


async def test_a_provider_exclusion_hit_makes_a_source_ineligible_and_a_failing_one_is_reported(
    monkeypatch,
) -> None:
    use(monkeypatch, publicise(ROWS))

    class Cdn:
        name = "cdn"

        def classify(self, ip: str) -> ExclusionHit | None:
            return ExclusionHit("cdn", "edge list") if ip == PUBLIC[SPRAYER] else None

    class Broken:
        name = "broken"

        def classify(self, ip: str) -> None:
            raise RuntimeError("boom")

    monkeypatch.setitem(abuse_providers._EXCLUSIONS, "cdn", Cdn())
    by = {f["srcip"]: f for f in (await run())["abuse_feed"]["sources"]}
    assert by[PUBLIC[SPRAYER]]["ineligible_reason"] == "cdn"
    monkeypatch.setitem(abuse_providers._EXCLUSIONS, "broken", Broken())
    assert any("exclusion provider(s) failed" in w for w in (await run())["warnings"])


# ----------------------------------------------------------------- coverage


def gap_rows(n: int, users: int) -> list[dict[str, Any]]:
    """Failures on FGT-ACME-02, whose traffic logs have a gap 14:00-18:00 (inside the window)."""
    return [
        _row(
            epoch("2024-03-01 15:00:00") + i, "acme", "FGT-ACME-02", "event", subtype="vpn",
            action="negotiate", status="failed", tunneltype="ipsec", vpntunnel="dialup-ra",
            xauthuser=f"u{i % users}", user=f"u{i % users}", remip="198.51.100.150",
            reason="xauth authentication failed",
        )
        for i in range(n)
    ]  # fmt: skip


async def test_a_device_with_a_logging_gap_is_coverage_limited_and_never_clean(monkeypatch) -> None:
    kw = {"adom": "acme", "device": "FGT-ACME-02", "coverage_bucket_hours": 1}
    use(monkeypatch, [*ROWS, *gap_rows(3, 1)])
    res = await run(**kw)
    c = chk(res, "failed_login_sources")
    assert c["status"] == "unknown" and c["coverage"] == "coverage_limited"
    assert c["exactness"] == "lower_bound"
    assert "coverage_limited" in c["reason"] and "log gap of 4 h" in c["reason"]
    assert res["partial"] is True and "pass" not in statuses(res).values()
    use(monkeypatch, [*ROWS, *gap_rows(12, 6)])
    c = chk(
        await run(**kw), "failed_login_sources"
    )  # a hit stands on a lower bound, labelled as one
    assert (
        c["status"] == "warn" and c["exactness"] == "lower_bound" and "lower bound" in c["reason"]
    )
    assert rowf(c, srcip="198.51.100.150")["label"] == "spray"


async def test_a_read_with_no_events_cannot_show_logging_so_it_is_unknown_not_pass(
    monkeypatch,
) -> None:
    use(monkeypatch, beat())
    res = await run()
    assert all(s in ("unknown", "skipped") for s in statuses(res).values()), statuses(res)
    assert res["overall"] == "unknown"
    assert "no events read, logging cannot be shown" in chk(res, "failed_login_sources")["reason"]


async def test_a_covered_quiet_estate_can_pass_and_is_not_partial(monkeypatch) -> None:
    use(monkeypatch, quiet())
    res = await run()
    assert set(statuses(res).values()) == {"pass"}, statuses(res)
    assert res["overall"] == "pass" and res["overall_known"] == "pass" and res["partial"] is False
    assert all(c["exactness"] == "exact" and c["coverage"] == "covered" for c in res["checks"])
    assert res["checks_measured"] == 7 and all(r["complete"] for r in res["reads"])
    assert res["abuse_feed"]["sources_total"] == 1 and res["abuse_feed"]["eligible_total"] == 0


# ----------------------------------------------------------------- completeness invariant

BROKEN = [
    ("cap", "row cap 3 reached", {"cap": 3}),
    ("mismatch", "rows may be missing", {"drop": {"nina"}}),
    ("unordered", "no readable time", {"scramble_user": {"nina"}}),
    ("page_error", "read stopped", {"fail_pages": True}),
    ("no_total", "exact total unavailable", {"no_total": True}),
]
VPN_CHECKS = [
    "failed_login_sources",
    "spray_then_success",
    "user_failures",
    "half_open_ike",
    "new_country",
]


@pytest.mark.parametrize(("name", "message", "how"), BROKEN, ids=[b[0] for b in BROKEN])
async def test_every_incompleteness_source_degrades_and_is_never_clean(
    name, message, how, monkeypatch
) -> None:
    faz = use(monkeypatch, quiet())
    for k, v in how.items():
        if k == "cap":
            monkeypatch.setattr(get_settings(), "FAZ_AUTH_MAX_EVENT_ROWS", v)
        else:
            setattr(faz, k, v)
    res = await run()
    assert res["partial"] is True and res["overall"] != "pass", statuses(res)
    broken = [r for r in res["reads"] if not r["complete"]]
    assert broken and any(message in m for r in broken for m in r["incomplete"]), res["reads"]
    assert any(message in w for w in res["warnings"])
    for c in res["checks"]:  # a pass is only ever exact and covered
        if c["status"] == "pass":
            assert c["exactness"] == "exact" and c["coverage"] == "covered"
    vpn = next(r for r in res["reads"] if r["name"] == "vpn_events")
    if not vpn["complete"]:
        st = statuses(res)
        assert [c for c in VPN_CHECKS if st[c] == "pass"] == []


async def test_the_broken_vpn_read_alone_does_not_taint_the_admin_check(monkeypatch) -> None:
    faz = use(monkeypatch, quiet())
    faz.drop = {"nina"}  # the VPN rows (user nina) are lost; the admin row is user admin
    st = statuses(await run())
    assert st["admin_non_management"] == "pass" and st["failed_login_sources"] != "pass"


async def test_a_count_row_mismatch_still_reports_a_hit_but_as_a_lower_bound(faz) -> None:
    faz.drop = {"erin"}
    res = await run()
    c = chk(res, "spray_then_success")
    assert (
        c["status"] == "fail" and c["exactness"] == "lower_bound" and "lower bound" in c["reason"]
    )
    assert any("rows may be missing" in w for w in res["warnings"]) and res["partial"] is True


# ----------------------------------------------------------------- budget and result cap


async def test_the_query_budget_is_enforced_reported_and_partial_when_short(faz) -> None:
    res = await run(query_budget=12)
    assert res["queries_max"] == 12 and 0 < res["queries_used"] <= 12
    assert res["partial"] is True and "pass" not in statuses(res).values()
    assert any("budget_exhausted" in m for r in res["reads"] for m in r["incomplete"])
    full = await run()
    assert full["queries_max"] == 60 and 0 < full["queries_used"] <= 60


async def test_the_result_cap_trims_rows_and_everything_derived_follows(faz, monkeypatch) -> None:
    whole = await run(top_n=50)
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 9500)
    res = await run(top_n=50)
    assert len(json.dumps(res, separators=(",", ":"))) <= 9500 and res["partial"] is True
    assert any("dropped to fit FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])
    trimmed = 0
    for c in res["checks"]:
        assert (
            c["evidence_total"]
            == next(w for w in whole["checks"] if w["id"] == c["id"])["evidence_total"]
        )
        assert c["evidence_trimmed"] == c["evidence_total"] - len(c["evidence"])
        trimmed += c["evidence_trimmed"]
    feed = res["abuse_feed"]
    assert feed["sources_listed"] == len(feed["sources"]) and feed["sources_total"] == 7
    assert trimmed + (feed["sources_total"] - feed["sources_listed"]) > 0
    assert (
        statuses(res) == statuses(whole) and res["overall"] == whole["overall"]
    )  # status ignores the cut
    assert (
        res["by_vpn_type"] == whole["by_vpn_type"]
    )  # totals of the full read, not of the listed rows
    assert res["counts"] == {s: sum(c["status"] == s for c in res["checks"]) for s in res["counts"]}
    assert feed["eligible_listed"] == sum(f["eligible"] for f in feed["sources"])


async def test_top_n_limits_listed_rows_not_totals(faz) -> None:
    res = await run(top_n=1)
    c = chk(res, "failed_login_sources")
    assert len(c["evidence"]) == 1 and c["evidence_total"] == 7 and c["evidence_trimmed"] == 6
    assert not any("FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])  # top_n is a choice
    assert res["by_vpn_type"]["ipsec-dialup"]["failed_sources"] == 4


# ----------------------------------------------------------------- window, params, settings, registration


async def test_last_hours_and_the_default_window_use_the_setting(faz, monkeypatch) -> None:
    monkeypatch.setattr(auth_anomalies, "_utcnow", lambda: datetime(2024, 3, 2, 0, 0, tzinfo=UTC))
    out = await run_skill("auth_anomalies", {"adom": "globex", "management_ranges": MGMT})
    w = out["result"]["window"]
    assert (w["start"], w["elapsed_hours"]) == ("2024-03-01 00:00:00", 24.0)
    out = await run_skill(
        "auth_anomalies", {"adom": "globex", "last_hours": 12, "baseline": BEFORE_RANGE}
    )
    assert out["result"]["window"]["start"] == "2024-03-01 12:00:00"


async def test_bad_params_are_refused_with_a_message(faz) -> None:
    out = await run_skill(
        "auth_anomalies", {"adom": "globex", "window": AFTER_RANGE, "last_hours": 5}
    )
    assert out["status"] == "error" and "mutually exclusive" in out["message"]
    out = await run_skill("auth_anomalies", {"adom": "globex", "management_ranges": ["nope"]})
    assert out["status"] == "error"
    assert "management_ranges[0] is not an IP address or CIDR" in out["message"]
    for bad in (
        {"query_budget": 5}, {"top_n": 0}, {"top_n": 51}, {"vpn_type": "ssl"},
        {"vpn_type": "ipsec-site-to-site"}, {"bogus": 1},
    ):  # fmt: skip
        with pytest.raises(ValidationError):
            AuthAnomaliesParams(**bad)


def test_settings_defaults_and_parsing() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local")
    assert (
        s.FAZ_AUTH_WINDOW_HOURS, s.FAZ_AUTH_BASELINE_HOURS, s.FAZ_AUTH_MIN_FAILURES,
        s.FAZ_AUTH_SPRAY_MIN_USERS, s.FAZ_AUTH_HALF_OPEN_MIN, s.FAZ_AUTH_SUCCESS_WINDOW_MINUTES,
        s.FAZ_AUTH_BASELINE_MIN_LOGINS, s.FAZ_AUTH_MAX_EVENT_ROWS,
    ) == (24, 720, 10, 5, 20, 60, 3, 5000)  # fmt: skip
    assert s.FAZ_AUTH_MGMT_RANGES == []
    s = Settings(
        FORTIANALYZER_HOST="x.local", FAZ_AUTH_MGMT_RANGES=" 192.0.2.0/24 , 10.0.0.7,10.0.0.7 "
    )
    assert s.FAZ_AUTH_MGMT_RANGES == ["192.0.2.0/24", "10.0.0.7/32"]


@pytest.mark.parametrize(
    ("name", "value", "match"),
    [
        ("FAZ_AUTH_WINDOW_HOURS", "0", "greater than or equal to 1"),
        ("FAZ_AUTH_WINDOW_HOURS", "721", "less than or equal to 720"),
        ("FAZ_AUTH_BASELINE_HOURS", "23", "greater than or equal to 24"),
        ("FAZ_AUTH_MIN_FAILURES", "1", "greater than or equal to 2"),
        ("FAZ_AUTH_SPRAY_MIN_USERS", "1", "greater than or equal to 2"),
        ("FAZ_AUTH_HALF_OPEN_MIN", "1", "greater than or equal to 2"),
        ("FAZ_AUTH_SUCCESS_WINDOW_MINUTES", "0", "greater than or equal to 1"),
        ("FAZ_AUTH_SUCCESS_WINDOW_MINUTES", "1441", "less than or equal to 1440"),
        ("FAZ_AUTH_BASELINE_MIN_LOGINS", "0", "greater than or equal to 1"),
        ("FAZ_AUTH_MAX_EVENT_ROWS", "999", "greater than or equal to 1000"),
        ("FAZ_AUTH_MAX_EVENT_ROWS", "50001", "less than or equal to 50000"),
        ("FAZ_AUTH_MGMT_RANGES", "nonsense", "is not an IP address or CIDR"),
        (
            "FAZ_AUTH_MGMT_RANGES",
            ",".join(f"10.0.{i // 250}.{i % 250}" for i in range(101)),
            "more than 100",
        ),
        ("FAZ_AUTH_MIN_FAILURES", "abc", "valid integer"),
    ],
)
def test_bad_settings_are_refused(name: str, value: str, match: str) -> None:
    with pytest.raises(ValidationError, match=match):
        Settings(FORTIANALYZER_HOST="x.local", **{name: value})


def test_the_skill_is_registered_with_a_documented_budget() -> None:
    spec = SKILLS["auth_anomalies"]
    assert (
        spec.tier == "analysis"
        and spec.params_model is AuthAnomaliesParams
        and spec.effect == "read"
    )
    schema = AuthAnomaliesParams.model_json_schema()["properties"]
    assert schema["query_budget"]["default"] == 60 and all(
        "description" in schema[k] for k in schema
    )
    assert "default budget 60" in spec.description


async def test_the_thresholds_echo_every_setting_used(faz) -> None:
    th = (await run())["thresholds"]
    assert set(th) == {
        "FAZ_AUTH_WINDOW_HOURS", "FAZ_AUTH_BASELINE_HOURS", "FAZ_AUTH_MIN_FAILURES",
        "FAZ_AUTH_SPRAY_MIN_USERS", "FAZ_AUTH_HALF_OPEN_MIN", "FAZ_AUTH_SUCCESS_WINDOW_MINUTES",
        "FAZ_AUTH_BASELINE_MIN_LOGINS", "FAZ_AUTH_MAX_EVENT_ROWS", "top_n", "management_ranges",
    }  # fmt: skip
    assert th["management_ranges"] == 1  # a count, never the ranges


async def test_unverified_fields_and_unbuilt_inputs_are_reported(faz) -> None:
    faz.field_names = [f for f in faz.field_names if f not in ("srccountry", "ui")]
    res = await run()
    assert any(u.startswith("srccountry: not among") for u in res["unverified"])
    assert any("IKEv1 and IKEv2" in u for u in res["unverified"])
    assert {n["input"] for n in res["not_available"]} >= {"asn", "country_source", "adom_fan_out"}
    asked = [k for n, k in faz.calls if n == "logsearch_start" and "fields" in k]
    assert all("srccountry" not in str(k["fields"]) for k in asked)  # not requested once unlisted
    faz.fail.add("get_logfields")
    assert any("event field list unreadable" in u for u in (await run())["unverified"])


# ------------------------------------------------ review findings: unassessable logins


def _on(dev: str, row: dict[str, Any]) -> dict[str, Any]:
    return {**row, "devname": dev}


def _beat_on(dev: str, skip: tuple[int, int] | None = None) -> list[dict[str, Any]]:
    return [{**r, "devname": dev} for r in beat() if not (skip and skip[0] <= r["itime"] < skip[1])]


def _second_device(monkeypatch: pytest.MonkeyPatch) -> None:
    glx = [
        *estate.DEVICES["globex"],
        {**estate.DEVICES["globex"][0], "name": "FGT-GLX-02", "sn": "FGT60F0000000009"},
    ]
    monkeypatch.setitem(estate.DEVICES, "globex", glx)


def _only(rows: list[dict[str, Any]], *users: str) -> list[dict[str, Any]]:
    """The estate without every authentication user except those named (traffic stays)."""
    return [r for r in rows if r.get("user") not in USERS or r.get("user") in users]


async def test_history_on_an_uncovered_device_is_not_assessable_from_a_covered_one(
    monkeypatch,
) -> None:
    """zed logged in from Australia on FGT-GLX-01 while it was not logging, then from Brazil on
    the covered FGT-GLX-02: the baseline may be missing zed's other countries, so no claim."""
    gap = (epoch("2024-03-01 04:00:00"), epoch("2024-03-01 10:00:00"))
    _second_device(monkeypatch)
    rows = _beat_on("FGT-GLX-01", gap) + _beat_on("FGT-GLX-02")
    rows += [_login(f"0{i + 1}:00:00", "198.51.100.110", "zed", "Australia") for i in range(3)]
    rows += [_on("FGT-GLX-02", _login("15:00:00", "198.51.100.140", "zed", "Brazil"))]
    use(monkeypatch, rows)
    c = chk(await run(), "new_country")
    row = rowf(c, user="zed")
    assert row["label"] == "insufficient_baseline" and "FGT-GLX-01" in row["reason"]
    assert c["status"] == "unknown" and c["unassessed_events"] == 1


async def test_a_covered_baseline_still_judges_the_same_user(monkeypatch) -> None:
    _second_device(monkeypatch)
    rows = _beat_on("FGT-GLX-01") + _beat_on("FGT-GLX-02")
    rows += [_login(f"0{i + 1}:00:00", "198.51.100.110", "zed", "Australia") for i in range(3)]
    rows += [_on("FGT-GLX-02", _login("15:00:00", "198.51.100.140", "zed", "Brazil"))]
    use(monkeypatch, rows)
    c = chk(await run(), "new_country")
    assert rowf(c, user="zed")["label"] == "new_country" and c["unassessed_events"] == 0


async def test_a_login_without_country_is_counted_and_never_a_clean_pass(monkeypatch) -> None:
    rows = beat() + [
        _login(f"0{i + 1}:00:00", "198.51.100.110", "hank", "Australia") for i in range(3)
    ]
    rows += [_login("15:00:00", "198.51.100.111", "hank", "Australia")]  # judged: not new
    rows += [{**_login("16:00:00", "198.51.100.112", "kim", "x"), "srccountry": ""}]
    use(monkeypatch, rows)
    res = await run()
    c = chk(res, "new_country")
    assert c["status"] == "unknown" and c["unassessed_events"] == 1
    assert rowf(c, user="kim")["label"] == "country_unknown"
    assert c["exactness"] != "exact" and res["partial"] is True
    assert "no new country found" in c["reason"] and "advisory" not in c["reason"]
    assert res["overall"] != "pass"
    # the same data with the country present is a clean pass
    rows[-1] = _login("16:00:00", "198.51.100.112", "hank", "Australia")
    use(monkeypatch, rows)
    assert chk(await run(), "new_country")["status"] == "pass"


async def test_a_login_with_no_username_is_counted_as_unassessed(monkeypatch) -> None:
    rows = beat() + [
        _login(f"0{i + 1}:00:00", "198.51.100.110", "hank", "Australia") for i in range(3)
    ]
    rows += [
        {**_login("15:00:00", "198.51.100.111", "hank", "Australia"), "user": "", "xauthuser": ""}
    ]
    use(monkeypatch, rows)
    c = chk(await run(), "new_country")
    assert c["status"] == "unknown" and c["unassessed_events"] == 1


async def test_only_unassessable_users_is_unknown_not_an_advisory_info(faz, monkeypatch) -> None:
    use(monkeypatch, _only(faz.rows, "gina"))  # gina has no baseline history; nobody is new
    res = await run()
    c = chk(res, "new_country")
    assert [r["label"] for r in c["evidence"]] == ["insufficient_baseline"]
    assert c["status"] == "unknown" and "advisory" not in c["reason"]
    assert "no new country found" in c["reason"] and c["unassessed_events"] == 1
    assert res["counts"]["info"] == 0 and res["partial"] is True and res["overall"] != "pass"


async def test_new_and_unassessable_users_together_are_unknown_naming_both(
    faz, monkeypatch
) -> None:
    use(monkeypatch, _only(faz.rows, "gina", "frank"))
    c = chk(await run(), "new_country")
    assert {r["label"] for r in c["evidence"]} == {"new_country", "insufficient_baseline"}
    assert c["status"] == "unknown" and "1 user(s) with a new country (advisory)" in c["reason"]


async def test_half_open_failures_without_a_source_are_counted_not_a_clean_pass(
    monkeypatch,
) -> None:
    lost = {**_fail("13:00:00", "x", None, "negotiation failed"), "remip": None, "srcip": None}
    ok = _login("14:00:00", "198.51.100.111", "hank", "Australia")
    use(monkeypatch, [*beat(), ok, lost])
    c = chk(await run(), "half_open_ike")
    assert c["status"] == "unknown" and "carry no source address" in c["reason"]
    use(monkeypatch, [*beat(), ok])  # without them the same estate passes
    assert chk(await run(), "half_open_ike")["status"] == "pass"
