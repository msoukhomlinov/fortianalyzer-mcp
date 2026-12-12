"""``abuse_candidates`` (#29): offline, over the estate kit with per-test rows.

The estate's scanner and CDN addresses are documentation space, which the skill (rightly)
treats as non-public, so ``public_estate`` rewrites them to ordinary public addresses used
as plain test values; nothing here connects to them. The CDN address is supplied through the
operator setting ``FAZ_ABUSE_CDN_RANGES`` (or an exclusion provider for the seam test).
Not confirmed on a real appliance: the denied ``action`` value, the ``proto`` values, the
attack ``severity`` spellings and the ``srcip`` filter on the attack log.
"""

from __future__ import annotations

import ipaddress
import json
import sys
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills import abuse_candidates as ac
from fortianalyzer_mcp.skills import abuse_providers
from fortianalyzer_mcp.skills.abuse_providers import ExclusionHit, ReputationVerdict
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tools import fortiview_tools, log_tools
from fortianalyzer_mcp.utils.config import Settings, get_settings
from tests.estate import CDN, GAP, ROWS, SCANNER, EstateFaz, _row, epoch

__all__ = ["fortiview_tools", "log_tools"]

NOW = datetime(2024, 3, 2, 0, 0, tzinfo=UTC)
WINDOW = "2024-03-01 00:00:00|2024-03-02 00:00:00"
START = epoch("2024-03-01 00:00:00")
KEY = "2DE79D232DF5585D68CE47882AE256D6"
DEV1, DEV2 = "FGT-ACME-01", "FGT-ACME-02"

SCAN, CDN_P = "8.8.4.4", "1.1.1.1"  # the estate's scanner and CDN as public addresses
MONITOR, UDP_SRC, BURST = "9.9.9.9", "4.4.4.4", "5.5.5.5"
SWAP = {SCANNER: SCAN, CDN: CDN_P}


def trow(t: int, src: str, action: str = "deny", dstport: int = 22, dev: str = DEV1, **kw: Any):
    kw.setdefault("dstip", "192.0.2.80")
    return _row(t, "acme", dev, "traffic", srcip=src, action=action, dstport=dstport, **kw)


def many(n: int, t: int, src: str, step: int = 1, **kw: Any) -> list[dict[str, Any]]:
    return [trow(t + i * step, src, **kw) for i in range(n)]


def public_estate() -> list[dict[str, Any]]:
    return [
        {k: SWAP.get(v, v) if k in ("srcip", "dstip") else v for k, v in r.items()} for r in ROWS
    ]


def fill_gap() -> list[dict[str, Any]]:
    """ACME-02 logs through its gap, so the window has full coverage."""
    return [
        trow(t, "192.0.2.10", "accept", 443, DEV2, dstip="192.0.2.80")
        for t in range(GAP[0], GAP[1], 1800)
    ]


def scenario() -> list[dict[str, Any]]:
    """The estate plus: a multi-port persistent scanner, a one-off noisy CDN address, a
    persistent monitor and a single-port UDP source."""
    t0 = epoch("2024-03-01 12:00:00")
    rows = public_estate()
    for i, port in enumerate((23, 3389, 445, 8080)):
        rows.append(trow(t0 + 100 * i, SCAN, dstport=port, dstip=f"192.0.2.{30 + i}", proto=6))
    rows += many(120, t0 + 3600, CDN_P, dstport=443)  # one minute of noise
    rows += many(48, START, MONITOR, step=1800, dstport=80)
    rows += many(100, START, UDP_SRC, step=840, dstport=53, dstip="192.0.2.53", proto=17)
    return sorted(rows, key=lambda r: r["itime"])


class AbuseFaz(EstateFaz):
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        super().__init__(rows)
        self.fail_search = False

    async def logsearch_start(self, *a: Any, **kw: Any) -> dict[str, int]:
        if self.fail_search:
            raise RuntimeError("logsearch_start refused")
        return await super().logsearch_start(*a, **kw)

    def searches(self) -> list[dict[str, Any]]:
        return [kw for n, kw in self.calls if n == "logsearch_start"]


@pytest.fixture
def faz(monkeypatch: pytest.MonkeyPatch) -> AbuseFaz:
    fake = AbuseFaz(scenario())
    for name, module in list(sys.modules.items()):
        if name.startswith("fortianalyzer_mcp") and hasattr(module, "get_faz_client"):
            monkeypatch.setattr(module, "get_faz_client", lambda: fake)
    monkeypatch.setattr(ac, "_utcnow", lambda: NOW)
    s = get_settings()
    for name, value in {
        "FAZ_ABUSE_WINDOW_HOURS": 24,
        "FAZ_ABUSE_MIN_DENIED": 50,
        "FAZ_ABUSE_PERSISTENCE_SUBWINDOWS": 7,
        "FAZ_ABUSE_BAND_HIGH": 60,
        "FAZ_ABUSE_BAND_MEDIUM": 35,
        "FAZ_ABUSE_OWN_RANGES": [],
        "FAZ_ABUSE_CUSTOMER_RANGES": [],
        "FAZ_ABUSE_PARTNER_RANGES": [],
        "FAZ_ABUSE_ALLOWLIST": [MONITOR],
        "FAZ_ABUSE_CDN_RANGES": [CDN_P],
        "FAZ_MAX_RESULT_BYTES": 0,
    }.items():
        monkeypatch.setattr(s, name, value)
    for p in abuse_providers.exclusion_providers():
        abuse_providers.unregister_exclusion_provider(p.name)
    for r in abuse_providers.reputation_providers():
        abuse_providers.unregister_reputation_provider(r.name)
    yield fake
    for p in abuse_providers.exclusion_providers():
        abuse_providers.unregister_exclusion_provider(p.name)
    for r in abuse_providers.reputation_providers():
        abuse_providers.unregister_reputation_provider(r.name)


async def run_raw(**kw: Any) -> dict[str, Any]:
    return await run_skill("abuse_candidates", {"adom": "acme", "window": WINDOW, **kw})


async def run(**kw: Any) -> dict[str, Any]:
    out = await run_raw(**kw)
    assert out["status"] == "success", out
    return out["result"]


def cand(res: dict[str, Any], ip: str) -> dict[str, Any]:
    return next(c for c in res["candidates"] if c["srcip"] == ip)


def sig(c: dict[str, Any], id_: str) -> dict[str, Any]:
    return next(s for s in c["signals"] if s["id"] == id_)


def excl(res: dict[str, Any], ip: str) -> dict[str, Any]:
    return next(e for e in res["excluded"] if e["srcip"] == ip)


def ips(res: dict[str, Any]) -> list[str]:
    return [c["srcip"] for c in res["candidates"]]


# ------------------------------------------------------- the acceptance estate


async def test_the_scanner_is_high_the_cdn_and_the_monitor_are_excluded(faz) -> None:
    res = await run()
    c = cand(res, SCAN)
    assert c["band"] == "high" and c["rank"] == 1
    assert set(c["classes_fired"]) == {"volume", "breadth", "persistence", "threat"}
    assert excl(res, CDN_P)["reason"] == "cdn" and excl(res, CDN_P)["detail"] == "operator list"
    assert excl(res, MONITOR)["reason"] == "allowlist"
    assert CDN_P not in ips(res) and MONITOR not in ips(res)
    assert res["scope"] == {"device_scoped": False, "adom_fan_out": False, "group": "ip"}


async def test_the_documentation_estate_itself_is_never_a_candidate(faz) -> None:
    faz.rows = ROWS  # the raw estate: scanner and CDN in documentation space
    res = await run()
    assert res["candidates"] == []
    assert excl(res, SCANNER)["reason"] == "non_public"
    assert excl(res, SCANNER)["detail"] == "documentation"


async def test_every_candidate_carries_evidence_and_a_breakdown_that_adds_up(faz) -> None:
    res = await run()
    assert res["candidates"]
    for c in res["candidates"]:
        ids = [s["id"] for s in c["signals"]]
        assert ids == [
            "denied_sessions", "destinations", "persistence", "ips_events",
            "accepted_sessions", "reputation",
        ]  # fmt: skip
        for s in c["signals"]:
            assert s["query"] and s["window"] and s["weight"] > 0
            assert s["exactness"] in ("exact", "lower_bound", "bounded_sample", "unavailable")
            assert s["coverage"] in ("covered", "coverage_limited", "unmeasured")
            assert s["points"] == (
                round(s["weight"] * s["subscore"], 2) if s["available"] and s["subscore"] else 0.0
            )
        assert c["score"] == pytest.approx(sum(s["points"] for s in c["signals"]), abs=0.011)
        assert c["score_possible"] == sum(s["weight"] for s in c["signals"] if s["available"])
        assert c["reasons"]
    s = cand(res, SCAN)
    den = sig(s, "denied_sessions")
    assert den["value"]["denied_rows"] == 172 and den["exactness"] == "exact"
    assert den["value"]["per_hour"] == pytest.approx(172 / 24, abs=1e-3)
    dst = sig(s, "destinations")
    assert dst["exactness"] == "exact"
    assert dst["value"]["distinct_dstports"] == 5 and dst["value"]["distinct_dstips"] == 7
    ips_sig = sig(s, "ips_events")
    assert ips_sig["value"]["events"] == 1 and ips_sig["value"]["max_severity"] == "high"
    per = sig(s, "persistence")
    assert per["value"]["present"] == 7 == per["value"]["of"]
    assert sig(s, "accepted_sessions")["value"] == {"accepted_rows": 0}
    assert res["scoring"]["weights"] == ac.WEIGHTS


async def test_the_weights_and_thresholds_are_echoed(faz, monkeypatch) -> None:
    res = await run()
    assert res["scoring"]["weights"] == {
        "denied_sessions": 25, "destinations": 20, "persistence": 20, "ips_events": 20,
        "accepted_sessions": 5, "reputation": 10,
    }  # fmt: skip
    assert res["scoring"]["bands"] == {"high": 60, "medium": 35}
    assert "contributes 0 points" in res["scoring"]["unavailable_signals"]
    assert res["thresholds"]["FAZ_ABUSE_MIN_DENIED"] == 50
    monkeypatch.setattr(get_settings(), "FAZ_ABUSE_MIN_DENIED", 110)
    monkeypatch.setattr(get_settings(), "FAZ_ABUSE_BAND_HIGH", 90)
    res2 = await run()
    assert res2["thresholds"]["FAZ_ABUSE_MIN_DENIED"] == 110
    assert res2["scoring"]["bands"]["high"] == 90
    assert cand(res2, SCAN)["band"] != "high"  # 81 points: the echoed threshold is the one used
    assert UDP_SRC not in ips(res2)  # 100 denied rows < 110
    assert res2["below_threshold"] == {"count": 1, "min_denied": 110}


async def test_the_output_says_what_was_not_assessed(faz) -> None:
    res = await run()
    na = {n["signal"]: n["reason"] for n in res["not_assessed"]}
    assert "#22" in na["cross_tenant_breadth"] and "one ADOM per call" in na["cross_tenant_breadth"]
    assert "#33" in na["asn_geo"] and "#32" in na["offline_blocklists"]
    assert "#31" in na["reputation"] and "stored_verdicts" in na
    assert "cdn_cloud_ranges" not in na  # the operator list is set in this scenario
    rep = sig(cand(res, SCAN), "reputation")
    assert rep["available"] is False and rep["points"] == 0.0 and "#31" in rep["reason"]


async def test_discovery_is_a_labelled_bounded_sample_and_says_why(faz, monkeypatch) -> None:
    res = await run()
    d = res["discovery"]
    assert d["exactness"] == "exact" and d["bounded"] is False  # 1000 rows cover this estate
    assert "top-sources" in d["why_not_exact"] and "sample_by srcip" in d["route"]
    monkeypatch.setattr(ac, "MAX_SAMPLE_ROWS", 60)
    res = await run()
    d = res["discovery"]
    assert d["exactness"] == "bounded_sample" and d["bounded"] is True
    assert d["rows_examined"] == 60 and d["rows_total"] > 60
    assert res["partial"] is True
    assert any("bounded sample of denied rows" in line for line in res["summary"])


async def test_a_failed_discovery_is_not_no_abusive_sources(faz) -> None:
    faz.fail_search = True
    res = await run()
    assert res["candidates"] == [] and res["discovery"]["exactness"] == "unavailable"
    assert res["partial"] is True
    assert any("discovery failed" in line and "not 'no abusive" in line for line in res["summary"])
    assert any("discovery failed" in w for w in res["warnings"])


# ------------------------------------------------------- public classification

PUBLIC_ADDRS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "2001:4860:4860::8888", "::ffff:8.8.8.8"]
NON_PUBLIC = {
    "10.1.2.3": "private", "172.16.0.1": "private", "172.31.255.254": "private",
    "192.168.1.1": "private", "100.64.0.1": "cgnat", "100.127.255.254": "cgnat",
    "169.254.1.1": "link_local", "fe80::1": "link_local", "224.0.0.5": "multicast",
    "239.255.255.255": "multicast", "ff02::1": "multicast", "127.0.0.1": "loopback",
    "127.255.255.254": "loopback", "::1": "loopback", "0.0.0.0": "unspecified", "::": "unspecified",
    "255.255.255.255": "reserved", "240.0.0.1": "reserved", "fc00::1": "ula", "fd12:3456::1": "ula",
    "192.0.2.5": "documentation", "198.51.100.7": "documentation", "203.0.113.9": "documentation",
    "2001:db8::1": "documentation", "::ffff:10.0.0.1": "private", "::ffff:100.64.0.1": "cgnat",
    "::ffff:127.0.0.1": "loopback", "198.18.0.1": "reserved", "2002:0a00:0001::1": "private",
    "64:ff9b::a00:1": "private",
}  # fmt: skip


@pytest.mark.parametrize("value", PUBLIC_ADDRS)
def test_public_addresses_classify_public(value: str) -> None:
    assert ac.classify_address(value) == ("public", "")


@pytest.mark.parametrize(("value", "why"), sorted(NON_PUBLIC.items()))
def test_non_public_addresses_and_their_reason(value: str, why: str) -> None:
    assert ac.classify_address(value) == ("non_public", why)


@pytest.mark.parametrize("value", ["", "abc", "10.0.0", "300.1.1.1", None, "8.8.8.8/32"])
def test_unparsable_is_never_public(value: Any) -> None:
    assert ac.classify_address(value)[0] == "unparsable"


def _boundary_addresses() -> list[str]:
    """First, last and the address either side of every block the skill calls non-public."""
    out: set[str] = set()
    for net, _why in ac._BOGONS:
        for ip in (net[0], net[-1]):
            out.add(str(ip))
            for delta in (-1, 1):
                try:
                    out.add(str(ip + delta))
                except ipaddress.AddressValueError:
                    pass
    return sorted(out)


def test_no_non_public_address_is_ever_public_loop() -> None:
    """Exhaustive over every block boundary: whatever the stdlib or the table calls
    non-public is never public, and no address inside a table block is."""
    boundary = _boundary_addresses()
    assert len(boundary) > 80
    for text in boundary:
        ip = ipaddress.ip_address(text)
        kind, _ = ac.classify_address(text)
        inside = any(ip.version == n.version and ip in n for n, _ in ac._BOGONS)
        if inside or not ip.is_global or ip.is_multicast:
            assert kind == "non_public", text
        if kind == "public":
            assert not inside and ip.is_global, text
        # the same address inside an IPv4-mapped IPv6 address gets the same answer
        if ip.version == 4:
            assert ac.classify_address(f"::ffff:{text}")[0] == kind, text


async def test_boundary_addresses_never_become_candidates(faz) -> None:
    get_settings().FAZ_ABUSE_MIN_DENIED = 1
    boundary = [a for a in _boundary_addresses() if ac.classify_address(a)[0] == "non_public"]
    faz.rows = [
        trow(START + 60 * i + j, addr, dstport=22)
        for i, addr in enumerate(boundary)
        for j in range(2)
    ] + many(3, START + 7200, SCAN)
    res = await run(top_n=50, query_budget=600)
    assert ips(res) == [SCAN]
    assert res["excluded_counts"]["non_public"] == len(boundary)
    for c in res["candidates"]:
        assert ac.classify_address(c["srcip"])[0] == "public"
    # the sample read every row, so nothing non-public was hidden by a cut
    assert res["discovery"]["sources_seen"] == len(boundary) + 1


async def test_non_public_sources_are_excluded_before_they_cost_a_query(faz) -> None:
    faz.rows = [*faz.rows, *many(500, START + 30, "10.9.9.9"), *many(500, START + 40, "100.64.9.9")]
    res = await run()
    assert excl(res, "10.9.9.9")["reason"] == "non_public"
    assert excl(res, "100.64.9.9")["detail"] == "cgnat"
    assert excl(res, "10.9.9.9")["denied_rows_sampled"] > 0
    for q in faz.searches():
        assert "10.9.9.9" not in str(q.get("filter")) and "100.64.9.9" not in str(q.get("filter"))


async def test_exclusions_run_before_scoring_no_query_names_an_excluded_source(faz) -> None:
    await run()
    for q in faz.searches():
        text = str(q.get("filter"))
        assert CDN_P not in text and MONITOR not in text
    assert any(SCAN in str(q.get("filter")) for q in faz.searches())


@pytest.mark.parametrize(
    ("setting", "reason"),
    [
        ("FAZ_ABUSE_OWN_RANGES", "own_range"),
        ("FAZ_ABUSE_CUSTOMER_RANGES", "customer_range"),
        ("FAZ_ABUSE_PARTNER_RANGES", "partner"),
        ("FAZ_ABUSE_ALLOWLIST", "allowlist"),
        ("FAZ_ABUSE_CDN_RANGES", "cdn"),
    ],
)
async def test_each_operator_list_excludes_with_its_reason(faz, monkeypatch, setting, reason):
    for name in (
        "FAZ_ABUSE_OWN_RANGES", "FAZ_ABUSE_CUSTOMER_RANGES", "FAZ_ABUSE_PARTNER_RANGES",
        "FAZ_ABUSE_ALLOWLIST", "FAZ_ABUSE_CDN_RANGES",
    ):  # fmt: skip
        monkeypatch.setattr(get_settings(), name, [])
    monkeypatch.setattr(get_settings(), setting, ["8.8.4.0/24"])  # a CIDR holding the scanner
    res = await run()
    assert SCAN not in ips(res)
    assert excl(res, SCAN)["reason"] == reason
    # the rule text is operator data and is not echoed
    assert "8.8.4.0" not in json.dumps(res)
    assert res["thresholds"][setting] == {"entries": 1}


async def test_the_callers_exclude_is_validated_and_reported(faz) -> None:
    res = await run(exclude=["8.8.4.0/24"])
    assert excl(res, SCAN)["reason"] == "caller_exclude" and SCAN not in ips(res)
    assert res["thresholds"]["caller_exclude"] == {"entries": 1}
    assert "8.8.4.0" not in json.dumps(res)
    out = await run_raw(exclude=["8.8.4.4", "not an address"])
    assert out["status"] == "error"
    assert "exclude[1] is not an IP address or CIDR" in json.dumps(out)
    assert "not an address" not in json.dumps(out)


async def test_an_unparsable_source_is_excluded_not_ranked(faz) -> None:
    faz.rows = [*faz.rows, *many(80, START + 50, "not-an-ip")]
    res = await run()
    assert excl(res, "<unparsable>")["reason"] == "unparsable"  # never echoed back
    assert "not-an-ip" not in json.dumps(res) and "not-an-ip" not in ips(res)


class FakeCdn:
    name = "fake-ranges"

    def classify(self, ip: str) -> ExclusionHit | None:
        return ExclusionHit("cloud", "test list") if ip == SCAN else None


class BrokenCdn:
    name = "broken-ranges"

    def classify(self, ip: str) -> ExclusionHit | None:
        raise RuntimeError("list unreadable")


async def test_the_exclusion_provider_seam_excludes_as_cdn(faz) -> None:
    abuse_providers.register_exclusion_provider(FakeCdn())
    res = await run()
    assert excl(res, SCAN)["reason"] == "cdn" and excl(res, SCAN)["detail"] == "cloud: test list"
    assert SCAN not in ips(res)
    assert res["thresholds"]["exclusion_providers"] == ["fake-ranges"]


async def test_a_failing_exclusion_provider_caps_high_at_medium_and_says_so(faz) -> None:
    abuse_providers.register_exclusion_provider(BrokenCdn())
    res = await run()
    c = cand(res, SCAN)
    assert c["band"] == "medium" and any("exclusion provider failed" in r for r in c["reasons"])
    assert any("exclusion provider failed" in w for w in res["warnings"])


async def test_no_cdn_list_is_listed_as_not_assessed(faz, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_ABUSE_CDN_RANGES", [])
    res = await run()
    assert CDN_P in ips(res)  # nothing says it is shared infrastructure
    na = {n["signal"]: n["reason"] for n in res["not_assessed"]}
    assert "FAZ_ABUSE_CDN_RANGES" in na["cdn_cloud_ranges"]


# ------------------------------------------------------- bands


async def test_udp_only_single_port_is_capped_low_with_the_reason(faz) -> None:
    res = await run()
    c = cand(res, UDP_SRC)
    assert c["score"] >= 35  # medium on score alone
    assert c["udp_single_port"] is True and c["band"] == "low"
    assert any("UDP-only evidence on a single destination port" in r for r in c["reasons"])
    assert set(c["classes_fired"]) >= {"volume", "persistence"}


async def test_udp_with_two_ports_or_with_tcp_is_not_capped(faz) -> None:
    t0 = START + 100
    faz.rows = [
        *[r for r in faz.rows if r.get("srcip") != UDP_SRC],
        *many(100, START, UDP_SRC, step=840, dstport=53, dstip="192.0.2.53", proto=17),
        *many(30, t0, UDP_SRC, step=2400, dstport=123, dstip="192.0.2.53", proto=17),
    ]
    c = cand(await run(), UDP_SRC)
    assert c["udp_single_port"] is False and c["band"] == "medium"
    faz.rows = [
        *[r for r in faz.rows if r.get("srcip") != UDP_SRC],
        *many(100, START, UDP_SRC, step=840, dstport=53, dstip="192.0.2.53", proto=17),
        *many(5, t0, UDP_SRC, step=60, dstport=53, dstip="192.0.2.53", proto=6),
    ]
    assert cand(await run(), UDP_SRC)["udp_single_port"] is False


async def test_an_unreadable_protocol_is_not_assumed_udp(faz) -> None:
    faz.rows = [
        *[r for r in faz.rows if r.get("srcip") != UDP_SRC],
        *many(100, START, UDP_SRC, step=840, dstport=53, dstip="192.0.2.53"),
    ]
    c = cand(await run(), UDP_SRC)
    assert c["udp_single_port"] is False
    assert "UDP-only not assessed" in sig(c, "destinations")["reason"]


async def test_high_needs_two_independent_signal_classes(faz, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_ABUSE_BAND_HIGH", 20)
    monkeypatch.setattr(s, "FAZ_ABUSE_BAND_MEDIUM", 10)
    faz.rows = many(400, START + 3600, BURST, step=2, dstport=22)  # one hour, one port
    c = cand(await run(), BURST)
    assert c["classes_fired"] == ["volume"] and c["score"] >= 20
    assert c["band"] == "medium"
    assert any("needs at least two independent classes" in r for r in c["reasons"])
    # a second class (persistence) lets the same threshold reach high
    faz.rows = many(400, START + 3600, BURST, step=2, dstport=22) + many(
        30, START, BURST, step=2900, dstport=22
    )
    c2 = cand(await run(), BURST)
    assert len(c2["classes_fired"]) >= 2 and c2["band"] == "high"


async def test_accepted_sessions_and_reputation_are_never_a_class(faz, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_ABUSE_BAND_HIGH", 12)
    monkeypatch.setattr(s, "FAZ_ABUSE_BAND_MEDIUM", 6)
    monkeypatch.setattr(s, "FAZ_ABUSE_MIN_DENIED", 1)
    # five denied rows from one address: no class fires; accepted sessions add points only
    faz.rows = [
        *many(5, START + 3600, BURST, dstport=22),
        *many(5, START + 3700, BURST, action="accept", dstport=443),
    ]
    abuse_providers.register_reputation_provider(Rep({BURST: ReputationVerdict(1.0, "bad")}))
    c = cand(await run(), BURST)
    assert c["classes_fired"] == []
    assert sig(c, "reputation")["points"] == 10.0
    assert c["score"] >= 6 and c["band"] == "low"  # medium on score, but no class fired
    assert any("no independent signal class fired" in r for r in c["reasons"])
    acc = sig(c, "accepted_sessions")
    assert acc["points"] == 0.0 and "only when another signal class fired" in acc["reason"]


async def test_accepted_sessions_from_a_scanning_source_raise_the_score(faz) -> None:
    base = cand(await run(), SCAN)
    assert sig(base, "accepted_sessions")["points"] == 0.0
    faz.rows = [*faz.rows, *many(10, START + 5000, SCAN, action="accept", dstport=443)]
    c = cand(await run(), SCAN)
    acc = sig(c, "accepted_sessions")
    assert acc["value"]["accepted_rows"] == 10 and acc["points"] == 5.0
    assert c["score"] == pytest.approx(base["score"] + 5.0, abs=0.011)


class Rep:
    def __init__(self, table: dict[str, ReputationVerdict], boom: bool = False) -> None:
        self.name = "fake-rep"
        self.table, self.boom = table, boom

    async def lookup(self, ips: list[str]) -> dict[str, ReputationVerdict]:
        if self.boom:
            raise RuntimeError("keyed service down")
        return {ip: self.table[ip] for ip in ips if ip in self.table}


async def test_a_reputation_provider_adds_its_points_and_nothing_else_moves(faz) -> None:
    before = cand(await run(), SCAN)
    abuse_providers.register_reputation_provider(Rep({SCAN: ReputationVerdict(0.5, "listed")}))
    res = await run()
    after = cand(res, SCAN)
    assert sig(after, "reputation")["available"] is True and sig(after, "reputation")["points"] == 5
    for s_before in before["signals"]:
        if s_before["id"] != "reputation":
            assert sig(after, s_before["id"])["points"] == s_before["points"]
    assert after["score"] == pytest.approx(before["score"] + 5.0, abs=0.011)
    assert after["classes_fired"] == before["classes_fired"]
    assert "reputation" not in {n["signal"] for n in res["not_assessed"]}


async def test_a_failing_reputation_provider_is_unavailable_and_partial(faz) -> None:
    abuse_providers.register_reputation_provider(Rep({}, boom=True))
    res = await run()
    rep = sig(cand(res, SCAN), "reputation")
    assert rep["available"] is False and rep["reason"].startswith("provider failed")
    assert res["partial"] is True


# ------------------------------------------------------- coverage


async def test_a_logging_gap_labels_counts_coverage_limited(faz) -> None:
    res = await run()
    assert res["coverage"]["status"] == "coverage_limited" and res["coverage"]["gaps"]
    assert res["partial"] is True
    assert any("coverage coverage_limited" in line for line in res["summary"])
    for c in res["candidates"]:
        for s in c["signals"]:
            assert s["coverage"] == "coverage_limited"
    assert "FGT-ACME-02" not in json.dumps(res)  # no device name in the coverage block


async def test_a_silent_devices_absence_is_not_counted_as_absence(faz) -> None:
    """A source seen all day except inside the gap is present, never absent, there; the
    same rows with full coverage do count the quiet stretch as an absence."""
    src = "6.6.6.6"
    rows = [
        trow(t, src, dstport=22)
        for t in range(START, epoch("2024-03-02 00:00:00"), 600)
        if not GAP[0] - 3600 <= t < GAP[1] + 3600
    ]
    faz.rows = [*faz.rows, *rows]
    limited = cand(await run(), src)
    per = sig(limited, "persistence")
    assert per["value"]["coverage_limited"] >= 1 and per["value"]["absent"] == 0
    assert any(s["state"] == "no_logs_to_show_absence" for s in per["value"]["subwindows"])
    assert per["value"]["measured"] == per["value"]["present"]
    faz.rows = [*faz.rows, *fill_gap()]
    covered = await run()
    assert covered["coverage"]["status"] == "covered"
    full = sig(cand(covered, src), "persistence")
    assert full["value"]["absent"] >= 1 and full["value"]["coverage_limited"] == 0
    assert full["subscore"] < per["subscore"]
    assert full["coverage"] == "covered"


async def test_full_coverage_is_covered_and_not_partial_when_nothing_else_is(faz) -> None:
    faz.rows = [*faz.rows, *fill_gap()]
    res = await run()
    assert res["coverage"]["status"] == "covered" and res["coverage"]["gaps"] == []
    assert res["partial"] is False
    assert res["summary"][-1].endswith("queries " + f"{res['queries_used']}/{res['queries_max']}.")


async def test_unmeasured_coverage_is_labelled_and_zeros_are_not_absence(faz, monkeypatch) -> None:
    async def boom(*a: Any, **kw: Any) -> Any:
        raise RuntimeError("coverage backend down")

    monkeypatch.setattr(ac, "log_coverage", boom)
    res = await run()
    assert res["coverage"]["status"] == "unmeasured" and res["coverage"]["measured"] is False
    assert any("coverage not measured" in w for w in res["warnings"])
    per = sig(cand(res, SCAN), "persistence")
    assert per["coverage"] == "unmeasured" and per["value"]["absent"] == 0


# ------------------------------------------------------- persistence, windows


async def test_persistence_is_k_of_n_with_exact_subwindow_counts(faz) -> None:
    src = "6.6.6.7"
    # in subwindows 0, 2 and 4 of 7 only (each 24/7 h long)
    step = 24 * 3600 // 7
    faz.rows = [
        *fill_gap(),
        *faz.rows,
        *[trow(START + i * step + 600 + j, src) for i in (0, 2, 4) for j in range(20)],
    ]
    c = cand(await run(), src)
    per = sig(c, "persistence")
    assert (per["value"]["present"], per["value"]["measured"], per["value"]["of"]) == (3, 7, 7)
    assert per["subscore"] == pytest.approx(3 / 7, abs=1e-3) and per["exactness"] == "exact"
    assert [r["denied_rows"] for r in per["value"]["subwindows"]] == [20, 0, 20, 0, 20, 0, 0]
    assert per["subscore"] < ac.FIRES_AT and "persistence" not in c["classes_fired"]


async def test_a_short_window_has_no_persistence_and_says_so(faz) -> None:
    get_settings().FAZ_ABUSE_MIN_DENIED = 1
    res = await run(window=None, last_hours=2)
    assert res["window"]["subwindows"] == 0
    per = sig(res["candidates"][0], "persistence")
    assert per["available"] is False and "too short" in per["reason"] and per["points"] == 0.0
    assert any(n["signal"] == "persistence" for n in res["not_assessed"])


async def test_split_window_is_equal_contiguous_and_dst_aware() -> None:
    from zoneinfo import ZoneInfo

    subs = ac.split_window("2024-03-01 00:00:00", "2024-03-02 00:00:00", 4, None)
    assert [s.time_range for s in subs] == [
        "2024-03-01 00:00:00|2024-03-01 06:00:00",
        "2024-03-01 06:00:00|2024-03-01 12:00:00",
        "2024-03-01 12:00:00|2024-03-01 18:00:00",
        "2024-03-01 18:00:00|2024-03-02 00:00:00",
    ]
    assert all(s.measurable for s in subs)
    tz = ZoneInfo("Australia/Sydney")  # DST ends 2024-04-07 03:00 local
    subs = ac.split_window("2024-04-06 12:00:00", "2024-04-07 12:00:00", 5, tz)
    assert subs[0].start == "2024-04-06 12:00:00" and subs[-1].end == "2024-04-07 12:00:00"
    assert all(a.end == b.start for a, b in zip(subs, subs[1:], strict=False))
    assert not all(s.measurable for s in subs)  # a boundary lands in the repeated hour


# ------------------------------------------------------- budget


async def test_the_query_budget_is_enforced_and_reported_exactly(faz) -> None:
    res = await run()
    assert res["queries_max"] == 200
    searches = len(faz.searches())
    assert res["queries_used"] == searches + 1  # every search, plus the one logstats lookup
    faz.calls.clear()
    small = await run(query_budget=24)
    assert small["queries_max"] == 24 and small["queries_used"] <= 24
    assert len(faz.searches()) + 1 <= 24
    assert small["partial"] is True
    reasons = " ".join(
        s["reason"] or "" for c in small["candidates"] for s in c["signals"] if not s["available"]
    )
    assert "budget_exhausted" in reasons
    for c in small["candidates"]:
        for s in c["signals"]:
            if not s["available"]:
                assert s["points"] == 0.0 and s["exactness"] == "unavailable"
    assert small["summary"][-1].endswith("partial.")


async def test_budget_starvation_never_raises_a_band_and_is_listed(faz) -> None:
    full = cand(await run(), SCAN)
    starved = await run(query_budget=24)
    got = [c for c in starved["candidates"] if c["srcip"] == SCAN]
    if got:  # when it fits at all, fewer signals never score higher
        assert got[0]["score"] <= full["score"]
        assert got[0]["score_possible"] <= full["score_possible"]


async def test_a_measured_zero_is_a_zero_not_a_missing_signal(faz) -> None:
    c = cand(await run(), UDP_SRC)  # no IPS events, no accepted sessions
    ips_sig, acc = sig(c, "ips_events"), sig(c, "accepted_sessions")
    assert ips_sig["available"] is True and ips_sig["value"]["events"] == 0
    assert ips_sig["subscore"] == 0.0 and ips_sig["exactness"] == "exact"
    assert acc["available"] is True and acc["value"] == {"accepted_rows": 0}


async def test_below_the_denied_threshold_is_not_ranked_and_counted(faz) -> None:
    faz.rows = [*faz.rows, *many(10, START + 90, "7.7.7.7")]
    res = await run()
    assert "7.7.7.7" not in ips(res)
    assert res["below_threshold"]["count"] == 1
    get_settings().FAZ_ABUSE_MIN_DENIED = 10
    res = await run()
    assert "7.7.7.7" in ips(res) and res["below_threshold"]["count"] == 0


async def test_top_n_caps_what_is_examined(faz) -> None:
    res = await run(top_n=1)
    assert len(res["candidates"]) == 1 and res["candidates"][0]["srcip"] == SCAN
    searched = {
        str(q.get("filter")) for q in faz.searches() if q.get("filter") and "srcip" in q["filter"]
    }
    assert all(UDP_SRC not in f for f in searched)


# ------------------------------------------------------- masking


async def test_masked_output_hides_candidates_and_the_token_round_trips(faz) -> None:
    res = await run()
    engine = FPEEngine(KEY)
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(res)
    flat = json.dumps(masked)
    for plain in (SCAN, UDP_SRC, CDN_P, MONITOR):
        assert plain not in flat
    token = masked["candidates"][0]["srcip"]
    assert token != SCAN and masked["candidates"][0]["band"] == "high"
    assert masked["scoring"] == res["scoring"] and masked["thresholds"] == res["thresholds"]
    masked_exclusion = next(e for e in masked["excluded"] if e["reason"] == "allowlist")
    assert masked_exclusion["srcip"] != MONITOR
    # what #30 will do: send the token back; the argument layer restores the address
    unmask = ArgUnmasker(engine)
    assert unmask.resolve_scalar(token) == SCAN
    assert unmask.unmask_args({"srcip": token})["srcip"] == SCAN
    assert unmask.unmask_args({"exclude": [token]})["exclude"] == [SCAN]
    # and the restored value drives the skill: the scanner is then left out by the caller
    again = await run(exclude=unmask.unmask_args({"exclude": [token]})["exclude"])
    assert excl(again, SCAN)["reason"] == "caller_exclude" and SCAN not in ips(again)


async def test_classification_uses_plaintext_even_when_the_masked_token_looks_otherwise(
    faz,
) -> None:
    engine = FPEEngine(KEY)

    def token_public(plain: str) -> bool:
        return ac.classify_address(engine.mask_ip(plain))[0] == "public"

    private_looks_public = next(
        f"10.0.{i // 250}.{i % 250 + 1}"
        for i in range(2000)
        if token_public(f"10.0.{i // 250}.{i % 250 + 1}")
    )
    public_looks_private = next(
        f"8.8.{i // 250}.{i % 250 + 1}"
        for i in range(2000)
        if not token_public(f"8.8.{i // 250}.{i % 250 + 1}")
        and f"8.8.{i // 250}.{i % 250 + 1}" not in (SCAN,)
    )
    faz.rows = [
        *many(80, START + 60, private_looks_public),
        *many(80, START + 400, public_looks_private),
    ]
    res = await run()
    assert ips(res) == [public_looks_private]
    assert excl(res, private_looks_public)["reason"] == "non_public"
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(res)
    assert public_looks_private not in json.dumps(masked)
    assert masked["candidates"][0]["srcip"] != public_looks_private


async def test_the_summary_and_warnings_carry_no_address(faz) -> None:
    res = await run()
    text = "\n".join(
        res["summary"] + res["warnings"] + [r for c in res["candidates"] for r in c["reasons"]]
    )
    for plain in (SCAN, UDP_SRC, CDN_P, MONITOR):
        assert plain not in text
    for c in res["candidates"]:
        assert SCAN not in "".join(s["query"] for s in c["signals"])


# ------------------------------------------------------- result cap


async def test_the_result_cap_trims_and_everything_derived_agrees(faz, monkeypatch) -> None:
    faz.rows = [
        *faz.rows,
        *[r for i in range(60) for r in many(2, START + 5000 + i * 10, f"10.7.{i}.1")],
        *[r for i in range(6) for r in many(3, START + 9000 + i * 10, f"11.0.0.{i + 1}")],
    ]
    s = get_settings()
    monkeypatch.setattr(s, "FAZ_ABUSE_MIN_DENIED", 1)
    full = await run()
    assert full["excluded_total"] >= 60
    assert full["excluded_trimmed"] == full["excluded_total"] - 50  # the listing limit only
    assert not any("dropped to fit FAZ_MAX_RESULT_BYTES" in w for w in full["warnings"])
    assert full["partial"] is True  # the logging gap, not the listing limit
    assert len(full["candidates"]) >= 3
    size = len(json.dumps(full, separators=(",", ":")))
    for cap_bytes, expect in ((int(size / 0.8) - 3000, "excluded"), (9000, "candidates")):
        monkeypatch.setattr(s, "FAZ_MAX_RESULT_BYTES", cap_bytes)
        res = await run()
        assert res["excluded_trimmed"] > full["excluded_trimmed"] or res["candidates_trimmed"] > 0
        if expect == "candidates":
            assert res["candidates_trimmed"] > 0
        assert res["candidates_total"] == len(full["candidates"])
        assert res["candidates_trimmed"] == res["candidates_total"] - len(res["candidates"])
        assert res["excluded_total"] == full["excluded_total"]
        assert res["excluded_trimmed"] == res["excluded_total"] - len(res["excluded"])
        # everything derived comes from what remains
        assert res["counts"] == {
            b: sum(c["band"] == b for c in res["candidates"]) for b in ("high", "medium", "low")
        }
        assert [c["rank"] for c in res["candidates"]] == list(range(1, len(res["candidates"]) + 1))
        assert res["summary"][0].startswith(f"{len(res['candidates'])} candidate(s) ranked")
        assert res["partial"] is True
        assert any("dropped to fit FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])
        assert any(line.startswith("trimmed to the result cap") for line in res["summary"])
        if res["candidates_trimmed"] == 0 or len(res["candidates"]) > 1:
            assert len(json.dumps(res, separators=(",", ":"))) <= int(cap_bytes * 0.8)
        # the highest-ranked candidates are the ones kept
        assert ips(res) == ips(full)[: len(res["candidates"])]


async def test_an_untrimmed_result_is_not_partial_for_trimming(faz) -> None:
    faz.rows = [*faz.rows, *fill_gap()]
    res = await run()
    assert res["candidates_trimmed"] == 0 and res["excluded_trimmed"] == 0
    assert not any("FAZ_MAX_RESULT_BYTES" in w for w in res["warnings"])


# ------------------------------------------------------- params, settings, catalogue


async def test_the_params_are_validated(faz) -> None:
    out = await run_raw(group="/24")
    assert out[
        "status"
    ] == "error" and "no measured FortiAnalyzer filter selects a subnet" in json.dumps(out)
    out = await run_raw(last_hours=6)  # window given too
    assert out["status"] == "error" and "mutually exclusive" in json.dumps(out)
    out = await run_raw(window="24-hour")
    assert out["status"] == "error" and "start|end" in json.dumps(out)
    for bad in ({"top_n": 0}, {"top_n": 51}, {"query_budget": 23}, {"group": "asn"}):
        assert (await run_raw(**bad))["status"] == "error"
    res = await run_skill("abuse_candidates", {"adom": "acme", "last_hours": 6})
    assert res["result"]["window"]["start"] == "2024-03-01 18:00:00"
    default = await run_skill("abuse_candidates", {"adom": "acme"})
    assert default["result"]["window"]["elapsed_hours"] == 24.0  # FAZ_ABUSE_WINDOW_HOURS


async def test_the_device_scope_reaches_the_queries(faz) -> None:
    res = await run(device=DEV2)
    assert res["scope"]["device_scoped"] is True and DEV2 not in json.dumps(res)
    assert all(q.get("device") for q in faz.searches())


async def test_the_skill_issues_no_write(faz) -> None:
    await run()
    assert {n for n, _ in faz.calls} <= {
        "logsearch_start", "logsearch_fetch", "logsearch_cancel", "get_logstats",
        "get_logfiles_state", "fortiview_run", "fortiview_fetch",
    }  # fmt: skip


def test_the_skill_is_in_the_catalogue() -> None:
    spec = SKILLS["abuse_candidates"]
    assert spec.tier == "analysis" and "Read-only" in spec.description


def test_settings_defaults() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local")
    assert (
        s.FAZ_ABUSE_WINDOW_HOURS, s.FAZ_ABUSE_MIN_DENIED, s.FAZ_ABUSE_PERSISTENCE_SUBWINDOWS,
        s.FAZ_ABUSE_BAND_HIGH, s.FAZ_ABUSE_BAND_MEDIUM,
    ) == (168, 50, 7, 60, 35)  # fmt: skip
    for name in (
        "FAZ_ABUSE_OWN_RANGES", "FAZ_ABUSE_CUSTOMER_RANGES", "FAZ_ABUSE_PARTNER_RANGES",
        "FAZ_ABUSE_ALLOWLIST", "FAZ_ABUSE_CDN_RANGES",
    ):  # fmt: skip
        assert getattr(s, name) == []


def test_range_lists_parse_normalise_and_validate() -> None:
    s = Settings(
        FORTIANALYZER_HOST="x.local",
        FAZ_ABUSE_ALLOWLIST=" 8.8.8.8, 192.0.2.7/24 ,8.8.8.8",
        FAZ_ABUSE_CDN_RANGES="2001:db8::/32",
    )
    assert s.FAZ_ABUSE_ALLOWLIST == ["8.8.8.8/32", "192.0.2.0/24"]
    assert s.FAZ_ABUSE_CDN_RANGES == ["2001:db8::/32"]
    with pytest.raises(ValidationError, match="'not-a-range' is not an IP address or CIDR"):
        Settings(FORTIANALYZER_HOST="x.local", FAZ_ABUSE_OWN_RANGES="1.1.1.1,not-a-range")
    with pytest.raises(ValidationError, match="more than 500 entries"):
        Settings(
            FORTIANALYZER_HOST="x.local",
            FAZ_ABUSE_PARTNER_RANGES=",".join(f"10.{i // 250}.{i % 250}.0/24" for i in range(501)),
        )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("FAZ_ABUSE_WINDOW_HOURS", 0),
        ("FAZ_ABUSE_WINDOW_HOURS", 721),
        ("FAZ_ABUSE_MIN_DENIED", 0),
        ("FAZ_ABUSE_PERSISTENCE_SUBWINDOWS", 2),
        ("FAZ_ABUSE_PERSISTENCE_SUBWINDOWS", 25),
        ("FAZ_ABUSE_BAND_HIGH", 1),
        ("FAZ_ABUSE_BAND_MEDIUM", 0),
    ],
)
def test_numeric_settings_are_bounded(name: str, value: int) -> None:
    with pytest.raises(ValidationError):
        Settings(FORTIANALYZER_HOST="x.local", **{name: value})


def test_the_medium_band_must_be_below_the_high_band() -> None:
    with pytest.raises(ValidationError, match="FAZ_ABUSE_BAND_MEDIUM must be less than"):
        Settings(FORTIANALYZER_HOST="x.local", FAZ_ABUSE_BAND_HIGH=40, FAZ_ABUSE_BAND_MEDIUM=40)
    assert Settings(FORTIANALYZER_HOST="x.local", FAZ_ABUSE_BAND_HIGH=41).FAZ_ABUSE_BAND_HIGH == 41


# ------------------------------------------------------- guards behind the guards


async def test_a_non_public_address_is_dropped_even_if_the_exclusion_step_failed(
    faz, monkeypatch
) -> None:
    monkeypatch.setattr(ac.ExclusionRules, "reason", lambda self, value: None)
    faz.rows = [*faz.rows, *many(200, START + 30, "10.9.9.9"), *many(200, START + 50, "100.64.0.9")]
    res = await run()
    assert all(ac.classify_address(c["srcip"])[0] == "public" for c in res["candidates"])
    assert "10.9.9.9" not in ips(res) and "100.64.0.9" not in ips(res)
    guarded = [e for e in res["excluded"] if e["detail"] == "guard"]
    assert {e["srcip"] for e in guarded} == {"10.9.9.9", "100.64.0.9"}
    assert res["excluded_counts"]["non_public"] == 2


async def test_a_measured_zero_denied_count_is_below_the_threshold_not_a_candidate(
    faz, monkeypatch
) -> None:
    real = ac.run_count_matrix

    async def zero(candidates, others, **kw):
        out = await real(candidates, others, **kw)
        for row in out["counts"]:
            row["total"], row["is_exact"] = 0, True
        return out

    monkeypatch.setattr(ac, "run_count_matrix", zero)
    res = await run()
    assert res["candidates"] == [] and res["below_threshold"]["count"] == 2


def _signals(**available: bool) -> dict[str, ac.AbuseSignal]:
    out = {}
    for id_, w in ac.WEIGHTS.items():
        out[id_] = ac.AbuseSignal(
            id=id_, kind=ac.KINDS[id_], available=available.get(id_, True), exactness="exact",
            coverage="covered", query="q", window="w", weight=w, subscore=1.0,
        )  # fmt: skip
    return out


def test_an_unavailable_signal_contributes_nothing_even_with_a_subscore() -> None:
    kw = {"udp_only": False, "high": 60, "medium": 35, "providers_failed": False}
    full = ac.score_candidate("8.8.8.8", _signals(), **kw)
    lost = ac.score_candidate("8.8.8.8", _signals(destinations=False, reputation=False), **kw)
    by_id = {s.id: s for s in lost.signals}
    assert by_id["destinations"].points == 0.0 and by_id["destinations"].fired is False
    assert "breadth" not in lost.classes_fired and "breadth" in full.classes_fired
    assert lost.score == pytest.approx(full.score - 20 - 10, abs=0.011)
    assert lost.score_possible == full.score_possible - 30
    # every other signal scores exactly as before: nothing is renormalised
    for s in lost.signals:
        if s.id not in ("destinations", "reputation"):
            assert s.points == next(f for f in full.signals if f.id == s.id).points
