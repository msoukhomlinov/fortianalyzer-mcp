"""Provider privacy boundary. No connector in this suite needs a network."""

import asyncio
import inspect
import json
import socket
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from types import SimpleNamespace
from typing import Any

import pytest

from fortianalyzer_mcp import audit, enrichment
from fortianalyzer_mcp.enrichment import IP, enrich
from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.utils.config import get_settings


@dataclass
class FakeTransport:
    name: str = "fake"
    kind: str = "offline"
    data: str = "geo"
    licence_note: str = "synthetic"
    attribution: str = "Synthetic records"
    cache_version: str = "1"
    seen: list[IP] = field(default_factory=list)
    response: dict[str, Any] = field(default_factory=lambda: {"country_code": "AU"})

    def enabled(self) -> bool:
        return True

    async def lookup(self, ips: list[IP]) -> dict[IP, dict[str, Any]]:
        self.seen.extend(ips)
        return dict.fromkeys(ips, self.response)


@pytest.fixture(autouse=True)
def clean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(enrichment, "_CACHE", enrichment.OrderedDict())
    monkeypatch.setattr(enrichment, "_BUCKETS", {})
    monkeypatch.setattr(get_settings(), "FAZ_ENRICH_ENABLED", True)
    monkeypatch.setattr(get_settings(), "FAZ_OWN_RANGES", [])
    monkeypatch.setattr(get_settings(), "FAZ_ABUSE_OWN_RANGES", ["8.8.8.0/24"])
    monkeypatch.setattr(get_settings(), "FAZ_ABUSE_CUSTOMER_RANGES", ["2606:4700::/32"])
    monkeypatch.delenv("FAZ_ENRICH_FAKE", raising=False)
    monkeypatch.delenv("FAZ_ENRICH_FAKE_KEY", raising=False)


@pytest.mark.parametrize("kind", ["offline", "online_keyless", "online_keyed"])
async def test_only_canonical_public_addresses_reach_transport(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    monkeypatch.setenv("FAZ_ENRICH_FAKE", "true")
    monkeypatch.setenv("FAZ_ENRICH_FAKE_KEY", "fake-secret")
    provider = FakeTransport(kind=kind)
    # Independent range table. Probe boundaries and an interior address of every block.
    ranges = """
    0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
    192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24
    192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24
    224.0.0.0/4 240.0.0.0/4 ::/96 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48
    100::/64 100:0:0:1::/64 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48
    3fff::/20 5f00::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8
    """
    blocked = [
        str(ip)
        for cidr in ranges.split()
        for net in [ip_network(cidr)]
        for ip in (net[0], net[net.num_addresses // 2], net[-1])
    ]
    blocked += [
        "192.0.0.9",
        "192.0.0.10",
        "2001:1::1",
        "2001:3::1",
        "::ffff:10.1.2.3",
        "2002:0a00:0001::1",
        "2001:0:a00:1::f5ff:fffe",
        "64:ff9b::a00:1",
    ]
    for start in range(0, len(blocked), 50):
        out = await enrich(blocked[start : start + 50], providers=[provider], adom="acme")
        assert all(r["not_enriched_reason"] == "private" for r in out["rows"])
    assert not provider.seen
    bad = [
        "user",
        "fqdn.example",
        "https://example.org/",
        "1.1.1.1:443",
        "1.1.1.1/32",
        "2001:4860::1%en0",
        "1.1.1.1\n",
        1,
        None,
    ]
    out = await enrich(
        [*bad, "8.8.8.8", "2606:4700::1111", "1.1.1.1", "2001:4860:4860::8888", "1.1.1.1"],
        providers=[provider],
        adom="acme",
    )
    assert [r["classification"] for r in out["rows"]] == ["invalid"] * len(bad) + [
        "own_range"
    ] * 2 + ["public"] * 3
    assert all(r["ip"] is None for r in out["rows"][: len(bad)])
    assert provider.seen == [IPv4Address("1.1.1.1"), IPv6Address("2001:4860:4860::8888")]
    assert out["attribution"] == [provider.attribution] and out["providers_used"] == ["fake"]


async def test_default_offline_is_socket_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    attempted = []

    def fail(*args: Any, **kwargs: Any) -> None:
        attempted.append(True)
        raise AssertionError("outbound access")

    for method in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, method, fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)

    class Network(FakeTransport):
        async def lookup(self, ips: list[IP]) -> dict[IP, dict[str, Any]]:
            socket.getaddrinfo("provider.invalid", 443)
            return {}

    assert type(get_settings()).model_fields["FAZ_ENRICH_ENABLED"].default is True
    for kind in ("online_keyless", "online_keyed"):
        out = await enrich(
            ["1.1.1.1"], providers=[Network(kind=kind)], adom="root", selected=["fake"]
        )
        assert out["disabled"] == {"fake": "disabled"} and not out["providers_used"]
    assert not attempted


async def test_masked_inputs_and_projected_output() -> None:
    engine = FPEEngine("0" * 32, accept_v1_tokens=False)
    tokens = [OutputMasker(engine).mask_result({"ip": ip})["ip"] for ip in ("10.0.0.1", "1.1.1.1")]
    unmasked = ArgUnmasker(engine).unmask_args({"ips": tokens})
    fake = FakeTransport(
        response={
            "country": "A\nU",
            "asn": 123,
            "asn_org": "Example",
            "prefix_length": 24,
            "startAddress": "1.1.1.0",
            "endAddress": "1.1.1.255",
            "hostnames": ["internal.example"],
            "cidr": "1.1.1.0/24",
            "rdns": "private.example",
        }
    )
    out = await enrich([*unmasked["ips"], tokens[0] + "broken"], providers=[fake], adom="a")
    assert fake.seen == [ip_address("1.1.1.1")]
    assert [r["classification"] for r in out["rows"]] == ["private", "public", "invalid"]
    masked = OutputMasker(engine).mask_result(out)
    assert [r["ip"] for r in masked["rows"]] == [*tokens, None]
    assert masked["rows"][1]["results"]["fake"] == {
        "country": "AU",
        "asn": 123,
        "asn_org": "Example",
        "prefix_length": 24,
    }


@pytest.mark.parametrize(
    "data,days", [("geo", 7), ("asn", 7), ("rdap", 7), ("reputation", 1), ("list_membership", None)]
)
async def test_cache_partition_expiry_and_refresh(
    monkeypatch: pytest.MonkeyPatch, data: str, days: int | None
) -> None:
    clock = SimpleNamespace(monotonic=lambda: 0)
    monkeypatch.setattr(enrichment, "time", clock)
    provider = FakeTransport(data=data)

    async def read(adom: str = "a") -> dict[str, Any]:
        return await enrich(["1.1.1.1"], providers=[provider], adom=adom)

    first = await read()
    first["rows"][0]["results"]["fake"]["country_code"] = "BAD"
    second = await read()
    assert second["cache_hits"] == 1 and len(provider.seen) == 1
    assert second["rows"][0]["results"]["fake"]["country_code"] == "AU"
    assert (await read("b"))["cache_hits"] == 0
    assert "1.1.1.1" not in repr(enrichment._CACHE)
    clock.monotonic = lambda: (days or 200) * 86400
    assert (await read())["cache_hits"] == int(days is None)
    provider.cache_version = "2"
    assert (await read())["cache_hits"] == 0


async def test_quota_per_provider_and_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = SimpleNamespace(monotonic=lambda: 0, time=lambda: 0)
    monkeypatch.setattr(enrichment, "time", clock)
    monkeypatch.setattr(get_settings(), "FAZ_ENRICH_PER_MINUTE", 1)
    monkeypatch.setattr(get_settings(), "FAZ_ENRICH_DAILY_QUOTA", 2)
    monkeypatch.setenv("FAZ_ENRICH_FAKE", "true")
    monkeypatch.setenv("FAZ_ENRICH_OTHER", "true")
    fake = FakeTransport(kind="online_keyless")
    other = FakeTransport(name="other", kind="online_keyless")

    async def read(*ips: str) -> dict[str, Any]:
        return await enrich(list(ips), providers=[fake], adom="a")

    limited = await read("1.1.1.1", "9.9.9.9")
    assert limited["rows"][1]["results"]["fake"] == {"error": "provider_quota_exhausted"}
    assert (await read("1.1.1.1"))["cache_hits"] == 1
    assert (await read("9.9.9.9"))["quota_state"]["fake"] == "provider_quota_exhausted"
    assert len(fake.seen) == 1
    await enrich(["9.9.9.9"], providers=[other], adom="a")
    assert len(other.seen) == 1
    clock.monotonic = lambda: 60
    assert (await read("9.9.9.9"))["quota_state"]["fake"] == "ok"
    clock.monotonic = lambda: 120
    assert (await read("1.0.0.1"))["quota_state"]["fake"] == "provider_quota_exhausted"
    clock.time = lambda: 86400
    assert (await read("1.0.0.1"))["quota_state"]["fake"] == "ok"
    assert len(fake.seen) == 3


async def test_failures_isolated_and_secret_never_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "KEY-NOT-FOR-LOGS"
    monkeypatch.setenv("FAZ_ENRICH_FAKE", "true")
    monkeypatch.setattr(get_settings(), "FAZ_ENRICH_TIMEOUT", 0.01)

    class Failed(FakeTransport):
        async def lookup(self, ips: list[IP]) -> dict[IP, dict[str, Any]]:
            raise RuntimeError(secret)

    class Slow(FakeTransport):
        async def lookup(self, ips: list[IP]) -> dict[IP, dict[str, Any]]:
            await asyncio.sleep(2)
            return {}

    failed = Failed(kind="online_keyed")
    out = await enrich(["1.1.1.1"], providers=[failed], adom="root")
    assert out["disabled"] == {"fake": "not_configured"}
    monkeypatch.setenv("FAZ_ENRICH_FAKE_KEY", secret)
    call = audit._begin("fortianalyzer_skill", "read", inspect.signature(enrich), (), {})
    token = audit.CALL.set(call)
    try:
        out = await enrich(
            ["1.1.1.1"],
            providers=[
                failed,
                Slow("slow"),
                FakeTransport("bad", response={"asn": True}),
                FakeTransport("huge", response={"country": "a" * 161}),
                FakeTransport("ok"),
            ],
            adom="root",
        )
    finally:
        audit.CALL.reset(token)
    result = out["rows"][0]["results"]
    assert result["fake"] == {"error": "provider_failed"}
    assert result["slow"] == {"error": "provider_timeout"}
    assert result["bad"] == result["huge"] == {"error": "invalid_response"}
    assert result["ok"] == {"country_code": "AU"}
    record = audit.build(call, "final", {"result": out})
    assert record["providers"] == ["fake", "slow", "bad", "huge", "ok"]
    assert "1.1.1.1" not in json.dumps(record)
    assert secret not in str((out, record, caplog.text))


async def test_both_own_range_names_are_additive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAZ_OWN_RANGES", "9.9.9.0/24")
    monkeypatch.setenv("FAZ_ABUSE_OWN_RANGES", "8.8.8.8")
    settings = type(get_settings())(FORTIANALYZER_HOST="test.invalid")
    monkeypatch.setattr(enrichment, "get_settings", lambda: settings)
    fake = FakeTransport()
    out = await enrich(["9.9.9.9", "8.8.8.8", "1.1.1.1"], providers=[fake], adom="a")
    assert [row["classification"] for row in out["rows"]] == ["own_range", "own_range", "public"]
    assert fake.seen == [ip_address("1.1.1.1")]


async def test_mapped_ipv6_does_not_inherit_ipv4_results() -> None:
    fake = FakeTransport()
    out = await enrich(["1.1.1.1", "::ffff:1.1.1.1"], providers=[fake], adom="test")
    public, mapped = out["rows"]
    assert public["results"] and not mapped["results"]
    assert (
        ip_address(mapped["ip"]) == IPv6Address("::ffff:1.1.1.1")
        and mapped["classification"] == "private"
    )
    assert fake.seen == [IPv4Address("1.1.1.1")]


async def test_general_enable_flag_is_not_an_online_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAZ_ENRICH_ENABLED", "true")
    fake = FakeTransport(name="enabled", kind="online_keyless")
    out = await enrich(["1.1.1.1"], providers=[fake], adom="test")
    assert not fake.seen and out["disabled"] == {"enabled": "disabled"}
