from unittest.mock import AsyncMock

import pytest

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.utils.config import get_settings


@pytest.mark.asyncio
async def test_masked_mixed_batch(monkeypatch):
    from fortianalyzer_mcp.enrichment import providers

    monkeypatch.setattr(get_settings(), "FAZ_ABUSE_OWN_RANGES", ["9.9.9.0/24"])

    class Fixture:
        name = "fixture34"
        kind = "offline"
        data = "asn"
        licence_note = attribution = "fixture"

        def enabled(self):
            return True

        lookup = AsyncMock(side_effect=lambda ips: {ip: {"asn": 64512} for ip in ips})

    monkeypatch.setattr(providers, "offline_providers", lambda: [Fixture()])
    engine = FPEEngine("0" * 32, accept_v1_tokens=False)
    masker = OutputMasker(engine)
    plain = ["10.1.2.3", "9.9.9.9", "8.8.8.8"]
    tokens = [masker.mask_result({"ip": ip})["ip"] for ip in plain]
    args = ArgUnmasker(engine).unmask_args(
        {
            "params": {
                "ips": [*tokens, "bad", "ip4-ffff-invalid", tokens[-1]],
                "adom": "acme",
                "include_faz_verdicts": False,
            }
        }
    )
    assert args["params"]["ips"][:3] == plain
    out = await run_skill("enrich_ips", args["params"])
    assert out["status"] == "success", out
    assert out["schema_version"] == 1
    rows = masker.mask_result(out)["result"]["rows"]
    assert [r["classification"] for r in rows] == [
        "private",
        "own_range",
        "public",
        "invalid",
        "invalid",
        "public",
    ]
    assert rows[2]["ip"] == tokens[-1]
    assert rows[2]["results"]["fixture34"]["asn"] == 64512
    assert not any(ip in str(rows) for ip in plain)
    assert [str(ip) for ip in Fixture.lookup.await_args.args[0]] == ["8.8.8.8"]


@pytest.mark.asyncio
async def test_stored_evidence(monkeypatch):
    read = AsyncMock(
        side_effect=[
            {
                "status": "success",
                "data": [
                    {"value": "1.1.1.1", "enrichment-reputation": "Good"},
                    {
                        "value": "8.8.4.4",
                        "enrichment-reputation": "Suspicious",
                        "enrichment-confidence": 80,
                    },
                ],
            },
            {"status": "error", "message": "sensitive"},
        ]
    )
    monkeypatch.setattr("fortianalyzer_mcp.tools.soar_tools.get_indicator_enrichment", read)
    result = await run_skill(
        "enrich_ips",
        {
            "ips": ["8.8.4.4", "8.8.4.4", "1.1.1.1", "10.0.0.2", "::ffff:8.8.4.4"],
            "adom": "acme",
            "providers": [],
        },
    )
    first, duplicate, failed, private, mapped = result["result"]["rows"]
    assert read.await_count == 2 and all(c.kwargs["adom"] == "acme" for c in read.await_args_list)
    assert first == duplicate and first["faz"]["soar"]["verdict"] == "Suspicious"
    assert first["faz"]["soar"]["confidence"] == 80
    assert not first["faz"]["ioc_hits"]["available"]
    assert failed["faz"]["soar"] == "unavailable" and "sensitive" not in str(result)
    assert private["faz"] is mapped["faz"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("ips", [[], ["1.1.1.1"] * 101, [123]])
async def test_bad_batch(ips):
    assert (await run_skill("enrich_ips", {"ips": ips}))["error"] == "invalid_skill_params"


@pytest.mark.asyncio
async def test_unknown_provider_refused_before_soar(monkeypatch):
    read = AsyncMock()
    monkeypatch.setattr("fortianalyzer_mcp.tools.soar_tools.get_indicator_enrichment", read)
    out = await run_skill("enrich_ips", {"ips": ["8.8.8.8"], "providers": ["typo"]})
    assert out["error"] == "invalid_skill_params"
    read.assert_not_called()


@pytest.mark.asyncio
async def test_legacy_ambiguity_refused(monkeypatch):
    monkeypatch.setattr(get_settings(), "MASKING_ENABLED", True)
    monkeypatch.setattr(get_settings(), "FAZ_MASKING_ACCEPT_V1_TOKENS", True)
    out = await run_skill("enrich_ips", {"ips": ["10.1.2.3"]})
    assert out["error"] == "invalid_skill_params"
    assert "FAZ_MASKING_ACCEPT_V1_TOKENS" in out["message"]
