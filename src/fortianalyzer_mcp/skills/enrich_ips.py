"""Read local IP evidence and stored SOAR records independently."""

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from fortianalyzer_mcp.skills.handlers import SkillParamError, _call, _gather_bounded, _records
from fortianalyzer_mcp.utils.config import get_settings
from fortianalyzer_mcp.utils.errors import ValidationError
from fortianalyzer_mcp.utils.validation import get_default_adom, validate_adom


class EnrichParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    adom: str | None = None
    ips: list[Annotated[str, Field(max_length=256)]] = Field(min_length=1, max_length=100)
    providers: list[Annotated[str, Field(pattern=r"^[a-z0-9_]{1,48}$")]] | None = Field(
        default=None, max_length=32
    )
    include_faz_verdicts: bool = True


class Evidence(BaseModel):
    ip: str | None
    classification: Literal["private", "own_range", "invalid", "public"]
    not_enriched_reason: str | None
    results: dict[str, dict[str, Any]]
    faz: dict[str, Any] | None = None


class EnrichResult(BaseModel):
    rows: list[Evidence]
    providers_used: list[str]
    attribution: list[str]
    cache_hits: int
    quota_state: dict[str, str]
    disabled: dict[str, str]
    warnings: list[str] = Field(default_factory=lambda: ["Reputation is evidence, not a verdict."])


async def _stored(ip: str, adom: str) -> dict[str, Any]:
    from fortianalyzer_mcp.tools.soar_tools import get_indicator_enrichment

    response, _ = await _call(
        get_indicator_enrichment, indicator_value=ip, indicator_type="IP", adom=adom
    )
    evidence: dict[str, Any] = {
        "ioc_hits": {"available": False, "reason": "No verified per-IP FortiGuard hit reader."},
        "soar": "unavailable" if response is None else "no_match",
    }
    for row in _records((response or {}).get("data")):
        if row.get("value") != ip or str(row.get("type", "IP")).lower() != "ip":
            continue
        reputation = row.get("enrichment-reputation")
        confidence = row.get("enrichment-confidence")
        evidence["soar"] = {
            "verdict": reputation
            if reputation in ("Good", "Suspicious", "Malicious", "NoReputationAvailable")
            else "unknown",
            "confidence": confidence
            if type(confidence) is int and 0 <= confidence <= 100
            else None,
            "freshness": "stored, age unknown",
        }
        break
    return evidence


async def run_enrich_ips(params: EnrichParams) -> EnrichResult:
    from fortianalyzer_mcp.enrichment import enrich
    from fortianalyzer_mcp.enrichment.providers import offline_providers

    settings = get_settings()
    if settings.MASKING_ENABLED and settings.FAZ_MASKING_ACCEPT_V1_TOKENS:
        raise SkillParamError(
            "Enrichment requires FAZ_MASKING_ACCEPT_V1_TOKENS=false because legacy tokens look like real addresses."
        )
    try:
        adom = validate_adom(params.adom or get_default_adom())
    except ValidationError as exc:
        raise SkillParamError("Invalid ADOM name") from exc
    providers = offline_providers()
    if params.providers and set(params.providers).difference(p.name for p in providers):
        raise SkillParamError("Unknown provider. See guide enrich-ips for source names.")
    result = EnrichResult.model_validate(
        await enrich(params.ips, providers=providers, selected=params.providers, adom=adom)
    )
    if params.include_faz_verdicts:
        public = list(
            dict.fromkeys(
                row.ip for row in result.rows if row.ip and row.classification == "public"
            )
        )
        stored = await _gather_bounded([_stored(ip, adom) for ip in public])
        by_ip = dict(zip(public, stored, strict=True))
        for row in result.rows:
            if row.ip and row.classification == "public":
                row.faz = by_ip.get(row.ip)
    return result
