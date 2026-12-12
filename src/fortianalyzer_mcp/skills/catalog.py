"""Skill catalogue: the dispatcher's registry of available skills.

Each entry binds a skill id to its tier, description, parameter model,
output model, and handler. Adding a skill is adding an entry here (plus
its models/handler) — the tool surface never grows.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from fortianalyzer_mcp.skills import (
    abuse_candidates,
    auth_anomalies,
    compare,
    config_changes,
    enrich_ips,
    handlers,
    policy_hygiene,
    posture,
    posture_security,
    vpn_health,
)
from fortianalyzer_mcp.skills.handoff import InvestigateOutput
from fortianalyzer_mcp.skills.models import (
    AbuseCandidatesParams,
    AbuseCandidatesResult,
    AlertRulesParams,
    AlertRulesResult,
    AppUsageParams,
    AppUsageResult,
    AssetLookupParams,
    AssetLookupResult,
    AuthAnomaliesParams,
    AuthAnomaliesResult,
    CompareWindowsParams,
    CompareWindowsResult,
    DeepInvestigateParams,
    DeepInvestigation,
    HuntParams,
    HuntResult,
    IdentityLookupParams,
    IdentityLookupResult,
    IdentityProfileParams,
    IdentityProfileResult,
    IncidentsParams,
    IncidentsResult,
    IncidentSummary,
    IncidentSummaryParams,
    InvestigateParams,
    LogHealthParams,
    LogHealthResult,
    LogSearchParams,
    LogSearchResult,
    NetworkContextParams,
    NetworkContextResult,
    PostureHealthParams,
    PostureHealthResult,
    PostureSecurityParams,
    PostureSecurityResult,
    ReportsParams,
    ReportsResult,
    RiskAssessmentParams,
    RiskAssessmentResult,
    ThreatIntelParams,
    ThreatIntelResult,
    TriageParams,
    TriageResult,
    VpnHealthParams,
    VpnHealthResult,
)


@dataclass(frozen=True)
class SkillSpec:
    """One skill's contract and implementation."""

    id: str
    tier: str  # "data_access" | "enrichment" | "analysis"
    description: str
    params_model: type[BaseModel]
    output_model: type[BaseModel]
    handler: Callable[[Any], Awaitable[BaseModel]]
    effect: str = "read"  # "read" | "write"; dispatch routes by it


SKILLS: dict[str, SkillSpec] = {
    spec.id: spec
    for spec in (
        SkillSpec(
            id="incidents",
            tier="data_access",
            description="Security incidents in a time window, each with "
            "best-effort correlated alerts.",
            params_model=IncidentsParams,
            output_model=IncidentsResult,
            handler=handlers.run_incidents,
        ),
        SkillSpec(
            id="reports",
            tier="data_access",
            description="List generated reports, or fetch one report by task ID "
            "in PDF/HTML/CSV/XML.",
            params_model=ReportsParams,
            output_model=ReportsResult,
            handler=handlers.run_reports,
        ),
        SkillSpec(
            id="log_search",
            tier="data_access",
            description="Filter-based log search returning verbatim log rows "
            "(one slot-bounded search).",
            params_model=LogSearchParams,
            output_model=LogSearchResult,
            handler=handlers.run_log_search,
        ),
        SkillSpec(
            id="asset_lookup",
            tier="data_access",
            description="Endpoint (asset) profiles from the UEBA inventory, each "
            "with attributed CVE records and severity counts. Requires UEBA.",
            params_model=AssetLookupParams,
            output_model=AssetLookupResult,
            handler=handlers.run_asset_lookup,
        ),
        SkillSpec(
            id="identity_lookup",
            tier="data_access",
            description="End-user identity records from the UEBA directory "
            "(groups, VPN IP, seen window; extended adds contact fields). "
            "Requires UEBA.",
            params_model=IdentityLookupParams,
            output_model=IdentityLookupResult,
            handler=handlers.run_identity_lookup,
        ),
        SkillSpec(
            id="alert_rules",
            tier="data_access",
            description="The appliance's detection-rule catalogue: basic and "
            "correlation alert handlers with their per-rule severity, filters, "
            "groupby and tags.",
            params_model=AlertRulesParams,
            output_model=AlertRulesResult,
            handler=handlers.run_alert_rules,
        ),
        SkillSpec(
            id="enrich_ips",
            tier="enrichment",
            description="Classify up to 100 IPs and return local country, ASN and list evidence alongside stored SOAR verdicts. Only public non-owned addresses are looked up.",
            params_model=enrich_ips.EnrichParams,
            output_model=enrich_ips.EnrichResult,
            handler=enrich_ips.run_enrich_ips,
        ),
        SkillSpec(
            id="threat_intel",
            tier="enrichment",
            description="Per-indicator reputation enrichment (IP/URL/Domain): stored "
            "SOAR verdict, confidence and status for explicit indicators or those "
            "linked to an alert/incident, plus the threat-landscape context. "
            "Reads stored enrichment only. Requires SOAR.",
            params_model=ThreatIntelParams,
            output_model=ThreatIntelResult,
            handler=handlers.run_threat_intel,
        ),
        SkillSpec(
            id="identity_profile",
            tier="enrichment",
            description="Context bundle for one user: the UEBA identity record, "
            "the user's associated endpoints, and recent auth-failure/VPN event "
            "activity. Requires UEBA; the activity search uses one logview "
            "search slot.",
            params_model=IdentityProfileParams,
            output_model=IdentityProfileResult,
            handler=handlers.run_identity_profile,
        ),
        SkillSpec(
            id="app_usage",
            tier="enrichment",
            description="Application usage profile for a time window: top "
            "applications, top websites, top cloud applications (shadow-IT "
            "signal), and DLP events. Each section degrades independently.",
            params_model=AppUsageParams,
            output_model=AppUsageResult,
            handler=handlers.run_app_usage,
        ),
        SkillSpec(
            id="network_context",
            tier="enrichment",
            description="Network-layer context bundle for a time window: top "
            "destinations, top sources, top destination countries (geo), and "
            "site-to-site IPsec tunnels — each section best-effort.",
            params_model=NetworkContextParams,
            output_model=NetworkContextResult,
            handler=handlers.run_network_context,
        ),
        SkillSpec(
            id="risk_assessment",
            tier="enrichment",
            description="Transparent composite 0-100 risk score for one endpoint "
            "or end-user over three dimensions (CVE severity counts, threat "
            "detections, auth failures), exposing every raw input, subscore, "
            "weight and band. A dimension that cannot be read is left out of "
            "the composite and named. Requires UEBA.",
            params_model=RiskAssessmentParams,
            output_model=RiskAssessmentResult,
            handler=handlers.run_risk_assessment,
        ),
        SkillSpec(
            id="triage",
            tier="analysis",
            description="Rapid triage of one alert or incident: subject, triggering "
            "logs, related objects, context stats, and a deterministic "
            "severity-derived assessment.",
            params_model=TriageParams,
            output_model=TriageResult,
            handler=handlers.run_triage,
        ),
        SkillSpec(
            id="incident_summary",
            tier="analysis",
            description="Structured investigation summary for one incident: related "
            "alerts with evidence logs, threat landscape, and a derived timeline.",
            params_model=IncidentSummaryParams,
            output_model=IncidentSummary,
            handler=handlers.run_incident_summary,
        ),
        SkillSpec(
            id="investigate",
            tier="analysis",
            description="Consolidated investigation of one alert or incident, "
            "composed from existing skills: triage evidence + assessment, the "
            "deep incident summary, linked-indicator reputation enrichment "
            "(requires SOAR), and UEBA asset/identity context for entities "
            "the subject carries — each section degrading independently. "
            "Use format=handoff for a shift note.",
            params_model=InvestigateParams,
            output_model=InvestigateOutput,
            handler=handlers.run_investigate,
        ),
        SkillSpec(
            id="hunt",
            tier="analysis",
            description="Proactive hunt: sweep the estate for an indicator "
            "(IP/URL/domain/hash), TTP or raw filter — verbatim matched log "
            "rows across log types plus SOAR reputation — and/or profile one "
            "entity (epid:/euid:) for abnormal behaviour. The behaviour half is "
            "percentile-calibrated: an endpoint's FAZ risk_score ranked within "
            "the estate's risk distribution, its per-severity vuln-stats, and "
            "its behavioural/IOC alert detections (importance for end-users). "
            "The sweep consumes one logview search slot per log type, "
            "hard-capped and windowed. Requires UEBA for the behaviour half. "
            "For a count-first IOC batch across ADOMs use indicators (1-20) and adoms.",
            params_model=HuntParams,
            output_model=HuntResult,
            handler=handlers.run_hunt,
        ),
        SkillSpec(
            id="investigate_deep",
            tier="analysis",
            description="Deep reactive investigation of one alert/incident (or a "
            "forward-only entity): the investigate bundle, plus a backward "
            "root-cause chain time-ordered to the earliest signal (deterministic, "
            "no attribution) and a forward blast-radius of lateral log activity + "
            "affected assets per traced entity. The forward pass consumes one "
            "logview search slot per entity×logtype, hard-capped and windowed.",
            params_model=DeepInvestigateParams,
            output_model=DeepInvestigation,
            handler=handlers.run_investigate_deep,
        ),
        SkillSpec(
            id="config_changes",
            tier="analysis",
            description="Audit FortiGate configuration changes by admin, device, VDOM, object "
            "and session from system event logs. Pass a change row to compare_windows.",
            params_model=config_changes.ConfigChangesParams,
            output_model=config_changes.ConfigChangesResult,
            handler=config_changes.run_config_changes,
        ),
        SkillSpec(
            id="compare_windows",
            tier="analysis",
            description="Compare two time windows (before and after a firewall change, or "
            "this week against the same weekday last week) entirely inside FortiAnalyzer: "
            "sessions by action, deny rate, top sources, destinations, policies, countries, "
            "applications and IPS signatures, threat counts and alerts, each with per-hour "
            "rates, exactness, a significance test, log-coverage gaps and new or vanished "
            "entities. Read-only; default budget 40 FAZ calls.",
            params_model=CompareWindowsParams,
            output_model=CompareWindowsResult,
            handler=compare.run_compare_windows,
        ),
        SkillSpec(
            id="log_health",
            tier="analysis",
            description="Silent sources: check the last log received per device in one ADOM "
            "by device name or serial. Empty searches alone cannot establish log coverage.",
            params_model=LogHealthParams,
            output_model=LogHealthResult,
            handler=posture.run_log_health,
        ),
        SkillSpec(
            id="posture_health",
            tier="analysis",
            description="Fleet and log pipeline health posture check for one customer ADOM: "
            "is everything reporting and healthy? A pass/warn/fail/unknown checklist of "
            "disconnected devices, devices that stopped sending logs (newest log and "
            "logging gaps), firmware below a minimum, version spread, FortiAnalyzer HA and "
            "IOC licence. Each check carries evidence, thresholds and exactness; unmeasured "
            "is unknown, never pass. Read-only; default budget 30 FAZ calls.",
            params_model=PostureHealthParams,
            output_model=PostureHealthResult,
            handler=posture.run_posture_health,
        ),
        SkillSpec(
            id="posture_security",
            tier="analysis",
            description="Security posture check from the logs of one customer ADOM: what "
            "do they say about exposure? Six named checks with pass/warn/fail/unknown/skipped: "
            "accepted sessions from public sources to management ports, blocklisted "
            "destinations (skipped until #32), IPS/AV events detected but not blocked, UTM "
            "coverage (info), deny-rate and threat trend against the previous equal window, "
            "and outbound to watched countries. Each carries evidence, window, query, "
            "exactness and threshold. Read-only; default budget 60 FAZ calls.",
            params_model=PostureSecurityParams,
            output_model=PostureSecurityResult,
            handler=posture_security.run_posture_security,
        ),
        SkillSpec(
            id="policy_hygiene",
            tier="analysis",
            description="Review logged firewall policies by device serial and VDOM. Compare a baseline with recent traffic for policies that went quiet, rank recent sessions and bytes, and sample implicit deny sources and dominant accepted services. Policies without logs are invisible. Use one device for the default 90-day baseline.",
            params_model=policy_hygiene.PolicyHygieneParams,
            output_model=policy_hygiene.PolicyHygieneResult,
            handler=policy_hygiene.run_policy_hygiene,
        ),
        SkillSpec(
            id="abuse_candidates",
            tier="analysis",
            description="Who keeps scanning, probing or attacking us, and which source IPs to block, "
            "ban or put on a deny list: ranked block-list candidates from one ADOM's logs, public source IPs "
            "with denied sessions, destination breadth, IPS events, persistence over sub-windows "
            "and accepted sessions, each with exact counts where the filter exists, evidence, "
            "a score breakdown and a high/medium/low band (high needs two independent signal "
            "classes). Private, CGNAT, CDN, allow-listed and own ranges are excluded with a "
            "reason; unavailable enrichment is listed, never assumed. Read-only; default "
            "budget 200 FAZ calls.",
            params_model=AbuseCandidatesParams,
            output_model=AbuseCandidatesResult,
            handler=abuse_candidates.run_abuse_candidates,
        ),
        SkillSpec(
            id="vpn_health",
            tier="analysis",
            description="Which VPN tunnels are flapping or down and which dial-up users are "
            "failing: per device and tunnel, up/down transitions, flap count, last state, "
            "longest down period, phase 1/2, DPD and rekey failures; site-to-site vs dial-up "
            "split, ADVPN shortcuts separate, dial-up users, sessions and failure rate, and "
            "legacy SSL-VPN still-in-use. Optional before/after stability deltas. A device "
            "with a log gap is coverage_limited and gets no flap finding. Every row names "
            "its VPN type; missing fields are unknown. Read-only; default budget 60 FAZ calls.",
            params_model=VpnHealthParams,
            output_model=VpnHealthResult,
            handler=vpn_health.run_vpn_health,
        ),
        SkillSpec(
            id="auth_anomalies",
            tier="analysis",
            description="Brute force and credential abuse against remote-access VPN and admin "
            "logins, per VPN type (IPsec dial-up IKE/XAuth/EAP first, legacy SSL-VPN web and "
            "tunnel, admin): failed-login sources with distinct usernames, a success after a "
            "spray from the same source as one finding, user failures, half-open IKE scans, "
            "successful logins from a country new to the user (insufficient_baseline when it has "
            "no history), concurrent dial-up sessions and admin logins from outside the "
            "management ranges. Failed-login sources feed abuse_candidates. A logging gap is "
            "coverage_limited, never a clean result; counts below the threshold are never a "
            "spray. Read-only; default budget 60 FAZ calls.",
            params_model=AuthAnomaliesParams,
            output_model=AuthAnomaliesResult,
            handler=auth_anomalies.run_auth_anomalies,
        ),
    )
}


def catalogue() -> list[dict[str, Any]]:
    """Machine-readable skill catalogue (the ``skill="list"`` response)."""
    return [
        {
            "id": spec.id,
            "tier": spec.tier,
            "description": spec.description,
            "params_schema": spec.params_model.model_json_schema(),
            "output_schema": spec.output_model.model_json_schema(),
        }
        for spec in SKILLS.values()
    ]
