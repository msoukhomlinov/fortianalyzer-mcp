"""Bounded shift note derived entirely from an existing investigation."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, RootModel

from fortianalyzer_mcp.skills.models import (
    AssetLookupResult,
    IncidentSummary,
    InvestigateParams,
    Investigation,
    ThreatIntelResult,
)
from fortianalyzer_mcp.utils.responses import redact
from fortianalyzer_mcp.utils.validation import get_default_adom

MAX_ROWS = 10


class Handoff(BaseModel):
    """Read-only handoff with the same seven sections in JSON and Markdown."""

    model_config = ConfigDict(extra="forbid")

    format: Literal["handoff"] = "handoff"
    unmasked_handoff: bool
    what_happened: dict[str, Any]
    affected_assets: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    enrichment: list[dict[str, Any]]
    actions_taken: dict[str, Any]
    open_questions: list[str]
    next_steps: list[str]
    markdown: str = ""


class InvestigateOutput(RootModel[Investigation | Handoff]):
    model_config = ConfigDict(json_schema_extra={"type": "object"})


def render_markdown(note: dict[str, Any]) -> str:
    """Use code spans for untrusted values so a log cannot introduce links or sections."""
    lines = ["# Investigation handoff"]
    for key in (
        "what_happened",
        "affected_assets",
        "evidence",
        "enrichment",
        "actions_taken",
        "open_questions",
        "next_steps",
    ):
        lines.extend(["", "## " + key.replace("_", " ").capitalize()])
        rows = note[key]
        for row in (rows if isinstance(rows, list) else [rows]) or ["Not available"]:
            if isinstance(row, dict):
                parts = []
                for name, value in row.items():
                    text = " ".join(str(value).split()).replace("`", "'")
                    parts.append(f"{name} `{text}`")
                row = ", ".join(parts)
            lines.append(f"- {row}")
    return "\n".join(lines)


def _fields(row: dict[str, Any], *keys: str) -> dict[str, Any]:
    """Keep short scalar references whole. Never embed raw evidence or comment bodies."""
    return {
        key: row[key]
        for key in keys
        if isinstance(row.get(key), str | int) and 0 < len(str(row[key])) <= 160
    }


def build_handoff(result: Investigation, params: InvestigateParams) -> Handoff:
    triage = result.triage
    subject = triage.subject
    facts = {
        "adom": params.adom or get_default_adom(),
        "subject_type": result.subject_type,
        "reference": params.incident_id or params.alert_id,
        "priority": triage.assessment.priority,
        **_fields(subject, "timestamp", "createtime"),
    }
    title = subject.get("name") or subject.get("description")
    if isinstance(title, str) and title.strip() and len(title) <= 160:
        facts["description"] = redact(title)
    actions = _fields(subject, "status")
    if result.subject_type == "alert":
        actions["acknowledged"] = "unknown"
    if isinstance(subject.get("acknowledged"), bool):
        actions["acknowledged"] = subject["acknowledged"]
    actions["comments"] = (
        "present" if subject.get("comment") or subject.get("comments") else "unknown"
    )
    questions = ["What containment and follow-up actions still need confirmation?"]
    if triage.related_unverified or triage.attachments_truncated or triage.incidents_truncated:
        questions.append("Which incident links still need verification?")
    assets = []
    if isinstance(result.assets, AssetLookupResult):
        for item in result.assets.endpoints:
            if asset := _fields(item.endpoint, "epid", "epname", "epip"):
                assets.append(asset)
    if not assets:
        questions.append("Which endpoints are affected?")
    evidence: list[dict[str, Any]] = []
    if result.subject_type == "alert":
        groups = [(subject, triage.triggering_logs)]
    elif isinstance(result.summary, IncidentSummary):
        groups = [(item.alert, item.logs) for item in result.summary.alerts]
        if result.summary.alerts_found_is_lower_bound or result.summary.counts.get(
            "alerts_found", 0
        ) > len(groups):
            questions.append("Which additional linked alerts need review?")
    else:
        groups = [(alert, []) for alert in triage.related]
    for alert, logs in groups:
        ref = _fields(alert, "alertid")
        log_refs = [
            fields
            for log in logs
            if (fields := _fields(log, "logid", "id", "itime_t"))
            and ("logid" in fields or "id" in fields)
        ]
        evidence.extend({**ref, **log} for log in log_refs)
        if ref and not log_refs:
            evidence.append(ref)
    if not any("logid" in row or "id" in row for row in evidence):
        questions.append("Where are the triggering logs?")
    enrichment = []
    if isinstance(result.threat_intel, ThreatIntelResult):
        for indicator in result.threat_intel.indicators:
            if (
                indicator.type.lower() in {"ip", "domain", "url", "hash"}
                and len(indicator.value) <= 256
            ):
                enrichment.append(
                    {
                        "type": indicator.type,
                        "value": indicator.value,
                        "reputation": indicator.reputation
                        if indicator.reputation and len(indicator.reputation) <= 64
                        else "unknown",
                    }
                )
            else:
                questions.append("Which omitted indicators need manual verification?")
    if not enrichment or any(
        row["reputation"] in {"unknown", "NoReputationAvailable"} for row in enrichment
    ):
        questions.append("Which indicators still need a reputation check?")
    for name, rows in (("assets", assets), ("evidence", evidence), ("indicators", enrichment)):
        if len(rows) > MAX_ROWS:
            questions.append(f"Review the {len(rows) - MAX_ROWS} omitted {name} entries?")
    note = Handoff(
        unmasked_handoff=params.unmasked_handoff,
        what_happened=facts,
        actions_taken=actions,
        affected_assets=assets[:MAX_ROWS],
        evidence=evidence[:MAX_ROWS],
        enrichment=enrichment[:MAX_ROWS],
        open_questions=list(dict.fromkeys(questions)),
        next_steps=[
            "Review the full investigation and its warnings before escalation.",
            "For suspected abusive sources, review abuse_candidates with export=list separately. Nothing was applied.",
        ],
    )
    note.markdown = render_markdown(note.model_dump())
    return note
