"""The ``fortianalyzer_skill`` dispatcher tool (full mode).

One MCP tool routes to every skill in the catalogue; the run itself lives in
``runner.py``, shared with the dispatch catalogue.

This module is imported (and the tool registered) only when
``FAZ_SKILLS_ENABLED`` is true in full mode; see ``server.py``.
"""

from typing import Any

from fortianalyzer_mcp.server import mcp
from fortianalyzer_mcp.skills.catalog import SKILLS, catalogue  # noqa: F401
from fortianalyzer_mcp.skills.models import SCHEMA_VERSION
from fortianalyzer_mcp.skills.runner import _redact_warnings, run_skill  # noqa: F401
from fortianalyzer_mcp.tool_annotations import READ_ONLY


@mcp.tool(annotations=READ_ONLY)
async def faz_skill(skill: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run a FortiAnalyzer skill: an opinionated multi-tool orchestration
    returning a validated, structured result.

    Available skills (pass as ``skill``): ``incidents`` (incidents +
    correlated alerts), ``reports`` (list/fetch generated reports),
    ``log_search`` (filter-based search, verbatim rows), ``triage``
    (alert/incident evidence bundle + deterministic assessment),
    ``incident_summary`` (structured incident investigation summary).

    Pass ``skill="list"`` (alias: ``skill="describe"``) to get the full
    catalogue including each skill's parameter and output JSON schema.
    Skill parameters go in ``params`` (a dict validated against the
    skill's schema; unknown keys are rejected).

    All skills are read-only. Output schemas are versioned
    (``schema_version`` in every response) and stable across releases.
    """
    if skill in ("list", "describe"):
        return {
            "status": "success",
            "schema_version": SCHEMA_VERSION,
            "skills": catalogue(),
        }
    return await run_skill(skill, params)
