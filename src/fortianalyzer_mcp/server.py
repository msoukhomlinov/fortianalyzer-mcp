"""FortiAnalyzer MCP Server implementation."""

import asyncio
import contextlib
import hashlib
import hmac
import inspect
import json
import logging
import re
from collections.abc import AsyncIterator, Callable, Mapping
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.utilities.func_metadata import func_metadata
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, Field
from pydantic import ValidationError as PydanticValidationError

from fortianalyzer_mcp import __version__, adom_scope, audit
from fortianalyzer_mcp.api.client import FortiAnalyzerClient
from fortianalyzer_mcp.guide import faz_guide_result
from fortianalyzer_mcp.instructions import build_instructions
from fortianalyzer_mcp.naming import LEGACY, PREFIX, install_prefix
from fortianalyzer_mcp.param_docs import install_param_docs
from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.result_cap import install_result_cap, note_params
from fortianalyzer_mcp.tool_annotations import READ_ONLY, READ_ONLY_LOCAL, UNCONSTRAINED
from fortianalyzer_mcp.utils.config import get_settings
from fortianalyzer_mcp.utils.responses import error_response
from fortianalyzer_mcp.utils.validation import ValidationError
from fortianalyzer_mcp.write_policy import WRITE_TOOLS, install_write_policy, validate_rules

logger = logging.getLogger(__name__)

# Get settings
settings = get_settings()
settings.configure_logging()

# Create FortiAnalyzer client (will be initialized on lifespan)
faz_client: FortiAnalyzerClient | None = None


def get_faz_client() -> FortiAnalyzerClient | None:
    """Get the global FortiAnalyzer client instance.

    Returns:
        FortiAnalyzer client or None if not initialized
    """
    return faz_client


#: What the SDK allows by itself when it is handed no settings
#: (``MCPServer.streamable_http_app``, whose ``host`` defaults to 127.0.0.1
#: whatever address the server is bound to). Settings of our own replace that
#: list, so the loopback entries are put back by hand.
_LOOPBACK_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
_LOOPBACK_ORIGINS = ("http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*")


def transport_security_for(
    allowed_hosts: list[str], allowed_origins: list[str]
) -> TransportSecuritySettings:
    """The host and origin checks of the HTTP transport, always switched on.

    Loopback, plus what ``MCP_ALLOWED_HOSTS`` lists, plus what
    ``MCP_ALLOWED_ORIGINS`` lists (#187). The configured hosts are added to
    the loopback entries, not put in their place: a health probe or a local
    client on 127.0.0.1 keeps working once a proxy hostname is configured.
    The origins are added to the loopback origins the same way, for a browser
    client that reaches the public hostname; every other ``Origin`` gets 403.

    With neither setting this is the loopback-only check the SDK applies when
    it is handed nothing, also for a server bound to 0.0.0.0. Passing it
    explicitly lets either setting be used without the other.
    """
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[*_LOOPBACK_HOSTS, *allowed_hosts],
        allowed_origins=[*_LOOPBACK_ORIGINS, *allowed_origins],
    )


# Create the MCP server.
#
# Lifecycle ownership of the process-global ``faz_client`` is deliberately held
# by exactly one path: ``run_http``'s ``app_lifespan`` in HTTP mode and
# ``run_stdio`` in stdio mode. We do NOT pass a ``lifespan`` here: with
# ``stateless_http=True`` that lifespan runs per request/session, so it would
# connect and then *disconnect* the shared client around every call, dropping the
# session out from under concurrent requests.
#
# ``stateless_http`` and ``transport_security`` are NOT constructor arguments on
# mcp 2.x -- they moved to the transport layer, so they are passed to
# ``streamable_http_app()`` in ``run_http`` instead. Both still have to be set:
# dropping them here without setting them there would silently make the HTTP
# deployment stateful and unbound by the allowed-hosts list.
mcp = MCPServer(
    "FortiAnalyzer API Server",
    version=__version__,
    # Cross-cutting usage guidance that no single tool docstring can carry --
    # chiefly that ``tid`` means five incompatible things across the async
    # families. See ``instructions.py`` for why it is server-level. The masking
    # section is appended only when masking is on, so a default deployment does
    # not pay handshake tokens for advice about tokens it will never emit.
    instructions=build_instructions(masking_enabled=settings.MASKING_ENABLED),
)


# Innermost patch of ``mcp.tool``: serves every tool as fortianalyzer_<name>.
install_prefix(mcp)

#: Claude Code defers tool definitions behind tool search; the guide and the
#: dynamic-mode discovery tools are the core a model must see without searching.
_ALWAYS_LOAD = {"anthropic/alwaysLoad": True}


# Audit log (audit.py): installed first so it is the outermost wrapper of every tool and
# sees the final response. Nothing is installed unless FAZ_AUDIT_LOG is set.
audit.install_audit(mcp)


# The guide is static text with example values in it, so it is registered
# before the masking wrapper and its examples are not masked. It sits outside
# TOOL_CATALOGUE: it is a surface tool in both modes, not an operation.
@mcp.tool(annotations=READ_ONLY_LOCAL, meta=_ALWAYS_LOAD)
def faz_guide(
    skill: Annotated[str | None, Field(description="Skill name; omit for the index")] = None,
    section: Annotated[
        str | None, Field(description="Heading (or part of one) of that skill; omit for all")
    ] = None,
) -> dict[str, Any]:
    """Usage playbooks: tid families, filter grammar, log search, time ranges, result shaping."""
    return faz_guide_result(skill, section)


# Size cap (result_cap.py): installed before masking so it is the outermost
# wrapper and measures the output the client receives.
install_result_cap(mcp)

if settings.MASKING_ENABLED:
    # RFC #40 Phase 1: wrap tool registration BEFORE any tool module is
    # imported (tools self-register at import). Raises at startup if
    # FAZ_MASKING_KEY is missing/invalid: a deployment that asked for
    # masking must not run without it.
    from fortianalyzer_mcp.masking.wrapper import install_masking  # noqa: E402

    install_masking(mcp)
    logger.info("MASKING_ENABLED - tool args are unmasked and outputs masked (RFC #40 Phases 1+2)")

# Outermost wrapper of ``mcp.tool``: lifts each docstring's Args block into
# per-parameter schema descriptions (see param_docs.py).
install_param_docs(mcp)

# ADOM scope: refuses a call whose ADOM the operator policy does not permit, inside
# masking (arguments are unmasked) and outside the write policy (a refusal precedes
# a preview or a confirmation prompt). Must precede the tool imports.
adom_scope.install_adom_scope(mcp)
if adom_scope.active():
    logger.info(adom_scope.describe_policy(names=True))


# Write policy: guards every CREATES/UPDATES/DESTRUCTIVE tool at registration,
# inside the masking wrapper, so full mode, fortianalyzer_execute_advanced_tool and the
# skills all pass the same check. Must precede the tool imports.
install_write_policy(mcp)


# Health check resource
@mcp.resource("health://status")
def health_check() -> str:
    """Health check resource for monitoring.

    Returns:
        Health status message
    """
    mode = settings.FAZ_TOOL_MODE
    if mode == "full":
        tool_info = "All tools loaded"
    elif mode == "dispatch":
        tool_info = "search/describe/read/write meta-tools"
    else:
        tool_info = "Discovery tools + dynamic execution"
    scope = f"; {adom_scope.describe_policy()}" if adom_scope.active() else ""
    if audit.active():
        scope += f"; audit: on, audit_unavailable={audit.stats()['audit_unavailable']}"
    return f"FortiAnalyzer MCP Server is healthy (mode: {mode}, {tool_info}{scope})"


def _coerce_model_list(
    raw: object, model: type[BaseModel], param: str, shape: str
) -> list[BaseModel]:
    """Validate a caller's list-of-models parameter, as MCPServer would have.

    ``fortianalyzer_execute_advanced_tool`` invokes tool functions directly, so the protocol
    layer that turns JSON arguments into typed parameters never runs and a
    model-typed parameter arrives as raw dicts. Consumers are models-only by
    contract (attribute access; see ``TestCompilerRequiresModelsNotDicts``), so
    without this the dicts surfaced as an ``AttributeError`` that the tools'
    broad handlers buried in a generic ``faz_operation_failed``. This mirrors
    full mode's boundary: coerce before the tool runs, and reject a malformed
    entry with a message about that entry.

    A ``list[SomeModel]`` parameter with no entry in ``_structured_params`` is
    still coerced, by ``_validate_tool_arguments``, but gets pydantic's generic
    wording in place of the per-entry message built here.

    Raises:
        ValidationError: If ``raw`` is not a list, or an entry fails model
            validation (unknown key, wrong type, non-dict entry).
    """
    if not isinstance(raw, list):
        raise ValidationError(
            f"'{param}' must be a list of {shape} -- got {type(raw).__name__}. "
            f"Wrap it in a list: {param}=[{{...}}]."
        )
    coerced: list[BaseModel] = []
    for index, item in enumerate(raw):
        if isinstance(item, model):
            coerced.append(item)
            continue
        try:
            coerced.append(model.model_validate(item))
        except PydanticValidationError as exc:
            details = "; ".join(
                f"{'.'.join(str(loc) for loc in err['loc']) or 'entry'}: {err['msg']}"
                for err in exc.errors()
            )
            raise ValidationError(f"{param}[{index}] is invalid: {details}") from exc
    return coerced


def _structured_params() -> dict[str, tuple[type[BaseModel], str]]:
    """Tool parameters typed ``list[SomeModel]``, by parameter name.

    ``IocEventRef`` is imported lazily: it lives in a tool module, and tool
    modules import this one at registration time, so a module-level import
    would be circular.
    """
    from fortianalyzer_mcp.tools.ioc_tools import IocEventRef

    return {
        "filters": (FilterCondition, "conditions, each {field, op, value}"),
        "events": (IocEventRef, "IOC events, each {endpoint_id/source_ip, timestamp}"),
    }


def _validate_tool_arguments(
    tool_func: Callable[..., Any], params: dict[str, Any]
) -> dict[str, Any]:
    """Validate and coerce a caller's arguments against a tool's signature.

    MCPServer does this for a direct call in full mode, before the tool body
    runs. ``fortianalyzer_execute_advanced_tool`` calls the function itself, so an ``int``
    or ``bool`` parameter used to receive whatever JSON type was sent: a
    string id was written into the request path as given, and ``"false"``
    was a truthy flag. The argument model is the SDK's own, built from the
    function the way tool registration builds it, and ``inspect.signature``
    reads the real signature through the masking wrapper.

    One deliberate difference from full mode: the SDK's model drops an
    argument it does not know. This path has always refused one (as a bare
    ``TypeError``), and a silently dropped ``adom`` typo would run a write
    against the default ADOM, so it is still refused, by name.

    Raises:
        ValidationError: If an argument is unknown, missing, or of a type the
            tool's signature does not accept.
    """
    # ``ctx`` is injected by the server, never a caller argument.
    metadata = func_metadata(tool_func, skip_names=("ctx",), structured_output=False)
    accepted = {field.alias or name for name, field in metadata.arg_model.model_fields.items()}
    unknown = sorted(set(params) - accepted)
    if unknown:
        raise ValidationError(
            f"Unknown argument(s): {', '.join(unknown)}. "
            f"Accepted: {', '.join(sorted(accepted)) or 'none'}."
        )
    try:
        return metadata.validate_arguments(params)
    except PydanticValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
        raise ValidationError(f"Invalid arguments: {details}") from exc


#: Category -> tool names, for dynamic mode's search surface.
#:
#: Static on purpose. fortianalyzer_find_tool must not import the tool modules
#: to build this, because importing them registers every tool and destroys the
#: minimal surface dynamic mode exists for. The cost is that it can drift from
#: what is registered -- and it had, badly -- so
#: tests/test_tool_catalogue_parity.py asserts the two match exactly.
TOOL_CATALOGUE: Mapping[str, tuple[str, ...]] = {
    "system": (
        "fortianalyzer_get_system_status",
        "fortianalyzer_get_ha_status",
        "fortianalyzer_list_adoms",
        "fortianalyzer_get_adom",
        "fortianalyzer_list_devices",
        "fortianalyzer_get_device",
        "fortianalyzer_list_tasks",
        "fortianalyzer_get_task",
        "fortianalyzer_wait_for_task",
        "fortianalyzer_get_api_ratelimit",
        "fortianalyzer_update_api_ratelimit",
    ),
    "logs": (
        "fortianalyzer_query_logs",
        "fortianalyzer_get_log_search_progress",
        "fortianalyzer_fetch_more_logs",
        "fortianalyzer_cancel_log_search",
        "fortianalyzer_get_log_stats",
        "fortianalyzer_get_log_fields",
        "fortianalyzer_get_logfiles_state",
        "fortianalyzer_search_log_file",
        "fortianalyzer_get_pcap_file",
    ),
    "dvm": (
        "fortianalyzer_add_device",
        "fortianalyzer_delete_device",
        "fortianalyzer_add_devices_bulk",
        "fortianalyzer_delete_devices_bulk",
        "fortianalyzer_get_device_info",
        "fortianalyzer_search_devices",
        "fortianalyzer_list_device_groups",
        "fortianalyzer_list_device_vdoms",
    ),
    "events": (
        "fortianalyzer_get_alerts",
        "fortianalyzer_get_alert_count",
        "fortianalyzer_acknowledge_alerts",
        "fortianalyzer_unacknowledge_alerts",
        "fortianalyzer_get_alert_logs",
        "fortianalyzer_get_alert_details",
        "fortianalyzer_add_alert_comment",
        "fortianalyzer_get_alert_incident_stats",
        "fortianalyzer_get_alert_handlers",
    ),
    "fortiview": (
        "fortianalyzer_run_fortiview",
        "fortianalyzer_fetch_fortiview",
        "fortianalyzer_get_fortiview_data",
    ),
    "reports": (
        "fortianalyzer_list_report_layouts",
        "fortianalyzer_list_report_templates",
        "fortianalyzer_run_report",
        "fortianalyzer_fetch_report",
        "fortianalyzer_get_report_data",
        "fortianalyzer_get_running_reports",
        "fortianalyzer_get_report_history",
        "fortianalyzer_run_and_wait_report",
        "fortianalyzer_save_report",
    ),
    "incidents": (
        "fortianalyzer_get_incidents",
        "fortianalyzer_get_incident",
        "fortianalyzer_get_incident_count",
        "fortianalyzer_create_incident",
        "fortianalyzer_update_incident",
        "fortianalyzer_get_incident_stats",
    ),
    "ioc": (
        "fortianalyzer_get_ioc_license_state",
        "fortianalyzer_acknowledge_ioc_events",
        "fortianalyzer_run_ioc_rescan",
        "fortianalyzer_get_ioc_rescan_status",
        "fortianalyzer_get_ioc_rescan_history",
        "fortianalyzer_run_and_wait_ioc_rescan",
    ),
    "pcap": (
        "fortianalyzer_search_ips_logs",
        "fortianalyzer_get_pcap_by_session",
        "fortianalyzer_download_pcap_by_url",
        "fortianalyzer_search_and_download_pcaps",
        "fortianalyzer_list_available_pcaps",
    ),
    "soar": (
        "fortianalyzer_get_linked_indicators",
        "fortianalyzer_get_indicator_enrichment",
    ),
    "ueba": (
        "fortianalyzer_get_endpoints",
        "fortianalyzer_get_endpoint_vulnerabilities",
        "fortianalyzer_get_endusers",
        "fortianalyzer_get_endpoint_stats",
        "fortianalyzer_get_enduser_stats",
    ),
    "traffic": ("fortianalyzer_analyze_policy_traffic",),
}

#: All registered tool names, flattened. Used both to build ``tool_map`` in
#: ``fortianalyzer_execute_advanced_tool`` and by the parity test.
TOOL_CATALOGUE_NAMES: frozenset[str] = frozenset(
    name for names in TOOL_CATALOGUE.values() for name in names
)

#: Human-readable blurb per category, for ``fortianalyzer_list_categories`` and
#: search results. Purely descriptive text -- unlike ``TOOL_CATALOGUE`` this
#: cannot drift into a wrong *count*, so it stays hand-written.
_CATEGORY_DESCRIPTIONS: Mapping[str, str] = {
    "system": "System status, HA, ADOMs, devices, and tasks",
    "logs": "Log search with TID workflow, analytics",
    "dvm": "Device management, add/delete, groups",
    "events": "Alert management and SOC operations",
    "fortiview": "FortiView analytics with TID workflow",
    "reports": "Report templates and execution with TID workflow",
    "incidents": "Incident management and tracking",
    "ioc": "IOC detection and rescan operations",
    "pcap": "IPS log search and PCAP download for forensics",
    "soar": "Threat-intel indicator lookups (SOAR)",
    "ueba": "Endpoint and end-user behavior analytics (UEBA)",
    "traffic": "Policy traffic analysis (profile, ports, protocols)",
    "skills": "Composite skills: multi-step investigation, hunting, triage and risk analysis",
}


#: Skill entries in the dispatch catalogue are served as ``fortianalyzer_skill_<id>``.
SKILL_PREFIX = PREFIX + "skill_"


def _skills_in_catalogue() -> bool:
    """Skills join the dispatch/dynamic catalogue only when asked for (FAZ_SKILLS_ENABLED).

    Full mode serves them as the ``fortianalyzer_skill`` tool instead.
    """
    return settings.FAZ_SKILLS_ENABLED and settings.FAZ_TOOL_MODE != "full"


def _skill_specs() -> dict[str, Any]:
    """Served name -> SkillSpec of the skills in the catalogue (empty when off)."""
    if not _skills_in_catalogue():
        return {}
    from fortianalyzer_mcp.skills.catalog import SKILLS

    return {SKILL_PREFIX + spec_id: spec for spec_id, spec in SKILLS.items()}


def _catalogue() -> dict[str, tuple[str, ...]]:
    """TOOL_CATALOGUE plus a ``skills`` category when skills are in the catalogue."""
    skills = tuple(_skill_specs())
    return {**TOOL_CATALOGUE, "skills": skills} if skills else dict(TOOL_CATALOGUE)


def _is_write(name: str) -> bool:
    spec = _skill_specs().get(name)
    return spec.effect == "write" if spec else name in WRITE_TOOLS


def _skill_operation(spec: Any) -> Callable[..., Any]:
    """The callable behind one skill entry: the same runner as ``fortianalyzer_skill``."""
    from fortianalyzer_mcp.skills.runner import run_skill

    async def run(params: dict[str, Any] | None = None, operation: str = "") -> Any:
        return await run_skill(spec.id, params, operation)

    # Parameter names are search signal too: they say what the skill is keyed on.
    run.__doc__ = f"{spec.description} Takes: {', '.join(spec.params_model.model_fields)}."
    return run


_SCHEMA_CAP = 3500  # characters; leaves room under the 4,096 clients truncate at


def _trim(node: Any) -> Any:
    """A schema without its prose: ``title`` / ``description`` of every schema node."""
    if isinstance(node, dict):
        return {
            key: {name: _trim(sub) for name, sub in value.items()}
            if key == "properties"
            else _trim(value)
            for key, value in node.items()
            if key not in ("title", "description") or not isinstance(value, str)
        }
    if isinstance(node, list):
        return [_trim(item) for item in node]
    return node


def _skill_schema(spec: Any) -> dict[str, Any]:
    """Params schema of a skill, shrunk until it fits the text cap.

    Full schema first, then without prose, then just the parameter names.
    """
    schema: dict[str, Any] = spec.params_model.model_json_schema()
    size = lambda node: len(json.dumps(node, separators=(",", ":")))  # noqa: E731
    if size(schema) <= _SCHEMA_CAP:
        return schema
    schema = _trim(schema)
    if size(schema) <= _SCHEMA_CAP:
        return {**schema, "x_trimmed": "descriptions removed to fit the text cap"}
    return {
        "type": "object",
        "properties": {name: {} for name in schema.get("properties", {})},
        "x_trimmed": "parameter names only; the full schema exceeds the text cap",
    }


async def _tool_map() -> dict[str, Any]:
    """Every catalogued tool function by name, importing the tool modules on first use.

    Importing a module registers its tools on ``mcp``, wrapped by masking when
    it is on. The lean modes list their meta-tools only: what the import adds
    is taken off the list again, and the functions stay callable from here.
    tests/conftest.py's import_dispatcher_isolated keeps fortianalyzer_skill off the
    list the same way.
    """
    listed = {tool.name for tool in await mcp.list_tools()}
    from fortianalyzer_mcp.tools import (
        dvm_tools,
        event_tools,
        fortiview_tools,
        incident_tools,
        ioc_tools,
        log_tools,
        pcap_tools,
        report_tools,
        soar_tools,
        system_tools,
        traffic_tools,
        ueba_tools,
    )

    for name in {tool.name for tool in await mcp.list_tools()} - listed:
        mcp.remove_tool(name)

    tool_map: dict[str, Any] = {}
    for module in (
        system_tools,
        log_tools,
        dvm_tools,
        event_tools,
        fortiview_tools,
        report_tools,
        incident_tools,
        ioc_tools,
        pcap_tools,
        soar_tools,
        ueba_tools,
        traffic_tools,
    ):
        tool_map.update(
            (name, getattr(module, LEGACY[name]))
            for name in TOOL_CATALOGUE_NAMES
            if name not in tool_map and name in LEGACY and hasattr(module, LEGACY[name])
        )
    tool_map.update((name, _skill_operation(spec)) for name, spec in _skill_specs().items())
    return tool_map


async def _run_operation(
    operation: str,
    tool_name: str,
    parameters: dict | None,
    ctx: Context | None,
    *,
    effect: str | None = None,
    preview: bool = False,
) -> Any:
    """Run one catalogued tool by name: the one path behind every dispatcher.

    ``effect`` ("read" or "write") makes the caller refuse an operation of the
    other kind, as a typed error before anything runs. A write tool is guarded
    by the write policy wherever it is called from (it is the function
    ``write_policy`` wrapped), and asks for a gate confirmation through this
    call's context.
    """
    # Copied so the coercion below never mutates the caller's dict.
    params = dict(parameters) if parameters else {}

    tool_map = await _tool_map()

    try:
        validate_rules()
    except ValueError as e:
        return error_response(error="invalid_write_policy", message=e, operation=operation)

    if tool_name not in tool_map:
        return {
            "status": "error",
            "message": f"Unknown tool: {tool_name}",
            "available_tools": list(tool_map.keys()),
        }

    is_write = _is_write(tool_name)
    # only a name found in the catalogue is recorded: the argument itself is caller text
    audit.note_call(operation=tool_name)
    if effect == "read" and is_write:
        return error_response(
            error="NOT_A_READ_OPERATION",
            message=f"{tool_name} changes FortiAnalyzer; call it with fortianalyzer_write.",
            operation=operation, tool_name=tool_name, next="stop", retryable=False,
        )  # fmt: skip
    if effect == "write" and not is_write:
        return error_response(
            error="NOT_A_WRITE_OPERATION",
            message=f"{tool_name} only reads; call it with fortianalyzer_read.",
            operation=operation, tool_name=tool_name, next="stop", retryable=False,
        )  # fmt: skip

    if tool_name in _skill_specs():
        note_params(_skill_specs()[tool_name].params_model.model_fields)
        return await tool_map[tool_name](params, operation)

    for param, (model, shape) in _structured_params().items():
        if params.get(param) is None:
            continue
        try:
            params[param] = _coerce_model_list(params[param], model, param, shape)
        except ValidationError as e:
            return error_response(
                error="validation_error", message=e, operation=operation, tool_name=tool_name
            )

    tool_func = tool_map[tool_name]
    note_params(inspect.signature(tool_func).parameters)
    if audit.active():
        audit.note_call(
            params=params,
            known=inspect.signature(tool_func).parameters,
            adom=_operation_adom(tool_name, tool_func, params),
        )
    if preview:
        params["preview"] = True
    try:
        params = _validate_tool_arguments(tool_func, params)
    except ValidationError as e:
        return error_response(
            error="validation_error", message=e, operation=operation, tool_name=tool_name
        )
    if "ctx" in inspect.signature(tool_func).parameters:
        params["ctx"] = ctx
    return await tool_func(**params)


def _operation_adom(tool_name: str, tool_func: Any, params: dict[str, Any]) -> Any:
    """The ADOM an operation will use (its argument, else the default), None if it has none."""
    if tool_name == "fortianalyzer_get_adom":
        return params.get("name")
    if "adom" not in inspect.signature(tool_func).parameters:
        return None
    if params.get("adom") in (None, ""):
        from fortianalyzer_mcp.utils.validation import get_default_adom

        return get_default_adom()
    return params["adom"]


#: Words that carry no search signal.
_STOP = frozenset("a an and are as at be by do for from get how i in is it me my of on or show "
                  "the to what which with all any".split())  # fmt: skip


def _stem(word: str) -> str:
    """Plural and noun-form folding: alerts -> alert, investigation -> investigate."""
    if len(word) > 3 and word.endswith("s"):
        word = word[:-1]
    return word[:-5] + "ate" if word.endswith("ation") else word


def _stems(text: str) -> set[str]:
    return {_stem(w) for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in _STOP}


def rank_tools(query: str, tool_map: Mapping[str, Any]) -> list[tuple[float, str, str]]:
    """(score, name, category) of the tools matching ``query``, best first.

    Name words weigh most, then the category blurb, then the docstring.
    Offline and deterministic; ties break by name.
    """
    wanted = _stems(query)
    scored: list[tuple[float, str, str]] = []
    for category, names in _catalogue().items():
        blurb = _stems(f"{category} {_CATEGORY_DESCRIPTIONS.get(category, '')}")
        for name in names:
            if name not in tool_map:
                continue
            name_words = _stems(name.removeprefix(PREFIX).replace("_", " "))
            doc_words = _stems(inspect.getdoc(tool_map[name]) or "")
            score = sum(
                3.0 * (w in name_words) + 1.5 * (w in blurb) + 1.0 * (w in doc_words)
                for w in wanted
            )
            if score:
                scored.append((score, name, category))
    scored.sort(key=lambda row: (-row[0], row[1]))
    return scored


def _summary(func: Any) -> str:
    doc = inspect.getdoc(func) or ""
    return doc.splitlines()[0] if doc else ""


# Dynamic mode: lightweight discovery tools
def register_dynamic_tools(mcp_server: MCPServer) -> None:
    """Register discovery tools for dynamic mode only."""

    @mcp_server.tool(annotations=READ_ONLY_LOCAL, meta=_ALWAYS_LOAD)
    async def find_fortianalyzer_tool(operation: str) -> dict[str, Any]:
        """Discover FortiAnalyzer tools by operation name/keywords.

        Args:
            operation: Search term or operation description

        Returns:
            Matching tools with usage instructions
        """
        op = operation.lower().strip()

        results = []
        for category, tool_names in _catalogue().items():
            description = _CATEGORY_DESCRIPTIONS.get(category, "")
            for tool_name in tool_names:
                search_text = f"{tool_name.removeprefix(PREFIX)} {category} {description}".lower()
                if all(tok in search_text for tok in op.split()):
                    results.append(
                        {
                            "name": tool_name,
                            "category": category,
                            "description": description,
                            "how_to_use": f"fortianalyzer_execute_advanced_tool(tool_name='{tool_name}', ...)",
                        }
                    )

        return {
            "status": "success" if results else "not_found",
            "operation": operation,
            "found": len(results),
            "tools": results,
        }

    # Annotated as the union of everything it can dispatch to, not as the
    # reader it superficially resembles: ``tool_name`` selects any tool in
    # the catalogue below, ``fortianalyzer_delete_device`` included.
    @mcp_server.tool(annotations=UNCONSTRAINED, meta=_ALWAYS_LOAD)
    async def execute_advanced_tool(
        tool_name: str,
        parameters: dict | None = None,
        ctx: Context | None = None,
    ) -> Any:
        """Execute a FortiAnalyzer operation dynamically by tool name.

        Args:
            tool_name: Name of the tool to execute
            parameters: Dictionary of parameters for the tool

        Returns:
            Tool execution result
        """
        return await _run_operation(
            "fortianalyzer_execute_advanced_tool", tool_name, parameters, ctx
        )

    @mcp_server.tool(annotations=READ_ONLY_LOCAL, meta=_ALWAYS_LOAD)
    def list_fortianalyzer_categories() -> dict[str, Any]:
        """List FortiAnalyzer operation categories.

        Returns:
            Categories with tool counts and descriptions
        """
        return {
            "status": "success",
            "categories": {
                category: {
                    "description": _CATEGORY_DESCRIPTIONS.get(category, ""),
                    "tool_count": len(tool_names),
                }
                for category, tool_names in _catalogue().items()
            },
            "total_tools": sum(len(names) for names in _catalogue().values()),
            "note": "Use fortianalyzer_find_tool() to search, fortianalyzer_execute_advanced_tool() to run",
        }


# Dispatch mode: four slim meta-tools over the same catalogue
def register_dispatch_tools(mcp_server: MCPServer) -> None:
    """Register fortianalyzer_search / fortianalyzer_describe / fortianalyzer_read / fortianalyzer_write (dispatch mode)."""

    @mcp_server.tool(annotations=READ_ONLY_LOCAL, meta=_ALWAYS_LOAD)
    async def faz_search(
        query: Annotated[str, Field(description="What you want to do, in plain words")],
        limit: Annotated[int, Field(description="Most results to return", ge=1, le=25)] = 8,
    ) -> dict[str, Any]:
        """Find FortiAnalyzer operations by intent: ranked, never empty."""
        tool_map = await _tool_map()
        ranked = rank_tools(query, tool_map)[:limit]
        if ranked:
            return {
                "status": "success",
                "query": query,
                "found": len(ranked),
                "tools": [
                    {
                        "name": name,
                        "category": category,
                        "effect": "write" if _is_write(name) else "read",
                        "summary": _summary(tool_map[name]),
                    }
                    for _, name, category in ranked
                ],
                "next": "fortianalyzer_describe(tool_name) for the inputs, then fortianalyzer_read or fortianalyzer_write",
            }
        return {
            "status": "no_match",
            "query": query,
            "found": 0,
            "categories": {
                category: {
                    "description": _CATEGORY_DESCRIPTIONS.get(category, ""),
                    "tools": list(names),
                }
                for category, names in _catalogue().items()
            },
            "next": "pick a category and retry fortianalyzer_search with its words, or fortianalyzer_describe a tool",
        }

    @mcp_server.tool(annotations=READ_ONLY_LOCAL, meta=_ALWAYS_LOAD)
    async def faz_describe(
        tool_name: Annotated[str, Field(description="Operation name from fortianalyzer_search")],
    ) -> dict[str, Any]:
        """Exact input contract of one operation, and whether it reads or writes."""
        tool_map = await _tool_map()
        if tool_name not in tool_map:
            return error_response(
                error="UNKNOWN_OPERATION",
                message=f"Unknown tool: {tool_name}. Use fortianalyzer_search.",
                operation="fortianalyzer_describe", tool_name=tool_name, next="fortianalyzer_search",
            )  # fmt: skip
        func = tool_map[tool_name]
        skill = _skill_specs().get(tool_name)
        input_schema = (
            _skill_schema(skill)
            if skill
            else func_metadata(
                func, skip_names=("ctx",), structured_output=False
            ).arg_model.model_json_schema()
        )
        return {
            "status": "success",
            "tool_name": tool_name,
            "effect": "write" if _is_write(tool_name) else "read",
            "category": "skills" if skill else WRITE_TOOLS.get(tool_name),
            "description": inspect.getdoc(func) or "",
            "input_schema": input_schema,
            "call_with": "fortianalyzer_write" if _is_write(tool_name) else "fortianalyzer_read",
        }

    @mcp_server.tool(annotations=READ_ONLY, meta=_ALWAYS_LOAD)
    async def faz_read(
        tool_name: Annotated[str, Field(description="Read operation name")],
        parameters: Annotated[
            dict | None, Field(description="Arguments, as fortianalyzer_describe shows them")
        ] = None,
        ctx: Context | None = None,
    ) -> Any:
        """Run a read operation. Refuses an operation that changes FortiAnalyzer."""
        return await _run_operation("fortianalyzer_read", tool_name, parameters, ctx, effect="read")

    # Annotated by reachability, as fortianalyzer_execute_advanced_tool is (ADR 0003): this
    # can reach fortianalyzer_delete_device. The write policy still decides each call.
    @mcp_server.tool(annotations=UNCONSTRAINED, meta=_ALWAYS_LOAD)
    async def faz_write(
        tool_name: Annotated[str, Field(description="Write operation name")],
        parameters: Annotated[
            dict | None, Field(description="Arguments, as fortianalyzer_describe shows them")
        ] = None,
        preview: Annotated[
            bool, Field(description="Show what would change and apply nothing")
        ] = False,
        ctx: Context | None = None,
    ) -> Any:
        """Run a write operation under the write policy. Refuses a read operation."""
        return await _run_operation(
            "fortianalyzer_write", tool_name, parameters, ctx, effect="write", preview=preview
        )


# Conditional tool loading based on FAZ_TOOL_MODE
if settings.FAZ_TOOL_MODE == "dispatch":
    logger.info("Loading in DISPATCH mode - search/describe/read/write meta-tools only")
    register_dispatch_tools(mcp)

    if settings.FAZ_SKILLS_ENABLED:
        logger.info(
            "FAZ_SKILLS_ENABLED - skills are fortianalyzer_skill_<id> operations in the "
            "dispatch catalogue (fortianalyzer_search / describe / read)"
        )

elif settings.FAZ_TOOL_MODE == "dynamic":
    # Dynamic mode: register discovery tools only
    logger.info("Loading in DYNAMIC mode - discovery tools only")
    register_dynamic_tools(mcp)

    if settings.FAZ_SKILLS_ENABLED:
        # Reached through fortianalyzer_find_tool / fortianalyzer_execute_advanced_tool;
        # _tool_map imports the tool modules first and hides what they register.
        logger.info(
            "FAZ_SKILLS_ENABLED - skills are fortianalyzer_skill_<id> operations in the "
            "dynamic catalogue"
        )

else:
    # Full mode: load all tools (opt-in since 2.20.0)
    logger.info("Loading in FULL mode - all tools")

    # Import all tool modules (registers them with the server)
    from fortianalyzer_mcp.tools import (  # noqa: E402, F401
        dvm_tools,
        event_tools,
        fortiview_tools,
        incident_tools,
        ioc_tools,
        log_tools,
        pcap_tools,
        report_tools,
        soar_tools,
        system_tools,
        traffic_tools,
        ueba_tools,
    )

    validate_rules()  # a policy naming a tool that does not exist is a boot error

    if settings.FAZ_SKILLS_ENABLED:
        # Skills layer (RFC #44): one additional dispatcher tool, beta.
        logger.info("FAZ_SKILLS_ENABLED - registering fortianalyzer_skill dispatcher (beta)")
        from fortianalyzer_mcp.skills import dispatcher  # noqa: E402, F401


def main() -> None:
    """Entry point for the MCP server."""
    import os
    import sys

    # Determine server mode from settings
    server_mode = settings.MCP_SERVER_MODE

    if server_mode == "auto":
        # Auto-detect mode based on environment
        is_docker = os.path.exists("/.dockerenv") or os.getenv("DOCKER_CONTAINER") == "1"

        if is_docker or sys.stdin.isatty():
            # Docker or TTY → HTTP mode
            server_mode = "http"
        else:
            # Pipe stdin → stdio mode (Claude Desktop, etc.)
            server_mode = "stdio"

    if server_mode == "stdio":
        # Run in stdio mode for MCP clients (Claude Desktop, LM Studio, etc.)
        logger.info("Starting MCP server in stdio mode")
        run_stdio()
    else:
        # Run in HTTP mode for Docker deployment
        logger.info(
            f"Starting MCP server in HTTP mode on {settings.MCP_SERVER_HOST}:{settings.MCP_SERVER_PORT}"
        )
        run_http()


async def _connect_in_background(client: FortiAnalyzerClient) -> None:
    """Make the startup connect attempt without holding up the transport.

    Awaiting it before serving made ``initialize`` wait out the whole connect
    timeout when FortiAnalyzer was unreachable with username/password auth:
    30 s by default, which is also Claude Code's MCP connect timeout, so the
    server showed as failed. A failure here only logs. The client keeps
    trying on each tool call (``ensure_connected``), so tools work once
    FortiAnalyzer is reachable.
    """
    try:
        await client.ensure_connected()
        logger.info("FortiAnalyzer connection established")
    except Exception as e:
        logger.warning(
            f"FortiAnalyzer connection failed: {e}. Tools retry the connection on their next call."
        )


def _start_faz_client() -> "asyncio.Task[None]":
    """Create the global client and start connecting it in the background.

    Returns the connect task, for :func:`_stop_faz_client` to cancel.
    """
    global faz_client

    logger.info("Initializing FortiAnalyzer connection")
    faz_client = FortiAnalyzerClient.from_settings(settings, connect_on_demand=True)
    return asyncio.create_task(_connect_in_background(faz_client))


async def _stop_faz_client(connect_task: "asyncio.Task[None]") -> None:
    """Cancel a pending connect, then disconnect."""
    connect_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await connect_task
    logger.info("Closing FortiAnalyzer connection")
    if faz_client:
        from fortianalyzer_mcp.tools.log_tools import cancel_active_searches

        await cancel_active_searches(faz_client)
        await faz_client.disconnect()


def run_stdio() -> None:
    """Run MCP server in stdio mode for LM Studio and similar clients.

    Starts serving at once and connects in the background.
    """
    if settings.FAZ_AUDIT_LOG == "stdout":
        # stdout is the protocol channel here: an audit line on it would corrupt the stream
        raise SystemExit("FAZ_AUDIT_LOG=stdout cannot be used in stdio mode: use stderr or a file")
    audit.set_transport("stdio")

    async def stdio_main() -> None:
        """Main coroutine for stdio mode."""
        connect_task = _start_faz_client()
        try:
            await mcp.run_stdio_async()
        finally:
            await _stop_faz_client(connect_task)

    asyncio.run(stdio_main())


#: Below this length a startup warning says the bearer token is weak (not a hard failure).
_MIN_TOKEN_CHARS = 24


def _ensure_http_auth_or_die() -> None:
    """Fail closed: refuse to expose the HTTP transport without authentication.

    The HTTP server fronts the full tool surface (including destructive device
    add/delete and PCAP download), so it must never run unauthenticated. Require
    ``MCP_AUTH_TOKEN`` unless the operator explicitly opts out with
    ``MCP_ALLOW_NO_AUTH=true`` (only safe on a trusted, isolated bind such as
    127.0.0.1 behind a gateway), in which case we log a CRITICAL warning.

    Raises ``SystemExit`` when no token is configured and the opt-out is not set.
    """
    if settings.MCP_AUTH_TOKEN:
        if len(settings.MCP_AUTH_TOKEN) < _MIN_TOKEN_CHARS:
            logger.warning(
                "MCP_AUTH_TOKEN is shorter than %d characters: use a long random token "
                "(e.g. `openssl rand -hex 32`)",
                _MIN_TOKEN_CHARS,
            )
        return
    if not settings.MCP_ALLOW_NO_AUTH:
        raise SystemExit(
            "FATAL: refusing to start the HTTP transport without MCP_AUTH_TOKEN -- every "
            "tool (including device add/delete and PCAP download) would be exposed "
            "unauthenticated. Set a token (e.g. `openssl rand -hex 32`), or set "
            "MCP_ALLOW_NO_AUTH=true to explicitly run without auth (not recommended; only "
            "safe on a trusted, isolated bind such as 127.0.0.1 behind a gateway)."
        )
    logger.critical(
        "MCP_ALLOW_NO_AUTH=true: HTTP transport is running WITHOUT authentication on "
        "%s:%s -- every tool is exposed to anyone who can reach this port.",
        settings.MCP_SERVER_HOST,
        settings.MCP_SERVER_PORT,
    )


def run_http() -> None:
    """Run MCP server in HTTP mode for Docker deployment."""
    _ensure_http_auth_or_die()
    audit.set_transport("http")

    import json
    from contextlib import asynccontextmanager

    import uvicorn
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Mount, Route
    from starlette.types import ASGIApp, Receive, Scope, Send

    class AuthMiddleware:
        """ASGI middleware for Bearer token authentication."""

        def __init__(self, app: ASGIApp) -> None:
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                await self.app(scope, receive, send)
                return

            audit.bind_caller(
                scope.get("headers", []),
                settings.FAZ_AUDIT_IDENTITY_HEADER,
                settings.FAZ_AUDIT_TRUST_IDENTITY_HEADER,
            )

            # No token => unauthenticated mode. run_http() only reaches here when
            # the operator explicitly set MCP_ALLOW_NO_AUTH=true (otherwise it
            # refuses to start), so this is an acknowledged, logged opt-out.
            if not settings.MCP_AUTH_TOKEN:
                await self.app(scope, receive, send)
                return

            # Allow /health without auth
            path = scope.get("path", "")
            if path == "/health":
                await self.app(scope, receive, send)
                return

            # Check Authorization header. Compare it as the bytes received:
            # decoding it first raised UnicodeDecodeError on a value that is not
            # valid UTF-8, a 500 for what is just a wrong token.
            headers = dict(scope.get("headers", []))
            auth_value = headers.get(b"authorization", b"")
            expected = f"Bearer {settings.MCP_AUTH_TOKEN}".encode()

            # Hash both sides before comparing: compare_digest short-circuits on
            # length mismatch, which would leak the token length as a timing
            # side-channel. Equal-length digests keep it constant-time.
            if not hmac.compare_digest(
                hashlib.sha256(auth_value).digest(),
                hashlib.sha256(expected).digest(),
            ):
                response = Response(
                    content=json.dumps(
                        {"error": "Unauthorized", "detail": "Invalid or missing Bearer token"}
                    ),
                    status_code=401,
                    media_type="application/json",
                )
                await response(scope, receive, send)
                return

            audit.bind_principal()  # the token was accepted by this server: not a claim
            await self.app(scope, receive, send)

    # Health check endpoint
    async def health_endpoint(request: Request) -> JSONResponse:
        """HTTP health check endpoint for Docker health checks."""
        global faz_client

        # Connected and the last request reached FortiAnalyzer. No probe here:
        # /health is unauthenticated, so it must not make FortiAnalyzer calls.
        is_connected = faz_client is not None and faz_client.is_reachable

        health_status = {
            "status": "healthy",
            "service": "fortianalyzer-mcp",
            "fortianalyzer_connected": is_connected,
        }

        return JSONResponse(health_status, status_code=200)

    # Create Starlette app with lifespan
    @asynccontextmanager
    async def app_lifespan(app: Starlette) -> AsyncIterator[None]:
        """Ensure MCP session manager and FortiAnalyzer client start."""
        # Start MCP session manager
        async with mcp.session_manager.run():
            connect_task = _start_faz_client()
            try:
                yield
            finally:
                await _stop_faz_client(connect_task)

    # Build middleware stack
    middleware = [Middleware(AuthMiddleware)]

    # Create app with MCP mounted and proper lifespan
    app = Starlette(
        routes=[
            Route("/health", health_endpoint, methods=["GET"]),
            # stateless_http/transport_security live here on mcp 2.x; see the
            # MCPServer construction above.
            Mount(
                "/",
                app=mcp.streamable_http_app(
                    stateless_http=True,  # Stateless for Docker deployment
                    transport_security=transport_security_for(
                        settings.MCP_ALLOWED_HOSTS, settings.MCP_ALLOWED_ORIGINS
                    ),
                ),
            ),
        ],
        lifespan=app_lifespan,
        middleware=middleware,
    )

    # Run with uvicorn
    uvicorn.run(
        app,
        host=settings.MCP_SERVER_HOST,
        port=settings.MCP_SERVER_PORT,
        log_level=settings.LOG_LEVEL.lower(),
        # Bound the wait for open connections at shutdown. Without it uvicorn
        # waits for every one before the lifespan shutdown, and an MCP client
        # keeps a standing event stream open, so a stop waited for the
        # supervisor's SIGKILL (90 s under systemd). Docker's 10 s stop window
        # also has to hold the lifespan shutdown that follows, whose
        # password-mode logout is capped at FortiAnalyzerClient._LOGOUT_TIMEOUT
        # (5 s): 3 s here lets an in-flight response finish and keeps the sum
        # at 8 s.
        timeout_graceful_shutdown=3,
    )


if __name__ == "__main__":
    main()
