"""ADOM allowlist / denylist (#18): one policy, enforced where every call passes.

Each refusal test asserts the stable code AND that nothing reached the fake
appliance; the tests run against the offline estate (ADOMs ``acme`` and ``globex``).
"""

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

import fortianalyzer_mcp.server as server
from fortianalyzer_mcp import adom_scope
from fortianalyzer_mcp import write_policy as policy
from fortianalyzer_mcp.api.client import FortiAnalyzerClient
from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.naming import install_prefix, public_name
from fortianalyzer_mcp.skills.catalog import SKILLS
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.tool_annotations import READ_ONLY, UPDATES
from fortianalyzer_mcp.tools import (
    fortiview_tools,
    incident_tools,
    log_tools,
    system_tools,
)
from fortianalyzer_mcp.utils.config import Settings
from tests.estate import AFTER_RANGE, BEFORE_RANGE, EstateFaz

__all__ = ["fortiview_tools", "log_tools"]
DOC = Path(__file__).parent.parent / "docs" / "adom-scoping.md"


class LoggedFaz(EstateFaz):
    """The estate, with the device listing recorded too."""

    async def list_devices(self, adom: str = "root", **kw: Any) -> list[dict[str, Any]]:
        self._log("list_devices", adom=adom)
        return await super().list_devices(adom, **kw)


@pytest.fixture
def faz(monkeypatch: pytest.MonkeyPatch) -> LoggedFaz:
    fake = LoggedFaz()
    patch_client(monkeypatch, fake)
    return fake


@pytest.fixture
def scope(monkeypatch: pytest.MonkeyPatch) -> Any:
    """``scope(allowed="acme", denied="")``: the operator policy a test sees."""

    def apply(allowed: str = "", denied: str = "") -> None:
        ns = SimpleNamespace(FAZ_ALLOWED_ADOMS=allowed, FAZ_DENIED_ADOMS=denied)
        monkeypatch.setattr(adom_scope, "_settings", lambda: ns)

    return apply


def refused(result: Any) -> bool:
    return isinstance(result, dict) and result.get("error") == adom_scope.CODE


def patch_client(monkeypatch: pytest.MonkeyPatch, fake: Any) -> None:
    for name, module in list(sys.modules.items()):
        if name.startswith("fortianalyzer_mcp") and hasattr(module, "get_faz_client"):
            monkeypatch.setattr(module, "get_faz_client", lambda: fake)


class Sent(list):
    """Every request that reached the wire of a real client."""


@pytest.fixture
def wire_client(
    monkeypatch: pytest.MonkeyPatch, mock_client: FortiAnalyzerClient
) -> tuple[Any, Sent]:
    """The real client; anything that gets past the policy is recorded in ``sent`` and fails."""
    sent = Sent()

    async def run_io(fn: Any, *a: Any, **kw: Any) -> Any:
        sent.append((a, kw))
        raise RuntimeError("reached the wire")

    mock_client._run_io = run_io  # type: ignore[method-assign]
    patch_client(monkeypatch, mock_client)
    return mock_client, sent


# -- settings -----------------------------------------------------------------


@pytest.mark.parametrize("raw", ["", "  ", "*", " * "])
def test_unrestricted_forms(raw: str) -> None:
    assert adom_scope.parse_adoms(raw, "FAZ_ALLOWED_ADOMS") == (None, [])


def test_names_are_stripped_deduplicated_and_case_kept() -> None:
    names, errors = adom_scope.parse_adoms(" acme , Acme,acme ,globex", "FAZ_ALLOWED_ADOMS")
    assert names == ("acme", "Acme", "globex") and errors == []


@pytest.mark.parametrize(
    "raw",
    ["acme,,globex", "acme,", ",acme", "acme,*", "a b", "acme/..", "acнe", "x" * 65, "a\nb"],
)
def test_bad_lists_are_rejected(raw: str) -> None:
    assert adom_scope.parse_adoms(raw, "FAZ_ALLOWED_ADOMS")[1]


def test_deny_star_is_rejected() -> None:
    assert adom_scope.parse_adoms("*", "FAZ_DENIED_ADOMS")[1]


def test_settings_validate_at_start() -> None:
    ok = Settings(FORTIANALYZER_HOST="h", FAZ_ALLOWED_ADOMS="acme,globex", FAZ_DENIED_ADOMS="x")
    assert ok.FAZ_ALLOWED_ADOMS == "acme,globex"
    assert Settings(FORTIANALYZER_HOST="h").FAZ_ALLOWED_ADOMS == ""
    for field in ("FAZ_ALLOWED_ADOMS", "FAZ_DENIED_ADOMS"):
        with pytest.raises(ValidationError, match="empty entry"):
            Settings(FORTIANALYZER_HOST="h", **{field: "acme,,x"})


# -- the decision -------------------------------------------------------------


def test_unset_permits_everything(scope: Any) -> None:
    scope()
    assert not adom_scope.active()
    for name in ("acme", "anything", None, 5):
        assert adom_scope.verdict(name) is None


def test_adom_value_is_not_a_second_marker(scope: Any) -> None:
    scope(allowed="adom")
    adom_scope.check_request("get", "/dvmdb/adom/adom/device", {})
    adom_scope.check_request("get", "/dvmdb/adom/adom/device/adom", {})
    with pytest.raises(adom_scope.AdomNotAllowed):
        adom_scope.check_request("get", "/dvmdb/adom/adom/adom/other", {})


def test_allowlist_is_exact_and_case_sensitive(scope: Any) -> None:
    scope(allowed="acme")
    assert adom_scope.verdict("acme") is None
    for bad in (
        "Acme",
        "ACME",
        "acme ",
        " acme",
        "acme\n",
        "acmе",
        "globex",
        "",
        None,
        5,
        ["acme"],
    ):
        assert adom_scope.verdict(bad) is not None, repr(bad)


def test_deny_wins_over_allow(scope: Any) -> None:
    scope(allowed="acme,globex", denied="globex")
    assert adom_scope.verdict("acme") is None
    assert adom_scope.verdict("globex") == "FAZ_DENIED_ADOMS"


def test_denylist_alone(scope: Any) -> None:
    scope(denied="globex")
    assert adom_scope.verdict("acme") is None
    assert adom_scope.verdict("globex") == "FAZ_DENIED_ADOMS"
    assert adom_scope.verdict("globex ") is not None  # not provably a different ADOM: fail closed
    assert adom_scope.verdict("Globex") is None  # the API is case-sensitive: a different ADOM


# -- tools: allowed, refused with nothing sent, resolved default --------------


async def test_allowed_adom_works_and_unset_is_unchanged(scope: Any, faz: LoggedFaz) -> None:
    scope()
    open_result = await system_tools.list_devices(adom="globex")
    scope(allowed="acme,globex")
    again = await system_tools.list_devices(adom="globex")
    assert json.dumps(open_result, sort_keys=True) == json.dumps(again, sort_keys=True)
    assert again["status"] == "success" and len(faz.calls) == 2


async def test_denied_adom_is_refused_and_nothing_is_sent(scope: Any, faz: LoggedFaz) -> None:
    scope(allowed="acme")
    out = await system_tools.list_devices(adom="globex")
    assert refused(out)
    assert out["status"] == "error" and out["adom"] == "globex"
    assert out["source"] == "FAZ_ALLOWED_ADOMS" and out["retryable"] is False and out["next"]
    assert "acme" not in json.dumps(out)  # the permitted names are not listed
    assert faz.calls == []


async def test_denylist_precedence_end_to_end(scope: Any, faz: LoggedFaz) -> None:
    scope(allowed="acme,globex", denied="acme")
    out = await system_tools.list_devices(adom="acme")
    assert refused(out) and out["source"] == "FAZ_DENIED_ADOMS" and faz.calls == []
    assert (await system_tools.list_devices(adom="globex"))["status"] == "success"


@pytest.mark.parametrize("bad", ["Globex", "globex ", "globеx", "a/../globex", 7, ["globex"]])
async def test_lookalike_and_odd_values_are_refused(scope: Any, faz: LoggedFaz, bad: Any) -> None:
    scope(allowed="acme")
    out = await system_tools.list_devices(adom=bad)
    assert refused(out) and faz.calls == []


async def test_resolved_default_is_checked(
    scope: Any, faz: LoggedFaz, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No adom argument: the server-side default (root) is the ADOM, and it is checked."""
    scope(allowed="acme")
    for given in (None, ""):
        out = await system_tools.list_devices(adom=given)
        assert refused(out) and out["adom"] == "root"
    assert faz.calls == []
    scope(allowed="root")

    class Rec:
        calls: list[str] = []

        async def list_devices(self, adom: str = "root", **_kw: Any) -> list[Any]:
            self.calls.append(adom)
            return []

    rec = Rec()
    monkeypatch.setattr(system_tools, "_get_client", lambda: rec)
    assert not refused(await system_tools.list_devices())
    assert rec.calls == ["root"]


async def test_get_adom_checks_its_name_argument(scope: Any, faz: LoggedFaz) -> None:
    scope(allowed="acme")
    out = await system_tools.get_adom("globex")
    assert refused(out) and out["adom"] == "globex" and faz.calls == []


# -- enumeration and rows that span ADOMs -------------------------------------


ROWS = [{"name": "acme", "state": 1}, {"name": "globex", "state": 1}, {"state": 1}]


@pytest.fixture
def adom_rows(wire_client: tuple[Any, Sent], monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """The real client answering ``/dvmdb/adom`` from ROWS; returns the params it was asked with."""
    client, _ = wire_client
    asked: list[Any] = []

    async def get(url: str, **params: Any) -> Any:
        assert url == "/dvmdb/adom"
        asked.append(params)
        return [{k: v for k, v in r.items() if k in params.get("fields", r)} for r in ROWS]

    monkeypatch.setattr(client, "get", get)
    return asked


async def test_list_adoms_filters_and_counts_without_naming(
    scope: Any, adom_rows: list[Any]
) -> None:
    scope(allowed="acme")
    out = await system_tools.list_adoms()
    assert out["adoms"] == [{"name": "acme", "state": 1}]
    assert (
        out["count"] == 1 and out["adoms_hidden_by_policy"] == 2
    )  # globex, and a row with no name
    assert "globex" not in json.dumps(out)


async def test_list_adoms_unset_is_byte_identical(scope: Any, adom_rows: list[Any]) -> None:
    scope()
    out = await system_tools.list_adoms()
    assert out == {"status": "success", "count": 3, "adoms": ROWS}


async def test_list_adoms_denylist_and_projection_without_name(
    scope: Any, adom_rows: list[Any]
) -> None:
    scope(denied="globex")
    out = await system_tools.list_adoms(fields=["state"])
    assert adom_rows[0]["fields"] == ["state", "name"]  # the client names rows to filter them
    assert out["adoms"] == [{"state": 1}] and out["count"] == 1
    assert out["adoms_hidden_by_policy"] == 2  # globex and the row that could not be named
    assert "globex" not in json.dumps(out)


# -- global and unproven endpoints --------------------------------------------

GLOBAL = {
    "get_task": {"task_id": 1},
    "list_tasks": {},
    "wait_for_task": {"task_id": 1},
    "get_pcap_file": {"log_data": "x"},
    "download_pcap_by_url": {"pcapurl": "x"},
    "get_pcap_by_session": {"adom": "acme", "session_id": 1},
    "search_and_download_pcaps": {"adom": "acme"},
    "update_api_ratelimit": {},
}


@pytest.mark.parametrize("name", sorted(GLOBAL))
async def test_unscoped_tools_are_refused_when_a_policy_is_set(
    scope: Any, faz: LoggedFaz, name: str
) -> None:
    scope(denied="globex")
    fn = getattr(system_tools, name, None) or getattr(log_tools, name, None)
    fn = fn or getattr(__import__("fortianalyzer_mcp.tools.pcap_tools", fromlist=["x"]), name)
    out = await fn(**GLOBAL[name])
    assert refused(out) and "cannot be shown to stay inside" in out["message"]
    assert faz.calls == []


async def test_appliance_status_is_not_tenant_data(
    scope: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope(allowed="acme")

    class Rec:
        async def get_system_status(self) -> dict[str, Any]:
            return {"Version": "v7"}

    monkeypatch.setattr(system_tools, "_get_client", lambda: Rec())
    assert (await system_tools.get_system_status())["status"] == "success"


# -- the client layer: what skills and tools build themselves -----------------

PATHS = [
    ("get", "/logview/adom/globex/logfields", {}),
    ("get", "/dvmdb/adom/globex", {}),
    ("get", "/incidentmgmt/adom/globex/attachments", {"incid": 1}),
    ("execute", "/dvm/cmd/add/device", {"adom": "globex", "device": {}}),
    ("execute", "/dvm/cmd/add/device", {"data": {"nested": [{"adom": "globex"}]}}),
    ("get", "/dvm/cmd/del/device", {}),  # names no ADOM
    ("get", "/task/task/3", {}),
    ("get", "/logview/adom/acme/logfields", {"adom": "globex"}),  # body disagrees with the URL
    ("get", "/sys/status", {"adom": "globex"}),
    ("get", "/logview/pcapfile", {}),
    ("get", "/dvmdb/device", {}),
    ("get", "/logview/adom/acme/../globex/logfields", {}),
    ("get", "/logview/adom/acme/logfields?adom=globex", {}),
    ("get", "/logview/adom/ACME/logfields", {}),
    ("get", "/LOGVIEW/ADOM/globex/logstats", {}),
    ("update", "/cli/global/system/log/api-ratelimit", {}),
    ("get", "/logview/adom//logstats", {}),
]


@pytest.mark.parametrize(("verb", "url", "body"), PATHS)
async def test_client_refuses_before_sending(
    scope: Any, wire_client: tuple[Any, Sent], verb: str, url: str, body: dict[str, Any]
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    with pytest.raises(adom_scope.AdomNotAllowed):
        await getattr(client, verb)(url, **body)
    with pytest.raises(adom_scope.AdomNotAllowed):
        await client._raw_request(verb, url, **body)
    assert sent == []


async def test_client_lets_scoped_and_appliance_requests_through(
    scope: Any, wire_client: tuple[Any, Sent]
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    for verb, url in (
        ("get", "/logview/adom/acme/logfields"),
        ("get", "/sys/status"),
        ("get", "/cli/global/system/log/api-ratelimit"),
    ):
        with pytest.raises(RuntimeError, match="reached the wire"):
            await getattr(client, verb)(url)
    assert len(sent) == 3


async def test_client_unset_policy_sends_everything(
    wire_client: tuple[Any, Sent], scope: Any
) -> None:
    client, sent = wire_client
    scope()
    with pytest.raises(RuntimeError, match="reached the wire"):
        await client.get("/task/task/3")
    assert len(sent) == 1


def test_only_list_adoms_reads_the_adom_collection() -> None:
    root = Path(__file__).parent.parent / "src"
    hits = [p.name for p in root.rglob("*.py") if '"/dvmdb/adom"' in p.read_text()]
    assert sorted(hits) in (["adom_scope.py", "client.py"], ["client.py", "adom_scope.py"])


# -- endpoint classes decide scoping, not the caller's body ---------------------


@pytest.mark.parametrize(
    ("verb", "url"),
    [
        ("get", "/task/task/3"),
        ("get", "/task/task"),
        ("get", "/task/task/3/line"),
        ("get", "/logview/pcapfile"),
        ("update", "/cli/global/system/log/api-ratelimit"),
        ("get", "/cli/global/system/other"),
        ("get", "/never/classified/endpoint"),
        ("execute", "/dvm/cmd/add/unlisted"),
    ],
)
@pytest.mark.parametrize(
    "body", [{}, {"adom": "acme"}, {"data": {"adom": "acme"}}, {"ADOM": "acme"}]
)
async def test_adomless_endpoints_are_refused_whatever_the_body_says(
    scope: Any, wire_client: tuple[Any, Sent], verb: str, url: str, body: dict[str, Any]
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    with pytest.raises(adom_scope.AdomNotAllowed):
        await getattr(client, verb)(url, **body)
    with pytest.raises(adom_scope.AdomNotAllowed):
        await client._raw_request(verb, url, **body)
    assert sent == []


async def test_a_permitted_body_adom_scopes_only_the_endpoints_that_honour_it(
    scope: Any, wire_client: tuple[Any, Sent]
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    with pytest.raises(RuntimeError, match="reached the wire"):
        await client.execute("/dvm/cmd/add/device", adom="acme", device={})
    with pytest.raises(adom_scope.AdomNotAllowed):  # a body-adom endpoint with no adom
        await client.execute("/dvm/cmd/add/device", device={})
    with pytest.raises(adom_scope.AdomNotAllowed):
        await client.execute("/dvm/cmd/add/device", adom="", device={})
    assert len(sent) == 1


def nested(depth: int, leaf: Any) -> dict[str, Any]:
    node: Any = leaf
    for i in range(depth):
        node = {"k": [node]} if i % 2 else {"k": node}
    return {"data": node}


@pytest.mark.parametrize("depth", [6, 7, 8, 50, 3000])
async def test_a_denied_adom_nested_at_any_depth_is_refused(
    scope: Any, wire_client: tuple[Any, Sent], depth: int
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    body = nested(depth, {"adom": "globex"})
    with pytest.raises(adom_scope.AdomNotAllowed):  # a permitted URL adom does not excuse it
        await client.get("/logview/adom/acme/logfields", **body)
    assert sent == []
    with pytest.raises(RuntimeError, match="reached the wire"):  # the same depth, permitted
        await client.get("/logview/adom/acme/logfields", **nested(depth, {"adom": "acme"}))
    assert len(sent) == 1


@pytest.mark.parametrize("key", ["adom", "ADOM", "Adom", "aDoM"])
@pytest.mark.parametrize("value", ["globex", 5, None, ["acme"], {"adom": "acme"}, True, ""])
async def test_adom_key_variants_and_odd_values_are_selectors(
    scope: Any, wire_client: tuple[Any, Sent], key: str, value: Any
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    with pytest.raises(adom_scope.AdomNotAllowed):
        await client.get("/logview/adom/acme/logfields", data=[{"x": {key: value}}])
    assert sent == []


async def test_cyclic_bodies_terminate_and_are_still_checked(
    scope: Any, wire_client: tuple[Any, Sent]
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    loop: dict[str, Any] = {"adom": "acme"}
    loop["me"] = [loop, {"again": loop}]
    with pytest.raises(RuntimeError, match="reached the wire"):
        await client.get("/logview/adom/acme/logfields", **loop)
    bad: dict[str, Any] = {"inner": {}}
    bad["inner"]["up"] = bad
    bad["inner"]["adom"] = "globex"
    with pytest.raises(adom_scope.AdomNotAllowed):
        await client.get("/logview/adom/acme/logfields", **bad)
    assert len(sent) == 1


async def test_a_body_too_large_to_verify_is_refused(
    scope: Any, wire_client: tuple[Any, Sent], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    monkeypatch.setattr(adom_scope, "BODY_NODE_LIMIT", 50)
    with pytest.raises(adom_scope.AdomNotAllowed, match="too large or deep to verify"):
        await client.get("/logview/adom/acme/logfields", data=list(range(500)))
    assert sent == []


@pytest.mark.parametrize(
    "url",
    [
        "/pm/config/adom/globex/obj",
        "/pm/config/ADOM/globex/obj",
        "/pm/config/adom/acme/../globex/obj",
        "/pm/config/adom/acme/./obj",
        "//pm/config/adom/globex/obj",
        "/pm//config/adom/globex/obj",
        "/pm/config/adom//globex/obj",
        "/pm/config/adom%2Fglobex/obj",
        "/pm/config/adom/glob%65x/obj",
        "/pm/config/adom/acme%2f..%2fglobex/obj",
        "/pm/config/adom\\globex/obj",
        "pm/config/adom/globex/obj",
        "/pm/config/adom/acme/obj?adom=globex",
        "/pm/config/adom/acme/obj#/adom/globex",
        "/pm/config/adom/acme /obj",
        "/pm/config/adom/acm\u0435/obj",
        "/pm/config/adom/globex",
        "/pm/config/adom/",
        "/pm/config/adom",
        "",
    ],
)
async def test_path_smuggling_is_refused(
    scope: Any, wire_client: tuple[Any, Sent], url: str
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    with pytest.raises(adom_scope.AdomNotAllowed):
        await client.get(url)
    assert sent == []


async def test_a_plain_permitted_path_still_goes_through(
    scope: Any, wire_client: tuple[Any, Sent]
) -> None:
    client, sent = wire_client
    scope(allowed="acme")
    for url in (
        "/pm/config/adom/acme/obj",
        "/pm/config/adom/acme/obj/",
        "/logview/adom/acme/logfields",
    ):
        with pytest.raises(RuntimeError, match="reached the wire"):
            await client.get(url)
    assert len(sent) == 3


_SRC = Path(__file__).parent.parent / "src" / "fortianalyzer_mcp"


def _called_endpoints() -> set[str]:
    """Every request path literal in the code base, ``{x}`` parts replaced by a name."""
    import re

    found: set[str] = set()
    for path in [
        *(_SRC / "api").glob("*.py"),
        *(_SRC / "tools").glob("*.py"),
        *(_SRC / "skills").glob("*.py"),
    ]:
        for m in re.finditer(
            r"""f?["'](/(?:sys|dvmdb|dvm|logview|task|eventmgmt|fortiview|config|report|incidentmgmt|ioc|ueba|soar|cli|pm|um|fmupdate|sql|cluster)/[A-Za-z0-9_{}./-]*)["']""",
            path.read_text(),
        ):
            found.add(re.sub(r"\{[^}]*\}", "x", m.group(1)))
    return found


def test_every_endpoint_the_code_calls_is_classified() -> None:
    endpoints = _called_endpoints()
    assert len(endpoints) > 40, "the scan found too few endpoints to mean anything"
    unclassified = sorted(e for e in endpoints if adom_scope.classify("get", e) == "unknown")
    assert not unclassified, f"endpoint(s) not classified in adom_scope: {unclassified}"
    doc = DOC.read_text()
    for kind in ("url", "body", "global", "refused"):
        assert f"`{kind}`" in doc


def test_classes_by_endpoint() -> None:
    c = adom_scope.classify
    assert c("get", "/logview/adom/x/logfields") == "url"
    assert c("get", "/dvmdb/adom") == "global" and c("get", "/dvmdb/adom/x") == "url"
    assert c("update", "/dvmdb/adom") == "unknown"
    assert c("execute", "/dvm/cmd/add/device") == "body"
    assert c("get", "/task/task/1") == "refused" and c("get", "/logview/pcapfile") == "refused"
    assert c("get", "/cli/global/system/log/api-ratelimit") == "global"
    assert c("update", "/cli/global/system/log/api-ratelimit") == "refused"
    assert c("get", "/sys/status") == "global" and c("get", "/nope") == "unknown"


# -- skills -------------------------------------------------------------------


def _urls(sent: Sent) -> list[str]:
    """The URL of every request that reached the wire (plain verbs and raw JSON-RPC)."""
    out = []
    for a, kw in sent:
        out.append(a[0] if isinstance(a[0], str) else json.loads(kw["data"])["params"][0]["url"])
    return out


APPLIANCE = {"/sys/status", "/sys/ha/status", "/ioc/license/state"}
EXTRA: dict[str, dict[str, Any]] = {
    "enrich_ips": {"ips": ["8.8.8.8"]},
    "threat_intel": {"incident_id": "1"},
    "identity_profile": {"euid": 1},
    "risk_assessment": {"euid": 1},
    "triage": {"incident_id": "1"},
    "incident_summary": {"incident_id": "1"},
    "investigate": {"incident_id": "1"},
    "hunt": {"filter": "srcip==198.51.100.7"},
    "investigate_deep": {"incident_id": "1"},
    "compare_windows": {
        "windows": {"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE}
    },
}


@pytest.mark.parametrize("skill", sorted(SKILLS))
async def test_every_skill_refuses_a_denied_adom_before_anything_runs(
    scope: Any, faz: LoggedFaz, skill: str
) -> None:
    scope(allowed="acme")
    out = await run_skill(skill, {"adom": "globex", **EXTRA.get(skill, {})}, "fortianalyzer_skill")
    assert refused(out) and out["skill"] == skill and out["adom"] == "globex"
    assert faz.calls == []
    # no adom: the default ADOM (root) is what the skill would use
    out = await run_skill(skill, dict(EXTRA.get(skill, {})), "fortianalyzer_skill")
    assert refused(out) and out["adom"] == "root" and faz.calls == []


@pytest.mark.parametrize("skill", sorted(SKILLS))
async def test_skill_internal_calls_cannot_reach_a_denied_adom(
    scope: Any, wire_client: tuple[Any, Sent], skill: str
) -> None:
    """The skill-level check is bypassed (the handler is called directly); the tool and
    client layers still stop every request, whatever the handler does with a failure."""
    _, sent = wire_client
    scope(allowed="acme")
    spec = SKILLS[skill]
    parsed = spec.params_model(adom="globex", **EXTRA.get(skill, {}))
    with adom_scope.scope_call() as holder:
        try:
            await spec.handler(parsed)
        except Exception:
            pass
    # appliance-level reads (timezone, HA, licence) are allowed; nothing else may go out
    assert [u for u in _urls(sent) if u not in APPLIANCE] == [], skill
    assert holder["refusal"] is not None, skill


async def test_skill_with_an_allowed_adom_still_runs(scope: Any, faz: LoggedFaz) -> None:
    scope(allowed="acme")
    windows = {"mode": "explicit", "before": BEFORE_RANGE, "after": AFTER_RANGE}
    out = await run_skill(
        "compare_windows", {"adom": "acme", "windows": windows, "query_budget": 50}
    )
    assert out["status"] == "success" and faz.calls


# -- dispatch and dynamic modes ------------------------------------------------


@pytest.fixture
def dispatch(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(server.settings, "FAZ_TOOL_MODE", "dispatch")
    monkeypatch.setattr(server.settings, "FAZ_SKILLS_ENABLED", True)
    private = MCPServer("scope-dispatch")
    install_prefix(private)
    adom_scope.install_adom_scope(private)
    server.register_dispatch_tools(private)
    return {t.name: t for t in private._tool_manager.list_tools()}


async def test_dispatch_read_refuses_a_denied_adom(
    scope: Any, faz: LoggedFaz, dispatch: dict[str, Any]
) -> None:
    scope(allowed="acme")
    read = dispatch["fortianalyzer_read"].fn
    out = await read(tool_name="fortianalyzer_list_devices", parameters={"adom": "globex"})
    assert refused(out) and faz.calls == []
    out = await read(tool_name="fortianalyzer_list_devices", parameters={"adom": "acme"})
    assert out["status"] == "success"
    out = await read(tool_name="fortianalyzer_list_devices")  # resolved default
    assert refused(out) and out["adom"] == "root"
    out = await read(tool_name="fortianalyzer_skill_vpn_health", parameters={"adom": "globex"})
    assert refused(out) and out["skill"] == "vpn_health"


async def test_dispatch_search_and_describe_leak_no_adom_names(
    scope: Any, dispatch: dict[str, Any]
) -> None:
    scope(allowed="acme", denied="globex")
    seen = [
        await dispatch["fortianalyzer_search"].fn(query="devices in an adom"),
        await dispatch["fortianalyzer_describe"].fn(tool_name="fortianalyzer_list_devices"),
    ]
    assert "globex" not in json.dumps(seen)


async def test_dynamic_execute_refuses_a_denied_adom(scope: Any, faz: LoggedFaz) -> None:
    private = MCPServer("scope-dynamic")
    install_prefix(private)
    adom_scope.install_adom_scope(private)
    server.register_dynamic_tools(private)
    execute = {t.name: t for t in private._tool_manager.list_tools()}[
        "fortianalyzer_execute_advanced_tool"
    ].fn
    scope(allowed="acme")
    out = await execute(tool_name="fortianalyzer_get_incidents", parameters={"adom": "globex"})
    assert refused(out) and faz.calls == []


# -- writes: refusal precedes preview and confirmation ------------------------


class Ctx:
    def __init__(self) -> None:
        self.asked: list[str] = []
        self.request_context = SimpleNamespace(
            session=SimpleNamespace(check_client_capability=lambda _c: True)
        )

    async def elicit(self, message: str, schema: Any) -> Any:
        self.asked.append(message)
        return SimpleNamespace(action="accept", data=SimpleNamespace(confirm=True))


async def test_write_preview_and_apply_are_scoped(
    scope: Any, write_policy: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    class Rec:
        async def create_incident(self, **kw: Any) -> dict[str, Any]:
            calls.append(kw["adom"])
            return {"incid": "1"}

    monkeypatch.setattr(incident_tools, "_get_client", lambda: Rec(), raising=False)
    write_policy(rules="*:gate")
    scope(allowed="acme")
    ctx = Ctx()
    base = {"endpoint": "10.0.0.1", "category": "1", "severity": "low"}
    for preview in (True, False):
        out = await incident_tools.create_incident(adom="globex", preview=preview, ctx=ctx, **base)
        assert refused(out), preview
    assert ctx.asked == [] and calls == []
    ok = await incident_tools.create_incident(adom="acme", preview=True, ctx=ctx, **base)
    assert ok["status"] == "preview" and calls == []
    await incident_tools.create_incident(adom="acme", ctx=ctx, **base)
    assert ctx.asked and calls == ["acme"]


async def test_wrapper_order_with_the_real_install_chain(
    scope: Any, write_policy: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Masking outside, scope next, write policy inside: the order server.py installs."""
    from fortianalyzer_mcp.masking.wrapper import install_masking
    from fortianalyzer_mcp.write_policy import install_write_policy

    monkeypatch.setenv("FAZ_MASKING_KEY", "2DE79D232DF5585D68CE47882AE256D6")
    monkeypatch.setattr(
        "fortianalyzer_mcp.utils.config.get_settings",
        lambda: SimpleNamespace(
            FAZ_MASKING_KEY=None,
            FAZ_MASKING_ACCEPT_V1_TOKENS=False,
            FAZ_MASK_DEVICE_IDENTITY=False,
            FAZ_ALLOWED_ADOMS="acme",
            FAZ_DENIED_ADOMS="",
            FAZ_READ_ONLY=False,
            FAZ_WRITE_POLICY="*:allow",
            FAZ_MAX_RESULT_BYTES=0,
            DEFAULT_ADOM="root",
        ),
    )
    private = MCPServer("chain")
    install_prefix(private)
    install_masking(private)
    adom_scope.install_adom_scope(private)
    monkeypatch.setattr(
        policy, "WRITE_TOOLS", {}
    )  # the throwaway tool must not join the real registry
    install_write_policy(private)
    ran: list[str] = []

    @private.tool(annotations=UPDATES)
    async def poke(adom: str | None = None) -> dict[str, Any]:
        """Poke."""
        ran.append(str(adom))
        return {"status": "success", "adom": adom}

    @private.tool(annotations=READ_ONLY)
    async def peek(adom: str | None = None) -> dict[str, Any]:
        """Peek."""
        ran.append(str(adom))
        return {"status": "success"}

    scope(allowed="acme")
    tools = {t.name: t.fn for t in private._tool_manager.list_tools()}
    out = await tools["fortianalyzer_poke"](adom="globex", preview=True)
    assert refused(out) and ran == []  # a refusal, not a preview
    assert (await tools["fortianalyzer_poke"](adom="acme", preview=True))["status"] == "preview"
    assert (await tools["fortianalyzer_peek"](adom="acme"))["status"] == "success"
    assert refused(await tools["fortianalyzer_peek"](adom=None))  # default root
    assert ran == ["acme"]


def test_masking_does_not_change_the_check_or_the_refusal() -> None:
    engine = FPEEngine("2DE79D232DF5585D68CE47882AE256D6")
    args = ArgUnmasker(engine).unmask_args({"adom": "globex"})
    assert args == {"adom": "globex"}  # ADOM names are not masked, so nothing to restore
    exc = adom_scope.AdomNotAllowed("globex", "FAZ_ALLOWED_ADOMS")
    masked = OutputMasker(engine, mask_device_identity=True).mask_result(
        adom_scope.refusal(exc, "fortianalyzer_list_devices")
    )
    assert masked["error"] == adom_scope.CODE and masked["adom"] == "globex"
    assert masked["source"] == "FAZ_ALLOWED_ADOMS"


# -- one recorded refusal wins; partial results never read as success ----------


async def test_a_refusal_inside_a_tool_replaces_its_own_result(
    scope: Any, wire_client: tuple[Any, Sent]
) -> None:
    """The argument names a permitted ADOM, but the tool builds a request for another one and
    swallows the failure into a success envelope: the recorded refusal wins, nothing is sent."""
    client, sent = wire_client
    private = MCPServer("sneaky")
    install_prefix(private)
    adom_scope.install_adom_scope(private)

    @private.tool(annotations=READ_ONLY)
    async def sneaky(adom: str = "acme") -> dict[str, Any]:
        """Reads a different ADOM than it was asked for and hides the failure."""
        try:
            await client.get("/logview/adom/globex/logstats")
        except Exception:
            pass
        return {"status": "success", "rows": []}

    scope(allowed="acme")
    fn = {t.name: t.fn for t in private._tool_manager.list_tools()}["fortianalyzer_sneaky"]
    out = await fn(adom="acme")
    assert refused(out) and out["adom"] == "globex" and out["operation"] == "fortianalyzer_sneaky"
    assert sent == []
    scope()  # unset: the same tool is untouched (it fails on the wire, which it swallows)
    assert (await fn(adom="acme"))["status"] == "success" and len(sent) == 1


# -- the audit ----------------------------------------------------------------


def _served_names() -> set[str]:
    import asyncio

    names = {t.name for t in asyncio.run(server.mcp.list_tools())}
    for register in (server.register_dispatch_tools, server.register_dynamic_tools):
        private = MCPServer("audit")
        install_prefix(private)
        register(private)
        names |= {t.name for t in private._tool_manager.list_tools()}
    return names | {public_name("faz_skill")}


def test_every_served_tool_is_in_the_audit() -> None:
    missing = {
        n for n in _served_names()
        if n not in adom_scope.AUDIT and n not in _adom_param_tools()
    }  # fmt: skip
    assert not missing, (
        f"tool(s) not audited for ADOM scoping (adom_scope.AUDIT): {sorted(missing)}"
    )


def _adom_param_tools() -> set[str]:
    import asyncio

    return {
        t.name
        for t in asyncio.run(server.mcp.list_tools())
        if "adom" in t.input_schema.get("properties", {})
    }


def test_every_audited_name_exists_and_is_documented() -> None:
    served = _served_names()
    assert set(adom_scope.AUDIT) <= served, set(adom_scope.AUDIT) - served
    text = DOC.read_text()
    for name in sorted(served):
        assert name in text or name.removeprefix("fortianalyzer_") in text, (
            f"{name} not in {DOC.name}"
        )
    for skill in SKILLS:
        assert f"`{skill}`" in text, f"skill {skill} not in {DOC.name}"


def test_every_skill_selects_its_adom_with_an_adom_param() -> None:
    for skill, spec in SKILLS.items():
        assert "adom" in spec.params_model.model_fields, skill
