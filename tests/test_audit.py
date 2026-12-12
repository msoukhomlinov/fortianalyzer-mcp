"""Per-call audit log (#11): one record per outermost call, no customer data, ever.

Unit tests build a fresh MCPServer with the layers in the order server.py installs them
(audit outermost). The mode tests run the real server in a child process, because the
wrappers are installed when the server module is imported.
"""

import asyncio
import json
import logging
import os
import subprocess
import sys
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from fortianalyzer_mcp import adom_scope, audit
from fortianalyzer_mcp.naming import install_prefix
from fortianalyzer_mcp.result_cap import install_result_cap
from fortianalyzer_mcp.skills import fanout
from fortianalyzer_mcp.tool_annotations import CREATES, READ_ONLY, UPDATES
from fortianalyzer_mcp.utils.config import Settings
from fortianalyzer_mcp.write_policy import WRITE_TOOLS, install_write_policy

SENTINELS = [
    "198.51.100.77", "sentinel.user@example.test", "srcip==203.0.113.9", "tok_SENTINEL_0123",
    "hunter2-sentinel", "SECRETFILTER", "Zq9-sentinel-device",
]  # fmt: skip
MASKING_KEY = "2DE79D232DF5585D68CE47882AE256D6"


# -- helpers ------------------------------------------------------------------


class Boom(audit._StreamHandler):
    """A sink that cannot be written."""

    def emit(self, record: logging.LogRecord) -> None:
        raise OSError("disk full SECRETFILTER")


@pytest.fixture(autouse=True)
def _reset() -> Iterator[None]:
    known = dict(WRITE_TOOLS)  # the fake write tools below register in the process-wide table
    yield
    WRITE_TOOLS.clear()
    WRITE_TOOLS.update(known)
    audit.configure(None)
    fanout.set_audit_hook(None)
    audit.CALLER.set(None)


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


def records(path: Path) -> list[dict[str, Any]]:
    audit.flush()
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def build(
    path: Path | None = None, *, cap: int | None = None, required: bool = False,
    writer: audit.Writer | None = None,
) -> MCPServer:  # fmt: skip
    server = MCPServer("t")
    install_prefix(server)
    sink = writer or audit.open_sink(str(path), 1_000_000, 3)
    audit.install_audit(server, sink, required)
    if cap is not None:
        install_result_cap(server, cap)
    adom_scope.install_adom_scope(server)
    install_write_policy(server)
    return server


@pytest.fixture
def scope(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    def apply(allowed: str = "", denied: str = "") -> None:
        ns = SimpleNamespace(FAZ_ALLOWED_ADOMS=allowed, FAZ_DENIED_ADOMS=denied)
        monkeypatch.setattr(adom_scope, "_settings", lambda: ns)

    return apply


@pytest.fixture
def policy(write_policy: Any) -> Any:
    return write_policy


# -- settings -----------------------------------------------------------------


def test_defaults_are_off() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local")
    assert s.FAZ_AUDIT_LOG == "" and s.FAZ_AUDIT_REQUIRED_FOR_WRITES is False
    assert s.FAZ_AUDIT_LOG_MAX_BYTES == 10_485_760 and s.FAZ_AUDIT_LOG_BACKUPS == 5


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"FAZ_AUDIT_REQUIRED_FOR_WRITES": True}, "needs FAZ_AUDIT_LOG"),
        ({"FAZ_AUDIT_LOG": "stderr", "FAZ_AUDIT_LOG_MAX_BYTES": 10}, "FAZ_AUDIT_LOG_MAX_BYTES"),
        ({"FAZ_AUDIT_LOG": "stderr", "FAZ_AUDIT_LOG_BACKUPS": 0}, "FAZ_AUDIT_LOG_BACKUPS"),
        ({"FAZ_AUDIT_LOG": "stdout", "MCP_SERVER_MODE": "stdio"}, "stdio protocol"),
        ({"FAZ_AUDIT_LOG": "/tmp"}, "is a directory"),
        ({"FAZ_AUDIT_IDENTITY_HEADER": " aUtHoRiZaTiOn "}, "credential header"),
        ({"FAZ_AUDIT_IDENTITY_HEADER": "Cookie"}, "credential header"),
        ({"FAZ_AUDIT_IDENTITY_HEADER": "bad header"}, "header name"),
        ({"FAZ_AUDIT_TRUST_IDENTITY_HEADER": True}, "needs FAZ_AUDIT_IDENTITY_HEADER"),
    ],
)
def test_settings_are_validated(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Settings(FORTIANALYZER_HOST="x.local", **kwargs)


def test_sink_values_are_normalised() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local", FAZ_AUDIT_LOG=" STDERR ", MCP_SERVER_MODE="http")
    assert s.FAZ_AUDIT_LOG == "stderr"
    Settings(FORTIANALYZER_HOST="x.local", FAZ_AUDIT_LOG="/var/log/a.jsonl",
             FAZ_AUDIT_REQUIRED_FOR_WRITES=True)  # fmt: skip


def test_without_a_sink_nothing_is_installed() -> None:
    server = MCPServer("t")
    before = server.tool
    assert audit.install_audit(server) is False  # FAZ_AUDIT_LOG is unset in the suite
    assert server.tool == before and not audit.active()


# -- the allowlist ------------------------------------------------------------


def test_summarise_keeps_names_flags_allowlisted_numbers_and_lengths_only() -> None:
    values = {
        "adom": "acme", "limit": 50, "epid": 123456, "count_only": True, "fields": ["a", "b"],
        "filter": "srcip==198.51.100.77", "time_range": "7-day", "unused": None,
        "ctx": object(), "top_n": float("nan"),
    }  # fmt: skip
    out = audit.summarise(values)
    assert out["numbers"] == {"limit": 50}  # epid is an identifier, nan is not a number
    assert out["flags"] == {"count_only": True}
    assert out["windows"] == {"time_range": "7-day"}
    assert out["collections"] == {"fields": 2}
    assert out["string_lengths"] == {"adom": 4, "filter": len(values["filter"])}
    assert "unused" not in out["names"] and "ctx" not in out["names"]
    assert "198.51.100.77" not in json.dumps(out)


def test_summarise_counts_names_the_operation_does_not_have() -> None:
    out = audit.summarise({"limit": 5, "SECRETFILTER": 1, "x": "y"}, known={"limit"})
    assert out["names"] == ["limit"] and out["unknown_names"] == 2
    assert "SECRETFILTER" not in json.dumps(out)


def test_a_custom_window_is_not_written() -> None:
    out = audit.summarise({"time_range": "2024-01-01 00:00:00|2024-01-02 00:00:00"})
    assert out["windows"] == {"time_range": "custom"} and "2024" not in json.dumps(out)


def test_codes_and_adom_names_are_validated() -> None:
    assert audit.code_of("RESULT_TOO_LARGE") == "RESULT_TOO_LARGE"
    assert audit.code_of("failed for 198.51.100.77") == "unspecified"
    assert audit.code_of(None) == "unspecified"
    assert audit.adom_name("acme") == "acme" and audit.adom_name("  ") is None
    assert audit.adom_name("a b\nc") == "<invalid>"


async def test_sentinels_in_every_argument_and_error_path_never_reach_the_log(
    log: Path, policy: Any
) -> None:
    server = build(log)
    s = SENTINELS

    @server.tool(annotations=READ_ONLY)
    async def search(
        adom: str = "root", filter: str | None = None, token: str | None = None,
        user: str | None = None, limit: int = 10, parameters: dict | None = None,
    ) -> dict[str, Any]:  # fmt: skip
        return {"status": "success", "rows": [{"srcip": s[0]}], "who": s[1]}

    @server.tool(annotations=READ_ONLY)
    async def fails(filter: str | None = None) -> dict[str, Any]:
        from fortianalyzer_mcp.utils.responses import error_response

        return error_response(error="query_failed", message=f"bad {s[2]} {s[3]}", operation="x")

    @server.tool(annotations=READ_ONLY)
    async def raises(filter: str | None = None) -> dict[str, Any]:
        raise RuntimeError(f"boom {s[4]} {s[5]}")

    await search(filter=s[2], token=s[3], user=s[1], limit=7, parameters={s[6]: s[0], "limit": 3})
    out = await fails(filter=s[5])
    assert out["error"] == "query_failed"
    with pytest.raises(RuntimeError):
        await raises(filter=s[4])
    audit.flush()
    text = log.read_text()
    for sentinel in s:
        assert sentinel not in text, sentinel
    rows = records(log)
    assert [r["tool"] for r in rows] == [
        "fortianalyzer_search",
        "fortianalyzer_fails",
        "fortianalyzer_raises",
    ]
    assert rows[0]["args"]["numbers"] == {"limit": 7}
    assert rows[1]["code"] == "query_failed" and rows[1]["outcome"] == "error"
    assert rows[2]["code"] == "RuntimeError" and rows[2]["outcome"] == "error"


# -- the record ---------------------------------------------------------------


async def test_record_shape_and_response_join(log: Path) -> None:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def get_thing(adom: str = "acme", limit: int = 5) -> dict[str, Any]:
        return {"status": "success", "queries_used": 0, "data": [1, 2, 3]}

    out = await get_thing(adom="acme", limit=5)
    (rec,) = records(log)
    assert out["audit_id"] == rec["audit_id"] and str(uuid.UUID(rec["audit_id"])) == out["audit_id"]
    assert rec["phase"] == "final" and rec["schema"] == audit.SCHEMA_VERSION
    ts = datetime.fromisoformat(rec["ts"])
    assert ts.tzinfo is not None and ts.utcoffset() == UTC.utcoffset(None)
    from fortianalyzer_mcp import __version__

    assert rec["server_version"] == __version__ and rec["mode"] == "full"
    assert rec["tool"] == "fortianalyzer_get_thing" and rec["effect"] == "read"
    assert rec["adom"] == "acme" and rec["outcome"] == "ok" and rec["code"] is None
    assert (
        rec["caller"] == {"principal": "none", "claimed_identity": None, "identity_trust": "none"}
        and rec["transport"] == "unknown"
    )
    assert rec["queries_used"] == 0  # a measured zero is kept, not treated as missing
    assert (
        rec["result_bytes"] == len(json.dumps(out, indent=2).encode())
        and rec["cap_applied"] is False
    )
    assert isinstance(rec["duration_ms"], int) and rec["duration_ms"] >= 0
    assert rec["args"]["numbers"] == {"limit": 5}
    assert "data" not in json.dumps(rec)  # never the result


async def test_default_adom_is_recorded_when_none_is_passed(log: Path) -> None:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def get_thing(adom: str | None = None) -> dict[str, Any]:
        return {"status": "success"}

    await get_thing()
    assert records(log)[0]["adom"] == Settings(FORTIANALYZER_HOST="x.local").DEFAULT_ADOM


async def test_a_sync_tool_is_audited_too(log: Path) -> None:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    def guide() -> dict[str, Any]:
        return {"status": "success"}

    out = guide()
    (rec,) = records(log)
    assert out["audit_id"] == rec["audit_id"] and rec["tool"] == "fortianalyzer_guide"


async def caller_of(log: Path, headers: list[tuple[bytes, bytes]], trust: bool = False) -> Any:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def get_thing() -> dict[str, Any]:
        return {"status": "success"}

    audit.bind_caller(headers, "X-User", trust)
    await get_thing()
    return records(log)[-1]["caller"]


async def test_a_header_identity_is_claimed_and_unverified_by_default(log: Path) -> None:
    caller = await caller_of(log, [(b"x-user", b"alice@msp"), (b"other", b"z")])
    assert caller == {
        "principal": "none",
        "claimed_identity": "alice@msp",
        "identity_trust": "unverified",
    }


async def test_the_operator_can_assert_a_gateway_sets_the_header(log: Path) -> None:
    caller = await caller_of(log, [(b"x-user", b"alice@msp")], trust=True)
    assert caller["identity_trust"] == "gateway" and caller["claimed_identity"] == "alice@msp"


async def test_no_header_is_no_claim_and_an_unconfigured_header_is_never_read(log: Path) -> None:
    caller = await caller_of(log, [(b"other", b"z")])
    assert caller["claimed_identity"] is None and caller["identity_trust"] == "none"
    audit.bind_caller([(b"x-user", b"nope")], "")
    assert audit.CALLER.get() is None


@pytest.mark.parametrize(
    "payload",
    [
        b'alice\nX\n{"audit_id":"forged","outcome":"ok"}',
        b'x","identity_trust":"gateway","principal":"token:forged',
        b"nul\x00byte\r\n\x1b[31m",
        b"A" * 5000,
        "caf\u00e9 \u202e evil".encode(),
    ],
)
async def test_a_claimed_identity_cannot_forge_or_split_a_line(log: Path, payload: bytes) -> None:
    caller = await caller_of(log, [(b"x-user", payload)])
    assert len(caller["claimed_identity"]) <= 128 and caller["identity_trust"] == "unverified"
    assert caller["principal"] == "none"  # a claim cannot reach the server-derived field
    raw = log.read_text()
    assert len(raw.splitlines()) == 1
    assert json.loads(raw)["audit_id"] != "forged" and json.loads(raw)["phase"] == "final"
    assert all(" " <= c <= "~" for c in caller["claimed_identity"])


def test_the_principal_is_a_fixed_label_never_derived_from_the_credential() -> None:
    audit.bind_caller([], "")
    assert audit.PRINCIPAL.get() == "none"
    audit.bind_principal()
    assert audit.PRINCIPAL.get() == "token:configured"


def run_auth_middleware(
    monkeypatch: pytest.MonkeyPatch, token: str | None, auth: bytes | None
) -> Any:
    """What the HTTP middleware leaves for the app behind it, for one request."""
    import uvicorn

    import fortianalyzer_mcp.server as server

    monkeypatch.setattr(server.settings, "MCP_AUTH_TOKEN", token)
    monkeypatch.setattr(server.settings, "MCP_ALLOW_NO_AUTH", True)
    monkeypatch.setattr(server.settings, "FAZ_AUDIT_IDENTITY_HEADER", "X-User")
    captured: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(app=app))
    server.run_http()
    cls = captured["app"].user_middleware[0].cls
    seen: list[Any] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        seen.append((audit.CALLER.get(), audit.PRINCIPAL.get()))

    async def send(_message: Any) -> None:
        return None

    async def receive() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    headers = [(b"x-user", b"mallory")] + ([(b"authorization", auth)] if auth else [])
    scope = {"type": "http", "path": "/mcp", "headers": headers}
    asyncio.run(cls(inner)(scope, receive, send))
    return seen


def test_the_middleware_derives_a_principal_only_from_an_accepted_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ((claim, principal),) = run_auth_middleware(monkeypatch, "secret-token", b"Bearer secret-token")
    assert claim == ("mallory", "unverified") and principal == "token:configured"
    assert run_auth_middleware(monkeypatch, "secret-token", b"Bearer wrong") == []  # refused
    ((claim, principal),) = run_auth_middleware(monkeypatch, None, None)
    assert principal == "none" and claim == ("mallory", "unverified")  # no auth: nothing verified


async def test_one_record_per_outermost_call(log: Path) -> None:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def inner(adom: str = "acme") -> dict[str, Any]:
        return {"status": "success"}

    @server.tool(annotations=READ_ONLY)
    async def outer(adom: str = "acme") -> dict[str, Any]:
        await inner(adom=adom)  # a registered tool called from inside another
        await asyncio.gather(inner(adom="a"), inner(adom="b"))  # and from child tasks
        return {"status": "success"}

    await outer()
    rows = records(log)
    assert [r["tool"] for r in rows] == ["fortianalyzer_outer"]


async def test_parallel_calls_get_distinct_ids_and_intact_lines(log: Path) -> None:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def get_thing(limit: int = 1) -> dict[str, Any]:
        await asyncio.sleep(0)
        return {"status": "success"}

    outs = await asyncio.gather(*(get_thing(limit=i) for i in range(60)))
    ids = {o["audit_id"] for o in outs}
    assert len(ids) == 60
    rows = records(log)
    assert {r["audit_id"] for r in rows} == ids and len(rows) == 60
    assert sorted(r["args"]["numbers"]["limit"] for r in rows) == list(range(60))


async def test_a_cancelled_call_is_still_recorded(log: Path) -> None:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def slow() -> dict[str, Any]:
        await asyncio.sleep(30)
        return {}

    task = asyncio.ensure_future(slow())
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    (rec,) = records(log)
    assert rec["outcome"] == "error" and rec["code"] == "cancelled"


# -- outcomes -----------------------------------------------------------------


async def test_adom_refusal_is_recorded_with_the_stable_code(
    log: Path, scope: Callable[..., None]
) -> None:
    scope(allowed="acme")
    server = build(log)
    ran: list[int] = []

    @server.tool(annotations=READ_ONLY)
    async def get_thing(adom: str = "acme") -> dict[str, Any]:
        ran.append(1)
        return {"status": "success"}

    out = await get_thing(adom="globex")
    (rec,) = records(log)
    assert ran == [] and out["error"] == "ADOM_NOT_ALLOWED" and out["audit_id"] == rec["audit_id"]
    assert rec["outcome"] == "refused" and rec["code"] == "ADOM_NOT_ALLOWED"
    assert rec["adom"] == "globex"  # the tenant the caller asked for


async def test_write_denial_gate_decline_and_apply_carry_the_policy_decision(
    log: Path, policy: Any
) -> None:
    server = build(log)
    ran: list[int] = []

    @server.tool(annotations=UPDATES)
    async def change_thing(adom: str = "acme", name: str = "n") -> dict[str, Any]:
        ran.append(1)
        return {"status": "success"}

    policy(rules="fortianalyzer_change_thing:deny")
    denied = await change_thing(name="SECRETFILTER")
    assert denied["error"] == "OP_NOT_ALLOWED" and ran == []

    policy(rules="fortianalyzer_change_thing:gate")
    from tests.test_write_policy import Ctx

    declined = await change_thing(ctx=Ctx(elicitation=True, confirm=False))
    unsupported = await change_thing()
    assert declined["error"] == "GATE_DECLINED" and unsupported["error"] == "GATE_UNSUPPORTED"

    policy(rules="fortianalyzer_change_thing:allow")
    shown = await change_thing(preview=True)
    assert shown["status"] == "preview" and ran == []
    applied = await change_thing()
    assert ran == [1] and applied["status"] == "success"

    rows = records(log)
    finals = [r for r in rows if r["phase"] == "final"]
    w = [(r["outcome"], r["code"], r["write"][0]["decision"], r["write"][0]["phase"],
          r["write"][0]["gate"]) for r in finals]  # fmt: skip
    assert w == [
        ("refused", "OP_NOT_ALLOWED", "deny", "refused", None),
        ("refused", "GATE_DECLINED", "gate", "refused", "declined"),
        ("refused", "GATE_UNSUPPORTED", "gate", "refused", "unsupported"),
        ("ok", None, "allow", "preview", None),
        ("ok", None, "allow", "apply", None),
    ]
    assert all(r["effect"] == "update" for r in finals)
    assert "SECRETFILTER" not in json.dumps(rows)


async def test_gate_confirmed_is_recorded(log: Path, policy: Any) -> None:
    server = build(log)

    @server.tool(annotations=CREATES)
    async def make_thing() -> dict[str, Any]:
        return {"status": "success"}

    policy(rules="fortianalyzer_make_thing:gate")
    from tests.test_write_policy import Ctx

    await make_thing(ctx=Ctx(elicitation=True))
    final = records(log)[-1]
    assert final["write"][0]["gate"] == "confirmed" and final["effect"] == "create"


async def test_audit_id_counts_toward_cap(log: Path) -> None:
    server = build(log, cap=1000)

    @server.tool(annotations=READ_ONLY)
    async def near_limit() -> dict[str, Any]:
        return {"data": "x" * 970}

    assert (await near_limit())["error"] == "RESULT_TOO_LARGE"


async def test_overflow_is_recorded_and_the_cap_is_marked(log: Path) -> None:
    server = build(log, cap=1000)

    @server.tool(annotations=READ_ONLY)
    async def big(limit: int = 5) -> dict[str, Any]:
        return {"status": "success", "rows": ["x" * 50] * 100}

    out = await big()
    (rec,) = records(log)
    assert out["error"] == "RESULT_TOO_LARGE" and out["audit_id"] == rec["audit_id"]
    assert rec["outcome"] == "overflow" and rec["cap_applied"] is True
    assert rec["attempted_bytes"] == out["attempted_bytes"] and rec["result_bytes"] < 2000


async def test_an_applied_write_over_the_cap_keeps_its_id_and_both_records(
    log: Path, policy: Any
) -> None:
    server = build(log, cap=1000)

    @server.tool(annotations=CREATES)
    async def make_thing() -> dict[str, Any]:
        return {"status": "success", "blob": "x" * 5000}

    out = await make_thing()
    rows = records(log)
    assert out["result_omitted"] is True and out["audit_id"] == rows[0]["audit_id"]
    assert [r["phase"] for r in rows] == ["intent", "final"]
    assert rows[1]["outcome"] == "overflow" and rows[1]["code"] == "result_omitted"


async def test_partial_and_error_outcomes_and_codes(log: Path) -> None:
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def a() -> dict[str, Any]:
        return {"status": "success", "result": {"partial": True, "queries_used": 7}}

    @server.tool(annotations=READ_ONLY)
    async def b() -> dict[str, Any]:
        return {"status": "error", "message": "no code here: 198.51.100.77"}

    await a()
    await b()
    r1, r2 = records(log)
    assert (r1["outcome"], r1["queries_used"]) == ("partial", 7)
    assert (r2["outcome"], r2["code"]) == ("error", "unspecified")
    assert "198.51.100.77" not in json.dumps([r1, r2])


# -- writes: intent then outcome, required flag -------------------------------


async def test_intent_is_on_disk_before_the_write_runs_and_shares_the_audit_id(
    log: Path, policy: Any
) -> None:
    server = build(log)
    seen: list[list[dict[str, Any]]] = []

    @server.tool(annotations=UPDATES)
    async def change_thing(adom: str = "acme") -> dict[str, Any]:
        seen.append(records(log))
        return {"status": "success"}

    out = await change_thing()
    assert [r["phase"] for r in seen[0]] == ["intent"]  # recorded before the apply
    assert seen[0][0]["write"][0]["phase"] == "apply" and seen[0][0]["outcome"] is None
    rows = records(log)
    assert [r["phase"] for r in rows] == ["intent", "final"]
    assert rows[0]["audit_id"] == rows[1]["audit_id"] == out["audit_id"]
    assert rows[1]["intent_recorded"] is True


async def test_a_preview_or_a_refusal_writes_no_intent(log: Path, policy: Any) -> None:
    server = build(log)

    @server.tool(annotations=UPDATES)
    async def change_thing() -> dict[str, Any]:
        return {"status": "success"}

    await change_thing(preview=True)
    policy(rules="*:deny")
    await change_thing()
    assert [r["phase"] for r in records(log)] == ["final", "final"]


async def test_required_for_writes_refuses_before_the_write_when_the_sink_fails(
    policy: Any,
) -> None:
    writer = audit.Writer(Boom())
    server = build(writer=writer, required=True)
    ran: list[int] = []

    @server.tool(annotations=UPDATES)
    async def change_thing() -> dict[str, Any]:
        ran.append(1)
        return {"status": "success"}

    out = await change_thing()
    assert ran == [] and out["error"] == "AUDIT_UNAVAILABLE"
    assert "SECRETFILTER" not in json.dumps(out)  # the sink's error text is not echoed
    assert writer.failures >= 1


async def test_not_required_a_failing_sink_never_stops_a_write(policy: Any) -> None:
    writer = audit.Writer(Boom())
    server = build(writer=writer, required=False)
    ran: list[int] = []

    @server.tool(annotations=UPDATES)
    async def change_thing() -> dict[str, Any]:
        ran.append(1)
        return {"status": "success"}

    out = await change_thing()
    assert ran == [1] and out["status"] == "success"
    assert out["audit_status"] == "unavailable"  # honest: the id has no line behind it
    assert audit.stats()["audit_unavailable"] >= 2  # intent and final


async def test_required_and_a_healthy_sink_applies_normally(log: Path, policy: Any) -> None:
    server = build(log, required=True)

    @server.tool(annotations=UPDATES)
    async def change_thing() -> dict[str, Any]:
        return {"status": "success"}

    out = await change_thing()
    assert out["status"] == "success" and "audit_status" not in out


async def test_required_refuses_a_write_run_outside_an_audited_call(policy: Any, log: Path) -> None:
    """A write that no audited call owns has nothing to record into: fail closed."""
    audit.configure(audit.open_sink(str(log), 1_000_000, 3), required=True)
    assert await audit.intent("fortianalyzer_x") == audit.UNAVAILABLE
    audit.configure(audit.open_sink(str(log), 1_000_000, 3), required=False)
    assert await audit.intent("fortianalyzer_x") is None


# -- a failing sink and reads --------------------------------------------------


async def test_a_failing_sink_never_breaks_a_read_and_is_counted_and_warned_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    writer = audit.Writer(Boom())
    server = build(writer=writer)

    @server.tool(annotations=READ_ONLY)
    async def get_thing() -> dict[str, Any]:
        return {"status": "success", "data": 1}

    with caplog.at_level(logging.WARNING, logger="fortianalyzer_mcp.audit"):
        outs = [await get_thing() for _ in range(5)]
    assert all(o["data"] == 1 and o["audit_status"] == "unavailable" for o in outs)
    assert audit.stats()["audit_unavailable"] == 5
    warnings = [r for r in caplog.records if "audit sink unavailable" in r.getMessage()]
    assert len(warnings) == 1  # once per interval
    assert "SECRETFILTER" not in caplog.text and "disk full" not in caplog.text


# -- rotation -----------------------------------------------------------------


async def test_the_file_is_size_bounded_with_a_fixed_number_of_backups(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    writer = audit.open_sink(str(path), 4096, 2)
    server = build(writer=writer)

    @server.tool(annotations=READ_ONLY)
    async def get_thing(limit: int = 1) -> dict[str, Any]:
        return {"status": "success"}

    for i in range(200):
        await get_thing(limit=i)
    audit.flush()
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["a.jsonl", "a.jsonl.1", "a.jsonl.2"]
    for p in tmp_path.iterdir():
        assert p.stat().st_size <= 4096 + 1500  # a size plus at most the line that crossed it
        assert (p.stat().st_mode & 0o777) == 0o600
        for line in p.read_text().splitlines():
            json.loads(line)  # no torn lines


def test_lines_survive_close_and_the_sink_can_be_swapped(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    writer = audit.open_sink(str(path), 1_000_000, 2)
    for i in range(50):
        writer.submit(json.dumps({"i": i}))
    writer.close()  # what exit does: queued lines are written first
    assert [json.loads(x)["i"] for x in path.read_text().splitlines()] == list(range(50))
    assert writer.submit("late").result() is False and writer.failures == 1


# -- off means identical -----------------------------------------------------


async def test_audit_off_leaves_the_registered_function_untouched() -> None:
    server = MCPServer("t")
    install_prefix(server)
    assert audit.install_audit(server) is False

    async def get_thing() -> dict[str, Any]:
        return {"status": "success"}

    assert server.tool(annotations=READ_ONLY)(get_thing) is get_thing


# -- real server, every mode (child process) ----------------------------------

CHILD = r"""
import asyncio, json, os
import fortianalyzer_mcp.server as server
from fortianalyzer_mcp.skills import fanout

SENT = json.loads(os.environ["SENTINELS"])


class Client:
    created = False

    async def get_alerts(self, **kwargs):
        return {"data": [{"alertid": "1", "epip": SENT[0], "epname": SENT[6]}]}

    async def create_incident(self, **kwargs):
        Client.created = True
        return {"incid": "1"}

    async def list_adoms(self, **kwargs):
        return [{"name": "acme"}, {"name": "globex"}]

    async def get_adom(self, **kwargs):
        return {"name": "acme"}


def parse(answer):
    return json.loads(answer.content[0].text)


async def main():
    from fortianalyzer_mcp.tools import dvm_tools, event_tools, incident_tools, system_tools
    client = Client()
    server.faz_client = client
    for mod in (dvm_tools, event_tools, incident_tools, system_tools):
        mod._get_client = lambda: client
    mode = server.settings.FAZ_TOOL_MODE
    args = {"time_range": "2024-01-01 00:00:00|2024-01-02 00:00:00", "filter": SENT[5],
            "adom": "acme"}
    out = {}
    if mode == "full":
        out["read"] = parse(await server.mcp.call_tool("fortianalyzer_get_alerts", args))
        out["write"] = parse(await server.mcp.call_tool(
            "fortianalyzer_create_incident",
            {"endpoint": SENT[0], "category": "1", "severity": "low"}))
    else:
        reader, writer = (
            ("fortianalyzer_execute_advanced_tool",) * 2 if mode == "dynamic"
            else ("fortianalyzer_read", "fortianalyzer_write"))
        out["read"] = parse(await server.mcp.call_tool(
            reader, {"tool_name": "fortianalyzer_get_alerts", "parameters": args}))
        out["write"] = parse(await server.mcp.call_tool(
            writer, {"tool_name": "fortianalyzer_create_incident",
                     "parameters": {"endpoint": SENT[0], "category": "1", "severity": "low"}}))
        out["unknown"] = parse(await server.mcp.call_tool(
            reader, {"tool_name": SENT[3], "parameters": {SENT[1]: SENT[2]}}))
    if mode == "full":
        out["tenant"] = parse(await server.mcp.call_tool("fortianalyzer_get_adom", {"name": "globex"}))
    else:
        out["tenant"] = parse(await server.mcp.call_tool(
            reader, {"tool_name": "fortianalyzer_get_adom", "parameters": {"name": "globex"}}))
    out["created"] = Client.created
    print(json.dumps(out))


asyncio.run(main())
"""


def run_child(mode: str, log: Path | None, masking: bool = False, **env: str) -> dict[str, Any]:
    full = {
        **os.environ,
        "FAZ_TOOL_MODE": mode,
        "FORTIANALYZER_HOST": "ci-dummy.local",
        "MASKING_ENABLED": "true" if masking else "false",
        "FAZ_MASKING_KEY": MASKING_KEY,
        "FAZ_SKILLS_ENABLED": "false",
        "FAZ_WRITE_POLICY": "creates:allow",
        "FAZ_AUDIT_LOG": str(log) if log else "",
        "SENTINELS": json.dumps(SENTINELS),
        **env,
    }
    done = subprocess.run(
        [sys.executable, "-c", CHILD], env=full, capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr[-2000:]
    out: dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
    return out


def strip_id(node: Any) -> Any:
    """The response without its audit_id; the catalogue listing's order is a set's, so sorted."""
    if isinstance(node, dict):
        return {
            k: sorted(v) if k == "available_tools" else strip_id(v)
            for k, v in node.items()
            if k != "audit_id"
        }
    return node


@pytest.mark.parametrize("masking", [False, True])
@pytest.mark.parametrize("mode", ["full", "dispatch", "dynamic"])
def test_every_mode_one_record_per_call_no_customer_value_and_off_is_identical(
    mode: str, masking: bool, tmp_path: Path
) -> None:
    off = run_child(mode, None, masking)
    assert "audit_id" not in json.dumps(off) and "audit_status" not in json.dumps(off)

    log = tmp_path / "audit.jsonl"
    on = run_child(mode, log, masking)
    assert strip_id(on["read"]) == off["read"] or masking  # masked tokens differ per process
    if not masking:
        assert strip_id(on) == strip_id(off)  # identical apart from the audit_id
    text = log.read_text()
    for sentinel in SENTINELS:
        assert sentinel not in text, (mode, masking, sentinel)
    rows = [json.loads(line) for line in text.splitlines()]
    finals = [r for r in rows if r["phase"] == "final"]
    expected = 3 if mode == "full" else 4
    assert finals[-1]["adom"] == "globex"
    assert len(finals) == expected  # one per outermost call, never per internal call
    assert [r["phase"] for r in rows].count("intent") == 1  # the one applied write
    assert len({r["audit_id"] for r in finals}) == expected
    ids = [on["read"]["audit_id"], on["write"]["audit_id"]]
    assert ids == [finals[0]["audit_id"], finals[1]["audit_id"]]
    assert all(r["mode"] == mode for r in rows)
    if mode == "full":
        assert finals[0]["tool"] == "fortianalyzer_get_alerts" and finals[0]["adom"] == "acme"
        assert finals[1]["effect"] == "create" and finals[1]["write"][0]["phase"] == "apply"
    else:
        assert finals[0]["operation"] == "fortianalyzer_get_alerts"
        assert finals[0]["tool"] in ("fortianalyzer_read", "fortianalyzer_execute_advanced_tool")
        assert finals[1]["operation"] == "fortianalyzer_create_incident"
        assert finals[1]["effect"] == "create" and finals[1]["outcome"] == "ok"
        assert finals[2]["operation"] is None  # an unregistered name is caller text
        assert finals[2]["outcome"] == "error"


SKILL_CHILD = r"""
import asyncio, json, os, sys
sys.path.insert(0, os.getcwd())
import fortianalyzer_mcp.server as server
from tests.estate import EstateFaz
from tests.test_adom_scope import patch_client


def parse(answer):
    return json.loads(answer.content[0].text)


async def main():
    class Mp:
        def setattr(self, module, name, value):
            setattr(module, name, value)

    fake = EstateFaz()
    server.faz_client = fake
    patch_client(Mp(), fake)
    mode = server.settings.FAZ_TOOL_MODE
    out = {}
    one = {"skill": "posture_health", "params": {"adom": "acme"}}
    many = {"skill": "posture_health", "params": {"adoms": ["acme", "globex"]}}
    if mode == "full":
        out["one"] = parse(await server.mcp.call_tool("fortianalyzer_skill", one))
        out["many"] = parse(await server.mcp.call_tool("fortianalyzer_skill", many))
    else:
        for key, spec in (("one", one), ("many", many)):
            out[key] = parse(await server.mcp.call_tool(
                "fortianalyzer_read",
                {"tool_name": "fortianalyzer_skill_posture_health", "parameters": spec["params"]}))
    print(json.dumps(out))


asyncio.run(main())
"""


@pytest.mark.parametrize("mode", ["full", "dispatch"])
def test_a_skill_and_a_fanout_each_write_one_parent_record(mode: str, tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    env = {
        **os.environ, "FAZ_TOOL_MODE": mode, "FORTIANALYZER_HOST": "ci-dummy.local",
        "FAZ_SKILLS_ENABLED": "true", "FAZ_AUDIT_LOG": str(log), "MASKING_ENABLED": "false",
        "FAZ_ALLOWED_ADOMS": "acme,globex",
    }  # fmt: skip
    done = subprocess.run(
        [sys.executable, "-c", SKILL_CHILD], env=env, capture_output=True, text=True,
        timeout=180, cwd=Path(__file__).parent.parent,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr[-3000:]
    out = json.loads(done.stdout.strip().splitlines()[-1])
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(rows) == 2, [(r["tool"], r["skill_id"]) for r in rows]  # not one per ADOM child
    one, many = rows
    assert one["skill_id"] == "posture_health" and one["adom"] == "acme" and one["fanout"] is None
    assert one["audit_id"] == out["one"]["audit_id"]
    assert many["audit_id"] == out["many"]["audit_id"] and many["adom"] is None
    fan = many["fanout"]
    assert fan["requested"] == fan["permitted"] == ["acme", "globex"]
    assert fan["requested_count"] == 2 and fan["refused_count"] == 0
    assert sum(fan["child_outcomes"].values()) == 2
    assert fan["succeeded_count"] + fan["failed_count"] == 2
    assert many["args"]["collections"] == {"params" if mode == "full" else "parameters": 1}
    assert many["params"]["collections"] == {"adoms": 2}
    if mode == "dispatch":
        assert many["operation"] == "fortianalyzer_skill_posture_health"


def test_the_fanout_hook_needs_an_audited_call() -> None:
    with pytest.raises(LookupError):
        audit._fanout_hook({"requested": ["acme"]})


async def test_no_part_or_hash_of_the_credential_is_in_any_audit_line(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    from fortianalyzer_mcp.utils.config import get_settings

    token = "tok_SENTINEL_0123456789abcdef"
    monkeypatch.setattr(get_settings(), "MCP_AUTH_TOKEN", token)
    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def get_thing() -> dict[str, Any]:
        return {"status": "success"}

    audit.bind_caller([], "")
    audit.bind_principal()
    await get_thing()
    text = log.read_text()
    secrets = [token, token[:8], f"Bearer {token}"]
    for algo in ("sha256", "sha1", "md5", "sha512"):
        digest = hashlib.new(algo, token.encode()).hexdigest()
        secrets += [digest[:12], digest[:16], digest]
        digest = hashlib.new(algo, b"Bearer " + token.encode()).hexdigest()
        secrets += [digest[:12], digest[:16], digest]
    secrets.append(
        hashlib.sha256(b"faz-audit-principal:" + b"Bearer " + token.encode()).hexdigest()[:12]
    )
    for secret in secrets:
        assert secret not in text, secret
    assert json.loads(text)["caller"]["principal"] == "token:configured"


def test_a_short_token_warns_at_start_and_a_long_one_does_not(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import fortianalyzer_mcp.server as server

    with caplog.at_level(logging.WARNING, logger="fortianalyzer_mcp.server"):
        monkeypatch.setattr(server.settings, "MCP_AUTH_TOKEN", "short-SENTINEL-token")
        server._ensure_http_auth_or_die()
        assert "shorter than 24" in caplog.text and "SENTINEL" not in caplog.text
        caplog.clear()
        monkeypatch.setattr(server.settings, "MCP_AUTH_TOKEN", "x" * 32)
        server._ensure_http_auth_or_die()
        assert "shorter than" not in caplog.text


@pytest.mark.parametrize("required", [True, False])
async def test_failed_intent_then_healthy_final(
    log: Path, policy: Any, required: bool, monkeypatch
) -> None:
    writer = audit.open_sink(str(log), 1_000_000, 3)
    write = writer._write
    monkeypatch.setattr(
        writer,
        "_write",
        lambda line: False if json.loads(line)["phase"] == "intent" else write(line),
    )
    server = build(writer=writer, required=required)

    @server.tool(annotations=UPDATES)
    async def change_thing() -> dict[str, Any]:
        return {"status": "success"}

    out = await change_thing()
    assert out["audit_status"] == "unavailable"
    assert (out["status"] == "success") is not required
    (final,) = records(log)
    assert final["intent_recorded"] is False


async def test_sdk_error_ids(log: Path) -> None:
    import anyio
    from mcp.client.session import ClientSession
    from mcp.shared.memory import create_client_server_memory_streams

    server = build(log)

    @server.tool(annotations=READ_ONLY)
    async def example(count: int) -> dict[str, Any]:
        raise ValueError("SECRETFILTER")

    low = server._lowlevel_server
    async with (
        create_client_server_memory_streams() as (client, streams),
        anyio.create_task_group() as group,
    ):
        group.start_soon(low.run, *streams, low.create_initialization_options())
        async with ClientSession(*client) as session:
            await session.initialize()
            for i, (name, args) in enumerate(
                [
                    ("SECRETFILTER", {}),
                    ("fortianalyzer_example", {"count": "SECRETFILTER"}),
                    ("fortianalyzer_example", {"count": 1}),
                ],
                1,
            ):
                reply = await session.call_tool(name, args)
                rows = records(log)
                assert reply.is_error and len(rows) == i
                assert rows[-1]["outcome"] == "error"
                assert rows[-1]["audit_id"] in str(reply.content)
                assert "SECRETFILTER" not in json.dumps(rows)
        group.cancel_scope.cancel()


def test_http_identity_reaches_the_audited_tool(monkeypatch: pytest.MonkeyPatch, log: Path) -> None:
    import uvicorn
    from starlette.testclient import TestClient

    import fortianalyzer_mcp.server as server

    mcp = build(log)

    @mcp.tool(annotations=READ_ONLY)
    async def probe() -> dict[str, Any]:
        return {"status": "success"}

    monkeypatch.setattr(server, "mcp", mcp)
    monkeypatch.setattr(server, "_start_faz_client", lambda: None)

    async def stop(task: Any) -> None:
        pass

    monkeypatch.setattr(server, "_stop_faz_client", stop)
    monkeypatch.setattr(server.settings, "MCP_AUTH_TOKEN", "SECRETFILTER")
    monkeypatch.setattr(server.settings, "FAZ_AUDIT_IDENTITY_HEADER", "X-User")
    apps = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: apps.append(app))
    server.run_http()
    with TestClient(apps[0], base_url="http://127.0.0.1:8000") as client:
        for user in ("alice", "bob"):
            response = client.post(
                "/mcp",
                headers={
                    "Authorization": "Bearer SECRETFILTER",
                    "X-User": user,
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "fortianalyzer_probe", "arguments": {}},
                },
            )
            assert response.status_code == 200, response.text
            row = records(log)[-1]
            assert row["audit_id"] in response.text
            assert row["caller"]["claimed_identity"] == user
            assert row["caller"]["principal"] == "token:configured"
    assert "SECRETFILTER" not in log.read_text()
