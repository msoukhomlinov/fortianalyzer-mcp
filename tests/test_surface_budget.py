"""Served-surface budget check (local, not wired into CI): tools/list plus server instructions, per tool mode, over stdio.

Budgets come from tests/conformance/surface-audit-<mode>.profile.json (one source of truth, also
usable by the skill's surface_audit.py run locally, see docs/surface-baseline.md). Each mode runs
the real server as a subprocess with a dummy host, so a clean run also shows the surface path
needs no appliance.
"""

import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

CONF = Path(__file__).parent / "conformance"
MODES = sorted(
    p.name.split(".")[0].removeprefix("surface-audit-")
    for p in CONF.glob("surface-audit-*.profile.json")
)
MAX_TEXT = 4096  # clients truncate upfront tool descriptions and instructions here

# No known allowances from the fortianalyzer_guide change (phase 3) on.
LONG_TEXT_ALLOWED: set[str] = set()
UNDESCRIBED_ALLOWED: set[str] = set()


def _profile(mode):
    return json.loads((CONF / f"surface-audit-{mode}.profile.json").read_text())


async def _fetch(mode):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    env.update(
        FORTIANALYZER_HOST="ci-dummy.local",
        FORTIANALYZER_API_TOKEN="placeholder-not-a-real-token",
        FAZ_TOOL_MODE=mode,
    )
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "fortianalyzer_mcp"], env=env
    )
    async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
        init = await session.initialize()
        tools = (await session.list_tools()).tools
    return [
        t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools
    ], init.instructions or ""


@pytest.fixture(scope="module", params=MODES)
def surface(request):
    tools, instructions = asyncio.run(_fetch(request.param))
    return request.param, tools, instructions


def _bytes(node):
    return len(json.dumps(node, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _described(spec):
    if not isinstance(spec, dict):
        return False
    if str(spec.get("description") or "").strip():
        return True
    branches = spec.get("anyOf") or spec.get("oneOf")
    return bool(branches) and all(_described(b) for b in branches)


def test_modes_found():
    assert {"full", "dynamic"} <= set(MODES)


def test_tool_count_within_budget(surface):
    mode, tools, _ = surface
    assert tools, "server served no tools"
    assert len(tools) <= _profile(mode)["max_tools"]


def test_total_bytes_within_budget(surface):
    mode, tools, instructions = surface
    total = sum(_bytes(t) for t in tools) + _bytes(instructions)
    assert total <= _profile(mode)["max_surface_bytes"], total


def test_every_tool_and_parameter_is_described(surface):
    _, tools, _ = surface
    missing = [
        f"{t['name']}: no description" for t in tools if not t.get("description", "").strip()
    ]
    for t in tools:
        for p, spec in (t.get("inputSchema", {}).get("properties") or {}).items():
            if not _described(spec):
                missing.append(f"{t['name']}.{p}")
    assert set(missing) <= UNDESCRIBED_ALLOWED, missing


def test_no_text_over_cap(surface):
    _, tools, instructions = surface
    long = [t["name"] for t in tools if len(t.get("description", "")) > MAX_TEXT]
    long += [
        f"{t['name']}.{p}"
        for t in tools
        for p, s in (t["inputSchema"].get("properties") or {}).items()
        if len(str(s.get("description", ""))) > MAX_TEXT
    ]
    if len(instructions) > MAX_TEXT:
        long.append("instructions")
    assert set(long) <= LONG_TEXT_ALLOWED, long


def test_no_root_combinators_and_object_schemas(surface):
    _, tools, _ = surface
    bad = [
        t["name"]
        for t in tools
        if t["inputSchema"].get("type") != "object"
        or {"oneOf", "anyOf", "allOf"} & set(t["inputSchema"])
    ]
    assert not bad, bad


def _digest(tools, instructions):
    blob = json.dumps(
        {"tools": tools, "instructions": instructions}, ensure_ascii=False, separators=(",", ":")
    )
    return {
        "bytes": len(blob.encode("utf-8")),
        "sha256": hashlib.sha256(blob.encode("utf-8")).hexdigest(),
    }


def _expected():
    return json.loads((CONF / "surface-digest.json").read_text())


def test_served_surface_is_identical_on_supported_interpreters():
    # Tolerance is zero: a difference between interpreters is a bug (#62), not headroom.
    exp = _expected()
    assert len(exp) >= 2 and len({json.dumps(v, sort_keys=True) for v in exp.values()}) == 1, exp


def test_served_surface_matches_recorded_digest(surface):
    mode, tools, instructions = surface
    key = f"{sys.version_info[0]}.{sys.version_info[1]}"
    exp = _expected()
    assert key in exp, (
        f"Python {key} has no recorded surface digest in tests/conformance/surface-digest.json: "
        "run the suite there, compare with the other versions and add an entry (docs/testing.md)"
    )
    got = _digest(tools, instructions)
    assert got == exp[key][mode], (
        f"served {mode} surface changed on Python {key}: got {got}; if the edit is intended, "
        "regenerate tests/conformance/surface-digest.json for every supported version (docs/testing.md)"
    )
