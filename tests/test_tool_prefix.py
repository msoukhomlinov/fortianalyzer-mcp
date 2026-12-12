"""Every served tool carries the fortianalyzer_ prefix, in every mode (2.21.0).

The prefix is applied in one place, ``naming.install_prefix``, which patches
``mcp.tool``; these tests fail if any tool is listed without it.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from fortianalyzer_mcp import naming, server

ROOT = Path(__file__).resolve().parent.parent
LIST = (
    "import asyncio, json\n"
    "from fortianalyzer_mcp.server import mcp\n"
    "print(json.dumps([t.name for t in asyncio.run(mcp.list_tools())]))\n"
)


def _listed(mode: str) -> list[str]:
    env = {
        **os.environ,
        "FAZ_TOOL_MODE": mode,
        "FAZ_SKILLS_ENABLED": "true",
        "FORTIANALYZER_HOST": "ci-dummy.local",
        "FORTIANALYZER_API_TOKEN": "placeholder-not-a-real-token",
    }
    out = subprocess.run(
        [sys.executable, "-c", LIST], env=env, capture_output=True, text=True, check=True
    ).stdout
    return json.loads(out.strip().splitlines()[-1])


@pytest.mark.parametrize("mode", ["full", "dynamic", "dispatch"])
def test_every_listed_tool_is_prefixed(mode: str) -> None:
    names = _listed(mode)
    assert names
    unprefixed = [n for n in names if not n.startswith(naming.PREFIX)]
    assert not unprefixed, unprefixed
    assert max(map(len, names)) <= naming.MAX_NAME_LENGTH


async def test_every_catalogued_tool_is_registered_prefixed() -> None:
    tool_map = await server._tool_map()
    assert set(tool_map) == set(server.TOOL_CATALOGUE_NAMES)
    assert all(n.startswith(naming.PREFIX) for n in tool_map)
    assert all(n.startswith(naming.PREFIX) for n in naming.LEGACY)
    assert all(naming.public_name(old) == new for new, old in naming.LEGACY.items())


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("get_system_status", "fortianalyzer_get_system_status"),
        ("faz_search", "fortianalyzer_search"),
        ("faz_skill", "fortianalyzer_skill"),
        ("find_fortianalyzer_tool", "fortianalyzer_find_tool"),
        ("list_fortianalyzer_categories", "fortianalyzer_list_categories"),
        ("fortianalyzer_read", "fortianalyzer_read"),
    ],
)
def test_the_naming_rule(old: str, new: str) -> None:
    assert naming.public_name(old) == new


def test_a_name_over_the_limit_is_refused() -> None:
    with pytest.raises(ValueError, match="exceeds"):
        naming.public_name("x" * naming.MAX_NAME_LENGTH)


def test_the_rename_map_is_current() -> None:
    env = {**os.environ, "FORTIANALYZER_HOST": "ci-dummy.local"}
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_rename_map.py"), "--check"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, "docs/tool-rename-map.md is stale: run scripts/gen_rename_map.py"
