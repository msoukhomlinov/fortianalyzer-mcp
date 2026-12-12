"""The default FAZ_TOOL_MODE is dispatch; full and dynamic stay selectable.

Each case runs a fresh interpreter, because the tool registry is process-global
and tests/conftest.py pins full mode for the in-process suite.
"""

import json
import os
import subprocess
import sys

from fortianalyzer_mcp.utils.config import Settings

CHILD = (
    "import asyncio, json\n"
    "from fortianalyzer_mcp.server import mcp\n"
    "print(json.dumps(sorted(t.name for t in asyncio.run(mcp.list_tools()))))\n"
)


def _run(**extra: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "FAZ_TOOL_MODE"}
    env.update({"FORTIANALYZER_HOST": "ci-dummy.local", "FAZ_SKILLS_ENABLED": "false", **extra})
    return subprocess.run(
        [sys.executable, "-c", CHILD], env=env, capture_output=True, text=True, timeout=120
    )


def test_config_default_is_dispatch(monkeypatch) -> None:
    monkeypatch.delenv("FAZ_TOOL_MODE", raising=False)
    assert Settings(_env_file=None).FAZ_TOOL_MODE == "dispatch"


def test_unset_mode_serves_the_dispatch_tools() -> None:
    done = _run()
    assert done.returncode == 0, done.stderr[-2000:]
    assert json.loads(done.stdout.strip().splitlines()[-1]) == [
        "fortianalyzer_describe",
        "fortianalyzer_guide",
        "fortianalyzer_read",
        "fortianalyzer_search",
        "fortianalyzer_write",
    ]


def test_full_mode_still_serves_every_tool() -> None:
    done = _run(FAZ_TOOL_MODE="full")
    assert done.returncode == 0, done.stderr[-2000:]
    names = json.loads(done.stdout.strip().splitlines()[-1])
    assert (
        len(names) >= 70
        and "fortianalyzer_query_logs" in names
        and "fortianalyzer_read" not in names
    )


def test_skills_enabled_in_dispatch_mode_is_honoured_not_ignored() -> None:
    done = _run(FAZ_SKILLS_ENABLED="true")
    assert done.returncode == 0, done.stderr[-2000:]
    assert "ignored" not in done.stderr
    said = [ln for ln in done.stderr.splitlines() if "fortianalyzer_skill_<id>" in ln]
    assert len(said) == 1 and "dispatch catalogue" in said[0]
