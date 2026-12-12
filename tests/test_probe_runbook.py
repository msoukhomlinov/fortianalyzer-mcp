"""The lab probe runbook (docs/probes/RUN-ALL-LAB-PROBES.md) only names real tools and valid arguments.

Every line of a ```call block is ``<tool> <json arguments>``. The tool must be registered (full mode with skills on),
must be annotated read-only, and its arguments must validate against the served input schema; a call of
``fortianalyzer_skill`` must name a catalogued skill whose parameter model accepts ``params``.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

from fortianalyzer_mcp.skills.catalog import SKILLS

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = ROOT / "docs" / "probes" / "RUN-ALL-LAB-PROBES.md"
DUMP = (
    "import asyncio, json\n"
    "from fortianalyzer_mcp.server import mcp\n"
    "tools = asyncio.run(mcp.list_tools())\n"
    "print(json.dumps({t.name: {'schema': t.input_schema, 'read_only': bool(t.annotations and t.annotations.read_only_hint)}"
    " for t in tools}))\n"
)


@pytest.fixture(scope="module")
def served() -> dict[str, dict]:
    env = {
        **os.environ,
        "FAZ_TOOL_MODE": "full",
        "FAZ_SKILLS_ENABLED": "true",
        "FORTIANALYZER_HOST": "ci-dummy.local",
        "FORTIANALYZER_API_TOKEN": "placeholder-not-a-real-token",
    }
    out = subprocess.run(
        [sys.executable, "-c", DUMP], env=env, capture_output=True, text=True, check=True
    ).stdout
    return json.loads(out.strip().splitlines()[-1])


def _calls() -> list[tuple[str, str]]:
    text = RUNBOOK.read_text()
    lines = [
        ln for block in re.findall(r"```call\n(.*?)```", text, re.S) for ln in block.splitlines()
    ]
    return [
        (ln.split(" ", 1)[0], ln.split(" ", 1)[1] if " " in ln else "{}")
        for ln in lines
        if ln.strip()
    ]


def test_runbook_has_calls() -> None:
    assert len(_calls()) >= 100


def test_every_call_names_a_registered_read_only_tool(served: dict[str, dict]) -> None:
    for name, _ in _calls():
        assert name in served, f"{name} is not a registered tool"
        assert served[name]["read_only"], f"{name} is not annotated read-only"


def test_every_call_has_valid_arguments(served: dict[str, dict]) -> None:
    for name, raw in _calls():
        args = json.loads(raw)
        assert isinstance(args, dict), raw
        jsonschema.validate(args, served[name]["schema"])
        if name == "fortianalyzer_skill":
            spec = SKILLS[args["skill"]]
            spec.params_model.model_validate(args.get("params") or {})


def test_runbook_covers_every_plan_and_links_resolve() -> None:
    text = RUNBOOK.read_text()
    for plan in RUNBOOK.parent.glob("*-PLAN.md"):
        assert plan.name in text, f"{plan.name} is not consolidated in the runbook"
    for target in re.findall(r"\]\(([^)#\s]+)\)", text):
        if not target.startswith("http"):
            assert (RUNBOOK.parent / target).exists(), target


def test_runbook_has_no_em_dash() -> None:
    assert "—" not in RUNBOOK.read_text()
