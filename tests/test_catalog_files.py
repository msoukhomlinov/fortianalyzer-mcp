"""server.json and capabilities.json must match the tool registry and pyproject."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_capabilities_json_is_current():
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_capabilities.py"), "--check"],
        env={"FORTIANALYZER_HOST": "ci-dummy.local", "PATH": ""},
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, "capabilities.json is stale: run scripts/gen_capabilities.py"


def test_server_json_matches_pyproject():
    py = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    srv = json.loads((ROOT / "server.json").read_text())
    assert srv["name"] == srv["package"]["name"] == py["name"]
    assert srv["version"] == py["version"]
    assert srv["package"]["entryPoint"] in py["scripts"]
    assert any(d.startswith("pyfmg") and "2745202a" in d for d in py["dependencies"])
