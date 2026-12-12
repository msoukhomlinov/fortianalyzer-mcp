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


def test_capabilities_classification_is_independent_of_the_generator():
    """Spot-check known tools against the committed file, so a generator that misreads
    annotation keys (everything a write, nothing destructive) cannot pass by regenerating
    the same wrong answer."""
    import json
    from pathlib import Path

    caps = {
        c["toolName"]: c
        for c in json.loads(
            (Path(__file__).resolve().parent.parent / "capabilities.json").read_text()
        )["capabilities"]
    }
    for name in (
        "fortianalyzer_query_logs",
        "fortianalyzer_get_system_status",
        "fortianalyzer_read",
        "fortianalyzer_search",
    ):
        assert caps[name]["type"] == "read", name
        assert caps[name]["annotations"]["readOnly"] is True, name
    for name in ("fortianalyzer_delete_device", "fortianalyzer_write"):
        assert caps[name]["type"] == "write", name
        assert caps[name]["annotations"]["destructive"] is True, name
