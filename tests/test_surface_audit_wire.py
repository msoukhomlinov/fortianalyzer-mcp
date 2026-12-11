import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

AUDIT = Path(__file__).resolve().parents[1] / "tools" / "surface_audit" / "surface_audit.py"

STUB = textwrap.dedent("""
    import json, sys
    LEAK = sys.argv[1] == "leak"
    for line in sys.stdin:
        m = json.loads(line)
        if "id" not in m:
            continue
        if m["method"] == "initialize":
            r = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
        else:
            if sys.argv[1] == "none":
                print("None", file=sys.stderr, flush=True)
            if LEAK:
                print("DEBUG - API Request: POST http://x/jsonrpc", file=sys.stderr, flush=True)
            r = {"tools": [{"name": "t", "description": "d", "inputSchema": {"type": "object"}}]}
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
""")


def _audit(tmp_path, mode, pattern="API Request:", **extra):
    stub = tmp_path / "stub.py"
    stub.write_text(STUB)
    prof = tmp_path / "p.json"
    prof.write_text(
        json.dumps(
            {
                "mcp_entrypoint": [sys.executable, str(stub), mode],
                "audit_line_pattern": pattern,
                **extra,
            }
        )
    )
    return subprocess.run(
        [sys.executable, str(AUDIT), "--profile", str(prof), "--run-dir", str(tmp_path / "run")],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_backend_call_on_surface_path_flips_wire(tmp_path):
    r = _audit(tmp_path, "leak")
    assert r.returncode == 1 and '"WIRE"' in r.stdout


def test_clean_surface_path_passes(tmp_path):
    assert _audit(tmp_path, "clean").returncode == 0


def test_invalid_profile_regex_exits_2(tmp_path):
    r = _audit(tmp_path, "clean", pattern="(")
    assert r.returncode == 2
    # class name differs by Python version (re.error on 3.12, PatternError on 3.13)
    assert r.stderr.startswith("surface audit:") and "Traceback" not in r.stderr


@pytest.mark.parametrize(
    "extra",
    [
        {"max_surface_bytes": "lots"},
        {"max_surface_bytes": 1.5},
        {"max_surface_bytes": True},
        {"max_tools": "many"},
        {"max_tools": -1},
        {"internal_patterns": "secret"},
        {"internal_patterns": [1]},
        {"surface_calls": "x"},
        {"surface_calls": [{"params": {}}]},
        {"surface_calls": ["x"]},
        {"surface_calls": [{"tool": "t", "params": []}]},
        {"audit_line_pattern": 5},
        {"mcp_entrypoint": "python"},
    ],
)
def test_malformed_profile_value_exits_2(tmp_path, extra):
    r = _audit(tmp_path, "clean", **extra)
    assert r.returncode == 2
    assert "Traceback" not in r.stderr and "CampaignError" in r.stderr


def test_non_object_profile_exits_2(tmp_path):
    prof = tmp_path / "p.json"
    prof.write_text("[]")
    r = subprocess.run(
        [sys.executable, str(AUDIT), "--profile", str(prof), "--run-dir", str(tmp_path / "run")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 2 and "Traceback" not in r.stderr


def test_null_audit_line_pattern_means_no_pattern(tmp_path):
    r = _audit(tmp_path, "none", pattern=None)
    assert r.returncode == 0, r.stdout


@pytest.mark.parametrize(
    ("extra", "kind"),
    [({"max_tools": 0}, "TOOL-COUNT"), ({"max_surface_bytes": 0}, "SIZE-BUDGET")],
)
def test_zero_budget_is_enforced(tmp_path, extra, kind):
    r = _audit(tmp_path, "clean", **extra)
    assert r.returncode == 1
    assert f'"{kind}"' in r.stdout
