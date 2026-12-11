import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "surface_audit"))
from _common import Evidence  # noqa: E402


def test_audit_line_redacts_known_secret(tmp_path):
    ev = Evidence(tmp_path, "m")
    ev.secrets = {"FORTIANALYZER_API_TOKEN": "s3cr3t-token-value"}
    ev.audit_line("auth failed for s3cr3t-token-value")
    text = ev.audit_path.read_text()
    assert "s3cr3t-token-value" not in text and "auth failed" in text
