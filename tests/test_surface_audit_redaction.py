import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "surface_audit"))
import re  # noqa: E402

from _common import Evidence  # noqa: E402
from surface_audit import audit_leaks  # noqa: E402


def test_audit_line_redacts_known_secret(tmp_path):
    ev = Evidence(tmp_path, "m")
    ev.secrets = {"FORTIANALYZER_API_TOKEN": "s3cr3t-token-value"}
    ev.audit_line("auth failed for s3cr3t-token-value")
    text = ev.audit_path.read_text()
    assert "s3cr3t-token-value" not in text and "auth failed" in text


def test_leak_excerpt_redacts_secret_even_when_window_cuts_it():
    secret = "S" * 45 + "-fake-secret-value"
    text = f"debug password={secret} trailing"
    scanners = [("pattern 'password='", re.compile("password="))]
    (v,) = audit_leaks([("w", text)], scanners, {"FAZ_TOKEN": secret})
    assert secret not in v["detail"] and "SSSSS" not in v["detail"]
    assert "<redacted:FAZ_TOKEN>" in v["detail"]
