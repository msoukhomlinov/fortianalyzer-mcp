"""Regenerate capabilities.json from the tools each FAZ_TOOL_MODE registers.

    FORTIANALYZER_HOST=ci-dummy.local uv run python scripts/gen_capabilities.py [--check]

Each mode is listed in a fresh interpreter, because the tool registry is a
process-wide singleton chosen at import time. --check exits 1 when the committed
file differs from what the registry produces.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODES = ("full", "dynamic", "dispatch")
DOMAIN = "fortianalyzer"

_LIST = """
import asyncio, json
from fortianalyzer_mcp.server import mcp
from fortianalyzer_mcp.naming import LEGACY
print(json.dumps([{"name": t.name, "legacy": LEGACY[t.name], "description": t.description or "", "ann": t.annotations.model_dump(by_alias=False) if t.annotations else {}} for t in asyncio.run(mcp.list_tools())]))
"""


def _tools(mode: str, skills: bool = False) -> list[dict]:
    env = {**os.environ, "FAZ_TOOL_MODE": mode, "FAZ_SKILLS_ENABLED": str(skills).lower()}
    env.setdefault("FORTIANALYZER_HOST", "ci-dummy.local")
    env.setdefault("FORTIANALYZER_API_TOKEN", "placeholder-not-a-real-token")
    out = subprocess.run(
        [sys.executable, "-c", _LIST], env=env, capture_output=True, text=True, check=True
    ).stdout
    return json.loads(out.strip().splitlines()[-1])


def _summary(doc: str) -> str:
    """First paragraph of the docstring, before any Args section, in one line."""
    return " ".join(doc.split("\n\n")[0].split("Args:")[0].split()) or "FortiAnalyzer tool"


def build() -> dict:
    caps: dict[str, dict] = {}
    for mode in MODES:
        for t in _tools(mode):
            name, ann = t["name"], t["ann"]
            if name in caps:
                caps[name]["modes"].append(mode)
                continue
            # the id comes from the pre-2.21 function name, so ids stay stable across the rename
            verb, _, rest = t["legacy"].partition("_")
            read = bool(ann.get("read_only_hint"))
            caps[name] = {
                "id": f"{DOMAIN}.{(rest or 'tool').replace('_', '-')}.{verb}",
                "description": _summary(t["description"]),
                "mcpPrimitive": "tool",
                "toolName": name,
                "type": "read" if read else "write",
                "annotations": (
                    {"readOnly": True, "idempotent": bool(ann.get("idempotent_hint"))}
                    if read
                    else {
                        "destructive": bool(ann.get("destructive_hint")),
                        "idempotent": bool(ann.get("idempotent_hint")),
                    }
                ),
                "modes": [mode],
            }
    return {
        "version": json.loads((ROOT / "server.json").read_text())["version"],
        "domain": DOMAIN,
        "capabilities": sorted(caps.values(), key=lambda c: c["toolName"]),
        "genericCapabilityLayer": {
            "enabled": True,
            "optIn": True,
            "modes": {
                m: [c["toolName"] for c in caps.values() if m in c["modes"]] for m in MODES[1:]
            },
        },
        "schemas": {},
    }


def main() -> int:
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    path = ROOT / "capabilities.json"
    if "--check" in sys.argv:
        return 0 if path.read_text() == text else 1
    path.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
