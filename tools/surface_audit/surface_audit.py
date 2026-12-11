#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""The MCP-surface audit: captures every served string over stdio at zero backend calls and
machine-scans it for leaks and completeness.

THE AGENT EXECUTES THIS SCRIPT; it does not read it for instructions.

    python3 scripts/surface_audit.py --profile PROFILE.json --run-dir DIR [--out PATH] [--dry-run]

Captured: tools/list (all pages) — names, titles, descriptions, input/output schemas,
annotations — plus the result of every profile "surface_calls" entry ({"tool", "params"}):
the server's served-text tools (catalog pages, describe records) that an agent reads to learn
the surface. Receipts/audit/inspect land under <run-dir>/e2e/ (marker surface-audit-<epoch>).

Violations (each {kind, where, detail}; values of credentials are never written):
    LEAK               a served string matches a profile "internal_patterns" regex, contains
                       the server repo's absolute path, or contains a credentials_source value
    MISSING-DESCRIPTION  a tool with an empty description
    BAD-SCHEMA         a tool whose inputSchema is not a JSON-schema object
    UNDESCRIBED-PARAM  an input property without a description
    DUPLICATE-TOOL     two tools with one name
    SURFACE-CALL-ERROR a surface call returned isError
    WIRE               a surface call, initialize or tools/list cost backend calls (reading the
                       surface must be free)
    NO-TOOLS           tools/list served nothing — an empty surface is not an audited one
    SIZE-BUDGET        tools/list plus server instructions exceed the profile "max_surface_bytes"
    TOOL-COUNT         more tools served than the profile "max_tools"
    ROOT-COMBINATOR    an inputSchema with oneOf/anyOf/allOf at its root (reported, unverified
                       and summary-only: the Claude API rejects root-level oneOf/anyOf and
                       Claude Code flattens such schemas, hiding the real served cost; all
                       three are forbidden here regardless)
    LONG-TEXT          a tool description or the server instructions over 4096 characters
                       (clients truncate upfront text at that length; unverified, summary-only)

The report's "size" block is the always-on context cost, in bytes of compact JSON: total,
approxTokens (total/4), instructions, the inputSchema/outputSchema/description split, the
largest tools, and groups of tools serving an identical inputSchema (dedupe or merge
candidates). Run once per served profile: the budget is per profile, not per catalogue.

Profile keys: mcp_entrypoint (required, command list), node_repo (working directory, default
the current directory), audit_line_pattern (regex matching one backend-call line on the
server's stderr; empty = nothing is counted, correct for a mock-mode server),
ready_line (optional substring that marks the server ready before initialize),
credentials_source (optional env file whose KEY=VALUE lines are injected into the child and
leak-scanned, values never written), internal_patterns (list of leak regexes),
max_surface_bytes (optional integer size budget), max_tools (optional integer tool-count cap)
and surface_calls (see above). A server whose
stdio startup validates credentials takes clearly fake placeholders through credentials_source.

Stdout is the report JSON (also written to --out, default <run-dir>/reports/surface-audit.json);
diagnostics on stderr. Exit codes: 0 no violations (verdict PASS); 1
violations (verdict FAIL); 2 the operation failed (bad profile, server would not start);
3 usage error, including a profile whose mcp_entrypoint still holds the scaffold's `<bin>`
placeholder (also under --dry-run). --dry-run prints the plan and spawns nothing.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import CampaignError, Evidence, MCPStdioClient, Profile, WireLedger, redact_value  # noqa: E402

# a credential value shorter than this would match ordinary words — not a leak signal
MIN_SECRET_LEN = 6
# clients truncate upfront tool descriptions and server instructions at this many characters
MAX_UPFRONT_CHARS = 4096


def strings(node, path: str):
    """Every string in a JSON value, with its dotted path."""
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from strings(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from strings(v, f"{path}[{i}]")


def leak_scanners(profile: Profile):
    """(label, regex) pairs. A credential's label names its KEY, never its value."""
    out = [(f"pattern {p!r}", re.compile(p)) for p in profile.get("internal_patterns") or []]
    out.append(("server repo absolute path", re.compile(re.escape(str(Path(profile.node_repo).resolve())))))
    out += [(f"value of credential {k}", re.compile(re.escape(v)))
            for k, v in profile.credentials().items() if len(v) >= MIN_SECRET_LEN]
    return out


def described(spec) -> bool:
    """A property is described by its own description, or by one on every anyOf/oneOf branch."""
    if not isinstance(spec, dict):
        return False
    if str(spec.get("description") or "").strip():
        return True
    branches = spec.get("anyOf") or spec.get("oneOf")
    return bool(branches) and all(described(b) for b in branches)


def audit_tools(tools: list[dict]) -> list[dict]:
    v, seen = [], set()
    for t in tools:
        name = t.get("name", "?")
        if name in seen:
            v.append({"kind": "DUPLICATE-TOOL", "where": name, "detail": "served twice"})
        seen.add(name)
        desc = str(t.get("description") or "")
        if not desc.strip():
            v.append({"kind": "MISSING-DESCRIPTION", "where": name, "detail": "empty description"})
        elif len(desc) > MAX_UPFRONT_CHARS:
            v.append({"kind": "LONG-TEXT", "where": name, "detail": f"description {len(desc)} chars > {MAX_UPFRONT_CHARS}"})
        schema = t.get("inputSchema")
        if not isinstance(schema, dict) or schema.get("type") != "object":
            v.append({"kind": "BAD-SCHEMA", "where": name, "detail": "inputSchema is not a JSON-schema object"})
            continue
        root = [k for k in ("oneOf", "anyOf", "allOf") if k in schema]
        if root:
            v.append({"kind": "ROOT-COMBINATOR", "where": name, "detail": f"root-level {', '.join(root)}"})
        for prop, spec in (schema.get("properties") or {}).items():
            if not described(spec):
                v.append({"kind": "UNDESCRIBED-PARAM", "where": f"{name}.{prop}", "detail": "no description"})
    return v


def nbytes(node) -> int:
    return len(json.dumps(node, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) if node is not None else 0


def surface_size(tools: list[dict], instructions) -> dict:
    """The always-on context cost of the surface, split so the dominant part is visible."""
    per = sorted(((nbytes(t), t.get("name", "?")) for t in tools), reverse=True)
    groups: dict[str, list[str]] = {}
    for t in tools:
        if t.get("inputSchema") is not None:
            groups.setdefault(json.dumps(t["inputSchema"], sort_keys=True), []).append(t.get("name", "?"))
    total = sum(b for b, _ in per) + nbytes(instructions)
    return {"total": total, "approxTokens": total // 4, "instructions": nbytes(instructions),
            "inputSchema": sum(nbytes(t.get("inputSchema")) for t in tools),
            "outputSchema": sum(nbytes(t.get("outputSchema")) for t in tools),
            "description": sum(nbytes(t.get("description")) for t in tools),
            "largestTools": [{"tool": n, "bytes": b} for b, n in per[:5]],
            "identicalInputSchemas": [g for g in groups.values() if len(g) > 1]}


def audit_leaks(captured: list[tuple[str, str]], scanners, secrets: dict[str, str] | None = None) -> list[dict]:
    v = []
    for where, text in captured:
        # redact first, cut the excerpt after: a window cut through a secret must not show half of it
        safe, _ = redact_value(text, secrets)
        for label, rx in scanners:
            m = rx.search(text)
            if m:
                # credential hits carry no excerpt: the excerpt would BE the secret
                m2 = None if label.startswith("value of") else rx.search(safe)
                excerpt = "" if m2 is None else \
                    f": …{safe[max(0, m2.start() - 30):m2.end() + 30]}…"  # 30 chars of context each side
                v.append({"kind": "LEAK", "where": where, "detail": f"{label}{excerpt}"})
    return v


def run(args) -> int:
    profile = Profile(args.profile)
    if "<bin>" in profile.mcp_entrypoint:
        print(f"surface audit: {args.profile} mcp_entrypoint still holds the <bin> placeholder; "
              "set it to the package.json bin", file=sys.stderr)
        return 3
    calls = profile.get("surface_calls") or []
    scanners = leak_scanners(profile)
    if args.dry_run:
        print(json.dumps({"plan": True, "surfaceCalls": len(calls),
                          "leakScanners": [label for label, _ in scanners]}, ensure_ascii=False))
        return 0
    run_dir = Path(args.run_dir)
    marker = f"surface-audit-{int(time.time())}"
    evidence = Evidence(run_dir, marker)
    # the cap is never the limit here: any wire at all is itself a WIRE violation
    ledger = WireLedger(evidence.audit_path, 10 ** 6, profile.audit_line_pattern)
    client = MCPStdioClient(profile, evidence, ledger)
    violations, captured = [], []
    try:
        client.start()
        init = client.initialize() or {}
        tools = client.tools_list()
        size = surface_size(tools, init.get("instructions"))
        budget = profile.get("max_surface_bytes")
        if budget is not None and size["total"] > budget:
            violations.append({"kind": "SIZE-BUDGET", "where": "tools/list+instructions",
                               "detail": f"{size['total']} bytes > budget {budget}"})
        max_tools = profile.get("max_tools")
        if max_tools is not None and len(tools) > max_tools:
            violations.append({"kind": "TOOL-COUNT", "where": "tools/list",
                               "detail": f"{len(tools)} tools > max_tools {max_tools}"})
        instructions = str(init.get("instructions") or "")
        if len(instructions) > MAX_UPFRONT_CHARS:
            violations.append({"kind": "LONG-TEXT", "where": "instructions",
                               "detail": f"{len(instructions)} chars > {MAX_UPFRONT_CHARS}"})
        if not tools:
            violations.append({"kind": "NO-TOOLS", "where": "tools/list",
                               "detail": "server served no tools — nothing was audited"})
        # calls made before the surface calls (initialize, tools/list) belongs to no call's
        # delta; settle first so a trailing audit line is not booked into the first call
        pre = client._settled_used()
        if pre:
            violations.append({"kind": "WIRE", "where": "tools/list+initialize", "detail": f"{pre} backend call(s)"})
        for t in tools:
            captured += list(strings(t, f"tools/list:{t.get('name', '?')}"))
        violations += audit_tools(tools)
        for i, call in enumerate(calls):
            step = f"surface-{i:02d}-{call.get('tool')}"
            r = client.tool_call(call["tool"], dict(call.get("params") or {}), step)
            captured += list(strings({"content": r["content"], "structured": r["structured"]}, step))
            if r["isError"]:
                violations.append({"kind": "SURFACE-CALL-ERROR", "where": step, "detail": "isError"})
            if r["wireDelta"]:
                violations.append({"kind": "WIRE", "where": step, "detail": f"{r['wireDelta']} backend call(s)"})
    finally:
        client.close()
    violations += audit_leaks(captured, scanners, profile.credentials())
    counts: dict[str, int] = {}
    for x in violations:
        counts[x["kind"]] = counts.get(x["kind"], 0) + 1
    report = {"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "marker": marker, "tools": len(tools), "size": size,
              "strings": len(captured), "surfaceCalls": len(calls),
              "leakScanners": [label for label, _ in scanners], "counts": counts,
              "violations": violations, "verdict": "FAIL" if violations else "PASS"}
    out = Path(args.out) if args.out else run_dir / "reports" / "surface-audit.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, ensure_ascii=False, indent=1)
    out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    print(f"surface audit: {report['verdict']} — {len(tools)} tools, {len(captured)} strings, "
          f"{size['total']} bytes, {len(violations)} violation(s); written {out}", file=sys.stderr)
    return 1 if violations else 0


class _Parser(argparse.ArgumentParser):
    """Usage errors exit 3 , not argparse's default 2 which is the
    operation-failure code this script also uses."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(3)


def main() -> None:
    ap = _Parser(description=__doc__.splitlines()[0],
                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--out", help="report path (default <run-dir>/reports/surface-audit.json)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan; spawn nothing")
    args = ap.parse_args()
    try:
        sys.exit(run(args))
    except (CampaignError, OSError, json.JSONDecodeError, KeyError, re.error) as exc:
        print(f"surface audit: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
