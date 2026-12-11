#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""LOCAL DIVERGENCES from the intellectit-mcp-server-builder skill copy; keep them when re-vendoring:
1. Evidence.audit_line redacts server stderr with redact_value before writing it.
2. surface_audit.py main() also catches re.error, so an invalid regex in a profile
   (audit_line_pattern, internal_patterns) exits 2 (operation failed), not 1 (findings).
3. Profile validates every value's type up front (mcp_entrypoint, internal_patterns,
   surface_calls, max_surface_bytes, max_tools, string keys) and raises CampaignError, so a
   malformed profile exits 2 with a clear message instead of a traceback (exit 1).
4. surface_audit.py audit_leaks passes excerpts through redact_value (known credential values
   are masked wherever they sit in the excerpt, including a window cut through one).
5. A null audit_line_pattern means "no pattern" (not the regex None); a max_surface_bytes or
   max_tools of 0 is enforced (`is not None` checks, not truthiness).

The shared MCP stdio layer: a JSON-RPC client over stdio, a per-marker call ledger,
receipts/audit/inspect writers and the profile loader.

THE OTHER SCRIPTS IMPORT THIS MODULE; it has no command-line interface. Stdlib-only; it holds
no server-specific fact - every such value arrives through the profile JSON.

Profile keys: mcp_entrypoint (required, command list), node_repo (working directory, default
the current directory), audit_line_pattern (regex matching one backend-call line on the
server's stderr; empty = nothing is counted, correct for a mock-mode server),
ready_line (optional substring that marks the server ready before initialize),
credentials_source (optional env file whose KEY=VALUE lines are injected into the child and
leak-scanned, values never written), internal_patterns and surface_calls (see surface_audit.py).

A spawned child inherits only PATH, HOME, LANG, TMPDIR and SystemRoot from the parent, plus
the credentials_source values; nothing else in the parent environment reaches it.
"""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any


# Keys whose VALUES must never land in an artefact (names in artefacts, never values). Matching is on the key name, case-insensitive.
REDACT_KEY_RE = re.compile(
    # auth(?!or(?!iz)): "authority"/"author" are evidence keys (blind-surface sentinels); Authorization stays masked
    r"(?i)(password|passwd|secret|token|api_?key|apikey|auth(?!or(?!iz))|credential|private_?key"
    r"|access_?key|session_?key)")

# The only parent variables a child process inherits; everything else (vendor credentials
# exported in the operator's shell) stays out. Values a child needs arrive explicitly.
ENV_ALLOW = ("PATH", "HOME", "LANG", "TMPDIR", "SystemRoot")


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment for every spawned child: the ENV_ALLOW subset of the parent plus `extra`."""
    return {**{k: os.environ[k] for k in ENV_ALLOW if k in os.environ}, **(extra or {})}


def redact_value(obj: Any, secrets: dict[str, str] | None = None) -> Any:
    """Recursively replace credential-shaped key VALUES with a marker, and any known
    credential value (from `secrets`, KEY -> value) wherever it appears inside a string;
    returns (redacted_obj, [redacted key paths])."""
    redacted_paths: list[str] = []

    def walk(node: Any, path: str) -> Any:
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                if REDACT_KEY_RE.search(str(k)):
                    out[k] = "<redacted>"
                    redacted_paths.append(f"{path}.{k}" if path else str(k))
                else:
                    out[k] = walk(v, f"{path}.{k}" if path else str(k))
            return out
        if isinstance(node, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(node)]
        if isinstance(node, str) and secrets:
            for k, v in secrets.items():
                if v in node:
                    node = node.replace(v, f"<redacted:{k}>")
                    redacted_paths.append(path or k)
        return node

    return walk(obj, ""), redacted_paths


class CampaignError(Exception):
    """A run-level failure: the run stops, the artefacts are preserved."""


class WireCapReached(CampaignError):
    """The marker's cumulative wire cap is spent before this call."""


class Profile:
    """The server profile: a JSON file of the keys listed in the module docstring."""

    REQUIRED = ("mcp_entrypoint",)

    def __init__(self, path: str | Path):
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise CampaignError(f"profile {path} must be a JSON object")
        missing = [k for k in self.REQUIRED if not raw.get(k)]
        if missing:
            raise CampaignError(f"profile {path} is missing bindings: {', '.join(missing)}")
        self._validate(raw, path)
        self.raw = raw
        self.node_repo = str(raw.get("node_repo") or ".")
        self.mcp_entrypoint = list(raw["mcp_entrypoint"])
        self.audit_line_pattern = raw.get("audit_line_pattern") or ""  # null = no pattern
        self.ready_line = raw.get("ready_line")

    @staticmethod
    def _validate(raw: dict, path: str | Path) -> None:
        def bad(key: str, want: str) -> CampaignError:
            return CampaignError(f"profile {path}: {key} must be {want}")

        ep = raw["mcp_entrypoint"]
        if not isinstance(ep, list) or not all(isinstance(x, str) for x in ep):
            raise bad("mcp_entrypoint", "a list of strings")
        for key in ("node_repo", "audit_line_pattern", "ready_line", "credentials_source"):
            if raw.get(key) is not None and not isinstance(raw[key], str):
                raise bad(key, "a string")
        pats = raw.get("internal_patterns")
        if pats is not None and (not isinstance(pats, list) or not all(isinstance(x, str) for x in pats)):
            raise bad("internal_patterns", "a list of strings")
        for key in ("max_surface_bytes", "max_tools"):
            n = raw.get(key)
            if n is not None and (isinstance(n, bool) or not isinstance(n, int) or n < 0):
                raise bad(key, "a non-negative integer")
        calls = raw.get("surface_calls")
        if calls is not None and (
            not isinstance(calls, list)
            or not all(
                isinstance(c, dict)
                and isinstance(c.get("tool"), str)
                and (c.get("params") is None or isinstance(c["params"], dict))
                for c in calls
            )
        ):
            raise bad("surface_calls", 'a list of {"tool": str, "params": object}')

    def get(self, key: str, default: Any = None) -> Any:
        return self.raw.get(key, default)

    def repo_path(self, value: str) -> Path:
        path = Path(value)
        return path if path.is_absolute() else Path(self.node_repo) / path

    def credentials(self) -> dict[str, str]:
        """KEY=VALUE pairs of the `credentials_source` env file ({} when none is declared).
        Values are for injection and leak scanning only — never printed or written."""
        src = self.get("credentials_source")
        if not src:
            return {}
        path = self.repo_path(str(src))
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise CampaignError(f"credentials_source {path} is not readable: {exc}")
        out = {}
        for line in lines:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
        return out



class WireLedger:
    """The per-marker CUMULATIVE call counter over the marker's whole audit history.

    No-audit-sink degradation: where the server never writes an audit line the pattern
    matches, the cap is interpreted in tools/call units instead — one unit per backend call,
    persisted in a sidecar file so continuations keep the same count — and the flag is
    surfaced in the report. A cap that silently reads 0 is an inert cap, which is worse
    than a degraded one.
    """

    def __init__(self, audit_path: str | Path, cap: int, line_pattern: str = ""):
        self.audit_path = Path(audit_path)
        self.cap = int(cap)
        self._re = re.compile(line_pattern) if line_pattern else None
        self._last_call_ts = 0.0
        self.fallback_path = self.audit_path.with_suffix(self.audit_path.suffix + ".fallback")

    def _count_lines(self) -> int:
        if not self.audit_path.exists():
            return 0
        n = 0
        with self.audit_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                if self._re is not None and self._re.search(line):  # no pattern = nothing counted
                    n += 1
        return n

    def _count_fallback(self) -> int:
        if not self.fallback_path.exists():
            return 0
        with self.fallback_path.open("r", encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip())

    def matched_lines(self) -> int:
        """Audit lines matching the pattern — 0 means the sink is absent (or no call yet)."""
        return self._count_lines()

    def note_fallback_unit(self) -> None:
        """Record one tools/call unit (used only while the audit sink is absent)."""
        with self.fallback_path.open("a", encoding="utf-8") as fh:
            fh.write("unit\n")

    @property
    def used(self) -> int:
        return self._count_lines() + self._count_fallback()

    def fallback_in_use(self) -> bool:
        return self._count_fallback() > 0

    def remaining(self) -> int:
        return self.cap - self.used

    def guard(self, est_calls: int = 1) -> None:
        if self.used + est_calls > self.cap:
            raise WireCapReached(f"wire cap {self.cap} reached before this call (used {self.used})")

    def note_call(self) -> None:
        self._last_call_ts = time.time()


class Evidence:
    """Per-run evidence writers: receipts JSONL, the audit log, the inspect dumps."""

    def __init__(self, run_dir: str | Path, marker: str):
        self.e2e_dir = Path(run_dir) / "e2e"
        self.e2e_dir.mkdir(parents=True, exist_ok=True)
        self.receipts_path = self.e2e_dir / f"receipts-{marker}.jsonl"
        self.audit_path = self.e2e_dir / f"audit-{marker}.log"
        self.proven_path = self.e2e_dir / f"proven-{marker}.jsonl"
        self.inspect_dir = self.e2e_dir / "inspect"
        self.inspect_dir.mkdir(parents=True, exist_ok=True)
        self._n = 0
        # known credential values (KEY -> value), masked wherever they appear on disk
        self.secrets: dict[str, str] = {}

    def mark_proven(self, step: str) -> None:
        """Record that a step's oracle PASSED — the continuation's skip set. A step that
        was attempted but failed is never recorded here."""
        with self.proven_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"step": step}, ensure_ascii=False) + "\n")

    def is_proven(self, step: str) -> bool:
        if not self.proven_path.exists():
            return False
        with self.proven_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    if json.loads(line).get("step") == step:
                        return True
                except json.JSONDecodeError:
                    continue
        return False

    def receipt(self, step: str, tool: str, params: Any, raw: Any, wire_delta: int) -> None:
        """Append the call's receipt. Credential-shaped key VALUES are redacted before
        anything touches disk — names stay, values never (the enforced half of the
        names in artefacts, never values)."""
        self._n += 1
        safe_params, rp = redact_value(params, self.secrets)
        safe_raw, rr = redact_value(raw, self.secrets)
        rec = {"step": step, "seq": self._n, "tool": tool,
               "params": safe_params, "result": safe_raw, "wireDelta": wire_delta}
        if rp or rr:
            rec["redacted"] = sorted(set(rp) | set(rr))
        with self.receipts_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")

    def inspect_dump(self, step: str, raw: Any) -> str:
        """Dump the raw response (redacted like the receipt) — the ground truth for any
        later 'what did it say' question. Called right after the step's receipt, so the
        step sequence number names it."""
        safe_raw, _ = redact_value(raw, self.secrets)
        path = self.inspect_dir / f"{step}_{self._n}.json"
        path.write_text(json.dumps(safe_raw, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
        return str(path)

    def audit_lines_since(self, offset: int = 0) -> list[str]:
        """The audit file's lines (from a 0-based offset) — used to poll for the
        ready banner while the pump thread owns the stream."""
        if not self.audit_path.exists():
            return []
        with self.audit_path.open("r", encoding="utf-8", errors="replace") as fh:
            return [l.rstrip("\n") for l in fh.readlines()[offset:]]

    def audit_line(self, line: str) -> None:
        line, _ = redact_value(line, self.secrets)
        with self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(line if line.endswith("\n") else line + "\n")


class MCPStdioClient:
    """A minimal MCP client over stdio (NDJSON JSON-RPC): initialize, tools/list, tools/call.

    The server's stderr is streamed into the evidence audit log (the server's per-backend-call
    audit lines) — that stream is what the call ledger counts. The ready_line, when the
    profile sets one, must appear before initialize is sent (some servers print a banner).
    """

    def __init__(self, profile: Profile, evidence: Evidence, ledger: WireLedger,
                 call_timeout: float = 60.0):
        self.profile = profile
        self.evidence = evidence
        self.ledger = ledger
        self.call_timeout = call_timeout
        self._proc: subprocess.Popen | None = None
        self._next_id = 0
        self._stderr_re = re.compile(profile.audit_line_pattern) if profile.audit_line_pattern else None

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        """Launch the MCP server. The child environment is an allowlist (child_env): the
        parent's PATH, HOME, LANG, TMPDIR and SystemRoot only, never its credentials. The
        server process does not read its own env file itself (a node-specific fact carried
        by the profile): where the profile names a `credentials_source` env file, its
        KEY=VALUE lines are injected into the child's environment — values are forwarded to
        the process, never printed or written (names in artefacts, never values)."""
        cmd = self.profile.mcp_entrypoint
        creds = self.profile.credentials()
        env = child_env(creds)
        # 6 chars: shorter values would mask ordinary words, not secrets
        self.evidence.secrets = {k: v for k, v in creds.items() if len(v) >= 6}
        self._proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, bufsize=1,
                                      cwd=self.profile.node_repo, env=env)
        # a dedicated pump thread owns stderr (the audit stream): an opportunistic
        # select on the read path loses lines to the race, and a lost audit line is
        # a wire call the cap never counted. Every line lands in the audit file.
        self._stderr_pump = threading.Thread(target=self._pump_stderr, daemon=True)
        self._stderr_pump.start()
        # stdout gets its own pump too: select() on a buffered text stream misses lines
        # already pulled into Python's buffer, stalling a response until the call timeout
        self._stdout_q: queue.Queue = queue.Queue()
        self._stdout_pump = threading.Thread(target=self._pump_stdout, daemon=True)
        self._stdout_pump.start()
        if self.profile.ready_line:
            # 60s: a cold node start (compile + connect) is bounded; beyond this the server
            # is hung, not slow — fail the run instead of waiting on a dead pipe
            deadline = time.time() + 60
            seen = set()
            while time.time() < deadline:
                seen |= set(self.evidence.audit_lines_since(0))
                if any(self.profile.ready_line in l for l in seen):
                    return
                time.sleep(0.2)
            self.close()
            raise CampaignError(f"server ready line {self.profile.ready_line!r} never appeared within 60s")
        return

    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.stdin.close()
            except Exception:
                pass
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        if getattr(self, "_stderr_pump", None):
            self._stderr_pump.join(timeout=2)
        self._proc = None

    # -- wire protocol -----------------------------------------------------
    def _pump_stderr(self) -> None:
        """Owns the audit stream for the life of the server: every stderr line is
        appended to the per-marker audit file before any response handling, so the
        call ledger can never miss a backend call line (or the ready banner)."""
        assert self._proc and self._proc.stderr
        for line in self._proc.stderr:
            self.evidence.audit_line(line)

    def _pump_stdout(self) -> None:
        assert self._proc and self._proc.stdout
        for line in self._proc.stdout:
            self._stdout_q.put(line)

    def _read_line(self, timeout: float) -> str | None:
        try:
            return self._stdout_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def _settled_used(self, quiet: float = 0.2, cap: float = 2.0) -> int:
        """The ledger count once the audit stream has gone quiet. The audit line arrives on
        stderr through the pump thread and can trail the stdout response; reading the count
        immediately books a real backend call as zero-wire — and zero-wire is exactly what the
        triage rule reads as 'the node refused pre-request'."""
        last, stable_since, deadline = self.ledger.used, time.time(), time.time() + cap
        while time.time() < deadline:
            time.sleep(0.05)
            now = self.ledger.used
            if now != last:
                last, stable_since = now, time.time()
            elif time.time() - stable_since >= quiet:
                break
        return last

    def _send(self, msg: dict) -> None:
        assert self._proc and self._proc.stdin
        self._proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self._proc.stdin.flush()

    def _rpc(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": self._next_id, "method": method,
                    "params": params or {}})
        deadline = time.time() + (timeout or self.call_timeout)
        while time.time() < deadline:
            line = self._read_line(timeout=0.25)
            if line is None:
                continue
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == self._next_id:
                if "error" in msg:
                    raise CampaignError(f"{method}: protocol error {msg['error']}")
                return msg.get("result", {})
        raise CampaignError(f"{method}: no response within {timeout or self.call_timeout}s")

    def _notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    # -- MCP surface ---------------------------------------------------------
    def initialize(self) -> dict:
        result = self._rpc("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-server-builder", "version": "1.0.0"},
        })
        self._notify("notifications/initialized")
        return result

    def tools_list(self) -> list[dict]:
        """Every served tool, following nextCursor pagination."""
        tools, cursor = [], None
        while True:
            res = self._rpc("tools/list", {"cursor": cursor} if cursor else {})
            tools += res.get("tools", [])
            cursor = res.get("nextCursor")
            if not cursor:
                return tools

    def tool_call(self, tool: str, params: dict, step: str) -> dict:
        """One tool call with the full evidence triple and the wire guard.

        Returns {"isError", "content", "structured", "wireDelta"}. The wire guard runs
        BEFORE the call.
        """
        before = self.ledger.used
        self.ledger.guard(1)
        result = self._rpc("tools/call", {"name": tool, "arguments": params})
        after = self._settled_used()
        self.ledger.note_call()
        wire_delta = max(0, after - before)
        # MCP protocol: the structured result is a TOP-LEVEL key of the result object
        # (result.structuredContent) — not a content item. A defensive item scan stays
        # for servers that embed it in content.
        structured = result.get("structuredContent")
        if structured is None:
            for item in result.get("content", []):
                if isinstance(item, dict) and item.get("type") == "structuredContent":
                    structured = item.get("structuredContent")
                    break
        raw = {"content": result.get("content"), "isError": result.get("isError", False),
               "structuredContent": result.get("structuredContent"),
               "structured": structured}
        self.evidence.receipt(step, tool, params, raw, wire_delta)
        self.evidence.inspect_dump(step, raw)
        return {"isError": raw["isError"], "content": raw["content"],
                "structured": structured, "wireDelta": wire_delta}
