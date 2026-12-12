# Scoping record

Recorded scope decisions for fortianalyzer-mcp, written at the close of the MCP-baseline alignment epic (#6).
Where a decision was taken by the repository owner during that epic it says so; everything else states the current
behaviour and is marked pending owner review in the Exceptions table.

## Scope

- Domain: FortiAnalyzer (Fortinet log, event, incident, IOC, report, FortiView, PCAP, SOAR and device management),
  reached through the JSON-RPC API with the `pyfmg` client and a raw LogView request path.
- Transports: stdio (Claude Desktop and similar) and Streamable HTTP at `/mcp`, selected by `MCP_SERVER_MODE`
  (`http`, `stdio`, `auto`). The only operational endpoint is `/health`; there is no `/ready` or `/metadata`.
- Auth model: stdio has none (local process). HTTP requires a Bearer `MCP_AUTH_TOKEN` and refuses to start without
  one unless `MCP_ALLOW_NO_AUTH=true`; the Host and Origin headers are checked against `MCP_ALLOWED_HOSTS` and
  `MCP_ALLOWED_ORIGINS`.
- Credential model: server-configured. One FortiAnalyzer host and one API token (or user and password) come from the
  server's environment, not from each request. This is not the baseline `per-request` model.
- Tool modes (`FAZ_TOOL_MODE`):
  - `full` (opt-in): every tool, 75, about 38K tokens of schema.
  - `dynamic`: 4 tools (`fortianalyzer_list_categories`, `fortianalyzer_find_tool`, `fortianalyzer_execute_advanced_tool`, `fortianalyzer_guide`).
  - `dispatch` (default, owner-decided): `fortianalyzer_search`, `fortianalyzer_describe`, `fortianalyzer_read`, `fortianalyzer_write`, `fortianalyzer_guide`; reads and
    writes are separate tools so a client can gate on annotations.
- Skills: `FAZ_SKILLS_ENABLED` (default false) means "expose skills". In `full` it adds the `fortianalyzer_skill` tool; in `dispatch` (default) and `dynamic` it adds one catalogue operation per skill, `fortianalyzer_skill_<id>`, found by `fortianalyzer_search`, described by `fortianalyzer_describe`, run by `fortianalyzer_read` (or `fortianalyzer_write` for a write skill). No tool is added to `tools/list` in any mode.
- Write policy defaults (owner-decided): destructive tools deny, creates and updates allow. `FAZ_READ_ONLY=true`
  denies every write; `FAZ_WRITE_POLICY=pattern:mode,...` overrides per tool, category or `*`; `preview=true` shows a
  redacted preview without sending.
- Result cap: `FAZ_MAX_RESULT_BYTES` (default 524288, 0 = off) bounds one tool result after masking in every mode; reads over it return `RESULT_TOO_LARGE`, a write already sent returns a `result_omitted` success marker.
- Masking: opt-in reversible format-preserving masking (`MASKING_ENABLED`, `FAZ_MASKING_KEY`), off by default.
- Guide: `fortianalyzer_guide` serves the long guidance (tid families, filter grammar, time ranges) as static text; the server
  instructions are about 1.9 KB.

## Decisions

CI pipeline: YES (.github/workflows/ci.yml)

SDK pin exception: `pyfmg` is a git dependency pinned to commit `2745202a4254963193b79ab3d5617c9cc67f8ce3` in
`pyproject.toml`, not a registry version range. The client is a fork-maintained library without a release that carries
the fixes this server relies on; the commit is the reviewed state. Recorded as an exception, not approved as a
baseline pattern (see Exceptions).

CI has no `on.schedule` trigger. Nothing is published automatically; publication is the owner's decision.

## Exceptions

Date column is the date this record was written. "Approver" is the repository owner only where the owner decided the
item in this epic; every other row is pending owner review and is not approved.

| Rule | Reason | Approver | Date |
|---|---|---|---|
| Destructive operations default-deny, creates and updates default-allow | Owner choice in this epic; the server's writes are the risk, and creates and updates are routine SOC work | Max Soukhomlinov | 2026-12-12 |
| Dispatch mode is the default `FAZ_TOOL_MODE` (2.20.0); `full` and `dynamic` stay available | Owner decided the default flips; operators wanting the old behaviour set `FAZ_TOOL_MODE=full` | Max Soukhomlinov | 2026-12-12 |
| Environment policy (`FAZ_WRITE_POLICY`), preview and the read-only switch | Owner wanted all three in this epic | Max Soukhomlinov | 2026-12-12 |
| `fortianalyzer_guide` and trimmed server instructions | Owner wanted both in this epic | Max Soukhomlinov | 2026-12-12 |
| Preview/apply: stateless preview with no plan handle, ledger or hash | Preview returns the redacted call and policy; apply is the same call without `preview`. No store to keep or expire | pending owner review | 2026-12-12 |
| Refusal shape: repo `status:"error"` with `OP_NOT_ALLOWED`, `GATE_UNSUPPORTED`, `GATE_DECLINED`, not the skill's `denied` | Kept the existing response contract so callers parse one error shape | pending owner review | 2026-12-12 |
| Modern-protocol (2026-07-28) clients get `GATE_UNSUPPORTED`; no `input_required` flow | Gate uses form elicitation only; the SDK flow is not driven | pending owner review | 2026-12-12 |
| `fortianalyzer_update_incident` reclassified from DESTRUCTIVE to UPDATES, so it is allowed by default | It sends only `status`, `severity` and `last_user` (no free text, nothing removed); the owner decided it is an update | Max Soukhomlinov | 2026-12-12 |
| The surface budget (tool count, bytes, descriptions, text cap) is checked locally with `uv run pytest tests/test_surface_budget.py` and the skill's `surface_audit.py` by hand; no CI job runs it | CI has minimal use in this repo; the check is the owner's to run | pending owner review | 2026-12-12 |
| Default `FAZ_TOOL_MODE` changed from `full` (about 38K tokens) to `dispatch` | Breaking change, released as 2.20.0 with a migration note | Max Soukhomlinov | 2026-12-12 |
| Dispatch mode ignores `FAZ_SKILLS_ENABLED` | RESOLVED (#21): skills are `fortianalyzer_skill_<id>` catalogue operations in dispatch and dynamic when `FAZ_SKILLS_ENABLED=true`; default stays false | Max Soukhomlinov | 2026-12-12 |
| Dynamic mode exposes 4 tools, not the baseline minimum | `fortianalyzer_guide` was added because the tid table has no other route in that mode | pending owner review | 2026-12-12 |
| No LLM-based evals; deterministic tests only (dispatch recall@5 on 51 intents) | No model access in CI | pending owner review | 2026-12-12 |
| The write gate is not tested against a real client | Only unit tests with a fake context | pending owner review | 2026-12-12 |
| `tid` handling in dispatch relies on passthrough, with no dedicated tests | Arguments reach the tool unchanged | pending owner review | 2026-12-12 |
| SDK pin exception: `pyfmg` is a git dependency pinned by commit, not a registry range | See Decisions | pending owner review | 2026-12-12 |
| Credential model is server-configured, not `per-request`; `catalog_check.py` reports `CREDENTIAL-MODEL` | One appliance per server instance; credentials come from the environment. The owner confirmed a single internal FortiAnalyzer configured via environment | Max Soukhomlinov | 2026-12-12 |
| Tool names were not `fortianalyzer_`-prefixed (`catalog_check.py` `TOOL-PREFIX`); resolved in 2.21.0 by renaming every tool (`docs/tool-rename-map.md`). Owner decision: breaking changes acceptable in alpha | Fleet naming convention; one prefix rule applied in one place (`naming.py`) | Max Soukhomlinov | 2026-12-12 |
| `gate_check.py` cannot run (no `package.json`); the checker is TypeScript-oriented | Python project | pending owner review | 2026-12-12 |
