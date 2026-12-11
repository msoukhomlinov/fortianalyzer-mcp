# Served-surface baseline

Measured with `tools/surface_audit/surface_audit.py` (vendored unchanged) against the stdio server, no appliance
(`FORTIANALYZER_HOST=ci-dummy.local`, placeholder token, zero backend calls). Bytes are compact JSON of `tools/list`
plus the server instructions; tokens are bytes / 4.

| Profile | Tools | Total bytes | ~Tokens | Instructions | Descriptions | inputSchema | outputSchema |
|---|---|---|---|---|---|---|---|
| `full` | 74 | 161,490 | 40,372 | 13,499 | 94,819 | 34,015 | 6,093 |
| `dynamic` | 3 | 15,220 | 3,805 | 13,499 | 494 | 503 | 184 |

## Budgets (ratchet)

Set in `tests/conformance/surface-audit-<mode>.profile.json`:

| Profile | `max_surface_bytes` | `max_tools` |
|---|---|---|
| `full` | 165,000 (+2.2%) | 74 (exact) |
| `dynamic` | 15,500 (+1.8%) | 3 (exact) |

Headroom is about 2% so small wording edits pass, while a new tool or a pasted large docstring fails and forces a
conscious budget bump in the same PR. Lower the budget whenever the surface shrinks.

## Findings (audit verdict: FAIL for both profiles)

Nothing was weakened to pass. Follow-ups:

- `UNDESCRIBED-PARAM`: 302 parameters across 70 tools in `full`, 3 in `dynamic` (`find_fortianalyzer_tool.operation`,
  `execute_advanced_tool.tool_name` / `.parameters`). The docstrings have `Args:` sections, but the JSON schema does not
  carry them. Fixing is a surface change (adds bytes, so budgets move) and is left to a follow-up.
- `LONG-TEXT` over 4096 chars: server instructions (13,116 chars, both profiles), `query_logs` description (12,472),
  `search_devices` description (4,248).
- No empty tool descriptions, duplicate tools, root-level `oneOf`/`anyOf`/`allOf`, or leaks.

The CI job is `continue-on-error` until these are fixed; remove that line to make it a hard gate.
