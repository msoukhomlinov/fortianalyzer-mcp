# Served-surface baseline

Measured with `tools/surface_audit/surface_audit.py` (vendored unchanged) against the stdio server, no appliance
(`FORTIANALYZER_HOST=ci-dummy.local`, placeholder token, zero backend calls). Bytes are compact JSON of `tools/list`
plus the server instructions; tokens are bytes / 4.

| Profile | Tools | Total bytes | ~Tokens | Instructions | Descriptions | inputSchema | outputSchema |
|---|---|---|---|---|---|---|---|
| `full` | 74 | 163,282 | 40,820 | 13,499 | 94,819 | 35,807 | 6,093 |
| `dynamic` | 3 | 15,220 | 3,805 | 13,499 | 494 | 503 | 184 |

Phase 4 numbers (current) are in the table after the phase 4 note below.

Phase 2 (write policy, #2) added a described `preview` parameter to the 14 write tools: `full` grew from 161,490 to
163,282 bytes (+1,792, all in `inputSchema`), `dynamic` is unchanged. The budgets below were not changed.

Phase 3 (skills layer, #3) moved the 13 KB instructions text into the `faz_guide` tool and cut the instructions to
1,902 bytes. `full` fell from 163,282 to 152,408 bytes (-10,874; instructions -11,597, plus the new tool and its
schema) with 75 tools; `dynamic` fell from 15,220 to 4,460 bytes (-10,760) with 4 tools. The instructions `LONG-TEXT`
finding is closed. `faz_guide` is the one added tool in both modes: in `dynamic` it is the fourth tool, kept because
the tid table and filter grammar have no other way to reach a model that only sees the discovery surface, and it
costs 723 bytes against the 11 KB it replaces. Budgets were lowered to the new numbers plus headroom (below).

Phase 4 (dispatch mode, #4) added the opt-in `dispatch` profile: `faz_search`, `faz_describe`, `faz_read`, `faz_write`
and `faz_guide`. One sentence was added to the instructions for it (+96 bytes in every mode). Current numbers:

| Profile | Tools | Total bytes | ~Tokens | Undescribed params |
|---|---|---|---|---|
| `full` | 75 | 152,504 | 38,126 | 302 |
| `dynamic` | 4 | 4,556 | 1,139 | 3 |
| `dispatch` | 5 | 5,257 | 1,314 | 0 |

`dispatch` costs 701 bytes more than `dynamic` and has no undescribed parameter; in exchange it splits reads from
writes by tool, so a client that gates on annotations can auto-approve `faz_read` and confirm `faz_write`.

## Budgets (ratchet)

Set in `tests/conformance/surface-audit-<mode>.profile.json` and checked locally by `tests/test_surface_budget.py` (part of `uv run pytest`; not gated by CI):

| Profile | `max_surface_bytes` | `max_tools` |
|---|---|---|
| `full` | 153,500 (+0.7%) | 75 (exact) |
| `dynamic` | 4,600 (+1.0%) | 4 (exact) |
| `dispatch` | 5,400 (+2.7%) | 5 (exact) |

Headroom is about 2% so small wording edits pass, while a new tool or a pasted large docstring fails and forces a
conscious budget bump in the same PR. Lower the budget whenever the surface shrinks.

## Findings (audit verdict: FAIL for `full` and `dynamic`, PASS for `dispatch`)

Nothing was weakened to pass. Follow-ups:

- `UNDESCRIBED-PARAM`: 302 parameters across 70 tools in `full`, 3 in `dynamic` (`faz_guide`'s two parameters are described) (`find_fortianalyzer_tool.operation`,
  `execute_advanced_tool.tool_name` / `.parameters`). The docstrings have `Args:` sections, but the JSON schema does not
  carry them. Fixing is a surface change (adds bytes, so budgets move) and is left to a follow-up.
- `LONG-TEXT` over 4096 chars: `query_logs` description (12,472), `search_devices` description (4,248). The server
  instructions finding is closed (1,902 chars).
- No empty tool descriptions, duplicate tools, root-level `oneOf`/`anyOf`/`allOf`, or leaks.

The CI job is `continue-on-error` until these are fixed; remove that line to make it a hard gate.


## Running the audit

Nothing here is wired into CI. Run `uv run pytest tests/test_surface_budget.py` locally: it starts the real server over
stdio per mode (dummy host, placeholder token) and asserts the tool count and byte budgets from the profile JSONs,
non-empty descriptions on every tool and parameter, no text over 4,096 characters and no root-level
`oneOf`/`anyOf`/`allOf`. Known allowances are constants at the top of that file.

The full audit (leak scan, wire check) is also run by hand from the skill:

```
python3 <skill-dir>/scripts/surface_audit.py --profile tests/conformance/surface-audit-full.profile.json --run-dir /tmp/audit-full
```

with `<skill-dir>` the intellectit-mcp-server-builder skill directory. The profiles run the server with `LOG_LEVEL=DEBUG`
and `audit_line_pattern` set to `API Request:` (the DEBUG line `api/client.py` writes for every backend request), so a
backend call during `initialize` or `tools/list` raises a `WIRE` finding; `surface_calls` is empty and the host is a dummy.
