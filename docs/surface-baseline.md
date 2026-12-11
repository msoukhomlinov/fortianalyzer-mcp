# Served-surface baseline

Measured with the intellectit-mcp-server-builder skill's `scripts/surface_audit.py` against the stdio server, no appliance
(`FORTIANALYZER_HOST=ci-dummy.local`, placeholder token, zero backend calls). Bytes are compact JSON of `tools/list`
plus the server instructions; tokens are bytes / 4.

| Profile | Tools | Total bytes | ~Tokens | Instructions | Descriptions | inputSchema | outputSchema |
|---|---|---|---|---|---|---|---|
| `full` | 74 | 163,282 | 40,820 | 13,499 | 94,819 | 35,807 | 6,093 |
| `dynamic` | 3 | 15,220 | 3,805 | 13,499 | 494 | 503 | 184 |

Phase 2 (write policy, #2) added a described `preview` parameter to the 14 write tools: `full` grew from 161,490 to
163,282 bytes (+1,792, all in `inputSchema`), `dynamic` is unchanged. The budgets below were not changed.

Phase 3 (skills layer, #3) moved the 13 KB instructions text into the `faz_guide` tool and cut the instructions to
1,902 bytes. `full` fell from 163,282 to 152,408 bytes (-10,874; instructions -11,597, plus the new tool and its
schema) with 75 tools; `dynamic` fell from 15,220 to 4,460 bytes (-10,760) with 4 tools. The instructions `LONG-TEXT`
finding is closed. `faz_guide` is the one added tool in both modes: in `dynamic` it is the fourth tool, kept because
the tid table and filter grammar have no other way to reach a model that only sees the discovery surface, and it
costs 723 bytes against the 11 KB it replaces. Budgets were lowered to the new numbers plus headroom (below).

## Budgets (ratchet)

Set in `tests/conformance/surface-audit-<mode>.profile.json` and checked locally by `tests/test_surface_budget.py` (part of `uv run pytest`; not gated by CI):

| Profile | `max_surface_bytes` | `max_tools` |
|---|---|---|
| `full` | 153,500 (+0.7%) | 75 (exact) |
| `dynamic` | 4,600 (+3.1%) | 4 (exact) |

Headroom is about 2% so small wording edits pass, while a new tool or a pasted large docstring fails and forces a
conscious budget bump in the same PR. Lower the budget whenever the surface shrinks.

## Findings (audit verdict: FAIL for both profiles)

Nothing was weakened to pass. Follow-ups:

- `UNDESCRIBED-PARAM`: 302 parameters across 70 tools in `full`, 3 in `dynamic` (`faz_guide`'s two parameters are described) (`find_fortianalyzer_tool.operation`,
  `execute_advanced_tool.tool_name` / `.parameters`). The docstrings have `Args:` sections, but the JSON schema does not
  carry them. Fixing is a surface change (adds bytes, so budgets move) and is left to a follow-up.
- `LONG-TEXT` over 4096 chars: `query_logs` description (12,472), `search_devices` description (4,248). The server
  instructions finding is closed (1,902 chars).
- No empty tool descriptions, duplicate tools, root-level `oneOf`/`anyOf`/`allOf`, or leaks.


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
