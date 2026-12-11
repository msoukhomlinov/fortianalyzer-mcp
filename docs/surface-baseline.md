# Served-surface baseline

Measured with the intellectit-mcp-server-builder skill's `scripts/surface_audit.py` against the stdio server, no appliance
(`FORTIANALYZER_HOST=ci-dummy.local`, placeholder token, zero backend calls). Bytes are compact JSON of `tools/list`
plus the server instructions; tokens are bytes / 4.

| Profile | Tools | Total bytes | ~Tokens | Instructions | Descriptions | inputSchema | outputSchema |
|---|---|---|---|---|---|---|---|
| `full` | 74 | 156,749 | 39,187 | 13,499 | 52,669 | 71,424 | 6,093 |
| `dynamic` | 3 | 15,201 | 3,800 | 13,499 | 324 | 654 | 184 |

## Budgets (ratchet)

Set in `tests/conformance/surface-audit-<mode>.profile.json` and checked locally by `tests/test_surface_budget.py` (part of `uv run pytest`; not gated by CI):

| Profile | `max_surface_bytes` | `max_tools` |
|---|---|---|
| `full` | 158,000 (+2.0%) | 74 (exact) |
| `dynamic` | 15,500 (+1.8%) | 3 (exact) |

Headroom is about 2% so small wording edits pass, while a new tool or a pasted large docstring fails and forces a
conscious budget bump in the same PR. Lower the budget whenever the surface shrinks.

Phase 2 (write policy, #2) added a described `preview` parameter to the 14 write tools (the injected `ctx` is the SDK
context and is not in the schema): `full` grew by 1,792 bytes, all in `inputSchema`, `dynamic` is unchanged. The budgets
below were not changed (158,000 leaves 0.8% headroom). 0 undescribed parameters.

Parameter descriptions now live in `inputSchema` (it grew from 34,015 to 69,632 bytes in `full`) and the `Args:` blocks
left the tool descriptions, so the total fell by 6,533 bytes. Budgets were re-set from this measurement.

## Findings (audit verdict on this branch: FAIL for both profiles, one finding)

- Fixed: 302 `UNDESCRIBED-PARAM` (3 in `dynamic`), by `install_param_docs`, which lifts each docstring `Args:` block into
  the parameter's schema description. `LONG-TEXT` for `query_logs` (12,472 -> 2,634 chars) and `search_devices`
  (4,248 -> 1,186 chars once its `Args:` left the description).
- Open: `LONG-TEXT` on the server instructions (13,116 chars, limit 4,096). Trimming them here would drop guidance that
  has no other home on this branch; the `faz_guide` change later in the stack moves it and brings the audit to 0. `tests/test_surface_budget.py` lists
  it as an explicit allowance (`LONG_TEXT_ALLOWED`) until then.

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
