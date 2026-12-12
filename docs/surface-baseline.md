# Served-surface baseline

Measured with the intellectit-mcp-server-builder skill's `scripts/surface_audit.py` against the stdio server, no appliance
(`FORTIANALYZER_HOST=ci-dummy.local`, placeholder token, zero backend calls). Bytes are compact JSON of `tools/list`
plus the server instructions; tokens are bytes / 4.

| Profile | Tools | Total bytes | ~Tokens | Instructions | Descriptions | inputSchema | outputSchema |
|---|---|---|---|---|---|---|---|
| `full` | 75 | 145,971 | 36,492 | 1,998 | 52,758 | 71,775 | 6,168 |
| `dynamic` | 4 | 4,537 | 1,134 | 1,998 | 413 | 1,005 | 259 |
| `dispatch` | 5 | 5,257 | 1,314 | 1,998 | 369 | 1,651 | 229 |

## How the surface got here

- Phase 1 (#1) described every parameter from its docstring `Args:` block (`install_param_docs`,
  `src/fortianalyzer_mcp/param_docs.py`) and dropped that block from the tool description: `full` 161,490 -> 154,957
  bytes, with 0 undescribed parameters.
- Phase 2 (#2) added a described `preview` parameter to the 14 write tools (the injected `ctx` is the SDK context and is
  not in the schema): `full` +1,792 bytes, all in `inputSchema`.
- Phase 3 (#3) moved the 13 KB instructions text into `faz_guide` and cut the instructions to 1,902 bytes: `full` fell
  to about 145.9 KB with 75 tools, `dynamic` from 15,201 to about 4.4 KB with 4 tools. `faz_guide` is the one added tool
  in both modes; in `dynamic` it is kept because the tid table and filter grammar have no other way to reach a model
  that only sees the discovery surface.
- Phase 4 (#4) added the opt-in `dispatch` profile (`faz_search`, `faz_describe`, `faz_read`, `faz_write`, `faz_guide`),
  one sentence in the instructions (+96 bytes in every mode) and a third audit profile. `dispatch` costs 720 bytes more
  than `dynamic` and has 0 undescribed parameters; it splits reads from writes by tool, so a client that gates on
  annotations can auto-approve `faz_read` and confirm `faz_write`.

## Budgets (ratchet)

Set in `tests/conformance/surface-audit-<mode>.profile.json` and checked locally by `tests/test_surface_budget.py` (part of `uv run pytest`; not gated by CI):

| Profile | `max_surface_bytes` | `max_tools` |
|---|---|---|
| `full` | 148,000 (+1.4%) | 75 (exact) |
| `dynamic` | 4,600 (+1.4%) | 4 (exact) |
| `dispatch` | 5,400 (+2.7%) | 5 (exact) |

Headroom is small so wording edits pass, while a new tool or a pasted large docstring fails and forces a conscious
budget bump in the same PR. Lower the budget whenever the surface shrinks.

## Findings

Audit verdict: PASS for all three profiles, 0 violations. Nothing was weakened to pass. `tests/test_surface_budget.py` enforces the budgets
and has no allowances left. No empty tool descriptions, duplicate tools, undescribed parameters, text over 4,096
characters, root-level `oneOf`/`anyOf`/`allOf`, or leaks.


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
