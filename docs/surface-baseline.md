# Served-surface baseline

Measured with `tools/surface_audit/surface_audit.py` (vendored; `_common.py` carries one local fix, see its header) against the stdio server, no appliance
(`FORTIANALYZER_HOST=ci-dummy.local`, placeholder token, zero backend calls). Bytes are compact JSON of `tools/list`
plus the server instructions; tokens are bytes / 4.

| Profile | Tools | Total bytes | ~Tokens | Instructions | Descriptions | inputSchema | outputSchema |
|---|---|---|---|---|---|---|---|
| `full` | 74 | 154,957 | 38,739 | 13,499 | 52,669 | 69,632 | 6,093 |
| `dynamic` | 3 | 15,201 | 3,800 | 13,499 | 494 | 654 | 184 |

## Budgets (ratchet)

Set in `tests/conformance/surface-audit-<mode>.profile.json`:

| Profile | `max_surface_bytes` | `max_tools` |
|---|---|---|
| `full` | 158,000 (+2.0%) | 74 (exact) |
| `dynamic` | 15,500 (+1.8%) | 3 (exact) |

Headroom is about 2% so small wording edits pass, while a new tool or a pasted large docstring fails and forces a
conscious budget bump in the same PR. Lower the budget whenever the surface shrinks.

Parameter descriptions now live in `inputSchema` (it grew from 34,015 to 69,632 bytes in `full`) and the `Args:` blocks
left the tool descriptions, so the total fell by 6,533 bytes. Budgets were re-set from this measurement.

## Findings (audit verdict on this branch: FAIL for both profiles, one finding)

- Fixed: 302 `UNDESCRIBED-PARAM` (3 in `dynamic`), by `install_param_docs`, which lifts each docstring `Args:` block into
  the parameter's schema description. `LONG-TEXT` for `query_logs` (12,472 -> 2,634 chars) and `search_devices`
  (4,248 -> 1,186 chars once its `Args:` left the description).
- Open: `LONG-TEXT` on the server instructions (13,116 chars, limit 4,096). Trimming them here would drop guidance that
  has no other home on this branch; the `faz_guide` change later in the stack moves it and brings the audit to 0. The CI
  job therefore stays `continue-on-error` until then.

## Wire check: not enforced for this server

`audit_line_pattern` is empty in both profiles, so the audit's WIRE check (any backend call during `initialize` or
`tools/list`, or in `surface_calls`) never fires. This is deliberate: the server writes no per-backend-call line to
stderr by default (the only request log is `API Request:` at DEBUG in `api/client.py`), and the audit runs with
`surface_calls: []` and a dummy host, so there is nothing to count. Faking a pattern (e.g. the INFO "Connecting to
FortiAnalyzer" line) would flag the startup connect attempt, not tool traffic.
