# Served-surface baseline

Measured against the stdio server, no appliance (`FORTIANALYZER_HOST=ci-dummy.local`, placeholder token, zero backend
calls). Bytes are compact JSON of `tools/list` plus the server instructions, as `tests/test_surface_budget.py` counts
them; tokens are bytes / 4. The table below was re-measured for 2.22.0 plus the unreleased skills (#25 to #44, #18, #22);
the earlier measurement used the intellectit-mcp-server-builder skill's `scripts/surface_audit.py`, which is not in this
repository.

| Profile | Tools | Total bytes | ~Tokens | Instructions | Descriptions | inputSchema | outputSchema |
|---|---|---|---|---|---|---|---|
| `full` | 75 | 150,498 | 37,624 | 2,737 | 54,585 | 72,689 | 6,168 |
| `dynamic` | 4 | 5,300 | 1,325 | 2,737 | 413 | 1,005 | 259 |
| `dispatch` | 5 | 6,076 | 1,519 | 2,737 | 369 | 1,681 | 229 |

## How the surface got here

- Phase 1 (#1) described every parameter from its docstring `Args:` block (`install_param_docs`,
  `src/fortianalyzer_mcp/param_docs.py`) and dropped that block from the tool description: `full` 161,490 -> 154,957
  bytes, with 0 undescribed parameters.
- Phase 2 (#2) added a described `preview` parameter to the 14 write tools (the injected `ctx` is the SDK context and is
  not in the schema): `full` +1,792 bytes, all in `inputSchema`.
- Phase 3 (#3) moved the 13 KB instructions text into `fortianalyzer_guide` and cut the instructions to 1,902 bytes: `full` fell
  to about 145.9 KB with 75 tools, `dynamic` from 15,201 to about 4.4 KB with 4 tools. `fortianalyzer_guide` is the one added tool
  in both modes; in `dynamic` it is kept because the tid table and filter grammar have no other way to reach a model
  that only sees the discovery surface.
- Phase 4 (#4) added the opt-in `dispatch` profile (`fortianalyzer_search`, `fortianalyzer_describe`, `fortianalyzer_read`, `fortianalyzer_write`, `fortianalyzer_guide`),
  one sentence in the instructions (+96 bytes in every mode) and a third audit profile. `dispatch` costs 720 bytes more
  than `dynamic` and has 0 undescribed parameters; it splits reads from writes by tool, so a client that gates on
  annotations can auto-approve `fortianalyzer_read` and confirm `fortianalyzer_write`.

- 2.21.0 prefixed every tool with `fortianalyzer_` (`docs/tool-rename-map.md`). Names, the tool names quoted in
  descriptions and the instructions all got 14 characters longer per mention: `full` 145,971 -> 149,303 (+3,332, +2.3%),
  `dynamic` 4,537 -> 4,890 (+353), `dispatch` 5,257 -> 5,666 (+409). About 330 bytes of every mode is the instructions
  text. The tool count is unchanged. This is the cost of the fleet naming convention, accepted by the owner.

## Interpreter independence

The served surface is byte-identical on Python 3.12 and 3.13 (#62; `install_param_docs` dedents every description, because 3.13 dedents docstrings at compile time and 3.12 does not). Budgets below therefore hold for both and were measured on both. `tests/conformance/surface-digest.json` records bytes and sha256 per profile per interpreter and a test requires them to be equal.

## Budgets (ratchet)

Set in `tests/conformance/surface-audit-<mode>.profile.json` and checked locally by `tests/test_surface_budget.py` (part of `uv run pytest`; not gated by CI):

| Profile | `max_surface_bytes` | `max_tools` |
|---|---|---|
| `full` | 150,500 (+0.8%) | 75 (exact) |
| `dynamic` | 5,350 (+1.2%) | 4 (exact) |
| `dispatch` | 6,150 (+1.5%) | 5 (exact) |

The 2.21.0 bump was set to the measured prefixed surface plus a small margin (was 148,000 / 4,600 / 5,400), tighter than the earlier headroom. Headroom is small so wording edits pass, while a new tool or a pasted large docstring fails and forces a conscious
budget bump in the same PR. Lower the budget whenever the surface shrinks.

`count_each` / `query_budget` on `fortianalyzer_query_logs` (#23) added 785 bytes to `full` (149,303 -> 150,088, tool count unchanged); `dynamic` and `dispatch` do not move, and no budget was raised.

`compare_windows` (#25) adds no tool and no schema: a skill is a catalogue operation in `dispatch`/`dynamic` and a parameter of `fortianalyzer_skill` in `full`, so `tools/list` is unchanged. The one cost is the guide index line for the new `compare-before-after` skill in the server instructions (+96 bytes in every mode: `full` 150,088 -> 150,184, `dynamic` 4,890 -> 4,986, `dispatch` 5,666 -> 5,762). The `dynamic` and `dispatch` budgets are raised by 100 bytes each to 5,050 and 5,850; `full` stays at 150,500.

`posture_health` (#26) likewise adds no tool and no schema; the one cost is the guide index line for the `posture-check` skill (+84 bytes in every mode: `full` 150,184 -> 150,268, `dynamic` 4,986 -> 5,070, `dispatch` 5,762 -> 5,846). The `dynamic` and `dispatch` budgets are raised by 100 bytes each to 5,150 and 5,950; `full` stays at 150,500.

`posture_security` (#27) adds no tool and no schema; the guide index line for `posture-check` grows by 20 bytes in every mode (`dynamic` 5,070 -> 5,090, `dispatch` 5,846 -> 5,866, `full` 150,268 -> 150,288), inside the existing headroom, so no budget changes.

`abuse_candidates` (#29) adds no tool and no schema. The one cost is a new guide skill `abuse-sources`: its index line in the server instructions is +96 bytes in every mode (`dynamic` 5,090 -> 5,186, `dispatch` 5,866 -> 5,962, `full` 150,288 -> 150,384). `dynamic` and `dispatch` had 60 and 84 bytes of headroom, so their budgets are raised by 100 bytes each to 5,250 and 6,050 (the same step as #25 and #26); `full` stays at 150,500. The skill body is served on request and is not part of the handshake.

`vpn_health` (#44) adds no tool and no schema. The one cost is a new guide skill `vpn-health`: its index line (`- vpn-health: IPsec flaps, dial-up failures, SSL-VPN use.`) is +59 bytes in every mode (`dynamic` 5,186 -> 5,245, `dispatch` 5,962 -> 6,021, `full` 150,384 -> 150,443). That fits inside the existing headroom (5,250, 6,050 and 150,500), so no budget changes; the line was shortened from a first draft that exceeded `dynamic` by 28 bytes rather than raising the budget. The skill body is served on request and is not part of the handshake.

`auth_anomalies` (#38) adds no tool and no schema. The one cost is a new guide skill `auth-anomalies`: its index line (`- auth-anomalies: VPN/admin brute force, new country.`) is +54 bytes in every mode (`dynamic` 5,245 -> 5,299, `dispatch` 6,021 -> 6,075, `full` 150,443 -> 150,497). `full` stays inside its 150,500 budget; `dynamic` and `dispatch` had 5 and 29 bytes of headroom, so their budgets are raised by 100 bytes each to 5,350 and 6,150 (the same step as #25, #26 and #29). The line was cut from a 75-byte first draft that would also have exceeded `full`. The skill body is served on request and is not part of the handshake.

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

The `abuse_candidates` export (#30) adds no tool and changes no served description or guide index line: the new params live in the skill schema served by `fortianalyzer_describe` (kept under its 4,096-character cap by short descriptions and by moving the name prefix to a setting) and the export paragraph is inside the `abuse-sources` guide section. No budget was raised.
