# Multi-ADOM fan-out (#22)

An MSSP runs one ADOM per customer plus its own. "Check all customers" is one bounded call:
`adoms` on a skill runs it once per ADOM and keeps each ADOM's result in its own section.
There is no new tool. Code: `src/fortianalyzer_mcp/skills/fanout.py`; `run_skill` hands any call
that carries `adoms` to it.

## Privacy

A fan-out puts customer data from many ADOMs into one model context. That is an explicit operator
choice, and this server is for the MSSP itself, not for its customers. `adoms="*"` is therefore
refused unless the operator set `FAZ_ALLOWED_ADOMS` (the allowlist bounds it) or
`FAZ_ALLOW_ALL_ADOMS=true`. Masking still applies to every row; ADOM names are not masked
(masking mints nothing for them).

## Which skills take `adoms`

| Skill | `adoms` | Estate roll-up | Refused together with `adoms` |
|---|---|---|---|
| `posture_health` | yes | worst of the ADOMs' `overall` (fail, warn, unknown, pass); a gap or skip counts as unknown | `devices` |
| `posture_security` | yes | same | `device` |
| `auth_anomalies` | yes | same | `device` |
| `vpn_health` | yes | worst of `overall` (down, degraded, unknown, healthy); a gap is unknown | `device` |
| `compare_windows` | yes | none: per ADOM only. Significance is never summed or compared across ADOMs | `device`, `policyid` |
| `abuse_candidates` | yes | none: per ADOM only (see breadth below) | `device`, `export` |
| `hunt` | yes | ADOMs hit and checked for IOC batches, otherwise per ADOM only | `entity` |
| `network_context` | yes | none: per ADOM only | `device` |
| every other skill | refused (`adoms_not_supported`) | | |

Why the refusals. A device name, a policy id and an `epid`/`euid` are numbered or named per ADOM: the
same value in another customer's ADOM is a different thing, so a fan-out would mismatch or miss it
silently. `export` renders one block list for one ADOM; a merged cross-customer list is not built.
The skills that stay single-ADOM (`incidents`, `reports`, `log_search`, `triage`, the investigations,
`identity_profile`, `risk_assessment` and the rest) work on ids, handles or verbatim records of one ADOM.
`adom` and `adoms` together are refused (`invalid_skill_params`). Neither set: the call is unchanged,
byte for byte (`tests/test_fanout.py`).

## The ADOM list

* **Explicit list.** Each name goes through `validate_adom`, duplicates drop (first wins, order kept),
  an empty list is refused, and a list over `FAZ_FANOUT_MAX_ADOMS` is refused whole (`adoms_over_cap`),
  never cut. Every name is checked by the #18 policy before any request. **A denied name refuses the
  whole call** (`ADOM_NOT_ALLOWED`, with `adoms_refused` counting them): an explicit list is a deliberate
  statement, so a half-run answer would hide the mistake. Nothing is sent for any ADOM.
* **`"*"`.** Refused (`ADOMS_WILDCARD_REFUSED`) with no allowlist unless `FAZ_ALLOW_ALL_ADOMS=true`
  (a denylist alone is not an allowlist). Otherwise it expands to the ADOMs the appliance lists, filtered
  by the #18 policy (allowlist and denylist), sorted by name. Those left out are reported as the count
  `scope.excluded_by_policy`, never by name. Nothing permitted: `no_adoms_permitted`. Over the cap: the
  first ADOMs run and the rest are in `adoms_skipped` (`adom_cap`).

Every ADOM runs through `run_skill` with its own `adom`, so the policy is enforced again at the tool
wrapper and at the client for each one: the fan-out cannot reach an ADOM the single call could not.
Each ADOM task has its own policy record, so one ADOM's refusal never replaces another ADOM's result.

## Load and bounds

| Setting | Default | Meaning |
|---|---|---|
| `FAZ_FANOUT_MAX_ADOMS` | 25 | ADOMs per call (1 to 200) |
| `FAZ_FANOUT_ADOM_CONCURRENCY` | 2 | ADOMs running at once (1 to 8) |
| `FAZ_FANOUT_ADOM_TIMEOUT` | 300 | seconds per ADOM before it becomes a gap (10 to 3600) |
| `FAZ_FANOUT_QUERY_BUDGET` | 150 | estate-wide FortiAnalyzer calls, all ADOMs together (10 to 2000) |
| `FAZ_ALLOW_ALL_ADOMS` | false | allow `"*"` with no allowlist |

* **Concurrency.** The ADOM-level limit is on top of, not instead of, the process-wide logsearch slots
  (`LOGSEARCH_CONCURRENCY_LIMIT`, 4): every search any ADOM makes takes one of the same slots. A test
  narrows that semaphore to one slot and shows the fan-out obeys it.
* **Budget.** Split evenly by reservation, so the total can never exceed the setting: each ADOM gets
  `min(its query_budget, budget // ADOMs run)`. When the share is below what the skill needs at
  minimum (its `query_budget` lower bound), fewer ADOMs run, each with `budget // run`, and the rest are
  listed in `adoms_skipped` with reason `estate_query_budget`, in request order. Calls an ADOM does not
  spend are not handed to the next one: conservative and deterministic. Single-subject `hunt` and `network_context`
  have no `query_budget`; they are charged a nominal cost (`max_sweep_searches + 6`, and 6) that is
  counted but not enforced inside the skill (`limits.budget_is_nominal`).
* **Timeout.** Per ADOM, not for the call. The cancel closes the ADOM's running logview searches (the
  page runner cancels its tid on cancellation).
* **Appliance load tradeoff.** N ADOMs times M log types is N times the single-ADOM load, and a
  FortiAnalyzer can be saturated by it. The defaults are conservative on purpose (two ADOMs at a time,
  four searches in flight, 150 calls in all: `posture_health` keeps its default 30 calls for five ADOMs,
  and scales down to its minimum of 10 for up to fifteen). Raise them only after watching the appliance. A fan-out is not a substitute for
  a scheduled report.

## IOC batches

Pass `hunt` an `indicators` list of 1–20 objects and `adoms` to check a set of customers.
The existing singular `indicator` still runs its original sweep and reputation lookup.
A batch only reads logs. No indicator goes to an enrichment service.

```json
{"adoms":["acme","globex"],"indicators":[{"type":"Domain","value":"example.org"}],"sweep_logtypes":["dns","webfilter"],"time_range":"7-day"}
```

* Each ADOM uses a fixed window for every search. The default is seven days. IP, Domain,
  URL and Hash use the existing hunt filters. Domains match `qname` in DNS and `hostname`
  elsewhere. Domain and URL add webfilter to the default types. Hash adds virus.
  In batch mode `max_sweep_searches` limits log types per IOC. An oversize selection fails.
* Before searching, reserve `log types × (1 + 3 × indicators)` log queries per ADOM.
  One unfiltered count measures coverage per type. Every indicator/type pair gets a count,
  a sample only on a hit, and one oldest-row lookup if the sample did not cover all hits.
  These are logical searches, excluding clock probes, other metadata, polling and retries. `limits.reserved_queries`
  reports the estate reservation. ADOMs that cannot fit are skipped as above.
* `estate.adoms_hit` includes partial positives. `adoms_checked` lists complete sections.
  Check `adoms_partial`, `adoms_failed` and `adoms_skipped` before reporting a negative.
  Each `by_adom[name].result.sweep.coverage` counts logs in the whole window per type.
  Zero or unknown means insufficient evidence. A nonempty type does not establish
  continuous logging or coverage of every device.
* `sweep.hits_by_logtype` rows refer to a zero-based `indicator_index`. Unknown counts are
  null. `first_seen` and `last_seen` are UTC epoch seconds from the newest and oldest
  matched pages. Counts and pages are separate reads, so newly ingested logs may change the
  results. `sample_rows` contains up to `sweep_limit` newest matches with timestamps, source and destination IPs, action and device name. `top_internal_hosts`
  ranks up to five private IPv4 or ULA IPv6 endpoints by the number of sample rows containing the host.
  Output masking applies to those addresses and the sampled rows.

## Result shape

`result` of the envelope (`status: success`, `skill`, `schema_version`, then):

* `by_adom`: `{adom: section}` in request order. A section is `{adom, status: ok|partial, result}`
  (the skill's own result) or a gap marker `{adom, status: "gap", error_code, detail}`.
* `adoms_skipped`: `[{adom, reason}]`, reasons `adom_cap` and `estate_query_budget`.
* `estate`: `adoms_requested`, `adoms_contributed` (names), `adoms_failed` (`[{adom, error_code}]`),
  `adoms_skipped_count`, `adoms_partial`, `rollup_rule`, and for the status skills `overall`,
  `overall_known` (gaps left out), `counts`, `per_adom`. Labelled as covering `adoms_contributed` only.
* `partial`, `summary`, `warnings`, `scope` (`adoms`, `requested`, `excluded_by_policy`), `limits`
  (the values in force) and `audit`.

**Gap marker codes** (`error_code`): `ADOM_NOT_ALLOWED`, `timeout`, `RESULT_CAP_OMITTED`, and the skill
error codes `skill_failed`, `skill_error`, `skill_output_invalid`, `invalid_skill_params`. The detail is
fixed text: no inner message, no stack trace, and no ADOM name the caller did not give.

**Every row carries `adom`.** Each ADOM's result is walked and every dict that is an element of a list
(a row, an evidence row, a candidate, a signal) gets `adom` when it has none. The envelope's own lists
(`adoms_failed`, `adoms_skipped`, `per_adom`) carry it too. A test walks the whole output tree and fails
on any list element without it. ADOM sections are never merged into one list.

## Completeness

A gap, a skip, an ADOM omitted for size or an ADOM whose own result is `partial` makes the call
`partial`, and the estate status never reads clean: for the status skills a gap or skipped ADOM counts
as `unknown`, and an ADOM that is itself partial cannot read as the best status. `overall_known`
leaves the unknown out and is for context only. `compare_windows`, `abuse_candidates`, `hunt` and
`network_context` claim no estate status at all.

**Cross-ADOM breadth for `abuse_candidates` is not built.** `estate.cross_adom_breadth` reports
`available: false`. It would count distinct ADOMs per source from the per-ADOM candidates already
fetched, but feeding it into scoring changes bands, and the single-ADOM scores must not change; the
seam (`not_assessed`) is left as it is. The per-ADOM `not_assessed` text still says "fan-out is #22".

## Result cap

The aggregate must fit `FAZ_MAX_RESULT_BYTES`. Each ADOM trims itself to its share of the cap
(`result_cap.skill_cap`, 70 percent of the cap divided by the ADOMs run), using its own finalise step.
Then one finalise step on the aggregate measures the whole answer against 80 percent of the cap and, while
it is over, replaces the largest ADOM section with a gap marker (`RESULT_CAP_OMITTED`), re-deriving the
counts, roll-up, summary and `partial` after each cut. Whole sections are dropped, never rows from inside
a skill's result, because a row cut there would leave that skill's counts stale.

## Audit seam (#11)

`fanout.set_audit_hook(fn)` installs a sink called once per fan-out attempt with `{skill, mode ("list",
"*" or None), requested, permitted, refused, succeeded, failed, skipped, excluded_by_policy, outcome}`
(outcome: `complete`, `partial`, `refused` or `invalid`) and `child_outcomes` (counts of `ok`, `partial` or a child's
error code). With `FAZ_AUDIT_LOG` set the audit module installs its own hook, which puts the sets on the parent call's
audit record (`docs/audit.md`: one record per fan-out, never one per ADOM). Default: none, and the result says
`audit: {status: "unavailable"}`; with a hook it says `recorded`, or `failed` when the hook raised (the
call is not changed by a broken sink).

## Follow-ups, not built

* **Per-ADOM masking keys.** Masking uses one key per process, so the same address in two customers'
  ADOMs masks to the same token and tenant tokens cannot be told apart. Decided by the owner on 2026-12-12: not now;
  one key per process stays, and this is revisited only if customer-scoped access is ever added (a key derived per ADOM).
* Cross-ADOM breadth for `abuse_candidates` (above) and enrichment across ADOMs.
