"""Packaged skills for the ``fortianalyzer_guide`` tool.

The long-form usage rules that used to ship in the server instructions
(about 13 KB on every handshake) live here and are returned on request. They
are organised by outcome, not by tool. Only static text is served; nothing
here reaches the appliance.

``tests/test_server_instructions.py`` freezes the facts callers misuse against
this text, and ``tests/test_guide.py`` checks that each skill answers the
questions it exists for.
"""

from typing import NamedTuple


class Skill(NamedTuple):
    description: str
    when: str
    body: str


SKILLS: dict[str, Skill] = {
    "tid-families": Skill(
        "Pair a tid with the tool that consumes it; which tids can be reused, are one-shot, or are inert.",
        "Any task that starts a log search, FortiView, report or IOC rescan and then fetches, pages or cancels it.",
        """\
## tid families

A tid from one family is never valid in another. Pairings:

| Started by        | Consumed by                          | What the tid is |
|-------------------|--------------------------------------|-----------------|
| fortianalyzer_query_logs        | fortianalyzer_fetch_more_logs, fortianalyzer_cancel_log_search   | int, REUSABLE pagination handle -- NOT the appliance task id |
| fortianalyzer_run_fortiview     | fortianalyzer_fetch_fortiview                      | int appliance task id, one-shot, only valid with the SAME view_name |
| fortianalyzer_run_report        | fortianalyzer_fetch_report, fortianalyzer_get_report_data        | a UUID string, not an int |
| fortianalyzer_run_ioc_rescan    | fortianalyzer_get_ioc_rescan_status                | int appliance task id, different job type |
| fortianalyzer_search_ips_logs   | nothing                              | vestigial echo of an already-reaped id -- not usable for anything |

The logsearch tid is the one that misleads. The appliance reaps its task
after the first fetch, so the int you get back is a local, reusable handle
into an in-process registry; fortianalyzer_fetch_more_logs re-runs the search at the new
offset rather than reading a cursor. Consequences you will observe and should
not treat as bugs: `total` is frozen at the page-0 baseline for the handle's
life while `page_total` carries the live per-page count, drift between them
is reported via `total_count_stability`/`total_drift_detected` instead of
being smoothed over, a handle is bound to the ADOM that created it
(`adom_mismatch`), and a `count == 0` page terminates paging.
On `tid_invalid_or_expired`, use `next_action` when present to retry the page with its original absolute window.

Prefer the wrappers that hide the two-step entirely: fortianalyzer_get_fortiview_data,
fortianalyzer_run_and_wait_report, fortianalyzer_run_and_wait_ioc_rescan. Reach for the raw
run/fetch pairs only when you need to poll or cancel yourself.
""",
    ),
    "filter-grammar": Skill(
        "Write a log, device or task filter that matches what you meant: structured `filters`, ops, raw `filter` syntax, negation.",
        "Any fortianalyzer_query_logs, fortianalyzer_search_devices, fortianalyzer_list_tasks or other call that takes `filters`/`filter`.",
        """\
## Filters

Prefer `filters` -- a list of structured conditions -- over the raw `filter`
string. Field names are validated before the call and the operator spelling is
handled for you:

  filters=[{"field": "srcip", "op": "eq", "value": "10.0.0.1"},
           {"field": "dstport", "op": "in", "value": [80, 443]}]

  ops: eq, ne, gt, gte, lt, lte, contains, not_contains, in, not_in
  conditions are ANDed; use `in` for OR within one field

English field names are accepted where they are unambiguous (source_ip,
destination_port, application, policy_id); bare "port" and "country" are not,
because they do not say src or dst. fortianalyzer_get_log_fields(name_filter="...") lists
what a logtype actually carries -- the unfiltered catalogue runs to hundreds of
entries.

`filter` still accepts a raw FortiAnalyzer expression for syntax `filters`
cannot express, and the two are mutually exclusive -- passing both is an error
rather than a silently merged filter. The operators the server emits are `==`,
`!=`, `<`, `>`, `<=`, `>=` and `like` with `%` wildcards, combined with
`and`/`or` and grouped with parentheses; negate a `like` by wrapping the whole
clause, `!(service like "%DNS%")`, because `not like` is rejected outright.
Prefer `filters` over hand-writing a raw `contain` clause: the parser accepts
`contain` and then matches nothing, so it fails silently rather than erroring.
FortiAnalyzer's own parser accepts more than that, but nothing beyond this set
is verified against this API here, so treat anything else as an experiment you
run through `filter`.

fortianalyzer_search_devices and fortianalyzer_list_tasks take the same `filters` parameter, with two
exceptions: `not_contains` is rejected there, because every candidate spelling
silently matches zero rows on the appliance -- use `ne` with exact values or
exclude matches yourself -- and `contains` is rejected on the code-valued
fields (`state`, `conn_status`), where a substring would compare against the
stored integer rather than the name you wrote and `%1%` would match both 1 and
10. Filter those with `eq`/`ne` and a name; the refusal lists the accepted
names. `contains` is rejected on `os_ver`, `mr` and `patch` as well: dvmdb
stores a version as those three integers, and a substring match does not
text-match an integer. `in` compiles to `==` conditions joined with "||",
nested as one group when other conditions are present; `not_in` compiles to
`!=` conditions joined with "&&".
Their field sets are small enough to enumerate, so an unknown field name there
is a hard error listing the valid names; for logtypes an unrecognised name is
passed through with a warning instead, since the appliance's catalogue is
larger than the server's list.

The array dialect reads a bare list of conditions as OR, so on these two tools
every condition -- each narrow parameter (`name_filter`, `platform_filter`,
`os_version_filter`, `connection_status`, `filter_state`) and each entry of
`filters` -- is joined into one chain with "&&", and `filter_applied` echoes
that chain as sent. A condition on the same field in both places must
therefore agree or nothing matches. `os_version_filter` takes
`major[.minor[.patch]]` ("7", "7.6", "7.6.7") and compiles to exact
`os_ver`/`mr`/`patch` matches.
""",
    ),
    "read-and-shape-results": Skill(
        "Keep responses small and read them correctly: the `fields` projection, curated defaults, response size, error shapes.",
        "Choosing columns for a read, or reading `fields_returned`, `status` and error envelopes.",
        """\
## Projection: `fields`

13 read tools take `fields`. Not every read tool does -- check the
docstring. They are:

  fortianalyzer_query_logs, fortianalyzer_fetch_more_logs, fortianalyzer_search_log_file, fortianalyzer_get_alerts, fortianalyzer_get_alert_logs,
  fortianalyzer_get_incidents, fortianalyzer_get_endpoints, fortianalyzer_get_endusers, fortianalyzer_get_report_history,
  fortianalyzer_get_fortiview_data, fortianalyzer_search_devices, fortianalyzer_list_adoms, fortianalyzer_list_devices

  fields omitted   -> the curated set for that vocabulary, where one exists
  fields=["*"]     -> the full object
  fields=[...]     -> those fields (English aliases work, same as in filters)

The curated set carries identity, the discriminator, the magnitude, the
human-readable summary, and every key another tool takes as input -- so
`sessionid` survives for fortianalyzer_get_pcap_by_session and `alertid` for fortianalyzer_get_alert_logs.
It is a default, not a ceiling: ask for `["*"]` whenever you need the rest.

Which vocabularies are curated is not uniform, and the response says which
case you got:

- Curated today: the traffic/event/attack/virus/webfilter/app-ctrl/dns
  logtypes, alerts, incidents, UEBA endpoints and end-users, devices.
  Omitting `fields` trims.
- NOT curated: uncommon logtypes (voip, icap, dlp, ...), every FortiView view,
  and report history -- there is no verified catalogue of what those emit, so
  omitting `fields` returns the FULL row plus a warning naming `fields`, never
  a guessed subset. fortianalyzer_list_adoms and fortianalyzer_list_devices have no curated default either;
  omitting `fields` there means no projection at all.

`fields_returned` in every response lists the keys the rows carry, and is
reported even when a page comes back empty -- that is the only signal of what
is queryable next when there are no rows to inspect.

Where the trim happens differs, and it matters for response size: fortianalyzer_list_adoms,
fortianalyzer_list_devices and fortianalyzer_search_devices project on the appliance, so `fields` also
shrinks what crosses the wire. Everywhere else the appliance sends the whole
row and the trim is in-process -- it saves your context, not bandwidth.

## Response size

The biggest wins, all consequences of the Projection section above rather than
separate advice:

- fortianalyzer_list_adoms and fortianalyzer_list_devices have no curated default, so they return every
  field, most of them empty placeholders. Pass e.g. fields=["name","state"] or
  fields=["name","ip","os_ver","platform_str"] and the response shrinks by an
  order of magnitude. fortianalyzer_search_devices trims by default; these two do not.
- The uncurated vocabularies above (FortiView views, uncommon logtypes, report
  history) return full rows for the same reason. Name the columns you want.
- fortianalyzer_get_log_fields takes name_filter -- the unfiltered catalogue is hundreds of
  entries.

## Error shapes are not yet uniform

The log-search and traffic families, plus fortianalyzer_search_devices and fortianalyzer_list_tasks,
return a machine-readable envelope:
`{status, error, message, operation, retry_count}`, often with a
`recommendation` naming the tool call that recovers. The remaining tool
modules currently return only `{status: "error", message: <appliance text>}`,
so branch on `status` first and treat `error` as present-if-available.

## ADOM scope refusals
An operator may limit which ADOMs this server touches. A call naming another ADOM (or, with no
`adom`, the default ADOM) answers `error: "ADOM_NOT_ALLOWED"` with `adom`, `source` and
`next`, and nothing reaches FortiAnalyzer. It is final: do not retry it or guess other names;
use the ADOM the operator permits. `fortianalyzer_list_adoms` shows only permitted ADOMs and
counts the rest in `adoms_hidden_by_policy`. Task and capture-file tools are refused while a
policy is set because they name no ADOM.

## Several ADOMs in one call

`adoms` (a list of names, or `"*"`; not with `adom`) runs posture_health, posture_security,
compare_windows, vpn_health, auth_anomalies, abuse_candidates, hunt or network_context once
per ADOM; other skills refuse it. `by_adom` keeps one section per ADOM and every row carries
`adom`: never merge rows across ADOMs. `estate` rolls up only `adoms_contributed`. A failed,
timed-out or omitted ADOM is a gap marker (`status` gap, `error_code`) and `adoms_skipped`
names what the ADOM cap or the shared query budget left out: any of them makes the call
`partial` and the estate status at best `unknown`, never clean. A named ADOM the operator
does not permit refuses the whole call (ADOM_NOT_ALLOWED). `"*"` is refused unless the
operator set an allowlist or FAZ_ALLOW_ALL_ADOMS, and covers permitted ADOMs only.
`device`, `devices`, `policyid`, `entity` and `export` are refused with `adoms`.

For an IOC sweep, pass hunt an `indicators` list of 1–20 {type, value} objects with `adoms`.
Read `estate.adoms_hit`, `adoms_checked` and `adoms_failed`, then the per-ADOM `result.sweep`.
Counts precede samples. Empty or missing coverage makes a negative inconclusive.
""",
    ),
    "find-log-evidence": Skill(
        "Answer a log question (rows, top-N, counts, per-policy) with the right tool and an honest exactness claim.",
        "Choosing between fortianalyzer_query_logs, fortianalyzer_get_fortiview_data, fortianalyzer_search_log_file, fortianalyzer_search_ips_logs and fortianalyzer_analyze_policy_traffic.",
        """\
## Aggregation

Three parameters on fortianalyzer_query_logs, mutually exclusive, and the names carry the
guarantee:

  group_by="srcip"        exact. The appliance counted it.
  sample_by=["port"]      bounded. A row scan, labelled as one.
  count_only=True         just the total.

`group_by` only accepts dimensions FortiAnalyzer aggregates natively, and each
one is tied to the logtype whose logs its native surface reads:

  logtype="traffic"     srcip, dstip, policyid, dstcountry
  logtype="webfilter"   catdesc (alias: web_category) -- web CATEGORIES
  logtype="attack"      attack, threat

`hostname`, `website` and `app` are deliberately NOT here. top-websites serves
web categories and carries no hostname column; top-applications labels its rows
app_group. Grouping on them would have reported the view's own buckets under
the caller's dimension name with is_exact: true. Use sample_by=["hostname"] or
sample_by=["app"] instead -- bounded, and labelled as bounded.

Any other pairing is an error that names sample_by -- including a dimension
that works under a *different* logtype, because each surface aggregates its own
log source and answering across that boundary would describe a population the
caller did not ask about. There is no silent fallback, because a top-N over a
sample reads as fact.

`group_by` takes `filters` only when every condition is on the field its view
was measured to accept: the grouped field for srcip, dstip, policyid and
dstcountry, threat for attack and threat, none for catdesc. Anything else, a
raw `filter` string included, is refused with `unsupported_view_filter`: a
view that ignored the filter would return an unfiltered top-N labelled exact.
Use sample_by for any other filtered breakdown.

`sample_by` takes a list, because one scan yields several independent
breakdowns (not a cross-tab). It accepts derived dimensions too: "port" is
proto/dstport, and "icmp_type_code" decodes the ICMP type and code that
FortiAnalyzer hides in the service field. `top_n` defaults to 10; `top_n=0`
returns every bucket.

Before quoting any sample_by number, read `is_exact`. When it is false,
`analysis_mode` is "bounded_sample" and `total_hits` is a floor, not a total.

fortianalyzer_analyze_policy_traffic is the same idea fanned out across policies: it takes
the same sample_by and top_n and reports each policy separately under a shared
query budget.

## Choosing among overlapping tools

- Raw log rows, any logtype, any filter -> fortianalyzer_query_logs.
- fortianalyzer_query_logs finds nothing while fortianalyzer_get_log_stats shows the device logging with
  `log-db-size` 0 (a FortiManager with the FortiAnalyzer feature) ->
  fortianalyzer_search_log_file, which reads one device's log file instead.
- "How much / top N", where the dimension is one FortiAnalyzer aggregates
  natively for that logtype -> fortianalyzer_query_logs(group_by="srcip"), or
  fortianalyzer_get_fortiview_data(view_name=...) when you want the view's own columns. Both
  are exact *unfiltered*; a filtered fortianalyzer_get_fortiview_data is not -- the view may
  ignore the filter without erroring and return an unfiltered top-N, which is
  why group_by forwards only the filters named above.
- "How much / top N" for any other dimension, for any logtype, or with a filter
  group_by does not take -> fortianalyzer_query_logs(sample_by=["..."]). Bounded, and the
  response says so.
- Per-policy breakdowns across several policies -> fortianalyzer_analyze_policy_traffic.
- IPS/attack events, especially with PCAP -> fortianalyzer_search_ips_logs.
- Unsure what is filterable -> fortianalyzer_get_log_fields(name_filter="...").

## Question to exact route

  Question                                    Route                       Exact?
  total for any filter                        count_only=True             yes
  count per action / per known candidate      count_each=True             yes, per value
  top-N on srcip/dstip/policyid/...           group_by (unfiltered)       yes
  top-N sources among denies, other filters   sample_by, then count_each  sample no;
                                              on the sources it found     counts yes

count_each: `filters` holds one `in` condition (max 20 candidates) plus shared
conditions, and time_range must be "start|end". One search per value; read
`partial`, `query_budget_used` and each row's `error`. It counts only the values
you list, never the ones you did not think of.
""",
    ),
    "compare-before-after": Skill(
        "Answer 'did it change after the firewall change?': choose the windows, run compare_windows, read significance and coverage.",
        "Any before/after, week-on-week or post-change comparison of traffic, denies, top talkers, threats or alerts.",
        """\
## Choosing the windows

Run the `compare_windows` skill (dispatch: `fortianalyzer_skill_compare_windows`
through `fortianalyzer_read`; full mode: `fortianalyzer_skill` with skill
`compare_windows`). `windows.mode` picks the baseline:

- `around_change`: `length_hours` before `change_time` against the same length after
  it (`gap_hours` leaves out the settling period). Best for a short change window,
  but compares a weekday afternoon with whatever came before it.
  To find the time, run `config_changes` with adom, device and time_range. Pass a
  result.changes row as `change_ref` in place of `change_time` in the same ADOM.
- `same_weekday`: the `length_hours` from `change_time` against the same weekday and
  clock hours `baseline_weeks` earlier. Prefer it when the change window is shorter
  than a week: it cancels the weekday and office-hours cycle.
- `explicit`: `before` and `after` as "start|end" in FortiAnalyzer's own time zone.

Never compare two presets: every query reuses the same absolute windows. A window
across a clock change is 167 or 169 elapsed hours, not 168: read `rate_per_hour`,
not the raw count, whenever `length_mismatch` is true. An endpoint inside the
repeated or skipped hour is refused.

## Reading significance and coverage

- `significance.state`: `insufficient_data` when neither window reaches `min_count`
  (default 30), `not_tested` when a count is only a lower bound, else
  `significant` or `not_significant` by a named test (`significance.method`): the
  two-sample Poisson rate test, which weighs unequal window lengths, and for
  `deny_rate` the two-proportion z-test. Level 0.01; an entity table divides it
  by the rows tested. Significant says the rate moved, not why.
- `coverage`: `covered`, `coverage_limited` (a logging gap or low coverage in
  either window) or `unmeasured`. Only metrics that are significant AND covered
  reach `summary`. The gaps are in `coverage.<window>.gaps`.
- Entities: ranked 11th before and 3rd after is `rank_change`, not `new`: a
  ranking is cut at `top_n`, so the entity is looked up in the other window.
  `new` and `vanished` are exact zeros. `unverified_new` / `unverified_vanished`
  mean the lookup was impossible (`backfill`: `unmeasured_filter`,
  `budget_exhausted`): treat them as unknown.
- `exactness` is `exact` only when the appliance counted it; nothing here is a sample.
- Over the result cap the least significant entity rows are dropped: `counts` then
  describes the rows returned, `counts_total` all rows, `rows_trimmed` what was cut.

## Never claim a drop or a rise without coverage

If `blocks_drop_claim` is true, say logs may be missing, not that traffic fell.
A device that stopped logging reads as a drop. Check `partial`, `metrics_skipped`
and `queries_used/queries_max` before quoting a number: a spent budget leaves
metrics out and says so. Scope supports `device` and, for count metrics only,
`policyid`; `interface`, `src_subnet` and `dst_subnet` are refused.
""",
    ),
    "time-ranges": Skill(
        "Pick a time_range and know where a relative window ends, per tool family.",
        "Any call that takes time_range, especially when comparing logs with alerts or incidents.",
        """\
## time_range vocabularies

Two forms work everywhere: a preset token or a custom "start|end" pair
("2026-01-01 00:00:00|2026-01-02 00:00:00"). The full preset vocabulary for
the log, FortiView, event and incident families is "now" (a 5-min alias used
by FortiView), "5-min", "15-min", "30-min", "1-hour", "2-hour", "6-hour",
"12-hour", "24-hour", "1-day", "2-day", "7-day", "30-day", "90-day" -- tool
docstrings quote the subset typical for that tool, but the whole vocabulary
resolves in those families. The report tools are narrower: hour/day presets
only ("1-hour", "6-hour", "12-hour", "24-hour", "1-day", "7-day", "30-day",
"90-day"), plus the appliance's own "last-N-hours/-days/-weeks/-months"
spelling and custom pairs; sub-hour presets are a hard error there.

Where a relative window ends depends on the tool. fortianalyzer_query_logs (and
fortianalyzer_fetch_more_logs, which reuses its window) and fortianalyzer_analyze_policy_traffic end it at
the appliance's newest ingested log, or at this server's clock when no log
time is found. fortianalyzer_run_report and fortianalyzer_run_and_wait_report pass the period to the
appliance to resolve. Every other tool (alerts, incidents, FortiView,
fortianalyzer_get_report_history, fortianalyzer_search_ips_logs, UEBA) ends it at this server's clock. So
with the newest log three days old, fortianalyzer_query_logs and fortianalyzer_get_alerts given the same
"1-hour" cover different hours. The bounds go out in the appliance's
timezone, because FortiAnalyzer reads naive timestamps in its own.

## Comparison windows (before/after)

Never compare two presets: resolve both windows once as absolute "start|end"
pairs and pass the same strings to every call, so logs, FortiView, alerts and
incidents cover the same instants. Helpers (importable, not tools):
utils.comparison_windows.build_comparison_windows (explicit, around_change with
an optional gap, same_weekday with k baselines) and utils.log_coverage.log_coverage.
Compare rates per elapsed hour: a window across a clock change is 167 or 169
hours, not 168. An endpoint inside a changeover hour (repeated or skipped) is
refused, and such coverage buckets come back unmeasurable_dst. Before saying traffic dropped, check logs were received in both
windows: a device that stopped logging reads as a drop.
The `compare_windows` skill does the whole comparison (guide skill compare-before-after).
""",
    ),
    "posture-check": Skill(
        "Answer 'is everything reporting and healthy?': run posture_health for one ADOM and read each check's status, evidence and reason.",
        "Any fleet or log-pipeline health check: disconnected devices, a device that stopped logging, old firmware, HA or licence state of the FortiAnalyzer.",
        """\
## Running it

Run the `posture_health` skill (dispatch: `fortianalyzer_skill_posture_health`
through `fortianalyzer_read`; full mode: `fortianalyzer_skill` with skill
`posture_health`). One ADOM per call (`adom`), or several with `adoms` (section Several ADOMs in one call). Optional:
`devices` (names or serials), `window` (preset or "start|end", used by the gap
check only), `logtypes` (default traffic; one search per bucket each),
`query_budget` (default 30). Read-only. Thresholds come from settings and are
echoed in `thresholds`: FAZ_POSTURE_MIN_FOS (empty: firmware check off),
FAZ_POSTURE_LOG_WARN_HOURS, FAZ_POSTURE_LOG_FAIL_HOURS,
FAZ_POSTURE_MAX_VERSION_SPREAD, FAZ_POSTURE_LICENSE_WARN_DAYS.

## Reading the statuses

Each check has `status` (pass, warn, fail, unknown), `reason`, `evidence` (the
rows behind a non-pass), `threshold`, `query` and `exactness`.

- `log_freshness` is the newest log per device as logstats reports it
  (`appliance_reported`); `never_logged` is a reported zero, `not_in_logstats` a
  device the appliance lists no logs for.
- `log_gaps` counts logs per bucket per device and log type: `no_logs_in_window`
  (fail) is a device that stopped logging, `gap` (warn) an empty stretch. It sees
  only whole empty buckets (`bucket_resolution`).
- `overall` is the worst enabled check, ordered fail, warn, unknown, pass:
  unknown outranks pass. `overall_known` leaves unknown out. A disabled check
  (`enabled` false) does not count.
- FortiGate HA members, FortiGate licence and FortiAnalyzer disk or quota are
  `unknown` until a probe confirms the fields exist.

## Never claim healthy

`unknown` is not `pass`: say what was not measured and why (`reason`). Check
`partial`, `queries_used/queries_max` and `warnings`: a spent budget leaves
devices out of the gap check, and the result cap trims `evidence` rows
(`evidence_trimmed`; narrow `devices` for the rest). The summary names no device.

## Security posture from the logs

Run `posture_security` (dispatch: `fortianalyzer_skill_posture_security`) for one
ADOM: what do the logs say about exposure? Window: `window` ("start|end") or
`last_hours`, not both (default FAZ_POSTURE_SECURITY_WINDOW_HOURS); `device`
scopes every check; `query_budget` default 60, half (at most 24) reserved for the
trend. Checks: `mgmt_ports_public` (accepted sessions from public sources to
FAZ_POSTURE_MGMT_PORTS; empty list: skipped), `blocklist_destinations` (skipped
"no blocklist provider configured (#32)"), `ips_av_not_blocked` (detected or
passed, not blocked; FAZ_POSTURE_THREAT_FAIL_COUNT), `utm_coverage` (info only,
an upper bound), `trend_vs_previous` (compare_windows against the previous equal
window; FAZ_POSTURE_TREND_WARN_PCT and _FAIL_PCT), `watch_countries`
(FAZ_POSTURE_WATCH_COUNTRIES; empty: skipped).

Statuses add `skipped` (not run, never a pass) and `info` (advisory). `overall`
is the worst of the counting checks, ordered fail, warn, unknown, pass; skipped and
info do not count, see `checks_measured`. Exactness is exact, lower_bound or
bounded_sample: `mgmt_ports_public` reads at most 1000 rows, so a public source it
finds is real but an empty sample is `unknown`, not pass. Public or private is
decided on the plaintext address before masking; never classify a masked token.
Counts are log rows, not distinct sessions.
""",
    ),
    "abuse-sources": Skill(
        "Rank public source IPs as block-list candidates from one ADOM's logs and read the confidence, exclusions and what was not assessed.",
        "Which sources should we block, who keeps probing a customer, a ranked list of abusive IPs with evidence. Read-only: it writes nothing anywhere.",
        """\
## Running it

Run `abuse_candidates` (dispatch: `fortianalyzer_skill_abuse_candidates` through
`fortianalyzer_read`; full mode: `fortianalyzer_skill` with skill `abuse_candidates`).
One ADOM per call (`adom`). `window` ("start|end") or `last_hours`, not both (default
FAZ_ABUSE_WINDOW_HOURS, 168). `top_n` (default 10, at most 50) sources are examined in
depth. `exclude` adds addresses or CIDRs for this call. `group` is `ip`; `/24` is refused
(no measured filter selects a subnet). `query_budget` (default 200) is enforced and
reported as `queries_used/queries_max`; a signal that did not fit is listed unavailable and
the result is `partial`.

Discovery is one bounded sample of denied rows (at most 1000): FortiView top-sources cannot
be filtered on action, so `discovery.bounded` says whether more sources may exist. The
per-candidate counts after that are exact where `exactness` says `exact`.

## Reading confidence

Each candidate has `band` (high, medium, low), `score` and every signal with its weight,
`subscore`, `points`, `exactness`, `coverage`, `query` and `window`: the points add up to
the score. Signals: denied sessions per hour, distinct destination IPs and ports (bounded
sample), IPS events and max severity, persistence (present in k of n sub-windows) and
accepted sessions from the same source. `high` needs the score and at least two
independent signal classes (volume, breadth, persistence, threat); accepted sessions and
reputation are never a class. UDP-only evidence on one port is capped at `low` (UDP
sources can be spoofed). Unavailable signals add 0 points, do not change the others and
are listed under `not_assessed`; read that list before trusting a band.

`coverage_limited` means a device had a logging gap: counts may be low, and a quiet
sub-window with no logs is not counted as absence.

## Exclusions and shared infrastructure

Applied before scoring and reported under `excluded` with `reason`: non_public (private,
CGNAT, loopback, link-local, multicast, reserved, documentation, ULA), caller_exclude,
allowlist (scanners to keep), own_range, customer_range, partner, cdn (operator list
or provider), unparsable. Shared infrastructure (CDN and cloud egress, CGNAT on the
public side) harms real users when blocked: with no CDN list `not_assessed` says so, so
check the address before blocking. Never block on a single signal or on a band alone.
Public or private is decided on the plaintext address before masking; with masking on, the
masked `srcip` token can be sent back and is unmasked.

## Feeding a block list

This skill writes nothing. `export` (list, feed, fortios_cli, csv) adds `result.export.export_text`
for a person to review: default `export_min_confidence` high, `export_max_entries` 50 (more
is refused, never cut), `export_aggregate` `/24` only when all 256 addresses are
candidates. Excluded and non-public addresses never appear. Read `export.export_header`: a
`partial` run says so, and with masking on the text holds tokens and cannot be applied
unless the operator set FAZ_EXPORT_UNMASKED. Nothing is applied. Exclusion lists may name
files: FAZ_ABUSE_OWN_RANGES=@/path.
""",
    ),
    "enrich-ips": Skill(
        "Classify addresses and inspect local country, ASN and list evidence with stored SOAR verdicts.",
        "Check IP reputation, ASN, country or blocklist membership without a live third-party lookup.",
        """\
## Running it

Use `fortianalyzer_skill_enrich_ips` through `fortianalyzer_read` or
`fortianalyzer_skill` with skill `enrich_ips`. Pass `ips` (1–100 strings, including
masked tokens) and one `adom`. Use full or dispatch mode for token replay.
The dynamic executor rejects masked arguments because it can also run writes.
With masking on, use current tokens and keep
FAZ_MASKING_ACCEPT_V1_TOKENS=false. Legacy tokens look like real IPs.
Omit `providers` for all enabled local sources.
Select from `dbip_country`, `dbip_asn`, `drop`, `asn_drop`, `feodo`, `tor`,
`maxmind_country`, `maxmind_asn` and `ipinfo`. Use an empty list to skip all.
Set `include_faz_verdicts=false` for local processing only. Private, own-range
and invalid inputs never leave the process. Only public addresses outside
configured exclusions go to the selected ADOM's stored SOAR reader by default.
No live third-party query is made.

## Reading evidence

Rows follow input order. Read `classification` and `not_enriched_reason` first.
Under `results`, country is an estimate, ASN identifies a network and a list hit
means membership on `list_date`. Check `stale` and `disabled` before relying on
a miss. Prefer logged FortiGuard country when available. Keep source attribution.
The separate `faz` section reads stored SOAR evidence of unknown age. An unavailable
IOC reader gives no hit count. Reputation is evidence, not a verdict.
""",
    ),
    "vpn-health": Skill(
        "Find flapping or down IPsec tunnels and failing dial-up users from one ADOM's VPN event logs; read status, coverage and what is unverified.",
        "Which tunnels flap, which are down, which dial-up users fail, did stability change after a change, is SSL-VPN still in use. Read-only.",
        """\
## Running it

Run `vpn_health` (dispatch: `fortianalyzer_skill_vpn_health` through
`fortianalyzer_read`; full mode: `fortianalyzer_skill` with skill `vpn_health`). One
ADOM per call (`adom`), `device` optional. Window: `window` ("start|end") or
`last_hours` (default FAZ_VPN_WINDOW_HOURS, 24), not both. Comparison: pass `windows`
(the compare_windows spec: explicit before and after, around_change or same_weekday)
instead; rows describe the after window and carry `compare` with the before counts,
`delta_transitions`, `delta_flaps`, `delta_down_minutes`, `significance` and `trend`.
Fewer than FAZ_VPN_COMPARE_MIN_COUNT events is `insufficient_data`, never significant.
`vpn_type` keeps one type after classification (it is not a log filter). `top_n` lists
the worst rows per section; counts and `overall` cover every row. `query_budget`
(default 60) is enforced and reported as `queries_used/queries_max`.
`coverage_bucket_hours` sets the gap check bucket: a gap shorter than a bucket is not
seen.

## Reading a row

Every row names `vpn_type` (ipsec-site-to-site, ipsec-dialup, advpn-shortcut, ssl,
unknown) and `type_basis`. Site-to-site is inferred (IPsec, no user, no pattern);
ADVPN shortcuts and some dial-up tunnels are named only through the
FAZ_VPN_ADVPN_TUNNEL_PATTERNS and FAZ_VPN_DIALUP_TUNNEL_PATTERNS settings.
`tunnels` and `advpn_shortcuts` are separate lists; `dialup` is per device.
`transitions` are up and down events with repeats of one state counted once;
`flap_count` the downs; `flapping` means transitions reach FAZ_VPN_FLAP_TRANSITIONS.
`longest_down_minutes` runs from a down to the next up, or to the window end
(`longest_down_open`); a window that starts with an up does not count time before it,
so read it as a lower bound. None means no state event, not zero.
Dial-up rows give `active_users`, `sessions`, `failures`, `failure_rate_pct` and the
top reasons; the rate is judged only from FAZ_VPN_DIALUP_MIN_ATTEMPTS attempts and
counts log events, not distinct attempts.

## Never read a gap as stable

`coverage` is `covered`, `coverage_limited` (a gap in the device's traffic logs) or
`unmeasured`. Such a device gets status `unknown`, `flapping` null and no flap or quiet
finding; its counts are `lower_bound`. A bounded sample (`exactness`
bounded_sample, a warning names it) reports counts as lower bounds and no state: narrow
`device` or the window. `unknown` is never healthy; `overall` ranks down, degraded,
unknown, healthy. SSL-VPN is legacy: `ssl_still_in_use` is yes on any SSL session and
no only from an exact, covered read.

## What is unverified

`unverified` lists event fields the appliance did not report and the action, status,
phase, DPD and rekey wording that no lab has confirmed (docs/probes/
2026-12-vpn-event-fields-PLAN.md). `exact_totals` are `count_only` counts;
`unmeasured_filter` means a field was not verified, so no count was asked. Usernames are
masked with masking on; tunnel names are not and no enrichment provider is called.
""",
    ),
    "auth-anomalies": Skill(
        "Find brute force, password spray, success-after-spray, new-country logins and admin logins from odd ranges in one ADOM, per VPN type (IPsec dial-up first, SSL-VPN, admin).",
        "Who is guessing VPN or admin passwords, did a spray succeed, did a user log in from a new country, admin logins from outside the management ranges. Read-only.",
        """\
## Running it

Run `auth_anomalies` (dispatch: `fortianalyzer_skill_auth_anomalies` through
`fortianalyzer_read`; full mode: `fortianalyzer_skill` with skill `auth_anomalies`). One
ADOM per call (`adom`), `device` optional. `window` ("start|end") or `last_hours`
(default FAZ_AUTH_WINDOW_HOURS, 24), not both. `baseline` ("start|end", must end at or
before the window start) is the history for new-country; default the FAZ_AUTH_BASELINE_HOURS
before the window. `vpn_type` keeps one type (ipsec-dialup, ssl-web, ssl-tunnel,
ssl-unspecified, admin, unknown) after classification; checks that do not apply to it are
`skipped`. `management_ranges` adds to FAZ_AUTH_MGMT_RANGES for the admin check; with
neither it is `skipped`. `top_n` lists the worst rows per check (totals cover every row).
`query_budget` (default 60) is enforced and reported as `queries_used/queries_max`.

## Reading a check

`checks` are failed_login_sources, spray_then_success, user_failures, half_open_ike,
new_country, concurrent_sessions and admin_non_management, each with `status` (pass, warn,
fail, unknown, skipped, info), `exactness`, `coverage`, `threshold`, `query`, `window` and
`evidence` rows that each name `vpn_type`. Site-to-site and ADVPN events belong to
`vpn_health` and are counted under `scope.excluded_events`. A source with fewer failures
than FAZ_AUTH_MIN_FAILURES is `below_threshold`, never a spray or brute force; `spray` also
needs FAZ_AUTH_SPRAY_MIN_USERS distinct usernames (`users` lists at most 5). A success from
a source with enough failures in the lookback is ONE `spray_then_success` row: failures,
users, first and last time, the success, and `tied_failures` when the order within one second
is not known. `overall` is the worst counting check (fail, warn, unknown, pass); info and
skipped never count and are never clean.

## Never read a gap as clean

A `pass` needs a complete read AND covered devices. A read is incomplete (`reads[].incomplete`)
on a failed page, the row cap, a total that differs from the rows read, a row with no readable
time or no exact total; a device with a log gap is `coverage_limited`. Then no "no failures"
claim is made: the check is `unknown`, or a hit stands as a `lower bound`. An empty read is
`unknown`, not pass. A user with fewer than FAZ_AUTH_BASELINE_MIN_LOGINS baseline logins is
`insufficient_baseline`, and so is every user when any in-scope device was not covered in the
baseline (their history may be there). A login with no `srccountry` or username is counted in
`unassessed_events`; any such login makes new_country `unknown`. A new country alone is `info`
only when nothing is unassessable; `warn` with failures from the same source.

## Feeding abuse_candidates

`abuse_feed.sources` lists failed-login addresses as `abuse_candidates` signals. `eligible`
is true only for a public, non-excluded address over the threshold; private, CGNAT and
other non-public sources never are (decided on the plaintext address before masking).
Pass the eligible `srcip` values as `sources` to `abuse_candidates`: they still go through
its exclusions and its denied-traffic threshold. Usernames are masked with masking on and
never sent to any provider. `unverified` lists fields and wording no lab has confirmed.
""",
    ),
}
