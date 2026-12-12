# FortiView filter matrix: probe PLAN (not run)

**Status: PLAN ONLY. No result below is a measurement.** Issue #23 step 1. Run it on a lab FortiAnalyzer,
fill the tables, then extend `VIEW_FILTER_FIELDS` (`src/fortianalyzer_mcp/query/groups.py`) with the accepted
pairs and nothing else. `docs/probes/2026-07-fortiview-surface.md` already measured, on 7.6.7 and 8.0.0:
`top-sources` accepts `srcip`; `top-destinations` accepts `dstip`; `policy-hits` accepts `policyid`;
`top-countries` accepts `dstcountry`; `top-threats` accepts `threat`. Those five are not re-run here except as
the control row of each view.

## Setup

- A lab FAZ (record `get_system_status` version; also run on 7.6.6 if available), an ADOM with traffic and
  attack logs, a **fixed past one-hour window** (never a relative preset) that contains at least 3 distinct
  values of each field. Call it `W` = `"YYYY-MM-DD HH:00:00|YYYY-MM-DD HH+1:00:00"`.
- Pick one real value `V` per field from `fortianalyzer_query_logs(logtype="traffic", time_range=W,
  sample_by=["<field>"], top_n=3)` (use `logtype="attack"` for `threat`, `level` from `event`).
  `level` is an event/attack-log field; if a view cannot carry it, the result is "reject", not "skip".

## Matrix

Views: `top-sources`, `top-destinations`, `top-threats`, `policy-hits`, `top-countries`.
Fields: `action`, `policyid`, `dstport`, `srcintf`, `dstintf`, `srccountry`, `dstcountry`, `threat`, `level`.
That is 5 x 9 = 45 cells (the 5 already-measured pairs are the controls).

For each cell make the **unfiltered** call and the **filtered** call over the same window:

```
fortianalyzer_get_fortiview_data(view_name="<view>", adom="<adom>", time_range=W, limit=100)
fortianalyzer_get_fortiview_data(view_name="<view>", adom="<adom>", time_range=W, limit=100,
                                 filter="<field>==<V>")
```

Classify each cell:

- **reject**: the filtered call returns an error (the 2026-07 probe showed unknown filters are rejected loudly,
  e.g. `Invalid params: filter '<x>' not supported`). Record the message verbatim.
- **accept, narrows**: no error, and the filtered result differs from the unfiltered one and every row is
  consistent with `<field>==<V>`. Cross-check one total with
  `fortianalyzer_query_logs(logtype="traffic", time_range=W, filters=[{"field": "<field>", "op": "eq",
  "value": "<V>"}], count_only=True)`.
- **accept, ignored**: no error and the filtered rows equal the unfiltered rows. This is the dangerous case
  (an unfiltered top-N labelled exact). It counts as **reject** for `VIEW_FILTER_FIELDS`; record it as ignored.
- Also run one nonsense control per view (`filter="definitelynotafield==1"`) and confirm it errors.

Only "accept, narrows" goes into `VIEW_FILTER_FIELDS`.

## Result table (fill in; leave blank until measured)

FAZ version: ________  ADOM: ________  Window W: ________________  Date: ________

| view \ field | action | policyid | dstport | srcintf | dstintf | srccountry | dstcountry | threat | level |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| top-sources | | | | | | | | | |
| top-destinations | | | | | | | | | |
| top-threats | | | | | | | | | |
| policy-hits | | | | | | | | | |
| top-countries | | | | | | | | | |

Cell values: `narrows`, `ignored`, or `reject: <message>`. One table per FAZ version (7.6.6, 7.6.7, 8.0.0 ...).
A pair enters `VIEW_FILTER_FIELDS` only if it is `narrows` on **every** supported version tested.

## Where to record

1. Append a dated section "Measured filter matrix, <version>" with the tables above to
   `docs/probes/2026-07-fortiview-surface.md` (or a new `docs/probes/<date>-fortiview-filter-matrix.md`), with
   the version string and window.
2. Add each accepted pair to `VIEW_FILTER_FIELDS` and a fixture test per pair (recorded response, no appliance);
   update the `group_by` docstring and the `find-log-evidence` guide text that name the accepted fields.
3. Note any version the probe did not cover as "not measured" at the code, as the 2026-07 note does for 7.6.6.
4. Then close step 2 of #23. Steps 1 and 4 (this probe, the SQL fast path from #12) stay open until done.
