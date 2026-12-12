# Configuration change system events (#39)

Offline plan only. No appliance capture is available. The synthetic policy edit in
`tests/estate.py` uses `subtype=system`, `logid=0100044546`, `action=Edit`,
`user=admin` and `cfgpath=firewall.policy`. The skill uses the subtype and a
configuration path as candidate signals. It does not filter by that fixture ID.

| FortiOS | FAZ build | Event subtype and IDs | Field catalogue and observed values |
| --- | --- | --- | --- |
| 7.2 | pending | pending | pending |
| 7.4 | pending | pending | pending |
| 7.6 | pending | pending | pending |

## Read-only verification

1. For each build, select an approved lab ADOM and device with previously recorded
   creates, edits, moves, renames and deletes. Note the FAZ time zone, logging
   settings, known times and whether FortiManager pushed each change.
2. Call `fortianalyzer_get_log_fields` with the ADOM and `logtype="event"`.
   Record catalogue membership separately from fields actually populated.
3. Call `fortianalyzer_query_logs` for that ADOM, device and narrow `time_range`
   with `logtype="event"`, `filters=[{"field":"subtype","op":"eq","value":"system"}]`
   and fields `subtype, devname, vd, user, ui, cfgpath, cfgobj, action, logid,
   sessionid, eventtime, itime_t, itime` as a list. Check the count and narrow
   the window if truncated. If no match, compare against the same event query
   without the subtype filter. Do not collect raw attribute changes or messages.
4. Record sanitized field names, ID/action pairs and timestamp units. Compare
   device event times with FAZ receive times and the known audit times. Confirm
   session IDs are stable within an admin session and distinguish separate sessions.
   Check whether FortiManager's admin identity refers to a service account and
   use its audit trail for human attribution. Record only the method from UI.
5. Run `config_changes` over the same scope, check masking and chronology, and
   pass a returned row to `compare_windows` as `windows.change_ref` with
   `mode="around_change"` and `length_hours=1`. Confirm equal windows. Record
   gaps explicitly. An empty result cannot establish that no changes occurred.
