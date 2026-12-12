# posture_health field probe: PLAN (not run)

**Status: PLAN ONLY. No result below is a measurement.** Issue #26. The `posture_health` skill answers
`unknown`, never `pass`, for every check listed here until the probe has been run on a lab FortiAnalyzer and
the answer is recorded. Nothing in this repo names a dvmdb field for FortiGate licence or contract expiry, so
none is guessed: the probe finds out what exists.

## What the skill reads today, and what is not confirmed

| Read | Source | Confirmed? |
|---|---|---|
| `name`, `sn`, `os_ver`, `mr`, `patch`, `conn_status` | `fortianalyzer_search_devices` with `fields` (`query/fields.py`; the version split measured on 7.6.7, #146) | yes for the version split; `conn_status` 0 for log-only devices is noted in the `search_devices` docstring |
| `ha_mode` on a device | named in the `search_devices` docstring as reachable but not enumerated | NOT confirmed: whether it is returned, and what its values mean |
| `data.devs[].devname`, `last_log_time` | `fortianalyzer_get_log_stats` (`logstats`), read by `utils/log_coverage.py` | NOT confirmed on every version |
| `mode`, `peer` | `fortianalyzer_get_ha_status` (`tests/conftest.py` mock only) | NOT confirmed; peer state fields unknown |
| `licensed`, `expiry` (epoch seconds), `status` | `fortianalyzer_get_ioc_license_state` (`tests/conftest.py` mock only) | NOT confirmed |
| disk or quota usage | no existing tool | unknown whether any exists |

## Setup

- A lab FAZ (record `fortianalyzer_get_system_status` `Version`; also 7.6.6 if available) with at least:
  a standalone FortiGate, a FortiGate HA pair (active-passive) registered as one device, a FortiGate with a
  FortiGuard contract, and a FortiAnalyzer HA pair if one exists.
- Record the ADOM name and the device names. Do not paste credentials or serials into the result table.

## Calls

1. Every dvmdb field, one device of each kind:
   `fortianalyzer_search_devices(adom="<adom>", name_filter="<device>", fields=["*"])`.
   Save the key list. Search it for anything that looks like licence, contract, support, expiry, entitlement,
   FortiGuard, or HA role, member, cluster, priority, sync.
2. The same device through the per-object routes:
   `fortianalyzer_get_device_info(device="<device>", adom="<adom>", include_vdoms=true)` and
   `fortianalyzer_get_device(name="<device>", adom="<adom>", include_details=true)`.
   Compare the key lists: does an object route carry fields the list route does not?
3. `fortianalyzer_search_devices(adom="<adom>", fields=["name","ha_mode"])`: is `ha_mode` returned, for which
   devices, with what value on the standalone unit, the HA pair and a member?
4. `fortianalyzer_get_log_stats(adom="<adom>")`: record the exact reply shape (top-level keys, whether
   `data.devs` or `data` is the list, the key of the newest log time, its type and unit), whether a device that
   never logged is listed (and with what value), and any per-log-type, rate or storage fields.
5. `fortianalyzer_get_logfiles_state(adom="<adom>", device="<device>")`: shape, and whether it gives a newest
   log time per log type (the skill uses a bucketed count today).
6. `fortianalyzer_get_ha_status()` on a standalone FAZ and, if available, on each member of an HA pair: the exact
   keys, the value of `mode`, and the shape and state fields of each `peer` entry; one run with the peer
   stopped.
7. `fortianalyzer_get_ioc_license_state()` on a licensed and, if possible, an unlicensed or expired FAZ: the
   exact keys, the type and unit of `expiry`.
8. `fortianalyzer_get_system_status()` and `fortianalyzer_get_api_ratelimit()`: any disk, memory, log rate or
   quota key. If none, search the FNDN spec for a storage or quota endpoint and record which one would need a
   new tool.

## Result table (fill in; leave blank what was not run)

| # | Question | Call | Version | Raw key / value seen | Meaning confirmed by | Verdict |
|---|---|---|---|---|---|---|
| 1 | FortiGate licence or contract expiry in dvmdb? | 1, 2 | | | | exists / absent |
| 2 | FortiGate HA role or member state in dvmdb? | 1, 2, 3 | | | | exists / absent |
| 3 | `ha_mode` values on standalone, active, passive | 3 | | | | |
| 4 | logstats shape and newest-log key | 4 | | | | confirmed / differs |
| 5 | Device that never logged: listed? with what value | 4 | | | | |
| 6 | Newest log per log type available | 4, 5 | | | | |
| 7 | FAZ HA `mode` strings and `peer` state fields | 6 | | | | |
| 8 | IOC licence keys, `expiry` unit | 7 | | | | |
| 9 | Disk or quota usage exposed anywhere | 8 | | | | exists / absent |

## What to record, and what changes after

For each row: the version, the exact key names and one example value (device names masked), and whether the
meaning was confirmed by an independent source (the GUI, the CLI `diagnose` output) and not inferred from the
name. A field that exists but whose values are not understood is a row with verdict "exists, meaning
unconfirmed", and the check stays `unknown`.

After the probe: for every verdict "exists" with a confirmed meaning, name the field in `DEVICE_FIELDS`
(`src/fortianalyzer_mcp/skills/posture.py`), add the check logic and a fixture row, and update
`tests/test_skill_posture_health.py`; for "absent", keep the check `unknown` and record the reason here. Where
row 4, 7 or 8 differs from the shapes above, fix the reader (`utils/log_coverage.py`, `posture.py`) and the
mock in `tests/conftest.py`. The skill must keep answering `unknown`, never `pass`, for any field the probe
could not confirm.
