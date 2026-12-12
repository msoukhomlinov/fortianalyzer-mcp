# vpn_health event field probe: PLAN (not run)

**Status: PLAN ONLY. No result below is a measurement.** Issue #44. The `vpn_health` skill reads VPN event logs
(`logtype=event`, `subtype==vpn`) and reduces them client-side. Every field name, `action` value, `status` value and
piece of wording in the table is taken from existing code or tests in this repo, or is named here as UNVERIFIED.
Where a field is absent from an appliance the skill degrades to `unknown` with the reason and never guesses. Issue #38
(VPN authentication anomalies) reuses this vocabulary and the same probe answers its field questions.

## Fields the skill relies on

`get_log_fields` is called once per run (`fortianalyzer_get_log_fields(logtype="event")`); a field is used in a
server-side filter only if the vocabulary layer knows it (`subtype`, `action`: `query/fields.py` `_LOG_COMMON`) or this
check finds it. `tunneltype` is the one verified-only filter field (an exact SSL-VPN session total, `unmeasured_filter`
when it is not verified). Every other field is only READ from returned rows.

| Field | Used for | Source in this repo | Status |
|---|---|---|---|
| `subtype` (`vpn`) | the only event filter | `VALID_EVENT_SUBTYPES`; `_IDENTITY_ACTIVITY_CLAUSE` | known to the vocabulary; value `vpn` consistent with identity_profile |
| `action` | tunnel state, DPD, SSL login failure | `_FAILED_LOGIN_CLAUSE` (`ssl-login-fail`, `negotiate`); `_LOG_COMMON` | field known. **UNVERIFIED values**: `tunnel-up`, `tunnel-down`, DPD spelling (`dpd-failure` in the fixtures; the skill matches `dpd` in action, reason or msg) |
| `status` | failure of a negotiation or login | `_FAILED_LOGIN_CLAUSE` comment (measured 7.6.7 and 8.0.2: phase 1 `negotiate` carries `status==failure`) | `failure` measured for phase 1 negotiate. **UNVERIFIED**: `failed`, `negotiate_error`, `error` (read as failures) |
| `vpntunnel` | tunnel name (the row key) | `masking/fields.py` (fortiview `site-to-site-ipsec` column name) | **UNVERIFIED** as the event-log field name; its absence makes the row `unknown` |
| `tunneltype` | IPsec vs SSL-VPN | issue #38 text (`ssl-web`, `ssl-tunnel`) | **UNVERIFIED**; values `ipsec`, `ssl-web`, `ssl-tunnel` assumed |
| `xauthuser`, `user` | dial-up user (users in `top_failing_users`, `active_users`) | `masking/fields.py` types both as USERNAME | field names known to masking; **UNVERIFIED** which one dial-up events carry, and that `N/A` is the empty value |
| `remip` | peer address | `masking/fields.py` (IP) | **UNVERIFIED** on VPN events |
| `reason` | failure reason text (top reasons) | none | **UNVERIFIED** that it exists on negotiation failures; absent is `unknown: reason field missing` |
| `msg` | phase 1 / phase 2, DPD and rekey wording | `_EVENT_PROJECTION` | **UNVERIFIED** wording ("phase 1", "phase 2", "DPD", "rekey") |
| `devname` | device (and the coverage key) | `_LOG_COMMON` | known |
| `itime_t`, `itime`, `eventtime` | event time, tried in that order | `handlers.py` (`itime_t` is the epoch of `itime`, measured 7.6.8 and 8.0.2, #204) | `itime_t` measured on 7.6.8 and 8.0.2; `eventtime` unit read by digit count; **UNVERIFIED** on VPN events |
| logids | none used | none | **UNVERIFIED and deliberately not used**: logids differ by FortiOS version and IKE version |

Dial-up, site-to-site and ADVPN cannot be told apart by a verified field. The skill uses: `ssl` from `tunneltype` or an
`ssl-` action prefix; dial-up from a user field or `FAZ_VPN_DIALUP_TUNNEL_PATTERNS`; ADVPN shortcut only from
`FAZ_VPN_ADVPN_TUNNEL_PATTERNS`; site-to-site is an inference (IPsec, no user, no pattern) and `type_basis` says so.

## Setup

- Lab FAZ and FortiGates on FortiOS 7.2, 7.4 and 7.6 (record `get_system_status` `Version` and the FortiOS build of
  each FortiGate). On each: a site-to-site tunnel that can be taken down and up, a dial-up IPsec gateway with one
  XAuth or EAP user (right and wrong password), an ADVPN hub with a spoke shortcut, an SSL-VPN portal (7.2 and 7.4 only;
  it is removed on some 7.6 models). Repeat the tunnel and dial-up tests with IKEv1 and IKEv2.
- Mask nothing in the raw capture; mask usernames and addresses in what is pasted into this file.

## Calls (per FortiOS version, per IKE version)

1. `fortianalyzer_get_log_fields(adom="<adom>", logtype="event")`: record whether each field in the table is listed.
   Then `name_filter` for `tunnel`, `xauth`, `rem`, `reason`, `stage`, `peer`, `ike`, `dpd`, `adv` to find fields the table
   does not name (for example one that marks an ADVPN shortcut, an IKE version or a phase).
2. Generate events: bring the tunnel up, down, up; kill the peer until DPD fires; fail phase 1 (wrong PSK, no proposal);
   fail phase 2 (selector mismatch); force a rekey failure; dial-up success and failure; SSL-VPN login and failure.
3. `fortianalyzer_query_logs(adom="<adom>", logtype="event", time_range="<start|end>", filters=[{"field":"subtype","op":"eq","value":"vpn"}], fields=["*"], limit=200)`:
   save the raw rows. For each event above record `logid`, `action`, `status`, `level`, `tunneltype`, `vpntunnel`,
   `xauthuser`/`user`, `remip`, `reason`, `msg`, `itime`/`itime_t`/`eventtime`.
4. `fortianalyzer_query_logs(..., count_only=true)` with `action==tunnel-up`, `action==tunnel-down` and
   `action==ssl-login-fail` (each with `subtype==vpn`): do the counts equal the rows read in 3? This is the check the
   skill makes at run time (`tunnel-down rows read but the appliance counts ...`).
5. The same query with `fields` omitted: record the curated default projection (it has no `vpntunnel`).
6. Time zone: compare `itime`, `itime_t` and `eventtime` of one row with the device clock; record the FAZ time zone.

## Result template (fill in; leave blank what was not run)

| # | Question | Call | FortiOS / IKE | Raw value seen | Verdict |
|---|---|---|---|---|---|
| 1 | Tunnel up event: `action`, `tunneltype`, `vpntunnel` present? | 3 | | | confirmed / differs |
| 2 | Tunnel down event: `action`, duration fields? | 3 | | | |
| 3 | DPD failure: where does the word appear (`action`, `reason`, `msg`)? | 3 | | | |
| 4 | Phase 1 failure: `action`, `status`, `reason`, `msg`; phase named where? | 3 | | | |
| 5 | Phase 2 failure: same | 3 | | | |
| 6 | Rekey failure: same | 3 | | | |
| 7 | Dial-up user field (`xauthuser` or `user`), and its empty value (`N/A`?) | 3 | | | |
| 8 | Dial-up failure reasons (XAuth, EAP, certificate) | 3 | | | |
| 9 | Is an ADVPN shortcut marked by any field or by name only? | 1, 3 | | | |
| 10 | SSL-VPN: `tunneltype` values, login failure `action`, session start/end | 3 | | | |
| 11 | IKEv1 vs IKEv2 differences in 3 to 8 | 3 | | | |
| 12 | Counts in 4 equal rows in 3? | 4 | | | |
| 13 | Time field present and its zone | 6 | | | |

## What changes after the probe

- A confirmed field or value moves from UNVERIFIED to measured in this table and in `vpn_health.py`'s module docstring,
  and the entry leaves the result's `unverified` list.
- A differing value is changed in `vpn_health.py` (`UP_ACTIONS`, `DOWN_ACTIONS`, `FAIL_STATUS`, the phase, DPD and rekey
  matching) with a fixture row that reproduces the measured event.
- A field that marks an ADVPN shortcut or IKE version replaces the pattern settings for that purpose.
- Issue #44 closes only when rows 1 to 13 are recorded for 7.2, 7.4 and 7.6 and the tests use measured rows.

## Issue #38 (`auth_anomalies`): further fields and values, all UNVERIFIED

`auth_anomalies` reads the same VPN events plus admin login events (`subtype==system`, `action==login`) and reuses the
`vpn_health` classification. It measures nothing new; each row below is a question the same probe must answer. Absent
fields degrade the affected check to `unknown` (`srccountry`, `ui`) and are never guessed.

| Field or value | Used for | Status |
|---|---|---|
| `logid`, `subtype` | not used for classification | **UNVERIFIED** and deliberately not used (logids differ by version and IKE version) |
| `action` (`ssl-login-fail`, `negotiate`, `tunnel-up`, `tunnel-down`) | failure and success events, and the `tunnel-down` events concurrent sessions need | `ssl-login-fail` and phase 1 `negotiate` with `status==failure` come from `_FAILED_LOGIN_CLAUSE`; the rest **UNVERIFIED** |
| `status` | failure vs success | `failure` measured for phase 1 negotiate; other spellings **UNVERIFIED** |
| `reason`, `msg` | XAuth, EAP and IKE authentication failure wording | **UNVERIFIED**; the skill matches on wording, so a different phrase falls to `unknown`, not to a failure |
| `user`, `xauthuser`, `remip`, `srcip` | username and source address | names known to masking; which one an IKEv1 XAuth, IKEv2 EAP and SSL-VPN event carries is **UNVERIFIED** |
| `tunneltype` | `ssl-web` vs `ssl-tunnel` vs IPsec | **UNVERIFIED**; an SSL event naming neither is `ssl-unspecified` |
| `srccountry` | new-country check | **UNVERIFIED** on VPN events; when `get_log_fields` does not list it, or no event carries it, `new_country` is `unknown` |
| `ui` | admin login source (the address inside `ui`, e.g. `https(203.0.113.5)`) when `srcip` is absent | **UNVERIFIED** format |
| admin login `action==login` with `status` `success`, `failed`, `locked_out` | admin check | only `failed` and `locked_out` come from `identity_profile`; `success` **UNVERIFIED** |
| IKEv1 vs IKEv2 | field and wording differences | not measured; the probe must record both |
| half-open IKE | an IPsec failure with no user from one source | an inference from the absence of a user field; **UNVERIFIED** that an unauthenticated exchange logs no user |

Measured rows replace the fixture rows in `tests/estate.py` (`auth_rows()`); issue #38's remaining acceptance depends on
this probe being run on a real appliance.
