# ADOM scoping audit

Operator policy: `FAZ_ALLOWED_ADOMS` (comma list; unset or `*` = no restriction) and `FAZ_DENIED_ADOMS` (deny wins). Names are matched exactly and case-sensitively, as the FortiAnalyzer API does (`Acme` and `acme` are two ADOMs); nothing is case-folded. While a policy is active, a value that is not a plain ADOM name (1-64 of letters, digits, `_`, `-`) is refused as well, so whitespace, path characters and lookalike characters cannot slip past the list.

## Where it is enforced

One policy module, `src/fortianalyzer_mcp/adom_scope.py`, applied at two places that every call passes:

1. **Tool wrapper.** `install_adom_scope` patches `mcp.tool` between masking and the write policy. Every async tool is wrapped, so full mode, dynamic mode (`fortianalyzer_execute_advanced_tool`), dispatch (`fortianalyzer_read`, `fortianalyzer_write`) and a skill's internal tool calls all reach the check. It resolves the ADOM the call will use (the argument, else the configured `DEFAULT_ADOM`) and refuses before the write policy previews or asks anyone to confirm. Arguments are already unmasked here.
2. **Client.** `FortiAnalyzerClient._raw_request` and `_generic_request` classify the endpoint by its path and verb (`adom_scope.classify`) and check it before anything is sent. The endpoint decides how it is scoped, never whether the caller happened to include an `adom` key. `run_skill` also checks the skill's `adom` first.

| Class | Meaning | Under an active policy |
|---|---|---|
| `url` | The path names the ADOM (`.../adom/<name>/...`) | Every named ADOM must be permitted |
| `body` | ADOM-less path that honours a body `adom`: `/dvm/cmd/add/device`, `/dvm/cmd/del/device`, `/dvm/cmd/add/dev-list`, `/dvm/cmd/del/dev-list` | A top-level `adom` is required and must be permitted |
| `global` | ADOM-less, no tenant data: `/sys/status`, `/sys/ha/status`, `/ioc/license/state`, `GET /dvmdb/adom` (result filtered), `GET /cli/global/system/log/api-ratelimit` | Allowed |
| `refused` | ADOM-less, ignores a body `adom`: `/task/task...`, `/logview/pcapfile`, other `/cli/global/...` | Refused whatever the body says |
| unclassified | Anything else, or a path that is not plain | Refused (fail closed) |

Paths are matched only in plain form (`[A-Za-z0-9_.-]` segments): percent-encoding, backslashes, empty or dot segments, queries, fragments, whitespace and non-ASCII are refused rather than decoded, and the `adom` segment matches in any case. Whatever the class, every value under an `adom` key (any key case) anywhere in the request body must be a permitted ADOM name; the walk is iterative, cycle-safe and has no depth cap, and a body of more than 20,000 nodes is refused as too large to verify. `tests/test_adom_scope.py` scans the code base for every request path and fails when one is unclassified.

A refusal raised by the client inside a tool or skill is recorded for the call and the outermost wrapper returns it in place of whatever the tool made of the failure, so a half-answered call never reads as success.

## The refusal

```json
{"status": "error", "error": "ADOM_NOT_ALLOWED", "message": "ADOM 'globex' is not permitted by FAZ_ALLOWED_ADOMS. Nothing was sent to FortiAnalyzer. ...", "operation": "...", "adom": "globex", "source": "FAZ_ALLOWED_ADOMS", "next": "use an ADOM the operator permits; do not retry this one", "retryable": false}
```

The ADOM named is the one the caller asked for (or the resolved default). The permitted ADOMs are never listed. Masking treats the refusal like any other result.

## Audit: tools

| Tool | How the ADOM is selected | Enforcement | Residual gap |
|---|---|---|---|
| `fortianalyzer_acknowledge_alerts` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_acknowledge_ioc_events` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_add_alert_comment` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_add_device` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_add_devices_bulk` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_analyze_policy_traffic` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_cancel_log_search` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_create_incident` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_delete_device` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_delete_devices_bulk` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_download_pcap_by_url` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. Downloads by URL, with no ADOM on the request. | none; the operator unsets the policy to use it |
| `fortianalyzer_fetch_fortiview` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_fetch_more_logs` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_fetch_report` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_adom` | `name` argument is the ADOM | Checked as an ADOM; the request URL is checked again | none |
| `fortianalyzer_get_alert_count` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_alert_details` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_alert_handlers` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_alert_incident_stats` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_alert_logs` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_alerts` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_api_ratelimit` | none: appliance-level read | Allowed while a policy is active (no tenant data) | The reply is appliance-wide (version, HA, licence state, rate-limit settings), not per ADOM |
| `fortianalyzer_get_device` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_device_info` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_endpoint_stats` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_endpoint_vulnerabilities` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_endpoints` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_enduser_stats` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_endusers` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_fortiview_data` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_ha_status` | none: appliance-level read | Allowed while a policy is active (no tenant data) | The reply is appliance-wide (version, HA, licence state, rate-limit settings), not per ADOM |
| `fortianalyzer_get_incident` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_incident_count` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_incident_stats` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_incidents` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_indicator_enrichment` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_ioc_license_state` | none: appliance-level read | Allowed while a policy is active (no tenant data) | The reply is appliance-wide (version, HA, licence state, rate-limit settings), not per ADOM |
| `fortianalyzer_get_ioc_rescan_history` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_ioc_rescan_status` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_linked_indicators` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_log_fields` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_log_search_progress` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_log_stats` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_logfiles_state` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_pcap_by_session` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. Takes an adom, but downloads through the ADOM-less capture endpoint. | none; the operator unsets the policy to use it |
| `fortianalyzer_get_pcap_file` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. Reads a capture by log data, with no ADOM on the request. | none; the operator unsets the policy to use it |
| `fortianalyzer_get_report_data` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_report_history` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_running_reports` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_get_system_status` | none: appliance-level read | Allowed while a policy is active (no tenant data) | The reply is appliance-wide (version, HA, licence state, rate-limit settings), not per ADOM |
| `fortianalyzer_get_task` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. A task id is global across ADOMs, so it cannot be tied to one. | none; the operator unsets the policy to use it |
| `fortianalyzer_list_adoms` | enumerates every ADOM | Result filtered to permitted ADOMs; the count of hidden ADOMs is reported as `adoms_hidden_by_policy`, never their names | none |
| `fortianalyzer_list_available_pcaps` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_list_device_groups` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_list_device_vdoms` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_list_devices` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_list_report_layouts` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_list_report_templates` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_list_tasks` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. Task lists span every ADOM. | none; the operator unsets the policy to use it |
| `fortianalyzer_query_logs` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_run_and_wait_ioc_rescan` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_run_and_wait_report` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_run_fortiview` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_run_ioc_rescan` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_run_report` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_save_report` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_search_and_download_pcaps` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. Takes an adom, but downloads through the ADOM-less capture endpoint. | none; the operator unsets the policy to use it |
| `fortianalyzer_search_devices` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_search_ips_logs` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_search_log_file` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_unacknowledge_alerts` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_update_api_ratelimit` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. Appliance-wide write; refused before preview or confirmation. | none; the operator unsets the policy to use it |
| `fortianalyzer_update_incident` | `adom` argument; omitted, empty or null resolves to `DEFAULT_ADOM` | Checked on the resolved ADOM before the call, and again on every request URL and body the tool builds | none |
| `fortianalyzer_wait_for_task` | none: task id, capture file or appliance setting | Refused while a policy is active: it cannot be shown to stay inside the permitted ADOMs. Polls a global task id. | none; the operator unsets the policy to use it |
| `fortianalyzer_guide`, `fortianalyzer_find_tool`, `fortianalyzer_list_categories`, `fortianalyzer_search`, `fortianalyzer_describe` | none: static or catalogue text | Allowed; they list operation names and never ADOM names | none |
| `fortianalyzer_execute_advanced_tool`, `fortianalyzer_read`, `fortianalyzer_write`, `fortianalyzer_skill` | dispatchers: the operation they run | The operation is checked as that operation (its own wrapper, or `run_skill` for a skill) | none |

## Audit: skills

Every skill takes one `adom` (default `DEFAULT_ADOM`). `run_skill` checks it before anything runs, and the tool and client layers check every call the skill makes. A refusal found mid-run replaces the skill's result.

| Skill | How the ADOM is selected | Enforcement | Residual gap |
|---|---|---|---|
| `incidents` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `reports` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `log_search` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `asset_lookup` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `identity_lookup` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `alert_rules` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `enrich_ips` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, ADOM-partitioned provider cache, SOAR tool and client checks | none |
| `threat_intel` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `identity_profile` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `app_usage` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `network_context` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `risk_assessment` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `triage` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `incident_summary` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `investigate` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `hunt` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `investigate_deep` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `config_changes` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `compare_windows` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `log_health` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `posture_health` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `posture_security` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `policy_hygiene` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `abuse_candidates` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `vpn_health` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |
| `auth_anomalies` | `adom` parameter, default `DEFAULT_ADOM` | `run_skill` pre-check, then tool and client layers | none |

## Residual gaps

- Appliance-level reads (`get_system_status`, `get_ha_status`, `get_ioc_license_state`, `get_api_ratelimit`) are allowed: they carry no per-ADOM data.
- Task and capture tools are refused outright while a policy is active, because FortiAnalyzer gives them no ADOM to check. Leave the policy unset to use them.
- Within a permitted ADOM, devices and logs are whatever FortiAnalyzer serves for that ADOM; the server does not second-guess the appliance's own ADOM membership.
- The policy is a guard on this server, not on the API token. A token that can see every ADOM can still be used elsewhere.
- Fan-out across ADOMs (#22, `docs/fanout.md`) takes its ADOM list from `adom_scope` (`filter_rows`, `verdict`) and runs each ADOM through `run_skill`, so every ADOM passes the same three layers. A denied name in an explicit `adoms` list refuses the whole call before any request; `"*"` needs an allowlist or `FAZ_ALLOW_ALL_ADOMS=true`.
