# Run all lab probes (read-only runbook)

One runbook for the four open probe plans. You run it against your lab FortiAnalyzer and paste the
results back. Nothing here is measured yet: every expected shape below comes from the code and the plans, and each
verdict is yours to record.

| Group | Issue | Plan it consolidates | What it decides |
|---|---|---|---|
| A | #23 | [`2026-12-fortiview-filter-matrix-PLAN.md`](2026-12-fortiview-filter-matrix-PLAN.md) | Which FortiView view accepts which filter field (`VIEW_FILTER_FIELDS`) |
| B | #26 | [`2026-12-posture-health-fields-PLAN.md`](2026-12-posture-health-fields-PLAN.md) | Which `posture_health` fields exist on the appliance |
| C | #44, #38 | [`2026-12-vpn-event-fields-PLAN.md`](2026-12-vpn-event-fields-PLAN.md) | VPN and admin-login event fields and values for `vpn_health` and `auth_anomalies` |
| D | #39 | [`2026-12-config-change-events-PLAN.md`](2026-12-config-change-events-PLAN.md) | Configuration change markers and attribution |

The older [`2026-07-fortiview-surface.md`](2026-07-fortiview-surface.md) is a finished measurement, not a plan. There is no
other `*-PLAN.md` in this directory.

Read-only means: every FortiAnalyzer call in this runbook is a read through this server, with `FAZ_READ_ONLY=true`.
The only state-changing steps are in group C, step C2: you cause VPN events on your own **lab FortiGates** (bring a
tunnel down, enter a wrong password). They do not go through this server and must never touch customer equipment.

## 1. Prerequisites

### 1.1 What you need

- A lab FortiAnalyzer and one lab ADOM that holds traffic, attack and event logs. Do not use a customer ADOM.
  Placeholder `<adom>` below is that ADOM.
- For group B: a standalone FortiGate, a FortiGate HA pair registered as one device, a FortiGate with a FortiGuard
  contract, and a FortiAnalyzer HA pair if you have one.
- For group C: lab FortiGates on FortiOS 7.2, 7.4 and 7.6 (SSL-VPN exists on 7.2 and 7.4 only) with a site-to-site IPsec tunnel,
  a dial-up IPsec gateway with an XAuth or EAP user, an ADVPN hub and spoke, and an SSL-VPN portal where available.
- An API token for a FortiAnalyzer admin profile with read-only rights. Do not give the probe user write rights.
- Each FortiAnalyzer version you can reach (7.6.6, 7.6.7, 8.0.x). Repeat the groups per version and fill one table each.

### 1.2 Environment

```bash
export FORTIANALYZER_HOST=<lab-faz-host>
export FORTIANALYZER_API_TOKEN=<read-only-token>      # never paste this back
export FORTIANALYZER_VERIFY_SSL=true                  # false only for an isolated lab with a self-signed certificate
export DEFAULT_ADOM=<adom>
export FAZ_TOOL_MODE=full                             # every tool is callable by name
export FAZ_SKILLS_ENABLED=true                        # adds fortianalyzer_skill (optional confirmation steps)
export FAZ_READ_ONLY=true                             # denies every write tool
export FAZ_ALLOWED_ADOMS=<adom>                       # a call for any other ADOM is refused before it is sent
export FAZ_MAX_RESULT_BYTES=2097152                   # raw rows (fields ["*"]) are large; default is 524288, 0 = no cap
export MASKING_ENABLED=false                          # the default: raw field values must be visible
```

Notes:

- `FAZ_TOOL_MODE=full` lists 75 tools (76 with `FAZ_SKILLS_ENABLED=true`). In the default `dispatch` mode the same calls go
  through `fortianalyzer_read` with `tool_name` and `parameters`, and a skill is `fortianalyzer_skill_<id>`; the blocks below use
  the `full` names.
- `FAZ_ALLOWED_ADOMS` still allows the appliance-level reads in this runbook (`get_system_status`, `get_ha_status`,
  `get_ioc_license_state`, `get_api_ratelimit`); see `docs/adom-scoping.md`.
- If a reply is `RESULT_TOO_LARGE`, lower `limit` first, then raise `FAZ_MAX_RESULT_BYTES`. Do not widen a window.
- Masking is off so raw field names and values are visible. That also means customer-looking values appear in replies, so
  use the lab ADOM only and redact before pasting (1.4).

### 1.3 How to call a tool

Any MCP client works: point it at the server in `full` mode (stdio as in the README's Claude Desktop section, or HTTP with
`MCP_SERVER_MODE=http` and `MCP_AUTH_TOKEN`) and ask it to call the tool with the arguments shown. Without a client, save
this as `probe_call.py` outside the repository and run it from the repository root with the environment above:

```python
import asyncio, json, os, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main(tool, args):
    server = StdioServerParameters(command=sys.executable, args=["-m", "fortianalyzer_mcp"], env=dict(os.environ))
    async with stdio_client(server) as (r, w), ClientSession(r, w) as session:
        await session.initialize()
        result = await session.call_tool(tool, args)
        for block in result.content:
            print(getattr(block, "text", block))


asyncio.run(main(sys.argv[1], json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}))
```

```bash
uv run python /path/to/probe_call.py fortianalyzer_get_system_status '{}'
```

Every call in this runbook is one line in a `call` block: the tool name, a space, the JSON arguments. Replace the
`<...>` placeholders; the example window `2026-12-10 02:00:00|2026-12-10 03:00:00` is a fixed past hour of the form
`YYYY-MM-DD HH:MM:SS|YYYY-MM-DD HH:MM:SS` (FortiAnalyzer's time zone): pick one with logs and use it everywhere in the group.

### 1.4 Never paste real data back

Paste only what the result tables ask for. Before pasting:

- Replace every IP address (v4 and v6), MAC, email, hostname, FortiGate serial, device name and username with a stable
  stand-in (`user1`, `dev-a`, `203.0.113.10`, `tun-a`), the same stand-in for the same value everywhere.
- Never paste the API token, a password, a pre-shared key, a certificate, or a full log row. Quote only the named
  fields of the named events.
- Keep as they are: field names (keys), `action`, `status`, `level`, `tunneltype` and other enumerated values, FortiOS and
  FortiAnalyzer version strings, counts and the time zone. Those are what the probe measures.
- Tunnel and gateway names may be customer names: stand them in too, but keep any word the patterns settings would match
  (for example `dialup`, `advpn`).
- If a value is a free-text message (`msg`, `reason`), keep the wording and replace only the identifiers inside it.

A starting helper for addresses (check the output by eye; IPv6 and names are still yours to replace):

```python
import re, sys
seen = {}
def sub(m):
    return seen.setdefault(m.group(0), f"203.0.113.{len(seen) + 1}")
text = sys.stdin.read()
text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", sub, text)
text = re.sub(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", "aa:bb:cc:dd:ee:ff", text)
text = re.sub(r"\bF[A-Z0-9]{2,5}[A-Z0-9]{9,12}\b", "FGTSERIAL", text)
print(text)
```

### 1.5 Call counts

A log search or FortiView call costs about three FortiAnalyzer requests (start, poll, fetch); every other call costs one.
Run calls one at a time. Counts per group are at the head of each group and add up to about 125 tool calls and 300 FortiAnalyzer
requests for one FortiAnalyzer version. Every call uses a limit and a one-hour or short window; none is unbounded.

## 2. Group A: FortiView filter matrix (#23), read-only

Estimate: up to 75 tool calls (1 + 9 + 5 + 45 + 5 + at most 10), about 200 FortiAnalyzer requests, per FortiAnalyzer version.
Plan: `2026-12-fortiview-filter-matrix-PLAN.md`. Already measured on 7.6.7 and 8.0.0 (`2026-07-fortiview-surface.md`):
`top-sources`/`srcip`, `top-destinations`/`dstip`, `policy-hits`/`policyid`, `top-countries`/`dstcountry`, `top-threats`/`threat`;
those five cells are the control row of the matrix.

**A0. Version** (record it in the table header).

```call
fortianalyzer_get_system_status {}
```

Expected: `status: "success"` and a version string in the reply. Record it as `FAZ version`.

**A1. Pick one real value `V` per field** from the window. Nine calls; replace the window in all of them. Record the top
value of each (`breakdowns.<field>[0].value`). If a field returns nothing, record `no values` and skip that column.

```call
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["action"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["policyid"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["dstport"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["srcintf"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["dstintf"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["srccountry"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["dstcountry"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "attack", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["threat"], "top_n": 3, "limit": 200}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "sample_by": ["level"], "top_n": 3, "limit": 200}
```

Expected shape: `status`, `breakdowns` (`{field: [{"value", "hits"}]}`), `is_exact: false`, `analysis_mode`, `total_hits`. A name the
server does not know passes through with a `warnings` entry: note it.

**A2. For each view: one unfiltered call, nine filtered calls, one control call.** Substitute `V_<field>` with the value from A1.
If a value contains a space, record both the quoted and unquoted form of the filter that worked.


View `top-sources`:

```call
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"]}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "action==<V_action>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "policyid==<V_policyid>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstport==<V_dstport>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srcintf==<V_srcintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstintf==<V_dstintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srccountry==<V_srccountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstcountry==<V_dstcountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "threat==<V_threat>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "level==<V_level>"}
fortianalyzer_get_fortiview_data {"view_name": "top-sources", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "definitelynotafield==1"}
```

View `top-destinations`:

```call
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"]}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "action==<V_action>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "policyid==<V_policyid>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstport==<V_dstport>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srcintf==<V_srcintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstintf==<V_dstintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srccountry==<V_srccountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstcountry==<V_dstcountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "threat==<V_threat>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "level==<V_level>"}
fortianalyzer_get_fortiview_data {"view_name": "top-destinations", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "definitelynotafield==1"}
```

View `top-threats`:

```call
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"]}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "action==<V_action>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "policyid==<V_policyid>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstport==<V_dstport>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srcintf==<V_srcintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstintf==<V_dstintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srccountry==<V_srccountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstcountry==<V_dstcountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "threat==<V_threat>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "level==<V_level>"}
fortianalyzer_get_fortiview_data {"view_name": "top-threats", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "definitelynotafield==1"}
```

View `policy-hits`:

```call
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"]}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "action==<V_action>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "policyid==<V_policyid>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstport==<V_dstport>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srcintf==<V_srcintf>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstintf==<V_dstintf>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srccountry==<V_srccountry>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstcountry==<V_dstcountry>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "threat==<V_threat>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "level==<V_level>"}
fortianalyzer_get_fortiview_data {"view_name": "policy-hits", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "definitelynotafield==1"}
```

View `top-countries`:

```call
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"]}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "action==<V_action>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "policyid==<V_policyid>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstport==<V_dstport>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srcintf==<V_srcintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstintf==<V_dstintf>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "srccountry==<V_srccountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "dstcountry==<V_dstcountry>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "threat==<V_threat>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "level==<V_level>"}
fortianalyzer_get_fortiview_data {"view_name": "top-countries", "adom": "<adom>", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "limit": 100, "fields": ["*"], "filter": "definitelynotafield==1"}
```

Expected shape: `status`, `data` (a list of rows), and on an error after the query started the `tid` and `view_name`. Classify each
filtered cell by comparing it with that view's unfiltered call:

- `reject: <message>`: the filtered call errors. Record the message verbatim (the 2026-07 probe saw
  `Invalid params: filter '<x>' not supported`).
- `narrows`: no error, the rows differ from the unfiltered rows, and every row agrees with `<field>==<V>`.
- `ignored`: no error and the rows equal the unfiltered rows. This is the dangerous case; it counts as a reject.
- The nonsense control (`definitelynotafield==1`) must error. If it does not, say so: the whole view's matrix is then suspect.

**A3. Cross-check each `narrows` cell** against an exact count (at most 10 cells; start with the ones you will want most). Use
`logtype` `traffic`, except `attack` for `threat` and `event` for `level`.

```call
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "traffic", "time_range": "2026-12-10 02:00:00|2026-12-10 03:00:00", "filters": [{"field": "<field>", "op": "eq", "value": "<V>"}], "count_only": true}
```

Expected: `total`, `total_is_known`, `count_source`. The filtered view's summed `sessions` for that value should be consistent
with `total`; note any gap.

**Result table, group A** (one per FortiAnalyzer version; cell values `narrows`, `ignored` or `reject: <message>`):

```text
FAZ version: ________  ADOM (stand-in): ________  Window W: ________  Date: ________
| view \ field    | action | policyid | dstport | srcintf | dstintf | srccountry | dstcountry | threat | level |
| top-sources      |        |          |         |         |         |            |            |        |       |
| top-destinations |        |          |         |         |         |            |            |        |       |
| top-threats      |        |          |         |         |         |            |            |        |       |
| policy-hits      |        |          |         |         |         |            |            |        |       |
| top-countries    |        |          |         |         |         |            |            |        |       |
Nonsense control per view (errors? message): ...
```

A pair enters `VIEW_FILTER_FIELDS` only if it `narrows` on every version tested.

## 3. Group B: posture_health fields (#26), read-only

Estimate: 20 tool calls (3 + 6 + 1 + 1 + 3 + 3 + 1 + 2), about 30 FortiAnalyzer requests, plus one optional skill call
(B9, at most 30 requests). Plan: `2026-12-posture-health-fields-PLAN.md`. Pick three devices, one each: standalone
FortiGate (`<dev-standalone>`), FortiGate HA pair (`<dev-ha>`), FortiGate with a FortiGuard contract (`<dev-contract>`).
Repeat B1 and B2 for each.

**B0. Version.** Run `fortianalyzer_get_system_status` as in A0 (its call is counted in B8; run it first and record the version).

**B1. Every dvmdb field of one device** (3 calls).

```call
fortianalyzer_search_devices {"adom": "<adom>", "name_filter": "<dev-standalone>", "fields": ["*"]}
fortianalyzer_search_devices {"adom": "<adom>", "name_filter": "<dev-ha>", "fields": ["*"]}
fortianalyzer_search_devices {"adom": "<adom>", "name_filter": "<dev-contract>", "fields": ["*"]}
```

Expected: `status`, `count`, `devices` (a list; the appliance adds `oid`), `fields_returned: []` (the appliance chose the shape).
Save the key list. Search it for: licence, contract, support, expiry, entitlement, FortiGuard, and HA role, member, cluster,
priority, sync. Record each hit as key and one example value (identifiers stood in).

**B2. Same device through the per-object routes** (6 calls). Compare key lists: does an object route carry keys the list route
did not?

```call
fortianalyzer_get_device_info {"device": "<dev-standalone>", "adom": "<adom>", "include_vdoms": true}
fortianalyzer_get_device {"name": "<dev-standalone>", "adom": "<adom>", "include_details": true}
fortianalyzer_get_device_info {"device": "<dev-ha>", "adom": "<adom>", "include_vdoms": true}
fortianalyzer_get_device {"name": "<dev-ha>", "adom": "<adom>", "include_details": true}
fortianalyzer_get_device_info {"device": "<dev-contract>", "adom": "<adom>", "include_vdoms": true}
fortianalyzer_get_device {"name": "<dev-contract>", "adom": "<adom>", "include_details": true}
```

**B3. `ha_mode`: returned at all, and with which values** (1 call; the appliance lists the lab ADOM's devices).

```call
fortianalyzer_search_devices {"adom": "<adom>", "fields": ["name", "ha_mode"]}
```

Expected: each device has `name`; `ha_mode` is present or absent per device. Record the value for a standalone unit, an HA
member (active and passive) and which devices carry none.

**B4. Log stats shape** (1 call).

```call
fortianalyzer_get_log_stats {"adom": "<adom>"}
```

Expected: `status`, `stats`. Record the exact shape: top-level keys; whether the device list is `data.devs` or another list; the key
that holds the newest log time and its type and unit; whether a device that never logged is listed and with what value; any
per-log-type, rate or storage keys.

**B5. Logfiles state** (up to 3 calls, one per device).

```call
fortianalyzer_get_logfiles_state {"adom": "<adom>", "device": "<dev-standalone>"}
fortianalyzer_get_logfiles_state {"adom": "<adom>", "device": "<dev-ha>"}
fortianalyzer_get_logfiles_state {"adom": "<adom>", "device": "<dev-contract>"}
```

Record the shape and whether it gives the newest log time per log type (the skill uses a bucketed count today).

**B6. FortiAnalyzer HA status** (1 call on a standalone FortiAnalyzer; 1 more on an HA member; once more with the peer stopped, if you can).

```call
fortianalyzer_get_ha_status {}
```

Expected: `status`, `data`. Record the exact keys, the strings of `mode`, and the shape and state fields of each `peer` entry.

**B7. IOC licence state** (1 call; on an unlicensed or expired FortiAnalyzer too, if possible).

```call
fortianalyzer_get_ioc_license_state {}
```

Expected: `data` with `licensed` (boolean), `expiry` (epoch seconds) and `status`, as `posture_health` reads them. Note that the
docstring of the tool shows `data["valid"]` instead: record which keys really appear and the unit of `expiry`.

**B8. Any disk, memory, rate or quota key** (2 calls).

```call
fortianalyzer_get_system_status {}
fortianalyzer_get_api_ratelimit {}
```

Record any key about disk, memory, log rate or quota. If none, search the FNDN spec for a storage or quota endpoint and note
that one would need a new tool.

**B9. Optional confirmation after the fields are known** (1 call, at most 30 FortiAnalyzer requests, `FAZ_SKILLS_ENABLED=true`).

```call
fortianalyzer_skill {"skill": "posture_health", "params": {"adom": "<adom>", "query_budget": 30}}
```

Expected: a result with `overall` and a list of checks; checks whose fields are not confirmed say `unknown`. Never `pass` on a field
that is not read.

**Result table, group B** (leave blank what was not run):

```text
FAZ version: ________  FortiOS of the devices: ________  Date: ________
| # | Question | Call | Version | Raw key / value seen | Meaning confirmed by | Verdict |
| 1 | FortiGate licence or contract expiry in dvmdb? | B1, B2 | | | | exists / absent |
| 2 | FortiGate HA role or member state in dvmdb? | B1, B2, B3 | | | | exists / absent |
| 3 | ha_mode values on standalone, active, passive | B3 | | | | |
| 4 | logstats shape and newest-log key | B4 | | | | confirmed / differs |
| 5 | Device that never logged: listed? with what value | B4 | | | | |
| 6 | Newest log per log type available | B4, B5 | | | | |
| 7 | FAZ HA mode strings and peer state fields | B6 | | | | |
| 8 | IOC licence keys, expiry unit | B7 | | | | |
| 9 | Disk or quota usage exposed anywhere | B8 | | | | exists / absent |
```

"Meaning confirmed by" is a second source (GUI, CLI `diagnose` output), not the field name. A field that exists with an
unexplained value is `exists, meaning unconfirmed`, and the check stays `unknown`.

## 4. Group C: VPN and admin-login events (#44, with the #38 fields), read-only on the FortiAnalyzer

Estimate for one FortiAnalyzer version: 31 tool calls (10 + 6 + 9 + 1 + 1 + 4), about 75 FortiAnalyzer requests, plus two optional
skill calls (C8, at most 20 requests each). Plan: `2026-12-vpn-event-fields-PLAN.md`, which also holds the #38 rows. Run C3 once per
FortiOS version (7.2, 7.4, 7.6) and IKE version (IKEv1, IKEv2), which is 6 runs; C4 once per FortiOS version (3 runs); C1,
C5 and C7 once.

**C1. Which fields does the appliance list for event logs** (10 calls, once).

```call
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "tunnel"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "xauth"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "rem"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "reason"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "stage"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "peer"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "ike"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "dpd"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "adv"}
```

Expected: `status`, `fields` (nested one level down on 7.6.x: `fields["data"][0]["field"]`). Record, for each of `vpntunnel`,
`tunneltype`, `xauthuser`, `user`, `remip`, `reason`, `msg`, `status`, `action`, `itime`, `itime_t`, `eventtime`, `srccountry`,
`ui`, `srcip`, `logid`, `level`, whether it is listed. Also record any listed field that marks an ADVPN shortcut, an IKE
version or a phase (those would replace the `FAZ_VPN_*_PATTERNS` settings).

**C2. Generate events on the lab FortiGates (NOT read-only; lab FortiGate only, not through this server).** On each
FortiOS version and IKE version: bring a site-to-site tunnel up, down, up; kill the peer until DPD fires; fail phase 1 (wrong
PSK, no proposal); fail phase 2 (selector mismatch); force a rekey failure; dial-up success and failure (right and wrong
XAuth or EAP password, and a certificate failure if you can); an ADVPN shortcut up and down; SSL-VPN login and failure (7.2 and
7.4). Log in to the FortiGate GUI or SSH as admin once successfully, once with a wrong password, and (if safe in the lab)
until locked out. Note the time of each action; wait a few minutes for the logs to arrive.

**C3. Raw VPN event rows** (6 calls: once per FortiOS version and IKE version; use a window of the minutes that contain the
events from C2, at most one hour).

```call
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 02:30:00", "filters": [{"field": "subtype", "op": "eq", "value": "vpn"}], "fields": ["*"], "limit": 100}
```

Expected shape: `status`, `logs` (rows), `count`, `total`, `fields_returned`, `has_more`. Save the raw rows to a file. For each
event of C2 record: `logid`, `action`, `status`, `level`, `tunneltype`, `vpntunnel`, `xauthuser` or `user`, `remip`, `reason`, `msg`,
`itime`, `itime_t`, `eventtime`, `srccountry` (#38), and which are absent. For a dial-up event with no user, record the empty
value (`N/A`?).

**C4. Do the exact counts equal the rows** (3 calls per FortiOS version).

```call
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 02:30:00", "filters": [{"field": "subtype", "op": "eq", "value": "vpn"}, {"field": "action", "op": "eq", "value": "tunnel-up"}], "count_only": true}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 02:30:00", "filters": [{"field": "subtype", "op": "eq", "value": "vpn"}, {"field": "action", "op": "eq", "value": "tunnel-down"}], "count_only": true}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 02:30:00", "filters": [{"field": "subtype", "op": "eq", "value": "vpn"}, {"field": "action", "op": "eq", "value": "ssl-login-fail"}], "count_only": true}
```

Expected: `total`, `total_is_known`, `count_source`. Compare each with the number of rows of that `action` in C3 (use a C3 window
with `has_more: false`). This is the check `vpn_health` runs itself (`tunnel-down rows read but appliance counts ...`).

**C5. Default projection** (1 call): the same query with `fields` omitted.

```call
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 02:30:00", "filters": [{"field": "subtype", "op": "eq", "value": "vpn"}], "limit": 5}
```

Record the fields the curated default returns (expected: no `vpntunnel`).

**C6. Time fields and zone** (no extra call): from one C3 row, compare `itime`, `itime_t` and `eventtime` with the FortiGate
clock at the time of the action, and record the FortiAnalyzer time zone (`get_system_status`, A0).

**C7. Admin logins and the #38 fields** (4 calls, once).

```call
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 02:30:00", "filters": [{"field": "subtype", "op": "eq", "value": "system"}, {"field": "action", "op": "eq", "value": "login"}], "fields": ["*"], "limit": 50}
fortianalyzer_query_logs {"adom": "<adom>", "logtype": "event", "time_range": "2026-12-10 02:00:00|2026-12-10 02:30:00", "filters": [{"field": "subtype", "op": "eq", "value": "system"}, {"field": "action", "op": "eq", "value": "login"}], "sample_by": ["status", "ui"], "top_n": 10, "limit": 200}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "srccountry"}
fortianalyzer_get_log_fields {"adom": "<adom>", "logtype": "event", "name_filter": "ui"}
```

Record: the `status` values of admin logins (`success`, `failed`, `locked_out`; which others), the format of `ui` (for example
`https(203.0.113.5)`; stand the address in) and whether `srcip` is also present, whether `srccountry` is listed and present on VPN
and admin events, and whether an unauthenticated IKE exchange (half-open scan) logs any user field.

**C8. Optional confirmation after the fields are known** (2 calls, at most 20 FortiAnalyzer requests each, `FAZ_SKILLS_ENABLED=true`).

```call
fortianalyzer_skill {"skill": "vpn_health", "params": {"adom": "<adom>", "last_hours": 1, "query_budget": 20}}
fortianalyzer_skill {"skill": "auth_anomalies", "params": {"adom": "<adom>", "last_hours": 1, "query_budget": 20}}
```

Expected: results with `overall`, per-check statuses and an `unverified` list. Record the `unverified` list as returned.

**Result table, group C** (#44; leave blank what was not run):

```text
FAZ version: ________  FortiOS / IKE: ________  Date: ________
| # | Question | Call | FortiOS / IKE | Raw value seen | Verdict |
| 1 | Tunnel up event: action, tunneltype, vpntunnel present? | C3 | | | confirmed / differs |
| 2 | Tunnel down event: action, duration fields? | C3 | | | |
| 3 | DPD failure: where does the word appear (action, reason, msg)? | C3 | | | |
| 4 | Phase 1 failure: action, status, reason, msg; phase named where? | C3 | | | |
| 5 | Phase 2 failure: same | C3 | | | |
| 6 | Rekey failure: same | C3 | | | |
| 7 | Dial-up user field (xauthuser or user) and its empty value (N/A?) | C3 | | | |
| 8 | Dial-up failure reasons (XAuth, EAP, certificate) | C3 | | | |
| 9 | Is an ADVPN shortcut marked by any field or by name only? | C1, C3 | | | |
| 10 | SSL-VPN: tunneltype values, login failure action, session start and end | C3 | | | |
| 11 | IKEv1 vs IKEv2 differences in rows 3 to 8 | C3 | | | |
| 12 | Counts in C4 equal rows in C3? | C4 | | | |
| 13 | Time field present and its zone | C6 | | | |
```

**Result table, group C, #38 rows** (all unverified today):

```text
| # | Question | Call | FortiOS / IKE | Raw value seen | Verdict |
| A1 | Which of user, xauthuser, remip, srcip does an IKEv1 XAuth, IKEv2 EAP and SSL-VPN event carry? | C3 | | | |
| A2 | tunneltype values for ssl-web, ssl-tunnel and IPsec; what an SSL event naming neither carries | C3 | | | |
| A3 | srccountry present on VPN events? listed by get_log_fields? | C1, C3, C7 | | | |
| A4 | Admin login: status values (success, failed, locked_out), ui format, srcip present? | C7 | | | |
| A5 | A half-open IKE exchange: logged with no user field? | C3 | | | |
| A6 | Failure wording in reason and msg for XAuth, EAP and IKE authentication | C3 | | | |
| A7 | IKEv1 vs IKEv2 field and wording differences | C3 | | | |
```

## 5. What to paste back

One block per issue, after redaction (1.4). Leave a row blank rather than guess.

````text
### #23 FortiView filters
FAZ version(s): ...
Matrix table(s) from group A (one per version) ...
Nonsense control per view: ...
Cross-check counts (cell, view total, log total): ...
Anything surprising (value quoting, a view that returned no data): ...

### #26 posture_health fields
FAZ version(s) and FortiOS of the devices: ...
Result table from group B ...
Raw key lists for B1 and B2, keys only, one example value each (identifiers stood in): ...
Shapes for B4, B6, B7 (keys and types, no real values): ...
B9 output, `overall` and each check status (optional): ...

### #44 and #38 VPN and auth fields
FAZ version(s), FortiOS and IKE versions: ...
Result tables from group C, including the #38 rows ...
One redacted example row per event type (up, down, DPD, phase 1, phase 2, rekey, dial-up success and failure, SSL login and failure, admin login success and failure), named fields only ...
C4 counts against rows: ...
Field list answers from C1 and C7: ...
C8 `unverified` lists (optional): ...
````

## 6. Checklist: what each answer changes

Tick each line when confirmed on a real appliance. Nothing changes until then: the code keeps answering `unknown` or refusing.

### #23 FortiView filters

- [ ] Every cell of the matrix is `narrows`, `ignored` or `reject`, on each version tested. Then: add each `narrows` pair to
  `VIEW_FILTER_FIELDS` in `src/fortianalyzer_mcp/query/groups.py`, a recorded-response test per pair, the `group_by` text in
  `src/fortianalyzer_mcp/tools/log_tools.py` and the `find-log-evidence` guide skill
  (`src/fortianalyzer_mcp/guide_skills.py`); the filter caveat in the `get_fortiview_data` docstring
  (`src/fortianalyzer_mcp/tools/fortiview_tools.py`) is reviewed. Then record the measurement in
  `2026-07-fortiview-surface.md` or a new dated file.
- [ ] Nonsense control errors on every view (otherwise no pair is trusted).

### #26 posture_health

- [ ] FortiGate licence or contract expiry exists in dvmdb: add the field to `DEVICE_FIELDS` (`src/fortianalyzer_mcp/skills/posture.py`),
  check logic and a fixture row, update `tests/test_skill_posture_health.py`; the warning window is `FAZ_POSTURE_LICENSE_WARN_DAYS`.
  Absent: keep `unknown`, record the reason in the plan.
- [ ] FortiGate HA role or member state exists, and `ha_mode` values: same place (`DEVICE_FIELDS`, `FG_FIELDS_NOTE`).
- [ ] `get_log_stats` shape and newest-log key, never-logged device, newest log per log type: `src/fortianalyzer_mcp/utils/log_coverage.py`
  and `posture.py`; thresholds are `FAZ_POSTURE_LOG_WARN_HOURS` and `FAZ_POSTURE_LOG_FAIL_HOURS`.
- [ ] FortiAnalyzer HA `mode` strings and `peer` fields: the reader in `posture.py` and the `MOCK_HA_STATUS` mock in `tests/conftest.py`.
- [ ] IOC licence keys (`licensed`, `expiry` as epoch seconds, `status`; the tool docstring says `valid`) and the `expiry` unit:
  `posture.py` and `MOCK_IOC_LICENSE_STATE` in `tests/conftest.py`; fix the example in `src/fortianalyzer_mcp/tools/ioc_tools.py` if it differs.
- [ ] Disk or quota usage exposed anywhere: a new tool and a new check, or `unknown` stays.

### #44 vpn_health

- [ ] `action` values `tunnel-up`, `tunnel-down`, the DPD wording, and `ssl-login-fail`: `UP_ACTIONS`, `DOWN_ACTIONS`, `SSL_FAIL_ACTIONS`
  in `src/fortianalyzer_mcp/skills/vpn_health.py`.
- [ ] `status` failure spellings: `FAIL_STATUS` (same file). Only `failure` is measured today.
- [ ] Field names `vpntunnel`, `tunneltype`, `xauthuser`, `user`, `remip`, `reason`, `msg`, the empty user value (`NO_USER`): `VPN_FIELDS`
  and `NO_USER`; phase 1, phase 2, DPD and rekey wording in the matching code.
- [ ] Time fields and zone (`itime_t`, `itime`, `eventtime`): `row_epoch` in the same file.
- [ ] A field that marks ADVPN shortcut, dial-up or IKE version: replaces `FAZ_VPN_ADVPN_TUNNEL_PATTERNS` and `FAZ_VPN_DIALUP_TUNNEL_PATTERNS`.
- [ ] Count equals rows (C4): the totals check; thresholds `FAZ_VPN_FLAP_TRANSITIONS`, `FAZ_VPN_FAILURE_COUNT`, `FAZ_VPN_MAX_EVENT_ROWS` stay as they are.
- [ ] Then: the fixture rows `vpn_rows()` in `tests/estate.py` are replaced by measured rows, confirmed entries leave the result's
  `unverified` list and the module docstring, and issue #44 closes only with rows 1 to 13 recorded on 7.2, 7.4 and 7.6.

### #38 auth_anomalies

- [ ] Source and user fields per event type (`user`, `xauthuser`, `remip`, `srcip`) and the SSL `tunneltype` values:
  `src/fortianalyzer_mcp/skills/auth_anomalies.py` (it reuses the `vpn_health` classification).
- [ ] `srccountry` exists on VPN events: `OPTIONAL_FIELDS`; absent keeps `new_country` `unknown`. Thresholds
  `FAZ_AUTH_BASELINE_MIN_LOGINS`, `FAZ_AUTH_BASELINE_HOURS`.
- [ ] Admin login `status` values and the `ui` format: `ADMIN_FAIL`, `ADMIN_OK`, `ADMIN_FIELDS` (same file); management ranges
  `FAZ_AUTH_MGMT_RANGES`.
- [ ] Half-open IKE logs no user: the `half_open_ike` check; threshold `FAZ_AUTH_HALF_OPEN_MIN`.
- [ ] Then: measured rows replace `auth_rows()` in `tests/estate.py`; issue #38's remaining acceptance depends on this probe.


## 5. Group D configuration change events (#39)

Follow the [read-only field checks](2026-12-config-change-events-PLAN.md) on previously
recorded changes. Report build, subtype, IDs, field availability and clock basis.
Keep identities, configuration values and UI addresses out of the report.
