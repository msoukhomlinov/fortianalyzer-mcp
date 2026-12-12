# FortiAnalyzer MCP Server

[![CI](https://github.com/rstierli/fortianalyzer-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/rstierli/fortianalyzer-mcp/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/release/rstierli/fortianalyzer-mcp?label=version&color=green)](CHANGELOG.md)
[![FortiAnalyzer](https://img.shields.io/badge/FortiAnalyzer-7.0%20%7C%207.2%20%7C%207.4%20%7C%207.6%20%7C%208.0-red)](README.md)

A Model Context Protocol (MCP) server for FortiAnalyzer JSON-RPC API. This server enables AI assistants like Claude to interact with FortiAnalyzer for log analysis, reporting, security monitoring, and SOC operations.

> **Note**: This is an independent open-source project and is not affiliated with, endorsed by, or supported by Fortinet, Inc. FortiAnalyzer is a trademark of Fortinet, Inc.

> **Disclaimer:** This is an independent community project, not affiliated with or supported by Fortinet. Use at your own risk. Always validate changes in a non-production environment before applying to production systems.

## Overview

This MCP server provides a comprehensive interface to FortiAnalyzer's capabilities, allowing AI assistants to:

- Query and analyze security logs (traffic, threat, event logs)
- Generate and download reports
- Monitor real-time analytics via FortiView
- Manage security alerts and incidents
- Perform IOC (Indicators of Compromise) analysis
- Manage devices and ADOMs
- Run higher-level SOC workflows via the skills layer (beta): incident correlation, triage, indicator/threat-intel enrichment, asset & identity lookups, risk scoring, full incident investigation, before/after comparison, posture, abuse-source, VPN and auth-anomaly checks, and multi-ADOM fan-out
- Optionally pseudonymize IOC/PII data before it reaches the model, reversibly (beta)

## Features

| Category | Capabilities |
|----------|-------------|
| **Log Analysis** | Query traffic, security, and event logs with filters; get log statistics |
| **PCAP Downloads** | Search IPS logs, download PCAP files by session ID or bulk download matching criteria |
| **Reports** | List layouts, run reports, monitor progress, download in PDF/HTML/CSV/XML |
| **FortiView Analytics** | Top sources, destinations, applications, threats, websites, cloud apps |
| **Alerts & Events** | Get alerts, acknowledge, add comments, view alert logs and statistics |
| **Incident Management** | Create, update, track incidents; get incident statistics |
| **IOC Analysis** | Run IOC rescans, check license status, view rescan history |
| **Device Management** | List/add/delete devices, manage device groups and VDOMs |
| **System** | System status, HA status, ADOM management, task monitoring |
| **Skills Layer** *(beta)* | `fortianalyzer_skill` dispatcher (`full`) or `fortianalyzer_skill_<id>` catalogue operations (`dispatch`, `dynamic`): 22 opinionated multi-tool orchestrations across data-access, enrichment, and analysis tiers (incident correlation, triage, threat-intel, asset/identity lookups, risk scoring, full investigation, deep root-cause investigation, proactive hunting, before/after comparison, posture, abuse candidates, VPN health, auth anomalies) with validated, versioned output schemas — off by default |
| **Data Masking** *(beta)* | Reversible FPE masking of IOC/PII fields (IPs, MACs, hostnames, usernames, domains, emails) in tool outputs, with automatic unmasking of tokens in tool arguments — off by default |

## Requirements

- **Python**: 3.12 or higher
- **FortiAnalyzer**: 7.x with JSON-RPC API access enabled (skills layer requires 7.6.7+)
- **Authentication**: API token (recommended) or username/password
- **Network**: HTTPS access to FortiAnalyzer management interface

## Installation

### Using uv (Recommended)

```bash
# Clone the repository
git clone https://github.com/rstierli/fortianalyzer-mcp.git
cd fortianalyzer-mcp

# Create and activate virtual environment
uv venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
uv sync
```

### Using pip

```bash
# Clone the repository
git clone https://github.com/rstierli/fortianalyzer-mcp.git
cd fortianalyzer-mcp

# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install package
pip install -e .
```

### Using Docker

Pre-built images are available on GitHub Container Registry:

```bash
docker pull ghcr.io/rstierli/fortianalyzer-mcp:latest
```

Quick start with Docker Compose:

```yaml
# docker-compose.yml
services:
  fortianalyzer-mcp:
    image: ghcr.io/rstierli/fortianalyzer-mcp:latest
    container_name: fortianalyzer-mcp
    restart: unless-stopped
    ports:
      - "8001:8001"
    env_file:
      - .env
    environment:
      - MCP_SERVER_MODE=http
      - MCP_SERVER_HOST=0.0.0.0
      - MCP_SERVER_PORT=8001
      - FORTIANALYZER_HOST=your-faz-hostname
      - FORTIANALYZER_VERIFY_SSL=true
      - DEFAULT_ADOM=root
      - FAZ_TOOL_MODE=dispatch
      - LOG_LEVEL=INFO
```

> **Security:** Keep `FORTIANALYZER_VERIFY_SSL=true`. For a self-signed FAZ,
> import the FAZ CA certificate into the container trust store rather than
> disabling verification (disabling it exposes the FAZ API token to MITM).
> The HTTP transport refuses to start without `MCP_AUTH_TOKEN` unless you set
> `MCP_ALLOW_NO_AUTH=true`, which leaves every tool unauthenticated. Set a strong
> token (below) and, where possible, publish the port only on an internal
> interface (e.g. `127.0.0.1:8001:8001`).

Create a `.env` file for secrets (not tracked in git):

```bash
# .env
FORTIANALYZER_API_TOKEN=your-api-token
# Required for HTTP mode: without it the server refuses to start (unless
# MCP_ALLOW_NO_AUTH=true). Generate with: openssl rand -hex 32
MCP_AUTH_TOKEN=your-secret-bearer-token
```

```bash
chmod 600 .env
docker compose up -d
```

Verify the server is running:

```bash
curl http://localhost:8001/health
# {"status": "healthy", "service": "fortianalyzer-mcp", "fortianalyzer_connected": true}
```

## Configuration

### Environment Variables

Create a `.env` file from the example:

```bash
cp .env.example .env
```

The `.env` is located relative to the package source, so it is read when the
server runs from a source checkout or an editable install (`pip install -e .`,
the install documented above). A regular `pip install .` or a wheel does not
read it; pass the settings as environment variables instead. The Docker image is
unaffected: its Dockerfile installs the package editable, and the Compose example
above passes the file through `env_file:` as environment variables anyway. When
no `.env` was read and the settings fail to load, the startup error names the
path that was checked.

Edit `.env` with your FortiAnalyzer settings:

```bash
# FortiAnalyzer Connection (Required)
FORTIANALYZER_HOST=192.168.1.100

# Authentication Option 1: API Token (Recommended for FAZ 7.2.2+)
FORTIANALYZER_API_TOKEN=your-api-token-here

# Authentication Option 2: Username/Password
# FORTIANALYZER_USERNAME=admin
# FORTIANALYZER_PASSWORD=your-password

# SSL Verification (keep true; import the FAZ CA for self-signed certs
# instead of disabling — see the security note above)
FORTIANALYZER_VERIFY_SSL=true

# Request Settings
FORTIANALYZER_TIMEOUT=30
FORTIANALYZER_MAX_RETRIES=3

# Default ADOM (optional, defaults to "root")
DEFAULT_ADOM=root

# PEM CA bundle for verifying the FortiAnalyzer certificate (optional; only used when
# FORTIANALYZER_VERIFY_SSL=true; a path that does not exist stops the server at start)
# FORTIANALYZER_CA_BUNDLE=/path/to/ca.pem

# Transport (MCP_SERVER_MODE: http, stdio or auto, default auto; the code default for the
# bind address is 0.0.0.0, so pair a non-loopback bind with MCP_AUTH_TOKEN)
# MCP_SERVER_MODE=auto
# MCP_SERVER_HOST=127.0.0.1
# MCP_SERVER_PORT=8001
# Tool mode: dispatch (default, 5 tools), dynamic (4 tools) or full (75 tools)
# FAZ_TOOL_MODE=dispatch

# Logging
LOG_LEVEL=INFO  # DEBUG for troubleshooting

# HTTP Authentication (required for HTTP mode; startup is refused without it)
# MCP_AUTH_TOKEN=your-secret-token
# HTTP without a token is refused at start unless you opt out (default false; trusted isolated bind only)
# MCP_ALLOW_NO_AUTH=false

# Allowed Host headers for HTTP/Docker deployments (optional)
# Set to the value clients use in their connection URL — NOT the client's IP.
# The MCP SDK rejects non-localhost Host headers by default for DNS rebinding protection.
# Examples: ["mcp.example.com"], ["10.1.5.62:8001"], or wildcard ["10.1.5.62:*"]
# MCP_ALLOWED_HOSTS=["mcp.example.com"]
# Allowed Origin headers for a browser-based client (optional, works on its own)
# MCP_ALLOWED_ORIGINS=["https://app.example.com"]

# Skills layer (beta, optional; works in every FAZ_TOOL_MODE, see "Skills Layer" below)
# FAZ_SKILLS_ENABLED=true

# Reversible data masking (beta, optional — see "Data Masking" below)
# MASKING_ENABLED=true
# FAZ_MASKING_KEY=<32/48/64 hex chars, e.g. from: openssl rand -hex 16>
# FAZ_MASK_DEVICE_IDENTITY=false
# FAZ_MASKING_ACCEPT_V1_TOKENS=false

# posture_health thresholds (empty FAZ_POSTURE_MIN_FOS turns the firmware check off)
# FAZ_POSTURE_MIN_FOS=7.4.4
# FAZ_POSTURE_LOG_WARN_HOURS=6
# FAZ_POSTURE_LOG_FAIL_HOURS=24
# FAZ_POSTURE_MAX_VERSION_SPREAD=2
# FAZ_POSTURE_LICENSE_WARN_DAYS=30

# posture_security (empty FAZ_POSTURE_MGMT_PORTS or FAZ_POSTURE_WATCH_COUNTRIES: that check is skipped)
# FAZ_POSTURE_MGMT_PORTS=22,23,3389,445,5900,8443,541,10443
# FAZ_POSTURE_WATCH_COUNTRIES=Russian Federation,China
# FAZ_POSTURE_THREAT_FAIL_COUNT=0
# FAZ_POSTURE_TREND_WARN_PCT=50
# FAZ_POSTURE_TREND_FAIL_PCT=200
# FAZ_POSTURE_SECURITY_WINDOW_HOURS=24

# Offline IP enrichment. Install operator-provided snapshots in FAZ_ENRICH_DATA_DIR first.
# FAZ_ENRICH_DBIP=false
# FAZ_ENRICH_DROP=false
# FAZ_ENRICH_FEODO=false
# FAZ_ENRICH_TOR=false
# FAZ_ENRICH_MAXMIND=false
# FAZ_ENRICH_IPINFO=false

# abuse_candidates (ranges are comma-separated addresses or CIDRs, at most 500 each; "@/path" reads a file)
# FAZ_ABUSE_WINDOW_HOURS=168
# FAZ_ABUSE_MIN_DENIED=50
# FAZ_ABUSE_PERSISTENCE_SUBWINDOWS=7
# FAZ_ABUSE_BAND_HIGH=60
# FAZ_ABUSE_BAND_MEDIUM=35
# FAZ_OWN_RANGES=
# FAZ_ABUSE_OWN_RANGES=
# FAZ_ABUSE_CUSTOMER_RANGES=
# FAZ_ABUSE_PARTNER_RANGES=
# FAZ_ABUSE_ALLOWLIST=
# FAZ_ABUSE_CDN_RANGES=
# FAZ_EXPORT_UNMASKED permits plaintext abuse exports and explicitly requested handoff Markdown
# FAZ_EXPORT_UNMASKED=false
# FAZ_EXPORT_NAME_PREFIX=faz-abuse

# vpn_health (patterns are comma-separated globs, at most 50)
# FAZ_VPN_WINDOW_HOURS=24
# FAZ_VPN_FLAP_TRANSITIONS=6
# FAZ_VPN_LONG_DOWN_MINUTES=15
# FAZ_VPN_FAILURE_COUNT=3
# FAZ_VPN_DIALUP_FAIL_RATE_PCT=50
# FAZ_VPN_DIALUP_MIN_ATTEMPTS=10
# FAZ_VPN_MAX_EVENT_ROWS=5000
# FAZ_VPN_COMPARE_MIN_COUNT=30
# FAZ_VPN_ADVPN_TUNNEL_PATTERNS=
# FAZ_VPN_DIALUP_TUNNEL_PATTERNS=
# auth_anomalies (management ranges comma-separated addresses or CIDRs, at most 100; empty skips the admin check)
# FAZ_AUTH_WINDOW_HOURS=24
# FAZ_AUTH_BASELINE_HOURS=720
# FAZ_AUTH_MIN_FAILURES=10
# FAZ_AUTH_SPRAY_MIN_USERS=5
# FAZ_AUTH_HALF_OPEN_MIN=20
# FAZ_AUTH_SUCCESS_WINDOW_MINUTES=60
# FAZ_AUTH_BASELINE_MIN_LOGINS=3
# FAZ_AUTH_MAX_EVENT_ROWS=5000
# FAZ_AUTH_MGMT_RANGES=

# Hard cap on one tool result, bytes, after masking (default 524288; 0 = no cap)
# FAZ_MAX_RESULT_BYTES=524288
# LogView limits apply to tools and skills. Omitted device and All_* use the
# group limit. One extra day accommodates clock changes on 30/90-day presets.
# FAZ_MAX_ALL_DEVICES_SEARCH_HOURS=744
# FAZ_MAX_LOG_SEARCH_HOURS=2184
# FAZ_MAX_ACTIVE_LOG_SEARCHES=4

# Audit log, off by default (see "Audit log"): stderr, stdout (HTTP only) or a file path
# FAZ_AUDIT_LOG=
# FAZ_AUDIT_LOG_MAX_BYTES=10485760
# FAZ_AUDIT_LOG_BACKUPS=5
# FAZ_AUDIT_IDENTITY_HEADER=
# FAZ_AUDIT_TRUST_IDENTITY_HEADER=false
# FAZ_AUDIT_REQUIRED_FOR_WRITES=false

# Write policy (see "Write policy" below): destructive tools are denied by default
# FAZ_READ_ONLY=false
# FAZ_WRITE_POLICY=destructive:allow

# ADOM scope (see "ADOM scope" below): unset or * means no restriction
# FAZ_ALLOWED_ADOMS=root,customer_a
# FAZ_DENIED_ADOMS=customer_b

# IP enrichment. Offline only unless an online adapter is separately enabled.
# FAZ_ENRICH_ENABLED=true
# FAZ_ENRICH_DATA_DIR=
# FAZ_ENRICH_TIMEOUT=10
# FAZ_ENRICH_PER_MINUTE=10
# FAZ_ENRICH_DAILY_QUOTA=100

# Multi-ADOM fan-out (see "Multi-ADOM fan-out" below)
# FAZ_ALLOW_ALL_ADOMS=false
# FAZ_FANOUT_MAX_ADOMS=25
# FAZ_FANOUT_ADOM_CONCURRENCY=2
# FAZ_FANOUT_ADOM_TIMEOUT=300
# FAZ_FANOUT_QUERY_BUDGET=150

# File output and logging (optional)
# FAZ_ALLOWED_OUTPUT_DIRS=~/Downloads
# LOG_FILE=logs/fortianalyzer-mcp.log
# LOG_FORMAT=%(asctime)s - %(name)s - %(levelname)s - %(message)s

# Integration tests only (tests/integration, need a live FortiAnalyzer)
# TEST_ADOM=root
# TEST_DEVICE=
# TEST_SKIP_WRITE_TESTS=false
```

### Generating an API Token

1. Log into FortiAnalyzer web interface
2. Go to **System Settings** > **Admin** > **Administrators**
3. Edit your admin user or create a new one
4. Under **JSON API Access**, click **Regenerate** or **New API Key**
5. Copy the generated token

## Running the Server

### Standalone Mode

```bash
# Using the installed command
fortianalyzer-mcp

# Or using Python module
python -m fortianalyzer_mcp
```

### Claude Desktop Integration

Add to your Claude Desktop configuration file:

**macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
**Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "fortianalyzer": {
      "command": "/path/to/fortianalyzer-mcp/.venv/bin/fortianalyzer-mcp",
      "env": {
        "FORTIANALYZER_HOST": "your-faz-hostname",
        "FORTIANALYZER_API_TOKEN": "your-api-token",
        "FORTIANALYZER_VERIFY_SSL": "true",
        "DEFAULT_ADOM": "root",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

**Note**: Use the full path to the `fortianalyzer-mcp` executable in your virtual environment. The `DEFAULT_ADOM` setting is optional and defaults to "root" if not specified.

### Claude Code Integration

Add to `~/.claude/mcp_servers.json`:

```json
{
  "mcpServers": {
    "fortianalyzer": {
      "command": "/path/to/fortianalyzer-mcp/.venv/bin/fortianalyzer-mcp",
      "env": {
        "FORTIANALYZER_HOST": "your-faz-hostname",
        "FORTIANALYZER_API_TOKEN": "your-api-token",
        "FORTIANALYZER_VERIFY_SSL": "true",
        "DEFAULT_ADOM": "root",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
```

### Docker Mode

```bash
# Start the server
docker compose up -d

# View logs
docker compose logs -f

# Stop the server
docker compose down
```

### HTTP Mode (Remote Access)

When running in HTTP mode (Docker or standalone with `MCP_SERVER_MODE=http`), MCP clients connect via the Streamable HTTP transport:

**Claude Code** (`~/.claude/mcp_servers.json`):

```json
{
  "mcpServers": {
    "fortianalyzer": {
      "type": "streamable-http",
      "url": "https://your-mcp-host.example.com/mcp",
      "headers": {
        "Authorization": "Bearer your-mcp-auth-token"
      }
    }
  }
}
```

**Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "fortianalyzer": {
      "type": "streamable-http",
      "url": "https://your-mcp-host.example.com/mcp",
      "headers": {
        "Authorization": "Bearer your-mcp-auth-token"
      }
    }
  }
}
```

### Production Deployment (Reverse Proxy)

For production deployments behind a TLS-terminating reverse proxy:

```
MCP Client → HTTPS → Reverse Proxy (Traefik/nginx) → HTTP → MCP Container → FortiAnalyzer
```

**Key considerations:**

1. **MCP_ALLOWED_HOSTS** — The MCP SDK validates the Host header to prevent DNS rebinding attacks. By default only `localhost` and `127.0.0.1` are accepted, whatever address the server is bound to. Set this to the value clients put in their connection URL (NOT the client's IP). Loopback stays accepted beside it. A browser-based client also sends an `Origin` header: list its origin in `MCP_ALLOWED_ORIGINS` (same format, with or without `MCP_ALLOWED_HOSTS`), otherwise it gets 403:

   ```bash
   # Reverse-proxy hostname (Traefik/nginx):
   MCP_ALLOWED_HOSTS=["mcp.example.com"]
   # Direct Docker exposure on IP+port:
   MCP_ALLOWED_HOSTS=["10.1.5.62:8001"]
   # Port wildcard (any port on the host):
   MCP_ALLOWED_HOSTS=["10.1.5.62:*"]
   # Origin of a browser-based client:
   MCP_ALLOWED_ORIGINS=["https://app.example.com"]
   ```

2. **MCP_AUTH_TOKEN** — Always set a Bearer token for HTTP deployments. If it is unset the HTTP transport refuses to start. Only with the explicit opt-out `MCP_ALLOW_NO_AUTH=true` does it run unauthenticated (logged at CRITICAL), exposing every tool (log search, device add/delete, PCAP download) to anyone who can reach the port.

   ```bash
   MCP_AUTH_TOKEN=$(openssl rand -hex 32)
   ```

3. **Secrets management** — Keep API tokens and auth tokens in an `env_file` (`.env`), not inline in `docker-compose.yml`.

**Example with Traefik:**

```yaml
services:
  fortianalyzer-mcp:
    image: ghcr.io/rstierli/fortianalyzer-mcp:latest
    container_name: fortianalyzer-mcp
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    env_file:
      - .env
    environment:
      - MCP_SERVER_MODE=http
      - MCP_SERVER_HOST=0.0.0.0
      - MCP_SERVER_PORT=8001
      - FORTIANALYZER_HOST=your-faz-hostname
      - FORTIANALYZER_VERIFY_SSL=true
      - MCP_ALLOWED_HOSTS=["mcp.example.com"]
      - DEFAULT_ADOM=root
      - FAZ_TOOL_MODE=dispatch
      - LOG_LEVEL=INFO
    networks:
      - frontend
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.faz-mcp-secure.entrypoints=https"
      - "traefik.http.routers.faz-mcp-secure.rule=Host(`mcp.example.com`)"
      - "traefik.http.routers.faz-mcp-secure.tls=true"
      - "traefik.http.services.faz-mcp.loadbalancer.server.port=8001"
    logging:
      driver: "json-file"
      options:
        max-size: "10m"
        max-file: "3"

networks:
  frontend:
    external: true
```

## Available Tools

**74 tools across 12 categories**, plus `fortianalyzer_guide`: 75 tools in `full` mode (76 with the optional
`fortianalyzer_skill` dispatcher, see "Skills Layer" below). The 2.12.0 release consolidated thirteen tools into
three; see CHANGELOG.md for the migration table.

### System Tools (11 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_get_system_status` | Get FortiAnalyzer system status and version info |
| `fortianalyzer_get_ha_status` | Get High Availability cluster status |
| `fortianalyzer_list_adoms` | List all Administrative Domains |
| `fortianalyzer_get_adom` | Get specific ADOM details |
| `fortianalyzer_list_devices` | List devices in an ADOM |
| `fortianalyzer_get_device` | Get specific device information |
| `fortianalyzer_list_tasks` | List background tasks |
| `fortianalyzer_get_task` | Get task details by ID |
| `fortianalyzer_wait_for_task` | Wait for a task to complete |
| `fortianalyzer_get_api_ratelimit` | Get API rate limiting configuration (FAZ 7.6.5+) |
| `fortianalyzer_update_api_ratelimit` | Update API rate limits (FAZ 7.6.5+) |

### Device Management Tools (8 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_list_device_groups` | List device groups in an ADOM |
| `fortianalyzer_list_device_vdoms` | List VDOMs for a device |
| `fortianalyzer_add_device` | Add a new device to FortiAnalyzer |
| `fortianalyzer_delete_device` | Remove a device from FortiAnalyzer |
| `fortianalyzer_add_devices_bulk` | Add multiple devices at once |
| `fortianalyzer_delete_devices_bulk` | Remove multiple devices at once |
| `fortianalyzer_get_device_info` | Get detailed device information |
| `fortianalyzer_search_devices` | Search devices with filters |

### Log Tools (9 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_query_logs` | Query logs, or aggregate them: rows plus a reusable pagination handle, or `group_by` / `sample_by` / `count_only` (see below) |
| `fortianalyzer_get_log_search_progress` | Check log search progress |
| `fortianalyzer_fetch_more_logs` | Fetch another page for a `fortianalyzer_query_logs` handle (re-runs the query at a new offset) |
| `fortianalyzer_cancel_log_search` | Release a pagination handle |
| `fortianalyzer_get_log_stats` | Get log statistics |
| `fortianalyzer_get_log_fields` | Get available log fields for a log type |
| `fortianalyzer_get_logfiles_state` | Get log file state information |
| `fortianalyzer_search_log_file` | Search one device's raw log file, for when `fortianalyzer_query_logs` finds nothing while the device is logging (FortiManager with the FortiAnalyzer feature) |
| `fortianalyzer_get_pcap_file` | Download PCAP file for an IPS event |

> **Aggregating instead of paging rows.** `fortianalyzer_query_logs` takes three mutually
> exclusive aggregation parameters, and the names carry the guarantee:
>
> - `group_by="srcip"` — **exact**, because the appliance counted it. Only
>   dimensions FortiAnalyzer aggregates natively are accepted, and each is tied
>   to the logtype whose logs its native surface reads: `traffic` → `srcip`,
>   `dstip`, `policyid`, `dstcountry`; `webfilter` → `catdesc` (alias
>   `web_category`); `attack` → `attack`, `threat`. Any other pairing is an
>   error naming `sample_by`; there is no silent fallback, because a top-N over
>   a sample reads as fact. It takes `filters` only when every condition is on
>   the field its view was measured to accept: the grouped field for `srcip`,
>   `dstip`, `policyid` and `dstcountry`, `threat` for `attack` and `threat`,
>   none for `catdesc`. Anything else, a raw `filter` string included, is
>   refused with `unsupported_view_filter` (a view that ignored the filter
>   would return an unfiltered top-N labelled exact). Returns `groups`,
>   `group_source`, `is_exact: true`,
>   plus `group_limit`/`groups_truncated` — `limit` caps the number of groups
>   here, and a cut ranking says so.
> - `sample_by=["port", "service"]` — **bounded**, a single row scan labelled
>   as one. Returns `breakdowns` per dimension plus `is_exact` /
>   `analysis_mode` / `total_hits_is_known`; read those before quoting a
>   number. Derived dimensions work here (`port` is proto/dstport,
>   `icmp_type_code` decodes the pair FAZ hides in `service`).
> - `count_only=True` — just `total` and `count_source`.
>
> The three former `search_traffic_logs` / `search_security_logs` /
> `search_event_logs` helpers are gone: pass `logtype` plus structured
> `filters` to `fortianalyzer_query_logs` instead.

> **Paginating log results:** call `fortianalyzer_query_logs(..., limit=N)`, then page with
> `fortianalyzer_fetch_more_logs(tid=<handle>, offset=next_offset, limit=...)`. The returned
> `tid` is a reusable pagination handle — FortiAnalyzer logsearch task ids are
> single-use, so `fortianalyzer_fetch_more_logs` re-runs the same query at the new offset
> (results are stably ordered for a fixed time window). Both tools return
> `total` / `total_is_known`, `has_more`, `next_offset` (the offset for the next
> page, or `null` when exhausted), `offset`/`limit`, and a `warnings` list (set
> when the limit was clamped, the total is unknown, the timezone is undetected,
> or the result set is large enough that aggregating with `group_by`/`sample_by`
> is a better fit). A 0-result search is a clean `status:"success"` with `count:0` and
> `has_more:false`. Call `fortianalyzer_cancel_log_search(tid=<handle>)` when finished; an
> expired/unknown handle returns `error:"tid_invalid_or_expired"`.
>
> **Totals across pages (`total` vs `page_total`):** because `fortianalyzer_fetch_more_logs`
> re-runs the search for each page, FortiAnalyzer may report a different
> `total-count` from one page to the next even for the same fixed window (rows
> indexed after page 0). To keep the headline figure stable, `total` is the
> handle's **first-page baseline** and stays fixed for every page; `page_total`
> is the raw count observed on the current page. `total_count_stability` is
> `single_observation` (page 0), `stable` (page matches the baseline), `drifted`
> (it differs), or `unknown`; `total_drift_detected` and `total_delta`
> (`page_total - initial_total`) quantify it. `has_more_basis` reports which
> figure drove `has_more` (`stable_total`, `best_effort_max_observed_total`,
> `best_effort_page_total`, or `full_page_heuristic`); it answers a different
> question than `total_count_stability` and the two may legitimately differ. A
> handle is bound to the ADOM `fortianalyzer_query_logs` ran under — paging it with a different
> `adom` returns `error:"adom_mismatch"`. When a broad/high-volume window reports
> `drifted`, treat the total as **non-exact**: the window is **not
> snapshot-consistent**, so row offsets may shift and individual rows can be
> duplicated or skipped across pages. For exact investigations prefer narrow
> filters and fixed absolute windows away from "now", and rerun controls rather
> than deep offset paging through a drifting high-volume window.
>
> **Time & timezone:** `time_range` accepts presets (`1-hour` … `24-hour`,
> `7-day`, `30-day`, `90-day`) or a custom
> `"YYYY-MM-DD HH:MM:SS|YYYY-MM-DD HH:MM:SS"` window. Timestamps are interpreted
> in the FAZ system timezone reported as `timezone`. For a 7-day or 30-day
> investigation, set `time_range="7-day"` / `"30-day"` on `fortianalyzer_query_logs` or
> `fortianalyzer_analyze_policy_traffic` and add the filters you need
> (`action==accept`/`deny`, `policyid==N`, `srcip`/`dstip`/`dstport`, …).
>
> **Errors:** every tool error returns one envelope —
> `{status:"error", error:<code>, message, operation, retry_count}` plus
> `adom`/`logtype`/`tid` where relevant.
>
> **Filters:** prefer the structured `filters` list — its field names are
> validated and its operator spelling is handled for you. The raw `filter=`
> argument on `fortianalyzer_query_logs` is a caller-controlled expert escape hatch and is
> **not** parsed for injection safety — pass trusted input only.

### Report Tools (9 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_list_report_templates` | List available report templates |
| `fortianalyzer_list_report_layouts` | List available report layouts |
| `fortianalyzer_run_report` | Start a report generation |
| `fortianalyzer_fetch_report` | Check report generation status |
| `fortianalyzer_get_report_data` | Download completed report data |
| `fortianalyzer_get_running_reports` | List currently running reports |
| `fortianalyzer_get_report_history` | Get report generation history |
| `fortianalyzer_run_and_wait_report` | Run report and wait for completion |
| `fortianalyzer_save_report` | Download and save report to disk |

> **Running a report:** `fortianalyzer_run_report` and `fortianalyzer_run_and_wait_report` run a *layout*
> (`fortianalyzer_list_report_layouts`), not a template. Templates are the base a layout is
> created from, and they can't be run. The `time_range` and `device` you pass
> apply to that run only: they travel in the run request, so a layout with a
> schedule keeps its schedule unchanged, and a layout without one runs without
> creating one. Without `device`, a layout with a schedule runs on the
> schedule's devices, one without on all devices. `device` is a device name.
> A month period (`last-N-months`) is refused: use `last-N-days`,
> `last-N-weeks` or a custom `"start|end"` range.

### FortiView Analytics Tools (3 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_run_fortiview` | Start a FortiView analytics query |
| `fortianalyzer_fetch_fortiview` | Fetch FortiView query results |
| `fortianalyzer_get_fortiview_data` | Run FortiView and get results (auto-wait) |

The seven `get_top_*` / `get_policy_hits` wrappers are gone; they differed from
`fortianalyzer_get_fortiview_data` only in a hard-coded `view_name`. Pass the view yourself:
`top-sources`, `top-destinations`, `top-applications`, `top-websites`,
`top-threats`, `top-cloud-applications`, `top-countries`, `site-to-site-ipsec`,
`policy-hits`, `policy-line`. Note their defaults differed — `get_top_threats`
and `get_policy_hits` defaulted to `24-hour`, `fortianalyzer_get_fortiview_data` defaults to
`1-hour` — so pass `time_range` explicitly when migrating a call. An
**unfiltered** view is exact; a **filtered** one is not verified (FortiAnalyzer
does not reject filter fields it does not know, so an ignored filter would
return an unfiltered top-N that looks exact). Use `fortianalyzer_query_logs(sample_by=[...],
filters=[...])` when the answer must be filtered.

### Event/Alert Tools (9 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_get_alerts` | Get security alerts |
| `fortianalyzer_get_alert_count` | Get alert count |
| `fortianalyzer_acknowledge_alerts` | Mark alerts as acknowledged |
| `fortianalyzer_unacknowledge_alerts` | Remove acknowledgment from alerts |
| `fortianalyzer_get_alert_logs` | Get logs associated with alerts |
| `fortianalyzer_get_alert_details` | Get detailed alert information |
| `fortianalyzer_add_alert_comment` | Add comment to an alert |
| `fortianalyzer_get_alert_incident_stats` | Get alert and incident statistics |
| `fortianalyzer_get_alert_handlers` | List configured alert handlers (detection rules) |

### Incident Management Tools (6 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_get_incidents` | List incidents |
| `fortianalyzer_get_incident` | Get specific incident details |
| `fortianalyzer_get_incident_count` | Get incident count |
| `fortianalyzer_create_incident` | Create a new incident |
| `fortianalyzer_update_incident` | Update incident status/details |
| `fortianalyzer_get_incident_stats` | Get incident statistics |

### IOC Tools (6 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_get_ioc_license_state` | Check IOC license status |
| `fortianalyzer_acknowledge_ioc_events` | Acknowledge IOC events |
| `fortianalyzer_run_ioc_rescan` | Start an IOC rescan |
| `fortianalyzer_get_ioc_rescan_status` | Check rescan progress |
| `fortianalyzer_get_ioc_rescan_history` | Get rescan history |
| `fortianalyzer_run_and_wait_ioc_rescan` | Run rescan and wait for completion |

### Traffic Analysis Tools (1 tool)

| Tool | Description |
|------|-------------|
| `fortianalyzer_analyze_policy_traffic` | Per-policy bounded traffic breakdown; `sample_by` picks the dimensions (default `["port", "service", "app"]`), `top_n=0` returns every bucket |

It replaces `get_policy_traffic_profile` (the default `sample_by`),
`get_policy_port_analysis` (`sample_by=["port"], top_n=0`) and
`get_policy_protocol_summary` (`sample_by=["proto"]`, which reports numeric
protocol values — `"6"`, `"17"` — where the old tool reported `TCP`/`UDP`).

The traffic analysis tool keeps large windows practical by scanning a fixed, bounded
number of log slices per request. A result is marked `is_exact=true` only when
every queried slice returns below the per-slice log limit. If any slice reaches
the limit, the tool returns observed results with `analysis_mode=bounded_sample`,
truncation metadata, and a recommendation to narrow the time window for exact proof.
`total_hits` is the sum of the per-slice `total-count`s the breakdown searches
already fetch for the same policy/action/device/time filter, so it is at least
`observed_hits` by construction. On heavy policies it is a floor near
`observed_hits`, not the true total; port, protocol, service, and application
breakdowns describe only the fetched rows. Use `observed_hits`,
`total_hits_is_known`, and `total_hit_source` to tell observed row counts from
the summed per-slice total.

### PCAP Tools (5 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_search_ips_logs` | Search IPS/attack logs with filters (severity, attack, CVE, IPs) |
| `fortianalyzer_get_pcap_by_session` | Download PCAP file for a specific session ID |
| `fortianalyzer_download_pcap_by_url` | Download PCAP using pcapurl from search results |
| `fortianalyzer_search_and_download_pcaps` | Search and automatically download all matching PCAPs |
| `fortianalyzer_list_available_pcaps` | List IPS events that have PCAP files available |

### SOAR Tools (2 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_get_indicator_enrichment` | Stored threat-intel reputation for an indicator (needs SOAR licensed) |
| `fortianalyzer_get_linked_indicators` | Indicators linked to an alert or incident |

### UEBA Tools (5 tools)

| Tool | Description |
|------|-------------|
| `fortianalyzer_get_endpoints` | UEBA endpoint records |
| `fortianalyzer_get_endpoint_vulnerabilities` | CVE records attributed to an endpoint |
| `fortianalyzer_get_endpoint_stats` | Estate-scale endpoint statistics (risk denominators) |
| `fortianalyzer_get_endusers` | UEBA end-user records |
| `fortianalyzer_get_enduser_stats` | Estate-scale end-user statistics |

## Usage Examples

### Querying Logs

```
"Show me the last 50 traffic logs from the past hour"
"Search for any blocked traffic to IP 10.0.0.1"
"Find all IPS attack logs with critical severity"
```

### Running Reports

```
"List available report layouts"
"Run the 'Bandwidth and Applications Report' for the last 7 days"
"Download the completed report as PDF"
```

### FortiView Analytics

```
"Show me the top 10 bandwidth consumers"
"What are the top threats detected in the last 24 hours?"
"List the most accessed websites today"
```

(Claude reaches for `fortianalyzer_get_fortiview_data(view_name=...)` or
`fortianalyzer_query_logs(group_by=...)` for these.)

### Alert Management

```
"Show me all unacknowledged alerts"
"Acknowledge alert ID 12345"
"Add a comment to the alert: 'Investigating this issue'"
```

### PCAP Downloads

```
"Search for critical IPS attacks in the last 7 days"
"Download the PCAP file for session ID 906654"
"Download all PCAPs for attacks from IP 192.168.1.100"
"List all attacks that have PCAP files available"
"Download all critical severity attack PCAPs from the last 24 hours"
```

### System Information

```
"What is the FortiAnalyzer system status?"
"List all devices in the root ADOM"
"Show me the HA cluster status"
```

## Skills Layer (beta)

**Two different things are called skills here.** `fortianalyzer_guide` is the always-on guide: static outcome playbooks (tid families, filter grammar, log search, result shaping, time ranges) that carry the rules the short server instructions point to; it reads nothing from FortiAnalyzer and is available in every mode. `fortianalyzer_skill`, below, is executable: composite read-only orchestrations. They are kept apart on purpose: composites that bound several reads into one task-shaped call are the pattern the tool-surface guidance favours, so `fortianalyzer_skill` stays as is (off by default, read-only contract, writes still pass the write policy), and its 22 skills are not rewritten as guide text because a playbook would make the model repeat the fan-out call by call. Guide text is limited to what a tool cannot enforce.

With `FAZ_SKILLS_ENABLED=true` in `full` mode, one additional tool is registered: `fortianalyzer_skill(skill, params)` — a dispatcher for opinionated multi-tool orchestrations that return validated, versioned structured results (`schema_version` in every response). Off by default; no behavior change unless enabled.

**`posture_health` thresholds.** Policy, set by the operator, validated at start and echoed in every result (`thresholds`):

| Variable | Default | Meaning |
|---|---|---|
| `FAZ_POSTURE_MIN_FOS` | empty (check off, reports `unknown`) | Minimum FortiOS version, `major.minor[.patch]` (`7.4.4`; a leading `v` and a build suffix such as `7.6.0-build3401` are accepted). A device below it is `fail`; one with no readable version is `unknown`. |
| `FAZ_POSTURE_LOG_WARN_HOURS` | `6` | A device whose newest log is older than this is `warn`. |
| `FAZ_POSTURE_LOG_FAIL_HOURS` | `24` | Older than this is `fail` (it stopped logging). Must be greater than the warn value. |
| `FAZ_POSTURE_MAX_VERSION_SPREAD` | `2` | Most distinct FortiOS `major.minor` releases across the fleet before the spread check warns. |
| `FAZ_POSTURE_LICENSE_WARN_DAYS` | `30` | An IOC licence expiring within this many days is `warn`; an expired one is `fail`. |

**`posture_security` settings.** Policy, validated at start and echoed in every result (`thresholds`; each check also echoes its own):

| Variable | Default | Meaning |
|---|---|---|
| `FAZ_POSTURE_MGMT_PORTS` | `22,23,3389,445,5900,8443,541,10443` | Destination ports treated as management or remote access (comma-separated, 1-65535, at most 50): SSH, Telnet, RDP, SMB, VNC, 8443, FGFM and 10443, a common FortiGate admin-sport. Add your own admin-sport. **Empty turns the check off: it reports `skipped`, never `pass`.** |
| `FAZ_POSTURE_WATCH_COUNTRIES` | empty (check `skipped`) | Destination countries to watch for accepted outbound traffic, spelled as FortiAnalyzer logs `dstcountry` (comma-separated, at most 20, no comma inside a name). |
| `FAZ_POSTURE_THREAT_FAIL_COUNT` | `0` | Critical/high IPS events plus AV events that were detected or passed, not blocked: more than this is `fail`; any other unblocked event is `warn`. |
| `FAZ_POSTURE_TREND_WARN_PCT` | `50` | A statistically significant rise of the deny rate or an IPS/AV count against the previous equal window of at least this percent is `warn`. |
| `FAZ_POSTURE_TREND_FAIL_PCT` | `200` | The same, at least this percent: `fail`. Must exceed the warn value. |
| `FAZ_POSTURE_SECURITY_WINDOW_HOURS` | `24` | Window length when the call gives neither `window` nor `last_hours` (1-720). |

`posture_security` params: `adom`, `device`, `window` (`start|end`) or `last_hours` (not both), `query_budget` (default 60, 16 to 200: half, at most 24, is reserved for the trend check, which calls `compare_windows`), `timeout`. Six checks, each with `status` (`pass`, `warn`, `fail`, `unknown`, `skipped`, `info`), `reason`, `evidence`, `threshold`, `query`, `window` and `exactness` (`exact`, `lower_bound`, `bounded_sample`): `mgmt_ports_public`, `blocklist_destinations` (always `skipped`, "no blocklist provider configured (#32)", until #32 registers a provider), `ips_av_not_blocked`, `utm_coverage` (`info`, never counted), `trend_vs_previous`, `watch_countries`. `overall` is the worst of the counting checks ordered fail, warn, unknown, pass; `skipped` and `info` do not count (`checks_measured` says how many gave pass, warn or fail). Source addresses are classified public or private on the plaintext value before masking, never on a masked token.

**`abuse_candidates` settings.** Policy, validated at start and echoed in every result (`thresholds`; the range lists are echoed as entry counts only, never as values):

| Variable | Default | Meaning |
|---|---|---|
| `FAZ_ABUSE_WINDOW_HOURS` | `168` | Window length when the call gives neither `window` nor `last_hours` (1-720). Seven days, so persistence reads as k of 7 days. |
| `FAZ_ABUSE_MIN_DENIED` | `50` | Denied traffic-log rows in the window (counted exactly per candidate) below which a source is not ranked; the number below it is reported as `below_threshold`. |
| `FAZ_ABUSE_PERSISTENCE_SUBWINDOWS` | `7` | The window is split into this many equal sub-windows (3-24, each at least one hour, so a short window uses fewer) to see in how many the source was denied. |
| `FAZ_ABUSE_BAND_HIGH` | `60` | Score (0-100) from which a candidate with at least two independent signal classes is `high`. |
| `FAZ_ABUSE_BAND_MEDIUM` | `35` | Score from which a candidate is `medium`; must be below the high value. |
| `FAZ_ENRICH_ENABLED`, `FAZ_ENRICH_DATA_DIR` | `true`, empty | Permit local providers using operator-supplied files. No online lookups by default. Set the switch to `false` to disable all provider lookups. [Privacy review](docs/SECURITY_REVIEW.md#ip-enrichment-privacy-review). |
| `FAZ_OWN_RANGES` | empty | Additional public IPs or CIDRs excluded from enrichment, including offline lookups. The gate also excludes both abuse own and customer range lists, even when this setting is empty. |
| `FAZ_ENRICH_TIMEOUT`, `FAZ_ENRICH_PER_MINUTE`, `FAZ_ENRICH_DAILY_QUOTA` | `10`, `10`, `100` | Seconds per provider batch and limits per online provider (addresses per minute and per UTC day). No online adapter ships in the framework. |
| `FAZ_ABUSE_OWN_RANGES`, `FAZ_ABUSE_CUSTOMER_RANGES`, `FAZ_ABUSE_PARTNER_RANGES` | empty | Public addresses or CIDRs that are never candidates and never exported (excluded with reason `own_range`, `customer_range`, `partner`). Each of these five range settings takes inline entries and `@/path/to/file` entries (one address or CIDR per line, `#` comments, at most 10,000 entries and 1 MiB per file, read once at start; host bits are normalised, IPv4 and IPv6). A bad line fails the start naming the setting, file and line. Per-customer lists: one file per customer, all listed in `FAZ_ABUSE_CUSTOMER_RANGES`; all of them apply to every ADOM. Enrichment alone combines `FAZ_OWN_RANGES` and `FAZ_ABUSE_OWN_RANGES`. Use `FAZ_ABUSE_PARTNER_RANGES` and `FAZ_ABUSE_ALLOWLIST` for the partner and keep-source lists. |
| `FAZ_ABUSE_ALLOWLIST` | empty | Scanners to keep (external monitoring, your own vulnerability scanners): excluded with reason `allowlist`. |
| `FAZ_EXPORT_UNMASKED` | `false` | With masking on, `true` allows plaintext `abuse_candidates` export text and permits `investigate` callers to request plaintext handoff Markdown with `unmasked_handoff=true`. Real identifiers can then reach the model and its logs. Structured fields remain masked. |
| `FAZ_EXPORT_NAME_PREFIX` | `faz-abuse` | Prefix of `fortios_cli` object and group names (letters, digits, `-`, `_`; at most 40). |
| `FAZ_ABUSE_CDN_RANGES` | empty | CDN and cloud egress addresses or CIDRs you know of: excluded with reason `cdn`. An offline provider list (#32) adds to this; with neither, the result lists `cdn_cloud_ranges` under `not_assessed`. |

`abuse_candidates` params: `adom`, `device`, `window` (`start|end`) or `last_hours` (not both), `top_n` (default 10, at most 50 sources examined in depth), `group` (`ip`; `/24` is refused because no measured FortiAnalyzer filter selects a subnet), `query_budget` (default 200, 24 to 600; every FAZ call counts and the result reports `queries_used`/`queries_max`), `timeout`, `exclude` (extra addresses or CIDRs for this call, validated). Read-only; nothing is written to any device. Export params (#30): `export` (`none`, `list`, `feed`, `fortios_cli`, `csv`), `export_min_confidence` (`high` default, `medium`, `low`), `export_max_entries` (default 50, at most 500; more is refused whole, never truncated), `export_aggregate` (`/24`: one entry per /24 requires all 256 addresses as candidates, so the current 50-source limit prevents aggregation); the result gains `export` with `status` (`ready`, `empty`, `refused`), `entries`, `omitted` counts (below confidence, excluded), `partial`, `masking`, `export_header` and `export_text`. Every export starts with `#` header lines: generation time (UTC), source skill and ADOM, window, confidence and counts, `completeness` (PARTIAL when the run was partial) and the statement "review before applying; nothing was applied". The exclusion engine is the one scoring uses and is asked again for every exported address, so an address in any exclusion list, or any private or special-purpose address, is never exported even when passed in `sources`. With export on, nothing is trimmed to the result cap: a result over `FAZ_MAX_RESULT_BYTES` is the `RESULT_TOO_LARGE` error. `fortios_cli` emits `config firewall address` (and `address6`) entries named `<prefix>-001`... with a comment (band, score, denied rows, date) and a `config firewall addrgrp` (`addrgrp6`) group `<prefix>-grp`; config text only, never `execute`. Object names carry no address, so masked output stays valid. csv columns: `ip,score,confidence,first_seen,last_seen,adoms,reasons` (`first_seen`/`last_seen` are the first and last sub-window of measured persistence, FAZ-local, empty when persistence was not measured). FortiOS syntax and the threat-feed format (one entry per line, `#` comment lines) are assumptions and not verified on an appliance. STIX 2.1 is not built. Discovery is one bounded `sample_by srcip` read of denied traffic (FortiView `top-sources` can only be filtered on `srcip`), labelled `bounded_sample`. Per candidate: exact denied count (count matrix) per hour, distinct destination IPs and ports and the protocol mix (bounded sample), IPS events and max severity, persistence (present in k of n sub-windows, exact counts), and accepted sessions from the same source. Each signal carries `weight`, `subscore`, `points`, `exactness`, `coverage`, `query` and `window`; the weights (25 denied, 20 destinations, 20 persistence, 20 IPS, 5 accepted, 10 reputation) are echoed under `scoring`. Bands: `high` needs the score and at least two independent signal classes (volume, breadth, persistence, threat); UDP-only evidence on a single port is capped at `low` (spoofable). Unavailable inputs (reputation #31, ASN and geo #33, offline blocklists and CDN lists #32, cross-tenant breadth #22, stored SOAR verdicts) are listed under `not_assessed`, add 0 points and change no other signal. Non-public sources (private, CGNAT, loopback, link-local, multicast, reserved, documentation, ULA, bogons), the caller's `exclude` and the lists above are excluded before scoring and reported under `excluded` with a reason. A logging gap labels counts `coverage_limited`. Candidate addresses are classified on the plaintext address before masking; with masking on the `srcip` token can be sent back to a tool and is unmasked.

**`vpn_health` settings.** Policy, validated at start and echoed in every result (`thresholds`; the pattern lists as counts only):

| Variable | Default | Meaning |
|---|---|---|
| `FAZ_VPN_WINDOW_HOURS` | `24` | Window length when the call gives neither `window`, `last_hours` nor `windows` (1-720). |
| `FAZ_VPN_FLAP_TRANSITIONS` | `6` | A tunnel is `flapping` when its up/down transitions in the window reach this count (2-1000; 6 is three down/up cycles). Repeats of one state count once. |
| `FAZ_VPN_LONG_DOWN_MINUTES` | `15` | A tunnel whose longest observed down period reaches this is `degraded` even if it is up now (1-10080). |
| `FAZ_VPN_FAILURE_COUNT` | `3` | Negotiation failures, DPD events and rekey failures in the window at or above which a tunnel is `degraded`. |
| `FAZ_VPN_DIALUP_FAIL_RATE_PCT` | `50` | Dial-up failure rate (percent of attempts, 1-100) from which a dial-up row is `degraded`. |
| `FAZ_VPN_DIALUP_MIN_ATTEMPTS` | `10` | Dial-up attempts (up events plus failure events) below which the rate is shown but not judged. |
| `FAZ_VPN_MAX_EVENT_ROWS` | `5000` | Most VPN event rows read per window (1000 per page; 1000-50000). Over it the read is a labelled bounded sample: counts are lower bounds and no state is reported. |
| `FAZ_VPN_COMPARE_MIN_COUNT` | `30` | In comparison mode, transitions in both windows below this are `insufficient_data`, never significant. |
| `FAZ_VPN_ADVPN_TUNNEL_PATTERNS` | empty | Case-insensitive globs naming ADVPN shortcut tunnels (the logs carry no verified field that marks one). With none, no tunnel is reported as `advpn-shortcut`. |
| `FAZ_VPN_DIALUP_TUNNEL_PATTERNS` | empty | Case-insensitive globs naming dial-up IPsec tunnels, for dial-up events that carry no user field. |

Run `config_changes` with `adom`, optional `device` and `time_range` (default `7-day`). It reads up to 1,000 system events and returns the newest 100 candidates with a configuration path, oldest first. Rows report the timestamp source and FAZ local time. Session groups require a device, VDOM, admin and session ID. A FortiManager push may show a service account. Check FortiManager's audit trail to identify the operator. Missing or summarized logs can leave activity `unknown`. Review `partial` and warnings before drawing conclusions. [Appliance field verification is pending](docs/probes/2026-12-config-change-events-PLAN.md).

Pass a whole row from `result.changes` as `windows.change_ref` to `compare_windows` with `mode="around_change"` and `length_hours=2` for two hours on each side. Use the same ADOM. Set the comparison's device separately if needed. The row supplies only the time marker.

`vpn_health` params: `adom`, `device`, `window` (`start|end`) or `last_hours` (not both), or `windows` (the `compare_windows` spec) for before/after stability deltas, `vpn_type` (`ipsec-site-to-site`, `ipsec-dialup`, `advpn-shortcut`, `ssl`; applied after classification, not as a log filter), `top_n` (default 10, at most 50 rows per section; counts and `overall` cover every row), `coverage_bucket_hours`, `query_budget` (default 60, 12 to 300, enforced and reported as `queries_used`/`queries_max`), `timeout`. Read-only. VPN event logs (`logtype=event`, `subtype==vpn`) are read as bounded pages and reduced here; three exact `count_only` totals per window (`vpn_events`, `tunnel_down_events`, `ssl_login_failures`) sit beside them, and an exact SSL tunnel-up total is asked only when `get_log_fields` verifies `tunneltype` (else `unmeasured_filter`). Per device and tunnel: `transitions`, `flap_count`, `flapping`, `last_state`, `longest_down_minutes` (a window that starts with an up does not count the time before it: a lower bound), `down_minutes`, phase 1 and phase 2 failures, DPD timeouts, rekey failures, top failure reasons (exact counts over the rows read) and `status` (`healthy`, `degraded`, `down`, `unknown`). Site-to-site tunnels and ADVPN shortcuts are separate lists; dial-up is per device (`active_users`, `sessions`, `failure_rate_pct`, top reasons and users); SSL-VPN is a legacy section with `ssl_still_in_use`. Every row names its `vpn_type` and `type_basis`; a missing field degrades to `unknown` with the reason. A device with a log gap is `coverage_limited`: status `unknown`, `flapping` null, no flap or quiet finding. `overall` is the worst IPsec row ordered down, degraded, unknown, healthy. Usernames and peer addresses are masked with masking on; tunnel names are not, and no enrichment provider is ever called. Field names and values are unverified on a real appliance: `docs/probes/2026-12-vpn-event-fields-PLAN.md`.

**`auth_anomalies` settings.** Policy, validated at start and echoed in every result (`thresholds`; the management ranges as a count only):

| Variable | Default | Meaning |
|---|---|---|
| `FAZ_AUTH_WINDOW_HOURS` | `24` | Window length when the call gives neither `window` nor `last_hours` (1-720). |
| `FAZ_AUTH_BASELINE_HOURS` | `720` | History before the window that decides whether a login country is new (24-4320). |
| `FAZ_AUTH_MIN_FAILURES` | `10` | Failures from one source or against one user below this are listed as `below_threshold`, never called a spray or brute force (2-100000). |
| `FAZ_AUTH_SPRAY_MIN_USERS` | `5` | Distinct usernames from one source at which failures (at least `FAZ_AUTH_MIN_FAILURES`) are a `spray` rather than a `brute_force` (2-1000). |
| `FAZ_AUTH_HALF_OPEN_MIN` | `20` | IPsec failures with no user from one source at or above which it is reported as half-open IKE (2-100000). |
| `FAZ_AUTH_SUCCESS_WINDOW_MINUTES` | `60` | Failures from a source count towards a success-after-failures finding when they fall this many minutes before the success (1-1440). |
| `FAZ_AUTH_BASELINE_MIN_LOGINS` | `3` | Baseline logins with a country a user needs before a new country can be called; fewer is `insufficient_baseline` (1-10000). |
| `FAZ_AUTH_MAX_EVENT_ROWS` | `5000` | Most event rows read per read (1000 per page; 1000-50000). Over it the read is incomplete and nothing is called clean. |
| `FAZ_AUTH_MGMT_RANGES` | empty | Addresses or CIDRs FortiGate admin logins are expected from (at most 100). Empty: the admin check is `skipped`. The call's `management_ranges` adds to it. |

`auth_anomalies` params: `adom`, `device`, `window` (`start|end`) or `last_hours` (not both), `vpn_type` (`ipsec-dialup`, `ssl-web`, `ssl-tunnel`, `ssl-unspecified`, `unknown`, `admin`; applied after classification, not a log filter), `top_n` (default 10, at most 50 evidence rows per check), `baseline` (`start|end`, must end at or before the window start; default the `FAZ_AUTH_BASELINE_HOURS` before it), `management_ranges`, `coverage_bucket_hours`, `query_budget` (default 60, 12 to 300, enforced and reported as `queries_used`/`queries_max`), `timeout`. Read-only, one ADOM per call. VPN events (`subtype==vpn`), admin logins (`subtype==system`, `action==login`) and baseline `tunnel-up` events are read in bounded pages, each cross-checked against one exact `count_only` total; a failed page, the row cap, a count that differs from the rows read or a row with no readable time makes the read incomplete (`reads[].incomplete`) and no check passes on it. Seven checks, each with `status` (`pass`, `warn`, `fail`, `unknown`, `skipped`, `info`), `exactness`, `coverage`, `threshold`, `query`, `window` and `evidence` rows that each name their `vpn_type` (`ipsec-dialup`, `ssl-web`, `ssl-tunnel`, `ssl-unspecified`, `admin`, `unknown`; site-to-site and ADVPN events are `vpn_health`'s and are counted under `scope.excluded_events`): `failed_login_sources` (failures per type and source with distinct usernames, at most 5 listed), `spray_then_success` (ONE finding per source with the failures, users, times and the success), `user_failures` (XAuth, EAP, IKE and password failures per user), `half_open_ike`, `new_country` (a login from a country the user has no baseline login from; `warn` with failures from the same source, `info` for a new country alone with nobody unassessable. A successful login that cannot be assessed is counted in `unassessed_events` and makes the check `unknown` with exactness `lower_bound`, never `pass` or `info`: a user with fewer than `FAZ_AUTH_BASELINE_MIN_LOGINS` baseline logins or any in-scope device (those with login events in either window) that was not covered in the baseline window, because the user's history may sit on that device, is `insufficient_baseline`; a login with no `srccountry` makes a `country_unknown` row; a login with no username is only counted), `concurrent_sessions` (needs `tunnel-down` events with user and source, else `unknown`) and `admin_non_management`. `overall` is the worst counting check (fail, warn, unknown, pass); `info` and `skipped` never count and are never clean. A device with a log gap is `coverage_limited`: no "no failures" claim, and a hit is labelled a lower bound. `abuse_feed` lists failed-login addresses as `abuse_candidates` signals (`eligible` only for a public, non-excluded address over the threshold; private and CGNAT sources never are); pass the eligible `srcip` values to `abuse_candidates` as `sources`. Usernames are masked with masking on and never sent to a provider; only addresses reach an exclusion provider. Not built, reported under `not_available`: ASN (#32), other providers, multi-ADOM fan-out (#22). Field names and values are unverified on a real appliance: `docs/probes/2026-12-vpn-event-fields-PLAN.md`.

**Skills in `dispatch` and `dynamic` mode.** `FAZ_SKILLS_ENABLED=true` means "expose skills" in every mode. In `full` it registers the `fortianalyzer_skill` tool. In `dispatch` (the default) and `dynamic` it adds no tool: each skill becomes a catalogue operation `fortianalyzer_skill_<id>` (for example `fortianalyzer_skill_investigate_deep`) that `fortianalyzer_search` ranks, `fortianalyzer_describe` documents (the params schema, trimmed to stay under the 4,096-character text cap) and `fortianalyzer_read` runs through the same code path as `fortianalyzer_skill`, so masking and error envelopes are identical. A skill classified as write would be refused by `fortianalyzer_read` (`NOT_A_READ_OPERATION`) and run only through `fortianalyzer_write`; all current skills are reads. With the variable unset or false no skill entry exists in the catalogue.

This is **Waves 1–3** of the skills roadmap — **22 skills**. Wave 3 adds behavioral analysis (`investigate_deep`, `hunt`) on top of two new UEBA `/stats` readers (`fortianalyzer_get_endpoint_stats`, `fortianalyzer_get_enduser_stats`) that supply estate-scale denominators; see [RFC #44](https://github.com/rstierli/fortianalyzer-mcp/issues/44). The 22, grouped by tier:

| Skill | Tier | `adoms` fan-out | What it does |
|---|---|---|---|
| `incidents` | data access | no | Incidents in a time window, each with attachment-correlated alerts |
| `reports` | data access | no | List generated reports, or fetch one by task ID (PDF/HTML/CSV/XML) |
| `log_search` | data access | no | Filter-based log search returning verbatim rows (slot-safe: one search per call) |
| `asset_lookup` | data access | no | UEBA endpoint profiles with attributed CVE records and per-severity counts |
| `identity_lookup` | data access | no | Verbatim UEBA end-user records (`extended` detail adds contact fields) |
| `alert_rules` | data access | no | Detection-rule catalogue: basic + correlation handlers as class-labelled records |
| `enrich_ips` | enrichment | no | Classify 1–100 IPs, read local provider evidence and optionally retrieve stored SOAR verdicts. See guide `enrich-ips`. |
| `threat_intel` | enrichment | no | Stored SOAR reputation for explicit indicators or those linked to an alert/incident, with a normalized multi-source verdict breakdown (FortiGuard + VirusTotal) and the threat landscape |
| `identity_profile` | enrichment | no | A user's UEBA record + their endpoints + recent auth-failure/VPN activity |
| `app_usage` | enrichment | no | Top applications / websites / cloud apps (shadow-IT signal) + DLP events |
| `network_context` | enrichment | yes | Top destinations / sources + geo (top-countries) + site-to-site IPsec tunnels |
| `risk_assessment` | enrichment | no | Transparent, fully-auditable composite 0-100 score over CVE / threat / auth-failure dimensions |
| `triage` | analysis | no | Evidence bundle + deterministic severity-derived assessment for one alert or incident |
| `incident_summary` | analysis | no | Structured incident summary: related alerts with evidence logs, threat landscape, timeline |
| `investigate` | analysis | no | One consolidated investigation of an alert/incident — triage + summary + indicator enrichment + asset/identity context, composed from the skills above; each section degrades independently |
| `investigate_deep` | analysis | no | Deep reactive investigation: the `investigate` bundle plus a time-ordered backward root-cause chain (deterministic, no attribution) and a forward blast-radius — lateral log activity + affected assets per traced entity (slot-capped, windowed) |
| `config_changes` | analysis | yes | Chronological configuration change candidates from system events, with admin session groups where available and reusable before/after markers |
| `compare_windows` | analysis | yes | Before/after comparison of two windows (explicit, around a change, or the same weekday earlier) done inside FortiAnalyzer: sessions by action, deny rate, top sources/destinations/policies/countries/apps/IPS signatures, threat counts, optional alert and incident counts. Per-hour rates, exactness, a named significance test gated by `min_count`, log-coverage gaps, exact back-fill for entities cut by `top_n`, a deterministic summary and a call budget (default 40) |
| `log_health` | analysis | no | Check the newest log per device in one ADOM, optionally by device name or serial. `last_log_time` is Unix seconds (0 means never logged), a FAZ-local timestamp, or an explicit gap. Missing records and unreadable times set `partial`. Per-log-type receipt remains unverified (#17). An empty, complete initial `fortianalyzer_query_logs` page points to receipt checks and includes the existing LogView clock anchor when available. That anchor alone cannot establish coverage for a device or log type. |
| `posture_health` | analysis | yes | Is everything reporting and healthy? A pass/warn/fail/unknown checklist for one ADOM: device connectivity, newest log and logging gaps per device and log type, firmware below `FAZ_POSTURE_MIN_FOS`, version spread, FortiAnalyzer HA and IOC licence. Each check returns evidence, the threshold used, the query and exactness; FortiGate HA member state, FortiGate licence and FortiAnalyzer disk or quota stay `unknown` until a lab probe confirms the fields (`docs/probes/2026-12-posture-health-fields-PLAN.md`). `overall` is the worst check with unknown above pass, never pass on missing data; default budget 30 calls |
| `posture_security` | analysis | yes | What do the logs say about exposure? Six named checks for one ADOM: accepted sessions from public sources to management ports, blocklisted destinations (skipped until #32), IPS/AV events detected but not blocked, UTM coverage (info), deny-rate and threat trend against the previous equal window (via `compare_windows`), outbound to watched countries. Pass/warn/fail/unknown/skipped with evidence, window, query, exactness and threshold; skipped and unknown are never pass; default budget 60 calls |
| `policy_hygiene` | analysis | yes | Compare logged policies per device serial and VDOM. The baseline (90 days) immediately precedes recent traffic (30 days). Specify one device or shorten the baseline. Reports quiet policies in active scopes, recent session and byte rankings where available, policy 0 volume, and sampled deny sources and dominant accepted services. Policies without logs are invisible. |
| `abuse_candidates` | analysis | yes | Ranked block-list candidates from one ADOM's logs: public source IPs by denied sessions per hour, destination breadth, IPS events and severity, persistence over sub-windows and accepted sessions, each with exact counts where a filter exists, evidence, a weighted score breakdown and a high/medium/low band (high needs two independent signal classes; UDP-only single-port evidence is capped at low). Private, CGNAT, CDN, allow-listed, own and partner ranges are excluded with a reason before scoring; unavailable enrichment is listed, never assumed. Read-only; default budget 200 calls |
| `vpn_health` | analysis | yes | Which VPN tunnels are flapping or down and which dial-up users fail, from one ADOM's VPN event logs: per device and tunnel the up/down transitions, flap count, last state, longest down period, phase 1/2, DPD and rekey failures; site-to-site, ADVPN shortcut and dial-up split, SSL-VPN still-in-use as a legacy section, optional before/after stability deltas. A device with a log gap is `coverage_limited` and gets no flap finding; every row names its VPN type and a missing field is `unknown`; default budget 60 calls |
| `auth_anomalies` | analysis | yes | Brute force and credential abuse against remote-access VPN and admin logins, per VPN type (IPsec dial-up IKE/XAuth/EAP first, legacy SSL-VPN web and tunnel, admin): failed-login sources with distinct usernames, a success after a spray from the same source as one finding, user failures, half-open IKE scans, logins from a country new to the user (`insufficient_baseline` with no history), concurrent dial-up sessions and admin logins from outside the management ranges. Failed-login sources feed `abuse_candidates`. A log gap is `coverage_limited`, never clean; counts below the threshold are never a spray; default budget 60 calls |
| `hunt` | analysis | yes | Proactive hunt: sweep the estate for an indicator (IP/URL/domain/hash), TTP or raw filter (verbatim matches + SOAR reputation) and/or profile one entity (`epid:`/`euid:`) for percentile-calibrated abnormal behaviour (risk rank + vuln-stats + behavioural detections) |

`adoms` (a list of ADOM names, or `"*"`) is accepted by the eight skills marked `yes` and refused by the rest (`adoms_not_supported`); see "Multi-ADOM fan-out".

Every skill returns a versioned pydantic result (`schema_version` in every response), takes `extra="forbid"` params, and is read-only. Enrichment/context sections degrade independently to a documented `FeatureGap` marker when a data source is unlicensed or unavailable — only a failed *subject* fails the skill.

In normal use you describe the task in natural language and the model builds the `fortianalyzer_skill` call; the JSON forms below are what that produces (all parameters except the ones noted are optional, with sensible defaults).

**`incidents`** — incidents in a window with correlated alerts:
```jsonc
fortianalyzer_skill(skill="incidents")                                    // last 7 days, up to 50
fortianalyzer_skill(skill="incidents", params={"time_range": "24-hour", "filter": "severity==high"})
fortianalyzer_skill(skill="incidents", params={"limit": 100, "include_alerts": false})  // faster, no correlation
```

**`reports`** — list report history or fetch one:
```jsonc
fortianalyzer_skill(skill="reports")                                      // list the last 7 days of reports
fortianalyzer_skill(skill="reports", params={"action": "list", "title": "Weekly Security"})
fortianalyzer_skill(skill="reports", params={"action": "fetch", "tid": 528613989, "output_format": "PDF"})
```

**`log_search`** — one filter-based search, verbatim rows:
```jsonc
fortianalyzer_skill(skill="log_search", params={"filter": "srcip==10.0.0.5", "time_range": "1-hour"})
fortianalyzer_skill(skill="log_search", params={"logtype": "ips", "filter": "severity==critical", "limit": 200})
```

**`triage`** — evidence + assessment for exactly one subject (`alert_id` **or** `incident_id`):
```jsonc
fortianalyzer_skill(skill="triage", params={"incident_id": "IN00000019"})
fortianalyzer_skill(skill="triage", params={"alert_id": "202606121000000041", "context_time_range": "7-day"})
```

**`incident_summary`** — structured writeup of one incident (`incident_id` required):
```jsonc
fortianalyzer_skill(skill="incident_summary", params={"incident_id": "IN00000019"})
fortianalyzer_skill(skill="incident_summary", params={"incident_id": "IN00000019", "time_range": "30-day", "max_alerts": 25})
```

**`asset_lookup` / `identity_lookup` / `alert_rules`** — UEBA and detection-rule data access:
```jsonc
fortianalyzer_skill(skill="asset_lookup", params={"hostname": "ws-finance"})       // endpoints + attributed CVEs
fortianalyzer_skill(skill="asset_lookup", params={"epids": [4561], "include_vulnerabilities": true})
fortianalyzer_skill(skill="identity_lookup", params={"username": "roland", "detail_level": "extended"})
fortianalyzer_skill(skill="alert_rules", params={"handler_type": "correlation"})
```

**`threat_intel`** — stored SOAR reputation (needs SOAR licensed); explicit indicators or those linked to a subject:
```jsonc
fortianalyzer_skill(skill="threat_intel", params={"indicators": [{"value": "203.0.113.7", "type": "IP"}]})
fortianalyzer_skill(skill="threat_intel", params={"incident_id": "IN00000019", "detail_level": "extended"})
```
With `detail_level="extended"`, each indicator carries a `sources[]` breakdown normalizing every reputation engine — e.g. FortiGuard-CTS verdict alongside the VirusTotal detection ratio — while the verbatim per-engine payload stays under `record.enrichment-detail`.

**`identity_profile` / `app_usage` / `network_context` / `risk_assessment`** — enrichment bundles:
```jsonc
fortianalyzer_skill(skill="identity_profile", params={"euid": 3})                  // user + endpoints + auth activity
fortianalyzer_skill(skill="app_usage", params={"time_range": "24-hour"})          // apps/websites/cloud + DLP
fortianalyzer_skill(skill="network_context", params={"time_range": "7-day"})      // top dests/sources + geo + IPsec
fortianalyzer_skill(skill="risk_assessment", params={"euid": 3})                   // transparent composite 0-100 score
```

**`investigate`** — one consolidated view of a subject, composed from the skills above (`alert_id` **or** `incident_id`):
```jsonc
fortianalyzer_skill(skill="investigate", params={"incident_id": "IN00000019"})
fortianalyzer_skill(skill="investigate", params={"incident_id": "IN00000019", "format": "handoff"})
fortianalyzer_skill(skill="investigate", params={"alert_id": "202606121000000041", "detail_level": "extended"})
```

For a shift change, `format="handoff"` returns a fixed JSON note with a `markdown` copy. It covers the subject and priority, linked endpoints, alert and log IDs, stored reputation, known status, acknowledgement and comment presence, open questions and next steps. Each list of endpoints, evidence and indicators shows up to 10 entries. Missing sections and omitted rows prompt follow-up. No log rows or comment bodies are included. The default `format="investigation"` returns the full bundle as before.

With masking enabled, the server renders the note from masked fields and omits the free-text title because it may identify entities outside the note. Only the Markdown can be requested in plaintext, and that requires both `FAZ_EXPORT_UNMASKED=true` and `unmasked_handoff=true` on the call. The skill never posts a note or applies a block list. Review the text before sharing. An alert comment is a separate policy-controlled `fortianalyzer_add_alert_comment` call. The incident update tool has no comment field.

**`investigate_deep`** — deep reactive investigation with a backward root-cause chain + forward blast-radius (`incident_id` **or** `alert_id`, or a forward-only `entity`):
```jsonc
fortianalyzer_skill(skill="investigate_deep", params={"incident_id": "IN00000019"})
fortianalyzer_skill(skill="investigate_deep", params={"entity": "epid:1001", "impact_logtypes": ["traffic", "dns"]})  // forward-only
```

**`hunt`** — proactive hunt (sweep) and/or an entity behaviour profile with one subject. Use [`indicators` for a count-first batch](docs/fanout.md#ioc-batches) across customers, or pass `indicator`, `entity` or `filter`/`ttp`.
```jsonc
fortianalyzer_skill(skill="hunt", params={"adoms": ["acme", "globex"], "indicators": [{"type": "Domain", "value": "example.org"}], "sweep_logtypes": ["dns", "webfilter"]})
fortianalyzer_skill(skill="hunt", params={"indicator": {"value": "203.0.113.7", "type": "IP"}})   // sweep the estate for an IOC
fortianalyzer_skill(skill="hunt", params={"entity": "epid:1001"})                                  // percentile-calibrated behaviour profile
fortianalyzer_skill(skill="hunt", params={"filter": "srcip==10.0.0.5 and dstport==4444", "ttp": "C2 beacon"})  // hypothesis hunt
```

### Offline IP enrichment snapshots

The enrichment gate classifies private, special-purpose and excluded addresses before any provider lookup. Every file source is **off by default**. To use one, set `FAZ_ENRICH_DATA_DIR` to a trusted local directory outside the repository, install the snapshots listed below and enable the corresponding setting. `FAZ_ENRICH_ENABLED=false` disables all providers. The package contains no vendor datasets and never downloads updates.

The source links and review notes below come from the [project review of 2026-12-12](https://github.com/msoukhomlinov/fortianalyzer-mcp/issues/43). Recheck current terms, commercial permissions and attribution obligations before enabling a source or sharing results. Vendor approval and automated refresh are still open in [#32](https://github.com/msoukhomlinov/fortianalyzer-mcp/issues/32).

| Setting | Provider and input file | Source and attribution |
|---|---|---|
| `FAZ_ENRICH_DBIP` | `dbip_country.csv` takes `first_ip,last_ip,country_code`. `dbip_asn.csv` takes `first_ip,last_ip,asn,organization`. Both bounds are inclusive. | [IP Geolocation by DB-IP](https://db-ip.com) · [Lite datasets](https://db-ip.com/db/lite.php) · CC BY 4.0 in the project review. |
| `FAZ_ENRICH_DROP` | `drop.txt` combines DROP and DROPv6 CIDRs, one per line. An optional semicolon starts a trailing comment. `asn_drop.txt` takes one ASN per line and also requires enabled `dbip_asn`. | [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) · confirm attribution under the [terms](https://www.spamhaus.org/drop/terms/). |
| `FAZ_ENRICH_FEODO` | `feodo.txt` takes one IP per line. | [Feodo Tracker by abuse.ch](https://abuse.ch/terms-of-use/) · CC0 in the project review. |
| `FAZ_ENRICH_TOR` | `tor.txt` takes one exit IP per line. | [Tor Project exit list](https://check.torproject.org/torbulkexitlist) · terms unverified. |
| `FAZ_ENRICH_MAXMIND` | `maxmind_country.csv` takes `network,country_code` after joining locations locally. `maxmind_asn.csv` takes `network,asn,organization`. | This product includes GeoLite2 data created by [MaxMind](https://www.maxmind.com) when supplied by the operator. Review [GeoLite2 terms](https://www.maxmind.com/en/geolite/eula) before use or disclosure. |
| `FAZ_ENRICH_IPINFO` | `ipinfo.csv` takes `network,asn,organization,country_code`. | [IPinfo Lite](https://ipinfo.io/lite) · resolve the conflict between CC BY-SA 4.0 and the [commercial-use terms](https://ipinfo.io/terms-of-service) with the vendor first. |

Use the filename stem as the provider name. Prepare UTF-8 files in these exact formats, with no headers, compressed archives or MMDB files. CSV quoting handles commas in organization names. Each file is limited to 512 MiB and 5 million lines, with one record per line of at most 4,096 characters. Use uppercase two-letter country codes, decimal ASNs (optional `AS` prefix), and non-overlapping IPv4 or IPv6 ranges. Lines starting with `#` or `;` are comments. A missing file disables that provider with `missing_file`. Malformed rows fail the entire lookup for that provider. Other providers remain available.

Preserve each publication date as the file's UTC modification time. With the destination directory and opt-in configured, stage a **local file** with `python -m fortianalyzer_mcp.enrichment.providers refresh drop /data/incoming/drop.txt`. Substitute the provider name and local path for other sources. The command validates the complete snapshot before replacing the previous file atomically. DROP and ASN-DROP each require an hour since the installed file's last metadata change. The operator remains responsible for download intervals. A concurrent refresh of the same file is refused. If a process is killed during import, check no import is running before removing the matching `.filename.refreshing` file.

The next call detects the replacement. A first lookup builds a sorted interval index in memory, which may take longer than `FAZ_ENRICH_TIMEOUT` on large files. Results report `source`, `list_date` and `stale` after seven days for lists or 35 days for geography and ASN. For MaxMind, put the first superseding release date (`YYYY-MM-DD`) in `maxmind_country.newer` or `maxmind_asn.newer`. The result flags `deletion_due` after 30 days. Without a marker the server cannot determine the deadline. The operator manages updates and deletion.

Missing facts mean unknown. For example, a missing ASN mapping leaves `member` absent from `asn_drop`. A list match is evidence to investigate. A country code estimates an address location and cannot identify an actor.

### How an analyst uses skills

The point of skills is that the analyst works in **intent** — plain questions — and the model builds the right `fortianalyzer_skill` call. No memorizing tools or JSON. A real first-tier triage of one incident:

> **"An incident just fired — IN00000020. What am I looking at?"**
> → `fortianalyzer_skill(skill="investigate", params={"incident_id": "IN00000020"})`
>
> One call returns the triage assessment, the triggering alert, the affected asset, identity context, and the threat landscape. The analyst instantly sees: *a smart TV on the guest VLAN, a DNS query to a "botnet C&C" that is actually a Netflix image CDN, already blocked at the firewall.*

> **"That domain looks like a CDN, not real C&C. Is anything they hit actually malicious?"**
> → `fortianalyzer_skill(skill="threat_intel", params={"incident_id": "IN00000020"})`
>
> Multi-source reputation (FortiGuard + VirusTotal, normalized) separates a truly-bad indicator from a noisy categorization — so the analyst does not chase a false positive.

> **"Is that host doing anything unusual on the network, and is the perimeter healthy?"**
> → `fortianalyzer_skill(skill="network_context")`
>
> Top talkers, geo spread, and site-to-site VPN tunnel health in one structured result.

Three plain-English questions replace ~15 raw tool calls (`fortianalyzer_get_incident`, `fortianalyzer_get_alerts`, `fortianalyzer_get_alert_logs`, `fortianalyzer_get_endpoints`, `fortianalyzer_get_indicator_enrichment`, `fortianalyzer_run_fortiview` ×N, poll, correlate). Every skill returns a **validated, versioned** result with honest gaps (`"no UEBA user for this euid"`, `"VPN widened to 90-day"`), so the analyst trusts what is present and knows what is missing.

- `fortianalyzer_skill(skill="list")` (alias `"describe"`) returns the machine-readable catalogue including each skill's parameter and output JSON schema.
- All skills are read-only and additive — zero changes to the existing tools.
- Requires FortiAnalyzer **7.6.7+**. In `full` mode it is the `fortianalyzer_skill` tool; in `dispatch` (the default) and `dynamic` each skill is a `fortianalyzer_skill_<id>` catalogue operation and no tool is added.
- Skill ids and output schemas are a stable contract; breaking changes bump `schema_version`.

### Wave-3 skills in action

Wave 3 adds two analysis skills that go past a single-subject bundle: `hunt` (proactive) and `investigate_deep` (deep reactive). Both return the same validated, versioned shape as the rest of the layer — a deterministic `headline` rollup plus structured sections that each degrade independently to a `FeatureGap`. The renderings below are trimmed to the load-bearing fields; every value is a placeholder.

**Profile one host for abnormal behaviour** — is `epid:1001` acting up?
```jsonc
fortianalyzer_skill(skill="hunt", params={"entity": "epid:1001"})
```
```jsonc
{
  "schema_version": 1,
  "subject_type": "entity",
  "headline": "entity epid:1001; sweep: 3 matches across 4 searches; behavior: ANOMALOUS (92.0th pct, 2 detections)",
  "behavior": {
    "entity_type": "endpoint",
    "entity_ref": "epid:1001",
    "risk_score": 0.18,               // FAZ risk_score runs low in practice
    "risk_percentile": 92.0,          // rank within the estate distribution, not a fixed cut
    "vuln_stats": {"critical": 2, "high": 5, "medium": 11, "low": 3},
    "detection_count": 2,
    "anomalous": true,
    "anomaly_basis": [
      "risk_score at 92.0th percentile of 214 scored endpoints (threshold 90.0) -> ANOMALOUS",
      "carries serious vulnerabilities (2 critical, 5 high) -> ANOMALOUS",
      "2 behavioural/IOC detection(s) in the window -> ANOMALOUS"
    ]
  },
  "sweep": {
    "pivot_filter": "srcip==192.0.2.15",   // entity-scoped: where this host appears
    "total_matches": 3,
    "sweep_searches_run": 4
  },
  "estate": {"ranked_endpoint_total": 214},
  "time_range": "7-day"
}
```

The verdict is percentile-calibrated: `epid:1001` is not flagged because its raw `risk_score` crossed a magic number — it is flagged because it ranks in the top decile of the estate *and* carries critical CVEs *and* has live detections. Every flag that fired is spelled out in `anomaly_basis`, so the call is fully auditable.

**Sweep the estate for an IOC** — has anything talked to this IP?
```jsonc
fortianalyzer_skill(skill="hunt", params={"indicator": {"value": "203.0.113.7", "type": "IP"}})
```
```jsonc
{
  "schema_version": 1,
  "subject_type": "indicator",
  "headline": "indicator IP 203.0.113.7; sweep: 12 matches across 4 searches",
  "sweep": {
    "pivot_filter": "(srcip==203.0.113.7 or dstip==203.0.113.7)",
    "matches": [
      {"logtype": "traffic",  "row_count": 9},
      {"logtype": "dns",      "row_count": 3},
      {"logtype": "attack",   "row_count": 0},
      {"logtype": "app-ctrl", "row_count": 0}
    ],
    "threat_intel": {
      "indicators": [
        {"value": "203.0.113.7", "type": "IP", "reputation": "Malicious", "confidence": 90}
      ]
    },
    "total_matches": 12,
    "total_matches_is_lower_bound": false,
    "sweep_searches_run": 4,
    "sweep_searches_dropped": 0
  },
  "behavior": {"available": false, "reason": "no entity subject; behaviour half runs only for an epid:/euid: subject"},
  "time_range": "7-day"
}
```

One call fans the pivot `(srcip==203.0.113.7 or dstip==203.0.113.7)` across four log types (verbatim matched rows, capped) and attaches the stored SOAR reputation, here `Malicious`, so the analyst sees both *where* the IOC landed and *what it is*, in a single structured result.

The sweep matches an indicator on the fields the rows carry: an IP as source or destination, a domain on `qname` in dns logs and on `hostname` elsewhere, a file hash on `filehash` or `analyticscksum` (with the `virus` log type added to the sweep). Each match carries the clause its own search ran on in `pivot_filter`, and the sweep-level `pivot_filter` is `null` when the clause differs by log type.

Each sweep search returns one page of at most `sweep_limit` rows. When a page fills, its match has `has_more: true`, `total_matches_is_lower_bound` is `true` and the headline reads `at least N matches (lower bound, a page filled)`. When every search failed the headline reads `sweep: failed`, not `0 matches`. The behaviour half narrows its detections from one page of 200 alerts: when that page is full, `behavior.alerts_truncated` is `true`, a warning says only the first 200 alerts returned were examined, and finding none is not reported as a clean negative.

**Trace an incident backward and forward** — the full picture of `IN00000001`.
```jsonc
fortianalyzer_skill(skill="investigate_deep", params={"incident_id": "IN00000001"})
```
```jsonc
{
  "schema_version": 1,
  "subject_type": "incident",
  "headline": "incident IN00000001; priority high; root cause: 3 events (earliest log 0100000123); impact: 2 entities, 37 lateral rows (6 searches)",
  "root_cause": {
    "event_count": 3,
    "earliest_signal": {
      "timestamp": 1785305100,
      "source": "log",
      "reference": "0100000123",
      "description": "log 0100000123: attack: suspicious outbound connection"
    },
    "chain": [
      {"timestamp": 1785305100, "source": "log",      "reference": "0100000123",          "description": "log 0100000123: attack: suspicious outbound connection"},
      {"timestamp": 1785305460, "source": "alert",    "reference": "202607200000000001",  "description": "alert 202607200000000001: Botnet C&C Communication"},
      {"timestamp": 1785306000, "source": "incident", "reference": "IN00000001",          "description": "incident IN00000001: Compromised Host"}
    ]
    // chain is oldest-first: a deterministic time ordering, no attribution
  },
  "impact": {
    "entity_count": 2,
    "lateral_searches_run": 6,
    "lateral_searches_dropped": 0,
    "entities": [
      {
        "entity_type": "endpoint",
        "entity_ref": "epid:1001",
        "pivot": "srcip==192.0.2.15",
        "counts": {"traffic": 21, "dns": 8, "app-ctrl": 4}
      },
      {
        "entity_type": "ip",
        "entity_ref": "203.0.113.45",
        "pivot": "srcip==203.0.113.45",
        "counts": {"traffic": 4}
      }
    ]
  },
  "time_range": "7-day"
}
```

`root_cause` orders every timestamped record the incident carries back to the earliest observed signal — a deterministic time ordering, never an inferred cause. `impact` then fans forward from each entity the incident touches (`epid:1001` on `192.0.2.15`, plus a peer IP), showing the blast radius as verbatim lateral rows per log type, slot-capped and auditable. Two plain intents replace a dozen raw reads, and the analyst still knows exactly where every number came from.

## Data Masking (beta)

With `MASKING_ENABLED=true` (requires `FAZ_MASKING_KEY`), sensitive identifiers are pseudonymized before they leave the server toward the LLM, and masked tokens the model sends back as tool arguments are resolved to real values before input validation and the FortiAnalyzer API. Off by default; no behavior change unless enabled.

- **What masks:** IPv4/IPv6, MACs, hostnames, usernames (case-preserving), domains and emails across allowlisted fields at any nesting depth, composite keys (`groupby1`, `grpby`, `target[]`, `devvds`, `http_url`, the fortiview `threat`/`obf_url` pair), and free-text fields (`msg`, `subject`, echoed filters, ...).
- **Token design:** deterministic format-preserving encryption (NIST FF3-1) — the same value always yields the same token, so the model can correlate across calls, and values are recoverable from the key alone (no token vault). Hostname/username/domain/email tokens carry recognizable markers plus a short key-id, so tokens from a rotated key fail loudly instead of decrypting to plausible wrong values.
- **Fail-closed:** an unmaskable value becomes an irreversible placeholder; if masking a response fails entirely, the raw result is withheld behind a `masking_failed` error.
- **Device identity** (`devname`, `devid`, `sn`, ...) stays readable by default so the model can reason about which appliance saw what; set `FAZ_MASK_DEVICE_IDENTITY=true` to mask it too. One exception holds either way: a value the model asked for by token comes back as that token, also where one of these keys holds it as text or in a list of names. Inside a composite value (`groupby1`, a `grpby` blob, a structured `devvds`) it stays readable while the flag is off.
- **Key handling:** `FAZ_MASKING_KEY` is a 32/48/64-hex-char AES key (`openssl rand -hex 16`). Rotating the key invalidates previously issued tokens by design.
- **Documented limits (beta):** an address typed into an IP/MAC argument or filter clause (`srcip==198.51.100.7`) goes to FortiAnalyzer as typed. The rows come back masked as usual, and an IPv4 address or a colon-separated MAC in the echoed filter comes back as its token, so the model learns the token of an address it was given and can test a guess against a token it holds. Only with `FAZ_MASKING_ACCEPT_V1_TOKENS=true` (off by default, for conversations that still hold tokens from 2.13 or earlier, whose IP/MAC tokens were bare addresses with no marker) is such an address read as a token instead, and the query then silently runs for a different address; with `FAZ_MASK_DEVICE_IDENTITY` off, a device name inside a composite value (`groupby1`, a `grpby` blob, a structured `devvds`) stays readable also when the model asked for that device by token, so the token and the name can be paired there; URL *hosts* are masked inside `http_url` but URL paths/queries are not; the model's final prose is outside the MCP's reach and needs a client-side companion (planned).

## Write policy

Every tool that changes FortiAnalyzer (14 of them, the ones annotated `CREATES`, `UPDATES` or `DESTRUCTIVE`) is allowed, gated or denied by the server, whichever way it is reached: full mode, `fortianalyzer_execute_advanced_tool` in dynamic mode, or a skill. The policy comes from the tool's annotation, so a new write tool is guarded without further work.

| Variable | Meaning |
|---|---|
| `FAZ_READ_ONLY` (default `false`) | `true` denies every write tool. |
| `FAZ_WRITE_POLICY` (default unset) | `pattern:mode,...`. Pattern: `*`, a category (`creates`, `updates`, `destructive`) or a tool name. Mode: `allow`, `gate`, `deny`. The most specific rule wins (tool, then category, then `*`). |

Unset, destructive tools are `deny` and creates and updates are `allow`. A denied call answers `OP_NOT_ALLOWED` and sends nothing to FortiAnalyzer. A `gate` call asks the person once through MCP form elicitation; a caller that cannot be asked answers `GATE_UNSUPPORTED`, a refusal `GATE_DECLINED`, and nothing is sent either way. The server never asks on its own. Pass `preview=true` to any write tool to get a structured preview of the change (nothing is applied).

## ADOM scope

An operator allowlist and denylist of ADOMs, enforced in code for every mode (full, dynamic, dispatch) and for skills, including the requests a skill builds itself. It adds no tool and no schema.

| Variable | Meaning |
|---|---|
| `FAZ_ALLOWED_ADOMS` (default unset) | Comma-separated ADOM names. Unset or `*`: no restriction (today's behaviour). Anything else: only these ADOMs. |
| `FAZ_DENIED_ADOMS` (default unset) | Comma-separated ADOM names that are refused even when allowed. Deny wins. |

Names are matched exactly and case-sensitively, as the FortiAnalyzer API does: `Acme` and `acme` are two ADOMs and the server never folds case. Names are stripped; an empty entry, `*` mixed with names, or a name that is not 1-64 letters, digits, `_` or `-` stops the server at start. A call whose ADOM is not permitted answers `ADOM_NOT_ALLOWED` (naming the ADOM asked for and the setting that refused it, never the permitted list) and sends nothing to FortiAnalyzer. A call with no `adom` is checked against the default ADOM (`DEFAULT_ADOM`) it would use. `fortianalyzer_list_adoms` returns only permitted ADOMs and reports `adoms_hidden_by_policy`, a count. A write is refused before its preview or confirmation. **Global-endpoint caveat:** while a policy is set, tools that name no ADOM and are not tenant data cannot be shown to stay in scope and are refused: the task tools (`fortianalyzer_get_task`, `fortianalyzer_list_tasks`, `fortianalyzer_wait_for_task`), the capture-file tools (`fortianalyzer_get_pcap_file`, `fortianalyzer_download_pcap_by_url`, `fortianalyzer_get_pcap_by_session`, `fortianalyzer_search_and_download_pcaps`: the download call carries no ADOM, even when the tool is given one) and `fortianalyzer_update_api_ratelimit`. Appliance-level reads (status, HA, licence state, rate-limit settings) stay available. The policy limits this server, not the API token. The per-tool audit is `docs/adom-scoping.md`.

**Migrating to 2.19.0 (breaking).** `fortianalyzer_delete_device`, `fortianalyzer_delete_devices_bulk`, `fortianalyzer_update_api_ratelimit` and `fortianalyzer_cancel_log_search` were open before and are denied now. To keep the old behaviour set `FAZ_WRITE_POLICY=destructive:allow`; to allow one tool, `FAZ_WRITE_POLICY=fortianalyzer_delete_device:allow`; for read-only analysts `FAZ_READ_ONLY=true`. Unattended callers (cron, workflow engines) should use `allow` or `deny` only, never `gate`.

## Multi-ADOM fan-out

`adoms` (a list of ADOM names, or `"*"`) on `posture_health`, `posture_security`, `compare_windows`, `vpn_health`, `auth_anomalies`, `abuse_candidates`, `hunt` and `network_context` runs the skill once per ADOM in one bounded call and keeps each ADOM's result in its own section (`by_adom`); every row carries its `adom`. It is not a new tool. Other skills refuse `adoms`; so does `adom` together with `adoms`, and the ADOM-specific parameters (`device`, `devices`, `policyid`, `entity`, `export`). A failed, timed-out or omitted ADOM is a gap marker, the call stays a success and is `partial`, and the estate status is never clean when anything is missing. A named ADOM the operator policy does not permit refuses the whole call before any request. Design, per-skill table, roll-up rules, budget split and the privacy note: `docs/fanout.md`.

Customer data from many ADOMs then enters one model context. That is an explicit operator choice, and this server is for the MSSP itself, not for its customers; `"*"` is refused unless you set an allowlist or `FAZ_ALLOW_ALL_ADOMS=true`.

| Variable | Meaning |
|---|---|
| `FAZ_ALLOW_ALL_ADOMS` (default `false`) | Let `adoms="*"` run over every ADOM the appliance lists when no `FAZ_ALLOWED_ADOMS` is set. With an allowlist, `"*"` expands to the permitted ADOMs only and this setting is not consulted. |
| `FAZ_FANOUT_MAX_ADOMS` (default `25`, 1 to 200) | ADOMs per call. An explicit list over it is refused; an `"*"` expansion runs the first ones and names the rest under `adoms_skipped`. |
| `FAZ_FANOUT_ADOM_CONCURRENCY` (default `2`, 1 to 8) | ADOMs running at once. Every log search still takes one of the process-wide logsearch slots (default 4). |
| `FAZ_FANOUT_ADOM_TIMEOUT` (default `300`, 10 to 3600) | Seconds per ADOM before it becomes a gap marker; its searches are cancelled. |
| `FAZ_FANOUT_QUERY_BUDGET` (default `150`, 10 to 2000) | FortiAnalyzer calls for the whole fan-out, split evenly across the ADOMs; an ADOM that does not fit is skipped and reported, never dropped silently. |

A fan-out multiplies the load on the appliance by the number of ADOMs; the defaults are conservative. With `FAZ_AUDIT_LOG` set a fan-out is one parent audit record carrying the ADOM sets and the counts of child outcomes (`docs/audit.md`); without it the result reports `audit: unavailable`. Open follow-ups: per-ADOM masking keys (one key per process today, so the same address in two customers masks to the same token, to be revisited only if customer-scoped access is added), cross-ADOM breadth for `abuse_candidates`.

## Tool Modes

Every tool is served as `fortianalyzer_<name>` (since 2.21.0, breaking). `faz_search` is now `fortianalyzer_search`, `find_fortianalyzer_tool` is `fortianalyzer_find_tool`; `docs/tool-rename-map.md` lists all old and new names.

### Log search limits

LogView searches from tools and skills share `FAZ_MAX_ACTIVE_LOG_SEARCHES` slots (default 4, range 1–64). Omit the device or select an `All_*` group to search up to `FAZ_MAX_ALL_DEVICES_SEARCH_HOURS` (744 hours). A single device uses `FAZ_MAX_LOG_SEARCH_HOURS` (2184 hours). Both limits are positive integers measured in appliance wall-clock hours. The defaults accommodate 30-day and 90-day windows across daylight saving changes. Shorten a refused window or adjust the appropriate setting and restart. Policy analysis checks the whole window before slicing it. On shutdown the server cancels queued pages and gives active pages up to two seconds to cancel their appliance tasks before disconnecting.

### Result size cap

`FAZ_MAX_RESULT_BYTES` (default `524288`, 512 KiB; `0` disables the cap; negative values stop the server at start) bounds the serialised size of any single tool result in every mode: full tools, `fortianalyzer_execute_advanced_tool`, `fortianalyzer_read` / `fortianalyzer_write` and skills. The size is the UTF-8 length of the JSON text the server returns, measured after masking (masked tokens can be longer than the values they replace). Over the cap a read returns `status: "error"`, `error: "RESULT_TOO_LARGE"`, `attempted_bytes`, `cap_bytes`, a `next` hint and `narrowing` advice (shorter window, fewer fields, lower `limit` / `top_n`; advice names only parameters the tool has; for a log page the error carries its reusable log-search `tid`, and the advice is to page with `fortianalyzer_fetch_more_logs` on it; no other tid family is carried), and none of the payload. A result is never cut mid-structure. A write that was already sent returns `status: "success"`, `result_omitted: true`, `attempted_bytes` and `cap_bytes` instead of an error, so a completed write is not retried; verify it with a read. Under-cap results are unchanged. The structured copy some clients also receive is not counted.

### Audit log

`FAZ_AUDIT_LOG` (unset = off, and every output is unchanged) takes `stderr`, `stdout` (HTTP only) or a file path and writes one JSON line per tool call in every mode, covering tools, skills and fan-outs once per outermost call: `audit_id`, UTC time, tool, skill or operation, mode, effect, ADOM, outcome and stable error code, write-policy decision (allow, gate, deny; preview or apply), duration, result size, and a strict-allowlist argument summary (names, booleans, budget numbers, string lengths). It never logs results, filters, string values, tokens, credentials or error text. With auditing on, dict responses carry a top-level `audit_id` and SDK tool errors include the ID in a text block. Files rotate at `FAZ_AUDIT_LOG_MAX_BYTES` (10 MiB) keeping `FAZ_AUDIT_LOG_BACKUPS` (5); each record carries a server-derived `principal` (`token:configured` when the server's bearer token was accepted, else `none`; nothing is derived from the token) and a header-derived `claimed_identity` from `FAZ_AUDIT_IDENTITY_HEADER` that is `unverified` unless `FAZ_AUDIT_TRUST_IDENTITY_HEADER=true` asserts a gateway sets it; a failing sink never breaks a read, and with `FAZ_AUDIT_REQUIRED_FOR_WRITES=true` a write whose intent record cannot be written is refused (`AUDIT_UNAVAILABLE`). ADOM names are recorded in the clear (the audit trail needs the tenant): keep the file confidential. Fields, privacy rules and retention: `docs/audit.md`.

**Migrating to 2.20.0 (breaking).** The default `FAZ_TOOL_MODE` is now `dispatch` (5 tools) instead of `full` (75). To keep the previous behaviour set `FAZ_TOOL_MODE=full`. The skills layer (`FAZ_SKILLS_ENABLED`) works only in `full` mode. Since #21 the skills layer also works in `dispatch` and `dynamic` (as catalogue operations).

### Full Mode

Opt-in (`FAZ_TOOL_MODE=full`); this was the default before 2.20.0. All tools are loaded, providing complete functionality. Best for environments with large context windows.

```bash
FAZ_TOOL_MODE=full
```

### Dynamic Mode

Only discovery tools are loaded initially, reducing context usage by about 96% (about 1.3K tokens against about 37.6K for `full`). Use `fortianalyzer_find_tool()` to discover available tools and `fortianalyzer_execute_advanced_tool()` to run them.

```bash
FAZ_TOOL_MODE=dynamic
```

Note: with `FAZ_SKILLS_ENABLED=true` each skill is a `fortianalyzer_skill_<id>` operation in the dynamic catalogue (`fortianalyzer_find_tool`, run with `fortianalyzer_execute_advanced_tool`).

### Dispatch Mode

The default since 2.20.0. Four slim meta-tools plus `fortianalyzer_guide` replace the whole catalogue (about 1.5K tokens, against about 1.3K for dynamic and about 37.6K for full):

| Tool | Annotation | Use |
|---|---|---|
| `fortianalyzer_search(query, limit)` | read-only, local | Ranked search over the operation catalogue; never empty (a miss returns the category outline) |
| `fortianalyzer_describe(tool_name)` | read-only, local | Exact input schema of one operation, and whether it reads or writes |
| `fortianalyzer_read(tool_name, parameters)` | read-only | Run a read operation; refuses a write operation (`NOT_A_READ_OPERATION`) |
| `fortianalyzer_write(tool_name, parameters, preview)` | not read-only, destructive | Run a write operation under the write policy; refuses a read operation (`NOT_A_WRITE_OPERATION`) |

`fortianalyzer_write` is annotated by reachability (it can reach `fortianalyzer_delete_device`), as `fortianalyzer_execute_advanced_tool` is. Every write goes through the same write policy as the other modes: `FAZ_READ_ONLY`, `FAZ_WRITE_POLICY`, `preview=true`, gate confirmation, destructive tools denied by default. Masking and unmasking are unchanged. With `FAZ_SKILLS_ENABLED=true` each skill is a `fortianalyzer_skill_<id>` operation in this catalogue; no tool is added.

```bash
FAZ_TOOL_MODE=dispatch
```

| Mode | Tools listed | Surface (bytes, `tools/list` plus instructions; `docs/surface-baseline.md`) |
|---|---|---|
| `full` | 75 | 150,498 |
| `dynamic` | 4 | 5,300 |
| `dispatch` (default) | 5 | 6,076 |

## Architecture

```
fortianalyzer-mcp/
├── src/fortianalyzer_mcp/
│   ├── api/
│   │   └── client.py          # FortiAnalyzer API client (JSON-RPC)
│   ├── tools/
│   │   ├── dvm_tools.py       # Device management tools
│   │   ├── event_tools.py     # Alert and event tools
│   │   ├── fortiview_tools.py # FortiView analytics tools
│   │   ├── incident_tools.py  # Incident management tools
│   │   ├── ioc_tools.py       # IOC analysis tools
│   │   ├── log_tools.py       # Log query tools
│   │   ├── pcap_tools.py      # PCAP download tools
│   │   ├── report_tools.py    # Report generation tools
│   │   ├── soar_tools.py      # SOAR tools
│   │   ├── system_tools.py    # System and ADOM tools
│   │   ├── traffic_tools.py   # Policy traffic analysis tools
│   │   └── ueba_tools.py      # UEBA tools
│   ├── skills/                # Skills layer (beta, FAZ_SKILLS_ENABLED)
│   │   ├── catalog.py         # Skill registry + machine-readable catalogue
│   │   ├── dispatcher.py      # The fortianalyzer_skill dispatcher tool
│   │   ├── fanout.py          # Multi-ADOM fan-out (adoms)
│   │   ├── handlers.py        # Skill orchestrations over the raw tools
│   │   ├── runner.py          # Shared skill runner (all modes)
│   │   ├── compare.py, posture.py, posture_security.py, abuse_candidates.py,
│   │   │   vpn_health.py, auth_anomalies.py   # Log-analysis skills
│   │   └── models.py          # Pydantic parameter/output schemas (versioned)
│   ├── masking/               # Reversible data masking (beta, MASKING_ENABLED)
│   │   ├── fields.py          # Verified field allowlist + type tables
│   │   ├── fpe_engine.py      # FF3-1 format-preserving token engine
│   │   ├── unmask.py          # Tool-argument unmasking (tokens -> real values)
│   │   └── wrapper.py         # Tool-boundary output masking
│   ├── utils/
│   │   ├── config.py          # Configuration management
│   │   ├── errors.py          # Error handling
│   │   ├── log_clock.py       # FAZ time-basis handling
│   │   ├── responses.py       # Shared response helpers
│   │   ├── time_range.py      # Time-range parsing (single source of truth)
│   │   └── validation.py      # Input validation and log sanitization
│   ├── adom_scope.py          # ADOM allowlist and denylist
│   ├── write_policy.py        # Write policy (allow, gate, deny)
│   ├── result_cap.py          # FAZ_MAX_RESULT_BYTES
│   ├── naming.py              # fortianalyzer_ tool prefix
│   └── server.py              # MCP server implementation
├── tests/                     # Test suite
├── docs/                      # Additional documentation (see Documentation index)
├── SCOPING.md                 # Scope decisions and exceptions
├── server.json                # Machine-readable server metadata
├── capabilities.json          # Generated tool catalogue per mode
├── .env.example               # Example configuration
├── pyproject.toml             # Project configuration
├── Dockerfile                 # Container image definition
└── docker-compose.yml         # Container orchestration
```

## Documentation index

| Document | Contents |
|---|---|
| [SCOPING.md](SCOPING.md) | Scope decisions, credential model, exceptions with approval status |
| [docs/architecture.md](docs/architecture.md) | Design decisions and the list of baseline deviations |
| [docs/INTERNAL_ARCHITECTURE.md](docs/INTERNAL_ARCHITECTURE.md) | Component and request-flow walk-through |
| [docs/adr/](docs/adr/) | ADRs 0002 to 0004 |
| [docs/surface-baseline.md](docs/surface-baseline.md) | Served-surface size per tool mode |
| [docs/testing.md](docs/testing.md) | Offline test kit; run on Python 3.12 and 3.13 before merging |
| [docs/adom-scoping.md](docs/adom-scoping.md) | ADOM allowlist and denylist audit per tool and skill |
| [docs/fanout.md](docs/fanout.md) | Multi-ADOM fan-out design and per-skill table |
| [docs/tool-rename-map.md](docs/tool-rename-map.md) | Old and new tool names (2.21.0) |
| [docs/probes/](docs/probes/) | Lab probe plans; [RUN-ALL-LAB-PROBES.md](docs/probes/RUN-ALL-LAB-PROBES.md) is the operator runbook |
| [server.json](server.json), [capabilities.json](capabilities.json) | Machine-readable metadata; regenerate the catalogue with `uv run python scripts/gen_capabilities.py` |

## API Reference

The server communicates with FortiAnalyzer using the JSON-RPC API over HTTPS. All requests are sent to the `/jsonrpc` endpoint.

### Supported FortiAnalyzer Versions

- FortiAnalyzer 7.0.x
- FortiAnalyzer 7.2.x
- FortiAnalyzer 7.4.x
- FortiAnalyzer 7.6.x (tested)
- FortiAnalyzer 8.0.x (tested against 8.0.0 GA)

### Authentication Methods

1. **API Token** (Recommended)
   - More secure, no session management
   - Tokens can be revoked without changing passwords
   - Required for FortiAnalyzer 7.2.2+

2. **Username/Password**
   - Traditional session-based authentication
   - Session automatically managed by the client

## Troubleshooting

### Enable Debug Logging

Set `LOG_LEVEL=DEBUG` in your environment to see detailed API requests and responses:

```bash
LOG_LEVEL=DEBUG fortianalyzer-mcp
```

### Common Issues

**Connection Failed**
- Verify FortiAnalyzer hostname/IP is correct
- Check network connectivity and firewall rules
- Ensure HTTPS port (443) is accessible

**Authentication Failed**
- Verify API token or credentials are correct
- Check if the admin account has API access enabled
- Ensure the account has sufficient permissions

**SSL Certificate Errors**
- Preferred fix: import the FortiAnalyzer CA certificate into your system/container trust store so verification succeeds
- `FORTIANALYZER_VERIFY_SSL=false` works around self-signed certs but is insecure — it exposes the FAZ API token and all log/PCAP data to man-in-the-middle interception. Avoid it outside isolated lab use.
- For production, use a valid (CA-trusted) SSL certificate on the FAZ

**Report Generation Issues**
- Ensure the report layout exists (use `fortianalyzer_list_report_layouts`); a template id can't be run
- A report covers the schedule's period instead of the one you asked for: upgrade to 2.18.0 or later (#198)
- Verify the ADOM has the required data for the report
- Check FortiAnalyzer has sufficient disk space

### MCP Transport Issues

**`Invalid Host header` (HTTP/Docker mode)**

Symptom — server logs show:

```
mcp.server.transport_security - WARNING - Invalid Host header: 10.x.y.z:8001
INFO:     ... "POST /mcp HTTP/1.1" 421 Misdirected Request
```

Cause: the MCP SDK validates the Host header for DNS rebinding protection. By default only `localhost` and `127.0.0.1` are accepted. The header value is whatever the **client** puts in its connection URL — not the client's IP.

Fix: add the URL value (with port, if used) to `MCP_ALLOWED_HOSTS`:

```bash
# If the client connects to http://10.1.5.62:8001/mcp:
MCP_ALLOWED_HOSTS=["10.1.5.62:8001"]
# Or use a port wildcard to allow any port on that host:
MCP_ALLOWED_HOSTS=["10.1.5.62:*"]
# For a reverse-proxy hostname:
MCP_ALLOWED_HOSTS=["mcp.example.com"]
```

**`PermissionError: pyvenv.cfg` (macOS stdio mode)**

Symptom — Claude Desktop MCP logs show:

```
Fatal Python error: init_import_site: Failed to import the site module
PermissionError: [Errno 1] Operation not permitted: '.../.venv/pyvenv.cfg'
```

Cause: macOS TCC (Transparency, Consent, Control) blocks Claude Desktop from launching executables from inside `~/Documents`, `~/Desktop`, or `~/Downloads`.

Fix (preferred): move the project out of those folders, recreate the venv, and update Claude Desktop's MCP config to the new path:

```bash
mv ~/Documents/mcp ~/mcp
cd ~/mcp/fortianalyzer-mcp
rm -rf .venv && uv sync
# Then update the "command" path in claude_desktop_config.json
```

Fix (alternative): grant Claude Desktop **Full Disk Access** — System Settings → Privacy & Security → Full Disk Access → add Claude. Broader permission; only use if relocation isn't feasible.

### Viewing Logs

**Claude Desktop MCP Server Logs**:
- macOS: `~/Library/Logs/Claude/mcp-server-fortianalyzer.log`
- Windows: `%APPDATA%\Claude\logs\mcp-server-fortianalyzer.log`

## Development

### Running Tests

The project includes about 5,800 offline tests covering all tool modules, error handling, and validation logic.

```bash
# Install dev dependencies
uv sync --all-extras

# Run all unit tests
pytest

# Run with coverage report
pytest --cov=src/fortianalyzer_mcp --cov-report=html

# Run specific test file
pytest tests/test_log_tools.py -v

# Run tests with verbose output
pytest -v
```

### Integration Tests

Integration tests require a real FortiAnalyzer instance and are not run in CI.

```bash
# Set up environment
export FORTIANALYZER_HOST=your-faz-host
export FORTIANALYZER_API_TOKEN=your-token
# Only for an isolated lab FAZ with a self-signed cert; keep true otherwise.
export FORTIANALYZER_VERIFY_SSL=false

# Run integration tests (requires live FAZ)
pytest tests/integration/ -v
```

**Note**: Integration tests are verified against FortiAnalyzer 7.6.2. Some features (like API rate limiting) require FAZ 7.6.5+.

### CI Workflow

The project uses GitHub Actions for continuous integration:

- **Linting**: ruff check on all source files
- **Type checking**: mypy with strict mode
- **Unit tests**: pytest with coverage reporting
- **Python versions**: 3.12 and 3.13

The workflow files are in `.github/workflows/`, but GitHub Actions is disabled for this repository (`disabled_manually`), so nothing runs them. Run the checks locally on Python 3.12 and 3.13 before merging; the commands are in `docs/testing.md`.

### Code Quality

```bash
# Linting
ruff check src/

# Type checking
mypy src/

# Formatting
ruff format src/
```

## Security Considerations

### HTTP Authentication

When running in HTTP mode (Docker), you can secure the MCP endpoint with Bearer token authentication:

```bash
# Set in .env or environment
MCP_AUTH_TOKEN=your-secret-token
```

When configured, all HTTP requests (except `/health`) must include the `Authorization: Bearer <token>` header. If it is not set the HTTP transport refuses to start (fail closed). Only with `MCP_ALLOW_NO_AUTH=true` (default `false`) does it start without authentication, logs a CRITICAL warning and accepts every request, so every tool, including device add/delete and PCAP download, is reachable by anyone who can connect to the port. Use the opt-out only on a trusted, isolated bind such as `127.0.0.1` behind a gateway. Stdio has no HTTP auth (local process).

### Environment File Permissions

Protect your `.env` files containing API tokens:

```bash
chmod 600 .env .env.*
```

### General Security

- **API Tokens**: Store tokens securely, never commit to version control
- **SSL Verification**: Enable SSL verification in production environments
- **Least Privilege**: Use FortiAnalyzer accounts with minimal required permissions
- **Network Security**: Restrict access to FortiAnalyzer management interface
- **Credential Sanitization**: Device credentials are automatically stripped from API responses

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to submit bug reports, feature requests, and pull requests.

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Acknowledgments

- [Anthropic](https://anthropic.com) for the [Model Context Protocol](https://modelcontextprotocol.io)
- [Fortinet](https://fortinet.com) for FortiAnalyzer
- [@inxbit](https://github.com/inxbit) for policy usage analysis design concepts (exact-vs-sampled semantics, `is_exact` fail-closed model)

## Related Projects

- [fortimanager-mcp](https://github.com/rstierli/fortimanager-mcp) - MCP server for FortiManager with 100+ tools
