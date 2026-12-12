# FortiAnalyzer MCP Server - Security & Stability Review

## IP enrichment privacy review

Reviewed 2026-12-12 for #31 and #35. This section covers the provider framework and offline adapters (#32).
The original review below remains historical. Tests in `tests/test_enrichment_gate.py`
use synthetic responses and record every address passed to an adapter.

The threat is disclosure of customer identity, query targets or credentials through
lookup requests, error messages, audit records, shared state or returned data. Trust
the operator, installed Python code and provider metadata. Treat caller input, files
and provider responses as untrusted. Never register a provider from a tool argument.

1. **Request destinations.** The framework has no URL, redirect handling, DNS client,
   HTTP client or provider installation tool. Adapters receive only parsed IP objects.
   Before adding any online adapter in #33, require fixed destinations, no redirects,
   and tests against request forgery. RDAP requires pinned bootstrap data and an
   HTTPS allowlist of registry authorities. No URL supplied by a caller or returned
   in a provider response can become a destination here.
2. **Address boundary.** `enrich` accepts at most 100 values. The shared strict parser
   rejects zone indices, ports, paths and hostnames. The gate requires global unicast,
   excludes special-purpose blocks including globally reachable exceptions,
   mapped IPv6, Teredo, 6to4 and translation prefixes, and limits IPv6 to 2000::/3.
   Both `FAZ_OWN_RANGES` and `FAZ_ABUSE_OWN_RANGES` plus all
   `FAZ_ABUSE_CUSTOMER_RANGES` apply to every ADOM. No adapter, including a file
   reader, gets a refused address. Boundary tests exercise both address families.
   Recheck exceptions against the [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/)
   and [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) registries at release.
3. **Masking.** Resolve authenticated tokens at the existing argument boundary before
   classifying. An unopened marked token fails strict IP parsing and is never echoed.
   Return canonical addresses under `ip` for normal output masking. Only prefix length
   survives from range data. Reverse names, hostnames, CIDRs, links and RDAP start and
   end addresses are discarded. Country, ASN and organisation remain visible and may
   narrow identity. Legacy unmarked v1 address tokens are indistinguishable from raw
   IPs. The enrich_ips skill (#34) refuses calls with masking and legacy v1 compatibility both enabled. Use current marked tokens and leave v1 compatibility off.
4. **DNS.** No DNS lookup is implemented. A future Team Cymru adapter must be
   explicitly enabled and allow an operator-selected resolver. Every resolver in
   that path can see the queried address. The socket test records DNS, TCP and UDP
   attempts with online sources disabled, in addition to the suite's #42 guard.
5. **Keys and audit.** Online providers require `FAZ_ENRICH_<NAME>=true` in the
   process environment. Keyed providers also need a nonempty `FAZ_ENRICH_<NAME>_KEY`.
   No credential parameter, preview or credential-bearing URL exists. Adapter failures
   produce fixed codes. The audit record adds only identifiers of providers actually
   called. The failure test checks results, log records and audit output against
   a synthetic secret. Future connectors must also suppress transport debug logs.
6. **Retention.** The process has one bounded 4,096-entry memory cache keyed by a
   random-secret BLAKE2 digest of ADOM, provider, version and packed address. No disk
   cache is implemented. Successful results are reused for seven days for geo, ASN
   and RDAP, one day for reputation, or until refresh for local lists. File adapters
   must change `cache_version` with snapshot and freshness changes. Expired entries
   are never served and may remain in memory until overwritten, evicted or restarted.
7. **Untrusted responses.** Timeout defaults to 10 seconds per provider batch.
   The projection rejects oversized result maps and malformed scalar values, strips
   control characters, caps text at 160 characters and drops unexpected fields.
   Treat even projected text as evidence, never instructions. Local adapters must
   bound file sizes and rows and validate formats before returning data. Any future
   transport must cap bytes before JSON parsing and validate its source schema.
8. **Terms.** No feed or purchased data ships with this framework. Local adapters
   require explicit source selection and operator-managed snapshots from fixed paths.
   [Snapshot settings](../README.md#offline-ip-enrichment-snapshots) record source
   URLs, terms notes, review date, attribution and freshness rules. Commercial-use restrictions
   require operator review. No connector in #33 inherits approval from this review.
9. **Tenant isolation and load.** Only public addresses reach adapters. They receive
   neither ADOM names nor log records. Cache entries and hit counts are partitioned
   by ADOM. A provider's online token bucket and UTC-day quota are shared across
   ADOMs in the process, charged per uncached address before awaiting a lookup.
   Exhaustion returns a marker without remaining balances or retries. This can signal
   aggregate load. Restarts reset counters and separate processes have separate limits.
   Operators must budget across replicas before enabling online providers.

### Offline adapters and local refresh

The operator controls the directory, its permissions and the source files. Do not
place snapshots on network shares or in a directory writable by untrusted users.
No tool accepts a file path or refresh request. The local command validates the
entire staged file before replacement. The loaders limit each file to 512 MiB,
five million lines and 4,096 characters per line. Indexes consume additional memory.
A lookup timeout can return while a background loader finishes building the index.
A per-source lock prevents duplicate concurrent builds. File indexes contain vendor
data only. No query addresses are added to them.

`tests/test_offline_providers.py` exercises size limits, invalid and overlapping
ranges, untrusted organization text, freshness, replacement and offline import
intervals. Vendor permissions and any future downloader require separate review.

---

## Historical assessment

> **HISTORICAL DOCUMENT — describes the 2024-12-05 codebase.** Line references
> and code excerpts below no longer match the current sources, and several
> findings listed as open have since been fixed (debug-log credential exposure,
> session-in-URL). Controls added after this review — fail-closed HTTP auth,
> timing-safe bearer comparison, SSRF-safe `validate_pcapurl`, zip-slip/zip-bomb
> guards, uniform ADOM/identifier validation, and the optional reversible
> data-masking layer (FF3-1 format-preserving pseudonymization of IOC/PII in
> tool output, `MASKING_ENABLED`, off by default) — are not covered here. Treat
> `SECURITY.md` and the current source as authoritative.

**Review Date:** 2024-12-05
**Reviewer Role:** Senior QA Engineer
**Review Scope:** Security, Stability, and Reliability Analysis

---

## Executive Summary

The FortiAnalyzer MCP Server codebase demonstrates **solid security practices** with a few areas for improvement. The code follows secure design patterns and handles credentials appropriately. This review identifies findings by severity and provides actionable recommendations.

### Overall Assessment: **GOOD** (Ready for Production with Minor Fixes)

| Category | Rating | Notes |
|----------|--------|-------|
| **Credential Handling** | ✅ Good | No hardcoded secrets, environment-based config |
| **Input Validation** | ⚠️ Moderate | Some parameters lack validation |
| **Error Handling** | ✅ Good | Comprehensive exception hierarchy |
| **Connection Security** | ✅ Good | SSL verification configurable |
| **Logging Security** | ⚠️ Moderate | Potential credential exposure in debug logs |
| **Resource Management** | ✅ Good | Proper async cleanup patterns |
| **API Security** | ✅ Good | Session-based auth with token support |

---

## Security Findings

### HIGH Severity

#### 1. Credential Exposure in Debug Logs
**File:** `src/fortianalyzer_mcp/api/client.py:195-223`
**Risk:** Credentials may be exposed in debug logs

```python
# Line 196-197: Request details logged at DEBUG level
logger.debug(f"API Request: {method.upper()} {url}")
logger.debug(f"Request params: {json.dumps(params, indent=2)}")
```

**Issue:** When LOG_LEVEL=DEBUG, request parameters (which may contain sensitive data) are logged. The params dict could include filter expressions with IP addresses, device names, or other sensitive data.

**Recommendation:**
- Implement a sanitization function for log output
- Never log Authorization headers or session IDs at any level
- Consider adding a `SECURE_LOGGING` config option

**Current Mitigation:** Default LOG_LEVEL is INFO, which doesn't log params.

---

#### 2. Password Stored in Memory
**File:** `src/fortianalyzer_mcp/api/client.py:36-52`

```python
self.password = password  # Stored as plain string
```

**Issue:** Password is stored in memory as a plain string for the lifetime of the connection.

**Recommendation:**
- Consider using SecureString patterns if available
- Clear password from memory after initial authentication
- Use API token authentication instead (already recommended in docs)

**Mitigation:** Documentation recommends API token authentication.

---

### MEDIUM Severity

#### 3. No Input Validation on ADOM/Device Names
**Files:** Multiple tool files

```python
# Example from log_tools.py:168
async def fortianalyzer_query_logs(
    adom: str = "root",  # No validation
    logtype: str = "traffic",  # No validation
    ...
)
```

**Issue:** ADOM names, device names, and other string inputs are passed directly to API without validation. While the FortiAnalyzer API will reject invalid inputs, validation at the MCP layer provides better error messages and prevents unnecessary API calls.

**Recommendation:**
```python
import re

def validate_adom(adom: str) -> str:
    """Validate ADOM name format."""
    if not adom or not re.match(r'^[a-zA-Z0-9_-]{1,64}$', adom):
        raise ValueError(f"Invalid ADOM name: {adom}")
    return adom
```

---

#### 4. Directory Traversal Risk in Report Save
**File:** `src/fortianalyzer_mcp/tools/report_tools.py:696-729`

```python
@mcp.tool()
async def fortianalyzer_save_report(
    tid: str,
    output_dir: str = "~/Downloads",  # User-controlled path
    ...
):
    output_path = Path(output_dir).expanduser()
    output_path.mkdir(parents=True, exist_ok=True)  # Creates directories
```

**Issue:** User can specify arbitrary output directories, potentially writing to system directories if permissions allow.

**Recommendation:**
- Validate output_dir is within allowed directories
- Add configuration for allowed report output directories
- Consider sandboxing file operations

```python
ALLOWED_OUTPUT_DIRS = [Path.home() / "Downloads", Path.home() / "Documents"]

def validate_output_dir(path: Path) -> Path:
    """Ensure output directory is within allowed locations."""
    resolved = path.resolve()
    if not any(resolved.is_relative_to(allowed) for allowed in ALLOWED_OUTPUT_DIRS):
        raise ValueError(f"Output directory not allowed: {path}")
    return resolved
```

---

#### 5. No Rate Limiting
**Files:** All tool files

**Issue:** No rate limiting on API calls. Malicious or buggy clients could flood the FortiAnalyzer with requests.

**Recommendation:**
- Implement request rate limiting in the client
- Add configurable rate limits per tool category
- Consider exponential backoff for retries

---

### LOW Severity

#### 6. Session ID in URL Logged
**File:** `src/fortianalyzer_mcp/api/client.py:188-189`

```python
json_request = {
    ...
    "session": fmg.sid,  # Session ID included
}
```

**Issue:** Session ID is included in request payloads which may appear in debug logs.

**Recommendation:** Mask session ID in any log output.

---

#### 7. Timeout Values Not Validated
**File:** `src/fortianalyzer_mcp/tools/log_tools.py:107`

```python
async def fortianalyzer_query_logs(
    ...
    timeout: int = DEFAULT_SEARCH_TIMEOUT,  # User can specify very large values
):
```

**Issue:** Users can specify arbitrarily large timeout values, potentially holding resources.

**Recommendation:** Add max timeout configuration (current MAX is in config but not enforced in all tools).

---

#### 8. ZIP Extraction Without Size Limits
**File:** `src/fortianalyzer_mcp/tools/report_tools.py:755-793`

```python
with zipfile.ZipFile(io.BytesIO(zip_data), "r") as zf:
    for filename in file_list:
        content = zf.read(filename)  # No size check
```

**Issue:** ZIP bomb vulnerability - malicious report could expand to fill disk.

**Recommendation:**
```python
MAX_EXTRACT_SIZE = 100 * 1024 * 1024  # 100MB

for filename in file_list:
    info = zf.getinfo(filename)
    if info.file_size > MAX_EXTRACT_SIZE:
        raise ValueError(f"File too large: {filename} ({info.file_size} bytes)")
```

---

## Stability Findings

### Connection Management ✅ GOOD

**File:** `src/fortianalyzer_mcp/api/client.py:120-134`

```python
async def disconnect(self) -> None:
    """Disconnect and cleanup resources."""
    if not self._connected or not self._fmg:
        return
    try:
        self._fmg.logout()
    except Exception as e:
        logger.warning(f"Logout failed: {e}")
    finally:
        self._fmg = None
        self._connected = False
```

**Assessment:** Proper cleanup with exception handling in finally block. Connection state is properly tracked.

---

### Async Context Manager ✅ GOOD

**File:** `src/fortianalyzer_mcp/api/client.py:136-143`

```python
async def __aenter__(self) -> "FortiAnalyzerClient":
    await self.connect()
    return self

async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
    await self.disconnect()
```

**Assessment:** Proper async context manager pattern ensures cleanup on exceptions.

---

### Error Handling ✅ GOOD

**File:** `src/fortianalyzer_mcp/utils/errors.py`

The exception hierarchy is well-designed:
- `FortiAnalyzerError` (base)
  - `AuthenticationError`
  - `ConnectionError`
  - `APIError`
  - `ResourceNotFoundError`
  - `PermissionError`
  - `TimeoutError`
  - `ValidationError`
  - `WorkspaceError`

Error code mapping is comprehensive (lines 67-81).

---

### Potential Infinite Loop ⚠️ ATTENTION NEEDED

**Files:** Multiple tools with polling loops

```python
# log_tools.py:200-242
while True:
    elapsed = asyncio.get_event_loop().time() - start_time
    if elapsed > timeout:
        # Cancel and return
        ...
    # Fetch results...
    if percentage >= 100:
        return ...
    await asyncio.sleep(POLL_INTERVAL)
```

**Assessment:** All polling loops have timeout protection. However:

**Recommendation:**
- Add maximum iteration count as secondary safeguard
- Log warning when approaching timeout

---

### Server Startup Resilience ✅ GOOD

**File:** `src/fortianalyzer_mcp/server.py:432-436`

```python
try:
    await faz_client.connect()
    logger.info("FortiAnalyzer connection established")
except Exception as e:
    logger.warning(f"FortiAnalyzer connection failed: {e}. Server will still start.")
```

**Assessment:** Server continues even if initial FortiAnalyzer connection fails, allowing for retry.

---

## Reliability Findings

### TID Workflow ✅ GOOD

The two-step TID workflow (start → fetch) is implemented consistently across:
- Log searches (`log_tools.py`)
- FortiView queries (`fortiview_tools.py`)
- Reports (`report_tools.py`)
- IOC rescans (`ioc_tools.py`)

Each implements proper polling with timeout.

---

### Empty Response Handling ✅ GOOD

**File:** `src/fortianalyzer_mcp/api/client.py:233-237`

```python
if "result" not in result:
    # Empty response - return empty dict with data: [] for consistency
    logger.debug("Response has no 'result' field - returning empty data")
    return {"data": []}
```

**Assessment:** Graceful handling of empty API responses.

---

### Configuration Validation ✅ GOOD

**File:** `src/fortianalyzer_mcp/utils/config.py`

- Pydantic validation with proper types
- Range constraints on numeric values (`ge`, `le`)
- Host validation removes protocol prefixes
- Log directory auto-creation

---

## Recommendations Summary

### Must Fix (Before Production) - ✅ FIXED
1. ~~Implement log sanitization for debug output~~ ✅ Fixed in `utils/validation.py` and `api/client.py`
2. ~~Add input validation for ADOM/device names~~ ✅ Fixed in `utils/validation.py`, applied to log_tools.py, fortiview_tools.py, report_tools.py
3. ~~Restrict report output directory paths~~ ✅ Fixed with `validate_output_path()` and `FAZ_ALLOWED_OUTPUT_DIRS` env var

### Should Fix (Soon) - ✅ PARTIALLY FIXED
4. ~~Add ZIP extraction size limits~~ ✅ Fixed in `report_tools.py` (100MB per file, 500MB total)
5. Implement rate limiting
6. Add max iteration safeguard to polling loops

### Nice to Have
7. SecureString pattern for password handling
8. Structured logging with field masking
9. Metrics/monitoring hooks

---

## Configuration Security Checklist

For production deployment:

- [x] Use API token authentication (not username/password)
- [x] Set `FORTIANALYZER_VERIFY_SSL=true` (default)
- [x] Set `LOG_LEVEL=INFO` or higher (not DEBUG)
- [ ] Restrict `MCP_SERVER_HOST` binding (not 0.0.0.0 in production)
- [ ] Use environment variables or secrets management for credentials
- [ ] Implement network segmentation for MCP server

---

## Files Reviewed

| File | Lines | Security Issues | Stability Issues |
|------|-------|-----------------|------------------|
| `api/client.py` | 1451 | 2 | 0 |
| `utils/config.py` | 205 | 0 | 0 |
| `utils/errors.py` | 103 | 0 | 0 |
| `server.py` | 519 | 0 | 0 |
| `tools/log_tools.py` | 784 | 1 | 0 |
| `tools/report_tools.py` | 828 | 2 | 0 |
| `tools/fortiview_tools.py` | 561 | 0 | 0 |
| `tools/dvm_tools.py` | 478 | 0 | 0 |
| `tools/event_tools.py` | 398 | 0 | 0 |
| `tools/incident_tools.py` | 361 | 0 | 0 |
| `tools/ioc_tools.py` | 358 | 0 | 0 |
| `tools/system_tools.py` | 413 | 0 | 0 |

**Total:** ~6,459 lines reviewed

---

## Conclusion

The FortiAnalyzer MCP Server is **well-architected** with good security fundamentals:
- No hardcoded credentials
- Proper error handling
- Async cleanup patterns
- Configurable SSL verification

The main areas for improvement are:
1. Input validation at the MCP tool layer
2. Log sanitization for debug mode
3. File path restrictions for report saving

The codebase is **production-ready** with the recommended fixes applied. The existing mitigations (API token auth, INFO log level by default) address the most critical concerns.
