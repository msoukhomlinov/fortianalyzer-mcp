"""Configuration management for FortiAnalyzer MCP server."""

import json
import logging
import re
import stat
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from fortianalyzer_mcp.utils.responses import TRUNCATION_MARK, redact

# Compute project root (3 levels up from this file: utils -> fortianalyzer_mcp -> src -> project)
_PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
_ENV_FILE = _PROJECT_ROOT / ".env"
_MAX_LOG_RECORD_LENGTH = 16_384


def _escape_non_printable(text: str) -> str:
    """Render control and other non-printable characters as visible escapes.

    A backslash of the text is written as ``\\\\``. In the result, ``\\\\`` is
    a backslash of the text and every other backslash starts an escape
    written here, so reading the escapes gives the text back.
    """
    escaped: list[str] = []
    for character in text:
        if character == "\r":
            escaped.append(r"\r")
        elif character == "\n":
            escaped.append(r"\n")
        elif character == "\\":
            escaped.append(r"\\")
        elif character.isprintable():
            escaped.append(character)
        else:
            codepoint = ord(character)
            if codepoint <= 0xFF:
                escaped.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                escaped.append(f"\\u{codepoint:04x}")
            else:
                escaped.append(f"\\U{codepoint:08x}")
    return "".join(escaped)


def _log_safe(text: str) -> str:
    """Redact, make single-line, and bound one formatted log record."""
    rendered = _escape_non_printable(redact(text))
    if len(rendered) > _MAX_LOG_RECORD_LENGTH:
        keep = _MAX_LOG_RECORD_LENGTH - len(TRUNCATION_MARK)
        return rendered[:keep] + TRUNCATION_MARK
    return rendered


class _LogSafeFormatter(logging.Formatter):
    """Formatter that makes the complete rendered record safe for logs."""

    def format(self, record: logging.LogRecord) -> str:
        return _log_safe(super().format(record))


#: Most entries one exclusion list may hold after files are read, and the largest file read.
ABUSE_RANGES_MAX_ENTRIES = 10000
ABUSE_RANGES_MAX_FILE_BYTES = 1_048_576


def _read_range_file(setting: str, path: str) -> list[str]:
    """Addresses and CIDRs of one exclusion file (``#`` comments, blank lines ignored).

    Read once, when the settings load. Every failure names the setting, the file and the line.
    """
    from pathlib import Path

    from fortianalyzer_mcp.utils.ipcanon import parse_network

    if not path:
        raise ValueError(f"{setting}: '@' must be followed by a file path")
    try:
        size = Path(path).stat().st_size
        if size > ABUSE_RANGES_MAX_FILE_BYTES:
            raise ValueError(
                f"{setting}: {path} is {size} bytes, over the {ABUSE_RANGES_MAX_FILE_BYTES} limit"
            )
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"{setting}: cannot read {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"{setting}: {path} is not UTF-8 text") from exc
    out: list[str] = []
    for n, line in enumerate(text.splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            out.append(str(parse_network(entry)))
        except ValueError as exc:
            raise ValueError(
                f"{setting}: {path} line {n}: {entry!r} is not an IP address or CIDR"
            ) from exc
        if len(out) > ABUSE_RANGES_MAX_ENTRIES:
            raise ValueError(
                f"{setting}: {path} holds more than {ABUSE_RANGES_MAX_ENTRIES} entries"
            )
    return out


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=str(_ENV_FILE) if _ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # FortiAnalyzer Connection
    FORTIANALYZER_HOST: str = Field(
        ...,
        description="FortiAnalyzer hostname or IP address",
    )

    FORTIANALYZER_API_TOKEN: str | None = Field(
        default=None,
        description="FortiAnalyzer API token for authentication",
    )

    FORTIANALYZER_USERNAME: str | None = Field(
        default=None,
        description="FortiAnalyzer username (for session-based auth)",
    )

    FORTIANALYZER_PASSWORD: str | None = Field(
        default=None,
        description="FortiAnalyzer password (for session-based auth)",
    )

    FORTIANALYZER_VERIFY_SSL: bool = Field(
        default=True,
        description="Verify SSL certificates",
    )

    FORTIANALYZER_CA_BUNDLE: str = Field(
        default="",
        description="Path to a PEM CA bundle used to verify the FortiAnalyzer "
        "certificate. Only consulted when FORTIANALYZER_VERIFY_SSL is true. A "
        "factory appliance certificate is self-signed with the serial as CN and "
        "carries no subjectAltName, so verification cannot succeed against one "
        "however it is trusted; this is for estates that have installed a "
        "certificate naming the address actually connected to. A path that does "
        "not exist is refused at startup rather than falling back to the system "
        "trust store.",
    )

    FORTIANALYZER_TIMEOUT: int = Field(
        default=30,
        ge=1,
        le=300,
        description="Request timeout in seconds",
    )

    FORTIANALYZER_MAX_RETRIES: int = Field(
        default=3,
        ge=0,
        le=10,
        description="Maximum number of retry attempts",
    )

    # Default ADOM
    DEFAULT_ADOM: str = Field(
        default="root",
        description="Default ADOM for API operations",
    )

    # MCP Server Settings
    MCP_SERVER_HOST: str = Field(
        # Operator-controlled bind. 0.0.0.0 is intended for Docker / reverse-proxy
        # deployments; pair it with MCP_AUTH_TOKEN so the HTTP transport requires
        # Bearer auth on a non-loopback bind.
        default="0.0.0.0",  # nosec B104
        description="MCP server bind address",
    )

    MCP_SERVER_PORT: int = Field(
        default=8001,
        ge=1,
        le=65535,
        description="MCP server port",
    )

    # MCP Server Mode
    MCP_SERVER_MODE: Literal["http", "stdio", "auto"] = Field(
        default="auto",
        description="Server mode: 'http' for Docker/web, 'stdio' for Claude Desktop, 'auto' to detect",
    )

    # MCP HTTP Auth
    MCP_AUTH_TOKEN: str | None = Field(
        default=None,
        description="Bearer token for HTTP auth. If set, all HTTP requests (except /health) "
        "must include Authorization: Bearer <token>",
    )

    MCP_ALLOW_NO_AUTH: bool = Field(
        default=False,
        description="Explicit opt-out to run the HTTP transport WITHOUT authentication when "
        "MCP_AUTH_TOKEN is unset. Default False = fail closed: the HTTP server refuses to start "
        "without a token, so destructive tools are never exposed unauthenticated. Only enable on "
        "a trusted, isolated bind (e.g. 127.0.0.1 behind a gateway).",
    )

    # MCP Allowed Hosts (for reverse proxy / Docker deployments)
    # NoDecode: without it pydantic-settings JSON-decodes the env value for a
    # list[str] field and a plain "host1,host2" (the documented format) raises
    # SettingsError at startup before the validator below ever runs.
    MCP_ALLOWED_HOSTS: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Allowed Host header values for DNS rebinding protection, beside "
        "the loopback hosts (127.0.0.1, localhost, [::1], any port), which are always "
        "accepted. Comma-separated in env var (a JSON array is also accepted). The Host "
        "header is always checked, whatever address the server is bound to: when this is "
        "unset, only a loopback Host is accepted and any other gets 421.",
    )
    MCP_ALLOWED_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Additional allowed Origin header values, for a browser-based client "
        "that reaches the public hostname (for example https://app.example.com). Same "
        "format as MCP_ALLOWED_HOSTS. Added to the loopback origins; every other Origin "
        "gets 403. Works with or without MCP_ALLOWED_HOSTS.",
    )

    # Tool Loading Mode
    FAZ_TOOL_MODE: Literal["full", "dynamic", "dispatch"] = Field(
        default="dispatch",
        description="Tool loading mode: 'dispatch' (default) loads search/describe/read/write, 'dynamic' loads discovery meta-tools only, 'full' loads all tools",
    )

    # Reversible data masking (RFC #40) — additive, off by default
    MASKING_ENABLED: bool = Field(
        default=False,
        description="Mask IOC/PII fields in tool outputs via FPE (requires FAZ_MASKING_KEY). "
        "Off by default; no behavior change unless enabled.",
    )
    FAZ_MASKING_KEY: str | None = Field(
        default=None,
        description="FPE key (32/48/64 hex chars) for masking. Read here so it resolves "
        "from .env consistently with MASKING_ENABLED; the masking engine otherwise reads "
        "it from the process environment (e.g. a container's environment block).",
    )
    FAZ_MASKING_ACCEPT_V1_TOKENS: bool = Field(
        default=False,
        description=(
            "Keep honouring v1 masking tokens on the way in. Closed by "
            "default since 2.15.1: the server has minted only v2 since 2.14.0, "
            "and a v1 token has no tag, so one a model re-cased decrypts to a "
            "different value instead of failing (a username's payload is "
            "case-sensitive). Set true only for a conversation that still "
            "holds 2.13 tokens; the server logs when it accepts one. While "
            "true, an unmarked address in an IP/MAC argument or filter "
            "clause is read as a v1 token as well, so an address typed there "
            "is replaced by a different one. The server cannot tell the two "
            "apart, so it logs no line per value and warns once at startup "
            "instead. While false the address goes to FortiAnalyzer as typed."
        ),
    )

    FAZ_MASK_DEVICE_IDENTITY: bool = Field(
        default=False,
        description="Also mask device-identity fields (devname, devid, sn, csf). "
        "Off by default: these identify the reporting estate, not people, and masking "
        "them costs the model its sense of which appliance saw what.",
    )
    FAZ_MAX_ACTIVE_LOG_SEARCHES: int = Field(
        default=4, ge=1, le=64, description="Concurrent LogView searches across all callers."
    )
    FAZ_MAX_ALL_DEVICES_SEARCH_HOURS: int = Field(
        default=744,
        ge=1,
        description="Maximum LogView window for omitted devices and All_* groups.",
    )
    FAZ_MAX_LOG_SEARCH_HOURS: int = Field(
        default=2184, ge=1, description="Maximum LogView window for a single device."
    )
    FAZ_MAX_RESULT_BYTES: int = Field(
        default=524_288,
        ge=0,
        description="Hard cap on the serialised size of one tool result, after masking. "
        "Above it the call returns a RESULT_TOO_LARGE error (a write that already ran "
        "returns a small success marker). 0 disables the cap; negative is rejected.",
    )
    # Skills layer (RFC #44) — additive, off by default
    FAZ_SKILLS_ENABLED: bool = Field(
        default=False,
        description="Register the fortianalyzer_skill dispatcher tool (beta). "
        "Off by default; no behavior change unless enabled.",
    )

    # posture_health skill thresholds. Policy, not fact: the operator sets them.
    FAZ_POSTURE_MIN_FOS: str = Field(
        default="",
        description="Minimum FortiOS version for the posture_health firmware check, e.g. "
        "7.4.4 (major.minor[.patch], optional v and build suffix). Empty (default) turns "
        "the check off; it then reports unknown, never pass.",
    )
    FAZ_POSTURE_LOG_WARN_HOURS: int = Field(
        default=6,
        ge=1,
        le=8760,
        description="posture_health: a device whose newest log is older than this is warn.",
    )
    FAZ_POSTURE_LOG_FAIL_HOURS: int = Field(
        default=24,
        ge=1,
        le=8760,
        description="posture_health: a device whose newest log is older than this is fail "
        "(it has stopped logging). Must exceed FAZ_POSTURE_LOG_WARN_HOURS.",
    )
    FAZ_POSTURE_MAX_VERSION_SPREAD: int = Field(
        default=2,
        ge=1,
        le=50,
        description="posture_health: most distinct FortiOS major.minor releases across the "
        "fleet before the version-spread check warns.",
    )
    FAZ_POSTURE_LICENSE_WARN_DAYS: int = Field(
        default=30,
        ge=0,
        le=3650,
        description="posture_health: an IOC licence expiring within this many days is warn "
        "(an expired one is fail).",
    )

    # posture_security skill (#27). Policy, not fact: the operator sets them.
    FAZ_POSTURE_MGMT_PORTS: Annotated[list[int], NoDecode] = Field(
        default_factory=lambda: [22, 23, 3389, 445, 5900, 8443, 541, 10443],
        description="posture_security: destination ports counted as management or "
        "remote-access ports (comma-separated, 1-65535, at most 50). Default: SSH, Telnet, "
        "RDP, SMB, VNC, 8443, FGFM (541) and 10443 (a common FortiGate admin-sport). Add "
        "your own admin-sport. Empty turns the exposure check off (it reports skipped).",
    )
    FAZ_POSTURE_WATCH_COUNTRIES: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="posture_security: destination countries to watch for outbound accepted "
        "traffic, spelled as FortiAnalyzer logs them in dstcountry (comma-separated, at "
        "most 20, for example 'Russian Federation,China'; a name may not contain a comma). "
        "Empty (default) turns the "
        "check off (it reports skipped).",
    )
    FAZ_POSTURE_THREAT_FAIL_COUNT: int = Field(
        default=0,
        ge=0,
        description="posture_security: IPS events at critical or high severity, plus AV "
        "events, that were detected or passed rather than blocked: more than this is fail "
        "(default 0: any). Lower severities are warn.",
    )
    FAZ_POSTURE_TREND_WARN_PCT: float = Field(
        default=50.0,
        gt=0,
        le=100000,
        description="posture_security: a statistically significant rise of the deny rate or "
        "a threat count against the previous equal window of at least this percent is warn.",
    )
    FAZ_POSTURE_TREND_FAIL_PCT: float = Field(
        default=200.0,
        gt=0,
        le=100000,
        description="posture_security: a significant rise of at least this percent is fail. "
        "Must exceed FAZ_POSTURE_TREND_WARN_PCT.",
    )
    FAZ_POSTURE_SECURITY_WINDOW_HOURS: int = Field(
        default=24,
        ge=1,
        le=720,
        description="posture_security: window length in hours when the call names none.",
    )

    @field_validator("FAZ_POSTURE_MGMT_PORTS", "FAZ_POSTURE_WATCH_COUNTRIES", mode="before")
    @classmethod
    def _split_posture_list(cls, v: object) -> object:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @field_validator("FAZ_POSTURE_MGMT_PORTS")
    @classmethod
    def _check_posture_ports(cls, ports: list[int]) -> list[int]:
        if len(ports) > 50:
            raise ValueError("FAZ_POSTURE_MGMT_PORTS lists more than 50 ports")
        bad = [p for p in ports if not 1 <= p <= 65535]
        if bad:
            raise ValueError(f"FAZ_POSTURE_MGMT_PORTS has ports outside 1-65535: {bad}")
        return list(dict.fromkeys(ports))

    @field_validator("FAZ_POSTURE_WATCH_COUNTRIES")
    @classmethod
    def _check_posture_countries(cls, names: list[str]) -> list[str]:
        if len(names) > 20:
            raise ValueError("FAZ_POSTURE_WATCH_COUNTRIES lists more than 20 countries")
        bad = [n for n in names if not re.fullmatch(r"[A-Za-z][A-Za-z .'()-]{0,63}", n)]
        if bad:
            raise ValueError(
                f"FAZ_POSTURE_WATCH_COUNTRIES entries must be country names (letters, spaces, "
                f"dot, apostrophe, hyphen, parentheses; no comma): {bad}"
            )
        return list(dict.fromkeys(names))

    @model_validator(mode="after")
    def _check_posture_trend(self) -> "Settings":
        if self.FAZ_POSTURE_TREND_WARN_PCT >= self.FAZ_POSTURE_TREND_FAIL_PCT:
            raise ValueError(
                "FAZ_POSTURE_TREND_WARN_PCT must be less than FAZ_POSTURE_TREND_FAIL_PCT"
            )
        return self

    # Local snapshot providers are explicit opt-ins even when the enrichment gate is on.
    FAZ_ENRICH_DBIP: bool = False
    FAZ_ENRICH_DROP: bool = False
    FAZ_ENRICH_FEODO: bool = False
    FAZ_ENRICH_TOR: bool = False
    FAZ_ENRICH_MAXMIND: bool = False
    FAZ_ENRICH_IPINFO: bool = False

    # abuse_candidates skill (#29). Policy, not fact: the operator sets them.
    FAZ_ABUSE_WINDOW_HOURS: int = Field(
        default=168,
        ge=1,
        le=720,
        description="abuse_candidates: window length in hours when the call names none "
        "(default 168, seven days, so persistence reads as k of 7 days).",
    )
    FAZ_ABUSE_MIN_DENIED: int = Field(
        default=50,
        ge=1,
        le=1000000,
        description="abuse_candidates: denied traffic-log rows in the window below which a "
        "source is not ranked (counted exactly per candidate).",
    )
    FAZ_ABUSE_PERSISTENCE_SUBWINDOWS: int = Field(
        default=7,
        ge=3,
        le=24,
        description="abuse_candidates: the window is split into this many equal sub-windows "
        "to see in how many the source was denied. A sub-window is at least one hour, so "
        "a short window uses fewer.",
    )
    FAZ_ABUSE_BAND_HIGH: int = Field(
        default=60,
        ge=2,
        le=100,
        description="abuse_candidates: score (0-100) from which a candidate with at least "
        "two independent signal classes is high.",
    )
    FAZ_ABUSE_BAND_MEDIUM: int = Field(
        default=35,
        ge=1,
        le=99,
        description="abuse_candidates: score from which a candidate is medium. Must be "
        "below FAZ_ABUSE_BAND_HIGH.",
    )
    FAZ_ENRICH_ENABLED: bool = Field(
        default=True,
        description="Allow offline IP enrichment. Online sources need a separate opt-in.",
    )
    FAZ_ENRICH_DATA_DIR: str = Field(
        default="", description="Directory of operator-provided offline enrichment files."
    )
    FAZ_ENRICH_TIMEOUT: float = Field(
        default=10, gt=0, le=60, description="Seconds per enrichment provider batch."
    )
    FAZ_ENRICH_PER_MINUTE: int = Field(
        default=10,
        ge=1,
        le=10000,
        description="Per-provider token bucket for online lookups, charged per address.",
    )
    FAZ_ENRICH_DAILY_QUOTA: int = Field(
        default=100, ge=1, description="Online lookups per provider per UTC day."
    )

    FAZ_OWN_RANGES: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Additional own ranges for enrichment, combined with FAZ_ABUSE_OWN_RANGES.",
    )
    FAZ_ABUSE_OWN_RANGES: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="abuse_candidates: the MSSP's own public addresses or CIDRs, never "
        "candidates (comma-separated, at most 500; '@/path' reads a file, one address or CIDR per line).",
    )
    FAZ_ABUSE_CUSTOMER_RANGES: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="abuse_candidates: customers' public addresses or CIDRs, never "
        "candidates (comma-separated, at most 500; '@/path' reads a file, one address or CIDR per line).",
    )
    FAZ_ABUSE_PARTNER_RANGES: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="abuse_candidates: known partners' addresses or CIDRs, never "
        "candidates (comma-separated, at most 500; '@/path' reads a file, one address or CIDR per line).",
    )
    FAZ_ABUSE_ALLOWLIST: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="abuse_candidates: scanners to keep (external monitoring, own "
        "vulnerability scanners): addresses or CIDRs, never candidates (comma-separated, "
        "at most 500).",
    )
    FAZ_ABUSE_CDN_RANGES: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="abuse_candidates: CDN and cloud egress addresses or CIDRs the operator "
        "knows of, excluded as shared infrastructure (comma-separated, at most 500; '@/path' reads a file, one address or CIDR per line). An "
        "offline provider list (#32) adds to this.",
    )

    @field_validator(
        "FAZ_OWN_RANGES",
        "FAZ_ABUSE_OWN_RANGES",
        "FAZ_ABUSE_CUSTOMER_RANGES",
        "FAZ_ABUSE_PARTNER_RANGES",
        "FAZ_ABUSE_ALLOWLIST",
        "FAZ_ABUSE_CDN_RANGES",
        mode="before",
    )
    @classmethod
    def _split_abuse_ranges(cls, v: object) -> object:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @field_validator(
        "FAZ_OWN_RANGES",
        "FAZ_ABUSE_OWN_RANGES",
        "FAZ_ABUSE_CUSTOMER_RANGES",
        "FAZ_ABUSE_PARTNER_RANGES",
        "FAZ_ABUSE_ALLOWLIST",
        "FAZ_ABUSE_CDN_RANGES",
    )
    @classmethod
    def _check_abuse_ranges(cls, items: list[str], info: object) -> list[str]:
        from fortianalyzer_mcp.utils.ipcanon import parse_network

        name = getattr(info, "field_name", "range list")
        if len(items) > 500:
            raise ValueError(f"{name} lists more than 500 entries")
        out: list[str] = []
        for item in items:
            if item.startswith("@"):  # "@/path/ranges.txt": one address or CIDR per line
                out += _read_range_file(name, item[1:].strip())
                continue
            try:
                out.append(str(parse_network(item)))
            except ValueError as exc:
                raise ValueError(f"{name}: {item!r} is not an IP address or CIDR") from exc
        out = list(dict.fromkeys(out))
        if len(out) > ABUSE_RANGES_MAX_ENTRIES:
            raise ValueError(f"{name} holds more than {ABUSE_RANGES_MAX_ENTRIES} entries")
        return out

    @model_validator(mode="after")
    def _check_abuse_bands(self) -> "Settings":
        if self.FAZ_ABUSE_BAND_MEDIUM >= self.FAZ_ABUSE_BAND_HIGH:
            raise ValueError("FAZ_ABUSE_BAND_MEDIUM must be less than FAZ_ABUSE_BAND_HIGH")
        return self

    # abuse_candidates export (#30). Text only: nothing is ever written to a device.
    FAZ_EXPORT_UNMASKED: bool = Field(
        default=False,
        description="abuse_candidates export: with masking on, leave the export text unmasked. "
        "Default false: the export carries masking tokens and instructions. True lets real "
        "addresses leave the masking boundary (they reach the model and its logs), so set it "
        "only when the export is meant to be applied. Also permits plaintext handoff "
        "Markdown when investigate is called with unmasked_handoff=true.",
    )

    FAZ_EXPORT_NAME_PREFIX: str = Field(
        default="faz-abuse",
        description="abuse_candidates fortios_cli export: prefix of the address object and "
        "group names. Letters, digits, '-' and '_' only, at most 40 characters.",
    )

    @field_validator("FAZ_EXPORT_NAME_PREFIX")
    @classmethod
    def _check_export_prefix(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}", v):
            raise ValueError(
                "FAZ_EXPORT_NAME_PREFIX must be 1 to 40 characters: letters, digits, '-' and "
                "'_', starting with a letter or digit"
            )
        return v

    # vpn_health skill (#44). Policy, not fact: the operator sets them.
    FAZ_VPN_WINDOW_HOURS: int = Field(
        default=24,
        ge=1,
        le=720,
        description="vpn_health: window length in hours when the call names none.",
    )
    FAZ_VPN_FLAP_TRANSITIONS: int = Field(
        default=6,
        ge=2,
        le=1000,
        description="vpn_health: a tunnel is flapping when its up/down transitions in the "
        "window reach this count (6 is three down/up cycles).",
    )
    FAZ_VPN_LONG_DOWN_MINUTES: int = Field(
        default=15,
        ge=1,
        le=10080,
        description="vpn_health: a tunnel whose longest observed down period reaches this "
        "many minutes is degraded even if it is up now.",
    )
    FAZ_VPN_FAILURE_COUNT: int = Field(
        default=3,
        ge=1,
        le=100000,
        description="vpn_health: negotiation, DPD and rekey failures in the window at or "
        "above which a tunnel is degraded.",
    )
    FAZ_VPN_DIALUP_FAIL_RATE_PCT: int = Field(
        default=50,
        ge=1,
        le=100,
        description="vpn_health: dial-up failure rate (percent of attempts) at or above "
        "which a dial-up row is degraded, once attempts reach FAZ_VPN_DIALUP_MIN_ATTEMPTS.",
    )
    FAZ_VPN_DIALUP_MIN_ATTEMPTS: int = Field(
        default=10,
        ge=1,
        le=100000,
        description="vpn_health: dial-up attempts (successes plus failures) below which the "
        "failure rate is shown but not judged.",
    )
    FAZ_VPN_MAX_EVENT_ROWS: int = Field(
        default=5000,
        ge=1000,
        le=50000,
        description="vpn_health: most VPN event rows read per window (1000 per page). Over "
        "it the result is a bounded sample and says so.",
    )
    FAZ_VPN_COMPARE_MIN_COUNT: int = Field(
        default=30,
        ge=1,
        le=100000,
        description="vpn_health comparison: transitions in both windows below this are "
        "insufficient_data, never significant.",
    )
    FAZ_VPN_ADVPN_TUNNEL_PATTERNS: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="vpn_health: case-insensitive glob patterns (comma-separated, at most 50) "
        "naming ADVPN shortcut tunnels, e.g. 'spoke*_shortcut*'. The logs carry no field "
        "that marks a shortcut, so with none set no tunnel is reported as advpn-shortcut.",
    )
    FAZ_VPN_DIALUP_TUNNEL_PATTERNS: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="vpn_health: case-insensitive glob patterns (comma-separated, at most 50) "
        "naming dial-up IPsec tunnels, for dial-up events that carry no user field.",
    )

    @field_validator(
        "FAZ_VPN_ADVPN_TUNNEL_PATTERNS", "FAZ_VPN_DIALUP_TUNNEL_PATTERNS", mode="before"
    )
    @classmethod
    def _split_vpn_patterns(cls, v: object) -> object:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @field_validator("FAZ_VPN_ADVPN_TUNNEL_PATTERNS", "FAZ_VPN_DIALUP_TUNNEL_PATTERNS")
    @classmethod
    def _check_vpn_patterns(cls, items: list[str], info: object) -> list[str]:
        name = getattr(info, "field_name", "pattern list")
        if len(items) > 50:
            raise ValueError(f"{name} lists more than 50 patterns")
        if any(len(i) > 100 for i in items):
            raise ValueError(f"{name}: a pattern is longer than 100 characters")
        return list(dict.fromkeys(i.lower() for i in items))

    # auth_anomalies skill (#38). Policy, not fact: the operator sets them.
    FAZ_AUTH_WINDOW_HOURS: int = Field(
        default=24,
        ge=1,
        le=720,
        description="auth_anomalies: window length in hours when the call names none.",
    )
    FAZ_AUTH_BASELINE_HOURS: int = Field(
        default=720,
        ge=24,
        le=4320,
        description="auth_anomalies: length of the history before the window that decides "
        "whether a login country is new (default 30 days).",
    )
    FAZ_AUTH_MIN_FAILURES: int = Field(
        default=10,
        ge=2,
        le=100000,
        description="auth_anomalies: failures from one source or against one user below this "
        "are listed but never called a spray or brute force.",
    )
    FAZ_AUTH_SPRAY_MIN_USERS: int = Field(
        default=5,
        ge=2,
        le=1000,
        description="auth_anomalies: distinct usernames from one source at which failures "
        "(at least FAZ_AUTH_MIN_FAILURES) are a spray rather than a brute force.",
    )
    FAZ_AUTH_HALF_OPEN_MIN: int = Field(
        default=20,
        ge=2,
        le=100000,
        description="auth_anomalies: IKE failures with no user from one source at or above "
        "which the source is reported as half-open IKE (scan or DoS style).",
    )
    FAZ_AUTH_SUCCESS_WINDOW_MINUTES: int = Field(
        default=60,
        ge=1,
        le=1440,
        description="auth_anomalies: failures from a source count towards a success-after-"
        "failures finding when they fall this many minutes before the success.",
    )
    FAZ_AUTH_BASELINE_MIN_LOGINS: int = Field(
        default=3,
        ge=1,
        le=10000,
        description="auth_anomalies: successful logins with a country a user needs in the "
        "baseline before a new country can be called; fewer is insufficient_baseline.",
    )
    FAZ_AUTH_MAX_EVENT_ROWS: int = Field(
        default=5000,
        ge=1000,
        le=50000,
        description="auth_anomalies: most event rows read per read (1000 per page). Over it "
        "the read is incomplete and says so.",
    )
    FAZ_AUTH_MGMT_RANGES: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="auth_anomalies: addresses or CIDRs FortiGate admin logins are expected "
        "from (comma-separated, at most 100). Empty: the admin check is skipped.",
    )

    @field_validator("FAZ_AUTH_MGMT_RANGES", mode="before")
    @classmethod
    def _split_auth_ranges(cls, v: object) -> object:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @field_validator("FAZ_AUTH_MGMT_RANGES")
    @classmethod
    def _check_auth_ranges(cls, items: list[str]) -> list[str]:
        from fortianalyzer_mcp.utils.ipcanon import parse_network

        if len(items) > 100:
            raise ValueError("FAZ_AUTH_MGMT_RANGES lists more than 100 entries")
        out: list[str] = []
        for item in items:
            try:
                out.append(str(parse_network(item)))
            except ValueError as exc:
                raise ValueError(
                    f"FAZ_AUTH_MGMT_RANGES: {item!r} is not an IP address or CIDR"
                ) from exc
        return list(dict.fromkeys(out))

    @field_validator("FAZ_POSTURE_MIN_FOS")
    @classmethod
    def _check_posture_min_fos(cls, value: str) -> str:
        from fortianalyzer_mcp.utils.fos_version import parse_fos_version

        value = value.strip()
        if value and parse_fos_version(value) is None:
            raise ValueError(
                f"FAZ_POSTURE_MIN_FOS {value!r} is not a FortiOS version: use major.minor[.patch], "
                "for example 7.4.4"
            )
        return value

    @model_validator(mode="after")
    def _check_posture_hours(self) -> "Settings":
        if self.FAZ_POSTURE_LOG_WARN_HOURS >= self.FAZ_POSTURE_LOG_FAIL_HOURS:
            raise ValueError(
                "FAZ_POSTURE_LOG_WARN_HOURS must be less than FAZ_POSTURE_LOG_FAIL_HOURS"
            )
        return self

    # Write policy (see fortianalyzer_mcp.write_policy)
    FAZ_READ_ONLY: bool = Field(
        default=False,
        description="Deny every write tool (create, update, delete, acknowledge). Off by default.",
    )
    FAZ_WRITE_POLICY: str = Field(
        default="",
        description="Per-write-tool access, 'pattern:mode,...'. Pattern is '*', a category "
        "(creates, updates, destructive) or a tool name; mode is allow, gate or deny. "
        "Unset: destructive tools deny, creates and updates allow.",
    )

    @field_validator("FAZ_WRITE_POLICY")
    @classmethod
    def _check_write_policy(cls, value: str) -> str:
        from fortianalyzer_mcp.write_policy import parse_rules

        _, errors = parse_rules(value)
        if errors:
            raise ValueError("; ".join(errors))
        return value

    FAZ_ALLOWED_ADOMS: str = Field(
        default="",
        description="ADOM allowlist, comma-separated, case-sensitive. Unset or '*': no "
        "restriction. A call naming any other ADOM is refused before it reaches FortiAnalyzer.",
    )
    FAZ_DENIED_ADOMS: str = Field(
        default="",
        description="ADOM denylist, comma-separated, case-sensitive. Wins over FAZ_ALLOWED_ADOMS.",
    )

    @field_validator("FAZ_ALLOWED_ADOMS", "FAZ_DENIED_ADOMS")
    @classmethod
    def _check_adom_lists(cls, value: str, info: object) -> str:
        from fortianalyzer_mcp.adom_scope import parse_adoms

        _, errors = parse_adoms(value, getattr(info, "field_name", ""))
        if errors:
            raise ValueError("; ".join(errors))
        return value

    # Multi-ADOM fan-out (skills/fanout.py, docs/fanout.md)
    FAZ_ALLOW_ALL_ADOMS: bool = Field(
        default=False,
        description="Let a skill's adoms='*' run over every ADOM the appliance lists when no "
        "FAZ_ALLOWED_ADOMS is set. Off by default: customer data from every ADOM then enters "
        "one model context, which is an explicit operator choice. Ignored when an allowlist "
        "is set (the allowlist bounds '*').",
    )
    FAZ_FANOUT_MAX_ADOMS: int = Field(
        default=25,
        ge=1,
        le=200,
        description="Most ADOMs one fan-out call runs. An explicit adoms list over it is "
        "refused; an '*' expansion over it runs the first ones by name and reports the rest "
        "under adoms_skipped.",
    )
    FAZ_FANOUT_ADOM_CONCURRENCY: int = Field(
        default=2,
        ge=1,
        le=8,
        description="ADOMs one fan-out call runs at the same time. Every log search still "
        "takes one of the process-wide logsearch slots (LOGSEARCH_CONCURRENCY_LIMIT), so "
        "this bounds the ADOMs, not the searches.",
    )
    FAZ_FANOUT_ADOM_TIMEOUT: int = Field(
        default=300,
        ge=10,
        le=3600,
        description="Seconds one ADOM may take inside a fan-out before it becomes a gap "
        "marker (its running searches are cancelled).",
    )
    FAZ_FANOUT_QUERY_BUDGET: int = Field(
        default=150,
        ge=10,
        le=2000,
        description="Estate-wide FortiAnalyzer call budget of one fan-out call, shared by "
        "every ADOM it runs. Split evenly; an ADOM that does not fit is skipped and "
        "reported under adoms_skipped, never silently dropped.",
    )

    # Per-call audit log (audit.py, docs/audit.md)
    FAZ_AUDIT_LOG: str = Field(
        default="",
        description="Audit log sink: 'stderr', 'stdout' (HTTP only: stdout is the protocol "
        "channel under stdio) or a file path. One JSON line per tool call, never arguments' "
        "values or results. Unset (default): no audit, every output unchanged.",
    )
    FAZ_AUDIT_LOG_MAX_BYTES: int = Field(
        default=10_485_760,
        ge=4096,
        description="Size at which an audit log file rotates.",
    )
    FAZ_AUDIT_LOG_BACKUPS: int = Field(
        default=5,
        ge=1,
        le=100,
        description="Rotated audit log files kept (the oldest is deleted).",
    )
    FAZ_AUDIT_IDENTITY_HEADER: str = Field(
        default="",
        description="HTTP header a gateway sets to the caller's identity; recorded in the "
        "audit line as sent. Unset: the identity is 'unknown'.",
    )
    FAZ_AUDIT_TRUST_IDENTITY_HEADER: bool = Field(
        default=False,
        description="Record the identity header as trust 'gateway' instead of 'unverified'. "
        "Asserts that a gateway in front strips any client-supplied copy of the header and "
        "sets it itself. Needs FAZ_AUDIT_IDENTITY_HEADER.",
    )
    FAZ_AUDIT_REQUIRED_FOR_WRITES: bool = Field(
        default=False,
        description="Refuse a write (AUDIT_UNAVAILABLE) whose intent record cannot be written "
        "before it runs. Needs FAZ_AUDIT_LOG. Off: a failing sink never stops a write.",
    )

    @field_validator("FAZ_AUDIT_LOG")
    @classmethod
    def _check_audit_log(cls, value: str) -> str:
        value = value.strip()
        if "\x00" in value:
            raise ValueError("FAZ_AUDIT_LOG contains a NUL character")
        if value.lower() in ("stderr", "stdout"):
            return value.lower()
        if value and Path(value).expanduser().is_dir():
            raise ValueError("FAZ_AUDIT_LOG is a directory: give a file path, stderr or stdout")
        return value

    @field_validator("FAZ_AUDIT_IDENTITY_HEADER")
    @classmethod
    def _check_audit_header(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"[A-Za-z0-9-]{1,64}", value):
            raise ValueError("FAZ_AUDIT_IDENTITY_HEADER is not an HTTP header name")
        if value.lower() in {
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
            "api-key",
            "x-auth-token",
            "x-access-token",
            "mcp-session-id",
        }:
            raise ValueError("FAZ_AUDIT_IDENTITY_HEADER cannot be a credential header")
        return value

    @model_validator(mode="after")
    def _check_audit_required(self) -> "Settings":
        if self.FAZ_AUDIT_REQUIRED_FOR_WRITES and not self.FAZ_AUDIT_LOG:
            raise ValueError("FAZ_AUDIT_REQUIRED_FOR_WRITES needs FAZ_AUDIT_LOG to be set")
        if self.FAZ_AUDIT_TRUST_IDENTITY_HEADER and not self.FAZ_AUDIT_IDENTITY_HEADER:
            raise ValueError("FAZ_AUDIT_TRUST_IDENTITY_HEADER needs FAZ_AUDIT_IDENTITY_HEADER")
        if self.FAZ_AUDIT_LOG == "stdout" and self.MCP_SERVER_MODE == "stdio":
            raise ValueError("FAZ_AUDIT_LOG=stdout would corrupt the stdio protocol: use stderr")
        return self

    # Logging Configuration
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Logging level",
    )

    LOG_FILE: Path | None = Field(
        default=None,
        description="Log file path (if file logging enabled)",
    )

    LOG_FORMAT: str = Field(
        default="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        description="Log message format",
    )

    # Report Output Security
    FAZ_ALLOWED_OUTPUT_DIRS: str | None = Field(
        default=None,
        description="Comma-separated list of allowed output directories for reports and PCAPs. "
        "No defaults — file output is disabled until explicitly configured. "
        "Example: FAZ_ALLOWED_OUTPUT_DIRS=~/Downloads",
    )

    # Testing Configuration
    TEST_ADOM: str = Field(
        default="root",
        description="ADOM to use for integration tests",
    )

    TEST_DEVICE: str | None = Field(
        default=None,
        description="Device name for device-specific tests",
    )

    TEST_SKIP_WRITE_TESTS: bool = Field(
        default=False,
        description="Skip write operations in tests",
    )

    @field_validator("MCP_ALLOWED_HOSTS", "MCP_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_allowed_hosts(cls, v: object) -> object:
        """Parse an allowed-hosts or allowed-origins list from a comma-separated
        string or JSON array."""
        if isinstance(v, str):
            s = v.strip()
            if not s:
                return []
            if s.startswith("["):
                try:
                    return json.loads(s)
                except ValueError:
                    pass
            return [h.strip() for h in s.split(",") if h.strip()]
        return v

    @field_validator("FORTIANALYZER_HOST")
    @classmethod
    def validate_host(cls, v: str) -> str:
        """Validate FortiAnalyzer host."""
        if not v:
            raise ValueError("FORTIANALYZER_HOST cannot be empty")
        # Remove protocol if present
        v = v.replace("https://", "").replace("http://", "")
        # Remove trailing slash
        v = v.rstrip("/")
        return v

    @field_validator("LOG_FILE")
    @classmethod
    def validate_log_file(cls, v: Path | None) -> Path | None:
        """Ensure log directory exists."""
        if v is not None:
            v.parent.mkdir(parents=True, exist_ok=True)
        return v

    @property
    def has_token_auth(self) -> bool:
        """Check if API token authentication is configured."""
        return self.FORTIANALYZER_API_TOKEN is not None

    @property
    def has_session_auth(self) -> bool:
        """Check if session-based authentication is configured."""
        return self.FORTIANALYZER_USERNAME is not None and self.FORTIANALYZER_PASSWORD is not None

    @property
    def base_url(self) -> str:
        """Get FortiAnalyzer base URL."""
        return f"https://{self.FORTIANALYZER_HOST}/jsonrpc"

    def configure_logging(self) -> None:
        """Configure application logging based on settings."""
        # Set log level
        log_level = getattr(logging, self.LOG_LEVEL)

        # Configure root logger
        logging.basicConfig(
            level=log_level,
            format=self.LOG_FORMAT,
            handlers=self._get_log_handlers(),
        )

        # Set httpx2 logging to WARNING to reduce noise. mcp 2.x uses
        # httpx2, which logs under its own name, not "httpx".
        logging.getLogger("httpx2").setLevel(logging.WARNING)
        # Set pyFMG logging based on our log level
        logging.getLogger("pyFMG").setLevel(log_level)

    def _get_log_handlers(self) -> list[logging.Handler]:
        """Get configured log handlers."""
        handlers: list[logging.Handler] = []

        # Console handler (always enabled)
        console_handler = logging.StreamHandler()
        console_handler.setLevel(getattr(logging, self.LOG_LEVEL))
        console_handler.setFormatter(_LogSafeFormatter(self.LOG_FORMAT))
        handlers.append(console_handler)

        # File handler (if configured)
        if self.LOG_FILE:
            file_handler = logging.FileHandler(self.LOG_FILE)
            file_handler.setLevel(getattr(logging, self.LOG_LEVEL))
            file_handler.setFormatter(_LogSafeFormatter(self.LOG_FORMAT))
            handlers.append(file_handler)

        return handlers


def _check_env_file_permissions() -> None:
    """Warn if .env files have overly permissive permissions."""
    logger = logging.getLogger(__name__)
    for env_file in _PROJECT_ROOT.glob(".env*"):
        if env_file.is_file() and not env_file.name.endswith(".example"):
            try:
                file_stat = env_file.stat()
                mode = file_stat.st_mode
                # Warn if group or other can read
                if mode & (stat.S_IRGRP | stat.S_IROTH):
                    logger.warning(
                        f"Security: {env_file.name} is readable by group/others "
                        f"(mode {oct(mode & 0o777)}). Run: chmod 600 {env_file}"
                    )
            except OSError:
                pass


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance.

    Returns:
        Settings instance with configuration from environment

    Raises:
        ValidationError: If required settings are missing or invalid
    """
    _check_env_file_permissions()
    try:
        # Required fields (FORTIANALYZER_HOST) come from the environment at
        # runtime; pydantic-settings raises if they are missing.
        return Settings()  # type: ignore[call-arg]
    except ValidationError as exc:
        if not _ENV_FILE.exists():
            exc.add_note(
                f"No .env file was read: {_ENV_FILE} does not exist. That path is derived "
                "from the package location, so it only resolves in a source checkout or an "
                "editable install (pip install -e .); a .env in the working directory is "
                "not read either. Set the variables in the environment instead."
            )
        raise
