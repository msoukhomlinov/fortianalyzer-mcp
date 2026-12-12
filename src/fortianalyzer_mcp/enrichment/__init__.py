"""Shared, default-offline IP enrichment. The only provider entry point is enrich()."""

import asyncio
import hashlib
import os
import re
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_network
from typing import Any, Protocol

from fortianalyzer_mcp import audit
from fortianalyzer_mcp.utils.config import get_settings
from fortianalyzer_mcp.utils.ipcanon import parse_address, parse_network

IP = IPv4Address | IPv6Address


class Provider(Protocol):
    """Trusted local adapter. Its lookup accepts canonical public addresses only."""

    @property
    def name(self) -> str: ...
    @property
    def kind(self) -> str: ...
    @property
    def data(self) -> str: ...
    @property
    def licence_note(self) -> str: ...
    @property
    def attribution(self) -> str: ...
    def enabled(self) -> bool: ...
    async def lookup(self, ips: list[IP]) -> dict[IP, dict[str, Any]]: ...


# Special-purpose blocks that can pass is_global on supported Python versions.
_SPECIAL = tuple(
    ip_network(cidr)
    for cidr in (
        "192.0.0.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.175.48.0/24",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "2620:4f:8000::/48",
        "3fff::/20",
    )
)
_UNICAST = ip_network("2000::/3")


def _classify(raw: str, excluded: tuple[Any, ...]) -> tuple[IP | None, str]:
    if not isinstance(raw, str):
        return None, "invalid"
    try:
        ip = parse_address(raw)
    except ValueError:
        return None, "invalid"
    # Keep mapped input distinct from a separate public IPv4 row in the same batch.
    if isinstance(ip, IPv4Address) and ":" in raw:
        return IPv6Address(raw.strip(" ")), "private"
    if (
        not ip.is_global
        or ip.is_multicast
        or ip.is_reserved
        or (isinstance(ip, IPv6Address) and ip not in _UNICAST)
        or any(ip in block for block in _SPECIAL)
    ):
        return ip, "private"
    if any(ip in block for block in excluded):
        return ip, "own_range"
    return ip, "public"


# Cache only projected, tenant-independent results. Partition even the hit count by ADOM.
_SECRET = secrets.token_bytes(32)
_CACHE: OrderedDict[bytes, tuple[float, dict[str, Any]]] = OrderedDict()
_CACHE_LIMIT = 4096
_DAY = 86400


def _key(provider: Provider, adom: str, ip: IP) -> bytes:
    scope = (adom, provider.name, provider.kind, getattr(provider, "cache_version", ""))
    return hashlib.blake2b(repr(scope).encode() + ip.packed, key=_SECRET, digest_size=24).digest()


@dataclass
class _Bucket:
    tokens: float
    updated: float
    day: int
    used: int = 0


_BUCKETS: dict[str, _Bucket] = {}


def _reserve(provider: Provider, requested: int) -> int:
    """Charge before awaiting a lookup. All ADOMs share the provider limit."""
    settings = get_settings()
    rate = settings.FAZ_ENRICH_PER_MINUTE
    quota = settings.FAZ_ENRICH_DAILY_QUOTA
    now = time.monotonic()
    day = int(time.time() // _DAY)
    bucket = _BUCKETS.setdefault(provider.name, _Bucket(rate, now, day))
    if day > bucket.day:
        bucket.day, bucket.used = day, 0
    bucket.tokens = min(rate, bucket.tokens + (now - bucket.updated) * rate / 60)
    bucket.updated = now
    granted = min(requested, int(bucket.tokens), max(0, quota - bucket.used))
    bucket.tokens -= granted
    bucket.used += granted
    return granted


def _disabled(provider: Provider) -> str | None:
    if not get_settings().FAZ_ENRICH_ENABLED:
        return "disabled"
    if provider.kind != "offline":
        if provider.kind not in ("online_keyless", "online_keyed"):
            return "disabled"
        flag = f"FAZ_ENRICH_{provider.name.upper()}"
        # Global and offline settings are never an online opt-in.
        if flag in type(get_settings()).model_fields or os.getenv(flag, "").lower() != "true":
            return "disabled"
        if provider.kind == "online_keyed" and not os.getenv(flag + "_KEY", "").strip():
            return "not_configured"
    if provider.enabled():
        return None
    reason = getattr(provider, "disabled_reason", "")
    return (
        reason
        if reason
        in {
            "missing_file",
            "invalid_file",
            "unavailable",
            "not_configured",
            "missing_dependency",
            "licence_required",
            "stale",
        }
        else "disabled"
    )


def _project(row: Any) -> dict[str, Any]:
    """Only typed scalar facts survive. Drop ranges, hostnames, links and unknown fields."""
    if not isinstance(row, dict) or len(row) > 32:
        return {}
    projected: dict[str, Any] = {}
    for key in ("country", "country_code", "asn_org", "source", "list_date"):
        if key in row:
            value = row[key]
            if not isinstance(value, str) or len(value) > 160:
                return {}
            projected[key] = "".join(c for c in value if c.isprintable()).strip()
    if "country_code" in projected and not re.fullmatch("[A-Z]{2}", projected["country_code"]):
        return {}
    if "list_date" in projected and not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}", projected["list_date"]
    ):
        return {}
    for key in ("member", "stale", "deletion_due"):
        if key in row:
            if type(row[key]) is not bool:
                return {}
            projected[key] = row[key]
    for key, upper in (("asn", 2**32 - 1), ("prefix_length", 128)):
        if key in row:
            if type(row[key]) is not int or not 0 <= row[key] <= upper:
                return {}
            projected[key] = row[key]
    return projected


async def _lookup(
    provider: Provider, ips: list[IP], adom: str, out: dict[str, Any]
) -> dict[IP, dict[str, Any]]:
    name = provider.name
    online = provider.kind != "offline"
    keys = {ip: _key(provider, adom, ip) for ip in ips}
    answers = {}
    for ip, key in keys.items():
        cached = _CACHE.get(key)
        if cached and cached[0] > time.monotonic():
            answers[ip] = cached[1].copy()
            _CACHE.move_to_end(key)
    out["cache_hits"] += len(answers)
    pending = [ip for ip in ips if ip not in answers]
    if online:
        granted = _reserve(provider, len(pending))
        exhausted = granted < len(pending)
        out["quota_state"][name] = "provider_quota_exhausted" if exhausted else "ok"
        for ip in pending[granted:]:
            answers[ip] = {"error": "provider_quota_exhausted"}
        pending = pending[:granted]
    if not pending:
        return answers
    audit.note_provider(name)
    try:
        response = await asyncio.wait_for(
            provider.lookup(pending.copy()), get_settings().FAZ_ENRICH_TIMEOUT
        )
    except TimeoutError:
        response, error = {}, "provider_timeout"
    except Exception:
        # Adapter exceptions may contain credentials, query text, or customer data.
        response, error = {}, "provider_failed"
    else:
        error = "invalid_response"
    if not isinstance(response, dict) or len(response) > len(pending):
        response = {}
    ttl: float = _DAY if provider.data == "reputation" else 7 * _DAY
    if provider.data == "list_membership" and not online:
        ttl = float("inf")
    for ip in pending:
        row = _project(response.get(ip))
        if not row:
            answers[ip] = {"error": error}
            continue
        answers[ip] = row
        _CACHE[keys[ip]] = (time.monotonic() + ttl, row.copy())
        if len(_CACHE) > _CACHE_LIMIT:
            _CACHE.popitem(last=False)
    return answers


async def enrich(
    ips: list[str], *, providers: list[Provider], adom: str, selected: list[str] | None = None
) -> dict[str, Any]:
    """Classify plaintext after argument unmasking. Preserve order, including duplicate inputs."""
    if len(ips) > 100:
        raise ValueError("at most 100 addresses per call")
    settings = get_settings()
    excluded = tuple(
        parse_network(item)
        for item in settings.FAZ_OWN_RANGES
        + settings.FAZ_ABUSE_OWN_RANGES
        + settings.FAZ_ABUSE_CUSTOMER_RANGES
    )
    classified = [_classify(value, excluded) for value in ips]
    public = list(
        dict.fromkeys(ip for ip, kind in classified if ip is not None and kind == "public")
    )
    out: dict[str, Any] = {
        "rows": [],
        "providers_used": [],
        "attribution": [],
        "cache_hits": 0,
        "quota_state": {},
        "disabled": {},
    }
    results: dict[IP, dict[str, Any]] = {ip: {} for ip in public}
    for provider in providers:
        name = provider.name
        if selected is not None and name not in selected:
            continue
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,48}", name):
            raise ValueError("invalid provider identifier")
        try:
            reason = _disabled(provider)
        except Exception:
            reason = "unavailable"
        if reason:
            out["disabled"][name] = reason
            continue
        if not public:
            continue
        out["providers_used"].append(name)
        if provider.attribution and provider.attribution not in out["attribution"]:
            out["attribution"].append(provider.attribution)
        try:
            values = await _lookup(provider, public, adom, out)
        except Exception:
            values = {ip: {"error": "provider_failed"} for ip in public}
        for address, value in values.items():
            results[address][name] = value
    missing = None if out["providers_used"] else "no_provider"
    for ip, kind in classified:
        out["rows"].append(
            {
                "ip": str(ip) if ip is not None else None,
                "classification": kind,
                "not_enriched_reason": kind if kind != "public" else missing,
                "results": results[ip] if kind == "public" and ip is not None else {},
            }
        )
    return out
