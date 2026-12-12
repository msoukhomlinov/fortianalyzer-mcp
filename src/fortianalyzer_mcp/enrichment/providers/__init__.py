"""Operator-supplied offline snapshots for the shared enrichment gate (#32)."""

import asyncio
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from fortianalyzer_mcp.enrichment import IP, Provider
from fortianalyzer_mcp.enrichment.providers import files
from fortianalyzer_mcp.utils.config import get_settings

_DBIP = "IP Geolocation by DB-IP (https://db-ip.com)"
_MAXMIND = "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com."


@dataclass
class OfflineProvider:
    name: str
    data: str
    licence_note: str
    attribution: str
    kind = "offline"
    disabled_reason: str = "disabled"
    path: Path | None = None
    snapshot: files.Snapshot | None = None
    asn_file: files.Snapshot | None = None
    newer_release: date | None = None

    def enabled(self) -> bool:
        return self.snapshot is not None

    @property
    def cache_version(self) -> str:
        # Recheck age each UTC day even if the files have not changed.
        return str(
            (
                self.snapshot.version if self.snapshot else None,
                self.asn_file.version if self.asn_file else None,
                self.newer_release,
                datetime.now(UTC).date(),
            )
        )

    async def lookup(self, ips: list[IP]) -> dict[IP, dict[str, Any]]:
        if self.snapshot is None:
            return {}
        table = await asyncio.to_thread(self.snapshot.read)
        asns = await asyncio.to_thread(self.asn_file.read) if self.asn_file else None
        today = datetime.now(UTC).date()
        published = self.snapshot.published
        stale = (today - published).days > (7 if self.data == "list_membership" else 35)
        if self.asn_file:
            stale |= (today - self.asn_file.published).days > 35
        meta: dict[str, Any] = {
            "source": self.name,
            "list_date": published.isoformat(),
            "stale": stale,
        }
        if self.newer_release:
            meta["deletion_due"] = (today - self.newer_release).days >= 30
        results = {}
        for ip in ips:
            if asns is not None:
                record = files.lookup(asns, ip.version, int(ip))
                if not record:
                    results[ip] = meta.copy()  # no ASN mapping is not a negative list result
                    continue
                match = files.lookup(table, 0, record["asn"])
            else:
                match = files.lookup(table, ip.version, int(ip))
            if self.data == "list_membership":
                results[ip] = {**meta, "member": match is not None}
            else:
                results[ip] = {**meta, **(match or {})}
        return results


def offline_providers() -> list[Provider]:
    """Check configuration and file versions per call. Parse only after the privacy gate."""
    s = get_settings()
    dbip = "CC BY 4.0"
    mm = "GeoLite2 EULA, internal use only"
    sources = [
        (s.FAZ_ENRICH_DBIP, "dbip_country", "geo", dbip, _DBIP),
        (s.FAZ_ENRICH_DBIP, "dbip_asn", "asn", dbip, _DBIP),
        (s.FAZ_ENRICH_DROP, "drop", "list_membership", "Review DROP terms", "Spamhaus DROP"),
        (
            s.FAZ_ENRICH_DROP and s.FAZ_ENRICH_DBIP,
            "asn_drop",
            "list_membership",
            "Review DROP terms and CC BY 4.0",
            f"Spamhaus ASN-DROP, {_DBIP}",
        ),
        (s.FAZ_ENRICH_FEODO, "feodo", "list_membership", "CC0", "Feodo Tracker by abuse.ch"),
        (s.FAZ_ENRICH_TOR, "tor", "list_membership", "Terms unverified", "Tor Project exit list"),
        (s.FAZ_ENRICH_MAXMIND, "maxmind_country", "geo", mm, _MAXMIND),
        (s.FAZ_ENRICH_MAXMIND, "maxmind_asn", "asn", mm, _MAXMIND),
        (
            s.FAZ_ENRICH_IPINFO,
            "ipinfo",
            "geo",
            "Confirm commercial rights before use",
            "IPinfo Lite (https://ipinfo.io)",
        ),
    ]
    providers: list[Provider] = []
    for enabled, name, data, note, credit in sources:
        source = OfflineProvider(name, data, note, credit)
        providers.append(source)
        if not s.FAZ_ENRICH_ENABLED or not enabled:
            continue
        if not s.FAZ_ENRICH_DATA_DIR:
            source.disabled_reason = "not_configured"
            continue
        folder = Path(s.FAZ_ENRICH_DATA_DIR)
        path = folder / (name + (".txt" if data == "list_membership" else ".csv"))
        source.path = path
        try:
            snapshot = files.Snapshot(name, path)
            if name == "asn_drop":
                source.asn_file = files.Snapshot("dbip_asn", folder / "dbip_asn.csv")
            if name.startswith("maxmind_"):
                marker = path.with_suffix(".newer")
                if marker.exists():
                    if files.version(marker).size > 12:
                        raise ValueError("invalid release date")
                    with marker.open(encoding="ascii") as stream:
                        release = date.fromisoformat(stream.read(13).strip())
                    if snapshot.published < release <= datetime.now(UTC).date():
                        source.newer_release = release
            source.snapshot = snapshot
        except FileNotFoundError:
            source.disabled_reason = "missing_file"
        except (ValueError, OSError, OverflowError):
            source.disabled_reason = "invalid_file"
    return providers
