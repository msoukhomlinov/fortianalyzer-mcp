"""Geo drift with explicit denominators and offline-only ASN lookups."""

from collections import Counter
from typing import Any

from fortianalyzer_mcp.enrichment import enrich
from fortianalyzer_mcp.enrichment.providers import offline_providers
from fortianalyzer_mcp.skills.abuse_candidates import Nets
from fortianalyzer_mcp.skills.models import CompareEntityMetric, CompareWindowsParams
from fortianalyzer_mcp.utils.config import get_settings


def _aggregate(window: Counter[Any], mapped: dict[str, int]) -> Counter[int]:
    counts: Counter[int] = Counter()
    for ip, n in window.items():
        if ip in mapped:
            counts[mapped[ip]] += n
    return counts


async def drift(
    rankings: list[CompareEntityMetric],
    params: CompareWindowsParams,
    adom: str,
    samples: list[list[dict[str, Any]]],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    gaps: list[str] = []
    credits: list[str] = []
    result = {
        "findings": findings,
        "gaps": gaps,
        "attribution": credits,
        "min_count": params.min_count,
        "min_share_pct": params.min_share_pct,
        "scope": "FortiView rankings cover all traffic. WAN samples use up to 500 accepted traffic rows per window and require the corresponding interface role. Geography is an estimate.",
    }

    def changes(
        dimension: str,
        basis: str,
        before: Counter[Any],
        after: Counter[Any],
        verified: set[Any] | None = None,
        **metadata: Any,
    ) -> None:
        for status, present, other in (("new", after, before), ("vanished", before, after)):
            total = present.total()
            for key, n in present.items():
                if (
                    key in other
                    or n < params.min_count
                    or (verified is not None and key not in verified)
                ):
                    continue
                share = 100 * n / total
                if share >= params.min_share_pct:
                    findings.append(
                        {
                            dimension: key,
                            "basis": basis,
                            "status": status,
                            "count": n,
                            "share_pct": round(share, 4),
                            **metadata,
                        }
                    )

    ip_rankings: list[tuple[str, Counter[Any], Counter[Any]]] = []
    for side in ("src", "dst"):
        direction = "accepted inbound" if side == "src" else "accepted outbound"
        for key in (side + "country", side + "ip"):
            b, a = [
                Counter(
                    r[key]
                    for r in page
                    if r.get(side + "intfrole") == "wan" and isinstance(r.get(key), str) and r[key]
                )
                for page in samples
            ]
            if not b or not a:
                gaps.append(f"{direction} {key} sample unavailable or empty")
            elif key.endswith("country"):
                changes(key, f"bounded {direction} WAN sample", b, a)
            else:
                ip_rankings.append(
                    (
                        f"{direction} WAN sample {key}",
                        Counter(dict(b.most_common(params.top_n))),
                        Counter(dict(a.most_common(params.top_n))),
                    )
                )

    by_name = {m.metric: m for m in rankings}
    cdn = Nets(get_settings().FAZ_ABUSE_CDN_RANGES)
    sources = [
        p
        for p in offline_providers()
        if p.kind == "offline" and p.name in {"dbip_asn", "maxmind_asn", "ipinfo"}
    ]
    for name in ("top_countries", "top_destinations", "top_sources"):
        metric = by_name.get(name)
        if (
            not metric
            or not metric.entities
            or metric.coverage != "covered"
            or "not_exact" in metric.caveats
        ):
            gaps.append(f"{name}: exact covered ranking unavailable")
            continue
        before, after = [
            Counter(
                {
                    r[metric.dimension]: r[side]
                    for r in metric.entities
                    if r["rank_" + side] is not None
                    and r[side] > 0
                    and isinstance(r[metric.dimension], str)
                }
            )
            for side in ("before", "after")
        ]
        if not before or not after:
            gaps.append(f"{name}: empty ranking")
            continue
        if name == "top_countries":
            verified = {
                r["dstcountry"]
                for r in metric.entities
                if r["is_exact"]
                and r["status"] in ("new", "vanished")
                and isinstance(r["dstcountry"], str)
            }
            changes(
                "dstcountry", "FortiGuard country share of top-N sessions", before, after, verified
            )
            if any(r["status"].startswith("unverified") for r in metric.entities):
                gaps.append("country absence unverified for some rows")
            continue
        ip_rankings.append((metric.dimension, before, after))

    for name, before, after in ip_rankings:
        ips = [ip for ip in dict.fromkeys([*before, *after]) if not cdn.hit(ip)]
        if not sources or not ips:
            gaps.append(f"{name}: no eligible ASN input")
            continue
        data = await enrich(ips, providers=sources, adom=adom)
        for credit in data["attribution"]:
            if credit not in credits:
                credits.append(credit)
        for source in data["providers_used"]:
            mapped: dict[str, int] = {}
            list_date = None
            for ip, row in zip(ips, data["rows"], strict=True):
                facts = row["results"].get(source, {})
                if (
                    row["classification"] == "public"
                    and facts.get("asn")
                    and facts.get("stale") is False
                ):
                    mapped[ip] = facts["asn"]
                    list_date = facts.get("list_date")

            b, a = _aggregate(before, mapped), _aggregate(after, mapped)
            if (
                not b
                or not a
                or any(
                    ip not in mapped and row["classification"] == "public"
                    for ip, row in zip(ips, data["rows"], strict=True)
                )
            ):
                gaps.append(f"{name}: incomplete or stale {source} mapping")
                continue
            changes(
                "asn",
                f"ASN of top-N {name} (mapped session share)",
                b,
                a,
                source=source,
                list_date=list_date,
                top_n=params.top_n,
            )
        if not data["providers_used"]:
            gaps.append(f"{name}: no local ASN provider")
    findings.sort(key=lambda r: -r["count"])
    return result
