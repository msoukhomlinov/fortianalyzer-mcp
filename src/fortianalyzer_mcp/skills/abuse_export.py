"""Text exports of ``abuse_candidates`` (#30): list, feed, fortios_cli, csv. Read-only.

Pure rendering over the FINAL candidate structure (after finalisation), so the export and
the result can never disagree. Nothing here touches a device: the output is text for human
review, and every export says so. The exclusion engine is the one scoring uses
(``abuse_candidates.ExclusionRules``): an address inside any exclusion list, or that is not
public, is dropped here again and counted, whatever put it in the candidate list.

FortiOS assumptions, not verified on an appliance:

* address and address-group names: letters, digits, ``-`` and ``_``, at most 79 characters
  (names of ``firewall address``, ``address6``, ``addrgrp`` and ``addrgrp6`` share one limit
  and the address and group namespaces are shared);
* ``set subnet a.b.c.d/32`` (prefix form) is accepted next to the dotted netmask;
* ``comment`` is limited to 255 characters, so at most 200 are written;
* ``append member`` adds to a group's member list;
* an external connector IP threat feed is one entry per line (address, range or subnet) and
  ``#`` lines are comments.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from fortianalyzer_mcp.skills.models import AbuseCandidate, AbuseCandidatesResult
from fortianalyzer_mcp.utils.ipcanon import parse_address

STATEMENT = "review before applying; nothing was applied"
FORMATS = ("list", "feed", "fortios_cli", "csv")
BAND_RANK = {"high": 0, "medium": 1, "low": 2}
NAME_MAX = 79  # FortiOS firewall address / addrgrp name length (unverified, see module doc)
PREFIX_MAX = 40
DEFAULT_PREFIX = "faz-abuse"
COMMENT_MAX = 200
MEMBERS_PER_LINE = 50
CSV_COLUMNS = ("ip", "score", "confidence", "first_seen", "last_seen", "adoms", "reasons")


def safe_prefix(raw: str | None) -> str:
    """A prefix that keeps every derived name valid: ``[A-Za-z0-9_-]``, at most 40 characters."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", raw or "").strip("-_")[:PREFIX_MAX].strip("-_")
    return cleaned or DEFAULT_PREFIX


def safe_comment(text: str) -> str:
    """Comment text that needs no escaping inside double quotes in the FortiOS CLI."""
    cleaned = re.sub(r"[^A-Za-z0-9 .,:;_=/()+-]+", " ", text)
    return re.sub(r"\s+", " ", cleaned).strip()[:COMMENT_MAX]


def _denied_rows(c: AbuseCandidate) -> int | None:
    for s in c.signals:
        if s.id == "denied_sessions" and s.available:
            v = s.value.get("denied_rows")
            return v if isinstance(v, int) else None  # a measured 0 stays 0
    return None


def _seen(c: AbuseCandidate) -> tuple[str, str]:
    """First and last PRESENT persistence sub-window boundary (FAZ-local), '' when unmeasured."""
    for s in c.signals:
        if s.id == "persistence":
            rows = [r for r in s.value.get("subwindows", []) if r.get("state") == "present"]
            if rows:
                return str(rows[0]["window"]).split("|")[0], str(rows[-1]["window"]).split("|")[1]
    return "", ""


def evidence(c: AbuseCandidate) -> str:
    denied = _denied_rows(c)
    parts = [f"{c.band} score {c.score:g}"]
    if denied is not None:
        parts.append(f"denied {denied}")
    if c.classes_fired:
        parts.append("classes " + "+".join(c.classes_fired))
    return "; ".join(parts)


#: Final output gate: what may be written as an address or CIDR, and as an object name.
ENTRY_RE = re.compile(
    r"(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?|[0-9a-f:]{2,39}(?:/[0-9]{1,3})?)"
)
NAME_RE = re.compile(rf"[A-Za-z0-9][A-Za-z0-9_-]{{0,{PREFIX_MAX - 1}}}")


def _gate(e: Entry, omitted: dict[str, int]) -> bool:
    """True when the entry's text is a plain address or CIDR; else it is counted, not written."""
    if ENTRY_RE.fullmatch(e.text) and ENTRY_RE.fullmatch(
        f"{e.net.network_address}/{e.net.prefixlen}"
    ):
        return True
    omitted["invalid"] += 1
    return False


class Entry:
    """One exported line: a host or an aggregate, and the candidates behind it."""

    def __init__(self, net: Any, members: list[AbuseCandidate]) -> None:
        self.net = net
        self.members = members

    @property
    def text(self) -> str:
        n = self.net
        return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)

    @property
    def band(self) -> str:
        return max((m.band for m in self.members), key=lambda b: BAND_RANK[b])  # weakest


def _aggregate(entries: list[Entry]) -> tuple[list[Entry], int]:
    """Replace a /24 by one entry only when all 256 addresses are candidates (IPv4)."""
    by_net: dict[Any, list[Entry]] = {}
    for e in entries:
        if e.net.version == 4 and e.net.prefixlen == 32:
            block: ipaddress.IPv4Network | ipaddress.IPv6Network | None = ipaddress.ip_network(
                f"{e.net.network_address}/24", strict=False
            )
            by_net.setdefault(block, []).append(e)
    full = {b for b, es in by_net.items() if len(es) == 256}
    if not full:
        return entries, 0
    out: list[Entry] = []
    done: set[Any] = set()
    for e in entries:
        block = (
            ipaddress.ip_network(f"{e.net.network_address}/24", strict=False)
            if e.net.version == 4 and e.net.prefixlen == 32
            else None
        )
        if block in full:
            if block not in done:
                done.add(block)
                out.append(Entry(block, [m for x in by_net[block] for m in x.members]))
        else:
            out.append(e)
    return out, len(full)


def _cell(text: str) -> str:
    """A csv cell without control characters, and never starting like a spreadsheet formula."""
    text = re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", text).strip()
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def _csv(entries: list[Entry], adom: str) -> list[str]:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for e in entries:
        c = e.members[0]
        first, last = _seen(c)
        w.writerow(
            [e.text, f"{c.score:g}", c.band, first, last, adom, _cell(" | ".join(c.reasons))]
        )
    return buf.getvalue().rstrip("\n").split("\n")


def _cli(entries: list[Entry], prefix: str, now: datetime) -> list[str]:
    date = now.strftime("%Y-%m-%d")
    lines: list[str] = []
    groups: dict[str, list[str]] = {"": [], "6": []}
    for fam, section, field in (("", "address", "subnet"), ("6", "address6", "ip6")):
        ents = [e for e in entries if (e.net.version == 6) == bool(fam)]
        if not ents:
            continue
        lines.append(f"config firewall {section}")
        for i, e in enumerate(ents, 1):
            name = f"{prefix}{fam}-{i:03d}"
            groups[fam].append(name)
            what = (
                f"aggregate of {len(e.members)} candidates, weakest {e.band}"
                if e.net.prefixlen < e.net.max_prefixlen
                else evidence(e.members[0])
            )
            lines += [
                f'    edit "{name}"',
                f"        set {field} {e.net.network_address}/{e.net.prefixlen}",
                f'        set comment "{safe_comment(f"{what} {date}")}"',
                "    next",
            ]
        lines.append("end")
    for fam, section in (("", "addrgrp"), ("6", "addrgrp6")):
        names = groups[fam]
        if not names:
            continue
        lines += [f"config firewall {section}", f'    edit "{prefix}{fam}-grp"']
        for i in range(0, len(names), MEMBERS_PER_LINE):
            verb = "set" if i == 0 else "append"
            members = " ".join(f'"{n}"' for n in names[i : i + MEMBERS_PER_LINE])
            lines.append(f"        {verb} member {members}")
        lines += [
            f'        set comment "{safe_comment(f"abuse candidates {date}")}"',
            "    next",
            "end",
        ]
    return lines


def build_export(
    result: AbuseCandidatesResult,
    rules: Any,
    *,
    fmt: str,
    min_confidence: str,
    max_entries: int,
    aggregate: str,
    prefix: str | None,
    masking: str,
    now: datetime,
) -> dict[str, Any]:
    """The ``export`` object of the result. ``masking`` is off, masked or unmasked_by_setting."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    now = now.astimezone(UTC)
    used_prefix = safe_prefix(prefix)
    if not NAME_RE.fullmatch(used_prefix):  # cannot happen after safe_prefix; fail closed
        used_prefix = DEFAULT_PREFIX
    omitted = {"below_confidence": 0, "excluded": 0, "duplicate": 0, "invalid": 0}
    seen_ips: set[str] = set()
    entries: list[Entry] = []
    for c in result.candidates:
        if BAND_RANK[c.band] > BAND_RANK[min_confidence]:
            omitted["below_confidence"] += 1
            continue
        try:
            addr = parse_address(c.srcip)  # rebuilt from the integer: input text is never echoed
        except ValueError:
            omitted["invalid"] += 1
            continue
        if rules.reason(str(addr)) is not None:  # the scoring engine, asked again
            omitted["excluded"] += 1
            continue
        net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}")
        if str(net) in seen_ips:
            omitted["duplicate"] += 1
            continue
        seen_ips.add(str(net))
        entries.append(Entry(net, [c]))
    aggregated = 0
    if aggregate == "/24" and fmt != "csv":  # csv keeps per-address evidence
        entries, aggregated = _aggregate(entries)
    entries = [e for e in entries if _gate(e, omitted)]  # the last check before any text

    base: dict[str, Any] = {
        "format": fmt,
        "statement": STATEMENT,
        "generated_at": now.isoformat(),
        "min_confidence": min_confidence,
        "max_entries": max_entries,
        "omitted": omitted,
        "aggregated_blocks": aggregated,
        "name_prefix": used_prefix if fmt == "fortios_cli" else None,
        "masking": masking,
        "partial": result.partial,
    }
    if len(entries) > max_entries:
        return {
            **base,
            "status": "refused",
            "entries": 0,
            "qualifying": len(entries),
            "export_text": None,
            "export_header": [],
            "message": f"{len(entries)} entries qualify, over export_max_entries={max_entries}: "
            "nothing is exported and nothing was truncated. Raise export_max_entries, "
            "raise export_min_confidence or lower top_n.",
        }

    w = result.window
    header = [
        f"abuse_candidates export ({fmt})",
        f"generated: {now.isoformat()} (UTC)",
        f"source skill: abuse_candidates, adom {result.adom}",
        f"window: {w.get('start')} to {w.get('end')} (FAZ-local, timezone {w.get('timezone')})",
        f"confidence: {min_confidence} and above; entries: {len(entries)}; omitted: "
        f"{omitted['below_confidence']} below confidence, {omitted['excluded']} excluded, "
        f"{omitted['duplicate']} duplicate, {omitted['invalid']} invalid",
    ]
    if result.partial:
        header.append(
            "completeness: PARTIAL, not a full list of abusive sources "
            f"(discovery bounded: {bool(result.discovery.get('bounded'))}, coverage: "
            f"{result.coverage.get('status')}); see the result summary and warnings"
        )
    else:
        header.append("completeness: complete for the window read")
    if aggregated:
        header.append(f"{aggregated} /24 block(s) aggregated: every address in each is a candidate")
    if fmt == "csv":
        header.append("first_seen/last_seen are sub-window boundaries; empty when not measured")
    if masking == "masked":
        header.append(
            "addresses are masking tokens: this text cannot be applied as is. Ask the operator "
            "for the real list or for FAZ_EXPORT_UNMASKED=true"
        )
    header.append(STATEMENT)

    body: list[str]
    if not entries:
        body = []
    elif fmt == "csv":
        body = _csv(entries, result.adom)
    elif fmt == "fortios_cli":
        body = _cli(entries, used_prefix, now)
    else:
        body = [e.text for e in entries]
    lines = [f"# {h}" for h in header] + body
    return {
        **base,
        "status": "ready" if entries else "empty",
        "entries": len(entries),
        "export_header": header,
        "export_text": "\n".join(lines) + "\n",
        "message": None if entries else "no candidate qualifies; the text holds the header only",
    }
