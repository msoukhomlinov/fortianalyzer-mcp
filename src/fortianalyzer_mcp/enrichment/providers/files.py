"""Read operator-provided snapshots. No downloads, DNS or address-bearing output."""

import csv
import re
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from operator import itemgetter
from pathlib import Path
from stat import S_ISREG
from threading import Lock
from typing import Any, NamedTuple

from fortianalyzer_mcp.utils.ipcanon import parse_address, parse_network

type Values = tuple[str | None, int | None, str | None]
type Interval = tuple[int, int, Values]
type Index = dict[int, list[Interval]]

MAX_BYTES = 512 * 1024 * 1024
MAX_LINES = 5_000_000
MAX_LINE = 4096


def _asn(text: str) -> int:
    number = text.removeprefix("AS")
    if not re.fullmatch(r"[0-9]{1,10}", number) or not 0 < int(number) < 2**32:
        raise ValueError("invalid ASN")
    return int(number)


def _parse(name: str, row: list[str]) -> tuple[int, Interval]:
    country = number = org = None
    if name == "asn_drop":
        (value,) = row
        key = _asn(value)
        return 0, (key, key, (None, None, None))
    if name.startswith("dbip_"):
        first, last, *fields = row
        start, end = parse_address(first), parse_address(last)
        if start.version != end.version or int(start) > int(end):
            raise ValueError("invalid range")
    else:
        cidr, *fields = row
        if name in ("tor", "feodo") and "/" in cidr:
            raise ValueError("expected an individual address")
        net = parse_network(cidr)
        start, end = net.network_address, net.broadcast_address
        if start != parse_address(cidr.partition("/")[0]):
            raise ValueError("host bits in network")
    if name.endswith("_country"):
        (country,) = fields
    elif name.endswith("_asn"):
        number, org = fields
    elif name == "ipinfo":
        number, org, country = fields
    elif fields:
        raise ValueError("expected an address or network")
    if country is not None and not re.fullmatch("[A-Z]{2}", country):
        raise ValueError("invalid country code")
    if org is not None and (not org.strip() or len(org) > 160 or not org.isprintable()):
        raise ValueError("invalid ASN organisation")
    values = (country, _asn(number) if number is not None else None, org)
    return start.version, (int(start), int(end), values)


class FileVersion(NamedTuple):
    inode: int
    mtime_ns: int
    size: int
    ctime_ns: int


def version(path: Path) -> FileVersion:
    stat = path.stat()
    if not S_ISREG(stat.st_mode) or not 0 < stat.st_size <= MAX_BYTES:
        raise ValueError("expected a nonempty regular file")
    return FileVersion(stat.st_ino, stat.st_mtime_ns, stat.st_size, stat.st_ctime_ns)


# Serialise cold loads so concurrent requests cannot build copies of a large country file.
_locks: defaultdict[str, Lock] = defaultdict(Lock)
_indexes: dict[str, tuple["Snapshot", Index]] = {}


def load_index(name: str, path: Path, snapshot: FileVersion) -> Index:
    table: Index = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for number, line in enumerate(iter(lambda: stream.readline(MAX_LINE + 1), ""), 1):
            if number > MAX_LINES or len(line) > MAX_LINE:
                raise ValueError("snapshot exceeds line limits")
            if not line.strip() or line.startswith(("#", ";")):
                continue
            row = next(csv.reader([line], strict=True))
            if name == "drop":
                row[0] = row[0].partition(";")[0].strip()
            family, interval = _parse(name, row)
            table.setdefault(family, []).append(interval)
    if not table or version(path) != snapshot:
        raise ValueError("empty or changed snapshot")
    for intervals in table.values():
        intervals.sort(key=itemgetter(0))
        for i in range(1, len(intervals)):
            if intervals[i][0] <= intervals[i - 1][1]:
                raise ValueError("overlapping entries")
    return table


@dataclass(frozen=True)
class Snapshot:
    name: str
    path: Path
    version: FileVersion = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "version", version(self.path))
        if self.published > datetime.now(UTC).date():
            raise ValueError("future snapshot")

    @property
    def published(self) -> date:
        return datetime.fromtimestamp(self.version.mtime_ns / 1_000_000_000, UTC).date()

    def read(self) -> Index:
        with _locks[self.name]:
            cached = _indexes.get(self.name)
            if cached and cached[0] == self:
                return cached[1]
            table = load_index(self.name, self.path, self.version)
            _indexes[self.name] = (self, table)
            return table


def lookup(table: Index, family: int, key: int) -> dict[str, Any] | None:
    intervals = table.get(family, [])
    i = bisect_right(intervals, key, key=itemgetter(0)) - 1
    if i < 0 or intervals[i][1] < key:
        return None
    country, asn, org = intervals[i][2]
    result: dict[str, Any] = {}
    if country:
        result["country_code"] = country
    if asn:
        result.update(asn=asn, asn_org=org)
    return result
