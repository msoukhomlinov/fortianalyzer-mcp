"""Synthetic operator snapshots, never live lists. The privacy gate rejects fixture ranges."""

import os
import shutil
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

import pytest

from fortianalyzer_mcp.enrichment import enrich
from fortianalyzer_mcp.enrichment.providers import files, offline_providers
from fortianalyzer_mcp.utils.config import get_settings

DATA = Path(__file__).parent / "data" / "enrichment"
V4, V6, MISS = map(ip_address, ["192.0.2.1", "2001:db8::1", "198.51.100.10"])
FLAGS = ("DBIP", "DROP", "FEODO", "TOR", "MAXMIND", "IPINFO")


@pytest.fixture
def snapshots(tmp_path, monkeypatch):
    folder = shutil.copytree(DATA, tmp_path / "offline")
    for path in folder.iterdir():
        os.utime(path, None)
    settings = get_settings()
    monkeypatch.setattr(settings, "FAZ_ENRICH_ENABLED", True)
    monkeypatch.setattr(settings, "FAZ_ENRICH_DATA_DIR", str(folder))
    for name in FLAGS:
        monkeypatch.setattr(settings, f"FAZ_ENRICH_{name}", True)
    return folder


def provider(name):
    return next(p for p in offline_providers() if p.name == name)


@pytest.mark.parametrize("name", ["dbip_country", "maxmind_country", "ipinfo"])
async def test_country_and_range_boundaries(snapshots, name):
    start, end = ip_address("192.0.2.0"), ip_address("192.0.2.255")
    rows = await provider(name).lookup([start, end, V6, MISS])
    assert rows[start]["country_code"] == rows[end]["country_code"] == "AU"
    assert rows[V6]["country_code"] == "NZ"
    assert "country_code" not in rows[MISS]
    assert rows[start]["source"] == name and not rows[start]["stale"]
    assert rows[start]["list_date"] == datetime.now(UTC).date().isoformat()


@pytest.mark.parametrize("name", ["dbip_asn", "maxmind_asn", "ipinfo"])
async def test_asn(snapshots, name):
    rows = await provider(name).lookup([V4, V6, MISS])
    assert rows[V4]["asn"] == 64496 and rows[V4]["asn_org"] == "Example, Inc."
    assert rows[V6]["asn"] == 64497 and "asn" not in rows[MISS]


@pytest.mark.parametrize("name", ["drop", "asn_drop", "feodo", "tor"])
async def test_membership(snapshots, name):
    rows = await provider(name).lookup([V4, V6, MISS])
    assert rows[V4]["member"] is True
    assert rows[V6]["member"] is (name in {"drop", "tor"})
    if name == "asn_drop":
        assert "member" not in rows[MISS]  # no ASN mapping
    else:
        assert rows[MISS]["member"] is False


def age(path, days):
    stamp = (datetime.now(UTC) - timedelta(days=days)).timestamp()
    os.utime(path, (stamp, stamp))


@pytest.mark.parametrize(
    "name,filename,days",
    [
        ("dbip_country", "dbip_country.csv", 35),
        ("drop", "drop.txt", 7),
        ("asn_drop", "dbip_asn.csv", 35),
    ],
)
async def test_file_age(snapshots, name, filename, days):
    path = snapshots / filename
    age(path, days)
    assert (await provider(name).lookup([V4]))[V4]["stale"] is False
    age(path, days + 1)
    assert (await provider(name).lookup([V4]))[V4]["stale"] is True


async def test_maxmind_deletion_requires_evidence_of_newer_release(snapshots):
    path = snapshots / "maxmind_asn.csv"
    age(path, 60)
    assert "deletion_due" not in (await provider("maxmind_asn").lookup([V4]))[V4]
    for days in (29, 30):
        release = datetime.now(UTC).date() - timedelta(days=days)
        path.with_suffix(".newer").write_text(release.isoformat())
        row = (await provider("maxmind_asn").lookup([V4]))[V4]
        assert row["deletion_due"] is (days == 30) and row["stale"]
    assert path.exists()


async def test_sources_require_opt_in_and_handle_missing_files(snapshots, monkeypatch):
    for name in FLAGS:
        monkeypatch.setattr(get_settings(), f"FAZ_ENRICH_{name}", False)
    assert not any(p.enabled() for p in offline_providers())
    monkeypatch.setattr(get_settings(), "FAZ_ENRICH_DROP", True)
    (snapshots / "drop.txt").unlink()
    output = await enrich(["192.0.2.1"], adom="test", providers=offline_providers())
    assert output["disabled"]["drop"] == "missing_file"
    assert output["disabled"]["asn_drop"] == "disabled"


async def test_gate_and_source_attribution(snapshots, monkeypatch):
    def fail(*args):
        pytest.fail("Nonpublic addresses caused a file lookup")

    with monkeypatch.context() as patch:
        patch.setattr(files, "load_index", fail)
        result = await enrich([str(V4), str(V6)], adom="test", providers=offline_providers())
    assert not result["providers_used"]
    # This address has no mapping in the documentation-only fixtures.
    result = await enrich(["8.8.8.8"], adom="test", providers=offline_providers())
    assert len(result["providers_used"]) == 9
    for credit in ("https://db-ip.com", "https://www.maxmind.com", "https://ipinfo.io"):
        assert credit in str(result["attribution"])
    assert all("source" in r for r in result["rows"][0]["results"].values())


@pytest.mark.parametrize(
    "name,bad",
    [
        ("dbip_country.csv", "192.0.2.1,192.0.2.0,AU"),
        ("dbip_asn.csv", "192.0.2.0,192.0.2.10,64496,Exa\x01mple"),
        ("dbip_asn.csv", "192.0.2.0,192.0.2.10,64496," + "x" * 161),
        ("drop.txt", ";" + "x" * files.MAX_LINE + "\n192.0.2.0/24"),
        ("dbip_asn.csv", "192.0.2.0,192.0.2.1,4294967296,Example"),
        ("drop.txt", "192.0.2.0/24\n192.0.2.1"),
        ("drop.txt", "192.0.2.1/24"),
        ("tor.txt", "2001:db8::1%interface"),
        ("feodo.txt", "192.0.2.0/24"),
        ("ipinfo.csv", "192.0.2.0/24,64496,Example,xyz"),
    ],
)
async def test_bad_snapshot_isolated(snapshots, name, bad):
    (snapshots / name).write_text(bad)
    output = await enrich(["8.8.8.8"], adom="test", providers=offline_providers())
    row = output["rows"][0]["results"]
    assert row[name.split(".")[0]] == {"error": "provider_failed"}
    assert row["maxmind_country"]["source"] == "maxmind_country"
    assert str(snapshots) not in str(output)


async def test_atomic_replacement_invalidates_both_caches(snapshots):
    async def lookup():
        return await enrich(["8.8.8.8"], adom="test", providers=[provider("drop")])

    assert (await lookup())["cache_hits"] == 0
    assert (await lookup())["cache_hits"] == 1
    path = snapshots / "drop.txt"
    replacement = snapshots / "incoming"
    replacement.write_text("198.51.100.0/24\n")
    replacement.replace(path)
    assert (await lookup())["cache_hits"] == 0
    assert (await provider("drop").lookup([V4]))[V4]["member"] is False


async def test_file_and_line_count_limits(snapshots, monkeypatch):
    monkeypatch.setattr(files, "MAX_LINES", 1)
    output = await enrich(["8.8.8.8"], adom="test", providers=[provider("drop")])
    assert output["rows"][0]["results"]["drop"] == {"error": "provider_failed"}
    monkeypatch.setattr(files, "MAX_BYTES", 1)
    output = await enrich(["8.8.8.8"], adom="test", providers=[provider("drop")])
    assert output["disabled"] == {"drop": "invalid_file"}


@pytest.mark.parametrize("name", ["drop", "asn_drop"])
def test_local_refresh_enforces_interval_even_for_old_source(
    snapshots, tmp_path, monkeypatch, name
):
    from fortianalyzer_mcp.enrichment.providers import __main__ as cli

    target = snapshots / f"{name}.txt"
    target.unlink()
    incoming = tmp_path / "new.txt"
    incoming.write_text("64497\n" if name == "asn_drop" else "198.51.100.0/24\n")
    age(incoming, 5)
    cli.refresh(name, incoming)
    assert target.read_bytes() == incoming.read_bytes()
    assert target.stat().st_mtime_ns == incoming.stat().st_mtime_ns
    changed = target.stat().st_ctime
    with pytest.raises(ValueError, match="an hour"):
        cli.refresh(name, incoming)
    monkeypatch.setattr(cli.time, "time", lambda: changed + 3600)
    cli.refresh(name, incoming)


def test_invalid_or_locked_refresh_preserves_previous_copy(snapshots, tmp_path):
    from fortianalyzer_mcp.enrichment.providers.__main__ import refresh

    target = snapshots / "tor.txt"
    before = target.read_bytes()
    incoming = tmp_path / "new.txt"
    incoming.write_text("192.0.2.1\ninvalid\n")
    with pytest.raises(ValueError):
        refresh("tor", incoming)
    locked = snapshots / ".tor.txt.refreshing"
    assert not locked.exists()
    locked.write_bytes(b"pending")
    with pytest.raises(FileExistsError):
        refresh("tor", incoming)
    assert locked.read_bytes() == b"pending"
    assert target.read_bytes() == before
    with pytest.raises(ValueError, match="unknown"):
        refresh("../tor", incoming)
