"""Validate and atomically install an operator-supplied local snapshot."""

import argparse
import csv
import os
import time
from pathlib import Path

from fortianalyzer_mcp.enrichment.providers import OfflineProvider, files, offline_providers


def refresh(name: str, source: Path) -> None:
    provider = next((p for p in offline_providers() if p.name == name), None)
    if not isinstance(provider, OfflineProvider) or not provider.path:
        raise ValueError("unknown or disabled provider, or no local data directory")
    target = provider.path
    snapshot = files.Snapshot(name, source)
    stage = target.with_name(f".{target.name}.refreshing")
    # Exclusive creation holds the per-file lock through validation and replacement.
    fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            if name in {"drop", "asn_drop"} and target.exists():
                # mtime tracks the publication date and may be old even on a new import.
                if time.time() - target.stat().st_ctime < 3600:
                    raise ValueError("DROP refresh requires an hour between imports")
            with source.open("rb") as incoming:
                remaining = snapshot.version.size
                while remaining:
                    chunk = incoming.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise ValueError("snapshot changed during import")
                    out.write(chunk)
                    remaining -= len(chunk)
        if files.version(source) != snapshot.version:
            raise ValueError("snapshot changed during import")
        os.utime(stage, ns=(time.time_ns(), snapshot.version.mtime_ns))
        files.load_index(name, stage, files.version(stage))
        stage.replace(target)
    except BaseException:
        stage.unlink(missing_ok=True)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["refresh"])
    parser.add_argument("provider")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        refresh(args.provider, args.file)
    except (OSError, ValueError, OverflowError, csv.Error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
