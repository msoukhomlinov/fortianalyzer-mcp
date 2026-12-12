"""FortiOS version parsing for the posture checks.

dvmdb stores a device's firmware as three integers (``os_ver``, ``mr``, ``patch``; 7.6.7 is
7, 6, 7), and a device without a readable version carries ``os_ver`` 0 (see
``dvm_tools._os_version_conditions``). An operator writes the floor as text.
"""

from __future__ import annotations

import re
from typing import Any

Version = tuple[int, int, int]

# major.minor[.patch], optional leading v, optional build suffix ("build3401", "-build3401",
# " (build 3401)", "-GA"). Nothing else is a version: "7", "7.x" and "latest" are refused.
_TEXT = re.compile(
    r"^v?(\d{1,3})\.(\d{1,3})(?:\.(\d{1,4}))?(?:[\s\-_(]*(?:build[\s_-]*\d+|ga)\)?)?$",
    re.IGNORECASE,
)


def parse_fos_version(text: Any) -> Version | None:
    """``"7.4.4"``, ``"v7.6.0-build3401"``, ``"7.4"`` (patch 0) to a tuple; else None."""
    if not isinstance(text, str):
        return None
    m = _TEXT.match(text.strip())
    if not m:
        return None
    major, minor, patch = m.groups()
    version = (int(major), int(minor), int(patch or 0))
    return None if version[0] == 0 else version


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
        return int(value.strip())
    return None


def device_version(device: dict[str, Any]) -> Version | None:
    """A dvmdb device's firmware from ``os_ver``/``mr``/``patch``, or None when unreadable.

    ``os_ver`` 0 or missing means no version is recorded (never "version 0"); a missing
    ``mr`` or ``patch`` makes the version unreadable rather than assuming 0.
    """
    parts = tuple(_int(device.get(k)) for k in ("os_ver", "mr", "patch"))
    if any(p is None or p < 0 for p in parts) or parts[0] == 0:
        return None
    return parts  # type: ignore[return-value]


def format_version(version: Version) -> str:
    return ".".join(str(p) for p in version)
