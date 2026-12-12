"""Seams for enrichment providers that are not built yet (#31 to #35).

``abuse_candidates`` asks these registries for providers. With none registered the
corresponding input is listed under ``not_assessed`` as unavailable and contributes
nothing to any score. A provider that is registered later adds its points; it never
changes how the other signals are scored.

* :class:`ExclusionProvider` (#32, offline CDN and cloud ranges): says an address is
  shared infrastructure. A hit excludes the source before scoring, reason ``cdn``.
* :class:`ReputationProvider` (#31, #33: offline lists, ASN and geo, keyed services):
  a 0 to 1 verdict per address. Points only: reputation is never the sole reason, it
  does not count as a signal class and cannot lift a source above ``low`` on its own.

Providers work on plaintext addresses the skill hands them (masking runs on the final
result) and must not write anything anywhere.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class ExclusionHit:
    reason: str = "cdn"  # cdn | cloud
    list_name: str = ""


@dataclass(frozen=True)
class ReputationVerdict:
    """``score`` 0 (clean) to 1 (known bad); None with ``error`` when it could not tell."""

    score: float | None
    label: str = ""
    error: str | None = None


class ExclusionProvider(Protocol):
    name: str

    def classify(self, ip: str) -> ExclusionHit | None: ...


class ReputationProvider(Protocol):
    name: str

    async def lookup(self, ips: list[str]) -> dict[str, ReputationVerdict]: ...


_EXCLUSIONS: dict[str, ExclusionProvider] = {}
_REPUTATION: dict[str, ReputationProvider] = {}


def register_exclusion_provider(provider: ExclusionProvider) -> None:
    if provider.name in _EXCLUSIONS:
        raise ValueError(f"exclusion provider {provider.name!r} is already registered")
    _EXCLUSIONS[provider.name] = provider


def unregister_exclusion_provider(name: str) -> None:
    _EXCLUSIONS.pop(name, None)


def exclusion_providers() -> list[ExclusionProvider]:
    return list(_EXCLUSIONS.values())


def register_reputation_provider(provider: ReputationProvider) -> None:
    if provider.name in _REPUTATION:
        raise ValueError(f"reputation provider {provider.name!r} is already registered")
    _REPUTATION[provider.name] = provider


def unregister_reputation_provider(name: str) -> None:
    _REPUTATION.pop(name, None)


def reputation_providers() -> list[ReputationProvider]:
    return list(_REPUTATION.values())
