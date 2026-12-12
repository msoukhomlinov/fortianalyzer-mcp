"""Seam for offline blocklist providers (#32), which are not built yet.

``posture_security`` asks this registry for providers. With none registered the
blocklist check is ``skipped`` ("no blocklist provider configured (#32)"), never ``pass``.
#32 fills the seam by implementing :class:`BlocklistProvider` and calling
:func:`register_provider`; nothing else in the skill changes.

A provider answers one question: how many accepted sessions went to a destination on its
list, in the window. It runs its own FAZ queries through ``ctx.fetch`` so they share the
skill's query budget.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class BlocklistContext:
    adom: str
    time_range: str  # "start|end", FAZ-local
    device: str | None
    fetch: Any  # skills.compare.Fetch: budgeted, bounded, timed out
    accepted_actions: tuple[str, ...]


@dataclass
class BlocklistResult:
    """``total`` None means the provider could not measure (``error`` says why)."""

    total: int | None
    exact: bool = False
    rows: list[dict[str, Any]] = field(default_factory=list)
    query: str = ""
    error: str | None = None


class BlocklistProvider(Protocol):
    name: str

    async def accepted_to_listed(self, ctx: BlocklistContext) -> BlocklistResult: ...


_PROVIDERS: dict[str, BlocklistProvider] = {}


def register_provider(provider: BlocklistProvider) -> None:
    if provider.name in _PROVIDERS:
        raise ValueError(f"blocklist provider {provider.name!r} is already registered")
    _PROVIDERS[provider.name] = provider


def unregister_provider(name: str) -> None:
    _PROVIDERS.pop(name, None)


def providers() -> list[BlocklistProvider]:
    return list(_PROVIDERS.values())
