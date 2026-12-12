"""fortianalyzer_search recall@5 on a fixed intent set (offline, deterministic).

The bar is 0.9: for each realistic intent, the expected tool is in the top five.
The intent set is data (tests/evals/dispatch_intents.json) and is not tuned to
the ranker; a miss is fixed in ``rank_tools``.
"""

import json
from pathlib import Path

import pytest

from fortianalyzer_mcp import server
from fortianalyzer_mcp.naming import install_prefix

INTENTS = json.loads((Path(__file__).parent / "evals" / "dispatch_intents.json").read_text())
RECALL_BAR = 0.9


def test_the_intent_set_is_big_enough() -> None:
    assert len(INTENTS) >= 40
    assert len({row["intent"] for row in INTENTS}) == len(INTENTS)


@pytest.fixture
def skills_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """The intent set includes skill intents, which exist only with skills enabled."""
    monkeypatch.setattr(server.settings, "FAZ_TOOL_MODE", "dispatch")
    monkeypatch.setattr(server.settings, "FAZ_SKILLS_ENABLED", True)


async def test_recall_at_5(skills_on) -> None:
    tool_map = await server._tool_map()
    misses = []
    for row in INTENTS:
        top = [name for _, name, _ in server.rank_tools(row["intent"], tool_map)[:5]]
        if not set(row["expected"]) & set(top):
            misses.append((row["intent"], row["expected"], top))
    recall = 1 - len(misses) / len(INTENTS)
    print(f"recall@5 = {recall:.3f} ({len(INTENTS) - len(misses)}/{len(INTENTS)})")
    assert recall >= RECALL_BAR, misses


async def test_every_expected_tool_exists(skills_on) -> None:
    tool_map = await server._tool_map()
    assert {t for row in INTENTS for t in row["expected"]} <= set(tool_map)


@pytest.mark.parametrize("query", ["zzzz qqqq", "", "the of a"])
async def test_search_is_never_empty(query: str) -> None:
    private = server.MCPServer("dispatch-search-test")
    install_prefix(private)
    server.register_dispatch_tools(private)
    tools = {t.name: t for t in private._tool_manager.list_tools()}
    out = await tools["fortianalyzer_search"].fn(query=query)
    assert out["status"] == "no_match"
    assert set(out["categories"]) == set(server.TOOL_CATALOGUE)


#: Tools whose name, typed as words, must rank first. Recall@5 stays above the
#: bar even with name matching off (the docstrings carry it), so this pins the
#: name weight itself.
NAMED = [
    "fortianalyzer_delete_device", "fortianalyzer_cancel_log_search", "fortianalyzer_update_api_ratelimit", "fortianalyzer_fetch_fortiview",
    "fortianalyzer_get_ha_status", "fortianalyzer_list_device_groups", "fortianalyzer_run_and_wait_report", "fortianalyzer_acknowledge_alerts",
]  # fmt: skip


@pytest.mark.parametrize("name", NAMED)
async def test_an_exact_tool_name_ranks_that_tool_first(name: str) -> None:
    tool_map = await server._tool_map()
    bare = name.removeprefix("fortianalyzer_")  # the prefix is not a ranking word
    score, top, _ = server.rank_tools(bare.replace("_", " "), tool_map)[0]
    assert top == name
    # Category and docstring words alone give at most 2.5 a word; only the name reaches 3.
    assert score >= 3.0 * len(bare.split("_"))
    assert server.rank_tools(name, tool_map)[0][1] == name


@pytest.mark.parametrize("name", NAMED)
async def test_a_reordered_tool_name_ranks_that_tool_first(name: str) -> None:
    tool_map = await server._tool_map()
    words = name.removeprefix("fortianalyzer_").split("_")
    score, top, _ = server.rank_tools(" ".join(reversed(words)), tool_map)[0]
    assert top == name
    assert score >= 3.0 * len(words)
