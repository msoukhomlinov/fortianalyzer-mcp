"""``fortianalyzer_guide`` content, delivery and evals.

The eval file (``tests/evals/guide_evals.json``) lists, per skill, the
questions it exists to answer and the facts a correct answer needs. The check
is deterministic and offline: the section the guide returns must contain every
fact, and the handshake instructions must NOT (otherwise the skill adds
nothing and should be pruned). It does not show that a model answers better
with the guide; that needs a model run.
"""

import asyncio
import json
import pathlib

import pytest

from fortianalyzer_mcp.guide import faz_guide_result, guide_text
from fortianalyzer_mcp.guide_skills import SKILLS
from fortianalyzer_mcp.instructions import SERVER_INSTRUCTIONS
from fortianalyzer_mcp.naming import install_prefix

EVALS = json.loads((pathlib.Path(__file__).parent / "evals" / "guide_evals.json").read_text())
CASES = [(skill, case) for skill, cases in EVALS.items() for case in cases]


def test_every_skill_has_evals_and_every_eval_has_a_skill() -> None:
    assert set(EVALS) == set(SKILLS)
    assert all(len(cases) >= 2 for cases in EVALS.values())


@pytest.mark.parametrize(("skill", "case"), CASES, ids=[c["question"][:50] for _, c in CASES])
def test_the_skill_answers_its_target_question(skill: str, case: dict) -> None:
    out = faz_guide_result(skill, case["section"])
    assert out["status"] == "success", out
    missing = [fact for fact in case["must_contain"] if fact not in out["content"]]
    assert not missing, f"{skill}/{case['section']} lacks {missing} for: {case['question']}"
    absent_up_front = [f for f in case["must_contain"] if f not in SERVER_INSTRUCTIONS]
    assert absent_up_front, "the handshake already answers this; the guide adds nothing"


def test_index_lists_every_skill_with_sections() -> None:
    out = faz_guide_result()
    assert [s["skill"] for s in out["skills"]] == list(SKILLS)
    assert all(s["sections"] and s["description"] and s["when"] for s in out["skills"])


def test_unknown_skill_and_section_name_the_valid_choices() -> None:
    assert faz_guide_result("nope")["available"] == list(SKILLS)
    bad = faz_guide_result("filter-grammar", "nope")
    assert bad["error"] == "unknown_section"
    assert bad["available"] == ["Filters"]


def test_each_skill_is_inside_the_two_thousand_token_cap() -> None:
    for name, skill in SKILLS.items():
        assert len(skill.body) / 4 <= 2000, name


def test_guide_does_not_steer_callers_into_a_removed_workaround() -> None:
    assert "one call per value" not in guide_text()


def test_the_tool_is_registered_with_always_load_and_no_network() -> None:
    import fortianalyzer_mcp.server as server

    tool = next(t for t in asyncio.run(server.mcp.list_tools()) if t.name == "fortianalyzer_guide")
    assert tool.meta == {"anthropic/alwaysLoad": True}
    assert tool.annotations.open_world_hint is False
    assert tool.annotations.read_only_hint is True


def test_discovery_tools_are_always_load() -> None:
    import fortianalyzer_mcp.server as server

    class Recorder:
        def __init__(self) -> None:
            self.meta: dict[str, dict | None] = {}

        def tool(self, **kwargs):
            def deco(fn):
                self.meta[kwargs["name"]] = kwargs.get("meta")
                return fn

            return deco

    rec = Recorder()
    install_prefix(rec)
    server.register_dynamic_tools(rec)  # type: ignore[arg-type]
    assert set(rec.meta) == {
        "fortianalyzer_find_tool",
        "fortianalyzer_execute_advanced_tool",
        "fortianalyzer_list_categories",
    }
    assert all(m == {"anthropic/alwaysLoad": True} for m in rec.meta.values())
