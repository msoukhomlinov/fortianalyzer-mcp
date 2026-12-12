"""``fortianalyzer_guide``: outcome playbooks served on request.

No arguments returns the index (one line per skill). ``skill`` returns that
skill; ``skill`` plus ``section`` returns one ``##`` section of it. Static text
only: the guide never reaches the appliance and never changes state.
"""

import re
from typing import Any

from fortianalyzer_mcp.guide_skills import SKILLS


def guide_text() -> str:
    """Every skill body, in index order (what the freeze tests search)."""
    return "\n".join(skill.body for skill in SKILLS.values())


def _sections(body: str) -> dict[str, str]:
    parts = re.split(r"(?m)^(?=## )", body)
    return {p.split("\n", 1)[0][3:].strip(): p.rstrip() for p in parts if p.startswith("## ")}


def faz_guide_result(skill: str | None = None, section: str | None = None) -> dict[str, Any]:
    """The index, one skill, or one section of a skill."""
    if skill is None:
        return {
            "status": "success",
            "skills": [
                {
                    "skill": name,
                    "description": s.description,
                    "when": s.when,
                    "sections": list(_sections(s.body)),
                }
                for name, s in SKILLS.items()
            ],
        }
    key = skill.strip().lower()
    if key not in SKILLS:
        return {"status": "error", "error": "unknown_skill", "available": list(SKILLS)}
    body = SKILLS[key].body
    if section is None:
        return {"status": "success", "skill": key, "content": body}
    sections = _sections(body)
    wanted = section.strip().lower()
    hits = [name for name in sections if wanted in name.lower()]
    if not hits:
        return {
            "status": "error",
            "error": "unknown_section",
            "skill": key,
            "available": list(sections),
        }
    return {
        "status": "success",
        "skill": key,
        "content": "\n\n".join(sections[name] for name in hits),
    }
