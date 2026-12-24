"""The skills this server serves, read from the ``skills`` folder beside this module.

``get_skill`` never joins the caller's text to a path. A name is looked up in the folder listing, so
a traversal string, an absolute path or a wrong case is refused like any other unknown name.
"""
from __future__ import annotations

import logging
from pathlib import Path

import yaml

log = logging.getLogger("amt_mcp.skills")

_HERE = Path(__file__).resolve().parent
# An installed copy ships the folder under this app's own name: two servers in one venv must not share it.
_INSTALLED = _HERE / "amt_skill_files"
SKILLS_DIR = _INSTALLED if _INSTALLED.is_dir() else _HERE / "skills"
SKILL_FILE = "SKILL.md"


def _names() -> list[str]:
    return sorted(p.name for p in SKILLS_DIR.iterdir() if (p / SKILL_FILE).is_file())


def _description(name: str) -> str:
    _, frontmatter, _ = (SKILLS_DIR / name / SKILL_FILE).read_text(encoding="utf-8").split("---", 2)
    return yaml.safe_load(frontmatter)["description"]


def get_skill(name: str = "") -> dict:
    """Empty ``name``: every served skill with its description. A served name: its whole SKILL.md.
    Any other name raises ``ValueError``; no file is opened for it."""
    names = _names()
    if not name:
        return {"skills": {n: _description(n) for n in names}}
    if name not in names:
        raise ValueError(f"unknown_skill: known skills are {', '.join(names)}")
    return {"name": name, "text": (SKILLS_DIR / name / SKILL_FILE).read_bytes().decode("utf-8")}
