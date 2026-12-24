"""The served skills: the lookup table, both protocol paths over HTTP for both skills, the
instructions, the facts in each SKILL.md pinned to the code, and the packaging that ships the folder.
Nothing here reaches an AMT device, the vault or the network."""
import asyncio
import hashlib
import json
import re
from pathlib import Path

import pytest
from mcp.extensions.skills.server import Skills
from mcp.shared.exceptions import MCPError

import amt_gate
import amt_redir
import amt_server as srv
import amt_skills
import amt_wsman
import amt_write
import test_protocol_paths as tpp
from amt_mirror import KVM_KEEPALIVE_SECONDS
from test_protocol_paths import REFUSAL, TOKEN, _run, _serving, _text

REPO = Path(__file__).resolve().parent.parent
SKILLS = {
    "drive-console": "Use before you look at or type on a managed host's screen, and when a screenshot, mirror or input call fails.",
    "power-and-boot": "Use before you change power, next boot or boot media, and when AMT refuses or cannot be reached.",
}
PROTOCOLS = ["auto", "legacy"]
TOOL = "amt_get_skill"
TRAVERSAL = ["..", "../skills/drive-console", "../../amt_gate.py", "/etc/passwd", "drive-console/",
             "drive-console/SKILL.md", "DRIVE-CONSOLE", "Power-And-Boot", "nope", "drive-console\n"]
UNKNOWN = "unknown_skill: known skills are drive-console, power-and-boot"
SERVING_SOURCE = "\n".join(p.read_text(encoding="utf-8") for p in REPO.glob("amt_*.py"))


@pytest.fixture
def mount(monkeypatch):
    monkeypatch.setenv(amt_gate.HASH_ENV, hashlib.sha256(TOKEN.encode()).hexdigest())
    monkeypatch.setenv(amt_gate.TRANSPORT_ENV, "http")
    with _serving(srv.build_http_app(srv.mcp)) as url:
        yield url


def _text_of(name):
    return (REPO / "skills" / name / "SKILL.md").read_bytes().decode("utf-8")


def test_empty_name_lists_the_skills_with_their_descriptions():
    assert amt_skills.get_skill() == {"skills": SKILLS}


@pytest.mark.parametrize("name", sorted(SKILLS))
def test_a_known_name_returns_the_whole_file_byte_for_byte(name):
    result = amt_skills.get_skill(name)
    assert result == {"name": name, "text": _text_of(name)}
    assert result["text"].encode("utf-8") == (REPO / "skills" / name / "SKILL.md").read_bytes()


@pytest.mark.parametrize("name", TRAVERSAL + [str(REPO / "skills" / "drive-console" / "SKILL.md")])
def test_anything_else_raises_unknown_skill_and_opens_no_file(name, monkeypatch):
    def no_read(self, *args, **kwargs):
        raise AssertionError(f"a file was opened for {name!r}")

    monkeypatch.setattr(Path, "read_bytes", no_read)
    monkeypatch.setattr(Path, "read_text", no_read)
    with pytest.raises(ValueError) as caught:
        amt_skills.get_skill(name)
    assert str(caught.value) == UNKNOWN


def test_a_broken_skill_folder_stops_the_start(tmp_path):
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "SKILL.md").write_text("no frontmatter here\n", encoding="utf-8")
    with pytest.raises(Exception):
        Skills(tmp_path)


@pytest.mark.parametrize("mode", PROTOCOLS)
@pytest.mark.parametrize("name", sorted(SKILLS))
def test_skill_resource_is_refused_without_bearer_and_served_with_it(mount, mode, name):
    uri = f"skill://{name}/SKILL.md"

    async def tokenless(client):
        try:
            await client.read_resource(uri)
        except MCPError as error:
            return str(error)
        return ""

    async def with_bearer(client):
        return (await client.read_resource(uri)).contents[0].text

    assert REFUSAL in _run(mount, mode, None, tokenless)
    assert _run(mount, mode, TOKEN, with_bearer) == _text_of(name)


@pytest.mark.parametrize("mode", PROTOCOLS)
@pytest.mark.parametrize("name", sorted(SKILLS))
def test_skill_tool_is_refused_without_bearer_and_returns_the_text_with_it(mount, mode, name):
    async def call(client):
        return await client.call_tool(TOOL, {"name": name})

    refused = _run(mount, mode, None, call)
    assert refused.is_error is True and REFUSAL in _text(refused)
    served = _run(mount, mode, TOKEN, call)
    assert served.is_error is not True
    assert json.loads(_text(served)) == {"name": name, "text": _text_of(name)}


def test_the_skill_tool_declares_its_read_only_annotations():
    tool = next(t for t in asyncio.run(srv.mcp.list_tools()) if t.name == TOOL)
    assert tool.annotations.title == "AMT Get Skill"
    assert tool.annotations.read_only_hint is True
    assert tool.annotations.destructive_hint is False
    assert tool.annotations.idempotent_hint is True
    assert tool.annotations.open_world_hint is False
    assert set(tool.input_schema["properties"]) == {"name"}


def test_the_old_tool_list_hash_is_unchanged_with_the_new_tool_left_out(tmp_path, monkeypatch):
    tpp.test_tool_list_hash_is_pinned(tmp_path, monkeypatch)


def test_instructions_are_under_the_cap_and_name_both_skills_and_the_tool():
    text = srv.mcp.instructions
    assert len(text) < 1928
    assert "drive-console" in text and "power-and-boot" in text
    assert "skill://<name>/SKILL.md" in text
    assert TOOL in text


def test_drive_console_numbers_are_the_constants():
    text = _text_of("drive-console")
    assert f"every {KVM_KEEPALIVE_SECONDS:g} seconds" in text
    assert f"total_wait_over_{amt_write.MAX_TOTAL_WAIT_SECONDS:g}_seconds" in text


def test_power_and_boot_numbers_are_the_constants():
    text = _text_of("power-and-boot")
    assert f"every {amt_redir.IDER_KEEPALIVE_SECONDS:g} seconds" in text
    assert f"timeout of {amt_wsman.TIMEOUT_SECONDS} seconds" in text


def test_every_backticked_error_word_power_state_and_boot_target_exists_in_the_source():
    missing = []
    for name in SKILLS:
        text = _text_of(name)
        tokens = set(re.findall(r"`([a-z][a-z0-9_]*)`", text))
        tokens |= {m.group(1) for m in re.finditer(r"`([a-z][a-z0-9_]*)[:<]", text)}
        for token in tokens:
            stem = re.match(r"[a-z_]+", token).group(0)
            # The sequence errors are built as f"{step}_failed:...", so the composed word is not a literal.
            built = stem.endswith("_failed") and stem[:-len("_failed")] in SERVING_SOURCE and "_failed:" in SERVING_SOURCE
            sent = stem.removesuffix("_sent_outcome_unknown")
            built = built or (sent != stem and f'_sent("{sent}")' in SERVING_SOURCE and "_sent_outcome_unknown:" in SERVING_SOURCE)
            if stem not in SERVING_SOURCE and not built:
                missing.append((name, token))
    assert missing == []


def test_the_dockerfile_copies_the_skills_folder_and_the_module():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY skills ./skills" in text.splitlines()
    assert re.search(r"^COPY .* amt_skills\.py \./$", text, re.M)
    assert '"mcp[skills]==${MCP_VERSION}"' in text


def test_pyproject_declares_the_skills_extra_and_the_module():
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert '"mcp[skills]>=2.4,<3"' in text
    assert '"amt_skills"' in text


def test_version_gate_counts_a_skill_file_and_its_module_as_serving():
    import importlib.util
    spec = importlib.util.spec_from_file_location("version_bump_gate", REPO / "hooks" / "version_bump_gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    assert gate.is_serving("skills/drive-console/SKILL.md")
    assert gate.is_serving("amt_skills.py")
    assert not gate.is_serving("tests/test_skills.py")


def test_every_documented_install_line_names_the_skills_extra():
    docs = [REPO / "README.md", *(REPO / "docs").glob("*.md")]
    lines = [line for p in docs for line in p.read_text(encoding="utf-8").splitlines() if re.search(r"mcp(\[skills\])?>=2", line)]
    assert lines, "no install line found: the scan would be vacuous"
    assert [line for line in lines if re.search(r"mcp>=2", line)] == []


def test_an_installed_copy_serves_only_its_own_skill_folder(tmp_path):
    """Two servers installed in one venv: a neighbour's generic ``skills`` folder is never served."""
    import importlib.util
    for folder, name in (("amt_skill_files", "ours"), ("skills", "theirs")):
        (tmp_path / folder / name).mkdir(parents=True)
        (tmp_path / folder / name / "SKILL.md").write_text(f"---\nname: {name}\ndescription: d\n---\n", encoding="utf-8")
    copy = tmp_path / "amt_skills.py"
    copy.write_bytes((REPO / "amt_skills.py").read_bytes())
    spec = importlib.util.spec_from_file_location("installed_copy", copy)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert list(module.get_skill()["skills"]) == ["ours"]
