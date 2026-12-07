import ipaddress
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

from wargline.mcp.server import READ_ONLY_TOOLS, _build_tool_definitions

REPO_ROOT = Path(__file__).resolve().parents[2]
HERMES_DIR = REPO_ROOT / "integrations" / "hermes"
HERMES_SKILL_PATH = HERMES_DIR / "wargline" / "SKILL.md"
HERMES_LICENSE_PATH = HERMES_DIR / "LICENSE"
CLAUDE_DIR = REPO_ROOT / "integrations" / "claude-code"
CLAUDE_PLUGIN_JSON = CLAUDE_DIR / ".claude-plugin" / "plugin.json"
CLAUDE_MCP_JSON = CLAUDE_DIR / ".mcp.json"
CLAUDE_SKILL_PATH = CLAUDE_DIR / "skills" / "wargline" / "SKILL.md"
MARKETPLACE_JSON = REPO_ROOT / ".claude-plugin" / "marketplace.json"

_RFC5737_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_FORBIDDEN_SHELL_UTILS = frozenset({"grep", "cat", "sed", "awk", "find", "ls", "curl"})
_FORBIDDEN_MARKETING_WORDS = (
    "powerful",
    "comprehensive",
    "seamless",
    "advanced",
    "robust",
)


def _split_frontmatter(markdown_text: str) -> tuple[dict[str, Any], str]:
    lines = markdown_text.splitlines()
    assert lines and lines[0].strip() == "---", "Missing opening YAML frontmatter delimiter"
    closing_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            closing_idx = idx
            break
    assert closing_idx is not None, "Missing closing YAML frontmatter delimiter"
    frontmatter_raw = "\n".join(lines[1:closing_idx])
    parsed = yaml.safe_load(frontmatter_raw)
    assert isinstance(parsed, dict), "Frontmatter must parse as a YAML mapping"
    body = "\n".join(lines[closing_idx + 1 :])
    return parsed, body


def _strip_fenced_code_blocks(text: str) -> str:
    kept: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return "\n".join(kept)


def test_hermes_skill_frontmatter() -> None:
    text = HERMES_SKILL_PATH.read_text(encoding="utf-8")
    fm, _ = _split_frontmatter(text)

    required_keys = {
        "name",
        "description",
        "version",
        "author",
        "license",
        "platforms",
        "metadata",
        "prerequisites",
    }
    assert required_keys.issubset(fm.keys())
    assert fm["name"] == "wargline"
    assert fm["license"] == "MIT"
    assert fm["platforms"] == ["linux"]
    assert isinstance(fm["author"], str) and fm["author"].startswith("Alpin")
    assert fm["prerequisites"]["commands"] == ["wargline"]
    assert isinstance(fm["metadata"]["hermes"]["tags"], list)
    assert fm["metadata"]["hermes"]["homepage"] == "https://github.com/alpinsh/wargline"

    desc = fm["description"]
    assert isinstance(desc, str)
    assert len(desc) <= 60, f"Description too long ({len(desc)} chars): {desc!r}"
    assert desc.endswith(".")
    lower_desc = desc.lower()
    assert "wargline" not in lower_desc
    for banned in _FORBIDDEN_MARKETING_WORDS:
        assert banned not in lower_desc, f"Marketing word {banned!r} in description"

    # ASCII only apart from the author name.
    without_author = text.replace("Alpin Karagözoğlu (alpinsh)", "")
    assert without_author.isascii()


def test_hermes_skill_body_headings_line_count_and_prose_rules() -> None:
    text = HERMES_SKILL_PATH.read_text(encoding="utf-8")
    total_lines = len(text.splitlines())
    assert 100 <= total_lines <= 220, f"Unexpected Hermes SKILL.md line count: {total_lines}"

    _, body = _split_frontmatter(text)
    prose = _strip_fenced_code_blocks(body)

    h2_headings = [line[3:].strip() for line in prose.splitlines() if line.startswith("## ")]
    assert h2_headings == [
        "When to Use",
        "Prerequisites",
        "How to Run",
        "Quick Reference",
        "Procedure",
        "Pitfalls",
        "Verification",
    ]

    inline_code_spans = re.findall(r"`([^`]+)`", prose)
    for span in inline_code_spans:
        first_token = span.strip().split()[0] if span.strip() else ""
        assert first_token not in _FORBIDDEN_SHELL_UTILS, (
            f"Forbidden shell utility {first_token!r} in backticks outside fenced code block"
        )


def test_skills_reference_only_registered_mcp_tools_and_cover_readonly_tools() -> None:
    registered_all = {tool.name for tool in _build_tool_definitions(allow_write=True)}
    registered_readonly = {tool.name for tool in _build_tool_definitions(allow_write=False)}
    assert registered_readonly == set(READ_ONLY_TOOLS)

    hermes_text = HERMES_SKILL_PATH.read_text(encoding="utf-8")
    _, hermes_body = _split_frontmatter(hermes_text)
    hermes_prose = _strip_fenced_code_blocks(hermes_body)

    # Extract Quick Reference section from Hermes skill.
    qr_match = re.search(
        r"^## Quick Reference\n(.*?)(?=^## |\Z)",
        hermes_prose,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert qr_match is not None
    qr_section = qr_match.group(1)
    # Tool table rows appear before the built-in rules table; match first-column tool cells.
    qr_table_tools = [
        m.group(1)
        for m in re.finditer(r"^\|\s*`([a-z][a-z0-9_]+)`\s*\|", qr_section, flags=re.MULTILINE)
    ]
    assert qr_table_tools, "No tools found in Hermes Quick Reference table"
    for tool_name in qr_table_tools:
        assert tool_name in registered_all, f"Unregistered MCP tool in Quick Reference: {tool_name}"
    assert registered_readonly.issubset(set(qr_table_tools))

    # Every tool call `name(...)` mentioned in either skill must be a registered MCP tool.
    claude_text = CLAUDE_SKILL_PATH.read_text(encoding="utf-8")
    _, claude_body = _split_frontmatter(claude_text)
    claude_prose = _strip_fenced_code_blocks(claude_body)

    for label, prose in (("hermes", hermes_prose), ("claude-code", claude_prose)):
        called_tools = set(re.findall(r"`([a-z][a-z0-9_]+)\([^`]*\)`", prose))
        assert called_tools, f"Expected MCP tool calls in {label} skill"
        unknown = called_tools - registered_all
        assert not unknown, f"Unregistered MCP tool(s) in {label} skill: {sorted(unknown)}"

    # Claude Code skill Tools section must also cover all read-only tools.
    claude_tools_mentioned = set(re.findall(r"`([a-z][a-z0-9_]+)(?:\([^`]*\))?`", claude_prose))
    assert registered_readonly.issubset(claude_tools_mentioned)


def test_hermes_license_contains_mit_and_author_copyright() -> None:
    content = HERMES_LICENSE_PATH.read_text(encoding="utf-8")
    assert "MIT License" in content
    assert "Alpin Karagözoğlu (alpinsh)" in content


def test_claude_code_manifests_mcp_config_and_skill() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_version = pyproject["project"]["version"]

    marketplace = json.loads(MARKETPLACE_JSON.read_text(encoding="utf-8"))
    plugin = json.loads(CLAUDE_PLUGIN_JSON.read_text(encoding="utf-8"))
    mcp_cfg = json.loads(CLAUDE_MCP_JSON.read_text(encoding="utf-8"))

    assert marketplace["name"] == "wargline"
    assert marketplace["owner"]["name"] == "alpinsh"
    assert len(marketplace["plugins"]) == 1
    entry = marketplace["plugins"][0]
    assert entry["name"] == plugin["name"] == "wargline"
    assert (REPO_ROOT / entry["source"]).resolve() == CLAUDE_DIR.resolve()

    # Claude Code expects semver; the plugin carries the release version without the
    # PEP 440 pre-release suffix (0.2.0rc1 -> 0.2.0).
    base_version = re.match(r"\d+\.\d+\.\d+", pkg_version)
    assert base_version is not None
    assert plugin["version"] == base_version.group(0)
    assert plugin["license"] == "Apache-2.0"
    assert plugin["author"]["name"] == "alpinsh"
    assert plugin["homepage"] == "https://github.com/alpinsh/wargline"
    assert plugin["repository"] == "https://github.com/alpinsh/wargline"
    assert isinstance(plugin["description"], str) and plugin["description"].strip()
    assert isinstance(plugin["keywords"], list) and plugin["keywords"]

    servers = mcp_cfg["mcpServers"]
    assert list(servers.keys()) == ["wargline"]
    wargline_srv = servers["wargline"]
    assert wargline_srv["command"] == "sudo"
    assert wargline_srv["args"] == ["-n", "wargline", "mcp"]
    assert "--allow-write" not in wargline_srv["args"]

    skill_text = CLAUDE_SKILL_PATH.read_text(encoding="utf-8")
    assert skill_text.isascii()
    assert len(skill_text.splitlines()) < 120
    fm, _ = _split_frontmatter(skill_text)
    assert fm["name"] == "wargline"
    assert isinstance(fm["description"], str) and fm["description"].strip()


def test_integration_files_privacy_and_hygiene() -> None:
    roots = (REPO_ROOT / "integrations", REPO_ROOT / ".claude-plugin")
    files = [p for root in roots for p in sorted(root.rglob("*")) if p.is_file()]
    assert files

    for path in files:
        content = path.read_text(encoding="utf-8")
        lower = content.lower()
        assert "co-authored-by" not in lower, f"Forbidden trailer in {path}"
        assert "generated with" not in lower, f"Forbidden attribution in {path}"

        emails = _EMAIL_RE.findall(content)
        assert not emails, f"Email address found in {path}: {emails}"

        for match in _IPV4_RE.findall(content):
            try:
                addr = ipaddress.IPv4Address(match)
            except ipaddress.AddressValueError:
                continue
            assert any(addr in net for net in _RFC5737_NETS), (
                f"Non-RFC 5737 IPv4 address {match!r} found in {path}"
            )
