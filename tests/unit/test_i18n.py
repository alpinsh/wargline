import ast
import io
import string
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from wargline.i18n import (
    clear_locale_cache,
    load_locale,
    resolve_cli_lang,
    resolve_locale,
    translate,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src" / "wargline"
LOCALES_DIR = REPO_ROOT / "locales"


def _flatten_locale_map(data: dict[str, Any], prefix: str = "") -> dict[str, str]:
    items: dict[str, str] = {}
    for k, v in data.items():
        full = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            items.update(_flatten_locale_map(v, full))
        elif isinstance(v, str):
            items[full] = v
    return items


def _flatten_locale_keys(data: dict[str, Any], prefix: str = "") -> set[str]:
    return set(_flatten_locale_map(data, prefix).keys())


def _extract_placeholders(template: str) -> set[str]:
    fields: set[str] = set()
    for _, field_name, _, _ in string.Formatter().parse(template):
        if field_name is not None:
            root = field_name.split(".", 1)[0].split("[", 1)[0]
            fields.add(root)
    return fields


def _check_catalog_parity(locales_dir: Path) -> list[str]:
    """Compare every *.yaml catalog in locales_dir against en.yaml for parity."""
    en_path = locales_dir / "en.yaml"
    en_raw = yaml.safe_load(en_path.read_text(encoding="utf-8"))
    assert isinstance(en_raw, dict)
    en_map = _flatten_locale_map(en_raw)
    en_keys = set(en_map.keys())
    errors: list[str] = []

    for catalog_path in sorted(locales_dir.glob("*.yaml")):
        if catalog_path.name == "en.yaml":
            continue
        other_raw = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
        if not isinstance(other_raw, dict):
            errors.append(f"{catalog_path.name}: catalog is not a YAML mapping")
            continue
        other_map = _flatten_locale_map(other_raw)
        other_keys = set(other_map.keys())

        missing = sorted(en_keys - other_keys)
        if missing:
            errors.append(f"{catalog_path.name}: missing keys: {missing}")
        extra = sorted(other_keys - en_keys)
        if extra:
            errors.append(f"{catalog_path.name}: extra keys: {extra}")

        for key in sorted(en_keys & other_keys):
            en_ph = _extract_placeholders(en_map[key])
            other_ph = _extract_placeholders(other_map[key])
            if en_ph != other_ph:
                errors.append(
                    f"{catalog_path.name}: placeholder mismatch for '{key}': "
                    f"expected {sorted(en_ph)}, got {sorted(other_ph)}"
                )

    return errors


def _extract_literal_strings(node: ast.AST) -> set[str]:
    found: set[str] = set()
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        found.add(node.value)
    elif isinstance(node, ast.IfExp):
        found.update(_extract_literal_strings(node.body))
        found.update(_extract_literal_strings(node.orelse))
    return found


def _collect_src_locale_references() -> tuple[set[str], set[str]]:
    """Return (direct_call_keys, all_string_literals) across src/wargline."""
    direct_keys: set[str] = set()
    all_literals: set[str] = set()

    for py_file in sorted(SRC_DIR.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                all_literals.add(node.value)
            if isinstance(node, ast.Call):
                func_name: str | None = None
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in {"t", "translate"}:
                    if node.args:
                        direct_keys.update(_extract_literal_strings(node.args[0]))
                    for kw in node.keywords:
                        if kw.arg == "key":
                            direct_keys.update(_extract_literal_strings(kw.value))
                elif func_name == "status_line":
                    key_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                    for kw in node.keywords:
                        if kw.arg == "key":
                            key_node = kw.value
                    assert key_node is not None, (
                        f"{py_file}:{node.lineno}: status_line() missing key argument"
                    )
                    extracted = _extract_literal_strings(key_node)
                    assert extracted, (
                        f"{py_file}:{node.lineno}: status_line() key must be a string literal"
                    )
                    direct_keys.update(extracted)

    return direct_keys, all_literals


def test_loads_default_english_locale() -> None:
    clear_locale_cache()
    catalog = load_locale("en")
    assert catalog["meta"]["lang"] == "en"
    assert translate("rules.ssh_hardening.title", lang="en") == "OpenSSH daemon hardening"


def test_interpolates_placeholders_and_falls_back_to_english(tmp_path: Path) -> None:
    clear_locale_cache()
    (tmp_path / "en.yaml").write_text(
        "rules:\n  demo:\n    title: 'Demo {count}'\n    only_en: 'Fallback text'\n",
        encoding="utf-8",
    )
    (tmp_path / "de.yaml").write_text(
        "rules:\n  demo:\n    title: 'Beispiel {count}'\n",
        encoding="utf-8",
    )

    assert translate("rules.demo.title", lang="de", locales_dir=tmp_path, count=3) == "Beispiel 3"
    assert translate("rules.demo.only_en", lang="de", locales_dir=tmp_path) == "Fallback text"
    assert translate("rules.demo.title", lang="xx", locales_dir=tmp_path, count=2) == "Demo 2"
    assert translate("rules.missing.key", lang="en", locales_dir=tmp_path) == "rules.missing.key"


def test_resolve_locale_detects_known_unknown_and_unsafe_codes(tmp_path: Path) -> None:
    clear_locale_cache()
    (tmp_path / "en.yaml").write_text("meta:\n  lang: en\n", encoding="utf-8")
    (tmp_path / "de.yaml").write_text("meta:\n  lang: de\n", encoding="utf-8")

    assert resolve_locale("en", locales_dir=tmp_path) == ("en", False)
    assert resolve_locale("DE", locales_dir=tmp_path) == ("de", False)
    assert resolve_locale("xx", locales_dir=tmp_path) == ("en", True)
    assert resolve_locale("../../etc/passwd", locales_dir=tmp_path) == ("en", True)


def test_sanitizes_lang_code_against_path_traversal(tmp_path: Path) -> None:
    clear_locale_cache()
    (tmp_path / "en.yaml").write_text("msg: 'Safe'\n", encoding="utf-8")
    assert translate("msg", lang="../../etc/passwd", locales_dir=tmp_path) == "Safe"


def test_en_yaml_covers_every_src_locale_key_and_has_no_unused_keys() -> None:
    clear_locale_cache()
    catalog = load_locale("en")
    en_keys = {k for k in _flatten_locale_keys(catalog) if not k.startswith("meta.")}
    direct_keys, all_literals = _collect_src_locale_references()

    missing_from_en = sorted(direct_keys - en_keys)
    assert not missing_from_en, f"Locale keys used in src/ missing from en.yaml: {missing_from_en}"

    used_keys = direct_keys | (all_literals & en_keys)
    unused_in_en = sorted(en_keys - used_keys)
    assert not unused_in_en, f"Unused keys in locales/en.yaml: {unused_in_en}"


def test_catalog_parity_across_repo_locales() -> None:
    errors = _check_catalog_parity(LOCALES_DIR)
    assert not errors, "\n".join(errors)


def test_catalog_parity_detects_missing_extra_and_wrong_placeholder(tmp_path: Path) -> None:
    en_yaml = (
        "meta:\n  lang: en\n"
        "cli:\n"
        "  greeting: 'Hello {user}, count={count}'\n"
        "  farewell: 'Goodbye'\n"
    )
    (tmp_path / "en.yaml").write_text(en_yaml, encoding="utf-8")

    # Matching catalog passes cleanly.
    (tmp_path / "tr.yaml").write_text(
        "meta:\n  lang: tr\n"
        "cli:\n"
        "  greeting: 'Merhaba {user}, sayi={count}'\n"
        "  farewell: 'Gule gule'\n",
        encoding="utf-8",
    )
    assert _check_catalog_parity(tmp_path) == []

    # Missing key fails.
    (tmp_path / "tr.yaml").write_text(
        "meta:\n  lang: tr\ncli:\n  greeting: 'Merhaba {user}, sayi={count}'\n",
        encoding="utf-8",
    )
    missing_errors = _check_catalog_parity(tmp_path)
    assert len(missing_errors) == 1
    assert "cli.farewell" in missing_errors[0]

    # Extra key fails.
    (tmp_path / "tr.yaml").write_text(
        "meta:\n  lang: tr\n"
        "cli:\n"
        "  greeting: 'Merhaba {user}, sayi={count}'\n"
        "  farewell: 'Gule gule'\n"
        "  extra_key: 'Fazla'\n",
        encoding="utf-8",
    )
    extra_errors = _check_catalog_parity(tmp_path)
    assert len(extra_errors) == 1
    assert "cli.extra_key" in extra_errors[0]

    # Wrong placeholder fails.
    (tmp_path / "tr.yaml").write_text(
        "meta:\n  lang: tr\n"
        "cli:\n"
        "  greeting: 'Merhaba {user}, sayi={wrong}'\n"
        "  farewell: 'Gule gule'\n",
        encoding="utf-8",
    )
    placeholder_errors = _check_catalog_parity(tmp_path)
    assert len(placeholder_errors) == 1
    assert "cli.greeting" in placeholder_errors[0]
    assert "wrong" in placeholder_errors[0]


def test_resolve_cli_lang_precedence_codesets_and_encoding_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_locale_cache()
    (tmp_path / "en.yaml").write_text(
        "meta:\n  lang: en\nstatus:\n  ok: 'OK'\n",
        encoding="utf-8",
    )
    (tmp_path / "tr.yaml").write_text(
        "meta:\n  lang: tr\nstatus:\n  ok: 'Tamam: ş ğ \u0131 İ ç ö ü'\n",
        encoding="utf-8",
    )
    (tmp_path / "de.yaml").write_text(
        "meta:\n  lang: de\nstatus:\n  ok: 'Fertig'\n",
        encoding="utf-8",
    )
    (tmp_path / "pt_br.yaml").write_text(
        "meta:\n  lang: pt_br\nstatus:\n  ok: 'Pronto'\n",
        encoding="utf-8",
    )

    # Precedence: --lang > WARGLINE_LANG > LC_ALL > LC_MESSAGES > LANG > en.
    full_env = {
        "WARGLINE_LANG": "de",
        "LC_ALL": "tr_TR.UTF-8",
        "LC_MESSAGES": "pt_BR.UTF-8",
        "LANG": "tr_TR.UTF-8",
    }
    assert resolve_cli_lang("tr", full_env, locales_dir=tmp_path, output_encoding="utf-8") == (
        "tr",
        [],
    )
    assert resolve_cli_lang(None, full_env, locales_dir=tmp_path, output_encoding="utf-8") == (
        "de",
        [],
    )
    env_no_wargline = {k: v for k, v in full_env.items() if k != "WARGLINE_LANG"}
    assert resolve_cli_lang(
        None, env_no_wargline, locales_dir=tmp_path, output_encoding="utf-8"
    ) == ("tr", [])
    env_no_lc_all = {k: v for k, v in env_no_wargline.items() if k != "LC_ALL"}
    assert resolve_cli_lang(None, env_no_lc_all, locales_dir=tmp_path, output_encoding="utf-8") == (
        "pt_br",
        [],
    )
    env_only_lang = {"LANG": "tr_TR.UTF-8"}
    assert resolve_cli_lang(None, env_only_lang, locales_dir=tmp_path, output_encoding="utf-8") == (
        "tr",
        [],
    )
    assert resolve_cli_lang(None, {}, locales_dir=tmp_path, output_encoding="utf-8") == ("en", [])

    # Empty env vars are skipped; C / POSIX resolve to en and stop further fallback.
    assert resolve_cli_lang(
        None,
        {"WARGLINE_LANG": "", "LC_ALL": "", "LC_MESSAGES": "", "LANG": "tr_TR.utf8"},
        locales_dir=tmp_path,
        output_encoding="utf-8",
    ) == ("tr", [])
    assert resolve_cli_lang(
        None,
        {"LC_ALL": "C", "LANG": "tr_TR.UTF-8"},
        locales_dir=tmp_path,
        output_encoding="utf-8",
    ) == ("en", [])
    assert resolve_cli_lang(
        None,
        {"LANG": "POSIX"},
        locales_dir=tmp_path,
        output_encoding="utf-8",
    ) == ("en", [])
    assert resolve_cli_lang(
        None,
        {"LANG": "tr_TR.UTF-8@euro"},
        locales_dir=tmp_path,
        output_encoding="utf-8",
    ) == ("tr", [])

    # Non-UTF-8 codeset resolves to en without warning.
    assert resolve_cli_lang(
        None,
        {"LANG": "tr_TR.ISO-8859-9"},
        locales_dir=tmp_path,
        output_encoding="utf-8",
    ) == ("en", [])

    # Unknown explicit --lang falls back to en with one warning.
    lang_unknown, warn_unknown = resolve_cli_lang(
        "zz", {"LANG": "tr_TR.UTF-8"}, locales_dir=tmp_path, output_encoding="utf-8"
    )
    assert lang_unknown == "en"
    assert len(warn_unknown) == 1
    assert "zz" in warn_unknown[0]

    # Unencodable stdout falls back to en with one warning.
    lang_enc, warn_enc = resolve_cli_lang(
        None, {"LANG": "tr_TR.UTF-8"}, locales_dir=tmp_path, output_encoding="ascii"
    )
    assert lang_enc == "en"
    assert len(warn_enc) == 1
    assert "ascii" in warn_enc[0]

    # When output_encoding is omitted, sys.stdout.encoding is checked.
    ascii_stdout = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    monkeypatch.setattr(sys, "stdout", ascii_stdout)
    lang_sys, warn_sys = resolve_cli_lang(None, {"LANG": "tr_TR.UTF-8"}, locales_dir=tmp_path)
    assert lang_sys == "en"
    assert len(warn_sys) == 1
    assert "ascii" in warn_sys[0]
