import ast
from pathlib import Path
from typing import Any

from wargline.i18n import clear_locale_cache, load_locale, resolve_locale, translate

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src" / "wargline"


def _flatten_locale_keys(data: dict[str, Any], prefix: str = "") -> set[str]:
    keys: set[str] = set()
    for k, v in data.items():
        full = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            keys.update(_flatten_locale_keys(v, full))
        elif isinstance(v, str):
            keys.add(full)
    return keys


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
