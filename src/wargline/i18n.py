import os
import sys
from collections.abc import Iterator, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

DEFAULT_LANG = "en"
_ENV_LANG_VARS: tuple[str, ...] = ("WARGLINE_LANG", "LC_ALL", "LC_MESSAGES", "LANG")
_UTF8_CODESETS: frozenset[str] = frozenset({"utf-8", "utf8"})


def _find_locales_dir() -> Path:
    module_dir = Path(__file__).resolve().parent
    # Packaged wheel layout: wargline/locales/
    packaged = module_dir / "locales"
    if packaged.is_dir():
        return packaged
    # Source checkout layout: <repo>/locales/
    for ancestor in module_dir.parents:
        candidate = ancestor / "locales"
        if candidate.is_dir():
            return candidate
    return packaged


@lru_cache(maxsize=16)
def _load_yaml_catalog(catalog_path: str) -> dict[str, Any]:
    path = Path(catalog_path)
    if not path.is_file():
        return {}
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return {}
    return raw


def resolve_locale(
    lang: str = DEFAULT_LANG,
    *,
    locales_dir: Path | None = None,
) -> tuple[str, bool]:
    """Resolve a requested locale code to an available locale and report fallback.

    Returns ``(effective_lang, fell_back)``. Unknown or unsafe locale codes fall
    back to ``DEFAULT_LANG`` (``en``) with ``fell_back=True``.
    """
    base_dir = locales_dir or _find_locales_dir()
    cleaned = lang.strip().lower().replace("-", "_")
    normalized = _sanitize_lang(lang)
    if not cleaned or cleaned != normalized:
        return DEFAULT_LANG, True
    catalog = _load_yaml_catalog(str(base_dir / f"{normalized}.yaml"))
    if catalog:
        return normalized, False
    return DEFAULT_LANG, normalized != DEFAULT_LANG


def load_locale(lang: str = DEFAULT_LANG, *, locales_dir: Path | None = None) -> dict[str, Any]:
    """Load a locale YAML file, falling back to English if unavailable."""
    base_dir = locales_dir or _find_locales_dir()
    normalized = _sanitize_lang(lang)
    catalog = _load_yaml_catalog(str(base_dir / f"{normalized}.yaml"))
    if catalog:
        return catalog
    if normalized != DEFAULT_LANG:
        return _load_yaml_catalog(str(base_dir / f"{DEFAULT_LANG}.yaml"))
    return {}


def translate(
    key: str,
    lang: str = DEFAULT_LANG,
    *,
    locales_dir: Path | None = None,
    **kwargs: Any,
) -> str:
    """Resolve a dotted locale key with English fallback and format arguments."""
    base_dir = locales_dir or _find_locales_dir()
    normalized = _sanitize_lang(lang)

    value = _lookup_dotted(load_locale(normalized, locales_dir=base_dir), key)
    if value is None and normalized != DEFAULT_LANG:
        value = _lookup_dotted(load_locale(DEFAULT_LANG, locales_dir=base_dir), key)

    if value is None:
        return key
    if kwargs:
        return value.format(**kwargs)
    return value


t = translate


def clear_locale_cache() -> None:
    _load_yaml_catalog.cache_clear()


def _sanitize_lang(lang: str) -> str:
    cleaned = lang.strip().lower().replace("-", "_")
    # Keep only safe locale characters to prevent path traversal on --lang input.
    safe = "".join(ch for ch in cleaned if ch.isalnum() or ch == "_")
    return safe or DEFAULT_LANG


def _lookup_dotted(data: dict[str, Any], key: str) -> str | None:
    node: Any = data
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, str) else None


def _iter_catalog_strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _iter_catalog_strings(value)


def _can_encode_catalog(catalog: dict[str, Any], encoding: str) -> bool:
    try:
        for text in _iter_catalog_strings(catalog):
            text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _resolve_env_locale(raw: str, *, locales_dir: Path) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return DEFAULT_LANG
    # Strip @modifier before checking codeset so values like tr_TR.UTF-8@euro parse cleanly.
    before_modifier, _, _ = cleaned.partition("@")
    base_part, has_dot, codeset = before_modifier.partition(".")
    if has_dot and codeset.strip().lower() not in _UTF8_CODESETS:
        return DEFAULT_LANG

    base = base_part.strip().lower().replace("-", "_")
    if not base or base in {"c", "posix"}:
        return DEFAULT_LANG
    if not all(ch.isalnum() or ch == "_" for ch in base):
        return DEFAULT_LANG

    candidates = [base]
    if "_" in base:
        lang_only = base.split("_", 1)[0]
        if lang_only and lang_only not in candidates:
            candidates.append(lang_only)

    for candidate in candidates:
        if candidate == DEFAULT_LANG:
            return DEFAULT_LANG
        if _load_yaml_catalog(str(locales_dir / f"{candidate}.yaml")):
            return candidate
    return DEFAULT_LANG


def resolve_cli_lang(
    cli_lang: str | None = None,
    env: Mapping[str, str] | None = None,
    *,
    locales_dir: Path | None = None,
    output_encoding: str | None = None,
) -> tuple[str, list[str]]:
    """Resolve CLI language from --lang and environment, checking stdout encodability.

    Precedence (first non-empty match wins):
    explicit ``--lang`` > ``WARGLINE_LANG`` > ``LC_ALL`` > ``LC_MESSAGES`` > ``LANG`` > ``en``.
    """
    base_dir = locales_dir or _find_locales_dir()
    active_env = os.environ if env is None else env
    warnings: list[str] = []

    if cli_lang is not None and cli_lang.strip() != "":
        chosen, fell_back = resolve_locale(cli_lang, locales_dir=base_dir)
        if fell_back:
            warnings.append(f"Unknown locale '{cli_lang}'; falling back to '{chosen}'.")
    else:
        chosen = DEFAULT_LANG
        for var_name in _ENV_LANG_VARS:
            raw = active_env.get(var_name)
            if raw is not None and raw.strip() != "":
                chosen = _resolve_env_locale(raw, locales_dir=base_dir)
                break

    if chosen != DEFAULT_LANG:
        encoding = (
            output_encoding
            if output_encoding is not None
            else getattr(sys.stdout, "encoding", None)
        )
        if encoding:
            catalog = load_locale(chosen, locales_dir=base_dir)
            if not _can_encode_catalog(catalog, encoding):
                warnings.append(
                    f"Locale '{chosen}' cannot be encoded with stdout encoding "
                    f"'{encoding}'; falling back to '{DEFAULT_LANG}'."
                )
                chosen = DEFAULT_LANG

    return chosen, warnings
