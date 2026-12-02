from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

DEFAULT_LANG = "en"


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
