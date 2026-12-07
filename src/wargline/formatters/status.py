import io
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal, TextIO

from rich.text import Text

from wargline.formatters.text_fmt import _make_console, _resolve_color, _resolve_width
from wargline.i18n import DEFAULT_LANG, translate

StatusLevel = Literal["ok", "warn", "fail", "info"]

_STATUS_TAG: dict[StatusLevel, str] = {
    "ok": "[OK]",
    "warn": "[WARN]",
    "fail": "[FAIL]",
    "info": "",
}

_STATUS_STYLE: dict[StatusLevel, str] = {
    "ok": "green",
    "warn": "yellow",
    "fail": "red",
    "info": "",
}


def render_status_line(
    level: StatusLevel,
    key: str,
    *,
    lang: str = DEFAULT_LANG,
    color: bool | None = None,
    no_color: bool = False,
    is_tty: bool | None = None,
    env: Mapping[str, str] | None = None,
    width: int | None = None,
    stream: TextIO | None = None,
    locales_dir: Path | None = None,
    **kwargs: Any,
) -> str:
    """Render a localized status line with its fixed tag and optional ANSI color."""
    if level not in _STATUS_TAG:
        raise ValueError(f"Unsupported status level: {level!r}")

    target_stream = (
        stream if stream is not None else (sys.stderr if level == "fail" else sys.stdout)
    )
    effective_color = False if no_color else color
    use_color, tty, active_env = _resolve_color(
        color=effective_color,
        is_tty=is_tty,
        env=env,
        stream=target_stream,
    )

    message = translate(key, lang=lang, locales_dir=locales_dir, **kwargs)
    tag = _STATUS_TAG[level]
    style = _STATUS_STYLE[level] if use_color else ""

    text = Text()
    if tag:
        text.append(tag, style=style)
        if message:
            text.append(" ")
            text.append(message)
    else:
        text.append(message)

    buf = io.StringIO()
    if width is not None and width > 0:
        console = _make_console(buf, use_color=use_color, width=width, soft_wrap=False)
    else:
        resolved_width = _resolve_width(None, is_tty=tty, env=active_env)
        console = _make_console(buf, use_color=use_color, width=resolved_width, soft_wrap=True)
    console.print(text, markup=False)
    return buf.getvalue()


def status_line(
    level: StatusLevel,
    key: str,
    *,
    lang: str = DEFAULT_LANG,
    color: bool | None = None,
    no_color: bool = False,
    is_tty: bool | None = None,
    env: Mapping[str, str] | None = None,
    width: int | None = None,
    stream: TextIO | None = None,
    locales_dir: Path | None = None,
    **kwargs: Any,
) -> str:
    """Render and write a localized status line to stdout (or stderr for fail)."""
    target_stream = (
        stream if stream is not None else (sys.stderr if level == "fail" else sys.stdout)
    )
    rendered = render_status_line(
        level,
        key,
        lang=lang,
        color=color,
        no_color=no_color,
        is_tty=is_tty,
        env=env,
        width=width,
        stream=target_stream,
        locales_dir=locales_dir,
        **kwargs,
    )
    target_stream.write(rendered)
    target_stream.flush()
    return rendered
