# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-directory specification for standalone Linux wargline builds."""

import sys
from pathlib import Path

from PyInstaller.utils.hooks import (
    collect_all,
    collect_data_files,
    collect_submodules,
    copy_metadata,
)

REPO_ROOT = Path(SPECPATH).resolve().parent
SRC_DIR = REPO_ROOT / "src"
ENTRYPOINT = SRC_DIR / "wargline" / "__main__.py"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wargline.rules import BUILTIN_RULE_MODULES

datas: list[tuple[str, str]] = []
binaries: list[tuple[str, str]] = []
hiddenimports: list[str] = []

# Collect wargline package data (data/*.yaml and wheel-included locales/*.yaml),
# metadata for importlib.metadata.version("wargline"), explicit built-in rule modules,
# and all remaining wargline submodules.
datas += collect_data_files("wargline")
datas += copy_metadata("wargline")
hiddenimports += list(BUILTIN_RULE_MODULES)
hiddenimports += collect_submodules("wargline")
hiddenimports = list(dict.fromkeys(hiddenimports))

# Fallback for editable/source checkouts where locales/ lives at the repository root.
if not any(dest.replace("\\", "/").startswith("wargline/locales") for _, dest in datas):
    repo_locales = REPO_ROOT / "locales"
    if repo_locales.is_dir():
        datas.append((str(repo_locales), "wargline/locales"))

# Collect runtime assets, binaries, and dynamic submodules for TUI, Rich, MCP, and AnyIO.
for pkg_name in ("textual", "mcp", "rich", "anyio"):
    pkg_datas, pkg_binaries, pkg_hiddenimports = collect_all(pkg_name)
    datas += pkg_datas
    binaries += pkg_binaries
    hiddenimports += pkg_hiddenimports

a = Analysis(
    [str(ENTRYPOINT)],
    pathex=[str(REPO_ROOT / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="wargline",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="wargline",
)
