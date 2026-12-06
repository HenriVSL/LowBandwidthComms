"""Per-user file locations.

Default config directory (identity key, client.json, --serve key/psk):

- Linux / macOS / other POSIX: ``~/.config/lbc``
- Windows: ``%APPDATA%\\lbc`` (falls back to ``~\\AppData\\Roaming\\lbc``)

``LBC_CONFIG_DIR`` overrides both (portable installs, tests, the Android app).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping

ENV_CONFIG_DIR = "LBC_CONFIG_DIR"


def config_dir(*, platform: str | None = None, environ: Mapping[str, str] | None = None,
               home: Path | None = None) -> Path:
    """Directory for LBC's per-user files (not created here). The keyword arguments exist
    for tests; by default the real platform, environment and home directory are used."""
    platform = sys.platform if platform is None else platform
    env = os.environ if environ is None else environ
    override = env.get(ENV_CONFIG_DIR)
    if override:
        return Path(override).expanduser()
    if home is None:
        home = Path.home()
    if platform == "win32":
        appdata = env.get("APPDATA")
        return (Path(appdata) if appdata else home / "AppData" / "Roaming") / "lbc"
    return home / ".config" / "lbc"


def config_file(name: str) -> Path:
    """``config_dir() / name``."""
    return config_dir() / name
