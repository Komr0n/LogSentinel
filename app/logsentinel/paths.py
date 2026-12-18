"""User-level paths shared by the CLI and desktop application."""
from __future__ import annotations

import os
from pathlib import Path
import sys


def data_directory() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    path = base / "LogSentinel"
    path.mkdir(parents=True, exist_ok=True)
    return path


def database_config_path() -> Path:
    return data_directory() / "database-path.txt"


def default_database_path() -> Path:
    configured = os.environ.get("LOGSENTINEL_DATABASE")
    if configured:
        return Path(configured).expanduser().resolve()
    config = database_config_path()
    if config.is_file():
        try:
            value = config.read_text(encoding="utf-8").strip()
            if value:
                return Path(value).expanduser()
        except OSError:
            pass
    return data_directory() / "logsentinel.db"


def set_default_database_path(path: str | Path) -> Path:
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    database_config_path().write_text(str(target), encoding="utf-8")
    return target
