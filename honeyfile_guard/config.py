"""Configuration and defaults for Honeyfile Guard."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_HONEYFILE_TEMPLATES: tuple[str, ...] = (
    r"%USERPROFILE%\Documents\00_passwords_backup.txt",
    r"%USERPROFILE%\Downloads\00_wallet_seed_phrase.txt",
    r"%APPDATA%\00_credentials_export.csv",
)

DEFAULT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "svchost.exe",
        "explorer.exe",
        "searchindexer.exe",
        "searchprotocolhost.exe",
        "searchfilterhost.exe",
        "runtimebroker.exe",
        "msmpeng.exe",
        "avastsvc.exe",
        "avastui.exe",
        "aswidsagent.exe",
        "onedrive.exe",
        "googledrivefs.exe",
    }
)


def expand_win_path(raw_path: str) -> Path:
    """Expand Windows environment variables and resolve a Path."""
    return Path(os.path.expandvars(raw_path)).expanduser()


def default_log_dir() -> Path:
    """Return the default directory for guard alert logs."""
    return expand_win_path(r"%LOCALAPPDATA%\HoneyfileGuard")


def default_config_path() -> Path:
    """Return the default optional user config file path."""
    return default_log_dir() / "config.json"


@dataclass(slots=True)
class GuardConfig:
    """Runtime configuration for Honeyfile Guard."""

    honeyfiles: list[Path] = field(
        default_factory=lambda: [expand_win_path(p) for p in DEFAULT_HONEYFILE_TEMPLATES]
    )
    allowlist: set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWLIST))
    log_dir: Path = field(default_factory=default_log_dir)
    dedup_seconds: float = 5.0
    notify: bool = True

    def normalized_honeyfiles(self) -> set[str]:
        """Return normalized lowercase path strings for fast lookup."""
        return {os.path.normcase(os.path.normpath(str(p))) for p in self.honeyfiles}

    def normalized_allowlist(self) -> set[str]:
        """Return lowercase allowlist entries."""
        return {entry.strip().lower() for entry in self.allowlist if entry.strip()}


def load_config(config_path: Path | None = None) -> GuardConfig:
    """Load configuration from JSON if present, otherwise return defaults."""
    target = config_path or default_config_path()
    if not target.exists():
        return GuardConfig()

    data = json.loads(target.read_text(encoding="utf-8"))
    cfg = GuardConfig()
    if isinstance(data.get("honeyfiles"), list):
        cfg.honeyfiles = [expand_win_path(str(p)) for p in data["honeyfiles"]]
    if isinstance(data.get("allowlist"), list):
        extra = {str(item).strip().lower() for item in data["allowlist"] if str(item).strip()}
        cfg.allowlist = set(DEFAULT_ALLOWLIST) | extra
    if data.get("log_dir"):
        cfg.log_dir = expand_win_path(str(data["log_dir"]))
    if isinstance(data.get("dedup_seconds"), (int, float)):
        cfg.dedup_seconds = max(0.5, float(data["dedup_seconds"]))
    if isinstance(data.get("notify"), bool):
        cfg.notify = data["notify"]
    return cfg
