"""Default paths and runtime config from env vars."""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_VAULT_PATH = Path.home() / ".claude_password_vault" / "vault.db"


def vault_path() -> Path:
    return Path(os.environ.get("CPV_VAULT_PATH", str(DEFAULT_VAULT_PATH))).expanduser()


def autolock_minutes() -> float:
    return float(os.environ.get("CPV_AUTOLOCK_MINUTES", "5"))


def clipboard_clear_seconds() -> float:
    return float(os.environ.get("CPV_CLIPBOARD_CLEAR_SECONDS", "30"))
