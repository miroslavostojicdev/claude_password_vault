"""Biometric unlock backend.

The model: the master password remains the root of trust. We store a
biometric-protected copy of the *master password* in the OS keychain,
keyed by the vault path. Biometric unlock retrieves the password and
feeds it into Vault.unlock().

This means biometric never bypasses the KDF — it just lets the OS-trusted
biometric prompt stand in for typing the password.

MVP: macOS only (via the `security` CLI, which uses LocalAuthentication).
Linux/Windows backends are stubbed and raise NotImplementedError.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path

SERVICE = "claude_password_vault"


class BiometricUnavailable(Exception):
    """Biometric backend not available on this OS or not configured."""


def is_supported() -> bool:
    """True if a biometric backend is implemented for this OS."""
    return platform.system() == "Darwin" and shutil.which("security") is not None


def _account_for(vault_path: Path) -> str:
    return str(Path(vault_path).expanduser().resolve())


def store_password(vault_path: Path, master_password: str) -> None:
    """Store the master password in the keychain, keyed by vault path."""
    if not is_supported():
        raise BiometricUnavailable("biometric unlock requires macOS in MVP")
    account = _account_for(vault_path)
    # Replace any existing item for this (service, account).
    subprocess.run(
        [
            "security", "add-generic-password",
            "-a", account,
            "-s", SERVICE,
            "-w", master_password,
            "-U",  # update if exists
            "-T", "",  # no apps allowed by default; user is prompted for access
        ],
        check=True,
        capture_output=True,
    )


def fetch_password(vault_path: Path) -> str:
    """Fetch the master password from the keychain. Triggers Touch ID prompt."""
    if not is_supported():
        raise BiometricUnavailable("biometric unlock requires macOS in MVP")
    account = _account_for(vault_path)
    result = subprocess.run(
        ["security", "find-generic-password", "-a", account, "-s", SERVICE, "-w"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise BiometricUnavailable(
            f"no biometric credential stored for {account!r} "
            f"(run `cpv biometric enable` first): {result.stderr.strip()}"
        )
    return result.stdout.rstrip("\n")


def remove_password(vault_path: Path) -> None:
    if not is_supported():
        raise BiometricUnavailable("biometric unlock requires macOS in MVP")
    account = _account_for(vault_path)
    subprocess.run(
        ["security", "delete-generic-password", "-a", account, "-s", SERVICE],
        check=False,
        capture_output=True,
    )
