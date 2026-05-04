"""End-to-end programmatic example.

Creates a sample vault, adds a couple of entries, lists them, retrieves
one, and exports a backup. Safe to run — uses a tmp directory.

    python examples/example_session.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from claude_password_vault.core import crypto
from claude_password_vault.core.models import Entry
from claude_password_vault.core.password_gen import PasswordOptions, generate_password
from claude_password_vault.core.vault import Vault


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        vault_path = Path(tmp) / "demo_vault.db"

        # Production: omit kdf_params and we'll use Argon2id with 64 MiB / 3 iters.
        # Demo: use cheap params so the example runs in milliseconds.
        fast = crypto.KdfParams(
            time_cost=1, memory_kib=8192, parallelism=1, salt=crypto.random_salt()
        )

        # ---------- init ----------
        with Vault.init(vault_path, "demo-master-password", kdf_params=fast) as v:
            print(f"vault initialized at {vault_path}")

            # ---------- add ----------
            generated = generate_password(PasswordOptions(length=24))
            github_id = v.add(Entry(
                name="github",
                username="me",
                password=generated,
                url="https://github.com/me",
                tags=["dev"],
            ))
            v.add(Entry(
                name="email",
                username="me@example.com",
                password="not-actually-this-but-you-get-the-idea",
                url="https://mail.example.com",
                folder="personal",
            ))
            print(f"added github with id={github_id[:8]}…  password={generated}")

            # ---------- list ----------
            print("\nall entries (metadata only):")
            for e in v.list():
                print(f"  {e.id[:8]}  {e.name:<10}  tags={e.tags}  folder={e.folder!r}")

            # ---------- get by name ----------
            fetched = v.get("github")
            print(f"\nfetched 'github' — password matches: {fetched.password == generated}")

            # ---------- audit log ----------
            print("\nrecent audit events:")
            for ev in v.recent_audit(limit=5):
                print(f"  {ev.timestamp}  {ev.type:<8}  {ev.entry_id[:8] if ev.entry_id else ''}")

            # ---------- backup ----------
            backup = Path(tmp) / "backup.cpvbackup"
            v.export_backup(backup)
            print(f"\nexported backup ({backup.stat().st_size} bytes) -> {backup}")

        # ---------- restore + reopen ----------
        restored = Path(tmp) / "restored.db"
        Vault.import_backup(backup, restored)
        with Vault.open(restored) as v2:
            v2.unlock("demo-master-password")
            print(f"restored vault has {len(v2.list())} entries (unchanged)")


if __name__ == "__main__":
    main()
