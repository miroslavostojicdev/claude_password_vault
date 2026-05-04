"""High-level Vault API. This is what frontends (CLI, MCP) consume.

Lifecycle:
    Vault.init(path, password)        -> creates a new vault file
    v = Vault.open(path)              -> returns a *locked* vault
    v.unlock(password)                -> decrypts DEK; vault is usable
    v.add(...) / v.get(...) / ...     -> CRUD; requires unlocked
    v.lock()                          -> wipes keys from memory

Auto-lock: timestamp-based. The vault tracks `last_activity_at` and
becomes locked if `idle_seconds_exceeds(timeout)` returns True. The MCP
server checks this on every tool call. The CLI doesn't need it (each
invocation is a fresh process).
"""

from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from claude_password_vault.core import audit, crypto
from claude_password_vault.core.models import AuditEvent, Entry
from claude_password_vault.core.storage import (
    EntryRow,
    Storage,
    VaultExistsError,
    VaultMetaRow,
    VaultNotInitializedError,
)


class VaultLockedError(Exception):
    """Operation requires an unlocked vault."""


class EntryNotFoundError(KeyError):
    """No entry matched the given id or name."""


class Vault:
    """Encrypted password vault.

    Construct via `Vault.open(path)` or `Vault.init(path, password)`. The
    constructor is internal — call sites should use the classmethods so
    that intent (init vs. open) is explicit.
    """

    def __init__(self, storage: Storage) -> None:
        self._storage = storage
        self._dek: bytearray | None = None  # mutable so we can zero it
        self._meta: VaultMetaRow | None = None
        self._last_activity: float | None = None

    # ---------- factories ----------

    @classmethod
    def init(cls, path: Path, master_password: str, *, kdf_params: crypto.KdfParams | None = None) -> Vault:
        """Create a new vault file at `path`. Raises VaultExistsError if one exists."""
        path = Path(path)
        if path.exists() and path.stat().st_size > 0:
            raise VaultExistsError(f"vault file already exists at {path}")

        params = kdf_params or crypto.KdfParams(salt=crypto.random_salt())
        if not params.salt:
            params = crypto.KdfParams(
                time_cost=params.time_cost,
                memory_kib=params.memory_kib,
                parallelism=params.parallelism,
                salt=crypto.random_salt(),
            )

        kek = crypto.derive_kek(master_password, params)
        dek = crypto.random_key()
        dek_nonce, encrypted_dek = crypto.seal(kek, dek)
        verifier_nonce, verifier_ct = crypto.make_verifier(kek)

        storage = Storage(path)
        storage.connect()
        try:
            storage.init_schema()
            meta = VaultMetaRow(
                version=1,
                kdf_salt=params.salt,
                kdf_time=params.time_cost,
                kdf_memory=params.memory_kib,
                kdf_parallelism=params.parallelism,
                encrypted_dek=encrypted_dek,
                dek_nonce=dek_nonce,
                verifier=verifier_ct,
                verifier_nonce=verifier_nonce,
                created_at=audit.now_iso(),
            )
            with storage.transaction():
                storage.write_meta(meta)
            v = cls(storage)
            v._meta = meta
            v._dek = bytearray(dek)
            v._touch()
            with storage.transaction():
                audit.record(storage, dek, AuditEvent(type="init"))
            return v
        finally:
            # KEK is no longer needed past this point.
            kek_buf = bytearray(kek)
            crypto.zero(kek_buf)

    @classmethod
    def change_password(cls, path: Path, current_password: str, new_password: str) -> None:
        """Rotate the master password without re-encrypting any entries.

        Steps:
        1. Verify `current_password` by re-deriving the old KEK and checking the verifier.
        2. Decrypt the DEK with the old KEK.
        3. Generate a fresh salt and derive a new KEK from `new_password`.
        4. Re-seal the DEK with the new KEK, regenerate the verifier, write back.

        The DEK is unchanged, so all existing entries decrypt under the new password.
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"no vault at {path}")
        if current_password == new_password:
            raise ValueError("new password must differ from current password")

        storage = Storage(path)
        storage.connect()
        try:
            meta = storage.read_meta()
            old_params = crypto.KdfParams(
                time_cost=meta.kdf_time,
                memory_kib=meta.kdf_memory,
                parallelism=meta.kdf_parallelism,
                salt=meta.kdf_salt,
            )
            old_kek = crypto.derive_kek(current_password, old_params)
            try:
                crypto.check_verifier(old_kek, meta.verifier_nonce, meta.verifier)
                dek = crypto.open_(old_kek, meta.dek_nonce, meta.encrypted_dek)
            finally:
                crypto.zero(bytearray(old_kek))

            # Fresh salt — old grinding work doesn't help an attacker with the new file.
            new_salt = crypto.random_salt()
            new_params = crypto.KdfParams(
                time_cost=meta.kdf_time,
                memory_kib=meta.kdf_memory,
                parallelism=meta.kdf_parallelism,
                salt=new_salt,
            )
            new_kek = crypto.derive_kek(new_password, new_params)
            try:
                new_dek_nonce, new_encrypted_dek = crypto.seal(new_kek, dek)
                new_verifier_nonce, new_verifier = crypto.make_verifier(new_kek)
            finally:
                crypto.zero(bytearray(new_kek))

            with storage.transaction():
                storage.update_meta_keys(
                    kdf_salt=new_salt,
                    encrypted_dek=new_encrypted_dek,
                    dek_nonce=new_dek_nonce,
                    verifier=new_verifier,
                    verifier_nonce=new_verifier_nonce,
                )
                audit.record(storage, dek, AuditEvent(type="change_password"))

            crypto.zero(bytearray(dek))
        finally:
            storage.close()

    @classmethod
    def open(cls, path: Path) -> Vault:
        """Open an existing vault file. Returned vault is locked — call .unlock()."""
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"no vault at {path}")
        storage = Storage(path)
        storage.connect()
        if not storage.has_meta():
            raise VaultNotInitializedError(f"{path} has no vault_meta")
        v = cls(storage)
        v._meta = storage.read_meta()
        return v

    # ---------- lifecycle ----------

    @property
    def is_locked(self) -> bool:
        return self._dek is None

    def unlock(self, master_password: str) -> None:
        if not self.is_locked:
            self._touch()
            return
        assert self._meta is not None
        params = crypto.KdfParams(
            time_cost=self._meta.kdf_time,
            memory_kib=self._meta.kdf_memory,
            parallelism=self._meta.kdf_parallelism,
            salt=self._meta.kdf_salt,
        )
        kek = crypto.derive_kek(master_password, params)
        try:
            crypto.check_verifier(kek, self._meta.verifier_nonce, self._meta.verifier)
            dek = crypto.open_(kek, self._meta.dek_nonce, self._meta.encrypted_dek)
        finally:
            kek_buf = bytearray(kek)
            crypto.zero(kek_buf)
        self._dek = bytearray(dek)
        self._touch()
        with self._storage.transaction():
            audit.record(self._storage, bytes(self._dek), AuditEvent(type="unlock"))

    def lock(self) -> None:
        if self._dek is None:
            return
        with self._storage.transaction():
            audit.record(self._storage, bytes(self._dek), AuditEvent(type="lock"))
        crypto.zero(self._dek)
        self._dek = None
        self._last_activity = None

    def close(self) -> None:
        self.lock()
        self._storage.close()

    def __enter__(self) -> Vault:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    # ---------- auto-lock helpers ----------

    def _touch(self) -> None:
        self._last_activity = time.monotonic()

    def idle_seconds(self) -> float:
        if self._last_activity is None:
            return 0.0
        return time.monotonic() - self._last_activity

    def maybe_autolock(self, timeout_seconds: float) -> bool:
        """Lock if idle for >= timeout_seconds. Returns True if it locked."""
        if self.is_locked:
            return False
        if self.idle_seconds() >= timeout_seconds:
            self.lock()
            return True
        return False

    # ---------- internal: require unlock + DEK access ----------

    def _require_unlocked(self) -> bytes:
        if self._dek is None:
            raise VaultLockedError("vault is locked; call .unlock(password) first")
        self._touch()
        return bytes(self._dek)

    # ---------- CRUD ----------

    def add(self, entry: Entry) -> str:
        dek = self._require_unlocked()
        nonce, ct = crypto.seal(dek, entry.to_json())
        row = EntryRow(
            id=entry.id,
            encrypted_data=ct,
            nonce=nonce,
            created_at=entry.created_at,
            updated_at=entry.updated_at,
        )
        with self._storage.transaction():
            self._storage.insert_entry(row)
            audit.record(self._storage, dek, AuditEvent(type="add", entry_id=entry.id))
        return entry.id

    def get(self, name_or_id: str) -> Entry:
        """Resolve by exact id, then by case-insensitive name match (first wins)."""
        dek = self._require_unlocked()
        # Try id first.
        row = self._storage.get_entry(name_or_id)
        if row is not None:
            entry = self._decrypt_row(row, dek)
            with self._storage.transaction():
                audit.record(self._storage, dek, AuditEvent(type="get", entry_id=entry.id))
            return entry
        # Fallback: name search.
        target = name_or_id.lower()
        for r in self._storage.all_entries():
            entry = self._decrypt_row(r, dek)
            if entry.name.lower() == target:
                with self._storage.transaction():
                    audit.record(self._storage, dek, AuditEvent(type="get", entry_id=entry.id))
                return entry
        raise EntryNotFoundError(name_or_id)

    def list(
        self,
        *,
        query: str | None = None,
        tag: str | None = None,
        folder: str | None = None,
    ) -> list[Entry]:
        dek = self._require_unlocked()
        out: list[Entry] = []
        for r in self._storage.all_entries():
            e = self._decrypt_row(r, dek)
            if e.matches(query=query, tag=tag, folder=folder):
                out.append(e)
        with self._storage.transaction():
            audit.record(self._storage, dek, AuditEvent(type="list", detail=f"n={len(out)}"))
        return out

    def update(self, entry_id: str, patch: dict[str, Any]) -> Entry:
        dek = self._require_unlocked()
        row = self._storage.get_entry(entry_id)
        if row is None:
            raise EntryNotFoundError(entry_id)
        current = self._decrypt_row(row, dek)
        d = asdict(current)
        for k, v in patch.items():
            if k in {"id", "created_at"}:
                continue  # immutable fields
            if k not in d:
                raise KeyError(f"unknown field: {k}")
            d[k] = v
        updated = Entry(**d)
        updated.touch()
        nonce, ct = crypto.seal(dek, updated.to_json())
        new_row = EntryRow(
            id=updated.id,
            encrypted_data=ct,
            nonce=nonce,
            created_at=updated.created_at,
            updated_at=updated.updated_at,
        )
        with self._storage.transaction():
            self._storage.update_entry(new_row)
            audit.record(self._storage, dek, AuditEvent(type="update", entry_id=updated.id))
        return updated

    def delete(self, entry_id: str) -> None:
        dek = self._require_unlocked()
        with self._storage.transaction():
            self._storage.delete_entry(entry_id)
            audit.record(self._storage, dek, AuditEvent(type="delete", entry_id=entry_id))

    # ---------- audit ----------

    def recent_audit(self, limit: int = 50) -> list[AuditEvent]:
        dek = self._require_unlocked()
        return audit.read_recent(self._storage, dek, limit=limit)

    # ---------- backup ----------

    def export_backup(self, dest: Path) -> None:
        """Write an encrypted backup of the vault to `dest`.

        Uses SQLite's online backup API so we get a consistent snapshot
        even with the WAL journal active. The backup is itself a SQLite
        file with the same schema and ciphertext — no key material is
        added or removed.
        """
        import sqlite3

        dek = self._require_unlocked()  # caller must prove vault ownership
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            dest.unlink()
        # Audit FIRST so the audit row is included in the snapshot.
        with self._storage.transaction():
            audit.record(self._storage, dek, AuditEvent(type="export", detail=str(dest)))
        target = sqlite3.connect(dest)
        try:
            self._storage.conn.backup(target)
        finally:
            target.close()

    @classmethod
    def import_backup(cls, src: Path, dest: Path) -> None:
        """Copy a backup file into place. Caller must then .open() and .unlock()."""
        src, dest = Path(src), Path(dest)
        if dest.exists() and dest.stat().st_size > 0:
            raise VaultExistsError(f"refusing to overwrite existing vault at {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(src.read_bytes())

    # ---------- internals ----------

    def _decrypt_row(self, row: EntryRow, dek: bytes) -> Entry:
        pt = crypto.open_(dek, row.nonce, row.encrypted_data)
        return Entry.from_json(pt)
