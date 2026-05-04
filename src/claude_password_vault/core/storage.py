"""SQLite storage layer. Stores ciphertext only — never plaintext."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

VAULT_FORMAT_VERSION = 1


SCHEMA = """
CREATE TABLE IF NOT EXISTS vault_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL,
    kdf_salt BLOB NOT NULL,
    kdf_time INTEGER NOT NULL,
    kdf_memory INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL,
    encrypted_dek BLOB NOT NULL,
    dek_nonce BLOB NOT NULL,
    verifier BLOB NOT NULL,
    verifier_nonce BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entries (
    id TEXT PRIMARY KEY,
    encrypted_data BLOB NOT NULL,
    nonce BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    encrypted_event BLOB NOT NULL,
    nonce BLOB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_entries_updated ON entries(updated_at);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
"""


@dataclass
class VaultMetaRow:
    version: int
    kdf_salt: bytes
    kdf_time: int
    kdf_memory: int
    kdf_parallelism: int
    encrypted_dek: bytes
    dek_nonce: bytes
    verifier: bytes
    verifier_nonce: bytes
    created_at: str


@dataclass
class EntryRow:
    id: str
    encrypted_data: bytes
    nonce: bytes
    created_at: str
    updated_at: str


@dataclass
class AuditRow:
    id: int
    timestamp: str
    encrypted_event: bytes
    nonce: bytes


class VaultExistsError(Exception):
    """Refused to overwrite an existing vault file."""


class VaultNotInitializedError(Exception):
    """Vault file exists but has no metadata row."""


class Storage:
    """Thin wrapper over sqlite3. Owns its connection."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._conn: sqlite3.Connection | None = None

    # ---------- connection lifecycle ----------

    def connect(self) -> None:
        if self._conn is not None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, isolation_level=None)  # autocommit; we use explicit txns
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Storage not connected")
        return self._conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        self.conn.execute("BEGIN")
        try:
            yield self.conn
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")

    # ---------- init / meta ----------

    def init_schema(self) -> None:
        self.conn.executescript(SCHEMA)

    def has_meta(self) -> bool:
        cur = self.conn.execute("SELECT 1 FROM vault_meta WHERE id = 1")
        return cur.fetchone() is not None

    def write_meta(self, m: VaultMetaRow) -> None:
        if self.has_meta():
            raise VaultExistsError("vault_meta row already exists")
        self.conn.execute(
            """
            INSERT INTO vault_meta (
                id, version, kdf_salt, kdf_time, kdf_memory, kdf_parallelism,
                encrypted_dek, dek_nonce, verifier, verifier_nonce, created_at
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                m.version, m.kdf_salt, m.kdf_time, m.kdf_memory, m.kdf_parallelism,
                m.encrypted_dek, m.dek_nonce, m.verifier, m.verifier_nonce, m.created_at,
            ),
        )

    def update_meta_keys(
        self,
        *,
        kdf_salt: bytes,
        encrypted_dek: bytes,
        dek_nonce: bytes,
        verifier: bytes,
        verifier_nonce: bytes,
    ) -> None:
        """Update the password-derived fields in vault_meta.

        Used for `change_password`: KDF salt rotates, DEK gets re-sealed under
        a fresh KEK, and the verifier is regenerated. Entry rows are NOT touched
        because they're encrypted under the DEK, which stays the same.
        """
        cur = self.conn.execute(
            """
            UPDATE vault_meta SET
                kdf_salt = ?,
                encrypted_dek = ?,
                dek_nonce = ?,
                verifier = ?,
                verifier_nonce = ?
            WHERE id = 1
            """,
            (kdf_salt, encrypted_dek, dek_nonce, verifier, verifier_nonce),
        )
        if cur.rowcount == 0:
            raise VaultNotInitializedError("no vault_meta row to update")

    def read_meta(self) -> VaultMetaRow:
        cur = self.conn.execute(
            """
            SELECT version, kdf_salt, kdf_time, kdf_memory, kdf_parallelism,
                   encrypted_dek, dek_nonce, verifier, verifier_nonce, created_at
            FROM vault_meta WHERE id = 1
            """
        )
        row = cur.fetchone()
        if row is None:
            raise VaultNotInitializedError("no vault_meta row found")
        return VaultMetaRow(*row)

    # ---------- entries ----------

    def insert_entry(self, e: EntryRow) -> None:
        self.conn.execute(
            "INSERT INTO entries (id, encrypted_data, nonce, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (e.id, e.encrypted_data, e.nonce, e.created_at, e.updated_at),
        )

    def update_entry(self, e: EntryRow) -> None:
        cur = self.conn.execute(
            "UPDATE entries SET encrypted_data = ?, nonce = ?, updated_at = ? WHERE id = ?",
            (e.encrypted_data, e.nonce, e.updated_at, e.id),
        )
        if cur.rowcount == 0:
            raise KeyError(f"no entry with id={e.id}")

    def delete_entry(self, entry_id: str) -> None:
        cur = self.conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        if cur.rowcount == 0:
            raise KeyError(f"no entry with id={entry_id}")

    def get_entry(self, entry_id: str) -> EntryRow | None:
        row = self.conn.execute(
            "SELECT id, encrypted_data, nonce, created_at, updated_at FROM entries WHERE id = ?",
            (entry_id,),
        ).fetchone()
        return EntryRow(*row) if row else None

    def all_entries(self) -> list[EntryRow]:
        rows = self.conn.execute(
            "SELECT id, encrypted_data, nonce, created_at, updated_at FROM entries ORDER BY updated_at DESC"
        ).fetchall()
        return [EntryRow(*r) for r in rows]

    # ---------- audit log ----------

    def append_audit(self, timestamp: str, encrypted_event: bytes, nonce: bytes) -> None:
        self.conn.execute(
            "INSERT INTO audit_log (timestamp, encrypted_event, nonce) VALUES (?, ?, ?)",
            (timestamp, encrypted_event, nonce),
        )

    def all_audit(self, limit: int | None = None) -> list[AuditRow]:
        sql = "SELECT id, timestamp, encrypted_event, nonce FROM audit_log ORDER BY id DESC"
        if limit is not None:
            sql += f" LIMIT {int(limit)}"
        rows = self.conn.execute(sql).fetchall()
        return [AuditRow(*r) for r in rows]
