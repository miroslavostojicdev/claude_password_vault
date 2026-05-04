"""Storage layer tests — schema, CRUD, transactions."""

from __future__ import annotations

import pytest

from claude_password_vault.core.storage import (
    EntryRow,
    Storage,
    VaultExistsError,
    VaultMetaRow,
    VaultNotInitializedError,
)


def _meta() -> VaultMetaRow:
    return VaultMetaRow(
        version=1,
        kdf_salt=b"\x00" * 16,
        kdf_time=1,
        kdf_memory=8192,
        kdf_parallelism=1,
        encrypted_dek=b"\x01" * 60,
        dek_nonce=b"\x02" * 12,
        verifier=b"\x03" * 60,
        verifier_nonce=b"\x04" * 12,
        created_at="2026-05-04T00:00:00+00:00",
    )


def test_init_and_meta_roundtrip(vault_path):
    s = Storage(vault_path)
    s.connect()
    s.init_schema()
    assert not s.has_meta()
    with s.transaction():
        s.write_meta(_meta())
    assert s.has_meta()
    read = s.read_meta()
    assert read.version == 1
    assert read.kdf_salt == b"\x00" * 16
    s.close()


def test_write_meta_twice_fails(vault_path):
    s = Storage(vault_path)
    s.connect()
    s.init_schema()
    with s.transaction():
        s.write_meta(_meta())
    with pytest.raises(VaultExistsError):
        with s.transaction():
            s.write_meta(_meta())
    s.close()


def test_read_meta_missing(vault_path):
    s = Storage(vault_path)
    s.connect()
    s.init_schema()
    with pytest.raises(VaultNotInitializedError):
        s.read_meta()
    s.close()


def test_entry_crud(vault_path):
    s = Storage(vault_path)
    s.connect()
    s.init_schema()
    e = EntryRow(
        id="abc-1",
        encrypted_data=b"ciphertext",
        nonce=b"\x00" * 12,
        created_at="2026-05-04T00:00:00+00:00",
        updated_at="2026-05-04T00:00:00+00:00",
    )
    with s.transaction():
        s.insert_entry(e)
    assert s.get_entry("abc-1") == e
    assert len(s.all_entries()) == 1

    e2 = EntryRow(
        id="abc-1",
        encrypted_data=b"updated-ciphertext",
        nonce=b"\xff" * 12,
        created_at=e.created_at,
        updated_at="2026-05-04T01:00:00+00:00",
    )
    with s.transaction():
        s.update_entry(e2)
    assert s.get_entry("abc-1").encrypted_data == b"updated-ciphertext"

    with s.transaction():
        s.delete_entry("abc-1")
    assert s.get_entry("abc-1") is None
    s.close()


def test_update_missing_entry_raises(vault_path):
    s = Storage(vault_path)
    s.connect()
    s.init_schema()
    e = EntryRow(id="missing", encrypted_data=b"x", nonce=b"\x00" * 12,
                 created_at="t", updated_at="t")
    with pytest.raises(KeyError):
        with s.transaction():
            s.update_entry(e)
    s.close()


def test_transaction_rollback(vault_path):
    s = Storage(vault_path)
    s.connect()
    s.init_schema()
    e = EntryRow(id="x", encrypted_data=b"x", nonce=b"\x00" * 12,
                 created_at="t", updated_at="t")
    with pytest.raises(RuntimeError):
        with s.transaction():
            s.insert_entry(e)
            raise RuntimeError("boom")
    assert s.get_entry("x") is None
    s.close()


def test_audit_append_and_read(vault_path):
    s = Storage(vault_path)
    s.connect()
    s.init_schema()
    with s.transaction():
        s.append_audit("2026-05-04T00:00:00+00:00", b"ct1", b"\x00" * 12)
        s.append_audit("2026-05-04T00:01:00+00:00", b"ct2", b"\x01" * 12)
    rows = s.all_audit()
    assert len(rows) == 2
    # ordered DESC by id
    assert rows[0].encrypted_event == b"ct2"
    assert rows[1].encrypted_event == b"ct1"
    rows = s.all_audit(limit=1)
    assert len(rows) == 1
    s.close()
