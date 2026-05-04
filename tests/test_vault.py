"""Vault integration tests."""

from __future__ import annotations

import time

import pytest

from claude_password_vault.core import crypto
from claude_password_vault.core.models import Entry
from claude_password_vault.core.storage import VaultExistsError
from claude_password_vault.core.vault import (
    EntryNotFoundError,
    Vault,
    VaultLockedError,
)


def _init(path, password="hunter2", fast_kdf=None):
    """Helper: init with fast KDF unless overridden."""
    if fast_kdf is None:
        fast_kdf = crypto.KdfParams(time_cost=1, memory_kib=8192, parallelism=1, salt=crypto.random_salt())
    return Vault.init(path, password, kdf_params=fast_kdf)


def test_init_creates_file(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    assert vault_path.exists()
    assert not v.is_locked
    v.close()


def test_init_refuses_existing(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    v.close()
    with pytest.raises(VaultExistsError):
        Vault.init(vault_path, "pw", kdf_params=fast_kdf)


def test_open_locked_then_unlock(vault_path, fast_kdf):
    v = _init(vault_path, "correct-pw", fast_kdf=fast_kdf)
    v.close()
    v2 = Vault.open(vault_path)
    assert v2.is_locked
    v2.unlock("correct-pw")
    assert not v2.is_locked
    v2.close()


def test_wrong_password_fails(vault_path, fast_kdf):
    v = _init(vault_path, "right", fast_kdf=fast_kdf)
    v.close()
    v2 = Vault.open(vault_path)
    with pytest.raises(crypto.WrongPasswordError):
        v2.unlock("wrong")
    assert v2.is_locked
    v2.close()


def test_locked_vault_blocks_operations(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    v.lock()
    with pytest.raises(VaultLockedError):
        v.add(Entry(name="x"))
    with pytest.raises(VaultLockedError):
        v.list()
    v.close()


def test_full_crud_cycle(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)

    eid = v.add(Entry(name="github", username="me", password="pw1", url="https://github.com", tags=["dev"]))
    eid2 = v.add(Entry(name="email", username="me@x.com", password="pw2", folder="personal"))

    listed = v.list()
    assert len(listed) == 2
    names = {e.name for e in listed}
    assert names == {"github", "email"}

    by_id = v.get(eid)
    assert by_id.password == "pw1"

    by_name = v.get("github")
    assert by_name.id == eid

    by_tag = v.list(tag="dev")
    assert len(by_tag) == 1 and by_tag[0].name == "github"

    by_folder = v.list(folder="personal")
    assert len(by_folder) == 1 and by_folder[0].name == "email"

    by_query = v.list(query="github")
    assert len(by_query) == 1

    updated = v.update(eid, {"password": "new-pw", "tags": ["dev", "important"]})
    assert updated.password == "new-pw"
    assert "important" in updated.tags

    v.delete(eid2)
    assert len(v.list()) == 1
    with pytest.raises(EntryNotFoundError):
        v.get(eid2)

    v.close()


def test_persistence_across_reopen(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    eid = v.add(Entry(name="persisted", password="secret"))
    v.close()

    v2 = Vault.open(vault_path)
    v2.unlock("pw")
    e = v2.get(eid)
    assert e.password == "secret"
    v2.close()


def test_audit_log_records_events(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    eid = v.add(Entry(name="x", password="y"))
    v.get(eid)
    v.list()
    v.update(eid, {"password": "z"})
    v.delete(eid)

    events = v.recent_audit(limit=20)
    types = [e.type for e in events]
    # events come back DESC, but we just check the set of expected types
    assert "init" in types
    assert "unlock" not in types  # no separate unlock for init path
    assert "add" in types
    assert "get" in types
    assert "list" in types
    assert "update" in types
    assert "delete" in types
    v.close()


def test_lock_clears_dek(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    assert v._dek is not None
    v.lock()
    assert v._dek is None
    assert v.is_locked
    v.close()


def test_export_import_roundtrip(vault_path, tmp_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    eid = v.add(Entry(name="backed-up", password="secret-payload"))
    backup = tmp_path / "backup.cpvbackup"
    v.export_backup(backup)
    v.close()

    new_path = tmp_path / "restored.db"
    Vault.import_backup(backup, new_path)

    v2 = Vault.open(new_path)
    v2.unlock("pw")
    assert v2.get(eid).password == "secret-payload"
    v2.close()


def test_import_refuses_overwrite(vault_path, tmp_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    backup = tmp_path / "backup.cpvbackup"
    v.export_backup(backup)
    v.close()
    # vault_path now exists; import should refuse.
    with pytest.raises(VaultExistsError):
        Vault.import_backup(backup, vault_path)


def test_autolock(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    # Force a stale activity timestamp.
    v._last_activity = time.monotonic() - 100
    locked = v.maybe_autolock(timeout_seconds=10)
    assert locked is True
    assert v.is_locked
    # Calling again on a locked vault is a no-op.
    assert v.maybe_autolock(timeout_seconds=10) is False
    v.close()


def test_context_manager(vault_path, fast_kdf):
    with _init(vault_path, "pw", fast_kdf=fast_kdf) as v:
        v.add(Entry(name="ctx", password="x"))
        assert not v.is_locked
    # After context exit, vault is closed.


def test_immutable_fields_in_update(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    eid = v.add(Entry(name="x", password="y"))
    original = v.get(eid)
    # Trying to mutate id/created_at via patch is silently ignored.
    updated = v.update(eid, {"id": "fake-id", "created_at": "2000-01-01T00:00:00+00:00", "name": "y"})
    assert updated.id == original.id
    assert updated.created_at == original.created_at
    assert updated.name == "y"
    v.close()


def test_change_password(vault_path, fast_kdf):
    """Old password stops working, new password unlocks the same entries."""
    v = _init(vault_path, "old-pw", fast_kdf=fast_kdf)
    eid = v.add(Entry(name="x", password="entry-secret"))
    original_audit_count = len(v.recent_audit(limit=100))
    v.close()

    Vault.change_password(vault_path, "old-pw", "new-pw")

    # Old password is now wrong.
    v2 = Vault.open(vault_path)
    with pytest.raises(crypto.WrongPasswordError):
        v2.unlock("old-pw")

    # New password works; entries decrypt unchanged.
    v2.unlock("new-pw")
    fetched = v2.get(eid)
    assert fetched.password == "entry-secret"

    # Audit log includes the change_password event.
    types = [e.type for e in v2.recent_audit(limit=100)]
    assert "change_password" in types
    v2.close()


def test_change_password_wrong_current_fails(vault_path, fast_kdf):
    v = _init(vault_path, "right", fast_kdf=fast_kdf)
    v.close()
    with pytest.raises(crypto.WrongPasswordError):
        Vault.change_password(vault_path, "wrong", "new-pw")
    # Original password still works after a failed attempt.
    v2 = Vault.open(vault_path)
    v2.unlock("right")
    v2.close()


def test_change_password_same_password_rejected(vault_path, fast_kdf):
    v = _init(vault_path, "samesame", fast_kdf=fast_kdf)
    v.close()
    with pytest.raises(ValueError):
        Vault.change_password(vault_path, "samesame", "samesame")


def test_change_password_rotates_salt(vault_path, fast_kdf):
    """Confirms a fresh salt is generated — even if the password were the same string,
    the kdf_salt would differ. We use different passwords here for the actual test."""
    from claude_password_vault.core.storage import Storage
    v = _init(vault_path, "old", fast_kdf=fast_kdf)
    v.close()
    s = Storage(vault_path)
    s.connect()
    salt_before = s.read_meta().kdf_salt
    s.close()

    Vault.change_password(vault_path, "old", "new")

    s = Storage(vault_path)
    s.connect()
    salt_after = s.read_meta().kdf_salt
    s.close()
    assert salt_before != salt_after


def test_change_password_missing_vault(tmp_path, fast_kdf):
    nonexistent = tmp_path / "ghost.db"
    with pytest.raises(FileNotFoundError):
        Vault.change_password(nonexistent, "any", "any2")


def test_unknown_field_in_update_raises(vault_path, fast_kdf):
    v = _init(vault_path, "pw", fast_kdf=fast_kdf)
    eid = v.add(Entry(name="x"))
    with pytest.raises(KeyError):
        v.update(eid, {"nonexistent_field": "value"})
    v.close()
