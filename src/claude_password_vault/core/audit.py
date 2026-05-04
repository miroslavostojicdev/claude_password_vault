"""Encrypted audit log helpers.

Events are sealed with the DEK and stored in the audit_log table.
The plaintext timestamp is duplicated into the row for ordering;
all other event detail is encrypted.
"""

from __future__ import annotations

from datetime import datetime, timezone

from claude_password_vault.core import crypto
from claude_password_vault.core.models import AuditEvent
from claude_password_vault.core.storage import AuditRow, Storage


def record(storage: Storage, dek: bytes, event: AuditEvent) -> None:
    """Seal an AuditEvent and append to audit_log."""
    nonce, ct = crypto.seal(dek, event.to_json())
    storage.append_audit(event.timestamp, ct, nonce)


def read_recent(storage: Storage, dek: bytes, limit: int = 50) -> list[AuditEvent]:
    """Decrypt and return up to `limit` most recent audit events."""
    rows: list[AuditRow] = storage.all_audit(limit=limit)
    out: list[AuditEvent] = []
    for r in rows:
        pt = crypto.open_(dek, r.nonce, r.encrypted_event)
        out.append(AuditEvent.from_json(pt))
    return out


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
