"""Domain models. Pure data — no I/O, no crypto."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_id() -> str:
    return str(uuid.uuid4())


@dataclass
class Entry:
    """A single vault entry. Everything except `id` and timestamps is encrypted at rest."""

    name: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)
    folder: str = ""
    totp_secret: str = ""  # parked for v2; field exists so we don't migrate later
    id: str = field(default_factory=_new_id)
    created_at: str = field(default_factory=_now_iso)
    updated_at: str = field(default_factory=_now_iso)

    def touch(self) -> None:
        self.updated_at = _now_iso()

    def matches(self, *, query: str | None = None, tag: str | None = None, folder: str | None = None) -> bool:
        """Case-insensitive substring match across name/url/username; exact match on tag/folder."""
        if query:
            q = query.lower()
            haystack = f"{self.name} {self.url} {self.username}".lower()
            if q not in haystack:
                return False
        if tag and tag not in self.tags:
            return False
        if folder and folder != self.folder:
            return False
        return True

    def to_json(self) -> bytes:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True).encode("utf-8")

    @classmethod
    def from_json(cls, data: bytes) -> Entry:
        d = json.loads(data.decode("utf-8"))
        return cls(**d)

    def public_view(self) -> dict[str, Any]:
        """Metadata-only view, safe to log or list."""
        return {
            "id": self.id,
            "name": self.name,
            "url": self.url,
            "tags": list(self.tags),
            "folder": self.folder,
            "updated_at": self.updated_at,
        }


@dataclass
class AuditEvent:
    """Encrypted audit log entry."""

    type: str          # 'unlock' | 'lock' | 'add' | 'get' | 'list' | 'update' | 'delete' | 'export' | 'import'
    entry_id: str = ""
    detail: str = ""
    timestamp: str = field(default_factory=_now_iso)

    def to_json(self) -> bytes:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True).encode("utf-8")

    @classmethod
    def from_json(cls, data: bytes) -> AuditEvent:
        return cls(**json.loads(data.decode("utf-8")))
