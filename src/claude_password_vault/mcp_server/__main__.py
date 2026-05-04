"""MCP server. Holds a single Vault instance with auto-lock.

Tools:
- vault_unlock(master_password)
- vault_lock()
- vault_list({query?, tag?, folder?})
- vault_get(name_or_id, {include_secrets?})         -- RETURNS SECRETS when requested
- vault_add(entry)
- vault_update(id, patch)
- vault_delete(id)
- vault_generate_password(opts)                      -- RETURNS A SECRET (the password)

Tool descriptions tag secret-returning calls so the calling LLM can handle
them with care (e.g., not echo to the user channel unprompted).
"""

from __future__ import annotations

import asyncio
from dataclasses import asdict
from typing import Any

from claude_password_vault.core import config
from claude_password_vault.core.models import Entry
from claude_password_vault.core.password_gen import PasswordOptions, generate_password
from claude_password_vault.core.vault import EntryNotFoundError, Vault, VaultLockedError


class Session:
    """Singleton-ish vault session with auto-lock."""

    def __init__(self) -> None:
        self._vault: Vault | None = None
        self._autolock_seconds: float = config.autolock_minutes() * 60.0

    def is_unlocked(self) -> bool:
        if self._vault is None:
            return False
        if self._vault.maybe_autolock(self._autolock_seconds):
            self._vault.close()
            self._vault = None
            return False
        return not self._vault.is_locked

    def unlock(self, master_password: str) -> None:
        if self._vault is not None:
            self._vault.close()
        path = config.vault_path()
        if not path.exists():
            raise FileNotFoundError(
                f"no vault at {path}; create one with `cpv init` before using the MCP server"
            )
        v = Vault.open(path)
        v.unlock(master_password)
        self._vault = v

    def lock(self) -> None:
        if self._vault is not None:
            self._vault.close()
            self._vault = None

    def vault(self) -> Vault:
        if not self.is_unlocked():
            raise VaultLockedError("vault is locked; call vault_unlock(master_password) first")
        assert self._vault is not None
        return self._vault


SESSION = Session()


# ---------- tool implementations (sync) ----------

def tool_unlock(master_password: str) -> dict[str, Any]:
    SESSION.unlock(master_password)
    return {"ok": True, "autolock_minutes": config.autolock_minutes()}


def tool_lock() -> dict[str, Any]:
    SESSION.lock()
    return {"ok": True}


def tool_list(query: str | None = None, tag: str | None = None, folder: str | None = None) -> list[dict[str, Any]]:
    v = SESSION.vault()
    return [e.public_view() for e in v.list(query=query, tag=tag, folder=folder)]


def tool_get(name_or_id: str, include_secrets: bool = False) -> dict[str, Any]:
    v = SESSION.vault()
    try:
        e = v.get(name_or_id)
    except EntryNotFoundError as ex:
        return {"error": "not_found", "message": str(ex)}
    if include_secrets:
        return asdict(e)
    return e.public_view()


def tool_add(entry: dict[str, Any]) -> dict[str, Any]:
    v = SESSION.vault()
    e = Entry(
        name=entry["name"],
        username=entry.get("username", ""),
        password=entry.get("password", ""),
        url=entry.get("url", ""),
        notes=entry.get("notes", ""),
        tags=list(entry.get("tags", []) or []),
        folder=entry.get("folder", ""),
        totp_secret=entry.get("totp_secret", ""),
    )
    return {"id": v.add(e)}


def tool_update(entry_id: str, patch: dict[str, Any]) -> dict[str, Any]:
    v = SESSION.vault()
    try:
        updated = v.update(entry_id, patch)
    except EntryNotFoundError as ex:
        return {"error": "not_found", "message": str(ex)}
    return {"ok": True, "id": updated.id, "updated_at": updated.updated_at}


def tool_delete(entry_id: str) -> dict[str, Any]:
    v = SESSION.vault()
    try:
        v.delete(entry_id)
    except KeyError:
        return {"error": "not_found"}
    return {"ok": True}


def tool_generate(
    length: int = 20,
    uppercase: bool = True,
    lowercase: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> dict[str, Any]:
    pw = generate_password(PasswordOptions(
        length=length,
        uppercase=uppercase,
        lowercase=lowercase,
        digits=digits,
        symbols=symbols,
        exclude_ambiguous=exclude_ambiguous,
    ))
    return {"password": pw}


# ---------- MCP wiring ----------

def main() -> None:
    """Run the MCP server over stdio. Requires `mcp` extra installed."""
    try:
        from mcp.server import Server
        from mcp.server.stdio import stdio_server
        from mcp.types import TextContent, Tool
    except ImportError:
        import sys
        print(
            "error: MCP SDK not installed. Install with: pip install 'claude-password-vault[mcp]'",
            file=sys.stderr,
        )
        sys.exit(2)

    import json

    server = Server("claude_password_vault")

    @server.list_tools()
    async def list_tools() -> list[Tool]:  # type: ignore[no-redef]
        return [
            Tool(
                name="vault_unlock",
                description="Unlock the vault with the master password. Required before any other tool. Does NOT return secrets.",
                inputSchema={
                    "type": "object",
                    "properties": {"master_password": {"type": "string"}},
                    "required": ["master_password"],
                },
            ),
            Tool(
                name="vault_lock",
                description="Lock the vault and zero keys from memory. Does NOT return secrets.",
                inputSchema={"type": "object", "properties": {}},
            ),
            Tool(
                name="vault_list",
                description="List entries (metadata only — name, url, tags, folder, updated_at). Does NOT return passwords.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "tag": {"type": "string"},
                        "folder": {"type": "string"},
                    },
                },
            ),
            Tool(
                name="vault_get",
                description=(
                    "Get an entry by id or exact name. RETURNS SECRETS (password, notes, totp) "
                    "when include_secrets=true. Treat the response as sensitive: do not echo the "
                    "password to the user unless they explicitly asked for it."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "name_or_id": {"type": "string"},
                        "include_secrets": {"type": "boolean", "default": False},
                    },
                    "required": ["name_or_id"],
                },
            ),
            Tool(
                name="vault_add",
                description="Add a new entry. Does NOT return secrets.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "entry": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "username": {"type": "string"},
                                "password": {"type": "string"},
                                "url": {"type": "string"},
                                "notes": {"type": "string"},
                                "tags": {"type": "array", "items": {"type": "string"}},
                                "folder": {"type": "string"},
                            },
                            "required": ["name"],
                        }
                    },
                    "required": ["entry"],
                },
            ),
            Tool(
                name="vault_update",
                description="Update fields on an entry by id. Does NOT return secrets.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "patch": {"type": "object"},
                    },
                    "required": ["id", "patch"],
                },
            ),
            Tool(
                name="vault_delete",
                description="Delete an entry by id. Does NOT return secrets.",
                inputSchema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
            ),
            Tool(
                name="vault_generate_password",
                description=(
                    "Generate a strong random password. RETURNS A SECRET (the password itself) — "
                    "treat the response as sensitive."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "length": {"type": "integer", "default": 20},
                        "uppercase": {"type": "boolean", "default": True},
                        "lowercase": {"type": "boolean", "default": True},
                        "digits": {"type": "boolean", "default": True},
                        "symbols": {"type": "boolean", "default": True},
                        "exclude_ambiguous": {"type": "boolean", "default": False},
                    },
                },
            ),
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:  # type: ignore[no-redef]
        try:
            if name == "vault_unlock":
                result = tool_unlock(arguments["master_password"])
            elif name == "vault_lock":
                result = tool_lock()
            elif name == "vault_list":
                result = tool_list(
                    query=arguments.get("query"),
                    tag=arguments.get("tag"),
                    folder=arguments.get("folder"),
                )
            elif name == "vault_get":
                result = tool_get(
                    arguments["name_or_id"],
                    include_secrets=arguments.get("include_secrets", False),
                )
            elif name == "vault_add":
                result = tool_add(arguments["entry"])
            elif name == "vault_update":
                result = tool_update(arguments["id"], arguments["patch"])
            elif name == "vault_delete":
                result = tool_delete(arguments["id"])
            elif name == "vault_generate_password":
                result = tool_generate(**arguments)
            else:
                result = {"error": "unknown_tool", "name": name}
        except VaultLockedError as e:
            result = {"error": "locked", "message": str(e)}
        except Exception as e:  # noqa: BLE001
            result = {"error": "internal", "message": str(e)}
        return [TextContent(type="text", text=json.dumps(result))]

    async def run() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    asyncio.run(run())


if __name__ == "__main__":
    main()
