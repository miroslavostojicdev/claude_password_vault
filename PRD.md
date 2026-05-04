# claude_password_vault — PRD

**Status:** v0.1 (MVP scope)
**Owner:** Miki
**Last updated:** 2026-05-04

## 1. Problem & one-liner

A local-first, encrypted password vault unlocked with a master password. Usable as a CLI, as an MCP server (so Claude can read/write entries through tool calls), and — in v1.1 — as a Chrome extension. Single user, single machine for v1; sync is parked.

## 2. Users

- **Primary:** the project owner (single user, local macOS first).
- **Secondary:** Claude itself, when invoked with the MCP server attached.

## 3. Goals / non-goals

**Goals**
- Strong, defensible cryptography using only audited libraries (no hand-rolled crypto).
- Three frontends sharing one core: CLI, MCP, Chrome extension (v1.1).
- "Local-first" — vault file lives on disk, no network calls in MVP.

**Non-goals (explicit)**
- Multi-user / multi-tenant.
- Cloud sync.
- Defending against an attacker with code execution on the unlocked host (see THREAT_MODEL.md).
- Defending against memory-scraping attacks while unlocked (Python limitation; tracked as Rust rewrite in FUTURE.md).

## 4. Tech stack

| Layer | Choice | Reason |
|---|---|---|
| Language | Python 3.11+ | Fast iteration, easy to read/hack on |
| KDF | `argon2-cffi` (Argon2id) | Memory-hard, current best practice |
| Symmetric crypto | `cryptography` (AES-256-GCM) | Audited, OpenSSL-backed, AEAD |
| Storage | SQLite (stdlib `sqlite3`) | Zero deps, single file, transactional |
| CLI | `typer` | Type-hinted, ergonomic |
| MCP | official `mcp` Python SDK | Standard protocol implementation |
| Clipboard | `pyperclip` | Cross-platform |
| Tests | `pytest` + `hypothesis` | Property-based crypto round-trips |
| Packaging | `pyproject.toml` + `pipx` | Standard, no global pollution |

**Rust rewrite is deferred** (see FUTURE.md). Python's GC means key zeroization is best-effort; we use `bytearray` and overwrite, but a memory-scraping attacker wins.

## 5. Architecture

```
claude_password_vault/
├── core/                    # pure library, no UI deps
│   ├── crypto.py            # Argon2id KDF, AES-GCM seal/open
│   ├── storage.py           # SQLite schema + CRUD on encrypted blobs
│   ├── models.py            # Entry, AuditEvent, VaultMeta dataclasses
│   ├── vault.py             # High-level Vault class (lock/unlock, CRUD)
│   ├── password_gen.py      # generate_password()
│   ├── audit.py             # encrypted audit log
│   └── biometric.py         # macOS Keychain wrapper (stubs for Linux/Win)
├── cli/                     # typer CLI, depends on core
│   └── __main__.py
├── mcp_server/              # MCP server, depends on core
│   └── __main__.py
├── tests/                   # pytest
├── examples/                # safe-to-commit sample vault
└── docs/
```

**Frontends are thin.** All security-critical logic lives in `core/`.

## 6. Data model

**Vault file:** single SQLite database. Default location:
`~/.claude_password_vault/vault.db` (configurable via `CPV_VAULT_PATH` env var or `--vault` CLI flag).

```sql
CREATE TABLE vault_meta (
  version          INTEGER NOT NULL,    -- format version (currently 1)
  kdf_salt         BLOB NOT NULL,       -- 16 bytes, random per vault
  kdf_time         INTEGER NOT NULL,    -- argon2 time cost
  kdf_memory       INTEGER NOT NULL,    -- argon2 memory KiB
  kdf_parallelism  INTEGER NOT NULL,    -- argon2 parallelism
  encrypted_dek    BLOB NOT NULL,       -- DEK sealed with KEK
  dek_nonce        BLOB NOT NULL,       -- 12 bytes
  verifier         BLOB NOT NULL,       -- known plaintext sealed with KEK, used to detect bad password
  verifier_nonce   BLOB NOT NULL,
  created_at       TEXT NOT NULL
);

CREATE TABLE entries (
  id               TEXT PRIMARY KEY,    -- UUID4
  encrypted_data   BLOB NOT NULL,       -- JSON of {name,username,password,url,notes,tags,folder,totp_secret} sealed with DEK
  nonce            BLOB NOT NULL,       -- 12 bytes
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL
);

CREATE TABLE audit_log (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp        TEXT NOT NULL,
  encrypted_event  BLOB NOT NULL,       -- JSON of {type,entry_id?,detail?} sealed with DEK
  nonce            BLOB NOT NULL
);
```

**Why two keys (KEK + DEK)?** The KEK is derived from the master password via Argon2id. The DEK is a random 32-byte key generated at vault init, encrypted with the KEK. This means changing the master password only requires re-encrypting the DEK — not every entry.

**Why encrypt entry names too?** Stronger privacy if the vault file is stolen — attacker learns nothing about which sites you have accounts on. Tradeoff: search/list requires decrypting every entry. Acceptable for personal vaults (hundreds, not millions, of entries).

## 7. Crypto parameters

- **Argon2id:** time=3, memory=65536 KiB (64 MiB), parallelism=4. Targets ~500ms on a modern laptop. Stored in vault_meta so we can migrate without breaking old vaults.
- **AES-256-GCM:** 12-byte random nonce per encryption (never reused — generated fresh from `os.urandom` for every seal).
- **KEK / DEK:** both 32 bytes.
- **Verifier:** 32 bytes of zeros, sealed with KEK. On unlock, decrypt + check; mismatch = wrong password.

## 8. MVP feature list

### Must-haves
- [x] `vault init` — creates new encrypted vault file.
- [x] `vault unlock` — derives KEK, decrypts DEK, verifies password.
- [x] CRUD: `add`, `get`, `list`, `update`, `delete`, `search` (by name/tag/url/folder).
- [x] Entry schema: name, username, password, url, notes, tags[], folder, created_at, updated_at.
- [x] Password generator with length + charset flags.
- [x] Auto-lock after N minutes idle (MCP session only — CLI is per-invocation).
- [x] Clipboard copy that clears after 30s.
- [x] Encrypted backup export + import.
- [x] Encrypted audit log of access events.
- [x] Biometric unlock — macOS Keychain (Touch ID) wrapping the master key. Pluggable backend for Linux/Win (stubbed).
- [x] Tags + folders.
- [x] Versioned vault format (v1 header).
- [x] Never log plaintext secrets. Never write secrets to temp files.

### Deferred to v1.1
- Chrome extension + local HTTP daemon (token-auth on `127.0.0.1`).

### Deferred to v2+
- TOTP secret storage + code generation.
- Password strength meter (zxcvbn).
- Breach check (HIBP k-anonymity).
- Multi-device sync.
- Browser extension for Firefox/Safari.
- GUI (Tauri).

## 9. CLI surface

```
cpv init [--vault PATH]
cpv unlock                          # interactive, prompts for password
cpv add [--name N] [--url U] [--tags t1,t2] [--folder F] [--generate]
cpv get NAME_OR_ID [--copy] [--show]
cpv list [--tag T] [--folder F] [--query Q]
cpv update ID [--field VAL ...]
cpv delete ID
cpv generate [--length N] [--no-symbols] ...
cpv export PATH                     # encrypted backup
cpv import PATH
cpv biometric enable|disable        # macOS only in MVP
cpv lock                            # for MCP session — no-op for CLI
```

CLI is **stateless per-invocation** — each command unlocks, acts, locks. No daemon for v1.0.

## 10. MCP surface

All tools require a previously-unlocked session. Session lives in the MCP server process memory; auto-locks after `CPV_AUTOLOCK_MINUTES` (default 5).

- `vault_unlock(master_password)` → `{ok, session_expires_at}`
- `vault_lock()` → `{ok}`
- `vault_list({query?, tag?, folder?})` → `[{id, name, url, tags, folder, updated_at}]` (no secrets)
- `vault_get(name_or_id, {include_secrets: bool})` → `{...}` — secrets returned only when explicitly requested. Tool description warns the caller.
- `vault_add(entry)` → `{id}`
- `vault_update(id, patch)` → `{ok}`
- `vault_delete(id)` → `{ok}`
- `vault_generate_password(opts)` → `{password}`

**Tool descriptions explicitly state which calls return secret material**, so the calling LLM can handle them carefully (e.g., not echo to chat unless requested).

## 11. Threat model summary

(Full version in `THREAT_MODEL.md`.)

**In scope:**
- Vault file at rest stolen (theft, lost laptop, cloud backup leak).
- Casual shoulder-surfing while locked.
- Bad password attempts (Argon2id makes brute force expensive).

**Out of scope:**
- Compromised host with code exec or memory access.
- Keylogger capturing master password.
- Coerced unlock / rubber-hose cryptanalysis.

## 12. Testing strategy

- **Crypto round-trip property tests** (`hypothesis`): seal then open returns original; tampered ciphertext fails verification.
- **Storage tests**: schema migrations, CRUD, transaction rollback.
- **Vault integration tests**: init → unlock → add → get → lock → reopen; wrong-password unlock fails; export/import preserves entries.
- **Password generator**: length, charset, no duplicates in batch.
- **Audit log**: every CRUD op produces exactly one audit entry; entries decrypt correctly.

Goal: ≥85% line coverage on `core/`. Frontends (CLI, MCP) get smoke tests only.

## 13. Open questions

- None blocking MVP. Chrome extension architecture (native messaging vs. local HTTP) decided in v1.1 design doc.

## 14. Distribution

- `pipx install claude-password-vault` for end users.
- Homebrew tap stub in `packaging/Formula/` (filled in post-MVP).
- Single-binary via `pyinstaller` is parked — adds complexity, low value for v1.

## 15. License

MIT.
