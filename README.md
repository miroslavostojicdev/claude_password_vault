<div align="center">

# claude_password_vault

### A local-first, encrypted password vault for humans **and** AI agents.

**Argon2id + AES-256-GCM. SQLite. Zero network calls. CLI first, MCP-native.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-41%20passing-brightgreen.svg)](#testing)
[![Coverage](https://img.shields.io/badge/coverage-~95%25-brightgreen.svg)](#testing)
[![Crypto](https://img.shields.io/badge/crypto-Argon2id%20%2B%20AES--256--GCM-orange.svg)](#cryptography)
[![MCP](https://img.shields.io/badge/MCP-ready-blueviolet.svg)](#plug-it-into-claude)

---

*Type your master password once. Every secret. Encrypted. Local. Done.*

</div>

---

## Why this exists

Password managers are everywhere — but none of them speak to your AI agent without copy-paste theater. **This one does.** It's a tiny, audited, local-only vault you can drop in front of Claude through MCP, or use straight from your terminal. No cloud. No telemetry. No "trust us." Just `argon2-cffi` + `cryptography` standing between your secrets and the world.

---

## What you get

| Feature | What it means |
|---|---|
| **Argon2id KDF** | 64 MiB, 3 iterations, parallelism 4 — tunable per-vault, stored versioned |
| **AES-256-GCM AEAD** | every entry sealed with a fresh 96-bit random nonce; tamper-evident |
| **Two-key design** | rotate your master password without re-encrypting a single entry |
| **One SQLite file** | encrypted at rest — even entry *names* are sealed under the DEK |
| **MCP-native** | 8 first-class tools so Claude can list, read, add, update, delete, generate |
| **Typer CLI** | nine commands, redacted-by-default output, `--copy` clipboard with auto-clear |
| **Auto-lock** | idle-timeout for the MCP session; per-invocation for the CLI |
| **Touch ID on macOS** | optional biometric unlock via Keychain — master password stays the root of trust |
| **Clipboard hygiene** | passwords copied to clipboard self-erase after 30 seconds |
| **Encrypted audit log** | every unlock, get, add, update, delete recorded under the DEK |
| **Strong generator** | configurable length, charset, ambiguous-char exclusion |
| **Snapshot backups** | online SQLite backup API; restore anywhere |
| **41 tests, ~95% coverage** | property-based crypto round-trips, tamper detection, persistence |

> **Read the [threat model](THREAT_MODEL.md) before trusting this with anything serious.** It's honest about what's defended and what's not.

---

## 60-second quickstart

```bash
git clone https://github.com/<your-username>/claude_password_vault.git
cd claude_password_vault
pip install -e ".[dev]"

# Init a new vault (prompts for master password twice)
cpv init

# Add an entry with a freshly generated 24-char password
cpv add --name github --url https://github.com --tags dev --generate

# List metadata (no secrets touch the screen)
cpv list

# Copy the password to your clipboard — it self-erases in 30s
cpv get github --copy
```

That's it. The vault file lives at `~/.claude_password_vault/vault.db` — encrypted at rest, including entry names. Override with `--vault PATH` or `CPV_VAULT_PATH=...`.

---

## Plug it into Claude

Add the MCP server to Claude Code in one line:

```bash
claude mcp add cpv -- cpv-mcp
```

Now Claude can call:

| Tool | Returns secrets? | What it does |
|---|---|---|
| `vault_unlock(master_password)` | no | Required first; opens an in-memory session |
| `vault_lock()` | no | Wipes keys from process memory |
| `vault_list({query, tag, folder})` | no | Metadata only |
| `vault_get(name_or_id, {include_secrets})` | **YES if requested** | Returns the password / notes / TOTP |
| `vault_add(entry)` | no | Creates a new entry |
| `vault_update(id, patch)` | no | Patches any field |
| `vault_delete(id)` | no | Hard delete |
| `vault_generate_password(opts)` | **YES (the password)** | Generates a strong random password |

Tool descriptions are explicit about which calls return secret material, so the calling LLM can handle them correctly. Sessions auto-lock after `CPV_AUTOLOCK_MINUTES` (default 5).

---

## CLI cheat sheet

```bash
cpv init                                       # create a new vault
cpv add -n NAME [-u USER] [-g] [--tags T1,T2]  # add (with optional generation)
cpv get NAME_OR_ID [--show] [--copy]           # redacted by default
cpv list [--query Q] [--tag T] [--folder F]    # metadata only
cpv update ID [--name X] [--password Y] ...    # patch any field
cpv delete ID [-y]                             # confirm-then-delete
cpv generate -l 28 [--no-symbols] [-c]         # standalone strong password
cpv export PATH                                # encrypted backup snapshot
cpv import PATH                                # restore (refuses to overwrite)
cpv change-password                            # rotate master password (entries unchanged)
cpv biometric enable | disable                 # macOS Touch ID unlock
```

Every command takes `--vault PATH` if you want to keep multiple vaults. Every command supports `--biometric` (or `-b`) on macOS to unlock with Touch ID instead of typing your master password.

---

## Cryptography

```
master password ──▶ Argon2id (time=3, mem=64MiB, par=4) ──▶ KEK (32 bytes)
                                                              │
                                random DEK (32 bytes) ─seal─▶ KEK ──▶ stored as ciphertext
                                       │
                      every entry ─seal-with-fresh-nonce──▶ DEK ──▶ stored in SQLite
```

- **Argon2id** chosen for memory-hardness; parameters are stored in the vault file so we can migrate without breaking old vaults.
- **AES-256-GCM** for AEAD — every entry has an authentication tag; tampering fails decryption.
- **96-bit nonces from `os.urandom`**, never reused. Tested for collision-freeness up to 1000 draws.
- **Verifier slot** lets us detect a wrong password *before* trying to decrypt the DEK, with no false positives.
- **The vault file leaks nothing.** Entry names, URLs, usernames — all sealed under the DEK. `strings vault.db | grep <known-secret>` returns zero matches.

You can audit every byte: it's ~200 lines of crypto in [`src/claude_password_vault/core/crypto.py`](src/claude_password_vault/core/crypto.py), backed entirely by the audited `cryptography` and `argon2-cffi` libraries. Zero hand-rolled crypto.

---

## Architecture

```
src/claude_password_vault/
├── core/                    pure library, no UI deps
│   ├── crypto.py            Argon2id KDF, AES-GCM seal/open, verifier
│   ├── storage.py           SQLite schema + CRUD on encrypted blobs
│   ├── models.py            Entry, AuditEvent, VaultMeta dataclasses
│   ├── vault.py             High-level Vault class (lock/unlock, CRUD, audit)
│   ├── password_gen.py      generate_password() with charset rules
│   ├── audit.py             encrypted audit log helpers
│   ├── biometric.py         macOS Keychain wrapper (Linux/Win pluggable)
│   └── config.py            paths + env vars
├── cli/__main__.py          typer CLI — `cpv`
├── mcp_server/__main__.py   MCP stdio server — `cpv-mcp`
├── tests/                   pytest + hypothesis (41 tests)
└── examples/                safe-to-publish demo
```

**The core library has zero UI dependencies.** Build whatever frontend you want — Chrome extension, Tauri GUI, Slack bot — by importing `claude_password_vault.Vault`.

---

## Testing

```bash
pytest                           # 41 tests, < 1 second
pytest --cov=claude_password_vault --cov-report=term-missing
```

What's covered:
- **Property-based crypto round-trips** with `hypothesis` — random plaintexts up to 2 KiB
- **Tamper detection** for both ciphertext and nonce mutations
- **Wrong-password rejection** via the verifier slot
- **Full CRUD lifecycle** — add → list → get → update → delete with audit
- **Persistence across reopen** — write, close, reopen, unlock, read
- **Auto-lock** after configurable idle time
- **Backup/restore** with WAL-aware online snapshots
- **Immutable fields** — `id` and `created_at` cannot be patched

Coverage on `core/`: ~95%. Frontends get smoke tests only by design.

---

## Roadmap

| Version | Status | What's in it |
|---|---|---|
| **v1.0** | **shipped** | CLI + MCP, audit log, Touch ID, backups, tags, folders |
| **v1.1** | next | Chrome extension via native messaging host |
| **v2.0** | planned | TOTP storage + code generation, zxcvbn strength meter, HIBP breach check |
| **v3.0** | future | Rust rewrite of `core/` for guaranteed key zeroization (`zeroize` crate), single static binary |

Full parking lot in [FUTURE.md](FUTURE.md).

---

## Configuration

All config via environment variables — no config file needed for basic use.

| Variable | Default | What it does |
|---|---|---|
| `CPV_VAULT_PATH` | `~/.claude_password_vault/vault.db` | Where the vault file lives |
| `CPV_AUTOLOCK_MINUTES` | `5` | MCP session idle timeout |
| `CPV_CLIPBOARD_CLEAR_SECONDS` | `30` | Auto-clear timer for `--copy` |
| `CPV_ARGON2_TIME` | `3` | Argon2id time cost (new vaults) |
| `CPV_ARGON2_MEMORY_KIB` | `65536` | Argon2id memory in KiB (new vaults) |
| `CPV_ARGON2_PARALLELISM` | `4` | Argon2id parallelism (new vaults) |

Copy `.env.example` to `.env` and edit, or export them in your shell.

---

## Security disclosure

Found a vulnerability? **Please open a private security advisory** on GitHub rather than a public issue. See [THREAT_MODEL.md](THREAT_MODEL.md) for what's in scope and what's explicitly out (memory-scraping on an unlocked vault — Python's GC can't promise zeroization; the Rust rewrite addresses this).

---

## Contributing

```bash
git clone https://github.com/<your-username>/claude_password_vault.git
cd claude_password_vault
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

PRs welcome — especially for:
- Linux / Windows biometric backends (the Keychain hook is macOS-only today)
- Chrome extension (v1.1) — see [FUTURE.md](FUTURE.md) for the architecture options
- Anything in v2 from the roadmap above

Please don't add hand-rolled crypto. If you find yourself reaching for raw block-cipher primitives, stop and open an issue first.

---

## License

[MIT](LICENSE) — do whatever you want, just don't blame me.

---

<div align="center">

**Built with [`cryptography`](https://cryptography.io/) · [`argon2-cffi`](https://argon2-cffi.readthedocs.io/) · [`typer`](https://typer.tiangolo.com/) · [`mcp`](https://modelcontextprotocol.io/)**

*If this saved you from a password-manager subscription, star the repo.*

</div>
