# Threat Model — claude_password_vault

**Version:** 1.0 (MVP)
**Last reviewed:** 2026-05-04

This document is honest about what claude_password_vault protects against and what it does not. Read it before trusting the vault with anything serious.

## Assets

| Asset | Sensitivity |
|---|---|
| Master password | Critical — never persisted, only in process memory while unlocking |
| KEK (Key Encryption Key, derived) | Critical — only in memory while unlocked |
| DEK (Data Encryption Key, random) | Critical — only in memory while unlocked; on disk only as ciphertext sealed with KEK |
| Entry plaintexts (passwords, notes, TOTP) | Critical — never on disk in plaintext |
| Entry metadata (names, URLs, tags) | Sensitive — encrypted under DEK alongside the rest |
| Audit log events | Sensitive — encrypted under DEK |
| Vault file (`vault.db`) | Sensitive in aggregate — assumed to leak; protection is via crypto |

## Adversaries we defend against

### A1. Physical theft of locked machine / vault file
**Scenario:** Laptop stolen while powered off, or `vault.db` exfiltrated from a cloud backup, USB stick, or filesystem snapshot.
**Defense:** AES-256-GCM with a key derived from a strong master password via Argon2id (time=3, memory=64MiB, parallelism=4). Brute-force cost is high; offline guessing is bounded by KDF parameters.
**Residual risk:** Weak master passwords. **The user must choose a strong master password.** No password policy enforced in MVP — documented in README.

### A2. Casual access to unlocked-but-idle machine
**Scenario:** User leaves laptop unlocked; bystander opens terminal.
**Defense (MCP):** Session auto-locks after N minutes idle (default 5).
**Defense (CLI):** CLI is stateless — each invocation unlocks and immediately re-locks. Master password must be re-entered every command (or via biometric on macOS).
**Residual risk:** Within the auto-lock window, full vault access is possible.

### A3. Online password guessing
**Scenario:** Attacker has the vault file and tries password lists.
**Defense:** Argon2id makes each guess take ~500ms with 64 MiB RAM. A 4-word diceware passphrase (~50 bits entropy) costs ~$10M+ in compute to break.
**Residual risk:** Short or dictionary-word passwords are still breakable. Tracked: add zxcvbn strength meter in v2.

### A4. Vault file tampering
**Scenario:** Attacker modifies ciphertext on disk hoping to alter decrypted contents.
**Defense:** AES-GCM is an AEAD — every entry has an authentication tag. Tampering causes decryption to fail loudly.
**Residual risk:** None for individual entries. An attacker could *delete* entries from the SQLite file (this is detectable by audit log gap analysis but not prevented in MVP).

### A5. Replay of old vault state
**Scenario:** Attacker swaps current vault for an older snapshot to reintroduce a deleted entry.
**Defense:** None in MVP. **This is an accepted limitation.**
**Residual risk:** Documented. Mitigated partially by audit log if user reviews it.

## Adversaries we do NOT defend against

### N1. Compromised host with code execution
If malware runs as your user, it can:
- Keylog the master password
- Read process memory while the vault is unlocked
- Modify the vault binary itself

**No password manager defends against this.** Use OS-level protections (FileVault, SIP, no random binaries from the internet).

### N2. Memory-scraping while unlocked
Python's garbage collector and string interning mean that even with `bytearray.zfill(0)` on lock, residual key material may remain in memory until GC. A determined attacker with a memory dump of an unlocked process wins.

**Mitigation:** Lock as soon as you're done. **Future:** Rust rewrite of `core/` with `zeroize` crate for guaranteed clearing (tracked in FUTURE.md).

### N3. Coerced unlock / rubber-hose
Out of scope. The threat model is software adversaries.

### N4. Side-channel attacks (timing, power, EM)
The underlying `cryptography` library uses constant-time primitives where it matters (auth tag comparison). We do **not** claim resistance to advanced side-channel attacks against the host.

### N5. Supply chain (compromised dependency)
We pin dependencies and prefer audited libraries (`cryptography`, `argon2-cffi`). We do not, however, verify reproducible builds or audit dependency code. Treat this as standard Python supply-chain risk.

## Trust boundaries

```
┌─────────────────────────────────────────────────┐
│  User's brain                                   │  ← master password lives here only
└────────────────────┬────────────────────────────┘
                     │ (typed at unlock)
┌────────────────────▼────────────────────────────┐
│  cpv process memory (CLI / MCP server)          │  ← KEK + DEK while unlocked
│  ├─ core.crypto                                 │
│  ├─ core.vault (Vault instance)                 │
│  └─ frontend (cli / mcp_server)                 │
└────────────────────┬────────────────────────────┘
                     │ (encrypted blobs only)
┌────────────────────▼────────────────────────────┐
│  Disk: vault.db (SQLite)                        │  ← ciphertext at rest
└─────────────────────────────────────────────────┘
```

The MCP-server adds a wider trust boundary: the calling LLM (Claude) can request `vault_get` and read secrets back. **By design** — that's the point of the MCP integration. Tool descriptions warn the LLM about secret-returning calls so it handles them carefully.

## Operational guidance for the user

1. **Pick a strong master password.** Diceware passphrase, ≥4 random words, or a long random string. Write it down once on paper, store securely, then memorize.
2. **Enable Touch ID on macOS** for daily use. Master password is still the root of trust — biometric just unlocks a Keychain-stored copy of the KEK.
3. **Back up the vault file periodically.** It's encrypted; cloud storage is fine.
4. **Lock when stepping away.** Don't rely solely on auto-lock.
5. **Treat the audit log.** Review periodically; gaps may indicate tampering.
6. **Don't run the MCP server with auto-unlock.** Always require interactive unlock at session start.

## What changes invalidate this model

- Adding network sync.
- Adding multi-user support.
- Storing vault on shared / multi-user disks.
- Adding any feature that exfiltrates plaintext outside the process (e.g. browser autofill without re-encryption in transit).

When any of those land, this document gets revised first.
