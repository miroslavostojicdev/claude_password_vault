# FUTURE.md — parking lot

Tracked ideas not in MVP scope. Promoted to PRD when prioritized.

## v1.1 — Chrome extension

- Manifest V3 extension: list, view, copy, fill credentials.
- Local HTTP daemon on `127.0.0.1:<random-port>` with token auth, written to `~/.config/cpv/daemon.token` (mode 0600).
- OR: native messaging host (Chrome → stdin/stdout to a `cpv-bridge` binary). More secure (no listening port), more setup friction.
- **Recommendation:** native messaging. Decided in v1.1 design doc.

## v2 — features

- **TOTP:** store TOTP secret in entry, generate codes via `pyotp`. UI for adding from `otpauth://` URI or manual.
- **Password strength meter:** `zxcvbn-python` on add/update. Warn below threshold.
- **Breach check:** HIBP k-anonymity API. Hash password locally, send 5-char SHA1 prefix, check returned suffixes. No password leaves the machine.
- **Audit log review UI:** `cpv audit` command showing recent events.
- **Sync:** E2EE blob store (S3 / Drive / Dropbox), Merkle-tree-based conflict resolution. Parked until needed.

## v3 — Rust rewrite of core

**Why:** Python's memory model means key material can linger after `bytearray.zfill(0)`. Reference counting and string interning don't guarantee clearing. A memory-scrape attack against an unlocked vault wins today.

**Plan:**
- Rewrite `core/` in Rust using `argon2`, `aes-gcm`, `rusqlite`, `zeroize`.
- Expose via PyO3 bindings — frontends stay Python.
- Single static binary distribution becomes possible (`cargo install`).
- Reduces attack surface and dependency footprint.

**Effort:** ~1 week if we keep the schema and crypto parameters identical. Migration is a no-op.

## Other parked ideas

- GUI (Tauri or Egui).
- Firefox / Safari extensions.
- Sharing entries between vaults (would require asymmetric crypto layer).
- Hardware key (YubiKey) as second factor for unlock.
- Vault-of-vaults (multiple profiles for personal/work).
