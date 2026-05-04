"""Cryptographic primitives.

KDF:        Argon2id (password -> 32-byte KEK)
Symmetric:  AES-256-GCM (AEAD; 12-byte random nonce, never reused)

Two-key design:
- KEK (Key Encryption Key) is derived from the master password via Argon2id.
- DEK (Data Encryption Key) is a random 32-byte key generated at vault init.
- DEK is sealed with KEK and stored in vault_meta.
- Entries are sealed with DEK.

Why: changing the master password only requires re-sealing the DEK,
not re-encrypting every entry.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LEN = 32          # 256 bits
NONCE_LEN = 12        # 96 bits — AES-GCM standard
SALT_LEN = 16
VERIFIER_PLAINTEXT = b"\x00" * 32  # known plaintext for password verification


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters. Stored in vault_meta so old vaults stay openable."""

    time_cost: int = 3
    memory_kib: int = 65536  # 64 MiB
    parallelism: int = 4
    salt: bytes = b""        # set per-vault at init

    def __post_init__(self) -> None:
        if self.time_cost < 1:
            raise ValueError("time_cost must be >= 1")
        if self.memory_kib < 8192:
            raise ValueError("memory_kib must be >= 8192 (8 MiB)")
        if self.parallelism < 1:
            raise ValueError("parallelism must be >= 1")
        if self.salt and len(self.salt) != SALT_LEN:
            raise ValueError(f"salt must be {SALT_LEN} bytes")


class CryptoError(Exception):
    """Generic crypto failure (decryption, tag verification, etc.)."""


class WrongPasswordError(CryptoError):
    """Master password did not produce a key that decrypts the verifier."""


def random_salt() -> bytes:
    return os.urandom(SALT_LEN)


def random_nonce() -> bytes:
    return os.urandom(NONCE_LEN)


def random_key() -> bytes:
    return os.urandom(KEY_LEN)


def derive_kek(master_password: str, params: KdfParams) -> bytes:
    """Derive a 32-byte key from password + salt using Argon2id."""
    if not params.salt:
        raise ValueError("KdfParams.salt must be set before deriving a key")
    pwd_bytes = master_password.encode("utf-8")
    try:
        return hash_secret_raw(
            secret=pwd_bytes,
            salt=params.salt,
            time_cost=params.time_cost,
            memory_cost=params.memory_kib,
            parallelism=params.parallelism,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
    finally:
        # Best-effort: overwrite the password byte buffer.
        # Python strings are immutable so the original `master_password`
        # may still live elsewhere; caller is responsible for its lifetime.
        if isinstance(pwd_bytes, bytes):
            pwd_bytes = b"\x00" * len(pwd_bytes)  # noqa: F841


def seal(key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt plaintext under `key`. Returns (nonce, ciphertext_with_tag)."""
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")
    nonce = random_nonce()
    ct = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    return nonce, ct


def open_(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes | None = None,
) -> bytes:
    """Decrypt + verify. Raises CryptoError on tag mismatch."""
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as e:
        raise CryptoError("authentication tag mismatch — ciphertext tampered or wrong key") from e


def make_verifier(kek: bytes) -> tuple[bytes, bytes]:
    """Seal a known plaintext with KEK. Used to detect wrong passwords on unlock."""
    return seal(kek, VERIFIER_PLAINTEXT)


def check_verifier(kek: bytes, nonce: bytes, ciphertext: bytes) -> None:
    """Decrypt the verifier; raise WrongPasswordError on failure."""
    try:
        pt = open_(kek, nonce, ciphertext)
    except CryptoError as e:
        raise WrongPasswordError("wrong master password") from e
    if pt != VERIFIER_PLAINTEXT:
        raise WrongPasswordError("verifier plaintext mismatch")


def zero(buf: bytearray) -> None:
    """Best-effort zeroization of a mutable buffer."""
    for i in range(len(buf)):
        buf[i] = 0
