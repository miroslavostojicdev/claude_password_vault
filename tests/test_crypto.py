"""Crypto round-trip and tamper-detection tests."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from claude_password_vault.core import crypto


def test_seal_open_roundtrip(fast_kdf: crypto.KdfParams) -> None:
    kek = crypto.derive_kek("hunter2-correct-horse", fast_kdf)
    nonce, ct = crypto.seal(kek, b"super-secret-payload")
    assert crypto.open_(kek, nonce, ct) == b"super-secret-payload"


def test_seal_open_with_associated_data(fast_kdf: crypto.KdfParams) -> None:
    kek = crypto.derive_kek("pw", fast_kdf)
    nonce, ct = crypto.seal(kek, b"plain", associated_data=b"context")
    assert crypto.open_(kek, nonce, ct, associated_data=b"context") == b"plain"
    with pytest.raises(crypto.CryptoError):
        crypto.open_(kek, nonce, ct, associated_data=b"different")


def test_wrong_key_fails(fast_kdf: crypto.KdfParams) -> None:
    kek1 = crypto.derive_kek("pw1", fast_kdf)
    other_salt = crypto.KdfParams(
        time_cost=fast_kdf.time_cost,
        memory_kib=fast_kdf.memory_kib,
        parallelism=fast_kdf.parallelism,
        salt=crypto.random_salt(),
    )
    kek2 = crypto.derive_kek("pw1", other_salt)
    nonce, ct = crypto.seal(kek1, b"secret")
    with pytest.raises(crypto.CryptoError):
        crypto.open_(kek2, nonce, ct)


def test_tampered_ciphertext_fails(fast_kdf: crypto.KdfParams) -> None:
    kek = crypto.derive_kek("pw", fast_kdf)
    nonce, ct = crypto.seal(kek, b"secret")
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    with pytest.raises(crypto.CryptoError):
        crypto.open_(kek, nonce, bytes(tampered))


def test_tampered_nonce_fails(fast_kdf: crypto.KdfParams) -> None:
    kek = crypto.derive_kek("pw", fast_kdf)
    nonce, ct = crypto.seal(kek, b"secret")
    bad = bytearray(nonce)
    bad[0] ^= 0x01
    with pytest.raises(crypto.CryptoError):
        crypto.open_(kek, bytes(bad), ct)


def test_nonce_uniqueness() -> None:
    nonces = {crypto.random_nonce() for _ in range(1000)}
    assert len(nonces) == 1000  # vanishingly unlikely to collide


def test_verifier_detects_wrong_password(fast_kdf: crypto.KdfParams) -> None:
    kek = crypto.derive_kek("right-pw", fast_kdf)
    n, ct = crypto.make_verifier(kek)
    # Same password derives same key.
    crypto.check_verifier(kek, n, ct)
    # Different password (different KEK).
    other = crypto.KdfParams(
        time_cost=fast_kdf.time_cost,
        memory_kib=fast_kdf.memory_kib,
        parallelism=fast_kdf.parallelism,
        salt=fast_kdf.salt,
    )
    bad_kek = crypto.derive_kek("wrong-pw", other)
    with pytest.raises(crypto.WrongPasswordError):
        crypto.check_verifier(bad_kek, n, ct)


@settings(deadline=None, max_examples=20)
@given(plaintext=st.binary(min_size=0, max_size=2048))
def test_property_roundtrip(plaintext: bytes) -> None:
    key = crypto.random_key()
    nonce, ct = crypto.seal(key, plaintext)
    assert crypto.open_(key, nonce, ct) == plaintext


def test_kdf_params_validation() -> None:
    with pytest.raises(ValueError):
        crypto.KdfParams(time_cost=0, salt=crypto.random_salt())
    with pytest.raises(ValueError):
        crypto.KdfParams(memory_kib=100, salt=crypto.random_salt())
    with pytest.raises(ValueError):
        crypto.KdfParams(parallelism=0, salt=crypto.random_salt())
    with pytest.raises(ValueError):
        crypto.KdfParams(salt=b"too-short")


def test_zero_buffer() -> None:
    buf = bytearray(b"sensitive-key-material")
    crypto.zero(buf)
    assert all(b == 0 for b in buf)
