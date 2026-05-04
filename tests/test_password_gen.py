"""Password generator tests."""

from __future__ import annotations

import string

import pytest

from claude_password_vault.core.password_gen import AMBIGUOUS, PasswordOptions, generate_password


def test_default_length_and_charset_classes():
    pw = generate_password()
    assert len(pw) == 20
    assert any(c.isupper() for c in pw)
    assert any(c.islower() for c in pw)
    assert any(c.isdigit() for c in pw)


def test_custom_length():
    pw = generate_password(PasswordOptions(length=64))
    assert len(pw) == 64


def test_no_symbols():
    for _ in range(10):
        pw = generate_password(PasswordOptions(length=32, symbols=False))
        assert all(c in string.ascii_letters + string.digits for c in pw)


def test_only_digits():
    pw = generate_password(PasswordOptions(
        length=12, uppercase=False, lowercase=False, digits=True, symbols=False,
    ))
    assert pw.isdigit()


def test_exclude_ambiguous():
    for _ in range(10):
        pw = generate_password(PasswordOptions(length=32, exclude_ambiguous=True))
        assert not (set(pw) & AMBIGUOUS)


def test_extra_excluded():
    pw = generate_password(PasswordOptions(length=64, extra_excluded="abc"))
    assert "a" not in pw and "b" not in pw and "c" not in pw


def test_uniqueness_in_batch():
    """1000 generated passwords should all be distinct (vanishingly unlikely to collide)."""
    seen = {generate_password(PasswordOptions(length=20)) for _ in range(1000)}
    assert len(seen) == 1000


def test_minimum_length_rejected():
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(length=3))


def test_no_charset_rejected():
    with pytest.raises(ValueError):
        generate_password(PasswordOptions(
            length=10, uppercase=False, lowercase=False, digits=False, symbols=False,
        ))
