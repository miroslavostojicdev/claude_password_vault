"""Cryptographically secure password generation.

Uses `secrets` (which uses `os.urandom`). Guarantees at least one character
from each requested charset class when length permits.
"""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass

# Characters that are visually ambiguous (0/O, 1/l/I, etc.).
AMBIGUOUS = set("0O1lIo")


@dataclass(frozen=True)
class PasswordOptions:
    length: int = 20
    uppercase: bool = True
    lowercase: bool = True
    digits: bool = True
    symbols: bool = True
    exclude_ambiguous: bool = False
    # `extra_excluded` lets the caller drop chars that confuse a specific service.
    extra_excluded: str = ""


def _charset(opts: PasswordOptions) -> str:
    pool = ""
    if opts.uppercase:
        pool += string.ascii_uppercase
    if opts.lowercase:
        pool += string.ascii_lowercase
    if opts.digits:
        pool += string.digits
    if opts.symbols:
        pool += "!@#$%^&*()-_=+[]{};:,.<>?/"
    if opts.exclude_ambiguous:
        pool = "".join(c for c in pool if c not in AMBIGUOUS)
    if opts.extra_excluded:
        excluded = set(opts.extra_excluded)
        pool = "".join(c for c in pool if c not in excluded)
    if not pool:
        raise ValueError("password generator has no characters to choose from")
    return pool


def _required_classes(opts: PasswordOptions) -> list[str]:
    classes = []
    if opts.uppercase:
        classes.append(string.ascii_uppercase)
    if opts.lowercase:
        classes.append(string.ascii_lowercase)
    if opts.digits:
        classes.append(string.digits)
    if opts.symbols:
        classes.append("!@#$%^&*()-_=+[]{};:,.<>?/")
    if opts.exclude_ambiguous:
        classes = ["".join(c for c in cls if c not in AMBIGUOUS) for cls in classes]
    if opts.extra_excluded:
        excluded = set(opts.extra_excluded)
        classes = ["".join(c for c in cls if c not in excluded) for cls in classes]
    return [c for c in classes if c]


def generate_password(opts: PasswordOptions | None = None) -> str:
    opts = opts or PasswordOptions()
    if opts.length < 4:
        raise ValueError("length must be >= 4")
    pool = _charset(opts)
    classes = _required_classes(opts)

    if opts.length < len(classes):
        # Can't satisfy "at least one of each" — fall back to pool only.
        return "".join(secrets.choice(pool) for _ in range(opts.length))

    # Guarantee at least one char from each enabled class.
    chars = [secrets.choice(cls) for cls in classes]
    chars += [secrets.choice(pool) for _ in range(opts.length - len(classes))]
    # Shuffle without bias (Fisher-Yates with secrets).
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)
