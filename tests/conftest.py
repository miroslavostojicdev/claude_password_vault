"""Test fixtures.

We override the default Argon2 parameters for speed. The default 64 MiB / 3 iters
takes ~500 ms per derivation; tests need many derivations and would be slow.
The crypto code path is the same regardless of parameters — security parameters
are validated separately in test_crypto_params.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from claude_password_vault.core import crypto


@pytest.fixture
def fast_kdf() -> crypto.KdfParams:
    """Fast Argon2 params for tests. Do NOT use these in production."""
    return crypto.KdfParams(
        time_cost=1,
        memory_kib=8192,  # 8 MiB
        parallelism=1,
        salt=crypto.random_salt(),
    )


@pytest.fixture
def vault_path(tmp_path: Path) -> Path:
    return tmp_path / "vault.db"
