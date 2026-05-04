"""claude_password_vault — local-first encrypted password vault."""

from claude_password_vault.core.vault import Vault
from claude_password_vault.core.models import Entry

__version__ = "0.1.0"
__all__ = ["Vault", "Entry", "__version__"]
