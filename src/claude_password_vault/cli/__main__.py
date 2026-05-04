"""CLI entry point.

Each command is stateless: open vault -> unlock -> act -> lock -> close.
Master password is read interactively via getpass (no echo, no shell history).
Biometric unlock available on macOS via `--biometric`.
"""

from __future__ import annotations

import getpass
import sys
import threading
from pathlib import Path
from typing import Optional

import typer

from claude_password_vault.core import biometric, config
from claude_password_vault.core.models import Entry
from claude_password_vault.core.password_gen import PasswordOptions, generate_password
from claude_password_vault.core.storage import VaultExistsError
from claude_password_vault.core.vault import EntryNotFoundError, Vault

app = typer.Typer(
    name="cpv",
    help="claude_password_vault — local-first encrypted password vault",
    no_args_is_help=True,
    add_completion=False,
)


# ---------- helpers ----------

def _vault_path(override: Optional[Path]) -> Path:
    return override.expanduser() if override else config.vault_path()


def _prompt_password(prompt: str = "Master password: ", confirm: bool = False) -> str:
    pwd = getpass.getpass(prompt)
    if not pwd:
        typer.echo("error: empty password", err=True)
        raise typer.Exit(2)
    if confirm:
        again = getpass.getpass("Confirm:         ")
        if again != pwd:
            typer.echo("error: passwords do not match", err=True)
            raise typer.Exit(2)
    return pwd


def _open_and_unlock(path: Path, biometric_flag: bool) -> Vault:
    vault = Vault.open(path)
    if biometric_flag:
        try:
            pwd = biometric.fetch_password(path)
        except biometric.BiometricUnavailable as e:
            typer.echo(f"biometric unlock failed: {e}", err=True)
            raise typer.Exit(2) from e
    else:
        pwd = _prompt_password()
    try:
        vault.unlock(pwd)
    except Exception as e:
        typer.echo(f"unlock failed: {e}", err=True)
        vault.close()
        raise typer.Exit(2) from e
    return vault


def _redacted(value: str) -> str:
    if not value:
        return ""
    return "••••••••"


def _copy_with_clear(text: str, clear_after_seconds: float) -> None:
    """Copy text to clipboard; schedule a clear after `clear_after_seconds`."""
    try:
        import pyperclip
    except Exception:  # noqa: BLE001
        typer.echo("warning: pyperclip not available; skipping clipboard", err=True)
        return
    pyperclip.copy(text)

    def _clear() -> None:
        try:
            current = pyperclip.paste()
            if current == text:
                pyperclip.copy("")
        except Exception:  # noqa: BLE001
            pass

    t = threading.Timer(clear_after_seconds, _clear)
    t.daemon = False  # let the timer keep the process alive briefly
    t.start()
    typer.echo(f"(copied to clipboard; clears in {int(clear_after_seconds)}s)")


# ---------- commands ----------

@app.command()
def init(
    vault: Optional[Path] = typer.Option(None, "--vault", help="Path to vault file."),
) -> None:
    """Create a new encrypted vault."""
    path = _vault_path(vault)
    if path.exists() and path.stat().st_size > 0:
        typer.echo(f"error: vault already exists at {path}", err=True)
        raise typer.Exit(2)
    pwd = _prompt_password("Master password: ", confirm=True)
    try:
        v = Vault.init(path, pwd)
    except VaultExistsError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2) from e
    v.close()
    typer.echo(f"Vault initialized at {path}")


@app.command()
def add(
    name: str = typer.Option(..., "--name", "-n"),
    username: str = typer.Option("", "--username", "-u"),
    password_value: Optional[str] = typer.Option(None, "--password", help="Plaintext password (skip to be prompted)."),
    url: str = typer.Option("", "--url"),
    notes: str = typer.Option("", "--notes"),
    tags: str = typer.Option("", "--tags", help="Comma-separated."),
    folder: str = typer.Option("", "--folder"),
    generate: bool = typer.Option(False, "--generate", "-g", help="Generate password instead of prompting."),
    length: int = typer.Option(20, "--length", help="Generated password length."),
    no_symbols: bool = typer.Option(False, "--no-symbols"),
    copy: bool = typer.Option(True, "--copy/--no-copy", help="Copy generated password to clipboard."),
    vault: Optional[Path] = typer.Option(None, "--vault"),
    biometric_flag: bool = typer.Option(False, "--biometric", "-b"),
) -> None:
    """Add a new entry."""
    path = _vault_path(vault)
    if generate:
        pw = generate_password(PasswordOptions(length=length, symbols=not no_symbols))
    elif password_value is not None:
        pw = password_value
    else:
        pw = _prompt_password("Entry password: ", confirm=False)

    v = _open_and_unlock(path, biometric_flag)
    try:
        entry = Entry(
            name=name,
            username=username,
            password=pw,
            url=url,
            notes=notes,
            tags=[t.strip() for t in tags.split(",") if t.strip()],
            folder=folder,
        )
        entry_id = v.add(entry)
        typer.echo(f"added: {entry_id}  {entry.name}")
        if generate and copy:
            _copy_with_clear(pw, config.clipboard_clear_seconds())
    finally:
        v.close()


@app.command(name="list")
def list_cmd(
    query: Optional[str] = typer.Option(None, "--query", "-q"),
    tag: Optional[str] = typer.Option(None, "--tag"),
    folder: Optional[str] = typer.Option(None, "--folder"),
    vault: Optional[Path] = typer.Option(None, "--vault"),
    biometric_flag: bool = typer.Option(False, "--biometric", "-b"),
) -> None:
    """List entries (metadata only — no secrets)."""
    path = _vault_path(vault)
    v = _open_and_unlock(path, biometric_flag)
    try:
        entries = v.list(query=query, tag=tag, folder=folder)
        if not entries:
            typer.echo("(no entries)")
            return
        typer.echo(f"{'ID':<10}  {'NAME':<24}  {'URL':<30}  TAGS")
        for e in entries:
            short_id = e.id[:8]
            tags_s = ",".join(e.tags) if e.tags else "-"
            typer.echo(f"{short_id:<10}  {e.name:<24}  {e.url[:30]:<30}  {tags_s}")
    finally:
        v.close()


@app.command()
def get(
    name_or_id: str = typer.Argument(..., help="Entry id or exact name."),
    show: bool = typer.Option(False, "--show", help="Print password to stdout."),
    copy: bool = typer.Option(False, "--copy", "-c", help="Copy password to clipboard."),
    vault: Optional[Path] = typer.Option(None, "--vault"),
    biometric_flag: bool = typer.Option(False, "--biometric", "-b"),
) -> None:
    """Get an entry. By default the password is redacted."""
    path = _vault_path(vault)
    v = _open_and_unlock(path, biometric_flag)
    try:
        e = v.get(name_or_id)
        typer.echo(f"name:     {e.name}")
        typer.echo(f"username: {e.username}")
        typer.echo(f"url:      {e.url}")
        typer.echo(f"tags:     {','.join(e.tags) if e.tags else '-'}")
        typer.echo(f"folder:   {e.folder or '-'}")
        if show:
            typer.echo(f"password: {e.password}")
        else:
            typer.echo(f"password: {_redacted(e.password)}  (use --show to print, --copy to copy)")
        if e.notes:
            typer.echo(f"notes:    {e.notes}")
        if copy:
            _copy_with_clear(e.password, config.clipboard_clear_seconds())
    except EntryNotFoundError:
        typer.echo(f"error: no entry matched {name_or_id!r}", err=True)
        raise typer.Exit(1)
    finally:
        v.close()


@app.command()
def update(
    entry_id: str = typer.Argument(..., help="Entry id (use `list` to find)."),
    name: Optional[str] = typer.Option(None, "--name"),
    username: Optional[str] = typer.Option(None, "--username"),
    password_value: Optional[str] = typer.Option(None, "--password"),
    url: Optional[str] = typer.Option(None, "--url"),
    notes: Optional[str] = typer.Option(None, "--notes"),
    tags: Optional[str] = typer.Option(None, "--tags"),
    folder: Optional[str] = typer.Option(None, "--folder"),
    vault: Optional[Path] = typer.Option(None, "--vault"),
    biometric_flag: bool = typer.Option(False, "--biometric", "-b"),
) -> None:
    """Update fields on an existing entry."""
    patch: dict[str, object] = {}
    if name is not None: patch["name"] = name
    if username is not None: patch["username"] = username
    if password_value is not None: patch["password"] = password_value
    if url is not None: patch["url"] = url
    if notes is not None: patch["notes"] = notes
    if tags is not None: patch["tags"] = [t.strip() for t in tags.split(",") if t.strip()]
    if folder is not None: patch["folder"] = folder
    if not patch:
        typer.echo("error: no fields to update", err=True)
        raise typer.Exit(2)

    path = _vault_path(vault)
    v = _open_and_unlock(path, biometric_flag)
    try:
        updated = v.update(entry_id, patch)
        typer.echo(f"updated: {updated.id}  {updated.name}")
    except EntryNotFoundError:
        typer.echo(f"error: no entry with id {entry_id!r}", err=True)
        raise typer.Exit(1)
    finally:
        v.close()


@app.command()
def delete(
    entry_id: str = typer.Argument(...),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
    vault: Optional[Path] = typer.Option(None, "--vault"),
    biometric_flag: bool = typer.Option(False, "--biometric", "-b"),
) -> None:
    """Delete an entry. Irreversible."""
    if not yes:
        confirm = typer.confirm(f"Delete entry {entry_id}? This cannot be undone.")
        if not confirm:
            raise typer.Exit(1)
    path = _vault_path(vault)
    v = _open_and_unlock(path, biometric_flag)
    try:
        v.delete(entry_id)
        typer.echo(f"deleted: {entry_id}")
    except KeyError:
        typer.echo(f"error: no entry with id {entry_id!r}", err=True)
        raise typer.Exit(1)
    finally:
        v.close()


@app.command()
def generate(
    length: int = typer.Option(20, "--length", "-l"),
    no_upper: bool = typer.Option(False, "--no-upper"),
    no_lower: bool = typer.Option(False, "--no-lower"),
    no_digits: bool = typer.Option(False, "--no-digits"),
    no_symbols: bool = typer.Option(False, "--no-symbols"),
    exclude_ambiguous: bool = typer.Option(False, "--no-ambiguous"),
    copy: bool = typer.Option(False, "--copy", "-c"),
) -> None:
    """Generate a strong password without storing it."""
    pw = generate_password(PasswordOptions(
        length=length,
        uppercase=not no_upper,
        lowercase=not no_lower,
        digits=not no_digits,
        symbols=not no_symbols,
        exclude_ambiguous=exclude_ambiguous,
    ))
    typer.echo(pw)
    if copy:
        _copy_with_clear(pw, config.clipboard_clear_seconds())


@app.command()
def export(
    dest: Path = typer.Argument(..., help="Backup destination file."),
    vault: Optional[Path] = typer.Option(None, "--vault"),
    biometric_flag: bool = typer.Option(False, "--biometric", "-b"),
) -> None:
    """Write an encrypted backup of the vault."""
    path = _vault_path(vault)
    v = _open_and_unlock(path, biometric_flag)
    try:
        v.export_backup(dest)
        typer.echo(f"exported -> {dest}")
    finally:
        v.close()


@app.command(name="import")
def import_cmd(
    src: Path = typer.Argument(..., help="Backup file to restore from."),
    vault: Optional[Path] = typer.Option(None, "--vault"),
) -> None:
    """Restore from an encrypted backup. Refuses to overwrite an existing vault."""
    path = _vault_path(vault)
    Vault.import_backup(src, path)
    typer.echo(f"imported {src} -> {path}")


@app.command(name="change-password")
def change_password_cmd(
    vault: Optional[Path] = typer.Option(None, "--vault"),
) -> None:
    """Change the master password. Entries are not re-encrypted (DEK is unchanged)."""
    from claude_password_vault.core import crypto

    path = _vault_path(vault)
    if not path.exists():
        typer.echo(f"error: no vault at {path}", err=True)
        raise typer.Exit(2)
    current = _prompt_password("Current master password: ", confirm=False)
    new_pw = _prompt_password("New master password:     ", confirm=True)
    if current == new_pw:
        typer.echo("error: new password must differ from current password", err=True)
        raise typer.Exit(2)
    try:
        Vault.change_password(path, current, new_pw)
    except crypto.WrongPasswordError:
        typer.echo("error: current password is wrong", err=True)
        raise typer.Exit(2)
    typer.echo("master password changed (entries unchanged)")
    if biometric.is_supported():
        typer.echo("note: if you had biometric unlock enabled, run `cpv biometric enable` "
                   "again to update the keychain entry.")


bio_app = typer.Typer(help="Manage biometric unlock (macOS Touch ID).")
app.add_typer(bio_app, name="biometric")


@bio_app.command("enable")
def biometric_enable(
    vault: Optional[Path] = typer.Option(None, "--vault"),
) -> None:
    """Store the master password in the macOS Keychain so Touch ID can unlock."""
    if not biometric.is_supported():
        typer.echo("error: biometric unlock requires macOS in MVP", err=True)
        raise typer.Exit(2)
    path = _vault_path(vault)
    pwd = _prompt_password("Master password: ")
    # Verify the password actually unlocks the vault before storing it.
    v = Vault.open(path)
    try:
        v.unlock(pwd)
    except Exception as e:
        typer.echo(f"error: password does not unlock vault: {e}", err=True)
        v.close()
        raise typer.Exit(2) from e
    v.close()
    biometric.store_password(path, pwd)
    typer.echo("biometric unlock enabled (verify by running `cpv list -b`)")


@bio_app.command("disable")
def biometric_disable(
    vault: Optional[Path] = typer.Option(None, "--vault"),
) -> None:
    """Remove the keychain item used for biometric unlock."""
    path = _vault_path(vault)
    biometric.remove_password(path)
    typer.echo("biometric unlock disabled")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
