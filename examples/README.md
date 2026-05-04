# Examples

Safe-to-publish demos. None of these touch your real vault.

## `example_session.py`

End-to-end programmatic usage of the core API: init → add → list → get → audit → backup → restore.

```bash
python examples/example_session.py
```

Uses a temp directory and fast (insecure!) Argon2 parameters so it runs in milliseconds. **Do not copy those parameters to production.**

## CLI quickstart

The README at the repo root has the CLI walkthrough.

## Pushing to GitHub

The repo's `.gitignore` excludes `*.db`, `vault_data/`, and `*.cpvbackup` so you can't accidentally commit a real vault. The `examples/` directory is safe — nothing here contains real secrets.
