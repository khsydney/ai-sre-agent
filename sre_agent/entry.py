"""Entry point of the `sre-agent` command. Loads names that are not set yet from a settings file, before any module
reads the environment: the file named by SRE_AGENT_ENV_FILE, else `.env` in the current folder. Values are never
printed. Secrets belong there or in the environment, never on a command line."""

import os
import pathlib

from .envfile import load


def main() -> None:
    explicit = os.getenv("SRE_AGENT_ENV_FILE", "").strip()
    if explicit and not pathlib.Path(explicit).expanduser().is_file():
        raise SystemExit(f"SRE_AGENT_ENV_FILE={explicit!r}: no such file")
    load([pathlib.Path(explicit).expanduser()] if explicit else [pathlib.Path.cwd() / ".env"])
    from .cli import main as cli_main   # imported after the settings are loaded: modules read them at import
    cli_main()
