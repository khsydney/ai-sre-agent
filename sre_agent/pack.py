"""Optional knowledge pack: everything the agent knows about one particular estate, kept out of the code.

`SRE_AGENT_PACK=<name or path>` loads a pack file (see `_find`); unset (the default) means no pack, and the agent works
from what the alert, the service map and discovery tell it. A pack only adds: notes and rules for the prompt, extra
evidence queries, offline fallbacks (service list, call graph), hints that map detector names to services, and extra
actions. The honest measure of the agent is with no pack; the demo runs with its pack on.

Read values with `get()` at use time where you can. The action catalogue, the answer schema and a few module constants are
built once at import from the pack chosen at start-up (`SRE_AGENT_PACK`); `use()` switches the prompt notes, evidence
and service map for tests, not the catalogue.
"""

from __future__ import annotations

import json
import os
import pathlib
import re

_BUILTIN = pathlib.Path(__file__).parent / "packs"
_PACK: dict = {}
_NAME = {"name": "", "path": ""}


def _find(name: str) -> pathlib.Path:
    """`SRE_AGENT_PACK` is a path to a pack file, or a name looked up in `SRE_AGENT_PACK_DIR` (a folder, or several
    separated by the path separator) as `<name>.json` or `<name>/<name>.json`, then among the packs shipped with the
    package (none today)."""
    as_path = pathlib.Path(name).expanduser()
    if as_path.suffix == ".json":
        if as_path.is_file():
            return as_path
        raise SystemExit(f"SRE_AGENT_PACK={name!r}: no such file")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name):
        raise SystemExit(f"SRE_AGENT_PACK={name!r}: give a pack name (letters, digits, - and _) or the path of a .json file")
    dirs = [pathlib.Path(d).expanduser() for d in os.getenv("SRE_AGENT_PACK_DIR", "").split(os.pathsep) if d.strip()] + [_BUILTIN]
    for d in dirs:
        for cand in (d / f"{name}.json", d / name / f"{name}.json", d / f"{name}-pack" / f"{name}.json"):
            if cand.is_file():
                return cand
    raise SystemExit(f"SRE_AGENT_PACK={name!r}: not found in {', '.join(str(d) for d in dirs)} (set SRE_AGENT_PACK_DIR or give the file path)")


def _load(name: str) -> tuple[dict, str]:
    name = (name or "").strip()
    if not name:
        return {}, ""
    path = _find(name)
    return json.loads(path.read_text()), str(path)


def use(name: str | None) -> None:
    """Switch the active pack ('' or None = no pack)."""
    data, path = _load(name or "")
    _PACK.clear()
    _PACK.update(data)
    _NAME["name"] = pathlib.Path(path).stem if path else ""
    _NAME["path"] = path


def name() -> str:
    return _NAME["name"]


def directory() -> pathlib.Path | None:
    """The folder of the active pack: its recorded evaluation cases and other files live next to the pack file."""
    return pathlib.Path(_NAME["path"]).parent if _NAME["path"] else None


def active() -> bool:
    return bool(_PACK)


_CONVENTIONS = json.loads((pathlib.Path(__file__).parent / "conventions.json").read_text())


def conventions() -> dict:
    """Where to look for data (conventions.json), with the active pack's own names put first."""
    out = json.loads(json.dumps(_CONVENTIONS))
    for group, items in (get("conventions", {}) or {}).items():
        if not isinstance(items, dict) or not isinstance(out.get(group), dict):
            continue
        for key, names in items.items():
            names = [str(n) for n in (names if isinstance(names, list) else [names])]
            out[group][key] = list(dict.fromkeys(names + list(out[group].get(key, []))))
    return out


def get(key: str, default=None):
    v = _PACK.get(key)
    return default if v is None else v


use(os.getenv("SRE_AGENT_PACK", ""))
