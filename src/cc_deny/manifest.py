#!/usr/bin/env python3
"""The log of settings changes cc-deny has made, and how to undo them.

cc-deny can write to several settings files -- your own, a project's, a
machine-wide policy -- and there is no way to find them again afterwards by
looking at any one of them. Every write is appended here as a line of JSON, so
`--uninstall-all` knows exactly which files to open and which rules in them
are cc-deny's own work rather than yours.

The log is append-only and outside Claude Code's directories, so uninstalling
the command does not take the record of its changes with it.
"""

import json
import os
import sys
from datetime import datetime
from pathlib import Path

FORMAT = 1
FILENAME = "changes.jsonl"


def state_dir():
    """Where cc-deny keeps its own state, per platform.

    `CC_DENY_STATE` wins, which is what the tests use and what anyone
    scripting this will reach for.
    """
    override = os.environ.get("CC_DENY_STATE")
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")
        return Path(base) / "cc-deny"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "cc-deny"
    base = os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state")
    return Path(base) / "cc-deny"


def path():
    """The log file itself."""
    return state_dir() / FILENAME


def note(settings, added=(), removed=(), hook_added=None, hook_removed=None, action=""):
    """Append one change. Returns a warning to print, or None.

    A failed write is reported rather than raised: the settings change it
    describes has already happened, and losing the command over losing the
    record of it would be the wrong way round. It is still worth saying,
    because an unrecorded change is one --uninstall-all will not find.
    """
    entry = {
        "format": FORMAT,
        "time": datetime.now().astimezone().replace(microsecond=0).isoformat(),
        "action": action,
        "settings": Path(settings).resolve().as_posix(),
        "added": list(added),
        "removed": list(removed),
        "hook_added": hook_added,
        "hook_removed": hook_removed,
    }
    try:
        target = path()
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError as e:
        return (
            f"cc-deny: could not record this change in {path()} ({e.strerror}).\n"
            "The settings change was written; --uninstall-all will not know about it."
        )
    return None


def entries():
    """Every recorded change, oldest first. Returns `(entries, skipped)`.

    A line that will not parse is counted rather than fatal -- the rest of the
    log is still worth having.
    """
    out, skipped = [], 0
    try:
        text = path().read_text(encoding="utf-8")
    except OSError:
        return out, skipped
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict) or "settings" not in entry:
                raise ValueError
        except ValueError:
            skipped += 1
            continue
        out.append(entry)
    return out, skipped


def footprint():
    """`{settings file: {"rules": [...], "hook": bool}}` -- what is still ours.

    Replayed in order, so a rule cc-deny added and later removed is not
    claimed twice, and a hook that has already gone is not reported again.
    """
    out = {}
    recorded, _ = entries()
    for entry in recorded:
        state = out.setdefault(entry["settings"], {"rules": [], "hook": False})
        for rule in entry.get("added") or []:
            if rule not in state["rules"]:
                state["rules"].append(rule)
        for rule in entry.get("removed") or []:
            if rule in state["rules"]:
                state["rules"].remove(rule)
        if entry.get("hook_added"):
            state["hook"] = True
        if entry.get("hook_removed"):
            state["hook"] = False
    return {f: s for f, s in out.items() if s["rules"] or s["hook"]}
