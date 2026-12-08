#!/usr/bin/env python3
"""Command-line interface for cc-deny.

Appends Tool(path) rules to permissions.deny in a Claude Code settings file.
A deny rule beats every allow rule and permission mode. Restart Claude Code
for a change to take effect.
"""

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

TOOLS = ["Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Glob", "Grep"]
HOME = Path.home()


def to_pattern(target):
    """Render a path the way Claude Code settings expect it.

    `~/x` under the home directory, `//abs/x` elsewhere. Both are anchored;
    a bare relative pattern would resolve against the settings file's own
    directory. as_posix() keeps this correct on Windows, where the absolute
    form carries a drive letter (`//C:/x`).
    """
    try:
        return "~/" + target.relative_to(HOME).as_posix()
    except ValueError:
        return "//" + target.as_posix().lstrip("/")


def from_pattern(pattern):
    """Inverse of to_pattern."""
    if pattern.startswith("~/"):
        return HOME / pattern[2:]
    body = pattern[2:] if pattern.startswith("//") else pattern.lstrip("/")
    return Path(body if re.match(r"^[A-Za-z]:", body) else "/" + body)


def rules_for(target, tools):
    """The deny rules covering `target` and everything under it.

    A `/**` rule can never match a regular file, so it is left out for one
    that already exists. For anything else -- a directory, a glob pattern, or
    a path that does not exist yet -- both rules are written.
    """
    pattern = to_pattern(target)
    patterns = [pattern] if target.is_file() else [pattern, pattern + "/**"]
    return [f"{tool}({p})" for tool in tools for p in patterns]


def rule_target(rule):
    """The path a rule refers to, or None if it isn't one of ours.

    Claude Code settings hold rules for tools cc-deny does not manage, and
    those arguments are not paths -- `Bash(rm:*)` is a command pattern. Only
    an anchored path (`~/x`, `//x` or `/x`) is treated as ours, so a foreign
    rule is never matched or removed.
    """
    m = re.fullmatch(r"\w+\((.*?)(?:/\*\*)?\)", rule.strip())
    if not m:
        return None
    pattern = m.group(1)
    if not (pattern.startswith("~/") or pattern.startswith("/")):
        return None
    return from_pattern(pattern)


def load(settings):
    if not settings.exists():
        return {}
    try:
        return json.loads(settings.read_text() or "{}")
    except json.JSONDecodeError as e:
        sys.exit(
            f"cc-deny: {settings} is not valid JSON ({e}).\n"
            "Claude Code silently ignores a settings file it cannot parse, so "
            "fix this first - otherwise a deny rule would do nothing."
        )


def save(settings, data):
    settings.parent.mkdir(parents=True, exist_ok=True)
    if settings.exists():
        shutil.copy2(settings, str(settings) + ".bak")
    settings.write_text(json.dumps(data, indent=2) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="cc-deny",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
        "  cc-deny ~/secrets .env     block paths for every project\n"
        "  cc-deny --list             show what is blocked\n"
        "  cc-deny --remove ~/secrets unblock\n"
        "  cc-deny --tools Read ~/x   block reads only\n",
    )
    ap.add_argument("paths", nargs="*", metavar="PATH")
    ap.add_argument("-l", "--list", action="store_true", help="list current deny rules")
    ap.add_argument("-r", "--remove", action="store_true", help="lift the rules for PATH")
    ap.add_argument("-n", "--dry-run", action="store_true", help="print, write nothing")
    ap.add_argument("--project", action="store_true", help="use ./.claude/settings.json")
    ap.add_argument("--settings", metavar="FILE", help="use this settings file")
    ap.add_argument(
        "--tools",
        default=",".join(TOOLS),
        metavar="LIST",
        help="comma-separated tools to deny (default: all file tools)",
    )
    args = ap.parse_args(argv)

    if args.settings:
        settings = Path(args.settings).expanduser()
    elif args.project:
        settings = Path(".claude/settings.json")
    else:
        settings = HOME / ".claude" / "settings.json"

    data = load(settings)
    deny = data.setdefault("permissions", {}).setdefault("deny", [])

    if args.list:
        print("\n".join("  " + r for r in deny) or f"no deny rules in {settings}")
        return

    if not args.paths:
        ap.error("expected at least one PATH")

    targets = [Path(p).expanduser().resolve() for p in args.paths]
    for target in targets:
        if target == HOME or target == Path(target.anchor):
            ap.error(f"refusing to deny {target}")

    if args.remove:
        changed = [r for r in deny if rule_target(r) in targets]
        deny[:] = [r for r in deny if r not in changed]
    else:
        wanted = [r for t in targets for r in rules_for(t, args.tools.split(","))]
        changed = [r for r in wanted if r not in deny]
        deny.extend(changed)

    if not changed:
        print(f"no changes to {settings}")
        return

    print("\n".join(("- " if args.remove else "+ ") + r for r in changed))
    if args.dry_run:
        print(f"\ndry run - {settings} unchanged")
        return

    if not deny:
        del data["permissions"]["deny"]
    save(settings, data)
    print(f"\n{len(changed)} rule(s) in {settings}")
    print("Restart Claude Code for this to take effect.")


if __name__ == "__main__":
    main()
