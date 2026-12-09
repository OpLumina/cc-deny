#!/usr/bin/env python3
"""Command-line interface for cc-deny.

Appends Tool(path) rules to permissions.deny in a Claude Code settings file.
A deny rule beats every allow rule and permission mode, bypassPermissions
included. Claude Code watches its settings files, so a deny rule applies to a
running session as soon as it is written.
"""

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path

# Claude Code matches only Read(path) and Edit(path) against file paths. It
# accepts a path-scoped rule for the other file tools and then never matches a
# read, search or edit against it, so a `Glob(~/secrets/**)` rule shows up in
# --list looking like protection and provides none. Everything maps onto this
# pair:
#
#   Read   reading a file, and with it Edit and Write on the same path
#   Edit   every tool that changes a file, NotebookEdit included
#
# Read does not cover NotebookEdit, which is why a full block needs both.
TOOLS = ["Read", "Edit"]

# The other file tools. Named in --tools because they are what people reach
# for, and because older versions of cc-deny wrote them; each resolves to the
# rule that actually matches the path.
ALIASES = {
    "Write": "Edit",
    "MultiEdit": "Edit",
    "NotebookEdit": "Edit",
    "Glob": "Read",
    "Grep": "Read",
}

# Claude Code's enterprise policy layer: machine-wide, and a deny here cannot
# be overridden by a user-level allow. Administering it is a legitimate use of
# cc-deny -- `--managed` is how you say that is what you meant, so that nothing
# lands in a machine-wide policy file by accident or on a stray --settings.
MANAGED_SETTINGS = (
    "/library/application support/claudecode/managed-settings.json",
    "/etc/claude-code/managed-settings.json",
    "c:/programdata/claudecode/managed-settings.json",
)

HOME = Path.home()


def resolve_tools(names):
    """Map requested tool names onto the ones matched against paths.

    Returns `(tools, notes)`, where `notes` records each rewrite so the caller
    can say what it wrote rather than substituting quietly. Raises ValueError
    on anything that is not a file tool: cc-deny writes `Tool(path)` rules, and
    a tool that is not matched against a path has no business in one.
    """
    tools, notes = [], []
    for raw in names:
        name = raw.strip()
        if not name:
            continue
        if name not in TOOLS and name not in ALIASES:
            raise ValueError(name)
        tool = ALIASES.get(name, name)
        if tool != name:
            notes.append(f"{name}(path) is never matched - writing {tool} instead")
        if tool not in tools:
            tools.append(tool)
    return tools, notes


def managed_path():
    """Claude Code's managed settings file for this platform."""
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    if sys.platform == "win32":
        base = os.environ.get("PROGRAMDATA") or "C:/ProgramData"
        return Path(base) / "ClaudeCode" / "managed-settings.json"
    return Path("/etc/claude-code/managed-settings.json")


def is_managed(settings):
    """True if `settings` is a managed settings file on any platform."""
    try:
        resolved = settings.resolve()
    except OSError:
        resolved = settings.absolute()
    return resolved.as_posix().lower() in MANAGED_SETTINGS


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
    try:
        settings.parent.mkdir(parents=True, exist_ok=True)
        if settings.exists():
            shutil.copy2(settings, str(settings) + ".bak")
        settings.write_text(json.dumps(data, indent=2) + "\n")
    except OSError as e:
        # No permission, a read-only filesystem, a path that cannot hold a
        # file. The backup is written first, so nothing is half-updated.
        sys.exit(f"cc-deny: could not write {settings} ({e.strerror}).\nNothing changed.")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="cc-deny",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
        "  cc-deny ~/secrets .env     block paths for every project\n"
        "  cc-deny --list             show what is blocked\n"
        "  cc-deny --remove ~/secrets unblock\n"
        "  cc-deny --tools Edit ~/x   block changes, still readable\n",
    )
    ap.add_argument("paths", nargs="*", metavar="PATH")
    ap.add_argument("-l", "--list", action="store_true", help="list current deny rules")
    ap.add_argument("-r", "--remove", action="store_true", help="lift the rules for PATH")
    ap.add_argument("-n", "--dry-run", action="store_true", help="print, write nothing")
    ap.add_argument("--project", action="store_true", help="use ./.claude/settings.json")
    ap.add_argument(
        "--managed",
        action="store_true",
        help="use the machine-wide managed policy file (needs admin rights)",
    )
    ap.add_argument("--settings", metavar="FILE", help="use this settings file")
    ap.add_argument(
        "--tools",
        default=",".join(TOOLS),
        metavar="LIST",
        help="comma-separated tools to deny (default: Read,Edit)",
    )
    args = ap.parse_args(argv)

    if args.settings:
        settings = Path(args.settings).expanduser()
    elif args.managed:
        settings = managed_path()
    elif args.project:
        settings = Path(".claude/settings.json")
    else:
        settings = HOME / ".claude" / "settings.json"

    # Administering the machine-wide policy file is a fair use of cc-deny, but
    # not one to stumble into: a deny there binds every user, and --remove
    # would lift a rule somebody else is relying on.
    if is_managed(settings) and not args.managed:
        ap.error(
            f"{settings} is Claude Code's managed policy file, which applies to "
            "every user on this machine. Pass --managed to write it on purpose."
        )

    if args.managed and not (args.list or args.dry_run):
        print("managed policy: these rules apply to every user on this machine.")

    data = load(settings)
    deny = data.setdefault("permissions", {}).setdefault("deny", [])

    if args.list:
        if not deny:
            print(f"no deny rules in {settings}")
            return
        inert = 0
        for rule in deny:
            m = re.fullmatch(r"(\w+)\((.*)\)", rule.strip())
            if m and m.group(1) in ALIASES and m.group(2) != "*":
                print(f"  {rule}  <- never matched, use {ALIASES[m.group(1)]}")
                inert += 1
            else:
                print("  " + rule)
        if inert:
            print(
                f"\n{inert} rule(s) marked above are accepted by Claude Code and "
                "then never matched\nagainst a path - they protect nothing. Replace "
                "them with:\n  cc-deny --remove PATH && cc-deny PATH"
            )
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
        try:
            tools, notes = resolve_tools(args.tools.split(","))
        except ValueError as e:
            ap.error(
                f"--tools does not take {e}. Valid names: "
                + ", ".join(TOOLS + list(ALIASES))
            )
        if not tools:
            ap.error("--tools needs at least one tool name")
        for note in notes:
            print(f"cc-deny: {note}", file=sys.stderr)
        wanted = [r for t in targets for r in rules_for(t, tools)]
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
    print("Claude Code reloads its settings, so this applies to running sessions.")


if __name__ == "__main__":
    main()
