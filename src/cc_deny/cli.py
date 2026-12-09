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
import shlex
import shutil
import sys
from pathlib import Path

from cc_deny import manifest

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
PATH_TOOLS = ["Read", "Edit"]

# Bash is matched on the command string rather than on a path, so denying it
# for a path takes a PreToolUse hook instead of a rule Claude Code can use.
# It is named in --tools alongside the other two: in the list, the hook is
# installed; left out, it is not.
TOOLS = PATH_TOOLS + ["Bash"]

# The other file tools. Claude Code accepts a path-scoped rule for each and
# then never matches it, so cc-deny will not write one -- but older versions
# did, and --list flags any still sitting in a settings file.
NEVER_MATCHED = ("Write", "MultiEdit", "NotebookEdit", "Glob", "Grep")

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


def parse_tools(value):
    """The tools named in a `--tools` value, in order, without duplicates.

    Raises ValueError on a name cc-deny will not write a path rule for, rather
    than substituting one that works -- a rule you did not ask for is as
    surprising as one that does nothing.
    """
    tools = []
    for raw in value.split(","):
        name = raw.strip()
        if not name:
            continue
        if name not in TOOLS:
            raise ValueError(name)
        if name not in tools:
            tools.append(name)
    return tools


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


def is_path(pattern):
    """True for a rule argument that is an anchored path, not a command.

    `Bash(rm:*)` carries a command pattern; `Bash(~/build)` carries a path and
    is one of ours.
    """
    return pattern.startswith("~/") or pattern.startswith("/")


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
    if not is_path(pattern):
        return None
    return from_pattern(pattern)


def rule_tool(rule):
    """The tool a rule names, or None if the rule is not of that shape."""
    m = re.fullmatch(r"(\w+)\(.*\)", rule.strip())
    return m.group(1) if m else None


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


def write(settings, data):
    """Write the settings file, keeping a .bak. Returns an error, or None."""
    try:
        settings.parent.mkdir(parents=True, exist_ok=True)
        if settings.exists():
            shutil.copy2(settings, str(settings) + ".bak")
        settings.write_text(json.dumps(data, indent=2) + "\n")
    except OSError as e:
        # No permission, a read-only filesystem, a path that cannot hold a
        # file. The backup is written first, so nothing is half-updated.
        return f"could not write {settings} ({e.strerror})"
    return None


def save(settings, data):
    """Write or exit. For one file, where a failure is the end of the run."""
    error = write(settings, data)
    if error:
        sys.exit(f"cc-deny: {error}.\nNothing changed.")


def record(settings, **change):
    """Log a change, printing the warning if the log could not be written."""
    warning = manifest.note(settings, **change)
    if warning:
        print(warning)


# The Bash half of cc-deny. permissions.deny matches Bash on the command
# string, not on paths, so no path rule can stop `cat ~/secrets/key`. A
# PreToolUse hook can: Claude Code hands it the command first, and
# cc_deny.hook refuses it when it touches a denied path. cc-deny installs the
# hook alongside the rules it writes, so the two never drift apart.
# A deny rule is picked up by a running session; a hook is not. Claude Code
# snapshots its hooks when the session starts, so one written now arms at the
# next start -- or when /hooks is opened. Saying so is the difference between
# a user thinking they are covered and being covered.
HOOK_RESTART = (
    "Hooks are read when a session starts: run /hooks or restart an open "
    "session to arm it."
)

HOOK_EVENT = "PreToolUse"
HOOK_MATCHER = "Bash"
HOOK_TIMEOUT = 10


def hook_module():
    """cc_deny.hook, importable even when cli.py is run as a loose script."""
    try:
        from cc_deny import hook
    except ImportError:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from cc_deny import hook
    return hook


def hook_command(strict=False):
    """The command line Claude Code should run for the hook.

    Resolved now rather than left as a bare `cc-deny`, because a hook runs
    with whatever PATH the session has. Falls back to this checkout when
    cc-deny is not installed on PATH at all. Quoted: both the interpreter path
    and this repository's own path may hold spaces.
    """
    exe = shutil.which("cc-deny")
    parts = [exe] if exe else [sys.executable, str(Path(__file__).resolve())]
    parts.append("--hook")
    if strict:
        parts.append("--strict")
    return " ".join(shlex.quote(p) for p in parts)


def is_our_hook(command):
    """True for a hook command line that runs cc-deny."""
    return isinstance(command, str) and "--hook" in command and (
        "cc-deny" in command or "cc_deny" in command
    )


def hook_entries(data):
    """`(entry, hook)` for every cc-deny hook in `data`."""
    block = (data.get("hooks") or {}).get(HOOK_EVENT) or []
    if not isinstance(block, list):
        sys.exit(f"cc-deny: hooks.{HOOK_EVENT} is not a list. Fix that first.")
    for entry in block:
        if not isinstance(entry, dict):
            continue
        for hook in entry.get("hooks") or []:
            if isinstance(hook, dict) and is_our_hook(hook.get("command")):
                yield entry, hook


def hook_installed(data):
    """The installed cc-deny hook command, or None."""
    for _, hook in hook_entries(data):
        return hook.get("command")
    return None


def install_hook(data, strict=False):
    """Put the hook in `data`. Returns the command, or None if already there.

    An existing cc-deny hook is updated in place -- the path to the command
    can change with a reinstall, and --strict changes the command line.
    """
    command = hook_command(strict)
    for entry, hook in hook_entries(data):
        if hook.get("command") == command and entry.get("matcher") == HOOK_MATCHER:
            return None
        entry["matcher"] = HOOK_MATCHER
        hook["type"] = "command"
        hook["command"] = command
        hook.setdefault("timeout", HOOK_TIMEOUT)
        return command
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        sys.exit("cc-deny: hooks in the settings file is not an object. Fix that first.")
    hooks.setdefault(HOOK_EVENT, []).append(
        {
            "matcher": HOOK_MATCHER,
            "hooks": [{"type": "command", "command": command, "timeout": HOOK_TIMEOUT}],
        }
    )
    return command


def uninstall_hook(data):
    """Take cc-deny's hook out of `data`. Returns the commands removed."""
    removed = []
    for entry, hook in list(hook_entries(data)):
        entry["hooks"] = [h for h in entry["hooks"] if h is not hook]
        removed.append(hook.get("command"))
    if removed:
        block = data["hooks"][HOOK_EVENT]
        block[:] = [e for e in block if not isinstance(e, dict) or e.get("hooks")]
    return removed


def prune(data):
    """Drop the empty containers a write may have left behind."""
    permissions = data.get("permissions")
    if isinstance(permissions, dict) and not permissions.get("deny"):
        permissions.pop("deny", None)
        if not permissions:
            data.pop("permissions", None)
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        if not hooks.get(HOOK_EVENT):
            hooks.pop(HOOK_EVENT, None)
        if not hooks:
            data.pop("hooks", None)
    return data


def load_quietly(settings):
    """`(data, error)` -- for undo, where one bad file must not stop the rest."""
    try:
        return json.loads(settings.read_text() or "{}"), None
    except (OSError, ValueError) as e:
        return None, str(e)


def show_changes():
    """Print the change log."""
    recorded, skipped = manifest.entries()
    if not recorded:
        print(f"no changes recorded in {manifest.path()}")
        return
    for entry in recorded:
        print(f"{entry.get('time', '?')}  {entry.get('action') or 'write'}  {entry['settings']}")
        for rule in entry.get("added") or []:
            print(f"  + {rule}")
        for rule in entry.get("removed") or []:
            print(f"  - {rule}")
        if entry.get("hook_added"):
            print(f"  + hook: {entry['hook_added']}")
        if entry.get("hook_removed"):
            print(f"  - hook: {entry['hook_removed']}")
    if skipped:
        print(f"\n{skipped} unreadable line(s) skipped")
    print(f"\n{manifest.path()}")


def undo_settings(dry_run=False):
    """Take every change in the log back out of the settings files.

    Only what cc-deny put there: a rule you wrote by hand is left alone even
    when it sits in the same array, and a rule already gone is not reported.
    Rules cc-deny removed are not put back -- removing them was the point.
    """
    foot = manifest.footprint()
    if not foot:
        print(f"no recorded settings changes in {manifest.path()}")
        print(
            "Rules written before the log existed are not in it. Find them with\n"
            "  cc-deny --list\nand clear them with cc-deny --remove PATH."
        )
        return False
    touched = False
    for file in sorted(foot):
        state = foot[file]
        settings = Path(file)
        if not settings.exists():
            print(f"{settings}\n  gone already")
            continue
        data, error = load_quietly(settings)
        if error:
            print(f"{settings}\n  skipped: cannot read it ({error})")
            continue
        deny = (data.get("permissions") or {}).get("deny") or []
        gone = [r for r in state["rules"] if r in deny]
        if gone:
            data["permissions"]["deny"] = [r for r in deny if r not in gone]
        hook_gone = uninstall_hook(data) if state["hook"] else []
        if not gone and not hook_gone:
            print(f"{settings}\n  nothing of ours left")
            continue
        print(settings)
        for rule in gone:
            print(f"  - {rule}")
        for command in hook_gone:
            print(f"  - hook: {command}")
        if dry_run:
            continue
        error = write(settings, prune(data))
        if error:
            print(f"  skipped: {error}")
            continue
        record(
            settings,
            removed=gone,
            hook_removed=hook_gone[0] if hook_gone else None,
            action="uninstall-all",
        )
        touched = True
    return touched


def checkout_root():
    """The repository this cli.py lives in: src/cc_deny/cli.py -> three up."""
    return Path(__file__).resolve().parents[2]


def from_site_packages():
    return "site-packages" in Path(__file__).resolve().parts


def owns_launcher(launcher, root):
    """True if `root` installed this launcher -- the test uninstall.sh uses."""
    try:
        if launcher.is_symlink():
            return os.readlink(str(launcher)).startswith(str(root))
        return f"cc-deny-checkout: {root}" in launcher.read_text(errors="replace")
    except OSError:
        return False


def launchers():
    """`(path, ours)` for every cc-deny command on PATH."""
    names = ["cc-deny.cmd", "cc-deny.exe", "cc-deny"] if sys.platform == "win32" else ["cc-deny"]
    root = checkout_root()
    out, seen = [], set()
    # A directory can appear on PATH more than once; the launcher in it is
    # still one file, and reporting it twice would read like two installs.
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory:
            continue
        for name in names:
            candidate = Path(directory) / name
            if not (candidate.is_symlink() or candidate.exists()):
                continue
            key = candidate.absolute().as_posix()
            if key in seen:
                continue
            seen.add(key)
            out.append((candidate, owns_launcher(candidate, root)))
    return out


def uninstall_code(dry_run=False):
    """Remove the launcher this checkout installed, and its virtualenv.

    Only ever a launcher stamped with this checkout, so a cc-deny somebody
    else installed, or one pip owns, is reported and left where it is.
    """
    if from_site_packages():
        print("cc-deny is installed as a package. Remove it with whatever put it there:")
        print("  pipx uninstall cc-deny      # or: pip uninstall cc-deny")
        return False
    root = checkout_root()
    found = launchers()
    if not found:
        print("no cc-deny launcher found on PATH")
    for launcher, ours in found:
        if not ours:
            print(f"left alone: {launcher} did not come from {root}")
            continue
        print(f"- {launcher}")
        if dry_run:
            continue
        try:
            launcher.unlink()
        except OSError as e:
            print(f"  could not remove it ({e.strerror})")
    venv = root / ".venv"
    if (venv / "pyvenv.cfg").exists():
        print(f"- {venv}")
        if not dry_run:
            shutil.rmtree(venv, ignore_errors=True)
    print(f"\nThe checkout at {root} stays where it is; delete it yourself.")
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="cc-deny",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
        "  cc-deny ~/secrets .env         block paths for every project\n"
        "  cc-deny --list                 show what is blocked\n"
        "  cc-deny --remove ~/secrets     unblock\n"
        "  cc-deny --tools Edit ~/x       block changes, still readable\n"
        "  cc-deny --tools Read,Edit ~/x  rules only, Bash left unchecked\n"
        "  cc-deny --tools Bash ~/build   deny Bash there, still readable\n"
        "  cc-deny --tools Bash           arm the hook for existing rules\n"
        "  cc-deny --strict ~/secrets     refuse Bash it cannot read, too\n",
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
        metavar="LIST",
        help="comma-separated tools to deny: Read, Edit, Bash (default: all three)",
    )
    ap.add_argument(
        "--hook",
        action="store_true",
        help=argparse.SUPPRESS,  # Claude Code calls this, not you
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="hook also refuses Bash whose paths it cannot read (eval, base64)",
    )
    ap.add_argument(
        "--changes", action="store_true", help="print the log of settings changes"
    )
    ap.add_argument(
        "--revert",
        action="store_true",
        help="undo every logged settings change, keeping the command installed",
    )
    ap.add_argument(
        "--uninstall",
        action="store_true",
        help="remove the cc-deny command, leaving every settings change in place",
    )
    ap.add_argument(
        "--uninstall-all",
        action="store_true",
        help="undo every logged settings change, then remove the command",
    )
    args = ap.parse_args(argv)

    # Claude Code runs `cc-deny --hook` for each Bash command, handing the
    # command over on stdin. Nothing else about this invocation matters.
    if args.hook:
        return hook_module().run(strict=args.strict)

    if args.changes:
        show_changes()
        return

    if args.revert and not (args.uninstall or args.uninstall_all):
        if args.settings or args.project or args.managed or args.paths:
            ap.error("--revert works from the change log and covers every settings file")
        if not undo_settings(args.dry_run):
            return
        print(f"\n{'dry run - nothing written' if args.dry_run else HOOK_RESTART}")
        return

    if args.uninstall or args.uninstall_all:
        # Both work from the log, which spans every settings file cc-deny has
        # written; pointing them at one file would quietly do less than asked.
        if args.settings or args.project or args.managed:
            ap.error("--uninstall works from the change log and covers every settings file")
        if args.paths:
            ap.error("--uninstall takes no PATH; it removes everything cc-deny did")
        if args.uninstall_all:
            # Settings first: a failure here still leaves you the command that
            # can finish the job.
            undo_settings(args.dry_run)
            print()
        else:
            foot = manifest.footprint()
            rules = sum(len(s["rules"]) for s in foot.values())
            if rules or foot:
                print(
                    f"Keeping {rules} rule(s) in {len(foot)} settings file(s). "
                    "Nothing is unblocked by this.\n"
                    "To undo those too, run cc-deny --uninstall-all instead of this "
                    "-- after\nthe command is gone, --uninstall-all is gone with it.\n"
                )
        uninstall_code(args.dry_run)
        if args.dry_run:
            print("\ndry run - nothing was removed")
        return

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

    # Default to all three: a path is denied for the file tools and for Bash
    # unless --tools says otherwise. Whether it was named explicitly matters
    # to --remove, which otherwise clears a target's rules whatever tool they
    # name -- including the inert ones older versions wrote.
    tools_given = args.tools is not None
    try:
        tools = parse_tools(args.tools) if tools_given else list(TOOLS)
    except ValueError as e:
        ap.error(
            f"--tools takes {', '.join(TOOLS)}, not {e}. Claude Code never "
            f"matches {', '.join(NEVER_MATCHED)} against a path."
        )
    if not tools:
        ap.error("--tools needs at least one tool name")
    path_tools = [t for t in tools if t in PATH_TOOLS]
    bash = "Bash" in tools
    # Which tools get a rule written for the path. Bash beside a file tool
    # needs none -- the hook enforces the Read and Edit rules, so a Bash rule
    # would say nothing new. Bash on its own is the one case that needs it.
    rule_tools = path_tools or (["Bash"] if bash else [])
    if args.strict and not bash:
        ap.error("--strict configures the Bash hook, so --tools must include Bash")

    data = load(settings)
    deny = data.setdefault("permissions", {}).setdefault("deny", [])

    if args.list:
        if not deny:
            print(f"no deny rules in {settings}")
        inert = 0
        # A Bash rule has effect only through the hook, so say which it is.
        armed = bool(hook_installed(data))
        bash_label = (
            "Bash only, enforced by the hook"
            if armed
            else "Bash only, and the hook is off - this does nothing"
        )
        for rule in deny:
            m = re.fullmatch(r"(\w+)\((.*)\)", rule.strip())
            if m and m.group(1) in NEVER_MATCHED and m.group(2) != "*":
                print(f"  {rule}  <- never matched by Claude Code, remove it")
                inert += 1
            elif m and m.group(1) == "Bash" and is_path(m.group(2)):
                print(f"  {rule}  <- {bash_label}")
            else:
                print("  " + rule)
        if inert:
            print(
                f"\n{inert} rule(s) marked above are accepted by Claude Code and "
                "then never matched\nagainst a path - they protect nothing. Replace "
                "them with:\n  cc-deny --remove PATH && cc-deny PATH"
            )
        installed = hook_installed(data)
        if installed:
            strict = "--strict" in installed
            print(
                f"\nBash hook: on{' (strict)' if strict else ''} - "
                "Bash commands are checked against the rules above."
            )
        elif deny:
            print(
                "\nBash hook: off - `cat` and friends are not checked against the "
                "rules above.\nTurn it on with: cc-deny --tools Bash"
            )
        return

    # `--tools Bash` with no PATH is the hook on its own: it arms the rules
    # already in the file, and with --remove it comes out while every rule
    # stays. With a PATH it writes a Bash-only rule instead, below.
    if bash and not path_tools and not args.paths:
        added, dropped = None, []
        if args.remove:
            dropped = uninstall_hook(data)
            lines = [f"- hook: {c}" for c in dropped]
        else:
            added = install_hook(data, args.strict)
            lines = [f"+ hook: {added}"] if added else []
        if not lines:
            print(f"no changes to {settings}")
            return
        print("\n".join(lines))
        if args.dry_run:
            print(f"\ndry run - {settings} unchanged")
            return
        save(settings, prune(data))
        record(
            settings,
            hook_added=added,
            hook_removed=dropped[0] if dropped else None,
            action="uninstall-hook" if args.remove else "install-hook",
        )
        print(f"\n{settings} updated")
        print(HOOK_RESTART)
        if args.remove and any(rule_tool(r) == "Bash" for r in deny):
            print(
                "Bash-only rules are left in the file. Nothing enforces them "
                "without the hook."
            )
        return

    if not args.paths:
        ap.error("expected at least one PATH")

    targets = [Path(p).expanduser().resolve() for p in args.paths]
    for target in targets:
        if target == HOME or target == Path(target.anchor):
            ap.error(f"refusing to deny {target}")

    hook_change, hook_added, hook_dropped = None, None, None
    if args.remove:
        changed = [
            r
            for r in deny
            if rule_target(r) in targets
            and (not tools_given or rule_tool(r) in rule_tools)
        ]
        deny[:] = [r for r in deny if r not in changed]
        # The hook exists to serve the path rules. With the last one gone it
        # would only cost a subprocess per Bash command, so it goes too.
        if not any(rule_target(r) for r in deny):
            removed = uninstall_hook(data)
            hook_dropped = removed[0] if removed else None
            hook_change = f"- hook: {hook_dropped}" if removed else None
    else:
        wanted = [r for t in targets for r in rules_for(t, rule_tools)]
        changed = [r for r in wanted if r not in deny]
        deny.extend(changed)
        if bash:
            hook_added = install_hook(data, args.strict)
            hook_change = f"+ hook: {hook_added}" if hook_added else None

    if not changed and not hook_change:
        print(f"no changes to {settings}")
        return

    print("\n".join(("- " if args.remove else "+ ") + r for r in changed))
    if hook_change:
        print(hook_change)
    if args.dry_run:
        print(f"\ndry run - {settings} unchanged")
        return

    save(settings, prune(data))
    record(
        settings,
        added=[] if args.remove else changed,
        removed=changed if args.remove else [],
        hook_added=hook_added,
        hook_removed=hook_dropped,
        action="remove" if args.remove else "deny",
    )
    print(f"\n{len(changed)} rule(s) in {settings}")
    if changed:
        print("Claude Code reloads its settings, so the rules apply to running sessions.")
    if not bash and not args.remove and not hook_installed(data):
        print(
            "No Bash hook: `cat` on a denied path still works. "
            "Add it with cc-deny --tools Bash."
        )
    if changed and not args.remove and bash:
        if path_tools:
            print("Bash is checked against them too: `cat` on a denied path is refused.")
        else:
            print(
                "Bash only: Claude can still read and edit the path with its "
                "file tools."
            )
    if hook_change:
        print(HOOK_RESTART)


if __name__ == "__main__":
    sys.exit(main())
