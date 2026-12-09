#!/usr/bin/env python3
"""cc-deny's Bash enforcement: a PreToolUse hook.

Claude Code matches the file tools on paths and Bash on the command string,
so `Read(~/secrets/**)` leaves `cat ~/secrets/key` wide open. This module is
the other half of cc-deny. Claude Code hands every Bash command to
`cc-deny --hook` before running it; this resolves the path-shaped pieces of
the command, checks them against the deny rules in effect, and refuses the
command when one of them is covered.

It fails closed. An unreadable settings file, a command that will not parse, a
bug in here -- anything that stops the hook deciding refuses the command,
because a privacy tool that opens up when it breaks is not one.
"""

import fnmatch
import glob
import json
import os
import re
import shlex
import sys
from pathlib import Path

from cc_deny import manifest
from cc_deny.cli import HOME, managed_path

# How a deny rule's tool maps onto what a Bash command does. Glob and Grep are
# never matched against a path by Claude Code, but a rule for one still says
# what the user wanted kept unreadable, so the hook honours it.
READ_RULES = {"Read", "Glob", "Grep"}
WRITE_RULES = {"Edit", "Write", "MultiEdit", "NotebookEdit"}

# A path-shaped Bash rule -- `Bash(~/build)`, which cc-deny writes for
# `--tools Bash PATH`. Claude Code accepts it and never matches it, because
# its own Bash rules are command patterns; this hook is what gives it effect.
# It denies the path to Bash alone, reads and writes both, and leaves the file
# tools free, which is the whole point of asking for it.
BASH_RULES = {"Bash"}

# Commands that only ever read their arguments. Anything not here is treated
# as both reading and writing them -- an unknown program gets no benefit of
# the doubt. The special cases below cover the ones that write when asked.
READ_ONLY = {
    "awk", "basename", "bat", "cat", "cksum", "cmp", "comm", "cut", "diff",
    "dirname", "du", "file", "find", "gawk", "grep", "egrep", "fgrep", "head",
    "jq", "less", "ls", "md5sum", "more", "nl", "od", "readlink", "realpath",
    "rg", "ag", "ack", "sed", "sha1sum", "sha256sum", "sha512sum", "shasum",
    "sort", "stat", "strings", "tail", "tree", "uniq", "wc", "xxd", "yq",
}

# Commands that walk into a directory. A denied path does not have to be named
# for `grep -r .` or `tar -cf x .` to reach it, so for these an argument that
# merely contains a denied path is refused too.
RECURSIVE = {"ack", "ag", "find", "rg", "rsync", "scp", "tar", "tree", "zip"}
RECURSIVE_FLAG = re.compile(r"^-[A-Za-z]*[rR][A-Za-z]*$")

# Prefixes that stand in front of the real program.
WRAPPERS = {
    "builtin", "command", "doas", "env", "ionice", "nice", "nohup", "stdbuf",
    "sudo", "time", "timeout", "xargs",
}

# Flags that take cc-deny's own protection off. A Bash command that runs
# cc-deny with one of these is refused outright: the whole premise is that a
# session cannot lift its own restrictions, and nothing in a path rule stops
# `cc-deny --uninstall-all`, which would lift every one of them at once.
# Adding rules is still allowed -- it is only the undoing that is not.
DISARM = {"-r", "--remove", "--uninstall", "--uninstall-all"}
SELF = re.compile(r"cc[-_]deny")

# Programs that run another program named in their arguments. Only for these
# is an argument worth testing for being cc-deny, so `echo cc-deny --uninstall`
# stays an echo.
RUNNERS = {"bash", "dash", "hatch", "ksh", "pdm", "pipx", "poetry", "rye", "sh",
           "uv", "uvx", "zsh"}

# shlex with punctuation_chars gives these back as tokens of their own.
OPERATORS = {";", "&", "&&", "|", "||", "(", ")", "\n", "<", "<<", "<<<"}
SEPARATORS = {";", "&", "&&", "|", "||", "(", ")", "\n"}

# Ways a command can carry a path the hook cannot see: encoded, computed, or
# executed from a string. Refused under --strict only, where guessing wrong in
# the user's favour is not acceptable.
OPAQUE = re.compile(
    r"(?:^|[\s;&|(])(?:eval|exec|source|\.)\s|`|\$\(|"
    r"\bbase64\b[^;&|]*(?:\s-d|\s-D|--decode)|\bxxd\b[^;&|]*\s-r|\buudecode\b",
)

GLOB_CHARS = "*?["

# A path can sit inside one shell token, where no amount of tokenizing will
# find it: `python3 -c 'open("secrets/key")'` is a program and one string.
# Anything in the command text shaped like a path is resolved as well.
EMBEDDED = re.compile(r"[~$\w.+-]*(?:/[~$\w.+-]+)+/?")

# macOS and Windows match paths without regard to case, so the hook must too,
# or `cat ~/Secrets/key` walks through a rule written for `~/secrets`.
CASE_INSENSITIVE = sys.platform in ("win32", "darwin")


class HookError(Exception):
    """Something the hook could not establish. Always refuses the command."""


def fold(text):
    return text.casefold() if CASE_INSENSITIVE else text


def normalize(pattern):
    """A settings pattern (`~/x`, `//x`, `/x`) as an absolute posix path.

    Glob characters are left in place; this is the string form that matches()
    compares a resolved path against.
    """
    if pattern.startswith("~/"):
        return (HOME / pattern[2:]).as_posix()
    body = pattern[2:] if pattern.startswith("//") else pattern.lstrip("/")
    return body if re.match(r"^[A-Za-z]:", body) else "/" + body


def tilde(pattern):
    """`normalize()`'s output spelled back as `~/x`, or None if not under home."""
    try:
        return "~/" + Path(pattern).relative_to(HOME).as_posix()
    except ValueError:
        return None


def matches(path, pattern):
    """True if the absolute posix `path` is covered by `pattern`.

    A pattern with no glob in it covers the path itself and everything under
    it, so a hand-written `Read(~/secrets)` with no `/**` companion is not a
    hole. In a glob pattern `*` crosses directory separators and `**` is the
    same as `*`: a rule is anchored, so the only thing that widens is how far
    down it reaches, which is the safe direction.
    """
    path, pattern = fold(path), fold(pattern.rstrip("/"))
    if any(c in pattern for c in GLOB_CHARS):
        return fnmatch.fnmatchcase(path, pattern.replace("**", "*"))
    return path == pattern or path.startswith(pattern + "/")


def settings_files(cwd):
    """Every settings file whose deny rules apply to a command run in `cwd`.

    The same layers Claude Code loads: the machine-wide policy, the user's
    own, and the project files from `cwd` upwards.
    """
    files = [
        managed_path(),
        HOME / ".claude" / "settings.json",
        HOME / ".claude" / "settings.local.json",
    ]
    base = Path(cwd) if cwd else Path.cwd()
    for parent in [base, *base.parents]:
        files.append(parent / ".claude" / "settings.json")
        files.append(parent / ".claude" / "settings.local.json")
    out, seen = [], set()
    for f in files:
        if f.as_posix() not in seen:
            seen.add(f.as_posix())
            out.append(f)
    return out


def load_rules(files):
    """`({pattern: {"Read", "Edit", "Bash"}}, [files that held rules])`.

    A settings file that cannot be read or parsed raises rather than being
    skipped: its rules might be the ones covering this command.
    """
    rules, sources = {}, []
    for f in files:
        try:
            if not f.is_file():
                continue
            data = json.loads(f.read_text() or "{}")
        except (OSError, ValueError) as e:
            raise HookError(f"cannot read the deny rules in {f} ({e})")
        if not isinstance(data, dict):
            raise HookError(f"{f} does not hold a JSON object")
        deny = (data.get("permissions") or {}).get("deny") or []
        if not isinstance(deny, list):
            raise HookError(f"permissions.deny in {f} is not a list")
        held = False
        for rule in deny:
            if not isinstance(rule, str):
                continue
            m = re.fullmatch(r"(\w+)\((.*)\)", rule.strip())
            if not m:
                continue
            tool, pattern = m.group(1), m.group(2)
            # Bash(rm:*) and friends carry a command pattern, not a path.
            if not (pattern.startswith("~/") or pattern.startswith("/")):
                continue
            if tool in READ_RULES:
                rules.setdefault(normalize(pattern), set()).add("Read")
            elif tool in WRITE_RULES:
                rules.setdefault(normalize(pattern), set()).add("Edit")
            elif tool in BASH_RULES:
                rules.setdefault(normalize(pattern), set()).add("Bash")
            else:
                continue
            held = True
        if held:
            sources.append(f)
    return rules, sources


def expand(text):
    """`$HOME` and a leading `~` the way the shell would expand them."""
    text = os.path.expandvars(text)
    return os.path.expanduser(text) if text.startswith("~") else text


def absolute(piece, base):
    """`piece` resolved against `base`, plus whatever it globs to.

    The literal form is kept as well as the expansion: `~/secrets/*` has to
    match a `Read(~/secrets/*)` rule even on a directory that is empty right
    now.
    """
    piece = expand(piece)
    if not piece:
        return []
    try:
        path = Path(piece)
        target = path if path.is_absolute() else base / path
        out = [posix(target)]
        if any(c in piece for c in GLOB_CHARS):
            out += [posix(Path(hit)) for hit in glob.glob(str(target))]
    except (OSError, ValueError):
        return []
    return out


def posix(path):
    try:
        return path.resolve().as_posix()
    except (OSError, ValueError):
        return Path(os.path.normpath(str(path))).as_posix()


def pieces(token):
    """The path-shaped parts of one token: itself, and any `--flag=path` tail."""
    token = token.strip().lstrip("<>&|;()")
    out = [token]
    if "=" in token:
        out.append(token.split("=", 1)[1])
    return [p for p in out if p]


def tokenize(command):
    """The command as shell tokens, with operators as tokens of their own."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError as e:
        raise HookError(f"could not parse the command ({e})")


def segments(tokens):
    """The command split into simple commands at `;`, `&&`, `|` and the like."""
    out, current = [], []
    for token in tokens:
        if token in SEPARATORS:
            if current:
                out.append(current)
            current = []
        else:
            current.append(token)
    if current:
        out.append(current)
    return out


def classify(segment):
    """`(reads, writes)` for one simple command.

    A program that is not known to be read-only is taken to do both. Getting
    this wrong in the other direction would let `tee ~/secrets/key` through on
    a path denied for Edit only.
    """
    writes = any(t.startswith(">") for t in segment)
    words = [t for t in segment if t not in OPERATORS and not t.startswith(">")]
    program, rest = None, []
    for i, token in enumerate(words):
        if token in WRAPPERS or token.startswith("-"):
            continue
        if re.fullmatch(r"[A-Za-z_]\w*=.*", token):
            continue
        program, rest = Path(token).name, words[i + 1:]
        break
    if program is None:
        # Nothing but a redirection, or nothing but flags and assignments.
        return (False, writes) if not words else (True, True)
    if program not in READ_ONLY:
        return True, True
    flags = [t for t in rest if t.startswith("-")]
    if program in ("sed", "awk", "gawk") and any(f.startswith("-i") for f in flags):
        writes = True
    if program == "find" and any(
        t in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fls")
        for t in rest
    ):
        writes = True
    if program == "xxd" and any(f.startswith("-r") for f in flags):
        writes = True
    return True, writes


def recursive(segment):
    """True if this simple command descends into the directories it is given."""
    words = [t for t in segment if t not in OPERATORS]
    if any(Path(w).name in RECURSIVE for w in words):
        return True
    return any(RECURSIVE_FLAG.match(w) or w == "--recursive" for w in words)


def rules_under(path, rules):
    """`(pattern, tools)` for the first rule covering something inside `path`.

    What a recursive command reaches without ever naming it.
    """
    prefix = fold(path.rstrip("/")) + "/"
    for pattern, tools in rules.items():
        if fold(pattern).startswith(prefix):
            return pattern, tools
    return None, set()


def embedded(command):
    """Path-shaped fragments of the command text, token boundaries ignored."""
    seen = set()
    for m in EMBEDDED.finditer(command):
        fragment = m.group(0)
        if "/" in fragment and fragment not in seen:
            seen.add(fragment)
            yield fragment


def runs_cc_deny(word):
    """True if `word` names cc-deny: the command, the module, or its cli.py."""
    try:
        parts = [Path(word).stem, *Path(word).parts]
    except (OSError, ValueError):
        return False
    return any(SELF.fullmatch(part) for part in parts)


def disarming(segment):
    """True if this simple command runs cc-deny to undo its own rules.

    Only the program is checked for being cc-deny, never the arguments, or
    `grep -r cc-deny .` would be refused for mentioning it.
    """
    words = [w for w in segment if w not in OPERATORS]
    program, rest = None, []
    for i, word in enumerate(words):
        if word in WRAPPERS or word.startswith("-"):
            continue
        if re.fullmatch(r"[A-Za-z_]\w*=.*", word):
            continue
        program, rest = word, words[i + 1:]
        break
    if program is None:
        return False
    name = Path(program).name
    if not runs_cc_deny(program):
        # `python -m cc_deny …`, `uv run cc-deny …`: cc-deny named as the
        # argument of something that runs it.
        runner = name in RUNNERS or name == "py" or name.startswith("python")
        if not (runner and any(runs_cc_deny(w) for w in rest if not w.startswith("-"))):
            return False
    return any(w in DISARM or w.split("=", 1)[0] in DISARM for w in rest)


def nested_commands(command_segments):
    """Token lists for commands passed as a string, `sh -c "…"` and the like.

    Only used for the disarm check: a quoted command is one token, so the
    tokens of `sh -c "cc-deny --uninstall-all"` say nothing about what runs.
    Paths inside it are already covered by embedded().
    """
    out = []
    for segment in command_segments:
        words = [w for w in segment if w not in OPERATORS]
        if not words:
            continue
        name = Path(words[0]).name
        if name not in RUNNERS and not name.startswith("python") and name != "py":
            continue
        for i, word in enumerate(words):
            if word in ("-c", "-ec", "-lc") and i + 1 < len(words):
                try:
                    out.append(tokenize(words[i + 1]))
                except HookError:
                    continue
    return out


def cd_targets(command, base):
    """Directories a `cd` in the command moves to, as extra bases for paths.

    `cd ~/secrets && cat key` resolves `key` against the new directory, not
    the one the session is in.
    """
    out = []
    for m in re.finditer(r"(?:^|[;&|(]|&&|\|\|)\s*cd\s+([^\s;&|)]+)", command):
        target = expand(m.group(1).strip("'\""))
        try:
            path = Path(target)
            out.append((path if path.is_absolute() else base / path))
        except (OSError, ValueError):
            continue
    return out


def denies_read(tools):
    """True if this marker set refuses reading the path from Bash."""
    return bool(tools & {"Read", "Bash"})


def denies_write(tools):
    """True if this marker set refuses writing the path from Bash."""
    return bool(tools & {"Edit", "Bash"})


def tools_for(path, rules):
    """Which rules deny `path`, across every pattern: Read, Edit and Bash."""
    tools = set()
    for pattern, denied in rules.items():
        if matches(path, pattern):
            tools |= denied
    return tools


def named_outright(command, rules):
    """Rule patterns whose literal path text appears in the command.

    `python -c "open('/home/me/secrets/key')"` is one shell token and the
    path inside it is not a path to shlex. A pattern spelled out anywhere in
    the command text counts as a reference to it.
    """
    text = fold(os.path.expandvars(command))
    out = []
    for pattern in rules:
        if any(c in pattern for c in GLOB_CHARS):
            continue
        spellings = [pattern, tilde(pattern)]
        if any(s and fold(s) in text for s in spellings):
            out.append(pattern)
    return out


def check(command, cwd=None, strict=False, files=None):
    """The reason to refuse `command`, or None to let it run.

    Raises HookError when it cannot decide; the caller refuses on that too.
    """
    rules, sources = load_rules(settings_files(cwd) if files is None else files)
    # A command that rewrites the settings file lifts every rule in it, so the
    # files the rules came from are protected against being written as well.
    guards = {posix(f): f for f in sources}
    if sources:
        # The change log is what --uninstall-all reads to find the rules
        # again. Rewriting it would hide them, so it is protected too.
        guards[posix(manifest.path())] = manifest.path()
    for path in guards:
        rules.setdefault(path, set()).add("Edit")
    if not rules:
        return None

    def refuse(path, tools, detail):
        where = guards.get(path)
        if where:
            return (
                f"cc-deny: this command writes {where}, the settings file holding "
                "the deny rules. Refused so a rule cannot be lifted from inside a "
                "session. Edit it yourself, or use cc-deny."
            )
        shown = tilde(path) or path
        scope = (
            "Only Bash is denied on it; the file tools are not."
            if tools == {"Bash"}
            else "The file tools are blocked on it and so is Bash."
        )
        return (
            f"cc-deny: {shown} is denied for {' and '.join(sorted(tools))} "
            f"({detail}). {scope} "
            "Run `cc-deny --list` to see the rule, `cc-deny --remove PATH` to "
            "lift it. Do not work around this."
        )

    tokens = tokenize(command)
    command_segments = segments(tokens)

    suspect = list(command_segments)
    for tokens_ in nested_commands(command_segments):
        suspect += segments(tokens_)
    for segment in suspect:
        if disarming(segment):
            return (
                "cc-deny: this command would undo cc-deny's own rules. Refused -- "
                "a session cannot lift its own restrictions. Run it yourself, "
                "outside Claude Code, if that is what you want."
            )

    base = Path(cwd).resolve() if cwd else Path.cwd()
    bases = [base] + cd_targets(command, base)

    # Everything relative resolves inside the working directory, so a denied
    # one means no command at all.
    tools = tools_for(posix(base), rules)
    if tools and posix(base) not in guards:
        return refuse(posix(base), tools, "it is the working directory")

    for pattern in named_outright(command, rules):
        tools = rules[pattern]
        if pattern in guards:
            if any(classify(s)[1] for s in command_segments):
                return refuse(pattern, tools, "named in the command")
            continue
        return refuse(pattern, tools, "named in the command")

    checked = set()
    for segment in command_segments:
        reads, writes = classify(segment)
        walks = recursive(segment)
        for token in segment:
            for piece in pieces(token):
                for b in bases:
                    for path in absolute(piece, b):
                        checked.add(path)
                        tools = tools_for(path, rules)
                        if reads and denies_read(tools):
                            return refuse(path, tools, f"read via `{token}`")
                        if writes and denies_write(tools):
                            return refuse(path, tools, f"written via `{token}`")
                        if not walks:
                            continue
                        inside, tools = rules_under(path, rules)
                        if inside and (
                            (reads and denies_read(tools))
                            or (writes and denies_write(tools))
                        ):
                            return refuse(
                                inside, tools, f"inside `{token}`, which `{segment[0]}` walks into"
                            )

    # Whatever the tokens did not account for. There is no telling what an
    # embedded path is used for, so it counts as both a read and a write.
    for fragment in embedded(command):
        for b in bases:
            for path in absolute(fragment, b):
                if path in checked or path in guards:
                    continue
                tools = tools_for(path, rules)
                if tools:
                    return refuse(path, tools, f"named inside `{fragment}`")

    if strict and OPAQUE.search(command):
        return (
            "cc-deny: --strict refuses a command whose paths it cannot read -- "
            "eval, exec, source, a command substitution, or a decoded string. "
            "Write the paths out literally and run it again."
        )
    return None


def decide(payload, strict=False):
    """`(exit code, stdout JSON or None)` for one hook payload."""
    if (payload.get("tool_name") or "") not in ("Bash", "BashOutput"):
        return 0, None
    command = (payload.get("tool_input") or {}).get("command")
    if not isinstance(command, str) or not command.strip():
        return 0, None
    reason = check(command, payload.get("cwd"), strict=strict)
    if reason is None:
        return 0, None
    return 2, {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        },
        # Older Claude Code reads these two instead.
        "decision": "block",
        "reason": reason,
    }


def run(strict=False, stream=None):
    """Run as Claude Code's PreToolUse hook. Returns the exit code.

    Exit 2 with the reason on stderr blocks the command on every version of
    Claude Code; the JSON on stdout is what newer ones show the user. Both are
    emitted so neither version has to be guessed at.
    """
    try:
        raw = (stream or sys.stdin).read()
        payload = json.loads(raw or "{}")
        if not isinstance(payload, dict):
            raise HookError("hook input is not a JSON object")
        code, out = decide(payload, strict=strict)
    except HookError as e:
        code, out = _failure(str(e))
    except Exception as e:  # a bug in here must not open the gate
        code, out = _failure(f"{type(e).__name__}: {e}")
    if out:
        print(json.dumps(out))
        print(out["reason"], file=sys.stderr)
    return code


def _failure(detail):
    reason = (
        f"cc-deny: the deny hook could not check this command ({detail}), so it "
        "was refused. cc-deny fails closed. Fix the cause, or remove the hook "
        "with `cc-deny --remove --tools Bash` if you accept Bash going unchecked."
    )
    return 2, {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        },
        "decision": "block",
        "reason": reason,
    }
