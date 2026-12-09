# cc-deny

Writes `permissions.deny` rules into a Claude Code settings file so Claude Code
cannot read or change the paths you name, and installs a `PreToolUse` hook that
applies the same rules to `Bash`.

> **Not an official Anthropic product.** This is an independent, community
> tool. It is not affiliated with, endorsed by, or sponsored by Anthropic.
> Claude and Claude Code are trademarks of Anthropic, PBC.

```bash
cc-deny ~/secrets            # deny Read, Edit and Bash for that path
cc-deny --list               # show the current rules
cc-deny --remove ~/secrets   # lift them
```

Python 3.8+, no dependencies. Linux, macOS and Windows.

---

## Install

**With pipx, no clone.** Not on PyPI, so install from the repository:

```bash
pipx install git+https://github.com/OpLumina/cc-deny.git
```

`pip install git+https://github.com/OpLumina/cc-deny.git` does the same.

**From a clone — Linux / macOS**

```bash
git clone https://github.com/OpLumina/cc-deny.git
cd cc-deny
./scripts/install.sh
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/OpLumina/cc-deny.git
cd cc-deny
.\scripts\install.ps1
```

This puts a `cc-deny` launcher in `~/.local/bin`, or `cc-deny.cmd` in
`%LOCALAPPDATA%\Programs\cc-deny` on Windows, and reports if that directory is
not on your `PATH`. No virtualenv, no `pip`, no `sudo`. The launcher points at
the checkout, so keep the folder where it is.

| Flag | Effect |
| --- | --- |
| `--bin DIR` / `-BinDir DIR` | put the launcher somewhere else |
| `--venv` / `-Venv` | build a virtualenv and `pip install` into it instead |

To uninstall, see [Uninstalling](#uninstalling).

---

## Usage

```bash
cc-deny ~/secrets           # a folder, and everything under it
cc-deny ~/.ssh/id_rsa       # one specific file
cc-deny ~/.ssh ~/.aws       # several at once
cc-deny ~/certs/*.pem       # your shell expands this to each matching file
cc-deny '*.key'             # quoted, so the pattern itself becomes the rule
```

Paths can be absolute, relative to where you are, or a bare filename. A quoted
glob is resolved against the current directory, so `'*.key'` run in
`~/myproject` writes rules for `~/myproject/*.key`.

| Option | Effect |
| --- | --- |
| `-l`, `--list` | list the current deny rules and whether the hook is installed |
| `-r`, `--remove` | lift the rules for the given paths |
| `-n`, `--dry-run` | print what would change, write nothing — works with every flag below |
| `--project` | use `./.claude/settings.json` instead of `~/.claude/settings.json` |
| `--managed` | use the machine-wide managed policy file — see [Scope](#scope) |
| `--settings FILE` | use a specific settings file |
| `--tools LIST` | comma-separated tools to deny — see [Tools](#tools) |
| `--strict` | the Bash hook also refuses commands it cannot read — see [The Bash hook](#the-bash-hook) |
| `--changes` | print the log of settings changes — see [Changes and reverting](#changes-and-reverting) |
| `--revert` | undo every logged settings change, keep the command |
| `--uninstall` | remove the command, leave the settings alone |
| `--uninstall-all` | `--revert` and `--uninstall` together |
| `-h`, `--help` | usage and examples |


### Tools

`--tools` takes `Read`, `Edit` and `Bash`, comma-separated. All three are
denied by default.

| Tool | What denying it does |
| --- | --- |
| `Read` | writes a `Read(path)` rule — Claude Code cannot read the path |
| `Edit` | writes an `Edit(path)` rule — Claude Code cannot change the path |
| `Bash` | installs the hook that checks Bash commands against the rules |

```bash
cc-deny --tools Read ~/archive      # unreadable
cc-deny --tools Edit ~/vendor       # readable, not changeable
cc-deny --tools Read,Edit ~/secrets # rules only, Bash left unchecked
```

`Read` and `Edit` are the only tools Claude Code matches against a file path.
It accepts a path-scoped rule for `Write`, `MultiEdit`, `NotebookEdit`, `Glob`
and `Grep` and then never matches one, so cc-deny does not write them;
`--list` flags any left in a settings file by an older version.

`--remove` with an explicit `--tools` removes only those tools' rules. Without
one it removes every rule for the given paths, and takes the hook with it when
no path rule is left anywhere in the file.


### Denying Bash alone

`Bash` beside a file tool needs no rule of its own — the hook enforces the
`Read` and `Edit` rules, so there is nothing more to write. `Bash` on its own
is the case that does:

```bash
cc-deny --tools Bash ~/build    # no shell command may touch it
cc-deny --tools Bash            # no PATH: arm the hook over existing rules
cc-deny --remove --tools Bash   # remove the hook, keep every rule
```

`--tools Bash PATH` writes `Bash(path)` rules and installs the hook. The path
is then closed to every Bash command, reading and writing alike, while
Claude's own `Read` and `Edit` tools still work on it. Use it where the concern
is a shell command wandering in — an `rm -rf`, a `tar` sweep, a `grep -r` — and
you still want Claude reading the files.

Claude Code accepts `Bash(~/build)` and never matches it, because its own
`Bash` rules are command patterns such as `Bash(rm:*)`. The rule has effect
only through the hook, so `--list` labels it, and removing the hook leaves it
inert:

```
Bash(~/build)      <- Bash only, enforced by the hook
Bash(~/build/**)   <- Bash only, enforced by the hook
```

A `Bash` rule whose argument is a command pattern rather than a path is not
cc-deny's and is left alone.


### Scope

| Invocation | File | Applies to |
| --- | --- | --- |
| `cc-deny <path>` | `~/.claude/settings.json` | every project, for you |
| `cc-deny --project <path>` | `./.claude/settings.json` | that project, committed for the team |
| `cc-deny --managed <path>` | the platform's `managed-settings.json` | every user on the machine |
| `cc-deny --settings FILE <path>` | whatever you name | — |

`--project` is literally `./.claude/settings.json` with no upward search, so
run it from the repo root. For the private, gitignored project file use
`--settings .claude/settings.local.json`. Deny rules from every layer Claude
Code loads apply together — they do not override one another.

`--managed` writes the enterprise policy file. It needs the rights to write
it, binds every user on the machine, and cannot be lifted by a user-level
allow. Pointing `--settings` at one of these paths errors out and tells you to
pass `--managed`:

| Platform | File |
| --- | --- |
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux | `/etc/claude-code/managed-settings.json` |
| Windows | `%PROGRAMDATA%\ClaudeCode\managed-settings.json` |

---

## How it works

Claude Code reads a `permissions.deny` array from its settings files. A rule
there is `Tool(path-pattern)`, and a deny rule takes precedence over every
allow rule and permission mode, including `--dangerously-skip-permissions`.

`cc-deny <path>` resolves the path and appends one rule per tool — for the path
itself, and for everything under it when the path can have contents — plus the
hook entry for `Bash`:

```json
{
  "permissions": {
    "deny": [
      "Read(~/secrets)",
      "Read(~/secrets/**)",
      "Edit(~/secrets)",
      "Edit(~/secrets/**)"
    ]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "cc-deny --hook", "timeout": 10 }]
      }
    ]
  }
}
```

Paths under your home directory are written as `~/…`, anything else as
`//absolute/path`. A folder gets two rules per tool; a file that already exists
gets one, since a `/**` rule can never match a regular file.

On Windows the settings file is `%USERPROFILE%\.claude\settings.json` and the
home-relative form is identical. A path on another drive renders as
`//C:/path/to/thing`, which round-trips correctly here, though whether Claude
Code on Windows matches that exact spelling is unconfirmed — check with
`/permissions` before relying on it.

---

## The Bash hook

A `deny` rule governs the file tools. `Bash` is matched on the command string
instead, so no path rule affects `cat ~/secrets/key`. The hook covers that
case: it is installed by default and left out by omitting `Bash` from
`--tools`. One hook serves every rule in the file — it is not per-path, so
installing it from one invocation enforces the rules written by every other.

Claude Code passes every Bash command to `cc-deny --hook` first. The hook
resolves the path-shaped parts of the command — relative, `..`, after a `cd`,
globs, redirections, inside a quoted script, the parent directory a `grep -r`
walks into — and refuses the command when one of them is covered by a rule. A
read is matched against the `Read` rules and a write against the `Edit` rules,
so `--tools Edit ~/vendor` leaves `cat ~/vendor/x` working. A `Bash` rule
covers both. A program cc-deny does not know to be read-only counts as both.

It also refuses a command that rewrites the settings file holding the rules or
the change log, and one that runs `cc-deny --remove`, `--revert`, `--uninstall`
or `--uninstall-all`. Adding rules from Bash is still allowed.

Hooks are read when a session starts, so a newly installed hook arms at the
next start: run `/hooks` or restart an open session. `/hooks` is also where you
confirm it is registered. `deny` rules, by contrast, reach a running session as
soon as they are written.

The hook fails closed. A settings file it cannot parse, a command it cannot
parse, or an error inside the hook refuses the command.

`--strict` also refuses a command whose paths cannot be read at all: `eval`, a
command substitution, a base64-decoded string. Without it those commands run,
with every path the hook can read in them still checked. `--strict` changes the
hook's command line, so it requires `Bash` in `--tools`.

The hook reads a command, it does not run one, so a path that only appears
while the command runs is invisible to it. Material that must not be read is
better kept outside any directory a Claude session is pointed at.

---

## Changes and reverting

Every write is recorded in a log, because nothing in one settings file says
where the others are:

```bash
cc-deny --changes   # what has been written, and where
cc-deny --revert    # take all of it back out
```

`--revert` removes only what cc-deny put there: a rule you wrote by hand
survives in the same array, and a rule cc-deny removed is not put back. Rules
written before the log existed are not in it — `--list` and `--remove` still
find those.

| Platform | Log |
| --- | --- |
| Linux | `~/.local/state/cc-deny/changes.jsonl` (`$XDG_STATE_HOME`) |
| macOS | `~/Library/Application Support/cc-deny/changes.jsonl` |
| Windows | `%LOCALAPPDATA%\cc-deny\changes.jsonl` |

One line of JSON per write, appended. `CC_DENY_STATE` overrides the location.

---

## Uninstalling

```bash
cc-deny --uninstall      # remove the command, leave the settings alone
cc-deny --uninstall-all  # revert the settings too
```

`--uninstall` removes the launcher this checkout installed and its `.venv`. A
`cc-deny` that pip, pipx or somebody else installed is reported and left
alone, and the checkout is yours to delete. Use `--uninstall-all` to revert the
settings as well — after `--uninstall` there is nothing left to revert them
with.

`scripts/uninstall.sh` and `.ps1` remove the launcher on their own.

---

## Behavior

- Claude Code watches its settings files, so `deny` rules apply as soon as they
  are written, including to a running session. Check with `/permissions`. The
  hook is the exception — see [The Bash hook](#the-bash-hook).
- A failed write changes nothing: no permission, a read-only filesystem or an
  unwritable path is reported, and cc-deny exits.
- A settings file that is not valid JSON is refused. Claude Code silently
  ignores one it cannot parse, so a rule written into it would have no effect.
- A `.bak` copy of the settings file is kept next to it on every write.
- Rules are never duplicated, and other settings keys are preserved.
- Rules for tools cc-deny does not manage are left alone.
- The home directory and the filesystem root are refused, on any platform.
- Symlinks are resolved, so a rule for a link covers its target.

---

## Development

```
src/cc_deny/cli.py          the CLI, and writing the settings file
src/cc_deny/hook.py         the Bash hook: parse a command, match it, refuse
src/cc_deny/manifest.py     the change log, and what is still cc-deny's
src/cc_deny/__init__.py     exports main(), holds __version__
src/cc_deny/__main__.py     so `python -m cc_deny` works
scripts/                    install and uninstall, sh and ps1
tests/test_cli.py
tests/test_hook.py
```

Run from the source tree without installing, and run the tests:

```bash
PYTHONPATH=src python3 -m cc_deny --list
python3 -m unittest discover -s tests
```

---

## License

MIT
