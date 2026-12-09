# cc-deny

A privacy tool designed to block Claude Code from reading or touching a folder
or file, from one command — the file tools and `Bash` alike.

> **Not an official Anthropic product.** This is an independent, community
> tool. It is not affiliated with, endorsed by, or sponsored by Anthropic.
> Claude and Claude Code are trademarks of Anthropic, PBC.

```bash
cc-deny ~/secrets            # Claude can no longer read or write anything under it
cc-deny --list               # show what is blocked
cc-deny --remove ~/secrets   # lift it again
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
`%LOCALAPPDATA%\Programs\cc-deny` on Windows, and tells you if that directory
is not on your `PATH`. Nothing else is installed — no virtualenv, no `pip`, no
`sudo`. The launcher points at this checkout, so keep the folder where it is.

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
`~/myproject` blocks `~/myproject/*.key` — that is how you block by extension.

| Option | Effect |
| --- | --- |
| `-l`, `--list` | list the current deny rules |
| `-r`, `--remove` | lift the rules for the given paths |
| `-n`, `--dry-run` | print what would change, write nothing — works with every flag below |
| `--project` | use `./.claude/settings.json` instead of `~/.claude/settings.json` |
| `--managed` | use the machine-wide managed policy file — see [Scope](#scope) |
| `--settings FILE` | use a specific settings file |
| `--tools LIST` | comma-separated tools to deny — see [Tools](#tools) |
| `--strict` | the Bash hook also refuses commands it cannot read — see [Bash](#bash) |
| `--no-hook` | write the path rules only, leaving `Bash` unchecked |
| `--install-hook` | install the Bash hook without adding a path rule |
| `--uninstall-hook` | remove the Bash hook, keeping every path rule |
| `--changes` | print the log of settings changes — see [Changes](#changes-and-reverting) |
| `--revert` | undo every logged settings change, keep the command |
| `--uninstall` | remove the command, leave the settings alone |
| `--uninstall-all` | `--revert` and `--uninstall` together |
| `-h`, `--help` | usage and examples |


### Tools

| Tool | What denying it blocks |
| --- | --- |
| `Read` | reading a file |
| `Edit` | changing a file |

Both by default.

```bash
cc-deny --tools Read ~/archive   # unreadable
cc-deny --tools Edit ~/vendor    # readable, but unchangeable
```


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
pass `--managed`, so it is not somewhere you land by accident:

| Platform | File |
| --- | --- |
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux | `/etc/claude-code/managed-settings.json` |
| Windows | `%PROGRAMDATA%\ClaudeCode\managed-settings.json` |

---

## How it works

Claude Code reads a `permissions.deny` array from its settings files. A rule
there is `Tool(path-pattern)`, and a deny rule beats every allow rule and
permission mode — including `--dangerously-skip-permissions`.

`cc-deny <path>` resolves the path and appends one rule per tool — for the
path itself, and for everything under it when the path can have contents:

```json
{
  "permissions": {
    "deny": [
      "Read(~/secrets)",
      "Read(~/secrets/**)",
      "Edit(~/secrets)",
      "Edit(~/secrets/**)"
    ]
  }
}
```

It also adds the `Bash` hook described below to the same file: a `PreToolUse`
entry matching `Bash` that runs `cc-deny --hook`.

Paths under your home directory are written as `~/…`, anything else as
`//absolute/path`. A folder gets two rules per tool; a file that already exists
gets one, since a `/**` rule can never match a regular file.

On Windows the settings file is `%USERPROFILE%\.claude\settings.json` and the
home-relative form is identical. A path on another drive renders as
`//C:/path/to/thing`, which round-trips correctly here, though whether Claude
Code on Windows matches that exact spelling is unconfirmed — check with
`/permissions` before relying on it.

---

## Bash

A `deny` rule governs the file tools. `Bash` is matched on the command string
instead, so no path rule can stop `cat ~/secrets/key`. cc-deny closes that with
a `PreToolUse` hook, installed with the rules it writes and removed when the
last one goes.

```bash
cc-deny ~/secrets            # rules and hook together, nothing else to do
cc-deny --install-hook       # the hook alone, for rules you already have
cc-deny --no-hook ~/secrets  # rules only, Bash left unchecked
cc-deny --list               # says whether the hook is on
```

**A new hook arms when a session starts.** `deny` rules reach a running
session the moment they are written, but Claude Code snapshots its hooks at
startup, so run `/hooks` or restart an open session — and `/hooks` is also
where you confirm it is registered.

Claude Code hands every Bash command to the hook first. The hook resolves the
path-shaped parts of the command — relative, `..`, after a `cd`, globs,
redirections, inside a quoted script, the parent directory a `grep -r` walks
into — and refuses the command if one of them is denied. It also refuses a
command that rewrites the settings file holding the rules, or the change log,
or runs `cc-deny --remove`, `--revert`, `--uninstall` or `--uninstall-hook`:
a session does not get to lift its own restrictions. Adding them is still
allowed.

A read is matched against the `Read` rules and a write against the `Edit`
rules, so `--tools Edit ~/vendor` still leaves `cat ~/vendor/x` working. A
program cc-deny does not know to be read-only counts as both.

**It fails closed.** A settings file it cannot parse, a command it cannot
parse, a bug in the hook — anything that stops it deciding refuses the command.

`--strict` additionally refuses a command whose paths cannot be read at all:
`eval`, a command substitution, a base64-decoded string. Without it those run,
with every path the hook can read in them still checked.

The hook reads a command, it does not run one, so a path that only appears
while the command runs is invisible to it. Truly sensitive material is still
better kept outside any directory a Claude session is ever pointed at.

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
alone, and the checkout is yours to delete. Reach for `--uninstall-all` if you
want the settings reverted as well — after `--uninstall` there is nothing left
to revert them with.

`scripts/uninstall.sh` and `.ps1` still remove the launcher on their own.

---

## Notes

- **No restart needed for a rule.** Claude Code watches its settings files,
  and `deny` rules apply as soon as they are written — including to a session
  already running. Check with `/permissions`. The hook is the exception: it is
  read at startup, so an open session needs `/hooks` or a restart.
- **A failed write changes nothing** — no permission, a read-only filesystem,
  an unwritable path: cc-deny reports it and exits.
- **Invalid JSON is refused.** Claude Code silently ignores a settings file it
  cannot parse, so writing a rule into a broken one would give you a false
  sense of safety.
- **A `.bak` copy** of the settings file is kept next to it on every write.
- **Rules are never duplicated**, and your other settings keys are preserved.
- **Rules for tools cc-deny does not manage** — `Bash(rm:*)` and the like —
  are left alone.
- **It refuses your home directory and the filesystem root**, on any platform.
- **Symlinks are resolved**, so blocking a link blocks its target.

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
