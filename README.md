# cc-deny

A privacy tool designed to block Claude Code from reading or touching a folder
or file, from one command.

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

**With pipx, no clone** — the shortest route on any platform, and the one that
puts `cc-deny` on your `PATH` without a launcher script:

```bash
pipx install git+https://github.com/OpLumina/cc-deny.git
```

`pip install git+https://github.com/OpLumina/cc-deny.git` works the same way if
you would rather not use pipx. cc-deny is not on PyPI — install it from the
repository.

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

To uninstall:

```bash
./scripts/uninstall.sh         # Windows: .\scripts\uninstall.ps1
```

**Your deny rules stay in place** — uninstalling the command does not unblock
anything. Clear them first with `cc-deny --remove <path>` if that is what you
want.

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
| `-n`, `--dry-run` | print the rules, write nothing |
| `--project` | use `./.claude/settings.json` instead of `~/.claude/settings.json` |
| `--managed` | use the machine-wide managed policy file — see [Scope](#scope) |
| `--settings FILE` | use a specific settings file |
| `--tools LIST` | comma-separated tools to deny: `Read`, `Edit`, or both (the default) |
| `-h`, `--help` | usage and examples |


### Tools

Claude Code matches only two tool names against a file path, and between them
they cover every built-in file tool:

| Tool | What denying it blocks |
| --- | --- |
| `Read` | reading a file — text, images, PDFs, notebooks — and searching it with Grep or Glob. Also blocks `Edit` and `Write` on the same path, `@file` mentions, pasted image paths, and the names of matching files in directory listings |
| `Edit` | every tool that changes a file: `Edit`, `Write`, `NotebookEdit`, `MultiEdit` |

Both are denied by default, which is the full block. `--tools` narrows it:

```bash
cc-deny --tools Read ~/archive        # unreadable, unsearchable, unwritable
cc-deny --tools Edit ~/vendor         # readable, but nothing can change it
```

`Read` already implies no edits and no writes, so `--tools Read` is close to a
total block — the gap is `NotebookEdit`, which a `Read` rule does not cover.
That is the whole reason the default writes both.

#### Why not Write, Glob, Grep and the rest

Claude Code **accepts** a path-scoped rule for the other file tools and then
never matches a read, search or edit against it. A `Grep(~/secrets/**)` rule
parses, loads without a warning, shows up in `/permissions`, and stops
nothing. Earlier versions of cc-deny wrote five such rules per path.

So those names are now mapped onto the rule that does match, and cc-deny says
so when it does it:

```console
$ cc-deny --tools Read,Grep,Glob ~/archive
cc-deny: Grep(path) is never matched - writing Read instead
cc-deny: Glob(path) is never matched - writing Read instead
+ Read(~/archive)
+ Read(~/archive/**)
```

If an older version left inert rules in your settings, `cc-deny --list` marks
them. Replacing them is two commands, and nothing else in the file is touched:

```bash
cc-deny --list                 # look for "never matched"
cc-deny --remove ~/secrets     # drop the old rules for that path
cc-deny ~/secrets              # write the ones that match
```

`--tools` still passes an unrecognised name straight through, so you can write
a rule for a tool cc-deny knows nothing about — but `Bash` will not do what
you expect, for the reason in [Limitation: Bash](#limitation-bash).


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

`--managed` writes the enterprise policy file, which needs the rights to write
it and binds every user on the machine. A deny there cannot be lifted by a
user-level allow, which is the point of it. Because that reaches past the
person running the command, cc-deny will not write a managed file unless you
ask for it by name — pointing `--settings` at one errors out and tells you to
pass `--managed` instead. The paths are:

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

That is the entire output for `cc-deny ~/secrets`. Four rules, not eighteen,
because `Read` and `Edit` are the only tool names Claude Code matches against
a path — see [Tools](#tools).

Paths under your home directory are written as `~/…`, anything else as
`//absolute/path`. A folder gets two rules per tool; a file that already exists
gets one, since a `/**` rule can never match a regular file.

On Windows the settings file is `%USERPROFILE%\.claude\settings.json` and the
home-relative form is identical. A path on another drive renders as
`//C:/path/to/thing`, which round-trips correctly here, though whether Claude
Code on Windows matches that exact spelling is unconfirmed — check with
`/permissions` before relying on it.

---

## Notes

- **No restart needed.** Claude Code watches its settings files, and `deny`
  rules apply as soon as they are written — including to a session already
  running. Check with `/permissions`.
- **Managed settings need `--managed`.** Writing machine-wide policy is a
  supported thing to do; stumbling into it is not. See [Scope](#scope).
- **A failed write changes nothing.** No permission, a read-only filesystem, a
  path that cannot hold a file — cc-deny reports it and exits.
- **Invalid JSON is refused.** Claude Code silently ignores a settings file it
  cannot parse, so writing a rule into a broken one would give you a false
  sense of safety.
- **A `.bak` copy** of the settings file is kept next to it on every write.
- **Rules are never duplicated**, and your other settings keys are preserved.
- **Rules for tools cc-deny does not manage** — `Bash(rm:*)` and the like —
  are left alone.
- **It refuses your home directory and the filesystem root**, on any platform.
- **Symlinks are resolved**, so blocking a link blocks its target.


### Limitation: Bash

These rules govern the file tools. `Bash` is matched on the command string,
not on paths, so `cat ~/secrets/key` is not covered by `Read(~/secrets/**)`.
If you need that closed too, add a `Bash` deny rule or a `PreToolUse` hook.
Truly sensitive material is better kept outside any directory a Claude session
is ever pointed at.

---

## Development

```
src/cc_deny/cli.py          all of the logic
src/cc_deny/__init__.py     exports main(), holds __version__
src/cc_deny/__main__.py     so `python -m cc_deny` works
scripts/                    install and uninstall, sh and ps1
tests/test_cli.py
```

Run from the source tree without installing, and run the tests:

```bash
PYTHONPATH=src python3 -m cc_deny --list
python3 -m unittest discover -s tests
```

---

## License

MIT
