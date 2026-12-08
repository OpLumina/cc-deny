# cc-deny

A privacy tool designed to block Claude Code from reading or touching a folder or file, from one
command.

> **Not an official Anthropic product.** This is an independent, community
> tool. It is not affiliated with, endorsed by, or sponsored by Anthropic.
> Claude and Claude Code are trademarks of Anthropic, PBC.

```bash
cc-deny ~/secrets            # Claude can no longer read or write anything under it
cc-deny --list               # show what is blocked
cc-deny --remove ~/secrets   # lift it again
```

Python 3.8+, no dependencies. Linux, macOS and Windows.

## Install

Python 3.8 or newer is the only requirement.

**Linux / macOS**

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

If PowerShell blocks the script, allow it for your user only with
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

### What the installer does, and does not, touch

It writes a small launcher onto your `PATH` that runs the source tree:

| | Launcher | Default location |
| --- | --- | --- |
| Linux / macOS | shell script `cc-deny` | `~/.local/bin` |
| Windows | shim `cc-deny.cmd` | `%LOCALAPPDATA%\Programs\cc-deny` |

**No virtualenv by default, and nothing is installed.** cc-deny imports only
the standard library, so there are no packages to fetch and nothing for a
virtualenv to isolate — the launcher just puts `src/` on `PYTHONPATH` and runs
`python -m cc_deny`. No `pip`, no `sudo`, no global or user-level
`site-packages`, and system Python is never written to, so it works on
distributions that set `EXTERNALLY-MANAGED` (PEP 668).

The launcher references this checkout, so keep the folder where it is. If you
would rather the install not depend on the source tree at all, use `pipx`,
which manages its own isolated venv:

```bash
pipx install .
```

Options:

| Flag | Effect |
| --- | --- |
| `--venv` / `-Venv` | build a virtualenv in the repo root and `pip install` into it |
| `--bin DIR` / `-BinDir DIR` | put the launcher somewhere else |

`--venv` exists if you want pip metadata, a proper console script, or expect
the project to take a dependency later; it is roughly 16 MB and buys nothing
else today. `scripts/install.sh --venv` falls back to the plain launcher if
`python3 -m venv` fails, and refuses to run as root either way.

You can also skip the installers and run the module straight from the source
tree:

```bash
PYTHONPATH=src python3 -m cc_deny --list
```

Or install it into a venv you already manage:

```bash
python3 -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install .
```

`requirements.txt` exists for the conventional workflow, and is empty on
purpose — there are no third-party dependencies to install.

### Uninstall

```bash
./scripts/uninstall.sh         # Windows: .\scripts\uninstall.ps1
```

Removes the launcher, and the venv too if you built one with `--venv` (pass
`--keep-venv` / `-KeepVenv` to leave it). **Your deny rules stay in place** — uninstalling the command
should not silently unblock anything. Clear them first with
`cc-deny --remove <path>` if that is what you want. It refuses to delete a
launcher that does not point back at this checkout, and tells you if another
copy is still on your `PATH`.

## Project layout

```
.
|-- pyproject.toml          packaging; declares the cc-deny console script
|-- requirements.txt        empty on purpose -- no third-party dependencies
|-- src/
|   `-- cc_deny/
|       |-- __init__.py     exports main(), holds __version__
|       |-- __main__.py     so `python -m cc_deny` works
|       `-- cli.py          all of the logic
|-- scripts/
|   |-- install.sh          Linux / macOS
|   |-- uninstall.sh
|   |-- install.ps1         Windows
|   `-- uninstall.ps1
`-- tests/
    `-- test_cli.py
```

A `src/` layout means the installed package is what gets imported during
tests, not whatever happens to sit in the working directory. The version in
`src/cc_deny/__init__.py` is the single source of truth -- `pyproject.toml`
reads it via `dynamic = ["version"]`.

### Tests

No test dependencies; the suite is stdlib `unittest`.

```bash
python3 -m unittest discover -s tests
```

`pytest` also works if you have it.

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
      "Edit(~/secrets/**)",
      "Write(…)", "MultiEdit(…)", "NotebookEdit(…)", "Glob(…)", "Grep(…)"
    ]
  }
}
```

Paths under your home directory are written as `~/…`, anything else as
`//absolute/path`. Both forms are anchored; a bare relative pattern would
resolve against the settings file's own directory instead, which is rarely
what you want.

On Windows the home-relative form is identical, and the settings file is
`%USERPROFILE%\.claude\settings.json`. A path outside your home directory
carries its drive letter, as `//C:/path/to/thing`. That round-trips correctly
through this tool, but whether Claude Code on Windows matches that exact
spelling is unconfirmed. If you block something off your home drive there,
check it took effect with `/permissions` before relying on it.

## Usage

Arguments can be absolute, relative to where you are, or a bare filename, and
you can pass several at once:

```bash
cc-deny ~/.ssh ~/.aws
cd ~/myproject && cc-deny .env config/creds.yaml
```

### Folders, files and patterns

All three work:

```bash
cc-deny ~/secrets           # a folder, and everything under it
cc-deny ~/.ssh/id_rsa       # one specific file
cc-deny ~/certs/*.pem       # your shell expands this to each matching file
cc-deny '*.key'             # quoted, so the pattern itself becomes the rule
```

For a folder you get two rules per tool — the folder and `folder/**`. For a
file that already exists you get one, since a `/**` rule can never match a
regular file. A quoted glob is passed through as a pattern, which is how you
block by extension; it is resolved against the current directory, so
`'*.key'` becomes `~/myproject/*.key`.

### Scope: user or project

| Invocation | File | Applies to |
| --- | --- | --- |
| `cc-deny <path>` | `~/.claude/settings.json` | every project, machine-wide |
| `cc-deny --project <path>` | `./.claude/settings.json` | that project, committed for the team |
| `cc-deny --settings FILE <path>` | whatever you name | — |

`--project` is literally `./.claude/settings.json` with no upward search, so
run it from the repo root. For the private, gitignored project file use
`--settings .claude/settings.local.json`.

Deny rules from every layer Claude Code loads apply together — they do not
override one another, so a user rule and a project rule both take effect.

### All options

`cc-deny --help` prints this with examples.

| Option | Effect |
| --- | --- |
| `-h`, `--help` | usage and examples |
| `-l`, `--list` | list the current deny rules |
| `-r`, `--remove` | lift the rules for the given paths |
| `-n`, `--dry-run` | print the rules, write nothing |
| `--project` | use `./.claude/settings.json` instead of `~/.claude/settings.json` |
| `--settings FILE` | use a specific settings file |
| `--tools LIST` | comma-separated tools to deny, e.g. `--tools Read,Grep` for a read-only block |

## Behaviour worth knowing

- **Restart required.** Claude Code loads settings at startup.
- **Invalid JSON is refused.** Claude Code silently ignores a settings file it
  cannot parse, so writing a rule into a broken file would give you a false
  sense of safety. The tool stops and tells you where the problem is.
- **A `.bak` copy** of the settings file is kept next to it on every write.
- **Rules are never duplicated**, and your other settings keys are preserved.
- **It refuses your home directory and the filesystem root**, on any platform.
- **Symlinks are resolved**, so blocking a link blocks its target.

### Limitation: Bash

These rules govern the file tools. `Bash` is matched on the command string,
not on paths, so `cat ~/secrets/key` is not covered by `Read(~/secrets/**)`.
If you need that closed too, add a `Bash` deny rule or a `PreToolUse` hook.
Truly sensitive material is better kept outside any directory a Claude session
is ever pointed at.

## License

MIT
