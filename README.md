# claude-deny

Block Claude Code from reading or touching a folder, from one command.

```bash
claude-deny ~/secrets            # Claude can no longer read or write anything under it
claude-deny --list               # show everything currently blocked
claude-deny --remove ~/secrets   # lift it again
claude-deny --check ~/secrets/k  # is this path blocked, and by which file?
```

Python 3.8+, no dependencies.

---

## Install

```bash
git clone https://github.com/OpLumina/claude-deny.git
cd claude-deny
./install.sh
```

`install.sh` symlinks the script into `~/.local/bin` and tells you if that
directory is not on your `PATH`. To install somewhere else:

```bash
./install.sh /usr/local/bin
```

Or skip the installer entirely and run `./claude-deny` in place.

---

## Usage

```
claude-deny [-h] [--version] [-l | -r | -c]
            [--user | --project | --local | --settings FILE]
            [-n] [-q] [--tools LIST] [--no-recursive] [--absolute]
            [PATH ...]
```

Run `claude-deny --help` for the full listing. The four things it does:

```
claude-deny <path> [<path> ...]      deny one or more paths
claude-deny --list                   show current deny rules
claude-deny --remove <path> ...      lift the deny rules for a path
claude-deny --check <path> ...       report whether paths are denied
```

### Block a folder

```bash
$ claude-deny ~/secrets
denied /home/james-webb/secrets
  + Read(~/secrets)
  + Read(~/secrets/**)
  + Edit(~/secrets)
  …
wrote 14 rule(s) to /home/james-webb/.claude/settings.json
Restart Claude Code (or run /permissions) for this to take effect.
```

Anything goes — an absolute path, a path relative to where you are, or a bare
filename:

```bash
cd ~/myproject
claude-deny .env                 # ~/myproject/.env
claude-deny config/creds.yaml    # ~/myproject/config/creds.yaml
claude-deny /etc/myapp           # absolute
claude-deny ~/.ssh ~/.aws        # several at once
```

Symlinks are followed to their real location, so blocking a link blocks the
target too.

### See what's blocked

```bash
$ claude-deny --list
user  /home/james-webb/.claude/settings.json
  ~/secrets
    Read, Edit, Write, MultiEdit, NotebookEdit, Glob, Grep
  ~/black-lantern
    Read
```

It reads your user settings plus the current project's settings, grouped by
path rather than dumping the raw rule array.

### Check one path

```bash
$ claude-deny --check ~/secrets/api-key.txt
DENIED  /home/james-webb/secrets/api-key.txt  via Edit, Glob, Grep, Read, Write
         /home/james-webb/.claude/settings.json
```

This resolves ancestor rules, so a file is reported as denied when a parent
directory's `/**` rule covers it. Exit status is `0` if every path given is
denied and `1` if any is not — handy in a pre-commit hook or CI check:

```bash
claude-deny --check ~/.ssh ~/.aws || echo "sensitive paths are exposed!"
```

### Unblock

```bash
$ claude-deny --remove ~/secrets
allowed again /home/james-webb/secrets
removed 14 rule(s) from /home/james-webb/.claude/settings.json
```

`--remove` matches rules by resolved path, so it finds them whether they were
written as `~/secrets` or `//home/you/secrets`.

### Preview without writing

```bash
claude-deny -n ~/secrets
```

---

## Scope

| Flag | File | Applies to |
| --- | --- | --- |
| `--user` (default) | `~/.claude/settings.json` | every project on this machine |
| `--project` | `<repo>/.claude/settings.json` | that repo, committed for the team |
| `--local` | `<repo>/.claude/settings.local.json` | that repo, just you |
| `--settings <file>` | whatever you name | — |

```bash
cd ~/work/api
claude-deny --project ./infra/prod    # everyone on the team gets this rule
claude-deny --local ./scratch         # only you, not committed
```

`--project` and `--local` look for the nearest enclosing directory containing
`.git` or `.claude`, stopping before `$HOME` — so `$HOME/.claude` is never
mistaken for a project.

---

## All options

| Option | Effect |
| --- | --- |
| `-n`, `--dry-run` | print the rules, write nothing |
| `-q`, `--quiet` | errors only |
| `--tools Read,Grep` | override the tool list |
| `--no-recursive` | deny the path itself but not its contents |
| `--absolute` | always write `//abs/path`, never `~/` |
| `-l`, `--list` | list current rules, grouped by path |
| `-c`, `--check` | exit 0 if every path given is denied, 1 if any is not |
| `-r`, `--remove` | lift the rules for a path (aliases: `--allow`, `--undo`) |
| `-h`, `--help` | full usage, with examples |
| `--version` | version |

Exit codes: `0` success, `1` a runtime problem (unparseable settings file) or a
`--check` path that is not denied, `2` a usage error.

Narrow the block to reading only, leaving writes alone:

```bash
claude-deny --tools Read,Grep,Glob ~/archive
```

---

## How it works

Claude Code reads a `permissions.deny` array from its settings files. A rule
there is `Tool(path-pattern)`, and a deny rule always wins over any allow rule
or permission mode — including `--dangerously-skip-permissions`.

`claude-deny <path>` resolves the path, then writes one rule per tool, for the
path itself and for everything under it:

```json
{
  "permissions": {
    "deny": [
      "Read(~/secrets)",
      "Read(~/secrets/**)",
      "Edit(~/secrets)",
      "Edit(~/secrets/**)",
      "Write(~/secrets)",
      "Write(~/secrets/**)",
      "MultiEdit(…)", "NotebookEdit(…)", "Glob(…)", "Grep(…)"
    ]
  }
}
```

Paths under `$HOME` are written as `~/…`, anything else as `//absolute/path`.
Both forms are anchored; a bare relative pattern would resolve against the
settings file's own directory instead, which is rarely what you want.

---

## Behaviour worth knowing

- **Restart required.** Claude Code loads settings at startup, so restart the
  session (or re-check with `/permissions`) after changing rules.
- **Invalid JSON is refused.** If the target settings file does not parse,
  `claude-deny` stops and tells you the line and column. Claude Code silently
  ignores a settings file it cannot parse, so a rule written into a broken file
  would do nothing at all — this catches that instead of giving you a false
  sense of safety.
- **A `.bak` copy** of the settings file is kept next to it on every write, and
  writes go through a temp file and an atomic rename.
- **Guard rails.** It refuses `$HOME` and `/`.
- **Non-existent paths are allowed** — it warns, then writes the rule, so you
  can block a directory before creating it.
- **Rules are never duplicated**, and your other settings keys are preserved
  untouched.

### Limitation: Bash

These rules govern the file tools. `Bash` is matched on the command string, not
on paths, so a shell command like `cat ~/secrets/key` is not covered by
`Read(~/secrets/**)`. If you need that closed too, add a `Bash` deny rule or a
`PreToolUse` hook. Truly sensitive material is better kept outside any
directory a Claude session is ever pointed at.

---

## License

MIT
