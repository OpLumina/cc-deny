# cc-deny

Block Claude Code from reading or touching a folder, from one command.

> **Not an official Anthropic product.** This is an independent, community
> tool. It is not affiliated with, endorsed by, or sponsored by Anthropic.
> Claude and Claude Code are trademarks of Anthropic, PBC.

```bash
cc-deny ~/secrets            # Claude can no longer read or write anything under it
cc-deny --list               # show what is blocked
cc-deny --remove ~/secrets   # lift it again
```

Python 3.8+, no dependencies, ~130 lines.

## Install

```bash
git clone https://github.com/OpLumina/cc-deny.git
cd cc-deny
./install.sh
```

Symlinks the script into `~/.local/bin` (pass another directory as an
argument). Or just run `./cc-deny` in place.

To uninstall:

```bash
./uninstall.sh
```

That removes the symlink only — **your deny rules stay in place**, since
uninstalling the command should not silently unblock anything. Clear them
first with `cc-deny --remove <path>` if that is what you want. It refuses to
delete anything that is not a symlink pointing at this checkout, and tells you
if another copy is still on your `PATH`.

## How it works

Claude Code reads a `permissions.deny` array from its settings files. A rule
there is `Tool(path-pattern)`, and a deny rule beats every allow rule and
permission mode — including `--dangerously-skip-permissions`.

`cc-deny <path>` resolves the path and appends one rule per tool, for the path
itself and for everything under it:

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

Paths under `$HOME` are written as `~/…`, anything else as `//absolute/path`.
Both forms are anchored; a bare relative pattern would resolve against the
settings file's own directory instead, which is rarely what you want.

## Usage

Arguments can be absolute, relative to where you are, or a bare filename, and
you can pass several at once:

```bash
cc-deny ~/.ssh ~/.aws
cd ~/myproject && cc-deny .env config/creds.yaml
```

| Option | Effect |
| --- | --- |
| `-l`, `--list` | list the current deny rules |
| `-r`, `--remove` | lift the rules for the given paths |
| `-n`, `--dry-run` | print the rules, write nothing |
| `--project` | use `./.claude/settings.json` instead of `~/.claude/settings.json` |
| `--settings FILE` | use a specific settings file |
| `--tools LIST` | comma-separated tools to deny, e.g. `--tools Read,Grep` for a read-only block |

Default target is `~/.claude/settings.json`, which applies to every project.
`--project` writes to `.claude/settings.json` **in the current directory**, so
run it from the repo root.

## Behaviour worth knowing

- **Restart required.** Claude Code loads settings at startup.
- **Invalid JSON is refused.** Claude Code silently ignores a settings file it
  cannot parse, so writing a rule into a broken file would give you a false
  sense of safety. The tool stops and tells you where the problem is.
- **A `.bak` copy** of the settings file is kept next to it on every write.
- **Rules are never duplicated**, and your other settings keys are preserved.
- **It refuses `$HOME` and `/`.**
- **Symlinks are resolved**, so blocking a link blocks its target.

### Limitation: Bash

These rules govern the file tools. `Bash` is matched on the command string,
not on paths, so `cat ~/secrets/key` is not covered by `Read(~/secrets/**)`.
If you need that closed too, add a `Bash` deny rule or a `PreToolUse` hook.
Truly sensitive material is better kept outside any directory a Claude session
is ever pointed at.

## License

MIT
