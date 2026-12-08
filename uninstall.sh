#!/usr/bin/env bash
# Remove the cc-deny symlink from your PATH.
#   ./uninstall.sh               -> remove from ~/.local/bin
#   ./uninstall.sh /usr/local/bin  -> remove from a directory you choose
#
# This removes the command only. Any deny rules you added stay in your
# Claude Code settings; see the note printed at the end.
set -euo pipefail

src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/cc-deny"
dest_dir="${1:-$HOME/.local/bin}"
link="$dest_dir/cc-deny"

if [ -L "$link" ]; then
  target="$(readlink -f "$link" 2>/dev/null || true)"
  if [ -n "$target" ] && [ "$target" != "$(readlink -f "$src")" ]; then
    echo "uninstall.sh: $link points at $target, not this checkout." >&2
    echo "  Leaving it alone. Remove it yourself if you meant to:" >&2
    echo "    rm \"$link\"" >&2
    exit 1
  fi
  rm "$link"
  echo "removed $link"
elif [ -e "$link" ]; then
  echo "uninstall.sh: $link is a real file, not a symlink from install.sh." >&2
  echo "  Leaving it alone. Remove it yourself if you meant to:" >&2
  echo "    rm \"$link\"" >&2
  exit 1
else
  echo "nothing to remove at $link"
fi

# Flag any other copy still reachable, e.g. installed to a second directory.
if other="$(command -v cc-deny 2>/dev/null)"; then
  echo
  echo "note: cc-deny is still on your PATH at $other"
  echo "      re-run as: ./uninstall.sh \"$(dirname "$other")\""
fi

cat <<'EOF'

Your deny rules are untouched -- uninstalling the command does not unblock
anything. To see what is still blocked, and clear it:

  ./cc-deny --list
  ./cc-deny --remove <path>

Or edit permissions.deny in ~/.claude/settings.json by hand.
EOF
