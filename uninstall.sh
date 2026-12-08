#!/usr/bin/env bash
# Remove cc-deny on Linux or macOS.
#
#   ./uninstall.sh               remove from ~/.local/bin, delete ./.venv
#   ./uninstall.sh --bin DIR     remove from a directory you choose
#   ./uninstall.sh --keep-venv   leave ./.venv in place
#
# This removes the command only. Any deny rules you added stay in your
# Claude Code settings; see the note printed at the end.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd -P)"
bin_dir="$HOME/.local/bin"
keep_venv=no

while [ $# -gt 0 ]; do
  case "$1" in
    --keep-venv) keep_venv=yes ;;
    --bin)
      shift
      [ $# -gt 0 ] || { echo "uninstall.sh: --bin needs a directory" >&2; exit 2; }
      bin_dir="$1" ;;
    -h|--help) awk 'NR>1 && /^#/ {sub(/^#( |$)/, ""); print; next} NR>1 {exit}' "$0"; exit 0 ;;
    *) echo "uninstall.sh: unknown argument '$1' (try --help)" >&2; exit 2 ;;
  esac
  shift
done

link="$bin_dir/cc-deny"

if [ -L "$link" ]; then
  # Literal target: install.sh always writes an absolute path, so no need
  # for readlink -f, which older macOS does not have.
  target="$(readlink "$link" || true)"
  case "$target" in
    "$here"/*) rm "$link"; echo "removed $link" ;;
    *)
      echo "uninstall.sh: $link points at $target, not this checkout." >&2
      echo "  Leaving it alone. Remove it yourself if you meant to:" >&2
      echo "    rm \"$link\"" >&2
      exit 1 ;;
  esac
elif [ -e "$link" ]; then
  echo "uninstall.sh: $link is a real file, not a symlink from install.sh." >&2
  echo "  Leaving it alone. Remove it yourself if you meant to:" >&2
  echo "    rm \"$link\"" >&2
  exit 1
else
  echo "nothing to remove at $link"
fi

if [ "$keep_venv" = no ] && [ -f "$here/.venv/pyvenv.cfg" ]; then
  rm -rf "$here/.venv"
  echo "removed $here/.venv"
fi

if other="$(command -v cc-deny 2>/dev/null)"; then
  echo
  echo "note: cc-deny is still on your PATH at $other"
  echo "      re-run as: ./uninstall.sh --bin \"$(dirname "$other")\""
fi

cat <<'EOF'

Your deny rules are untouched -- uninstalling the command does not unblock
anything. To see what is still blocked, and clear it:

  python3 cc_deny.py --list
  python3 cc_deny.py --remove <path>

Or edit permissions.deny in ~/.claude/settings.json by hand.
EOF
