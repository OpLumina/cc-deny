#!/usr/bin/env bash
# Remove cc-deny on Linux or macOS. Run from anywhere:
#
#   scripts/uninstall.sh               remove launcher, delete the venv
#   scripts/uninstall.sh --bin DIR     remove from a directory you choose
#   scripts/uninstall.sh --keep-venv   leave the venv in place
#
# This removes the command only. Any deny rules you added stay in your
# Claude Code settings; see the note printed at the end.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd -P)"
root="$(cd "$here/.." && pwd -P)"
bin_dir="$HOME/.local/bin"
keep_venv=no

while [ $# -gt 0 ]; do
  case "$1" in
    --keep-venv) keep_venv=yes ;;
    --bin)
      shift
      [ $# -gt 0 ] || { echo "uninstall.sh: --bin needs a directory" >&2; exit 2; }
      bin_dir="$1" ;;
    -h|--help)
      awk 'NR>1 && /^#/ {sub(/^#( |$)/, ""); print; next} NR>1 {exit}' "$0"; exit 0 ;;
    *) echo "uninstall.sh: unknown argument '$1' (try --help)" >&2; exit 2 ;;
  esac
  shift
done

launcher="$bin_dir/cc-deny"
refuse() {
  echo "uninstall.sh: $launcher $1" >&2
  echo "  Leaving it alone. Remove it yourself if you meant to:" >&2
  echo "    rm \"$launcher\"" >&2
  exit 1
}

if [ -L "$launcher" ]; then
  # Literal target: install.sh always writes an absolute path, so no need
  # for readlink -f, which older macOS does not have.
  target="$(readlink "$launcher" || true)"
  case "$target" in
    "$root"/*) rm "$launcher"; echo "removed $launcher" ;;
    *) refuse "points at $target, not this checkout." ;;
  esac
elif [ -f "$launcher" ]; then
  # A --no-venv launcher stamps the checkout it belongs to.
  if grep -qF "cc-deny-checkout: $root" "$launcher" 2>/dev/null; then
    rm "$launcher"; echo "removed $launcher"
  else
    refuse "is not a launcher this checkout created."
  fi
elif [ -e "$launcher" ]; then
  refuse "is not a regular file or symlink."
else
  echo "nothing to remove at $launcher"
fi

if [ "$keep_venv" = no ] && [ -f "$root/.venv/pyvenv.cfg" ]; then
  rm -rf "$root/.venv"
  echo "removed $root/.venv"
fi

if other="$(command -v cc-deny 2>/dev/null)"; then
  echo
  echo "note: cc-deny is still on your PATH at $other"
  echo "      re-run as: scripts/uninstall.sh --bin \"$(dirname "$other")\""
fi

cat <<'EOF'

Your deny rules are untouched -- uninstalling the command does not unblock
anything. To see what is still blocked, and clear it:

  PYTHONPATH=src python3 -m cc_deny --list
  PYTHONPATH=src python3 -m cc_deny --remove <path>

Or edit permissions.deny in ~/.claude/settings.json by hand.
EOF
