#!/usr/bin/env bash
# Install cc-deny on Linux or macOS.
#
# By default this creates a virtualenv inside this checkout, installs the
# project into it, and links the venv's cc-deny command into ~/.local/bin.
# Nothing is installed system-wide, no sudo is used, and no global or
# user-level site-packages directory is touched.
#
#   ./install.sh                 venv install (default)
#   ./install.sh --no-venv       no pip at all; symlink the script directly
#   ./install.sh --bin DIR       where to put the launcher
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd -P)"
bin_dir="$HOME/.local/bin"
mode=venv

while [ $# -gt 0 ]; do
  case "$1" in
    --no-venv) mode=symlink ;;
    --bin)
      shift
      [ $# -gt 0 ] || { echo "install.sh: --bin needs a directory" >&2; exit 2; }
      bin_dir="$1" ;;
    -h|--help) awk 'NR>1 && /^#/ {sub(/^#( |$)/, ""); print; next} NR>1 {exit}' "$0"; exit 0 ;;
    *) echo "install.sh: unknown argument '$1' (try --help)" >&2; exit 2 ;;
  esac
  shift
done

if [ "$(id -u)" = "0" ]; then
  echo "install.sh: refusing to run as root -- cc-deny installs per-user." >&2
  echo "  Run it as your normal user, or pass --bin DIR for a writable dir." >&2
  exit 1
fi

python=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1; then python="$candidate"; break; fi
done
[ -n "$python" ] || { echo "install.sh: no python3 on PATH" >&2; exit 1; }

target=""
if [ "$mode" = venv ]; then
  venv="$here/.venv"
  if "$python" -m venv "$venv" >/dev/null 2>&1; then
    # Always the venv's own pip, so this can never reach system packages.
    "$venv/bin/pip" install --quiet --disable-pip-version-check "$here"
    target="$venv/bin/cc-deny"
    echo "installed into $venv"
  else
    echo "install.sh: could not create a venv (is python3-venv installed?)."
    echo "  Falling back to a direct symlink -- cc-deny needs no packages."
    mode=symlink
  fi
fi

if [ "$mode" = symlink ]; then
  target="$here/cc_deny.py"
  chmod +x "$target"
fi

mkdir -p "$bin_dir"
ln -sf "$target" "$bin_dir/cc-deny"
echo "linked $bin_dir/cc-deny -> $target"

case ":$PATH:" in
  *":$bin_dir:"*) ;;
  *) echo
     echo "$bin_dir is not on your PATH. Add it:"
     echo "  echo 'export PATH=\"$bin_dir:\$PATH\"' >> ~/.bashrc && exec bash"
     echo "  # macOS default shell is zsh: use ~/.zshrc and exec zsh" ;;
esac
