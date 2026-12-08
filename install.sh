#!/usr/bin/env bash
# Install cc-deny onto your PATH.
#   ./install.sh            -> symlink into ~/.local/bin
#   ./install.sh /usr/local/bin  -> symlink into a directory you choose
set -euo pipefail

src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/cc-deny"
dest_dir="${1:-$HOME/.local/bin}"

[ -f "$src" ] || { echo "install.sh: cc-deny not found next to this script" >&2; exit 1; }
chmod +x "$src"
mkdir -p "$dest_dir"
ln -sf "$src" "$dest_dir/cc-deny"
echo "linked $dest_dir/cc-deny -> $src"

case ":$PATH:" in
  *":$dest_dir:"*) ;;
  *) echo
     echo "$dest_dir is not on your PATH. Add it:"
     echo "  echo 'export PATH=\"$dest_dir:\$PATH\"' >> ~/.bashrc && exec bash" ;;
esac
