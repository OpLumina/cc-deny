"""Entry point for `python -m cc_deny`."""

import sys

from cc_deny.cli import main

if __name__ == "__main__":
    # main() returns the hook's exit code, which is how it blocks a command.
    sys.exit(main())
