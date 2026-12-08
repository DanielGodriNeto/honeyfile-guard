"""Module entry point for `python -m honeyfile_guard`."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
