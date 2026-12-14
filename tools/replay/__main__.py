"""Module entry point for `python -m tools.replay`."""

import sys

from tools.replay.replay import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
