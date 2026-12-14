"""Module entry point for `python -m tools.capture`."""

import sys

from tools.capture.capture import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
