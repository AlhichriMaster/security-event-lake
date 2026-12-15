"""Module entry point for `python -m tools.synthetic_logins`."""

import sys

from tools.synthetic_logins.generator import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
