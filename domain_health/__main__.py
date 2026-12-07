"""Module entrypoint for `python -m domain_health`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
