"""Module entrypoint for `python -m mail_hub`."""

import sys
from mail_hub.cli import main

if __name__ == "__main__":
    sys.exit(main())
