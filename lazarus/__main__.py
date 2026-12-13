"""Allow running via `python3 -m lazarus`."""

from .main import main

if __name__ == "__main__":
    raise SystemExit(main())
