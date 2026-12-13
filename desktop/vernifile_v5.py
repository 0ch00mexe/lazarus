#!/usr/bin/env python3
"""Compatibility launcher for Lazarus desktop application (v8.1.0).

All logic lives in the modular `lazarus/` package.
"""

import os
import sys

# Ensure repository root is on sys.path when invoked as `python3 desktop/vernifile_v5.py`
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lazarus.main import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
