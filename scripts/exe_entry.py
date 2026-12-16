"""Console entry point used by the PyInstaller Windows build."""

from __future__ import annotations

import sys

from paygate_lab.cli import main

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass

if __name__ == "__main__":
    main()
