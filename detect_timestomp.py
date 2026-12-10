#!/usr/bin/env python3
"""Entry point: python3 detect_timestomp.py analyze --image evidence/EVIDENCE_USB.img ..."""

import sys

from tsdetect.cli import main

if __name__ == "__main__":
    sys.exit(main())
