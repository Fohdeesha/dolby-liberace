#!/usr/bin/env python3
"""Run from source: python dolby-liberator.py [--help]"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from liberator.__main__ import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
