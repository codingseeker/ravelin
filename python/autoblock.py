#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from snorpy.cli import main_correlate

if __name__ == "__main__":
    sys.exit(main_correlate())
