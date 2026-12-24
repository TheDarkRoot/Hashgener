#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Hashgen launcher — runs the package generator.
# The real code lives in hashgener/generator.py.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hashgener.generator import main  # noqa: E402

if __name__ == "__main__":
    main()
