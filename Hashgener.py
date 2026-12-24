#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Hashgener launcher — runs the package orchestrator.
# The real code lives in the `hashgener/` package (python -m hashgener).
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hashgener.orchestrator import main  # noqa: E402

if __name__ == "__main__":
    main()
