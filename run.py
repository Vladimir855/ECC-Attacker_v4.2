#!/usr/bin/env python3
"""
run.py – Command-line entry point for ECC-Attacker v4.2.

Usage:
    python run.py [OPTIONS]

This is identical to:
    python -m ecc_attacker_v4 [OPTIONS]

Entry points
------------
  run.py       – this file; plain CLI, non-interactive.
  menu.py      – interactive TUI (guided menus, Russian interface).
  __main__.py  – enables `python -m ecc_attacker_v4 [OPTIONS]`.
  main.py      – implementation; all entry points delegate here.

The single source of truth for all logic is ecc_attacker_v4/main.py.
See ecc_attacker_v4/README.md for full documentation.
"""
import sys
import os

# Ensure the project root is on the path when run directly
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ecc_attacker_v4.main import main

if __name__ == '__main__':
    main()
