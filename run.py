#!/usr/bin/env python3
"""Entry point for the Python TMH launcher."""

from pathlib import Path

from tmh.launcher import main

if __name__ == "__main__":
    raise SystemExit(main(script_dir=Path(__file__).resolve().parent))
