#!/usr/bin/env python3
"""Runs all tests of this folder at once.

Usage: tests/isolated/run.py [path to pinentry-bio]
Needs Linux, dbus-daemon, polkitd, gnupg, swtpm, swtpm_setup, and Python with dbus and gi. Does not
change the system: see isolation.py.
"""
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
helpers = ("run.py", "isolation.py", "desktop.py")
suites = [subprocess.Popen([sys.executable, path, *sys.argv[1:]], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
          for path in sorted(here.glob("*.py")) if path.name not in helpers]
failed = []
for suite in suites:
    output = suite.communicate()[0]
    print(output, end="", flush=True)
    if suite.returncode:
        failed.append(Path(suite.args[1]).name)
sys.exit("failed: " + ", ".join(failed) if failed else 0)
