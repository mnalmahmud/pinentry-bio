#!/usr/bin/env python3
"""Runs the Linux tests: every file at once, each in private mounts, so your system is not changed.

Usage: tests/linux/run.py [test_saving | test_saving.Saving.test_two_saves_at_once_leave_one ...]
Needs dbus-daemon, polkitd, gnupg, swtpm, swtpm_setup, and Python with dbus and gi. Without root it
uses a user namespace, which needs entries in /etc/subuid.
"""
import os
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
names = sys.argv[1:] or sorted(path.stem for path in here.glob("test_*.py"))
unshare = ["unshare", "--mount", *([] if os.getuid() == 0 else ["--user", "--map-root-user", "--map-auto"])]
# --locals shows the values of a failed test's variables.
unittest = [sys.executable, "-W", "ignore", "-m", "unittest", "--verbose", "--locals"]
env = {**os.environ, "PYTHONPATH": str(here.parent), "PYTHONDONTWRITEBYTECODE": "1", "PBIO_PRIVATE": "1"}
suites = [subprocess.Popen([*unshare, *unittest, name], cwd=here, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True) for name in names]
failed = []
for name, suite in zip(names, suites):
    print(suite.communicate()[0], flush=True)
    if suite.returncode:
        failed.append(name)
sys.exit("failed: " + ", ".join(failed) if failed else 0)
