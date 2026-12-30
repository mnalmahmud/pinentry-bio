#!/usr/bin/env python3
"""Runs the Linux tests: every file at once, each in private mounts, so your system is not changed.

Usage: tests/linux/run.py [test_saving | test_saving.Saving.test_two_saves_at_once_leave_one ...]
Needs dbus-daemon, polkitd, gnupg, swtpm, swtpm_setup, and Python with dbus and gi. Without root it
uses a user namespace, which needs entries in /etc/subuid.
"""
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LIMIT = 300  # all together usually take one minute
here = Path(__file__).resolve().parent
if any(here.is_relative_to(hidden) for hidden in ("/tmp", "/usr/local", "/var/lib")):
    sys.exit("the tests hide this folder, so move the repository to another one")
names = sys.argv[1:] or sorted(path.stem for path in here.glob("test_*.py"))
unshare = ["unshare", "--mount", *([] if os.getuid() == 0 else ["--user", "--map-root-user", "--map-auto"])]
# --locals shows the values of a failed test's variables.
unittest = [sys.executable, "-W", "ignore", "-m", "unittest", "--verbose", "--locals"]
env = {**os.environ, "PYTHONPATH": str(here.parent), "PYTHONDONTWRITEBYTECODE": "1", "PBIO_PRIVATE": "1"}
# Into files, because what a test leaves running would keep a pipe open.
logs = [tempfile.TemporaryFile("w+", errors="replace") for _ in names]
suites = [subprocess.Popen([*unshare, *unittest, name], cwd=here, env=env, stdout=log, stderr=log,
                           start_new_session=True) for name, log in zip(names, logs)]
end = time.monotonic() + LIMIT
failed = []
try:
    for name, suite, log in zip(names, suites, logs):
        try:
            suite.wait(max(0, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            os.killpg(suite.pid, signal.SIGKILL)
            suite.wait()
            log.seek(0, os.SEEK_END)
            log.write(f"\n{name}: stopped after {LIMIT} seconds, in the last test above\n")
        log.seek(0)
        text = log.read()
        if suite.returncode:
            failed.append(name)
        else:  # only the summary and what was skipped, so that a failure is easy to find
            lines = text.splitlines()
            text = "\n".join([name, *(line for line in lines if " skipped " in line), *lines[-3:]])
        print(text, flush=True)
finally:
    for suite in suites:
        if suite.poll() is None:
            try:
                os.killpg(suite.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            suite.wait()
sys.exit("failed: " + ", ".join(failed) if failed else 0)
