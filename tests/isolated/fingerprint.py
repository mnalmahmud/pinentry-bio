#!/usr/bin/env python3
"""Tests asking the fingerprint reader directly, with a fake fprintd and a fake desktop.

Usage: tests/isolated/fingerprint.py [path to pinentry-bio]
"""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from desktop import (Agent, asked_nothing, check, control, drain, files, polkit_calls, returns, save, saved,
                     start_bus, start_polkit, typed, wait_until)
from isolation import repo

folder = Path("/usr/local/share/reader")
script, log = folder / "script", folder / "log"
os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/run/dbus/session"


def noted():
    return drain(log).splitlines()


def falls_back(steps, **options):
    script.write_text(steps)
    session = Agent(pins=["typed"], **options)
    assert session.getpin() == typed("typed"), steps
    asked_nothing(session)
    assert files() == [entry]
    return noted()


processes = [start_bus("/run/dbus/system_bus_socket"), start_bus("/run/dbus/session"), start_polkit()]
folder.mkdir()
processes.append(subprocess.Popen([sys.executable, repo / "tests/fake_reader.py", folder, "reader", "desktop"],
                                  stdout=subprocess.PIPE, text=True))
try:
    assert processes[-1].stdout.readline() == "ready\n"
    script.write_text("verify-match")
    save("right")
    [entry] = files()
    noted()

    # Only used if Polkit has no dialog program.
    for answer in ("no", "dismissed", "error"):
        control.write_text(answer)
        assert not falls_back("verify-match"), answer
    control.write_text("yes")
    returns()
    assert not noted()
    control.write_text("challenge")
    polkit_calls()

    touch = "Notify 0 Touch the fingerprint reader to use a saved GnuPG passphrase."
    again = "Notify 7 That did not work. Touch the fingerprint reader again."
    start, stop = "VerifyStart any", "VerifyStop"

    def accepted(steps):
        script.write_text(steps)
        session = Agent()
        assert session.getpin() == saved("right"), steps
        session.bye()
        wait_until(lambda: "Close 7" in log.read_text())
        return sorted(noted(), key="Close 7".__eq__)  # closing may overlap the release

    assert accepted("verify-match") == ["Claim ''", touch, start, stop, "Release", "Close 7"]
    assert len(polkit_calls()) == 1
    # A bad reading is not a try; two wrong fingers are.
    assert accepted("verify-too-fast verify-retry-scan verify-no-match verify-no-match verify-match") == [
        "Claim ''", touch, start, again, again, stop, again, start, stop, again, start, stop, "Release", "Close 7"]

    # Three wrong fingers, also if others claim there was a match.
    for steps in ("", "forged ", "elsewhere "):
        seen = falls_back(steps + "verify-no-match " * 3)
        assert seen.count(start) == seen.count(stop) == 3 and "Release" in seen and "Close 7" in seen, seen

    # The reader cannot be used.
    for steps in ("NoSuchDevice", "NoEnrolledPrints", "PermissionDenied"):
        assert not [line for line in falls_back(steps) if line.startswith(("Notify", "Verify"))]
    for steps in ("verify-disconnected", "verify-unknown-error"):
        seen = falls_back(steps)
        assert seen.index(stop) < seen.index("Release") and "Close 7" in seen, seen

    # Nobody would know what the scan is for.
    for steps, options in (("mute", {}), ("verify-match", {"DBUS_SESSION_BUS_ADDRESS": ""})):
        assert start not in falls_back(steps, **options)

    # The time limit, a disconnect and a signal free the reader and close the notification.
    def freed():
        wait_until(lambda: "freed" in log.read_text() and "Close 7" in log.read_text())
        noted()

    script.write_text("hang")
    session = Agent(pins=["typed"])
    session.ask("SETTIMEOUT 1")
    begun = time.monotonic()
    assert session.getpin() == typed("typed") and 0.9 < time.monotonic() - begun < 4
    freed()
    asked_nothing(session)
    for end in (lambda p: p.stdin.close(), lambda p: p.send_signal(signal.SIGTERM)):
        session = Agent()
        session.process.stdin.write("GETPIN\n")
        session.process.stdin.flush()
        wait_until(lambda: start in log.read_text())
        end(session.process)
        assert session.process.wait(5) != 0
        freed()

    script.write_text("verify-match")
    assert "fingerprint: 2 enrolled" in check()
    script.write_text("NoSuchDevice")
    assert "note     fingerprint: the reader cannot be asked directly (net.reactivated" in check()
    assert not noted()
finally:
    for process in processes:
        process.kill()
print("fingerprint reader: passed")
