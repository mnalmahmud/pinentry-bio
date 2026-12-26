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

from desktop import (Agent, asked_nothing, control, files, polkit_calls, save, saved, start_bus, start_polkit,
                     typed, wait_until)
from isolation import alice, program, run

script = Path("/usr/local/share/reader-script")
log = Path("/usr/local/share/reader-log")
ADDRESS = "unix:path=/run/dbus/session"

# The script is a list of results; each VerifyStart plays them up to the next final one.
FAKE = f'''
import sys, dbus, dbus.bus, dbus.lowlevel, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus, desktop = dbus.SystemBus(), dbus.SessionBus()
stranger = dbus.bus.BusConnection("unix:path=/run/dbus/system_bus_socket")
F, N = "net.reactivated.Fprint", "org.freedesktop.Notifications"
names = [dbus.service.BusName(F, bus), dbus.service.BusName(N, desktop)]
READER = "/net/reactivated/Fprint/Device/0"
def note(*words):
    with open("{log}", "a") as f: print(*words, file=f)
def script(): return open("{script}").read().split()
def refuse(why): raise dbus.DBusException(why, name=F + ".Error." + why)
def method(interface, given="", returned="", **options):
    return dbus.service.method(interface, in_signature=given, out_signature=returned, **options)
class Manager(dbus.service.Object):
    @method(F + ".Manager", "", "o")
    def GetDefaultDevice(self):
        if script() == ["NoSuchDevice"]: refuse("NoSuchDevice")
        return dbus.ObjectPath(READER)
class Reader(dbus.service.Object):
    owner = scanning = None
    @method(F + ".Device", "s", "as")
    def ListEnrolledFingers(self, user):
        assert user == ""
        if script() == ["NoEnrolledPrints"]: refuse("NoEnrolledPrints")
        return ["right-index-finger", "left-thumb"]
    @method(F + ".Device", "s", sender_keyword="sender")
    def Claim(self, user, sender):
        note("Claim", repr(str(user)))
        if script() == ["PermissionDenied"] or self.owner: refuse("PermissionDenied")
        self.owner, self.steps = sender, script()
        def gone(owner):
            if not owner and self.owner == sender:
                note("freed")
                self.owner = self.scanning = None
        bus.watch_name_owner(sender, gone)
    @method(F + ".Device", "s", sender_keyword="sender")
    def VerifyStart(self, finger, sender):
        note("VerifyStart", finger)
        if self.owner != sender or self.scanning: refuse("AlreadyInUse")
        self.scanning = True
        GLib.timeout_add(20, self.play)
    def play(self):
        if not self.steps or self.steps[0] == "hang": return False
        step = self.steps.pop(0)
        sender = bus
        if step == "forged": sender, step = stranger, "verify-match"
        if step == "elsewhere": path, step = READER[:-1] + "1", "verify-match"
        else: path = READER
        done = step in ("verify-match", "verify-no-match", "verify-disconnected", "verify-unknown-error")
        message = dbus.lowlevel.SignalMessage(path, F + ".Device", "VerifyStatus")
        message.append(step, done, signature="sb")
        message.set_destination(self.owner)
        sender.send_message(message)
        return sender is stranger or path != READER or not done
    @method(F + ".Device", sender_keyword="sender")
    def VerifyStop(self, sender):
        note("VerifyStop")
        self.scanning = None
    @method(F + ".Device", sender_keyword="sender")
    def Release(self, sender):
        note("Release")
        self.owner = None
class Desktop(dbus.service.Object):
    @method(N, "susssasa{{sv}}i", "u")
    def Notify(self, app, replaces, icon, title, text, actions, hints, expires):
        note("Notify", replaces, text)
        if script() == ["mute"]: raise dbus.DBusException("no")
        return 7
    @method(N, "u")
    def CloseNotification(self, id): note("Close", id)
Manager(bus, "/net/reactivated/Fprint/Manager")
Reader(bus, READER)
Desktop(desktop, "/org/freedesktop/Notifications")
print("ready", flush=True)
GLib.MainLoop().run()
'''


def noted():
    text = log.read_text() if log.exists() else ""
    log.write_text("")
    return text.splitlines()


def agent(**options):
    return Agent(**{"DBUS_SESSION_BUS_ADDRESS": ADDRESS, **options})


def falls_back(steps, **options):
    script.write_text(steps)
    session = agent(pins=["typed"], **options)
    assert session.getpin() == typed("typed"), steps
    asked_nothing(session)
    assert files() == [entry]
    return noted()


processes = [start_bus("/run/dbus/system_bus_socket"), start_bus("/run/dbus/session"), start_polkit()]
processes.append(subprocess.Popen([sys.executable, "-c", FAKE], stdout=subprocess.PIPE, text=True,
                                  env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": ADDRESS}))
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
    session = agent()
    assert session.getpin() == saved("right")
    session.bye()
    assert not noted()
    control.write_text("challenge")
    polkit_calls()

    touch = "Notify 0 Touch the fingerprint reader to use a saved GnuPG passphrase."
    again = "Notify 7 That did not work. Touch the fingerprint reader again."
    start, stop = "VerifyStart any", "VerifyStop"

    def accepted(steps):
        script.write_text(steps)
        session = agent()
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
    session = agent(pins=["typed"])
    session.ask("SETTIMEOUT 1")
    begun = time.monotonic()
    assert session.getpin() == typed("typed") and 0.9 < time.monotonic() - begun < 4
    freed()
    asked_nothing(session)
    for end in (lambda p: p.stdin.close(), lambda p: p.send_signal(signal.SIGTERM)):
        session = agent()
        session.process.stdin.write("GETPIN\n")
        session.process.stdin.flush()
        wait_until(lambda: start in log.read_text())
        end(session.process)
        assert session.process.wait(5) != 0
        freed()

    def check():
        return run(program, "--check", uid=alice, FAKE_DIR="/tmp").stdout

    script.write_text("verify-match")
    assert "fingerprint: 2 enrolled" in check()
    script.write_text("NoSuchDevice")
    assert "note     fingerprint: the reader cannot be asked directly (net.reactivated" in check()
    assert not noted()
finally:
    for process in processes:
        process.kill()
print("fingerprint reader: passed")
