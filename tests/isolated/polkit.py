#!/usr/bin/env python3
"""Tests with the real Polkit that its dialog names the program and the key.

Usage: tests/isolated/polkit.py [path to pinentry-bio]
The dialog program is ours. It writes down what it should show, and cancels.
"""
import os
import subprocess
import sys
from pathlib import Path

from desktop import Agent, asked_nothing, control, save, start_bus, typed, wait_until
from isolation import alice, bob, policies

DIALOG = '''
import sys, dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus, pid = dbus.SystemBus(), int(sys.argv[1])
class Dialog(dbus.service.Object):
    @dbus.service.method("org.freedesktop.PolicyKit1.AuthenticationAgent", in_signature="sssa{ss}sa(sa{sv})")
    def BeginAuthentication(self, action, message, icon, details, cookie, people):
        print(repr(str(message)), flush=True)
        raise dbus.DBusException("no", name="org.freedesktop.PolicyKit1.Error.Cancelled")
    @dbus.service.method("org.freedesktop.PolicyKit1.AuthenticationAgent", in_signature="s")
    def CancelAuthentication(self, cookie): pass
Dialog(bus, "/dialog")
start = int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[19])
process = ("unix-process", {"pid": dbus.UInt32(pid), "start-time": dbus.UInt64(start)})
bus.call_blocking("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
                  "org.freedesktop.PolicyKit1.Authority", "RegisterAuthenticationAgent", "(sa{sv})ss", (process, "C", "/dialog"))
print("ready", flush=True)
GLib.MainLoop().run()
'''


def shown(uid=alice):
    """What the dialog says when a saved passphrase is needed."""
    agent = Agent(uid, pins=["typed"], options=("allow-external-password-cache", f"owner={os.getpid()}/{uid} host"))
    agent.ask("SETDESC Unlock:%0A%22$(user) <a@b.c>%22%0A255-bit key, ID 12AB,%0Acreated today")
    dialog = subprocess.Popen([sys.executable, "-c", DIALOG, str(agent.process.pid)], user=uid, group=uid,
                              extra_groups=[], stdout=subprocess.PIPE, text=True)
    assert dialog.stdout.readline() == "ready\n"
    assert agent.getpin() == typed("typed")
    asked_nothing(agent)
    text = dialog.stdout.readline()
    dialog.kill()
    dialog.wait()
    return eval(text)


def start():
    process = subprocess.Popen([daemon, "--no-debug"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ping = ["dbus-send", "--system", "--print-reply", "--dest=org.freedesktop.PolicyKit1", "/", "org.freedesktop.DBus.Peer.Ping"]
    wait_until(lambda: subprocess.run(ping, capture_output=True).returncode == 0)
    return process


daemon = Path("/usr/lib/polkit-1/polkitd")
if not daemon.exists():
    print("real Polkit: skipped, not installed")
    sys.exit()
policy = policies / "io.github.mnalmahmud.pinentry-bio.policy"
owners = f"unix-user:{alice} unix-user:{bob}<"
assert owners in policy.read_text() and "unix-user:65534" not in policy.read_text(), policy.read_text()
bus = start_bus("/run/dbus/system_bus_socket")
polkit = start()
try:
    save("right")
    me = Path("/proc/self/comm").read_text().strip()
    assert shown() == f"{me} wants to use your key $(user) (a@b.c)"
    # Someone who came after the installation gets the policy's own text.
    policy.write_text(policy.read_text().replace(f" unix-user:{alice}", ""))
    polkit.kill()
    polkit.wait()
    polkit = start()
    assert shown() == "GnuPG wants to use your saved passphrase"
finally:
    polkit.kill()
    bus.kill()
print("real Polkit: passed")
