"""A Polkit that gives scripted answers, and a login service that knows if the screen is locked.

Usage: polkit.py FOLDER
FOLDER/answer is what to say next. Each call is noted in FOLDER/calls, and what its dialog said in
FOLDER/request. The screen is locked while FOLDER/locked exists.
"""
import os, sys
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SystemBus()
name = dbus.service.BusName("org.freedesktop.PolicyKit1", bus)
folder = sys.argv[1]


def note(text):
    with open(os.path.join(folder, "calls"), "a") as f: f.write(text + "\n")


class Authority(dbus.service.Object):
    @dbus.service.method("org.freedesktop.PolicyKit1.Authority", in_signature="(sa{sv})sa{ss}us",
                         out_signature="(bba{ss})", sender_keyword="sender", async_callbacks=("done", "fail"))
    def CheckAuthorization(self, subject, action, details, flags, cancellation, sender, done, fail):
        honest = subject[0] == "system-bus-name" and subject[1]["name"] == sender and set(details) in (set(), {"polkit.message", "request"})
        with open(os.path.join(folder, "request"), "w") as f: f.write(details.get("polkit.message", "").replace("$(request)", details.get("request", "")))
        note(f"{action} {flags} {honest}")
        answer = open(os.path.join(folder, "answer")).read()
        if not flags & 1 and answer in ("yes", "dismissed", "hang"): answer = "challenge"  # it may not ask
        if answer == "hang":
            left = []  # it can be reported twice
            bus.watch_name_owner(sender, lambda owner: owner or left or (left.append(1), note("closed")))
        elif answer == "stranger" and details:
            fail(dbus.DBusException("only owners", name="org.freedesktop.PolicyKit1.Error.NotAuthorized"))
        elif answer == "error":
            fail(dbus.DBusException("unknown action", name="org.freedesktop.PolicyKit1.Error.Failed"))
        else:
            done({"yes": (True, False, {}), "stranger": (bool(flags & 1), not flags & 1, {}), "always": (True, False, {}), "no": (False, False, {}), "challenge": (False, True, {}),
                  "dismissed": (False, False, {"polkit.dismissed": "true"})}[answer])


LOGIN, SESSION = "org.freedesktop.login1", "/org/freedesktop/login1/session/4"


class Login(dbus.service.Object):
    @dbus.service.method(LOGIN + ".Manager", "u", "o")
    def GetUser(self, uid): return dbus.ObjectPath(f"/org/freedesktop/login1/user/{uid}")


class Properties(dbus.service.Object):
    @dbus.service.method("org.freedesktop.DBus.Properties", "ss", "v", path_keyword="path")
    def Get(self, interface, name, path):
        if path == SESSION:
            assert (interface, name) == (LOGIN + ".Session", "LockedHint")
            return os.path.exists(os.path.join(folder, "locked"))
        assert (interface, name) == (LOGIN + ".User", "Display")
        return dbus.Struct(("4", dbus.ObjectPath(SESSION)), signature="so")


login = dbus.service.BusName(LOGIN, bus)
Login(bus, "/org/freedesktop/login1")
for path in (SESSION, "/org/freedesktop/login1/user/4001", "/org/freedesktop/login1/user/4002"): Properties(bus, path)
Authority(bus, "/org/freedesktop/PolicyKit1/Authority")
print("ready", flush=True)
GLib.MainLoop().run()
