"""A Polkit that gives scripted answers.

Usage: polkit.py FOLDER
FOLDER/answer is what to say next. Each call is noted in FOLDER/calls, and what its dialog said in
FOLDER/request.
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
        if not flags & 1 and answer == "yes": answer = "challenge"  # it may not ask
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


Authority(bus, "/org/freedesktop/PolicyKit1/Authority")
print("ready", flush=True)
GLib.MainLoop().run()
