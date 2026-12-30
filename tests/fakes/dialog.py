"""The program that shows Polkit's dialog. It writes down what it should show, and cancels.

Usage: dialog.py PROCESS, the number of the process to answer for
"""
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
