"""A scripted fingerprint reader and a desktop that shows notifications.

Usage: reader.py FOLDER [reader] [desktop]
FOLDER/script is a list of results; each VerifyStart plays them up to the next final one.
What happens is noted in FOLDER/log.
"""
import ctypes, glob, os, sys
import dbus, dbus.lowlevel, dbus.mainloop.glib, dbus.service

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
# GLib without Python's gi, which would be one more package to install in every machine.
glib = ctypes.CDLL([*glob.glob("/usr/local/lib/libglib-2.0.so.*"), "libglib-2.0.so.0"][0])
glib.g_main_loop_new.restype = ctypes.c_void_p
folder, *parts = sys.argv[1:]
F, N = "net.reactivated.Fprint", "org.freedesktop.Notifications"
READER = "/net/reactivated/Fprint/Device/0"
method = dbus.service.method


def note(*words):
    with open(os.path.join(folder, "log"), "a") as f: print(*words, file=f)


def script():
    with open(os.path.join(folder, "script")) as f: return f.read().split()


def refuse(why):
    raise dbus.DBusException(why, name=F + ".Error." + why)


class Manager(dbus.service.Object):
    @method(F + ".Manager", "", "o")
    def GetDefaultDevice(self):
        if script() == ["NoSuchDevice"]: refuse("NoSuchDevice")
        return dbus.ObjectPath(READER)


class Reader(dbus.service.Object):
    owner = scanning = None

    def __init__(self, bus):
        super().__init__(bus, READER)
        self.bus, self.stranger = bus, dbus.SystemBus(private=True)
        self.tick = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(lambda _: self.play())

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
        self.bus.watch_name_owner(sender, gone)

    @method(F + ".Device", "s", sender_keyword="sender")
    def VerifyStart(self, finger, sender):
        note("VerifyStart", finger)
        if self.owner != sender or self.scanning: refuse("AlreadyInUse")
        self.scanning = True
        glib.g_timeout_add(20, self.tick, None)

    def play(self):
        """Sends one result, and returns whether to go on."""
        if not self.steps or self.steps[0] == "hang": return False
        if self.steps[0] == "close":  # somebody else's notification, ours by itself, ours by the person
            for closed in ((8, 2), (7, 1), (7, 2)): shown.NotificationClosed(*closed)
            return False
        step, sender, path = self.steps.pop(0), self.bus, READER
        if step == "forged": sender, step = self.stranger, "verify-match"
        if step == "elsewhere": path, step = READER[:-1] + "1", "verify-match"
        done = step in ("verify-match", "verify-no-match", "verify-disconnected", "verify-unknown-error")
        message = dbus.lowlevel.SignalMessage(path, F + ".Device", "VerifyStatus")
        message.append(step, done, signature="sb")
        message.set_destination(self.owner)
        sender.send_message(message)
        return sender is self.stranger or path != READER or not done

    @method(F + ".Device")
    def VerifyStop(self):
        note("VerifyStop")
        self.scanning = None

    @method(F + ".Device")
    def Release(self):
        note("Release")
        self.owner = None


class Desktop(dbus.service.Object):
    @method(N, "susssasa{sv}i", "u")
    def Notify(self, app, replaces, icon, title, text, actions, hints, expires):
        note("Notify", replaces, title + ":", text.replace("\n", " "))
        if script() == ["mute"]: raise dbus.DBusException("no")
        return 7

    @method(N, "u")
    def CloseNotification(self, id): note("Close", id)

    @method(N, "", "ssss")
    def GetServerInformation(self): return "fake", "", "", ""

    @dbus.service.signal(N, "uu")
    def NotificationClosed(self, id, reason): pass


kept = []
if "reader" in parts:
    system = dbus.SystemBus()
    kept += [dbus.service.BusName(F, system), Manager(system, "/net/reactivated/Fprint/Manager"), Reader(system)]
if "desktop" in parts:
    session = dbus.SessionBus()
    shown = Desktop(session, "/org/freedesktop/Notifications")
    kept += [dbus.service.BusName(N, session), shown]
print("ready", flush=True)
glib.g_main_loop_run(ctypes.c_void_p(glib.g_main_loop_new(None, 0)))
