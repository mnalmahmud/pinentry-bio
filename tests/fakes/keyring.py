"""A desktop keyring that can misbehave.

Usage: keyring.py FOLDER
FOLDER/mode says how, FOLDER/items has what is saved, and FOLDER/log what was asked.
"""
import json, os, sys, dbus, dbus.lowlevel, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
name = dbus.service.BusName("org.freedesktop.secrets", bus)
S, ROOT, NONE = "org.freedesktop.Secret.", "/org/freedesktop/secrets", dbus.ObjectPath("/")
file = lambda name: os.path.join(sys.argv[1], name)
mode = lambda: open(file("mode")).read()
load = lambda: json.load(open(file("items")))
store = lambda items: json.dump(items, open(file("items"), "w"))


def note(*words):
    with open(file("log"), "a") as f: print(*words, file=f)


def method(interface, given="", returned="", **options):
    return dbus.service.method(S + interface, in_signature=given, out_signature=returned, **options)


def paths(items):  # they change when the keyring is unlocked
    return [dbus.ObjectPath(f"{ROOT}/item/{mode().replace('-', '_')}/{key}") for key in items]


def fail(why): raise dbus.DBusException(why, name="org.freedesktop.Secret.Error.IsLocked")


class Keyring(dbus.service.FallbackObject):
    @method("Service", "sv", "vo", async_callbacks=("done", "failed"))
    def OpenSession(self, algorithm, value, done, failed):
        if mode() != "hang": done(dbus.String("", variant_level=1), ROOT + "/session/1")
    @method("Service", "a{ss}", "aoao")
    def SearchItems(self, wanted):
        found = paths(k for k, v in load().items() if wanted.items() <= v["attributes"].items())
        if mode() == "hidden": found = []
        return (found, []) if mode() == "open" else ([], found)
    @method("Service", "s", "o")
    def ReadAlias(self, alias):
        return NONE if mode() == "no-default" else dbus.ObjectPath(ROOT + "/collection/login")
    @method("Service", "ao", "aoo")
    def Unlock(self, objects):
        note("Unlock")
        if mode() in ("locked", "hidden", "dismissed", "fake-success", "silent"):
            return [], dbus.ObjectPath(ROOT + "/prompt/1")
        return objects, NONE
    @method("Prompt", "s", sender_keyword="sender", path_keyword="path", async_callbacks=("done", "failed"))
    def Prompt(self, window, sender, path, done, failed):
        note("Prompt")
        if mode() == "silent": return
        done()
        dismissed = mode() == "dismissed"
        if mode() in ("locked", "hidden"): open(file("mode"), "w").write("open")
        signal = dbus.lowlevel.SignalMessage(path, S + "Prompt", "Completed")
        signal.append(dismissed, dbus.Array([], signature="o", variant_level=1), signature="bv")
        signal.set_destination(sender)
        bus.send_message(signal)
    @method("Item", "o", "(oayays)", path_keyword="path")
    def GetSecret(self, session, path):
        if path not in paths(load()): fail("no such item")
        if mode() not in ("open", "fake-success"): fail("locked")
        value = b"" if mode() == "fake-success" else bytes.fromhex(load()[path.split("/")[-1]]["value"])
        return session, dbus.ByteArray(), dbus.ByteArray(value), "application/octet-stream"
    @dbus.service.method("org.freedesktop.DBus.Properties", "s", "a{sv}")
    def GetAll(self, interface): return dict(Locked=mode() != "open")
    @method("Collection", "a{sv}(oayays)b", "oo", byte_arrays=True)
    def CreateItem(self, properties, secret, replace):
        note("CreateItem", bytes(secret[2]), dict(properties))
        if mode() != "open" and mode() != "forgets": fail("refused")
        items = load()
        key = str(max(map(int, items), default=0) + 1)
        if mode() == "open":
            attributes = dict(properties[S + "Item.Attributes"])
            store({**items, key: {"attributes": attributes, "value": bytes(secret[2]).hex()}})
        return paths([key])[0], NONE
    @method("Item", "", "o", path_keyword="path")
    def Delete(self, path):
        if mode() == "asks-to-delete": return dbus.ObjectPath(ROOT + "/prompt/1")
        items = load()
        del items[path.split("/")[-1]]
        store(items)
        return NONE


TYPES = dict(OpenSession="sv", SearchItems="a{ss}", ReadAlias="s", Unlock="ao", Prompt="s", GetSecret="o",
             CreateItem="a{sv}(oayays)b", Delete="", Dismiss="")


def check_types(bus, message):  # real keyrings refuse other types, dbus-python does not
    if (message.get_interface() or "").startswith(S) and message.get_signature() != TYPES[message.get_member()]:
        print("wrong types:", message.get_member(), message.get_signature(), file=sys.stderr)
        os._exit(1)
    return dbus.lowlevel.HANDLER_RESULT_NOT_YET_HANDLED


bus.add_message_filter(check_types)
Keyring(bus, ROOT)
print("ready", flush=True)
GLib.MainLoop().run()
