#!/usr/bin/env python3
"""Tests the desktop keyring: a fake one that misbehaves, then KDE's real one if installed.

Usage: tests/isolated/keyring.py [path to pinentry-bio]
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from pathlib import Path

from desktop import (Agent, GnuPG, asked_nothing, control, files, forget, saved, start_bus,
                     start_polkit, typed, wait_until)
from isolation import alice, program, run

mode = Path("/usr/local/share/keyring-mode")
items = Path("/usr/local/share/keyring-items")
log = Path("/usr/local/share/keyring-log")
ADDRESS = "unix:path=/run/dbus/session"

FAKE_KEYRING = f'''
import json, os, sys, dbus, dbus.lowlevel, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
name = dbus.service.BusName("org.freedesktop.secrets", bus)
S, ROOT, NONE = "org.freedesktop.Secret.", "/org/freedesktop/secrets", dbus.ObjectPath("/")
mode = lambda: open("{mode}").read()
load = lambda: json.load(open("{items}"))
store = lambda items: json.dump(items, open("{items}", "w"))
def note(*words):
    with open("{log}", "a") as f: print(*words, file=f)
def method(interface, given="", returned="", **options):
    return dbus.service.method(S + interface, in_signature=given, out_signature=returned, **options)
def paths(items):  # they change when the keyring is unlocked
    return [dbus.ObjectPath(f"{{ROOT}}/item/{{mode().replace('-', '_')}}/{{key}}") for key in items]
def fail(why): raise dbus.DBusException(why, name="org.freedesktop.Secret.Error.IsLocked")
class Keyring(dbus.service.FallbackObject):
    @method("Service", "sv", "vo", async_callbacks=("done", "failed"))
    def OpenSession(self, algorithm, value, done, failed):
        if mode() != "hang": done(dbus.String("", variant_level=1), ROOT + "/session/1")
    @method("Service", "a{{ss}}", "aoao")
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
        if mode() in ("locked", "hidden"): open("{mode}", "w").write("open")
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
    @dbus.service.method("org.freedesktop.DBus.Properties", "s", "a{{sv}}")
    def GetAll(self, interface): return dict(Locked=mode() != "open")
    @method("Collection", "a{{sv}}(oayays)b", "oo", byte_arrays=True)
    def CreateItem(self, properties, secret, replace):
        note("CreateItem", bytes(secret[2]), dict(properties))
        if mode() != "open" and mode() != "forgets": fail("refused")
        items = load()
        key = str(max(map(int, items), default=0) + 1)
        if mode() == "open":
            attributes = dict(properties[S + "Item.Attributes"])
            store({{**items, key: {{"attributes": attributes, "value": bytes(secret[2]).hex()}}}})
        return paths([key])[0], NONE
    @method("Item", "", "o", path_keyword="path")
    def Delete(self, path):
        if mode() == "asks-to-delete": return dbus.ObjectPath(ROOT + "/prompt/1")
        items = load()
        del items[path.split("/")[-1]]
        store(items)
        return NONE
TYPES = dict(OpenSession="sv", SearchItems="a{{ss}}", ReadAlias="s", Unlock="ao", Prompt="s", GetSecret="o",
             CreateItem="a{{sv}}(oayays)b", Delete="", Dismiss="")
def check_types(bus, message):  # real keyrings refuse other types, dbus-python does not
    if (message.get_interface() or "").startswith(S) and message.get_signature() != TYPES[message.get_member()]:
        print("wrong types:", message.get_member(), message.get_signature(), file=sys.stderr)
        os._exit(1)
    return dbus.lowlevel.HANDLER_RESULT_NOT_YET_HANDLED
bus.add_message_filter(check_types)
Keyring(bus, ROOT)
print("ready", flush=True)
GLib.MainLoop().run()
'''


def start_keyring():
    process = subprocess.Popen([sys.executable, "-c", FAKE_KEYRING], stdout=subprocess.PIPE, text=True,
                               env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": ADDRESS})
    assert process.stdout.readline() == "ready\n"
    return process


def stored():
    return json.loads(items.read_text())


def noted():
    text = log.read_text() if log.exists() else ""
    log.write_text("")
    return text


def agent(**options):
    return Agent(**{"DBUS_SESSION_BUS_ADDRESS": ADDRESS, **options})


def returns(pin):
    session = agent()
    assert session.getpin() == saved(pin)
    log = session.bye()
    assert "GETPIN" not in log and "CONFIRM" not in log


def falls_back(**options):
    """Normal pinentry opens, the entry stays and nothing is asked."""
    before = [file.read_bytes() for file in files()]
    session = agent(pins=["typed"], **options)
    assert session.getpin() == typed("typed")
    asked_nothing(session)
    assert before and [file.read_bytes() for file in files()] == before


def replace(pin):
    session = agent(pins=[pin], confirms="ok")
    assert session.getpin() == typed(pin)
    assert "CONFIRM" in session.bye()


def clear(**options):
    session = agent(key=None, **options)
    session.ask("CLEARPASSPHRASE n/KEY")
    session.bye()
    assert not files()


def check():
    return run(program, "--check", uid=alice, FAKE_DIR="/tmp", DBUS_SESSION_BUS_ADDRESS=ADDRESS).stdout


class RealKde:
    """KDE's keyring with a throwaway wallet, unlocked the way a login does it."""

    def __init__(self):
        self.home = tempfile.mkdtemp(prefix="pbio-")
        os.chown(self.home, alice, alice)
        self.start()

    def start(self):
        read, write = os.pipe()
        os.write(write, bytes(range(56)))
        path = tempfile.mktemp(prefix="pbio-")
        with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
            server.bind(path)
            server.listen()
            self.process = subprocess.Popen(
                ["ksecretd", "--pam-login", str(read), str(server.fileno())],
                pass_fds=(read, server.fileno()), user=alice, group=alice, extra_groups=[], cwd="/",
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={"PATH": os.environ["PATH"], "HOME": self.home, "XDG_RUNTIME_DIR": self.home,
                     "QT_QPA_PLATFORM": "offscreen", "PAM_KWALLET5_LOGIN": "1",
                     "DBUS_SESSION_BUS_ADDRESS": ADDRESS})
            client.connect(path)
            client.sendall(b"PBIO=1\n")
        os.close(read)
        os.close(write)
        wait_until(lambda: "keyring: running" in check())

    def stop(self):
        self.process.terminate()
        self.process.wait(10)
        wait_until(lambda: "keyring: not running" in check())


control.write_text("yes")
items.write_text("{}")
mode.write_text("open")
processes = [start_bus("/run/dbus/system_bus_socket"), start_bus("/run/dbus/session"), start_polkit()]
try:
    # No keyring is running: the folder is used, and still works once one is.
    assert "keyring: not running" in check()
    replace("folder")
    [entry] = files()
    assert entry.read_bytes()[5] == 3
    keyring = start_keyring()
    processes.append(keyring)
    assert "keyring: running" in check()
    returns("folder")
    assert not noted()

    # A keyring that never answers may not keep GnuPG waiting for good. It is given a minute,
    # so look at the result further down.
    mode.write_text("silent")
    silent, asked = agent(key="n/SILENT", pins=["typed"], confirms="ok"), time.monotonic()
    silent.getpin()
    silent.process.stdin.write("BYE\n")
    silent.process.stdin.close()
    wait_until(lambda: "Prompt" in log.read_text())
    mode.write_text("open")
    noted()

    # Clearing, then saving in the keyring. It learns neither the passphrase nor the key's name.
    clear()
    replace(" se%25cret ")
    [entry] = files()
    [item] = stored().values()
    assert entry.read_bytes()[5] == 2 and item["value"] not in entry.read_bytes().hex()
    received = noted()
    assert "CreateItem" in received and "se%cret" not in received and "n/KEY" not in received
    assert "se%cret" not in bytes.fromhex(item["value"]).decode("latin1")
    returns(" se%25cret ")
    good = entry.read_bytes(), items.read_text()

    # Nothing is asked of the keyring before approval.
    noted()
    control.write_text("no")
    falls_back()
    assert not noted()
    control.write_text("yes")

    # Locked, also when it hides its items until then.
    for state in ("locked", "hidden"):
        mode.write_text(state)
        returns(" se%25cret ")
        assert noted().count("Prompt") == 1 and mode.read_text() == "open"

    # Not unlocked, broken, or gone: the entry may still be fine, so nothing is offered.
    for state in ("dismissed", "fake-success", "hang"):
        mode.write_text(state)
        falls_back()
    mode.write_text("open")
    for address in ("", "unix:path=/nowhere", "unixexec:path=/usr/bin/touch,argv1=/tmp/ran"):
        falls_back(DBUS_SESSION_BUS_ADDRESS=address)
    assert not Path("/tmp/ran").exists()

    # Its other half is missing, changed or an older one: offered again, and only one is left.
    def alter(value):
        [(key, item)] = stored().items()
        items.write_text(json.dumps({key: {**item, "value": value(item["value"])}}))

    [old] = stored().values()
    for damage in (lambda: alter(lambda value: f"{int(value[:2], 16) ^ 1:02x}" + value[2:]), lambda: alter(lambda _: old["value"]),
                   lambda: alter(lambda _: ""), lambda: items.write_text("{}")):
        damage()
        replace("fresh")
        assert len(stored()) == 1 and len(files()) == 1
        returns("fresh")

    # Clearing never shows a prompt, and the entry goes even if the keyring cannot help.
    for state in ("open", "locked"):
        mode.write_text(state)
        noted()
        clear()
        assert not stored() and not noted()
        mode.write_text("open")
        replace("again")
    clear(DBUS_SESSION_BUS_ADDRESS="")
    assert len(stored()) == 1
    items.write_text("{}")

    # --forget also deletes the keyring's copies: for one key, or all, even leftover ones.
    grip = "A1" * 20
    bus = {"DBUS_SESSION_BUS_ADDRESS": ADDRESS}
    for key in (f"n/{grip}", "n/KEY"):
        session = agent(key=key, pins=["typed"], confirms="ok")
        session.getpin()
        session.bye()
    before = len(stored())
    result = forget(grip, **bus)
    assert result.returncode == 0 and "kept" not in result.stdout, result.stdout
    assert len(files()) == 1 and len(stored()) == before - 1
    noted()
    assert forget(**bus).returncode == 0 and not files() and not stored() and "Prompt" not in noted()
    replace("typed")
    mode.write_text("asks-to-delete")
    result = forget(**bus)
    assert result.returncode == 0 and "kept its encrypted copies" in result.stdout, result.stdout
    assert not files() and len(stored()) == 1 and "Prompt" not in noted()
    mode.write_text("open")
    items.write_text("{}")

    # Saving fails: the passphrase was still used, and nothing goes to the folder instead.
    for state in ("dismissed", "fake-success", "refuses", "forgets", "no-default", "hang"):
        mode.write_text(state)
        replace("typed")
        assert not files() and not stored(), state
    mode.write_text("open")
    session = agent(pins=["typed"], confirms="ok", DBUS_SESSION_BUS_ADDRESS="tcp:host=localhost,port=1")
    session.getpin()
    session.bye()
    assert not files()
    mode.write_text("locked")
    replace("unlocked")
    returns("unlocked")
    clear()

    # The real gpg-agent hands the session bus on to us.
    gnupg = GnuPG(DBUS_SESSION_BUS_ADDRESS=ADDRESS)
    try:
        assert gnupg.sign("wrong\nright", "ok") == (True, 2, 1) and len(stored()) == 1
        assert gnupg.sign() == (True, 0, 0)
    finally:
        gnupg.stop()
    for file in files():
        file.unlink()
    assert silent.process.wait(asked + 75 - time.monotonic()) == 0 and time.monotonic() - asked > 55
    assert "CONFIRM" in silent.log() and not files()
    keyring.kill()
    keyring.wait()
    print("fake keyring: passed")

    if shutil.which("ksecretd"):
        kde = RealKde()
        processes.append(kde.process)
        replace(" se%25cret ")
        [entry] = files()
        assert entry.read_bytes()[5] == 2
        returns(" se%25cret ")
        wallet = Path(kde.home, ".local/share/kwalletd/kdewallet.kwl")
        wait_until(lambda: wallet.stat().st_size > 100)  # it writes after five seconds
        kde.stop()
        falls_back()
        kde.start()  # from its file
        processes.append(kde.process)
        returns(" se%25cret ")
        clear()
        replace("second")
        returns("second")
        assert "kept" not in forget(DBUS_SESSION_BUS_ADDRESS=ADDRESS).stdout and not files()
        assert "pinentry-bio" not in Path(kde.home, ".local/share/kwalletd/kdewallet_attributes.json").read_text()
        replace("lost")
        kde.stop()  # before it writes
        kde.start()
        processes.append(kde.process)
        replace("saved again")
        returns("saved again")
        clear()
        kde.stop()
        print("KDE's keyring: passed")
    else:
        print("KDE's keyring: not installed, skipped")
finally:
    for process in processes:
        process.kill()
