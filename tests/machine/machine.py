"""Shared by confined.py and bsd.py, which use pinentry-bio as a real user of a throwaway
machine would, with the real Polkit and D-Bus. They change the system they run on."""
import os, pwd, subprocess, time
from pathlib import Path

tests = Path(__file__).resolve().parents[1]
repo = tests.parent
linux = os.uname().sysname == "Linux"
program = "/usr/local/bin/pinentry-bio"
state = Path("/var/lib/pinentry-bio" if linux else "/var/db/pinentry-bio")
uid, home, fake = 4001, Path("/home/alice"), Path("/tmp/fake")
settings = 'pinentry = "/usr/local/bin/pinentry-fake"\nlog_level = "info"\n'
env = {"HOME": str(home), "USER": "alice", "DISPLAY": ":7",
       "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"}
as_alice = {"user": uid, "extra_groups": [], "cwd": "/", "env": env}


def run(*command, ok=True, **options):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300, **options)
    assert not ok or result.returncode == 0, (command, result.returncode, result.stdout)
    return result.stdout


def prepare_alice():
    as_alice["group"] = pwd.getpwuid(uid).pw_gid
    for folder in (home / ".config/pinentry-bio", home / ".gnupg", fake):
        folder.mkdir(parents=True)
    (home / ".config/pinentry-bio/config.toml").write_text(settings)
    (home / "elsewhere.toml").write_text(settings)
    (home / ".gnupg").chmod(0o700)
    (home / ".gnupg/gpg-agent.conf").write_text(f"pinentry-program {program}\nmax-cache-ttl 0\ndefault-cache-ttl 0\n")
    # systemd can start gpg-agent, without our environment
    script = (tests / "fake_pinentry.py").read_text().replace('os.environ["FAKE_DIR"]', f'"{fake}"')
    Path("/usr/local/bin").mkdir(parents=True, exist_ok=True)
    Path("/usr/local/bin/pinentry-fake").write_text(script)
    os.chmod("/usr/local/bin/pinentry-fake", 0o755)
    run("chown", "-R", "alice", home, fake)


def fake_pinentry(pins="", confirms=""):
    for name, text in (("pins", pins), ("confirms", confirms), ("log", "")):
        (fake / name).write_text(text)
        os.chown(fake / name, uid, -1)


def ask(key, *arguments, **options):
    """One GETPIN, and what normal pinentry saw of it."""
    process = subprocess.Popen([program, *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, **{**as_alice, **options})
    output, errors = process.communicate(f"OPTION allow-external-password-cache\nSETKEYINFO {key}\nSETDESC x\nGETPIN\nBYE\n", timeout=60)
    assert process.returncode == 0, (process.returncode, output, errors)
    return output, (fake / "log").read_text(), errors


def returns(key):
    fake_pinentry(pins="typed", confirms="cancel")
    output, log, errors = ask(key)
    assert "S PASSWORD_FROM_CACHE\nD right\n" in output and "GETPIN" not in log, (output, log, errors)


def saves_and_returns(key):
    fake_pinentry(pins="right", confirms="ok")
    output, log, errors = ask(key)
    assert "D right\n" in output and "CONFIRM" in log, (output, log, errors)
    returns(key)


def with_gnome_keyring(action):
    keyring = subprocess.Popen(["gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets"],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **as_alice)
    keyring.stdin.write(b"password")
    keyring.stdin.close()
    time.sleep(2)
    action()
    items = run("python3", "-c", """import dbus
bus, secret = dbus.SessionBus(), "org.freedesktop.secrets"
def get(path, kind, name): return bus.call_blocking(secret, path, "org.freedesktop.DBus.Properties", "Get", "ss", (kind, name))
print(sum(len(get(path, "org.freedesktop.Secret.Collection", "Items"))
          for path in get("/org/freedesktop/secrets", "org.freedesktop.Secret.Service", "Collections")))""", **as_alice)
    assert items == "1\n", "not in GNOME Keyring: " + items
    keyring.terminate()
    keyring.wait()


def signs_with_gnupg():
    run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "right", "--quick-gen-key", "alice", "ed25519", "sign", **as_alice)
    for pins, confirms in (("right", "ok"), ("", "")):
        fake_pinentry(pins, confirms)
        run("gpg", "--batch", "--yes", "-o", "/dev/null", "--clear-sign", home / "elsewhere.toml", **as_alice)
        assert ("GETPIN" in (fake / "log").read_text()) == bool(pins)
    run("gpgconf", "--kill", "all", **as_alice)


# GLib without Python's gi, which would be one more package to install.
LOOP = """import ctypes, dbus, dbus.service, dbus.mainloop.glib, glob
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
glib = ctypes.CDLL([*glob.glob("/usr/local/lib/libglib-2.0.so.*"), "libglib-2.0.so.0"][0])
glib.g_main_loop_new.restype = ctypes.c_void_p
def loop(): glib.g_main_loop_run(ctypes.c_void_p(glib.g_main_loop_new(None, 0)))
kept = []
def soon(action):
    kept.append(ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)(lambda _: action() or 0))
    glib.g_timeout_add(50, kept[-1], None)
"""

# A fingerprint reader, asked directly when no program shows Polkit's dialog.
READER = LOOP + """F = "net.reactivated.Fprint"
bus = dbus.SystemBus()
name = dbus.service.BusName(F, bus)
class Manager(dbus.service.Object):
    @dbus.service.method(F + ".Manager", "", "o")
    def GetDefaultDevice(self): return dbus.ObjectPath("/net/reactivated/Fprint/Device/0")
class Reader(dbus.service.Object):
    @dbus.service.method(F + ".Device", "s", "as")
    def ListEnrolledFingers(self, user): return ["right-thumb"]
    @dbus.service.method(F + ".Device", "s")
    def Claim(self, user): pass
    @dbus.service.method(F + ".Device")
    def Release(self): pass
    @dbus.service.method(F + ".Device", "s")
    def VerifyStart(self, finger): soon(lambda: self.VerifyStatus("verify-match", True))
    @dbus.service.method(F + ".Device")
    def VerifyStop(self): pass
    @dbus.service.signal(F + ".Device", "sb")
    def VerifyStatus(self, result, done): pass
Manager(bus, "/net/reactivated/Fprint/Manager"); reader = Reader(bus, "/net/reactivated/Fprint/Device/0")
print("ready", flush=True)
loop()"""
DESKTOP = LOOP + """N = "org.freedesktop.Notifications"
bus = dbus.SessionBus()
name = dbus.service.BusName(N, bus)
class Desktop(dbus.service.Object):
    @dbus.service.method(N, "susssasa{sv}i", "u")
    def Notify(self, app, replaces, icon, title, text, actions, hints, expires): return 7
    @dbus.service.method(N, "u")
    def CloseNotification(self, id): print("closed", id, flush=True)
desktop = Desktop(bus, "/org/freedesktop/Notifications")
print("ready", flush=True)
loop()"""


def returns_after_a_finger(key):
    reader = subprocess.Popen(["python3", "-c", READER], stdout=subprocess.PIPE, text=True)
    desktop = subprocess.Popen(["python3", "-c", DESKTOP], stdout=subprocess.PIPE, text=True, **as_alice)
    assert reader.stdout.readline() == desktop.stdout.readline() == "ready\n"
    returns(key)
    assert desktop.stdout.readline() == "closed 7\n"
    for process in (reader, desktop):
        process.kill()
        process.wait()


def approve_all(rule):
    """Real approvals need a person, so a Polkit rule stands in for them."""
    rule.write_text("""polkit.addRule(function(action, subject) {
    if (action.id == "io.github.mnalmahmud.pinentry-bio.unlock" && subject.user == "alice") return polkit.Result.YES;
});""")


def forget(*keys):
    ours, theirs = os.openpty()
    os.write(ours, b"yes\n")
    output = run(program, "--forget", *keys, stdin=theirs, **as_alice)
    os.close(ours)
    os.close(theirs)
    return output
