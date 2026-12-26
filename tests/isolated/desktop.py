"""A private desktop for tests: the installed program, D-Bus, a fake Polkit and gpg-agent.

Needs dbus-daemon and the Python packages dbus and gi.
"""
import contextlib
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from isolation import Session, alice, binary, fake, program, repo, run, state

control = Path("/usr/local/share/polkit-answer")
calls = Path("/usr/local/share/polkit-calls")
requests = Path("/usr/local/share/polkit-requests")  # what the last dialog said

FAKE_POLKIT = f'''
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SystemBus()
name = dbus.service.BusName("org.freedesktop.PolicyKit1", bus)
def note(text):
    with open("{calls}", "a") as f: f.write(text + "\\n")
class Authority(dbus.service.Object):
    @dbus.service.method("org.freedesktop.PolicyKit1.Authority", in_signature="(sa{{sv}})sa{{ss}}us",
                         out_signature="(bba{{ss}})", sender_keyword="sender", async_callbacks=("done", "fail"))
    def CheckAuthorization(self, subject, action, details, flags, cancellation, sender, done, fail):
        honest = subject[0] == "system-bus-name" and subject[1]["name"] == sender and set(details) in (set(), {{"polkit.message", "request"}})
        with open("{requests}", "w") as f: f.write(details.get("polkit.message", "").replace("$(request)", details.get("request", "")))
        note(f"{{action}} {{flags}} {{honest}}")
        answer = open("{control}").read()
        if not flags & 1 and answer == "yes": answer = "challenge"  # it may not ask
        if answer == "hang":
            left = []  # it can be reported twice
            bus.watch_name_owner(sender, lambda owner: owner or left or (left.append(1), note("closed")))
        elif answer == "stranger" and details:
            fail(dbus.DBusException("only owners", name="org.freedesktop.PolicyKit1.Error.NotAuthorized"))
        elif answer == "error":
            fail(dbus.DBusException("unknown action", name="org.freedesktop.PolicyKit1.Error.Failed"))
        else:
            done({{"yes": (True, False, {{}}), "stranger": (bool(flags & 1), not flags & 1, {{}}), "always": (True, False, {{}}), "no": (False, False, {{}}), "challenge": (False, True, {{}}),
                  "dismissed": (False, False, {{"polkit.dismissed": "true"}})}}[answer])
Authority(bus, "/org/freedesktop/PolicyKit1/Authority")
print("ready", flush=True)
GLib.MainLoop().run()
'''
BUS = '''<busconfig><type>system</type><listen>unix:path=%s</listen>
<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/>
<allow receive_type="method_call"/><allow receive_type="method_return"/><allow receive_type="error"/>
<allow receive_type="signal"/></policy></busconfig>'''


def start_polkit():
    process = subprocess.Popen([sys.executable, "-c", FAKE_POLKIT], stdout=subprocess.PIPE, text=True)
    assert process.stdout.readline() == "ready\n"
    return process


class Agent(Session):
    """Talks like gpg-agent."""

    def __init__(self, uid=alice, key="n/KEY", pins=(), confirms="", options=("allow-external-password-cache",), **env):
        env = {"DISPLAY": ":7", **env}
        super().__init__(uid, **env)
        for name, text in (("pins", "\n".join(pins)), ("confirms", confirms)):
            Path(self.dir, name).write_text(text)
            os.chown(Path(self.dir, name), uid, uid)
        for option in options:
            self.ask(f"OPTION {option}")
        if key:
            self.ask(f"SETKEYINFO {key}")
        self.ask("SETDESC Unlock caf%C3%A9%0Akey")

    def getpin(self):
        self.process.stdin.write("GETPIN\n")
        self.process.stdin.flush()
        lines = []
        while not lines or not lines[-1].startswith(("OK", "ERR")):
            lines.append(self.process.stdout.readline())
            assert lines[-1], "disconnected"
        return lines

    def log(self):
        return Path(self.dir, "log").read_text()

    def bye(self):
        """Closes both pipes at once, as gpg-agent does, and returns what pinentry saw."""
        self.process.stdin.write("BYE\n")
        self.process.stdin.close()
        self.process.stdout.close()
        assert self.process.wait(10) == 0
        return self.log()


STARTED = '''
import os, time
for name in ("claude", "sh", "git"):
    open("/proc/self/comm", "w").write(name)
    if name != "git" and os.fork():
        os.wait()
        os._exit(0)
print(os.getpid(), flush=True)
time.sleep(60)
'''


@contextlib.contextmanager
def git(uid=alice):
    """A process named git that a shell in claude started, as the agent's option for it."""
    claude = subprocess.Popen([sys.executable, "-c", STARTED], user=uid, group=uid, extra_groups=[],
                              stdout=subprocess.PIPE, text=True)
    pid = int(claude.stdout.readline())
    try:
        yield f"owner={pid}/{uid} host"
    finally:
        os.kill(pid, 9)
        claude.wait()


def typed(pin):
    return [f"D {pin}\n", "OK\n"]


def saved(pin):
    return ["S PASSWORD_FROM_CACHE\n", *typed(pin)]


def drain(log):
    """What was noted since the last call."""
    text = log.read_text() if log.exists() else ""
    log.write_text("")
    return text


def polkit_calls():
    return drain(calls).splitlines()


def wait_until(condition):
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def files(uid=alice):
    folder = state / str(uid)
    return sorted(folder.iterdir()) if folder.exists() else []


def delete_files(uid=alice):
    for file in files(uid):
        file.unlink()


def check(uid=alice):
    return run(program, "--check", uid=uid, FAKE_DIR="/tmp").stdout


def returns(pin="right", **options):
    """The saved passphrase comes back, and normal pinentry asks nothing."""
    agent = Agent(**options)
    assert agent.getpin() == saved(pin)
    log = agent.bye()
    assert "GETPIN" not in log and "CONFIRM" not in log, log


def save(pin="right", **options):
    agent = Agent(pins=[pin], confirms="ok", **options)
    assert agent.getpin() == typed(pin)
    log = agent.bye()
    assert log.count("CONFIRM") == 1, log
    assert ("MESSAGE" in log) == ("Couldn't save" in log), log
    return log


def asked_nothing(agent):
    log = agent.bye()
    assert "CONFIRM" not in log, log


def forget(*args, answer="yes", uid=alice, **env):
    """Runs --forget in a terminal and types the answer."""
    ours, theirs = os.openpty()
    os.write(ours, answer.encode() + b"\n")
    result = subprocess.run([program, "--forget", *args], user=uid, group=uid, extra_groups=[], cwd="/",
                            env={**os.environ, **env}, stdin=theirs, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=30)
    os.close(theirs)
    os.close(ours)
    return result


def start_bus(path):
    config = path + ".conf"
    Path(config).write_text(BUS % path)
    process = subprocess.Popen(["dbus-daemon", f"--config-file={config}", "--nofork", "--nopidfile"],
                               stderr=subprocess.DEVNULL)
    wait_until(Path(path).exists)
    return process


class GnuPG:
    """A real gpg-agent with a throwaway key whose passphrase is "right"."""

    def __init__(self, **env):
        self.root = Path(tempfile.mkdtemp(prefix="pbio-"))
        os.chown(self.root, alice, alice)
        home = self.root / "gnupg"
        self.env = {"GNUPGHOME": str(home), "FAKE_DIR": str(self.root), "DISPLAY": ":7", **env}
        assert self.user("mkdir", "-m", "700", home).returncode == 0
        self.write("gnupg/gpg-agent.conf", f"pinentry-program {program}\nenable-ssh-support\n")
        self.write("message", "test\n")
        made = self.gpg("--pinentry-mode", "loopback", "--passphrase", "right", "--quick-generate-key",
                        "test@example.invalid", "ed25519", "sign", "1d")
        assert made.returncode == 0, made.stdout

    def user(self, *args):
        return run(*args, uid=alice, **self.env)

    def gpg(self, *args):
        return self.user("gpg", "--batch", "--yes", *args)

    def write(self, name, text):
        path = self.root / name
        path.write_text(text)
        os.chown(path, alice, alice)

    def stop(self):
        self.user("gpgconf", "--kill", "gpg-agent")

    def sign_with_gpg(self):
        ok = self.gpg("--output", self.root / "sig", "--detach-sign", self.root / "message").returncode == 0
        assert not ok or self.gpg("--verify", self.root / "sig", self.root / "message").returncode == 0
        return ok

    def sign_with_ssh(self):
        """As logging in or git's SSH signing does, with the same key and gpg-agent as SSH's agent."""
        keys = self.gpg("--with-colons", "--with-keygrip", "--list-secret-keys").stdout
        [grip] = [line.split(":")[9] for line in keys.splitlines() if line.startswith("grp:")]
        self.write("gnupg/sshcontrol", grip + "\n")
        self.user("gpgconf", "--launch", "gpg-agent")
        self.env["SSH_AUTH_SOCK"] = self.user("gpgconf", "--list-dirs", "agent-ssh-socket").stdout.strip()
        self.write("key.pub", self.user("ssh-add", "-L").stdout)
        signature = self.root / "message.sig"
        signature.unlink(missing_ok=True)
        ok = self.user("ssh-keygen", "-Y", "sign", "-f", self.root / "key.pub", "-n", "test", self.root / "message").returncode == 0
        verify = 'ssh-keygen -Y check-novalidate -n test -s "$1.sig" < "$1"'
        assert not ok or self.user("sh", "-c", verify, "sh", self.root / "message").returncode == 0
        return ok

    def sign(self, pins="", confirms="", ssh=False):
        """Whether it worked, and how often a passphrase and a decision were asked for."""
        self.stop()  # empties its cache
        self.write("pins", pins)
        self.write("confirms", confirms)
        self.write("log", "")
        ok = (self.sign_with_ssh if ssh else self.sign_with_gpg)()
        log = (self.root / "log").read_text()
        assert "SETKEYINFO n/" not in log and "SETKEYINFO s/" not in log and "allow-external-password-cache" not in log, log
        return ok, log.count("GETPIN"), log.count("CONFIRM")


result = run(repo / "install.sh", binary)
assert result.returncode == 0, result.stdout
Path("/etc/pinentry-bio/config.toml").write_text(f'pinentry = "{fake}"\nlog_level = "warn"\n')
