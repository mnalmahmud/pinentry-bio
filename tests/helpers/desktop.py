"""A private desktop: the installed program, D-Bus, a fake Polkit and gpg-agent. Linux only."""
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from . import agent, sandbox
from .agent import in_terminal, run, tests, wait_until, works
from .sandbox import alice, as_user, bob, check, program, state

shared = Path("/usr/local/share")  # where the fakes get their answers and note what they were asked
SYSTEM_BUS, SESSION_BUS = "/run/dbus/system_bus_socket", "/run/dbus/session"
APPROVED = "io.github.mnalmahmud.pinentry-bio.unlock 1 True"
SERVICES = Path("/run/dbus/services")  # what the buses can start
BUS = '''<busconfig><type>system</type><listen>unix:path=%s</listen><servicedir>/run/dbus/services</servicedir>
<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/>
<allow receive_type="method_call"/><allow receive_type="method_return"/><allow receive_type="error"/>
<allow receive_type="signal"/></policy></busconfig>'''


def prepare(polkit=True, session_bus=False):
    """For setUpModule. What it starts ends with the module."""
    sandbox.enter()
    sandbox.install()
    SERVICES.mkdir()
    start_bus(SYSTEM_BUS)
    if session_bus:
        start_bus(SESSION_BUS)
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={SESSION_BUS}"
    if polkit:
        Polkit.start()


def stop(process):
    process.kill()
    process.wait()


def start_bus(path):
    config = path + ".conf"
    Path(config).write_text(BUS % path)
    bus = subprocess.Popen(["dbus-daemon", f"--config-file={config}", "--nofork", "--nopidfile"],
                           stderr=subprocess.DEVNULL)
    unittest.addModuleCleanup(stop, bus)
    wait_until(Path(path).exists)


def start_fake(name, *arguments):
    process = subprocess.Popen([sys.executable, tests / "fakes" / name, *arguments], stdout=subprocess.PIPE, text=True)
    unittest.addModuleCleanup(stop, process)
    assert process.stdout.readline() == "ready\n"
    return process


def drain(log):
    """What was noted since the last call."""
    text = log.read_text() if log.exists() else ""
    log.write_text("")
    return text


class SystemLog:
    """Takes the place of the system's log."""

    def __init__(self, test):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        test.addCleanup(Path("/dev/log").unlink, missing_ok=True)
        test.addCleanup(self.socket.close)
        self.socket.bind("/dev/log")
        self.socket.settimeout(5)
        os.chmod("/dev/log", 0o666)

    def next(self):
        return self.socket.recv(9999).rstrip(b"\n")


class Polkit:
    """The fake one. It gives the same answer until told otherwise: see fakes/polkit.py."""
    folder = shared / "polkit"
    process = None

    @classmethod
    def start(cls):
        cls.folder.mkdir(exist_ok=True)
        cls.process = start_fake("polkit.py", cls.folder)

    @classmethod
    def answers(cls, answer):
        (cls.folder / "answer").write_text(answer)

    @classmethod
    def calls(cls):
        """Those since the last time that could show a dialog."""
        return [call for call in drain(cls.folder / "calls").splitlines() if " 0 " not in call]

    @classmethod
    def said(cls):
        """What the last dialog said."""
        return (cls.folder / "request").read_text()

    @classmethod
    def wait_for(cls, text):
        wait_until(lambda: text in (cls.folder / "calls").read_text())


class Agent(agent.Agent):
    def __init__(self, uid=alice, **options):
        env = {name: options.pop(name) for name in list(options) if name.isupper()}
        folder = tempfile.mkdtemp(prefix="pbio-")
        os.chown(folder, uid, uid)
        super().__init__(program, folder=folder, **options, **as_user(uid, **{"FAKE_DIR": folder, "DISPLAY": ":7", **env}))


save, returns, types = Agent.save, Agent.returns, Agent.types


class DesktopTest(unittest.TestCase):
    """Nothing is saved at the start of each test, and Polkit approves."""

    def setUp(self):
        for uid in (alice, bob):
            delete_files(uid)
        if Polkit.process:
            Polkit.answers("yes")
            Polkit.calls()


@contextlib.contextmanager
def git(uid=alice, **env):
    """The gpg of a git that a shell in claude started, as the agent's option for it."""
    claude = subprocess.Popen([sys.executable, "-c", (tests / "fakes/git.py").read_text()],
                              stdout=subprocess.PIPE, text=True, **as_user(uid, **env))
    pid = int(claude.stdout.readline())
    try:
        yield f"owner={pid}/{uid} host"
    finally:
        os.kill(pid, 9)
        claude.wait()


def files(uid=alice):
    """One for each key with a passphrase or a "never"."""
    folder = state / str(uid)
    return sorted(folder.iterdir()) if folder.exists() else []


def delete_files(uid=alice):
    for file in files(uid):
        file.unlink()


def storage(uid=alice):
    """How the only entry is kept: 1 by the TPM, 2 in the keyring, 3 in the folder."""
    [entry] = files(uid)
    return entry.read_bytes()[5]


def nevers():
    """For each entry, whether it says never to save a passphrase."""
    return [file.read_bytes()[5] == 0 for file in files()]


def fields(content):
    """Where each one is: the account, the key identifier, the guarded key, the passphrase and the name."""
    found, start = [], 11
    for _ in range(5):
        end = start + 2 + int.from_bytes(content[start:start + 2])
        found.append(range(start + 2, end))
        start = end
    assert start + 1 == len(content)
    return found


def flip(entry, index):
    content = bytearray(entry.read_bytes())
    content[index] ^= 1
    entry.write_bytes(content)


def damage(entry):
    """Its encrypted passphrase."""
    flip(entry, fields(entry.read_bytes())[3][-1])


def forget(key=None, uid=alice, ok=True, answer="yes", **env):
    what = ["--forget-all"] if key is None else ["--forget", key]
    return in_terminal(program, *what, ok=ok, answer=answer, **as_user(uid, **env))


def saved_keys(uid=alice, **options):
    return run(program, "--list", **options, **as_user(uid))


class GnuPG:
    """A real gpg-agent with a throwaway key whose passphrase is "right"."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="pbio-"))
        os.chown(self.root, alice, alice)
        home = self.root / "gnupg"
        self.env = {"GNUPGHOME": str(home), "FAKE_DIR": str(self.root), "DISPLAY": ":7"}
        run("mkdir", "-m", "700", home, **self.user())
        self.write("gnupg/gpg-agent.conf", f"pinentry-program {program}\nenable-ssh-support\n")
        self.write("message", "test\n")
        run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "right", "--quick-generate-key",
            "test@example.invalid", "ed25519", "sign", "1d", **self.user())

    def user(self):
        return as_user(alice, **self.env)

    def write(self, name, text):
        path = self.root / name
        path.write_text(text)
        os.chown(path, alice, alice)

    def stop(self):
        works("gpgconf", "--kill", "gpg-agent", **self.user())

    def sign_with_gpg(self):
        signature, message = self.root / "sig", self.root / "message"
        ok = works("gpg", "--batch", "--yes", "--output", signature, "--detach-sign", message, **self.user())
        assert not ok or works("gpg", "--batch", "--verify", signature, message, **self.user())
        return ok

    def sign_with_ssh(self):
        """As logging in or git's SSH signing does."""
        return agent.signs_with_ssh(self.root, self.root / "gnupg", **self.user())

    def sign_from_elsewhere(self):
        """As on a computer that SSH forwards the agent's extra socket to."""
        there = {**self.env, "GNUPGHOME": str(self.root / "there")}
        run("mkdir", "-p", "-m", "700", there["GNUPGHOME"], **self.user())
        self.write("public", run("gpg", "--batch", "--armor", "--export", **self.user()))
        run("gpgconf", "--launch", "gpg-agent", **self.user())
        extra = run("gpgconf", "--list-dirs", "agent-extra-socket", **self.user()).strip()
        socket = Path(run("gpgconf", "--list-dirs", "agent-socket", **as_user(alice, **there)).strip())
        # A file like this sends GnuPG to another socket.
        run("sh", "-c", 'printf "%%Assuan%%\nsocket=%s\n" "$1" >"$2"', "sh", extra, socket, **self.user())
        gpg = ("gpg", "--batch", "--yes", "--no-autostart")
        run(*gpg, "--import", self.root / "public", **as_user(alice, **there))
        return works(*gpg, "--output", self.root / "sig", "--detach-sign", self.root / "message",
                     **as_user(alice, **there))

    def sign(self, pins="", confirms="", ssh=False, remote=False):
        """Whether it worked, and how often a passphrase and a decision were asked for."""
        self.stop()  # empties its cache
        agent.fake_answers(self.root, pins, confirms, alice)
        ok = (self.sign_with_ssh if ssh else self.sign_from_elsewhere if remote else self.sign_with_gpg)()
        log = (self.root / "log").read_text()
        assert "SETKEYINFO n/" not in log and "SETKEYINFO s/" not in log and agent.CACHE not in log, log
        return ok, log.count("GETPIN"), log.count("CONFIRM")
