"""A private desktop: the installed program, D-Bus, a fake Polkit and gpg-agent. Linux only."""
import contextlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from . import agent, private
from .agent import in_terminal, run, tests, wait_until, works
from .private import alice, as_user, bob, program, state

shared = Path("/usr/local/share")  # where the fakes get their answers and note what they were asked
SYSTEM_BUS, SESSION_BUS = "/run/dbus/system_bus_socket", "/run/dbus/session"
APPROVED = "io.github.mnalmahmud.pinentry-bio.unlock 1 True"
BUS = '''<busconfig><type>system</type><listen>unix:path=%s</listen>
<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/>
<allow receive_type="method_call"/><allow receive_type="method_return"/><allow receive_type="error"/>
<allow receive_type="signal"/></policy></busconfig>'''


def prepare(polkit=True, session_bus=False):
    """For setUpModule. What it starts ends with the module."""
    private.enter()
    private.install()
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
        """Those since the last time."""
        return drain(cls.folder / "calls").splitlines()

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


def files(uid=alice, names=False):
    """The entries and "never" markers, or the names kept for them."""
    folder = state / str(uid)
    found = sorted(folder.iterdir()) if folder.exists() else []
    return [file for file in found if (file.suffix == ".name") == names]


def delete_files(uid=alice):
    for file in files(uid) + files(uid, names=True):
        file.unlink()


def storage(uid=alice):
    """How the only entry is kept: 1 by the TPM, 2 in the keyring, 3 in the folder."""
    [entry] = files(uid)
    return entry.read_bytes()[5]


def damage(entry):
    content = entry.read_bytes()
    entry.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))


def check(uid=alice, ok=None, **env):
    return run(program, "--check", ok=ok, **as_user(uid, **{"FAKE_DIR": "/tmp", **env}))


def forget(*arguments, uid=alice, **options):
    return in_terminal(program, "--forget", *arguments, **options, **as_user(uid))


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
        """As logging in or git's SSH signing does, with the same key and gpg-agent as SSH's agent."""
        keys = run("gpg", "--batch", "--with-colons", "--with-keygrip", "--list-secret-keys", **self.user())
        [grip] = [line.split(":")[9] for line in keys.splitlines() if line.startswith("grp:")]
        self.write("gnupg/sshcontrol", grip + "\n")
        run("gpgconf", "--launch", "gpg-agent", **self.user())
        self.env["SSH_AUTH_SOCK"] = run("gpgconf", "--list-dirs", "agent-ssh-socket", **self.user()).strip()
        self.write("key.pub", run("ssh-add", "-L", **self.user()))
        message, signature = self.root / "message", self.root / "message.sig"
        signature.unlink(missing_ok=True)
        ok = works("ssh-keygen", "-Y", "sign", "-f", self.root / "key.pub", "-n", "test", message, **self.user())
        verify = 'ssh-keygen -Y check-novalidate -n test -s "$1.sig" < "$1"'
        assert not ok or works("sh", "-c", verify, "sh", message, **self.user())
        return ok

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
