"""Stands in for gpg-agent, on every Unix system. Also starts other programs, also on Windows."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

tests = Path(__file__).resolve().parents[1]
repo = tests.parent
CACHE = "allow-external-password-cache"


def attempt(*command, timeout=300, **options):
    options = {"stdin": subprocess.DEVNULL, **options}
    return subprocess.run([str(part) for part in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", errors="replace", timeout=timeout, **options)


def works(*command, **options):
    return attempt(*command, **options).returncode == 0


def run(*command, ok=True, **options):
    """What it wrote. `ok` is whether it must work, or None if either is fine."""
    result = attempt(*command, **options)
    assert ok is None or (result.returncode == 0) == ok, f"{command}: {result.returncode}\n{result.stdout}"
    return result.stdout


def make_release(system, *files, kind="gztar"):
    """A folder like a release on GitHub, with one archive, as the address for the installer."""
    folder = Path(tempfile.mkdtemp(prefix="pbio-release-"))
    name = f"pinentry-bio-{system}"
    (folder / name).mkdir()
    for file in files:
        shutil.copytree(file, folder / name / file.name) if file.is_dir() else shutil.copy(file, folder / name)
    archive = Path(shutil.make_archive(str(folder / name), kind, folder, name))
    (folder / "SHA256SUMS").write_bytes(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n".encode())
    folder.chmod(0o755)
    return folder.as_uri()


def install_from_pipe(url, *arguments, ok=True):
    """As in `curl ... | sh`, from a release that make_release made."""
    with open(repo / "install.sh") as script:
        return run("sh", "-s", "--", *arguments, ok=ok, stdin=script, cwd="/", env={**os.environ, "PINENTRY_BIO_URL": url})


def in_terminal(*command, answer="yes", ok=True, **options):
    """Runs it in a terminal and types the answer."""
    ours, theirs = os.openpty()
    try:
        os.write(ours, answer.encode() + b"\n")
        return run(*command, ok=ok, stdin=theirs, **options)
    finally:
        os.close(ours)
        os.close(theirs)


def wait_until(condition):
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def signs_with_ssh(folder, gnupg, **user):
    """Whether signing `message` works with the only key in `gnupg` and gpg-agent as SSH's agent."""
    keys = run("gpg", "--batch", "--with-colons", "--with-keygrip", "--list-secret-keys", **user)
    [grip] = [line.split(":")[9] for line in keys.splitlines() if line.startswith("grp:")]
    (gnupg / "sshcontrol").write_text(grip + "\n")
    run("gpgconf", "--launch", "gpg-agent", **user)
    socket = run("gpgconf", "--list-dirs", "agent-ssh-socket", **user).strip()
    user["env"] = {**user["env"], "SSH_AUTH_SOCK": socket}
    (folder / "key.pub").write_text(run("ssh-add", "-L", **user))
    message, signature = folder / "message", folder / "message.sig"
    signature.unlink(missing_ok=True)
    ok = works("ssh-keygen", "-Y", "sign", "-f", folder / "key.pub", "-n", "test", message, **user)
    verify = 'ssh-keygen -Y check-novalidate -n test -s "$1.sig" < "$1"'
    assert not ok or works("sh", "-c", verify, "sh", message, **user)
    return ok


def typed(pin):
    return [f"D {pin}\n", "OK\n"]


def fake_answers(folder, pins="", confirms="", user=-1):
    """What fakes/pinentry.py says next: one passphrase on each line, and one decision per word."""
    for name, text in (("pins", pins), ("confirms", confirms), ("log", "")):
        path = Path(folder, name)
        path.write_text(text)
        if user != -1:
            os.chown(path, user, -1)


class Agent:
    """A running pinentry-bio. `folder` is where fakes/pinentry.py gets its answers and notes what
    it saw. A subclass for each kind of test fills in the command and the user."""

    def __init__(self, *command, folder, key="n/KEY", pins=(), confirms="", options=(CACHE,), **start):
        self.folder = Path(folder)
        for name in ("args", "pid", "user_data", "stopped"):
            (self.folder / name).unlink(missing_ok=True)
        fake_answers(folder, "\n".join(pins), confirms, start.get("user", -1))
        self.process = subprocess.Popen([str(part) for part in command], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **start)
        os.set_blocking(self.process.stderr.fileno(), False)
        self.errors = b""
        greeting = self.process.stdout.readline()
        assert greeting == "OK ready\n", greeting + self.noted()
        self.ask("NOP")  # startup is over once a command is answered
        for option in options:
            self.ask(f"OPTION {option}")
        if key:
            self.ask(f"SETKEYINFO {key}")
        self.ask("SETDESC Unlock caf%C3%A9%0Akey")

    def send(self, line):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def ask(self, line):
        self.send(line)
        answer = self.process.stdout.readline()
        assert answer.startswith("OK"), f"{line}: {answer}{self.noted()}"

    def getpin(self):
        self.send("GETPIN")
        lines = []
        while not lines or not lines[-1].startswith(("OK", "ERR")):
            lines.append(self.process.stdout.readline())
            assert lines[-1], "disconnected\n" + self.noted()
        return lines

    def log(self):
        """What pinentry saw."""
        return (self.folder / "log").read_text()

    def noted(self):
        """What pinentry-bio wrote to its own log so far."""
        try:
            while part := os.read(self.process.stderr.fileno(), 65536):
                self.errors += part
        except BlockingIOError:
            pass
        return self.errors.decode()

    def leave(self):
        """Closes both pipes at once, as gpg-agent does."""
        self.send("BYE")
        self.disconnect()

    def disconnect(self):
        self.process.stdin.close()
        self.process.stdout.close()

    def bye(self):
        self.leave()
        assert self.process.wait(60) == 0, self.noted()
        return self.log()

    def bye_unasked(self):
        log = self.bye()
        assert "CONFIRM" not in log, log

    @classmethod
    def types(cls, *arguments, pin="typed", **options):
        """Normal pinentry opens, and there is no question about saving."""
        agent = cls(*arguments, pins=[pin], **options)
        assert (answer := agent.getpin()) == typed(pin), f"{answer}\n{agent.noted()}"
        agent.bye_unasked()
        return agent

    @classmethod
    def declines(cls, *arguments, pin="typed", **options):
        """Normal pinentry opens, and the person does not want to save."""
        agent = cls(*arguments, pins=[pin], confirms="cancel", **options)
        assert (answer := agent.getpin()) == typed(pin), f"{answer}\n{agent.noted()}"
        assert "CONFIRM" in agent.bye(), agent.noted()
        return agent

    @classmethod
    def save(cls, pin="right", *arguments, fails=False, **options):
        """Saves what was typed. If that fails, there is a message."""
        agent = cls(*arguments, pins=[pin], confirms="ok", **options)
        assert (answer := agent.getpin()) == typed(pin), f"{answer}\n{agent.noted()}"
        log = agent.bye()
        assert log.count("CONFIRM") == 1, log + agent.noted()
        assert ("MESSAGE" in log) == ("Couldn't save your passphrase." in log) == fails, log + agent.noted()
        return log

    @classmethod
    def returns(cls, pin="right", *arguments, **options):
        """The saved passphrase comes back, and normal pinentry asks nothing."""
        agent = cls(*arguments, pins=["typed"], confirms="cancel", **options)
        assert (answer := agent.getpin()) == typed(pin), f"{answer}\n{agent.noted()}"
        log = agent.bye()
        assert "GETPIN" not in log and "CONFIRM" not in log, log
        return log
