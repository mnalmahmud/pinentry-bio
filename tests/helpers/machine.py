"""Shared by system/linux.py and system/bsd.py, which use pinentry-bio as a real user of a throwaway
machine would, with the real Polkit and D-Bus. They change the system they run on."""
import os
import pwd
import subprocess
import time
from pathlib import Path

from . import agent
from .agent import CACHE, fake_answers, in_terminal, run, tests

linux = os.uname().sysname == "Linux"
program = "/usr/local/bin/pinentry-bio"
state = Path("/var/lib/pinentry-bio" if linux else "/var/db/pinentry-bio")
uid, home, fake = 4001, Path("/home/alice"), Path("/tmp/fake")
settings = 'pinentry = "/usr/local/bin/pinentry-fake"\nlog_level = "debug"\n'
env = {"HOME": str(home), "USER": "alice", "DISPLAY": ":7",
       "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"}
as_alice = {"user": uid, "extra_groups": [], "cwd": "/", "env": env}


class Agent(agent.Agent):
    """Started by alice, unless told otherwise. It is told that this script asks."""

    def __init__(self, **options):
        super().__init__(program, folder=fake, options=(CACHE, f"owner={os.getpid()}/0 x"), **{**as_alice, **options})


def saves_and_returns(key):
    Agent.save(key=key)
    Agent.returns(key=key)


def prepare_alice():
    """Before her session bus starts."""
    for share in ("/usr/share", "/usr/local/share"):  # or it would be used where the folder is tested
        Path(share, "dbus-1/services/org.freedesktop.secrets.service").unlink(missing_ok=True)
    as_alice["group"] = pwd.getpwuid(uid).pw_gid
    for folder in (home / ".config/pinentry-bio", home / ".gnupg", fake):
        folder.mkdir(parents=True)
    (home / ".config/pinentry-bio/config.toml").write_text(settings)
    (home / "elsewhere.toml").write_text(settings)
    (home / ".gnupg").chmod(0o700)
    (home / ".gnupg/gpg-agent.conf").write_text(f"pinentry-program {program}\nmax-cache-ttl 0\ndefault-cache-ttl 0\nenable-ssh-support\n")
    (home / "message").write_text("test\n")
    # systemd can start gpg-agent, without our environment
    script = (tests / "fakes/pinentry.py").read_text().replace('os.environ["FAKE_DIR"]', f'"{fake}"')
    Path("/usr/local/bin").mkdir(parents=True, exist_ok=True)
    Path("/usr/local/bin/pinentry-fake").write_text(script)
    os.chmod("/usr/local/bin/pinentry-fake", 0o755)
    run("chown", "-R", "alice", home, fake)
    fake.chmod(0o777)  # other users are tested too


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
        fake_answers(fake, pins, confirms, uid)
        run("gpg", "--batch", "--yes", "-o", "/dev/null", "--clear-sign", home / "elsewhere.toml", **{**as_alice, "cwd": "/usr/share"})
        assert ("GETPIN" in (fake / "log").read_text()) == bool(pins)
    run("gpgconf", "--kill", "all", **as_alice)


def signs_with_ssh():
    """With the key from signs_with_gnupg."""
    for pins, confirms in (("right", "ok"), ("", "")):
        fake_answers(fake, pins, confirms, uid)
        assert agent.signs_with_ssh(home, home / ".gnupg", **{**as_alice, "cwd": "/usr/lib"})
        run("gpgconf", "--kill", "all", **as_alice)  # it keeps SSH's passphrases for a while
        assert ("GETPIN" in (fake / "log").read_text()) == bool(pins)


def returns_after_a_finger(key):
    """The reader is asked directly when no program shows Polkit's dialog."""
    folder = Path("/tmp/reader")
    folder.mkdir()
    (folder / "script").write_text("verify-match")
    (folder / "log").touch()
    (folder / "log").chmod(0o666)
    command = ["python3", "-c", (tests / "fakes/fprintd.py").read_text(), folder]  # alice may not reach the file
    reader = subprocess.Popen([*command, "reader"], stdout=subprocess.PIPE, text=True)
    desktop = subprocess.Popen([*command, "desktop"], stdout=subprocess.PIPE, text=True, **as_alice)
    assert reader.stdout.readline() == desktop.stdout.readline() == "ready\n"
    Agent.returns(key=key)
    time.sleep(1)  # the notification is closed last
    noted = (folder / "log").read_text()
    for process in (reader, desktop):
        process.kill()
        process.wait()
    assert "VerifyStart any\n" in noted and "Release\n" in noted and "Close 7\n" in noted, noted


def approve_all(rule):
    """Real approvals need a person, so a Polkit rule stands in for them. Each use asks twice: first
    whether a dialog is needed, which the rule leaves to the policy, then with it. --check only asks the first."""
    rule.write_text("""var needed = false;
polkit.addRule(function(action, subject) {
    if (action.id != "io.github.mnalmahmud.pinentry-bio.unlock" || subject.user != "alice") return;
    if (action.lookup("request") == "a test") return;
    needed = !needed;
    if (!needed) return polkit.Result.YES;
});""")


def lists_and_forgets(key):
    listed = run(program, "--list", **as_alice)
    assert ["key", "GPG", "yes", key] in [line.split() for line in listed.splitlines()], listed
    in_terminal(program, "--forget", key, **as_alice)
