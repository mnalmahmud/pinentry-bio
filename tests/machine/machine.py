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
settings = 'pinentry = "/usr/local/bin/pinentry-fake"\nlog_level = "debug"\n'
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
    output, errors = process.communicate(f"OPTION allow-external-password-cache\nSETKEYINFO {key}\nSETDESC x\nOPTION owner={os.getpid()}/0 x\nGETPIN\nBYE\n", timeout=60)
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


def returns_after_a_finger(key):
    """The reader is asked directly when no program shows Polkit's dialog."""
    folder = Path("/tmp/reader")
    folder.mkdir()
    (folder / "script").write_text("verify-match")
    (folder / "log").touch()
    (folder / "log").chmod(0o666)
    command = ["python3", "-c", (tests / "fake_reader.py").read_text(), folder]  # alice may not reach the file
    reader = subprocess.Popen([*command, "reader"], stdout=subprocess.PIPE, text=True)
    desktop = subprocess.Popen([*command, "desktop"], stdout=subprocess.PIPE, text=True, **as_alice)
    assert reader.stdout.readline() == desktop.stdout.readline() == "ready\n"
    returns(key)
    time.sleep(1)  # the notification is closed last
    noted = (folder / "log").read_text()
    for process in (reader, desktop):
        process.kill()
        process.wait()
    assert "VerifyStart any\n" in noted and "Release\n" in noted and "Close 7\n" in noted, noted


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
