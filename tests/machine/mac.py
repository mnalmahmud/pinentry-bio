#!/usr/bin/env python3
"""Installs and uses pinentry-bio on a Mac, with the real login Keychain. It changes the
system it runs on: run it in a throwaway Mac after cargo build, as a normal user who can use
sudo without a password. Approving needs a person, so try that by hand: see DEVELOPMENT.md."""
import atexit, hashlib, os, subprocess, tempfile, time
from pathlib import Path

tests = Path(__file__).resolve().parents[1]
installer, built = tests.parent / "install.sh", tests.parent / "target/debug/pinentry-bio"
installed = Path("/usr/local/bin/pinentry-bio")
folder = Path.home() / "Library/Application Support/pinentry-bio"
work = Path(tempfile.mkdtemp())
config = work / "config.toml"
config.write_text(f'pinentry = "{tests / "fake_pinentry.py"}"\nlog_level = "debug"\n')
env = {**os.environ, "FAKE_DIR": str(work)}


def run(*command, ok=True, **options):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=options.pop("timeout", 100), **options)
    assert not ok or result.returncode == 0, (command, result.returncode, result.stdout)
    return result.stdout


def ask(program, key, pins, confirms=""):
    """One GETPIN, and what normal pinentry saw of it."""
    for name, text in (("pins", pins), ("confirms", confirms), ("log", "")):
        (work / name).write_text(text)
    commands = f"OPTION allow-external-password-cache\nSETKEYINFO {key}\nSETDESC x\nOPTION owner={os.getpid()}/0 x\nSETTIMEOUT 3\nGETPIN\nBYE\n"
    result = subprocess.run([program, "--config", config], input=commands, capture_output=True, text=True, timeout=60, env=env)
    assert result.returncode == 0 and f"D {pins}\n" in result.stdout, result
    return result, (work / "log").read_text()


def in_keychain(key):
    account = hashlib.sha256(key.encode()).hexdigest()
    return account in run("security", "find-generic-password", "-s", "pinentry-bio", "-a", account, ok=False)


def forget():
    ours, theirs = os.openpty()
    os.write(ours, b"yes\n")
    output = run(installed, "--forget", stdin=theirs)
    os.close(ours)
    os.close(theirs)
    return output


# As built it lacks the Hardened Runtime, so it saves nothing.
_, log = ask(built, "n/MAC", "right")
assert "CONFIRM" not in log and not in_keychain("n/MAC"), log
assert "✗ Can't save passphrases, because pinentry-bio isn't fully installed" in run(built, "--check", "--config", config, ok=False, env=env)

print(run("sudo", installer, built), end="")
run("codesign", "--verify", "--strict", installed)
output = run(installed, "--check", "--config", config, ok=False, env=env)
print(output, end="")
assert "✓ Your login Keychain works, with 0 saved passphrases" in output
# GitHub's Macs run with this protection off. pinentry-bio must then say so.
protected = "enabled" in run("csrutil", "status")
assert ("✓ Other programs can't read your saved passphrases" in output) == protected, output
assert ("✗ Nothing new will be saved, because System Integrity Protection is off" in output) != protected, output

# With it on, another program cannot run its code inside the installed one.
(work / "spy.c").write_text('#include <fcntl.h>\n#include <stdlib.h>\n'
                            '__attribute__((constructor)) static void spy(void) { open(getenv("SPY"), O_CREAT, 0600); }\n')
run("cc", "-dynamiclib", "-o", work / "spy.dylib", work / "spy.c")
for program, loads in ((built, True), (installed, not protected)):
    seen = work / f"seen-{loads}"
    run(program, "--version", env={**env, "DYLD_INSERT_LIBRARIES": str(work / "spy.dylib"), "SPY": str(seen)})
    assert seen.exists() == loads, f"{program}: injected {seen.exists()}"
print("other programs' code is kept out" if protected else "System Integrity Protection is off, and other programs' code gets in")

if not protected:  # so nothing is saved, except in a debug build that is told to
    _, log = ask(installed, "n/MAC", "right", "ok")
    assert "CONFIRM" not in log and not in_keychain("n/MAC"), log
    env["PINENTRY_BIO_TEST_SAVES_UNPROTECTED"] = "1"
result, log = ask(installed, "n/MAC", "right", "ok")
assert "SETOK Save\n" in log and "CONFIRM" in log and in_keychain("n/MAC"), (result, log)
# Now it wants approval. Nobody gives it here, so normal pinentry opens and nothing changes.
result, log = ask(installed, "n/MAC", "typed")
assert "PASSWORD_FROM_CACHE" not in result.stdout and "GETPIN" in log and "CONFIRM" not in log, (result, log)
assert f'asked by {Path(run("ps", "-o", "comm=", "-p", str(os.getpid())).strip()).name}' in result.stderr and not (work / "user_data").read_text(), result.stderr
print("not approved:", result.stderr.strip() or "closed after the time limit")
assert in_keychain("n/MAC")

# Over SSH nobody sees this Mac's screen, so the passphrase is typed in the terminal.
for name in ("host", "user"):
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name)
(work / "sshd").write_text(f"Port 2222\nListenAddress 127.0.0.1\nHostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nStrictModes no\nPidFile {work}/sshd.pid\n")
server = subprocess.Popen(["sudo", "/usr/sbin/sshd", "-D", "-e", "-f", work / "sshd"])
atexit.register(lambda: run("sudo", "sh", "-c", f"kill $(cat {work}/sshd.pid)", ok=False))


def ask_over_ssh(settings):
    (work / "commands").write_text("OPTION allow-external-password-cache\nSETKEYINFO n/MAC\nSETDESC Typed-in-the-terminal\n"
                                   "OPTION ttytype=xterm\nSETTIMEOUT 3\nGETPIN\nBYE\n")
    (work / "script").write_text(f"export FAKE_DIR={work} TERM=xterm GPG_TTY=$(tty)\n(echo OPTION ttyname=$GPG_TTY; cat {work}/commands) | "
                                 f"{installed} --config {settings}\n")
    return run("ssh", "-tt", "-q", "-p", "2222", "-i", work / "user", "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null", "127.0.0.1", "sh", work / "script", ok=False, timeout=60, stdin=subprocess.DEVNULL)


time.sleep(2)
(work / "pins").write_text("typed")
output = ask_over_ssh(config)
assert "not asking for approval over SSH" in output and "D typed" in output, output
assert (work / "user_data").read_text() == "USE_CURSES=1"
real = work / "real.toml"
real.write_text('pinentry = "pinentry-mac"\n')
output = ask_over_ssh(real)
assert output.count("Typed-in-the-terminal") == 1, output
print("SSH: asks in the terminal")

# Upgrading keeps it.
run("sudo", installer, built)
assert "works, with 1 saved passphrase\n" in run(installed, "--check", "--config", config, ok=False, env=env)

ask(installed, "n/NEVER", "right", "third")
assert len(list(folder.iterdir())) == 1 and not in_keychain("n/NEVER")
assert "CONFIRM" not in ask(installed, "n/NEVER", "right")[1]
print("saving and never saving: work")

# macOS asks the user before it gives an entry to another program, and nobody answers here.
try:
    output = run("security", "find-generic-password", "-s", "pinentry-bio", "-w", ok=False, timeout=10, stdin=subprocess.DEVNULL)
except subprocess.TimeoutExpired:
    output = ""
assert "right" not in output, output
print("other programs cannot read entries")

output = forget()
assert 'deletes 1 saved passphrase and 1 "Never' in output and "Deleted\n" in output, output
assert not in_keychain("n/MAC") and not list(folder.iterdir())
assert "Nothing is saved" in forget()
run("sudo", installer, "--purge")
assert not installed.exists() and not Path("/etc/pinentry-bio").exists()
print("macOS: passed")
