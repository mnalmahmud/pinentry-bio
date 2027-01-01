#!/usr/bin/env python3
"""Installs and uses pinentry-bio on a Mac, with the real login Keychain. It changes the
system it runs on: run it in a throwaway Mac after cargo build, as a normal user who can use
sudo without a password. Approving needs a person, so try that by hand: see DEVELOPMENT.md."""
import atexit
import hashlib
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from helpers import agent
from helpers.agent import CACHE, in_terminal, repo, run, tests

installer, built = repo / "install.sh", repo / "target/debug/pinentry-bio"
installed = Path("/usr/local/bin/pinentry-bio")
folder = Path.home() / "Library/Application Support/pinentry-bio"
work = Path(tempfile.mkdtemp())
config = work / "config.toml"
config.write_text(f'pinentry = "{tests / "fakes/pinentry.py"}"\nlog_level = "debug"\n')
env = {**os.environ, "FAKE_DIR": str(work)}


class Agent(agent.Agent):
    def __init__(self, program=installed, **options):
        super().__init__(program, "--config", config, folder=work, env=env,
                         options=(CACHE, f"owner={os.getpid()}/0 x"), **options)
        self.ask("SETTIMEOUT 3")


def check(program=installed):
    return run(program, "--check", "--config", config, ok=None, env=env)


def file_of(key):
    return folder / hashlib.sha256(key.encode()).hexdigest()


def in_keychain(key):
    """The encrypted passphrase. Only looks at names, so macOS asks nobody."""
    return f'"{file_of(key).name}.' in run("security", "dump-keychain")


# As built it lacks the Hardened Runtime, so it saves nothing.
Agent.types(built, key="n/MAC")
assert not in_keychain("n/MAC")
assert "✗ Can't save passphrases, because pinentry-bio isn't fully installed" in check(built)

print(agent.install_from_pipe(agent.make_release("macos-aarch64", built, installer, repo / "assets")), end="")
run("codesign", "--verify", "--strict", installed)
output = check()
print(output, end="")
assert "✓ Your login Keychain works, with 0 saved passphrases" in output
assert "✓ Only this Mac's security chip can open your saved passphrases" in output, output
new = int(run("sw_vers", "-productVersion").split(".")[0]) >= 26
assert ("✓ New ones are also protected" if new else "• New ones aren't protected") + " from future quantum computers" in output, output

# Another program cannot run its code inside the installed one, except on Macs without this
# protection, such as GitHub's.
protected = "enabled" in run("csrutil", "status")
(work / "spy.c").write_text('#include <fcntl.h>\n#include <stdlib.h>\n'
                            '__attribute__((constructor)) static void spy(void) { open(getenv("SPY"), O_CREAT, 0600); }\n')
run("cc", "-dynamiclib", "-o", work / "spy.dylib", work / "spy.c")
for program, loads in ((built, True), (installed, not protected)):
    seen = work / f"seen-{loads}"
    run(program, "--version", env={**env, "DYLD_INSERT_LIBRARIES": str(work / "spy.dylib"), "SPY": str(seen)})
    assert seen.exists() == loads, f"{program}: injected {seen.exists()}"
print("other programs' code is kept out" if protected else "System Integrity Protection is off, and other programs' code gets in")

log = Agent.save(key="n/MAC")
assert "SETOK Save\n" in log and in_keychain("n/MAC"), log
assert file_of("n/MAC").read_bytes().startswith(b"PBIO\2\5")
# Now it wants approval. Nobody gives it here, so normal pinentry opens and nothing changes.
noted = Agent.types(key="n/MAC").noted()
assert f'asked by {Path(run("ps", "-o", "comm=", "-p", str(os.getpid())).strip()).name}' in noted and not (work / "user_data").read_text(), noted
print("not approved:", noted.strip() or "closed after the time limit")
assert in_keychain("n/MAC")

# Over SSH nobody sees this Mac's screen, so the passphrase is typed in the terminal.
for name in ("host", "user"):
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name)
(work / "sshd").write_text(f"Port 2222\nListenAddress 127.0.0.1\nHostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nStrictModes no\nPidFile {work}/sshd.pid\n")
server = subprocess.Popen(["sudo", "/usr/sbin/sshd", "-D", "-e", "-f", work / "sshd"])
atexit.register(lambda: run("sudo", "sh", "-c", f"kill $(cat {work}/sshd.pid)", ok=None))


def ask_over_ssh(settings):
    (work / "commands").write_text("OPTION allow-external-password-cache\nSETKEYINFO n/MAC\nSETDESC Typed-in-the-terminal\n"
                                   "OPTION ttytype=xterm\nSETTIMEOUT 3\nGETPIN\nBYE\n")
    (work / "script").write_text(f"export FAKE_DIR={work} TERM=xterm GPG_TTY=$(tty)\n(echo OPTION ttyname=$GPG_TTY; cat {work}/commands) | "
                                 f"{installed} --config {settings}\n")
    return run("ssh", "-tt", "-q", "-p", "2222", "-i", work / "user", "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null", "127.0.0.1", "sh", work / "script", ok=None, timeout=60)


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

# GitHub's Macs have no Touch ID. Then nothing is saved, instead of accepting the password.
if "Touch ID or" not in check():
    settings = config.read_text()
    config.write_text(settings + "fingerprint_only = true\n")
    output = check()
    assert "✗ `fingerprint_only` can't work" in output, output
    assert "Your login password still opens 1 saved passphrase" in output, output
    Agent.save(key="n/FINGER", fails=True)
    assert not in_keychain("n/FINGER") and not file_of("n/FINGER").exists()
    config.write_text(settings)
    print("fingerprint_only: saves nothing without Touch ID")

# Upgrading keeps it.
run("sudo", installer, built)
assert "works, with 1 saved passphrase\n" in check()

never = Agent(key="n/NEVER", pins=["right"], confirms="third")
never.getpin()
never.bye()
assert file_of("n/NEVER").read_bytes()[5] == 0 and not in_keychain("n/NEVER")
assert run(installed, "--list") == "NAME  TYPE  SAVED  KEYGRIP\nkey   GPG   yes    n/MAC\nkey   GPG   never  n/NEVER\n"
Agent.types(key="n/NEVER")
print("saving and never saving: work")

# macOS asks the user before it gives an entry to another program, and nobody answers here.
try:
    output = run("security", "find-generic-password", "-s", "pinentry-bio", "-w", ok=None, timeout=10)
except subprocess.TimeoutExpired:
    output = ""
assert "right" not in output, output
print("other programs cannot read entries")

run("sudo", installer, "--purge", ok=False)  # without a terminal it cannot ask, so it removes nothing
assert installed.exists() and in_keychain("n/MAC")
output = in_terminal("sudo", installer, "--purge")
assert 'deletes 1 saved passphrase and 1 "Never' in output and "Deleted" in output and "every other user's Keychain" in output, output
assert not in_keychain("n/MAC") and not list(folder.iterdir())
assert not installed.exists() and not Path("/etc/pinentry-bio").exists()
print("macOS: passed")
