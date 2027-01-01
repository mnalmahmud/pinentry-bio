#!/usr/bin/env python3
"""Installs and uses pinentry-bio on a BSD, with the real Polkit and D-Bus. It changes the
system it runs on: run it as root in a throwaway machine, after cargo build. Needs dbus,
polkit, gnupg, and Python with dbus. GNOME Keyring and an emulated TPM are used if present."""
import atexit
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from helpers.agent import install_from_pipe, make_release, repo, run, wait_until
from helpers.machine import (Agent, approve_all, as_alice, env, fake, home, lists_and_forgets, prepare_alice, program, returns_after_a_finger,
                             saves_and_returns, signs_with_gnupg, signs_with_ssh, state, uid, with_gnome_keyring)
from helpers.tpm import Emulator

system = os.uname().sysname
installer, binary = repo / "install.sh", repo / "target/debug/pinentry-bio"
openbsd = system == "OpenBSD"
rules = Path("/etc" if openbsd else "/usr/local/etc", "polkit-1/rules.d")
os.environ["PATH"] = env["PATH"]

for user, number in (("alice", uid), ("bob", uid + 1)):
    add = ["useradd"] if openbsd else ["pw", "useradd", user]
    run(*add, "-m", "-u", str(number), "-s", "/bin/sh", *([user] if openbsd else []))
prepare_alice()
as_bob = {**as_alice, "user": uid + 1}

policies = Path("/usr/local/share/dbus-1/system.d")
(policies / "test-reader.conf").write_text("""<busconfig><policy user="root"><allow own="net.reactivated.Fprint"/></policy>
<policy context="default"><allow send_destination="net.reactivated.Fprint"/></policy></busconfig>""")
run("dbus-uuidgen", "--ensure")
subprocess.run(["pkill", "dbus-daemon"])
time.sleep(0.5)
shutil.rmtree("/var/run/dbus", ignore_errors=True)
Path("/var/run/dbus").mkdir()
run("dbus-daemon", "--system")
address = "unix:path=/tmp/alice-bus"
session = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--address=" + address], **as_alice)
env["DBUS_SESSION_BUS_ADDRESS"] = address
atexit.register(session.kill)  # it would keep a failed CI job waiting


def restart_polkit():
    subprocess.run(["pkill", "polkitd"])  # D-Bus starts it again when asked
    time.sleep(1)


rule = rules / "10-test.rules"
approve_all(rule)
restart_polkit()

tpm = system == "FreeBSD" and shutil.which("swtpm") is not None
if tpm:
    chip = Emulator()
    os.symlink(chip.terminal, "/dev/tpm0")
    atexit.register(chip.close)
# As people do it, with the system's own tool for downloads if there is no curl.
# With the name that a release gives the archive, so that the installer must look for the same one.
[name] = re.findall(rf"name: ({system.lower()}\S+)", (repo / ".github/workflows/release.yml").read_text())
release = make_release(name, binary, installer, repo / "assets")
print(install_from_pipe(release), end="", flush=True)


def check():
    output = run(program, "--check", ok=None, **as_alice)
    print(output, end="", flush=True)
    assert "can't read your saved passphrases" in output and "✓ Your system can ask for your approval" in output
    assert "✓ GnuPG uses pinentry-bio" in output
    assert "✓ GnuPG uses pinentry-bio" in run("sh", "-c", "pinentry-bio --check", ok=None, **as_alice)  # found through PATH
    assert ("✓ Your passphrases are locked" in output) == tpm
    return output


check()
if tpm:
    saves_and_returns("n/TPM")
    print("TPM: works", flush=True)
    os.chmod("/dev/tpm0", 0o600)
    tpm = False
saves_and_returns("n/FOLDER")
Agent.declines(key="n/OTHER")


def system_log():
    return b"".join(log.read_bytes() for log in Path("/var/log").iterdir() if log.is_file())


assert b"returning the saved passphrase of key n/FOLDER to python" in system_log(), "not logged"
print("folder: works", flush=True)
if shutil.which("gnome-keyring-daemon"):
    def keyring():
        assert "are saved in your desktop keyring" in check()
        saves_and_returns("n/KEYRING")
    with_gnome_keyring(keyring)
    print("GNOME Keyring: works", flush=True)
# One that does not even react is killed.
agent = Agent(key=None)
pinentry = int((fake / "pid").read_text())
os.kill(pinentry, signal.SIGSTOP)
agent.process.stdin.close()
agent.process.wait(10)
wait_until(lambda: subprocess.run(["ps", "-p", str(pinentry)], stdout=subprocess.DEVNULL).returncode)
print("stopping a stuck pinentry: works", flush=True)
signs_with_gnupg()
assert re.search(rb"to python\S* in /usr/share", system_log()), "it does not know who asks"
print("GnuPG: works", flush=True)
signs_with_ssh()
# GnuPG does not say it for SSH on FreeBSD, nor ever on DragonFly, so we look for ourselves.
assert re.search(rb"to python\S* in /usr/lib", system_log()), "it does not know who asks for an SSH key"
print("SSH keys: works", flush=True)
rule.unlink()
restart_polkit()
returns_after_a_finger("n/FOLDER")
print("fingerprint reader: works", flush=True)
approve_all(rule)
restart_polkit()

# Nobody else gets in: not alice's other programs, not bob, and root is never served.
own = state / str(uid)
assert own.stat().st_mode & 0o7777 == 0o700 and all(f.stat().st_mode & 0o7777 == 0o600 for f in own.iterdir())
for who in (as_alice, as_bob):
    for target in (state, own):
        assert "ermission denied" in run("ls", target, ok=False, **who)
Path("/etc/pinentry-bio/config.toml").write_text('pinentry = "/usr/local/bin/pinentry-fake"\nlog_level = "info"\n')
agent = Agent.declines(key="n/FOLDER", **as_bob)
agent = Agent.types(key="n/FOLDER", user=0, group=0, env={**env, "HOME": "/root"})
assert "root is never served" in agent.noted() and not (state / "0").exists(), agent.noted()

resource.setrlimit(resource.RLIMIT_CORE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
in_home = {**as_alice, "cwd": home}  # where alice's programs can leave their memory in a file
process = Agent(key=None, **in_home).process
group = int(run("stat", "-f", "%g", state))
pid = str(process.pid)
for line in run("ps", "-axo", "pid,ppid,rgid,svgid,command").splitlines():  # both it and normal pinentry
    if pid in line.split()[:2]:
        assert str(group) not in line.split()[2:4], line
attach = f"import ctypes, sys; c = ctypes.CDLL(None, use_errno=True); c.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]; sys.exit(c.ptrace({9 if openbsd else 10}, int(sys.argv[1]), None, 0) == 0)"
debug = lambda number: subprocess.run([sys.executable, "-c", attach, str(number)], **as_alice).returncode == 1
assert not debug(process.pid), "alice could debug it"
other = subprocess.Popen(["sleep", "60"], **as_alice)
print("debugging another program of alice's is", "possible," if debug(other.pid) else "never possible,", "but not ours", flush=True)
other.kill()
process.send_signal(signal.SIGABRT)
process.wait()
assert not list(home.glob("*.core"))
subprocess.run([sys.executable, "-c", "import os; os.abort()"], **in_home)
assert list(home.glob("*.core")), "nothing leaves its memory here, so the line above means nothing"
print("other users, root and debuggers are kept out", flush=True)

lists_and_forgets("n/FOLDER")
agent = Agent.declines(key="n/FOLDER")

saves_and_returns("n/KEPT")
run("sh", installer, binary)  # upgrade
Agent.returns(key="n/KEPT")
run("sh", installer, "--uninstall")
assert not Path(program).exists() and own.is_dir()
run("sh", installer, binary)
Agent.returns(key="n/KEPT")
run("sh", installer, "--purge")
assert not state.exists() and not Path("/etc/pinentry-bio").exists() and "pinentry-bio" not in Path("/etc/group").read_text()
print(system + ": passed", flush=True)
