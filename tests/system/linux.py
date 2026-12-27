#!/usr/bin/env python3
"""Uses pinentry-bio while SELinux or AppArmor enforces our policy, with the real Polkit and
GNOME Keyring. It changes the system it runs on: vm.sh runs it as root in a throwaway machine."""
import ctypes
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from helpers.agent import repo, run, typed
from helpers.machine import (Agent, approve_all, as_alice, env, forget, home, prepare_alice, program,
                             returns_after_a_finger, saves_and_returns, signs_with_gnupg, state, uid, with_gnome_keyring)

label = Path("/proc/self/attr/current").read_text().strip("\0\n")
selinux = ":" in label
print("running as", label, flush=True)
assert label == "unconfined" or ":unconfined_t:" in label
if selinux:
    assert Path("/sys/fs/selinux/enforce").read_text() == "1"


def denials():
    """What our policy refused since the last call."""
    time.sleep(0.3)
    log = run("journalctl", "-b", "-o", "cat", "--cursor-file=/tmp/cursor")  # from the kernel and from D-Bus
    lines = {line for line in log.splitlines() if re.search("avc: +denied|DENIED|USER_AVC", line) and "pinentry" in line}
    # Asked on every change of type, and refusing them is what cleans the environment. The last
    # one is for the name of what started the program: login, which it does not need.
    expected = r"\{ (noatsecure|rlimitinh|siginh| )+ \}|\{ search \} .* dev=\"proc\" .*:local_login_t:"
    return [line for line in lines if not re.search(expected, line)]


run("useradd", "-m", "-u", str(uid), "-s", "/bin/bash", "alice")
run("loginctl", "enable-linger", "alice")
rule = Path("/etc/polkit-1/rules.d/10-test.rules")
approve_all(rule)
run("systemctl", "restart", "polkit")
prepare_alice()
if selinux:
    run("restorecon", "-R", home, "/usr/local/bin")
env.update(XDG_RUNTIME_DIR=f"/run/user/{uid}", DBUS_SESSION_BUS_ADDRESS=f"unix:path=/run/user/{uid}/bus")
bus = Path(f"/run/user/{uid}/bus")
for _ in range(100):
    if bus.exists(): break
    time.sleep(0.1)

start = time.monotonic()
print(run("sh", repo / "install.sh", repo / "pinentry-bio"), end="")
print(f"installed in {time.monotonic() - start:.0f}s", flush=True)
denials()


def quiet(what):
    refused = denials()
    assert not refused, what + ":\n" + "\n".join(refused)
    print(what + ": works, nothing refused", flush=True)


def check():
    output = run(program, "--check", ok=None, **as_alice)
    print(output, end="", flush=True)
    assert ("✓ SELinux is on" if selinux else "✓ AppArmor is on") in output
    assert "✓ Extra protection is on" in output and "✓ Other programs can't read" in output
    return output


device = Path("/dev/pinentry-bio-tpm")
device.unlink()  # as at each start, when udev makes it
run("udevadm", "trigger", "--action=add", "--settle", "/dev/tpmrm0")
assert "✓ Your passphrases are locked" in check()
quiet("--check")
stranger = run(program, "--check", ok=None, **as_alice | dict(user=4242, group=4242))
assert "no account name" in stranger, stranger  # so it asked getent
quiet("getent")
saves_and_returns("n/TPM")
assert "returning the saved passphrase of key n/TPM to python" in run("journalctl", "-b", "-t", "pinentry-bio"), "not logged"
agent = Agent(key="n/OTHER", pins=["typed"], confirms="cancel")
assert agent.getpin() == typed("typed")
agent.bye()
assert "asked by python" in agent.noted(), agent.noted()
quiet("TPM")

device.unlink()
def keyring():
    assert "are saved in your desktop keyring" in check()
    saves_and_returns("n/KEYRING")
    quiet("GNOME Keyring")
with_gnome_keyring(keyring)
saves_and_returns("n/FOLDER")
quiet("folder")

signs_with_gnupg()
assert " in /usr/share" in run("journalctl", "-b", "-t", "pinentry-bio"), "our policy hides the folder"
quiet("GnuPG")

rule.unlink()
run("systemctl", "restart", "polkit")
run("systemctl", "stop", "fprintd")
returns_after_a_finger("n/FOLDER")
quiet("fingerprint reader")
approve_all(rule)
run("systemctl", "restart", "polkit")

told = forget("n/FOLDER")
quiet("--forget")
agent = Agent(key="n/FOLDER", pins=["typed"], confirms="cancel")
assert agent.getpin() == typed("typed"), told
agent.bye()
denials()

# What our program may not do. It may not read settings from just any place.
# So this opens the computer's own pinentry, not the fake one.
output = run("sh", "-c", 'printf "%s\\n" "OPTION allow-external-password-cache" "SETKEYINFO n/TPM" GETPIN BYE | "$0" --config "$1"',
             program, home / "elsewhere.toml", **as_alice)
assert "D right" not in output and "enied" in output, output
assert denials()

agent = Agent(key=None)
process = agent.process
libc = ctypes.CDLL(None, use_errno=True)
if selinux:
    # Not even an ordinary root shell gets in, although it is root.
    assert os.getuid() == 0
    for attempt in (lambda: list((state / str(uid)).iterdir()), lambda: list(state.iterdir()),
                    lambda: open(f"/proc/{process.pid}/mem", "rb"), lambda: (state / "x").write_text("x"),
                    lambda: os.rename(state / str(uid), "/root/stolen"),
                    lambda: Path("/proc/self/attr/current").write_text("unconfined_u:unconfined_r:pinentry_bio_t:s0")):
        try: attempt()
        except PermissionError: continue
        raise AssertionError("root got in")
    PTRACE_SEIZE = 0x4206
    assert libc.ptrace(PTRACE_SEIZE, process.pid, 0, 0) == -1, "root could debug it"
    other = subprocess.Popen(["sleep", "9"])
    assert libc.ptrace(PTRACE_SEIZE, other.pid, 0, 0) == 0  # so the test means something
    print("an unconfined root shell cannot read, move or debug anything", flush=True)
else:
    # Become our profile, then try D-Bus and files beyond it.
    probe = r'''
import dbus, os, socket
def refused(call):
    try: call()
    except (dbus.DBusException, OSError) as error: return "AppArmor" in str(error) or "ermission denied" in str(error)
    return False
def call(bus, name, path, interface, member, *arguments):  # D-Bus remembers who connected, so connect each time
    return lambda: bus(private=True).call_blocking(name, path, interface, member, None, arguments)
login = call(dbus.SystemBus, "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "ListSessions")
systemd = call(dbus.SessionBus, "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.DBus.Peer", "Ping")
polkit = call(dbus.SystemBus, "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization")
network = lambda: socket.create_connection(("127.0.0.1", 9))
login(); systemd()
open("/proc/self/attr/current", "w").write("changeprofile pinentry-bio")
assert refused(login) and refused(systemd), "D-Bus"
assert not refused(polkit), "Polkit"  # it answers that the arguments are wrong
assert refused(network), "network"
assert refused(lambda: open(os.environ["HOME"] + "/elsewhere.toml")) and refused(lambda: os.listdir("/home")), "files"
assert refused(lambda: os.execv("/usr/bin/true", ["true"])), "programs"
'''
    run("python3", "-c", probe, **as_alice)
    print("the network, files, programs and other D-Bus services are refused", flush=True)
agent.bye()

print(run("sh", repo / "install.sh", repo / "pinentry-bio").splitlines()[0])  # upgrade
run("sh", repo / "install.sh", "--uninstall")
assert (state / str(uid)).is_dir(), "entries kept, and reachable by root again"
run("sh", repo / "install.sh", "--purge")
assert not state.exists() and not Path(program).exists() and not Path("/etc/apparmor.d/pinentry-bio").exists()
if selinux:
    assert "pinentry-bio" not in run("semodule", "-l").split()
print("linux: passed", flush=True)
