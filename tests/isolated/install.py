#!/usr/bin/env python3
"""Tests install.sh and the protected folder.

Usage: tests/isolated/install.py [path to pinentry-bio]
"""
import grp
import os
import subprocess
import tempfile
import time
from pathlib import Path

from isolation import Session, alice, binary, bob, fake, mode, policies, program, readable, repo, run, state


def install(*args, ok=True, **env):
    result = run(repo / "install.sh", *args, **env)
    assert (result.returncode == 0) == ok, result.stdout
    return result.stdout


def check(uid, expected, ok, **options):
    result = run(program, "--check", uid=uid, **options)
    assert expected in result.stdout and (result.returncode == 0) == ok, result.stdout
    return result.stdout


# Install, then upgrade.
output = install(binary)
assert "SELinux module" not in output and not Path("/etc/apparmor.d/pinentry-bio").exists(), "changed the real system"
group = grp.getgrnam("pinentry-bio").gr_gid
assert mode(program) == (0o2755, 0, group)
assert mode(state) == (0o1770, 0, group)
policy = policies / "io.github.mnalmahmud.pinentry-bio.policy"
assert mode(policy)[0] == 0o644
config = Path("/etc/pinentry-bio/config.toml")
config.write_text(f'pinentry = "{fake}"\nlog_level = "warn"\n')

# A session makes the folder, keeps no rights, cannot be inspected and passes none on.
session = Session(alice, DBUS_SYSTEM_BUS_ADDRESS="unix:path=/evil", TSS2_TCTI="evil", KEPT="1")
for pid in (session.process.pid, session.child):
    status = Path(f"/proc/{pid}/status").read_text()
    assert f"Gid:\t{alice}\t{alice}\t{alice}\t{alice}\n" in status, status
limits = Path(f"/proc/{session.process.pid}/limits").read_text()
assert [l for l in limits.splitlines() if l.startswith("Max core")][0].split()[4:6] == ["0", "0"], limits
status = Path(f"/proc/{session.process.pid}/status").read_text()
if "landlock" in Path("/sys/kernel/security/lsm").read_text():  # sandboxed, with no thread left out
    assert "NoNewPrivs:\t1" in status and "Threads:\t1\n" in status, status
assert not readable(session.process.pid, alice)
assert readable(session.child, alice)  # shows that the line above means something
environment = Path(f"/proc/{session.child}/environ").read_text()
assert "KEPT=1" in environment and "evil" not in environment
assert not session.end()
own = state / str(alice)
assert mode(own)[:2] == (0o700, alice)

# An account that only getent knows, as from sssd. It gets no rights of ours either.
carol, getent = 64003, "/usr/bin/getent"
check(carol, "no account name", False)
answer = Path("/tmp/getent")
answer.write_text(f"""#!/bin/sh
[ "$(id -G)" = {carol} ] && [ -z "$KEPT" ] && [ "$*" = "passwd {carol}" ] && echo carol:x:{carol}:{carol}::/nonexistent:/bin/sh
""")
answer.chmod(0o755)
subprocess.run(["mount", "--bind", answer, getent], check=True)
assert "Other programs can't read" in run(program, "--check", uid=carol, KEPT="1").stdout
# An account server that does not answer may not keep the passphrase window away for long.
answer.write_text("#!/bin/sh\nsleep 20\n")
started = time.monotonic()
slow = Session(carol)
assert 2 < time.monotonic() - started < 6, "asked for too long, or more than once"
assert "no account name" in slow.end()
subprocess.run(["umount", getent], check=True)
assert mode(state / str(carol))[:2] == (0o700, carol)

# Only pinentry-bio gets in, even though alice owns the folder.
entry = own / "entry"
entry.write_text("PBIOsecret = 1\n")
os.chown(entry, alice, alice)
entry.chmod(0o600)
for uid in (alice, bob):
    for command in (("ls", state), ("ls", own), ("cat", entry), ("rm", "-rf", own)):
        assert run(*command, uid=uid).returncode != 0, (uid, command)
assert entry.exists()
Session(bob).end()
assert mode(state / str(bob))[:2] == (0o700, bob)

# --config cannot be used to read an entry, directly or through a link.
link = Path("/usr/local/share/link")
link.symlink_to(entry)
for path in (entry, link):
    output = run(program, "--config", path, "--check", uid=alice).stdout
    assert "Permission denied" in output and "secret" not in output, output

# An upgrade keeps entries and configuration, and an extra name for the old program loses its rights.
before = config.read_text()
old = Path("/usr/local/old")
os.link(program, old)
install(binary)
assert entry.exists() and config.read_text() == before
assert mode(old)[0] == 0o755 and mode(program)[0] == 0o2755

# Everything unsafe is refused, and normal pinentry still opens.
fake_env = {"FAKE_DIR": tempfile.mkdtemp(prefix="pbio-")}
os.chmod(fake_env["FAKE_DIR"], 0o777)


PR_SET_NO_NEW_PRIVS = 38
no_new_privs = ("python3", "-c", "import ctypes, os, sys; "
                f"assert ctypes.CDLL(None).prctl({PR_SET_NO_NEW_PRIVS}, 1, 0, 0, 0) == 0; "
                "os.execv(sys.argv[1], sys.argv[1:])")


def refused(uid, expected, **options):
    check(uid, expected, False, **options, **fake_env)
    # Without real root, /root cannot be searched for a configuration.
    args = ("--config", config) if uid == 0 else ()
    assert expected in Session(uid, *args, **options).end()


check(alice, "can't read your saved passphrases", False, **fake_env)  # no Polkit in this test
refused(0, "root is never served")
assert not (state / "0").exists()
refused(alice, "isn't fully installed", prefix=no_new_privs)
subprocess.run(["mount", "-o", "remount,nosuid", "/usr/local"], check=True)
refused(alice, "has the nosuid option")
subprocess.run(["mount", "-o", "remount,suid", "/usr/local"], check=True)

own.chmod(0o755)
refused(alice, "unsafe owner or permissions")
own.chmod(0o700)
os.chown(own, bob, bob)
refused(alice, "can't open")
os.chown(own, alice, alice)
moved = state / "moved"
own.rename(moved)
own.symlink_to(moved)
refused(alice, "can't open")
own.unlink()
moved.rename(own)

state.chmod(0o1777)
refused(alice, "unsafe owner or permissions")
assert f"mv {state} {state}.old" in install(binary, ok=False) and own.is_dir()
state.chmod(0o1770)
state.rename("/var/lib/elsewhere")
refused(alice, "can't open")
state.symlink_to("/var/lib/elsewhere")
refused(alice, "can't open")
assert "Nothing was changed" in install(binary, ok=False) and state.is_symlink()
state.unlink()
Path("/var/lib/elsewhere").rename(state)

groups = Path("/etc/group").read_text()
Path("/etc/group").write_text(groups.replace(f"pinentry-bio:x:{group}:", f"pinentry-bio:x:{group}:alice"))
refused(alice, "is in the group pinentry-bio")
assert "saved for alice until" in install(binary)
Path("/etc/group").write_text(groups)
check(alice, "can't read your saved passphrases", False, **fake_env)  # no Polkit in this test

config.write_text("disabled = false\n")
check(alice, f"✗ There's a mistake in {config}, line 1\n", False, **fake_env)

# Uninstall keeps entries; purge does not.
old.unlink()
os.link(program, old)
install("--uninstall")
assert not Path(program).exists() and not policy.exists() and entry.exists() and config.exists()
assert mode(old)[0] == 0o755
install(binary)
assert entry.exists()
install("--purge")
assert not any(path.exists() for path in (Path(program), state, config.parent))
assert "pinentry-bio" not in Path("/etc/group").read_text()
state.mkdir()  # as after going back to a btrfs snapshot
install(binary)
assert mode(state)[0] == 0o1770
install("--purge")

# The TPM gets a second device file for our group. Plain files stand in for both, because only
# real root may make device files; confined.py makes one.
tools = Path("/usr/local/bin")
tools.mkdir(exist_ok=True)
for name, text in (("pw", 'groupadd --system "$2"'), ("service", 'echo "$@" >>/tmp/services'),
                   ("mknod", 'echo "$@" >>/tmp/devices; touch "$3"; chmod "$2" "$3"')):
    (tools / name).write_text(f"#!/bin/sh\n{text}\n")
    (tools / name).chmod(0o755)
script = Path("/usr/local/share/install.sh")
text = ((repo / "install.sh").read_text().replace("PATH=", f"PATH={tools}:", 1)  # before the real ones
        .replace('$(cd "$(dirname "$0")" && pwd)', str(repo)))
script.write_text(text)
tpm, device = Path("/dev/tpmrm0"), Path("/dev/pinentry-bio-tpm")
rule = Path("/etc/udev/rules.d/70-pinentry-bio.rules")
tpm.touch()
os.chown(tpm, 0, alice)
tpm.chmod(0o640)
for _ in range(2):
    result = run("sh", script, binary)
    assert result.returncode == 0 and "Warning" not in result.stdout, result.stdout
    assert mode(device) == (0o660, 0, grp.getgrnam("pinentry-bio").gr_gid) and mode(tpm) == (0o640, 0, alice)
assert Path("/tmp/devices").read_text() == f"-m 660 {device} c 0 0\n"
assert f"mknod -m 660 {device} c %M %m && chgrp pinentry-bio {device}" in rule.read_text()
checked = run("udevadm", "verify", rule)
assert checked.returncode == 0 or "Unknown command" in checked.stdout, checked.stdout
assert run("sh", script, "--purge").returncode == 0
assert not rule.exists() and not device.exists() and mode(tpm) == (0o640, 0, alice)
tpm.unlink()

# FreeBSD's part, with its name and tools simulated.
script.write_text(text.replace("$(uname -s)", "FreeBSD"))
os.makedirs("/var/db", exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/var/db"], check=True)
devfs = Path("/etc/devfs.conf")
devfs.write_text("link cd0 cdrom\n")
ours = "own tpm0 root:pinentry-bio # pinentry-bio\nperm tpm0 0660 # pinentry-bio\n"
for _ in range(2):
    result = run("sh", script, binary)
    assert result.returncode == 0 and devfs.read_text() == "link cd0 cdrom\n" + ours, result.stdout
assert Path("/tmp/services").read_text() == "devfs restart\n"
assert run("sh", script, "--uninstall").returncode == 0 and devfs.read_text() == "link cd0 cdrom\n"
devfs.write_text("own tpm0 _tss:_tss\n")
assert "gives tpm0 to something else" in run("sh", script, binary).stdout
assert devfs.read_text() == "own tpm0 _tss:_tss\n"
print("installer and protected folder: passed")
