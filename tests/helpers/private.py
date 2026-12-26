"""Real users and group rights in private mounts, so that the system is not changed. Linux only."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from .agent import repo, tests, works

binary = repo / "target/debug/pinentry-bio"
state = Path("/var/lib/pinentry-bio")
policies = Path("/usr/share/polkit-1/actions")
program = Path("/usr/local/bin/pinentry-bio")
config = Path("/etc/pinentry-bio/config.toml")
fake = Path("/usr/local/share/pinentry.py")
alice, bob = 4001, 4002


def as_user(uid=alice, **env):
    """How to start a program as this user."""
    return {"user": uid, "group": uid, "extra_groups": [], "cwd": "/", "env": {**os.environ, **env}}


def install():
    """With settings that use the fake pinentry."""
    output = subprocess.run([repo / "install.sh", binary], check=True, capture_output=True, text=True).stdout
    config.write_text(f'pinentry = "{fake}"\nlog_level = "warn"\n')
    return output


def mode(path):
    info = os.lstat(path)
    return stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid


def readable(pid, uid):
    return works("cat", f"/proc/{pid}/environ", **as_user(uid))


def mount(*arguments):
    subprocess.run(["mount", *arguments], check=True)


def enter():
    """Hides the real system behind private mounts. Call this first."""
    if os.environ.get("PBIO_PRIVATE") != "1":  # these mounts would change the real system
        sys.exit("start this with tests/linux/run.py")
    for name in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "GNUPGHOME"):
        os.environ.pop(name, None)  # never the real ones
    os.umask(0o022)  # sudo may give a stricter one, and other users must reach our files
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"  # directories every test user can search
    mount("-t", "tmpfs", "-o", "mode=1777", "tmpfs", "/tmp")
    tempfile.tempdir = "/tmp"
    private_etc()
    for path in ("/var/lib", "/usr/local", policies, "/run/dbus"):
        os.makedirs(path, exist_ok=True)
        mount("-t", "tmpfs", "-o", "mode=755", "tmpfs", path)
    private_dev()
    fake.parent.mkdir()
    shutil.copy(tests / "fakes/pinentry.py", fake)
    fake.chmod(0o755)  # the checkout can be private


def private_etc():
    etc = tempfile.mkdtemp(prefix="pbio-etc-")
    mount("-t", "tmpfs", "tmpfs", etc)
    subprocess.run(["cp", "-a", "/etc/.", etc], stderr=subprocess.DEVNULL)  # skips unreadable files
    shutil.rmtree(f"{etc}/pinentry-bio", ignore_errors=True)
    for name in ("shadow", "gshadow"):
        Path(etc, name).unlink(missing_ok=True)
        Path(etc, name).touch()
    for name, uid in (("alice", alice), ("bob", bob)):
        for file, line in (("passwd", f"{name}:x:{uid}:{uid}::/nonexistent:/bin/sh"),
                           ("group", f"{name}:x:{uid}:"), ("shadow", f"{name}:*:19000:0:99999:7:::")):
            with open(f"{etc}/{file}", "a") as f:
                f.write(line + "\n")
    Path(etc, "apparmor.d/pinentry-bio").unlink(missing_ok=True)
    mount("--bind", etc, "/etc")
    subprocess.run(["umount", etc], check=True)
    os.rmdir(etc)
    # Security policies go into the kernel, which is not private. So hide that it has any.
    apparmor, selinux = "/sys/module/apparmor/parameters/enabled", shutil.which("selinuxenabled")
    if os.path.exists(apparmor):
        mount("--bind", "/dev/null", apparmor)
    if selinux:
        mount("--bind", shutil.which("false"), selinux)


def private_dev():
    """A small /dev, so that the real TPM is out of reach."""
    dev = tempfile.mkdtemp(prefix="pbio-dev-")
    mount("-t", "tmpfs", "-o", "mode=755", "tmpfs", dev)
    for name in ("null", "zero", "full", "random", "urandom", "tty"):
        Path(dev, name).touch()
        mount("--bind", f"/dev/{name}", f"{dev}/{name}")
    for name in ("pts", "shm"):
        Path(dev, name).mkdir()
    mount("-t", "devpts", "-o", "newinstance,ptmxmode=0666,mode=600", "devpts", f"{dev}/pts")
    mount("-t", "tmpfs", "-o", "mode=1777", "tmpfs", f"{dev}/shm")
    os.symlink("pts/ptmx", f"{dev}/ptmx")
    os.symlink("/proc/self/fd", f"{dev}/fd")
    mount("--rbind", dev, "/dev")
