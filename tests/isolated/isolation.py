"""Real users and group rights in private mounts, so that the system is not changed.

Importing this restarts the test in a private mount namespace. Without root it also
uses a user namespace, which needs entries in /etc/subuid. Linux only.
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parents[2]
if os.environ.get("PBIO_ISOLATED") != "1":
    options = [] if os.getuid() == 0 else ["--user", "--map-root-user", "--map-auto"]
    os.environ["PBIO_ISOLATED"] = "1"
    os.execvp("unshare", ["unshare", *options, "--mount", sys.executable, *sys.argv])

binary = Path(sys.argv[1] if len(sys.argv) > 1 else repo / "target/debug/pinentry-bio").resolve()
state = Path("/var/lib/pinentry-bio")
policies = Path("/usr/share/polkit-1/actions")
program = "/usr/local/bin/pinentry-bio"
fake = "/usr/local/share/fake_pinentry.py"
alice, bob = 4001, 4002


def run(*args, uid=0, prefix=(), **env):
    clean = {k: v for k, v in os.environ.items() if k not in ("SUDO_USER", "DOAS_USER")}
    return subprocess.run([*prefix, *map(str, args)], user=uid, group=uid, extra_groups=[], cwd="/",
                          env={**clean, **env}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, timeout=30)


class Session:
    """A running pinentry-bio, held open so that it can be examined."""

    def __init__(self, uid, *args, prefix=(), **env):
        self.dir = tempfile.mkdtemp(prefix="pbio-")
        os.chown(self.dir, uid, uid)
        self.errors = tempfile.TemporaryFile("w+")
        self.process = subprocess.Popen(
            [*prefix, program, *args], user=uid, group=uid, extra_groups=[], cwd="/",
            env={**os.environ, "FAKE_DIR": self.dir, **env}, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errors)
        greeting = self.process.stdout.readline()
        if greeting != "OK ready\n":
            self.process.wait(10)
            self.errors.seek(0)
            raise AssertionError(greeting + self.errors.read())
        self.ask("NOP")  # startup is over once a command is answered
        self.child = Path(self.dir, "pid").read_text()

    def ask(self, line):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        assert self.process.stdout.readline().startswith("OK")

    def end(self):
        self.ask("BYE")
        self.process.stdin.close()
        assert self.process.wait(10) == 0
        self.process.stdout.close()
        shutil.rmtree(self.dir)
        self.errors.seek(0)
        with self.errors:
            return self.errors.read()


def mode(path):
    info = os.lstat(path)
    return stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid


def readable(pid, uid):
    return run("cat", f"/proc/{pid}/environ", uid=uid).returncode == 0


def private_mounts():
    mount = lambda *args: subprocess.run(["mount", *args], check=True)
    mount("-t", "tmpfs", "-o", "mode=1777", "tmpfs", "/tmp")
    tempfile.tempdir = "/tmp"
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
    # Security policies go into the kernel, which is not private. So hide that it has any.
    apparmor, selinux = "/sys/module/apparmor/parameters/enabled", shutil.which("selinuxenabled")
    if os.path.exists(apparmor):
        mount("--bind", "/dev/null", apparmor)
    if selinux:
        mount("--bind", shutil.which("false"), selinux)
    subprocess.run(["umount", etc], check=True)
    os.rmdir(etc)
    for path in ("/var/lib", "/usr/local", str(policies), "/run/dbus"):
        os.makedirs(path, exist_ok=True)
        mount("-t", "tmpfs", "-o", "mode=755", "tmpfs", path)
    # A small /dev, so that the real TPM is out of reach.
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
    Path("/usr/local/share").mkdir()
    shutil.copy(repo / "tests/fake_pinentry.py", fake)
    os.chmod(fake, 0o755)  # the checkout can be private


for name in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "GNUPGHOME"):  # never real
    os.environ.pop(name, None)
os.umask(0o022)  # sudo may give a stricter one, and other users must reach our files
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"  # directories every test user can search
private_mounts()
