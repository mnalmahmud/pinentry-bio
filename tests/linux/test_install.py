"""install.sh and the protected folder."""
import grp
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from helpers import agent, sandbox
from helpers.agent import repo, run
from helpers.sandbox import alice, as_user, binary, bob, check, config, mode, mount, policies, program, readable, state

carol = 64003  # only getent knows this one
own, elsewhere = state / str(alice), Path("/var/lib/elsewhere")
policy = policies / "io.github.mnalmahmud.pinentry-bio.policy"
PR_SET_NO_NEW_PRIVS = 38
NO_NEW_PRIVS = ("python3", "-c", "import ctypes, os, sys; "
                f"assert ctypes.CDLL(None).prctl({PR_SET_NO_NEW_PRIVS}, 1, 0, 0, 0) == 0; "
                "os.execv(sys.argv[1], sys.argv[1:])")
accounts = {}


def setUpModule():
    sandbox.enter()
    for name in ("group", "gshadow"):
        path = Path("/etc", name)
        accounts[path] = path.read_text()


def install(*arguments, ok=True):
    return run(repo / "install.sh", *arguments, ok=ok)


def group():
    return grp.getgrnam("pinentry-bio").gr_gid


class Agent(agent.Agent):
    """One that is held open, so that it can be examined."""

    def __init__(self, uid=alice, *arguments, prefix=(), **env):
        folder = tempfile.mkdtemp(prefix="pbio-")
        os.chown(folder, uid, uid)
        super().__init__(*prefix, program, *arguments, folder=folder, key=None, options=(),
                         **as_user(uid, FAKE_DIR=folder, **env))

    def end(self):
        """What it wrote to its log."""
        self.bye()
        return self.noted()


class InstallTest(unittest.TestCase):
    """Freshly installed for each test."""

    def setUp(self):
        self.addCleanup(self.clean)
        self.output = sandbox.install()

    def clean(self):
        for path in (state, elsewhere, config.parent, program.parent):
            path.unlink() if path.is_symlink() else shutil.rmtree(path, ignore_errors=True)
        policy.unlink(missing_ok=True)
        for path, text in accounts.items():
            path.write_text(text)


class Installing(InstallTest):
    def add_entry(self):
        Agent().end()  # makes the folder
        entry = own / "entry"
        entry.write_text("PBIOsecret = 1\n")
        os.chown(entry, alice, alice)
        entry.chmod(0o600)
        return entry

    def test_rights(self):
        assert "SELinux module" not in self.output, "changed the real system"
        assert mode(program) == (0o2755, 0, group()) and mode(state) == (0o1770, 0, group())
        assert mode(policy)[0] == 0o644
        assert "Other programs can't read your saved passphrases" in check(ok=False)  # no Polkit in this test

    def test_whoever_installs_it_may_name_programs(self):
        """Also if the list of accounts leaves them out, as it does "nobody" here."""
        for installer, extra in (("SUDO_USER", "nobody"), ("DOAS_USER", "nobody"), ("SUDO_USER", "alice"), ("SUDO_USER", "?")):
            run("sh", repo / "install.sh", binary, env={**os.environ, "SUDO_USER": "", installer: extra})
            text = policy.read_text()
            assert text.count("unix-user:65534<") == (extra == "nobody") and text.count(f"unix-user:{alice} ") == 1, text
        install(binary)

    def test_a_system_that_is_too_old(self):
        with tempfile.TemporaryDirectory() as work:
            script, text = Path(work, "install.sh"), (repo / "install.sh").read_text()
            script.write_text(text.replace("PATH=/usr/sbin", f"PATH={work}:/usr/sbin", 1))
            for system, version, works in (("Darwin", "14.9", False), ("Darwin", "15.1", True), ("Darwin", "26.1.2", True),
                                           ("FreeBSD", "15.1-RELEASE", False), ("FreeBSD", "15.10-RELEASE-p1", True),
                                           ("FreeBSD", "9.9-RELEASE", False), ("FreeBSD", "16.0-CURRENT", True)):
                for name, answer in (("sw_vers", f"echo {version}"), ("uname", f'[ "$1" = -s ] && echo {system} || echo {version}')):
                    fake = Path(work, name)
                    fake.write_text(f"#!/bin/sh\n{answer}\n")
                    fake.chmod(0o755)
                expected = "there is no download for" if works else "Nothing was changed"  # its computer is unknown too
                assert expected in run("sh", script, ok=False), (system, version)

    def test_a_prefix_that_the_policies_would_not_match(self):
        def ask(prefix, ok):  # it gets as far as reading the prefix, and then changes nothing
            return run("sh", repo / "install.sh", "/nowhere", ok=ok, env={**os.environ, "PREFIX": prefix})
        assert "there is no program to install" in ask("/usr/local/", False)
        for bad in ("/usr//local", "/usr/local//", "/opt/a+b", "/opt/a b"):
            assert "PREFIX can only have" in ask(bad, False), bad
        assert "full path" in ask("usr", False)
        install_to = {**os.environ, "PREFIX": "/usr/local/"}
        assert f"    {program} --check" in run("sh", repo / "install.sh", binary, env=install_to)

    def test_an_upgrade_keeps_entries_and_settings(self):
        """But an extra name for the old program loses its rights."""
        entry, before, old = self.add_entry(), config.read_text(), program.with_name("old")
        os.link(program, old)
        install(binary)
        assert entry.exists() and config.read_text() == before
        assert mode(old)[0] == 0o755 and mode(program)[0] == 0o2755

    def test_uninstall_keeps_entries_and_purge_does_not(self):
        entry, old = self.add_entry(), program.with_name("old")
        os.link(program, old)
        install("--uninstall")
        assert not program.exists() and not policy.exists() and entry.exists() and config.exists()
        assert mode(old)[0] == 0o755
        run(repo / "install.sh", binary.name, cwd=binary.parent)
        assert entry.exists()
        install("--purge")
        assert not any(path.exists() for path in (program, state, config.parent))
        assert "pinentry-bio" not in Path("/etc/group").read_text()

    def test_a_system_whose_usr_cannot_be_changed(self):
        """Such as Fedora Silverblue. Only a newer Polkit looks elsewhere."""
        install("--purge")
        pkaction, other = shutil.which("pkaction"), Path("/usr/local") / policy.relative_to("/usr")
        answer = Path("/tmp/pkaction")
        answer.touch(0o755)
        mount("--bind", answer, pkaction)
        self.addCleanup(run, "umount", pkaction)
        mount("-t", "tmpfs", "-o", "ro", "tmpfs", "/usr/share")
        self.addCleanup(run, "umount", "/usr/share")
        for version in ("0.120", "125"):
            answer.write_text(f"#!/bin/sh\necho pkaction version {version}\n")
            assert "needs Polkit 126 or newer" in install(binary, ok=False) and not state.exists()
        answer.write_text("#!/bin/sh\necho pkaction version 126\n")
        install(binary)
        assert mode(other)[0] == 0o644 and mode(program)[0] == 0o2755
        install("--purge")
        assert not other.exists()

    def test_downloading_a_release(self):
        install("--purge")
        url = agent.make_release(f"linux-{os.uname().machine}", binary, repo / "install.sh", repo / "assets")
        assert "Installed pinentry-bio " in agent.install_from_pipe(url)
        assert mode(program)[0] == 0o2755 and mode(state)[0] == 0o1770
        assert "You already had this version" in agent.install_from_pipe(url)
        program.write_text("#!/bin/sh\necho pinentry-bio 0.9\n")
        assert "Upgraded pinentry-bio from 0.9 to " in agent.install_from_pipe(url)
        agent.install_from_pipe(url, "--uninstall")
        assert not program.exists() and state.exists()
        folder = Path(url.removeprefix("file://"))
        [archive] = folder.glob("*.tar.gz")
        with open(archive, "ab") as file:
            file.write(b"x")
        assert "the download is damaged" in agent.install_from_pipe(url, ok=False)
        (folder / "SHA256SUMS").write_text("")
        assert "the download is damaged" in agent.install_from_pipe(url, ok=False)
        archive.unlink()
        assert "can't download" in agent.install_from_pipe(url, ok=False) and not program.exists()
        assert not [path for path in Path("/tmp").glob("tmp.*") if (path / "SHA256SUMS").exists()]

    def test_an_empty_folder_is_taken_over(self):
        """As after going back to a btrfs snapshot."""
        install("--purge")
        state.mkdir()
        install(binary)
        assert mode(state)[0] == 0o1770

    def test_only_pinentry_bio_gets_in(self):
        """Even though alice owns the folder."""
        entry = self.add_entry()
        for uid in (alice, bob):
            for command in (("ls", state), ("ls", own), ("cat", entry), ("rm", "-rf", own)):
                run(*command, ok=False, **as_user(uid))
        assert entry.exists()
        # Settings cannot be used to read an entry, directly or through a link.
        link = Path("/usr/local/share/link")
        link.symlink_to(entry)
        self.addCleanup(link.unlink)
        for path in (entry, link):
            output = run(program, "--config", path, "--check", ok=None, **as_user())
            assert "Permission denied" in output and "secret" not in output


class Starting(InstallTest):
    def test_keeps_no_rights_and_passes_none_on(self):
        agent = Agent(DBUS_SYSTEM_BUS_ADDRESS="unix:path=/evil", TSS2_TCTI="evil", OPENSSL_CONF="/evil", KEPT="1")
        child = (agent.folder / "pid").read_text()
        for pid in (agent.process.pid, child):
            assert f"Gid:\t{alice}\t{alice}\t{alice}\t{alice}\n" in Path(f"/proc/{pid}/status").read_text()
        limits = Path(f"/proc/{agent.process.pid}/limits").read_text()
        assert [line for line in limits.splitlines() if line.startswith("Max core")][0].split()[4:6] == ["0", "0"]
        assert not readable(agent.process.pid, alice)
        assert readable(child, alice)  # shows that the line above means something
        environment = Path(f"/proc/{child}/environ").read_text()
        assert "KEPT=1" in environment and "evil" not in environment
        assert not agent.end()

    def test_makes_a_folder_for_each_user(self):
        for uid in (alice, bob):
            Agent(uid).end()
            assert mode(state / str(uid))[:2] == (0o700, uid)

    def test_an_account_that_only_getent_knows(self):
        """As from sssd. It gets no rights of ours either."""
        assert "no account name" in check(carol, ok=False)
        getent, answer = "/usr/bin/getent", Path("/tmp/getent")
        answer.write_text(f"""#!/bin/sh
[ "$(id -G)" = {carol} ] && [ -z "$KEPT" ] && [ "$*" = "passwd {carol}" ] && echo carol:x:{carol}:{carol}::/nonexistent:/bin/sh
""")
        answer.chmod(0o755)
        mount("--bind", answer, getent)
        self.addCleanup(run, "umount", getent)
        assert "Other programs can't read" in check(carol, KEPT="1")
        assert mode(state / str(carol))[:2] == (0o700, carol)
        # A server that does not answer may not keep the passphrase window away for long.
        answer.write_text("#!/bin/sh\nsleep 20\n")
        start = time.monotonic()
        slow = Agent(carol)
        assert 2 < time.monotonic() - start < 6, "asked for too long, or more than once"
        assert "no account name" in slow.end()


class Refusing(InstallTest):
    """Whatever is unsafe is refused, and normal pinentry still opens."""

    def refused(self, expected, uid=alice, **options):
        assert expected in check(uid, ok=False, **options)
        # Without real root, /root cannot be searched for a configuration.
        arguments = ("--config", config) if uid == 0 else ()
        assert expected in Agent(uid, *arguments, **options).end()

    def test_root(self):
        self.refused("root is never served", uid=0)
        assert not (state / "0").exists()

    def test_without_the_groups_rights(self):
        self.refused("isn't fully installed", prefix=NO_NEW_PRIVS)
        mount("-o", "remount,nosuid", "/usr/local")
        self.addCleanup(mount, "-o", "remount,suid", "/usr/local")
        self.refused("has the nosuid option")

    def test_an_unsafe_folder_of_the_user(self):
        Agent().end()
        own.chmod(0o755)
        self.refused("unsafe owner or permissions")
        own.chmod(0o700)
        os.chown(own, bob, bob)
        self.refused("can't open")
        os.chown(own, alice, alice)
        moved = own.rename(state / "moved")
        own.symlink_to(moved)
        self.refused("can't open")

    def test_an_unsafe_folder_for_all(self):
        Agent().end()
        state.chmod(0o1777)
        self.refused("unsafe owner or permissions")
        assert f"mv {state} {state}.old" in install(binary, ok=False) and own.is_dir()
        state.chmod(0o1770)
        state.rename(elsewhere)
        self.refused("can't open")
        state.symlink_to(elsewhere)
        self.refused("can't open")
        assert "Nothing was changed" in install(binary, ok=False) and state.is_symlink()

    def test_a_member_of_our_group(self):
        groups = Path("/etc/group")
        line = f"pinentry-bio:x:{group()}:"
        groups.write_text(groups.read_text().replace(line, line + "alice"))
        self.refused("is in the group pinentry-bio")
        assert "saved for alice until" in install(binary)

    def test_a_mistake_in_the_settings(self):
        config.write_text("disabled = false\n")
        assert f"✗ There's a mistake in {config}, line 1\n" in check(ok=False)


class TpmDevice(InstallTest):
    """Plain files stand in for devices, because only real root may make those; system/linux.py
    makes one. The tools, and FreeBSD itself, are simulated."""

    def setUp(self):
        super().setUp()
        tools = program.parent
        for name, text in (("pw", 'groupadd --system "$2"'), ("service", 'echo "$@" >>/tmp/services'),
                           ("mknod", 'echo "$@" >>/tmp/devices; touch "$3"; chmod "$2" "$3"')):
            (tools / name).write_text(f"#!/bin/sh\n{text}\n")
            (tools / name).chmod(0o755)
        self.text = ((repo / "install.sh").read_text().replace("PATH=", f"PATH={tools}:", 1)  # before the real ones
                     .replace('$(cd "$(dirname "$0")" && pwd)', str(repo)))
        self.script = Path("/usr/local/share/install.sh")
        self.addCleanup(self.script.unlink)

    def test_stopping_it_leaves_no_copy_behind(self):
        copy = program.parent / "cp"
        copy.write_text('#!/bin/sh\n/bin/cp "$@"\nkill -TERM $PPID\n')
        copy.chmod(0o755)
        self.addCleanup(copy.unlink)
        self.script.write_text(self.text)
        for shell in filter(shutil.which, ("sh", "dash")):
            run(shell, self.script, binary, ok=False)
            assert not list(program.parent.glob("*.new.*")), shell

    def test_linux_gets_a_second_device_file_for_our_group(self):
        self.script.write_text(self.text)
        tpm, device = Path("/dev/tpmrm0"), Path("/dev/pinentry-bio-tpm")
        rule = Path("/etc/udev/rules.d/70-pinentry-bio.rules")
        tpm.touch()
        self.addCleanup(tpm.unlink)
        os.chown(tpm, 0, alice)
        tpm.chmod(0o640)
        for _ in range(2):
            assert "Warning" not in run("sh", self.script, binary)
            assert mode(device) == (0o660, 0, group()) and mode(tpm) == (0o640, 0, alice)
        assert Path("/tmp/devices").read_text() == f"-m 660 {device} c 0 0\n"
        assert f"mknod -m 660 {device} c %M %m && chgrp pinentry-bio {device}" in rule.read_text()
        checked = agent.attempt("udevadm", "verify", rule)
        assert checked.returncode == 0 or "Unknown command" in checked.stdout, checked.stdout
        run("sh", self.script, "--purge")
        assert not rule.exists() and not device.exists() and mode(tpm) == (0o640, 0, alice)

    def test_freebsd_gives_the_device_to_our_group(self):
        self.script.write_text(self.text.replace("$(uname -s)", "FreeBSD").replace("$(uname -r)", "15.2-RELEASE"))
        os.makedirs("/var/db", exist_ok=True)
        mount("-t", "tmpfs", "tmpfs", "/var/db")
        self.addCleanup(run, "umount", "/var/db")
        devfs = Path("/etc/devfs.conf")
        devfs.write_text("link cd0 cdrom")  # without an end of the line
        self.addCleanup(devfs.unlink)
        ours = "own tpm0 root:pinentry-bio # pinentry-bio\nperm tpm0 0660 # pinentry-bio\n"
        for _ in range(2):
            run("sh", self.script, binary)
            assert devfs.read_text() == "link cd0 cdrom\n" + ours
        assert Path("/tmp/services").read_text() == "devfs restart\n"
        grep = program.parent / "grep"  # fails as on a full disk
        grep.write_text('#!/bin/sh\n[ "$1" != -v ] || exit 2\nexec /bin/grep "$@"\n')
        grep.chmod(0o755)
        assert "can't change /etc/devfs.conf" in run("sh", self.script, "--uninstall")
        assert devfs.read_text() == "link cd0 cdrom\n" + ours and not list(devfs.parent.glob("devfs.conf.*"))
        grep.unlink()
        run("sh", self.script, "--uninstall")
        assert devfs.read_text() == "link cd0 cdrom\n"
        devfs.write_text("own tpm0 _tss:_tss\n")
        assert "gives tpm0 to something else" in run("sh", self.script, binary)
        assert devfs.read_text() == "own tpm0 _tss:_tss\n"
