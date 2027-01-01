"""--check, --list, --forget, --forget-all, and starting it in a terminal."""
import os
import tempfile
from pathlib import Path

from helpers import desktop
from helpers.agent import in_terminal, run
from helpers.desktop import (Agent, DesktopTest, Polkit, SystemLog, alice, as_user, bob, files, forget, program, returns, save,
                             saved_keys, state, types)

GRIP = "0123456789ABCDEF0123456789ABCDEF01234567"
OURS = f"pinentry-program {program}\n"


def setUpModule():
    desktop.prepare()


class Check(DesktopTest):
    def setUp(self):
        super().setUp()
        self.home = Path(tempfile.mkdtemp(prefix="pbio-"))
        self.home.chmod(0o755)
        self.conf = self.home / "gpg-agent.conf"
        SystemLog(self)

    def check(self, expected, healthy, settings=OURS, answer="yes", **env):
        self.conf.write_text(settings)
        Polkit.answers(answer)
        return self.run_check(expected, healthy, **env)

    def run_check(self, expected, healthy, **env):
        output = desktop.check(ok=healthy, **{"GNUPGHOME": str(self.home), "DISPLAY": ":7", **env})
        assert expected in output, output
        assert ("✗ " in output) != healthy and ("Everything works\n" in output) == healthy, output
        return output

    def test_everything_works(self):
        """It asks nobody and saves nothing."""
        output = self.check("✓ GnuPG uses pinentry-bio", True)
        assert "again for 10 minutes, or up to 2 hours" in output and "default-cache-ttl" not in output
        assert "• No fingerprint reader" in output and "No screen" not in output
        assert Polkit.calls() == ["io.github.mnalmahmud.pinentry-bio.unlock 0 True"]
        assert not files()

    def test_no_screen_is_no_problem(self):
        self.check("No screen here", True, DISPLAY="")

    def test_no_system_log(self):
        Path("/dev/log").unlink()
        self.check("✗ There is no system log", False)

    def test_gnupg_settings(self):
        self.check("again for 400 days.\n    To make that 10 minutes, put `default-cache-ttl 600`", True,
                   OURS + "default-cache-ttl 34560000\nmax-cache-ttl 34560000\n")
        self.check(f"✗ GnuPG doesn't use pinentry-bio yet. Add this to {self.conf}:\n        {OURS}", False, "")
        self.check("✗ GnuPG uses /bin/true instead of pinentry-bio.", False, "pinentry-program /bin/true\n")
        self.check("Because of `no-allow-external-cache`", False, OURS + "no-allow-external-cache\n")
        self.check("Because of `ignore-cache-for-signing`", False, OURS + "ignore-cache-for-signing\n")

    def test_unreadable_gnupg_settings(self):
        """As when SELinux refuses."""
        self.conf.write_text(OURS)
        self.conf.chmod(0)
        self.run_check(f"✗ Can't tell whether GnuPG uses pinentry-bio, because {self.conf} can't be read", False)

    def test_a_users_gnupg_settings_replace_the_systems(self):
        system = Path("/etc/gnupg/gpg-agent.conf")
        system.parent.mkdir(exist_ok=True)
        self.addCleanup(system.unlink)
        system.write_text(OURS)
        self.check("✓ GnuPG uses pinentry-bio", True, "")
        self.check("✗ GnuPG uses /bin/true instead of pinentry-bio.", False, "pinentry-program /bin/true\n")

    def test_polkits_answers(self):
        self.check("which program wants which key, install pinentry-bio again", True, answer="stranger")
        self.check("approves every use without asking", False, answer="always")
        self.check("always refuses", False, answer="no")
        self.check("isn't fully installed. Install Polkit", False, answer="error")

    def test_in_a_terminal_it_works_like_normal_pinentry(self):
        user = as_user(FAKE_DIR=tempfile.mkdtemp(prefix="pbio-"))
        os.chown(user["env"]["FAKE_DIR"], alice, alice)
        hint, *replies = in_terminal(program, answer="GETPIN\nBYE", **user).splitlines()
        assert "pinentry-bio --help" in hint, hint
        assert replies == ["OK ready", "S STATUS kept", "D a%25b", "OK", "OK closing", "# last words"], replies
        assert "OK ready" in in_terminal(program, "--display", ":0", answer="BYE", **user)
        assert "unknown option --lits" in run(program, "--check", "--lits", ok=False)
        assert run(program, "--version").startswith("pinentry-bio (pinentry) ")


class Saved(DesktopTest):
    """--list, --forget and --forget-all."""

    def never(self, key):
        agent = Agent(key=key, pins=["typed"], confirms="third")
        agent.getpin()
        agent.bye()

    def fill(self):
        for key in ("n/KEY", f"n/{GRIP}"):
            save(key=key)
        self.never(f"s/{GRIP}")
        assert len(files()) == 3

    def test_nothing_saved(self):
        assert forget() == saved_keys() == "Nothing is saved\n"

    def test_only_after_typing_yes_in_a_terminal(self):
        self.fill()
        assert "terminal" in run(program, "--forget-all", ok=False, **as_user())
        assert "--forget <KEY>" in in_terminal(program, "--forget", ok=False, answer="yes", **as_user())
        for answer in ("no", "", "y"):
            assert "2 saved passphrases and 1 \"Never" in forget(answer=answer, ok=False)
        assert len(files()) == 3

    def test_one_key(self):
        """In every form by its keygrip, or by one full identifier."""
        self.fill()
        for key in ("alice", GRIP[1:], GRIP + "0", ""):
            assert "nothing saved has that name or keygrip" in forget(key, ok=False)
        assert "Nothing is saved for this key" in forget("F" * 40)
        assert len(files()) == 3
        assert "1 saved passphrase and 1 \"Never" in forget(GRIP.lower())
        assert len(files()) == 1
        assert "This deletes 1 saved passphrase. Your GPG keys stay." in forget("n/KEY")
        assert not files()

    def test_list(self):
        """By the name in GnuPG's window, and only one's own."""
        save("bobs", uid=bob)
        self.fill()
        assert saved_keys() == (
            "NAME  TYPE  SAVED  KEYGRIP\n"
            f"key   GPG   yes    {GRIP}\n"
            "key   GPG   yes    n/KEY\n"
            f"key   SSH   never  {GRIP}\n"
        )
        assert "root is never served" in saved_keys(uid=0, ok=False)

    def test_forget_by_name(self):
        self.fill()
        output = forget("KE", answer="no", ok=False)
        assert "This deletes 2 saved passphrases and 1 \"Never" in output and f"key   SSH   never  {GRIP}" in output
        assert len(files()) == 3
        forget("KE")
        assert not files() and not files(names=True)

    def test_without_its_name(self):
        """A key is still listed and can be used if the file with its name is gone or changed."""
        save()
        [name] = files(names=True)
        for wrong in (None, b"", b"n/OTHER\nkey", b"\xff"):
            name.unlink() if wrong is None else name.write_bytes(wrong)
            assert saved_keys().split()[4:] == ["(no", "name)", "?", "yes"]
            assert "nothing saved has that name" in forget("no name", ok=False)
        returns()
        forget()
        assert not files() and not files(names=True)

    def test_a_rejected_passphrase_takes_its_name_along(self):
        save()
        self.never("n/OTHER")
        for key in ("n/KEY", "n/OTHER"):
            agent = Agent(key=key)
            agent.ask(f"CLEARPASSPHRASE {key}")
            agent.bye()
        assert saved_keys().endswith("KEYGRIP\nkey   GPG   never  n/OTHER\n") and len(files(names=True)) == 1

    def test_never_is_undone(self):
        self.never("n/KEY")
        types()
        assert "This deletes 1 \"Never\" choice. Your" in forget() and not files()
        save()  # it is offered again

    def test_everything_but_only_of_this_user(self):
        """Also what cannot be read, such as a former account's or unfinished files."""
        save("bobs", uid=bob)
        theirs = [file.read_bytes() for file in files(bob)]
        save()
        name = files()[0].name
        for name, content in ((name, b"PBIO\1\3former"), (name + ".77.new", b""), ("f" * 64, b"junk")):
            path = state / str(alice) / name
            path.write_bytes(content)
            os.chown(path, alice, alice)
        forget()
        assert not files() and not files(names=True) and [file.read_bytes() for file in files(bob)] == theirs

    def test_not_for_root_and_not_without_the_group(self):
        assert "root is never served" in forget(uid=0, ok=False)
        save()
        self.addCleanup(os.chmod, program, 0o2755)
        os.chmod(program, 0o755)
        assert "isn't fully installed" in forget(ok=False) and len(files()) == 1
