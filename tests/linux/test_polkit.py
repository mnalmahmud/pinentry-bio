"""The real Polkit: its dialog names the program and the key. Only the dialog program is ours."""
import ast
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from helpers import desktop
from helpers.agent import CACHE, tests, typed, wait_until, works
from helpers.desktop import Agent, DesktopTest, alice, as_user, bob, check, git, returns, save, types
from helpers.machine import approve_all
from helpers.sandbox import policies

PING = ["dbus-send", "--system", "--print-reply", "--dest=org.freedesktop.PolicyKit1", "/",
        "org.freedesktop.DBus.Peer.Ping"]
policy = policies / "io.github.mnalmahmud.pinentry-bio.policy"


def setUpModule():
    desktop.prepare(polkit=False)


class RealPolkit(DesktopTest):
    def start(self):
        self.polkit = subprocess.Popen([Path("/usr/lib/polkit-1/polkitd"), "--no-debug"], stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
        self.addCleanup(desktop.stop, self.polkit)
        wait_until(lambda: works(*PING))

    def shown(self, **env):
        """What the dialog says when a saved passphrase is needed."""
        with git(**env) as owner:
            agent = Agent(pins=["typed"], options=(CACHE, owner))
            agent.ask("SETDESC Unlock:%0A%22$(user) <a@b.c>%22%0A255-bit key, ID 12AB,%0Acreated today")
            dialog = subprocess.Popen([sys.executable, "-c", (tests / "fakes/dialog.py").read_text(), str(agent.process.pid)],
                                      stdout=subprocess.PIPE, text=True, **as_user())
            self.addCleanup(desktop.stop, dialog)
            assert dialog.stdout.readline() == "ready\n"
            assert agent.getpin() == typed("typed")
            agent.bye_unasked()
        return ast.literal_eval(dialog.stdout.readline())

    def test_the_dialog_names_program_and_key(self):
        text = policy.read_text()
        assert f"unix-user:{alice} unix-user:{bob}<" in text and "unix-user:65534" not in text
        self.start()
        save()
        assert self.shown() == "git commit in /usr/share, started by claude, wants to use your key $(user) (a@b.c)"
        with tempfile.TemporaryDirectory() as work:
            os.chmod(work, 0o755)
            Path(work, ".git").mkdir()
            Path(work, ".git/HEAD").write_text("ref: refs/heads/main\n")
            Path(work, ".git/COMMIT_EDITMSG").write_text("Fix $(user) <b>\n")
            first, second = self.shown(WORK=work).split("\n\n")
        assert first.startswith("git commit in /tmp/") and second == "On main: Fix $(user) (b)"

    def test_a_rule_that_approves_everything_does_not(self):
        rule = Path("/usr/local/share/polkit-1/rules.d/10-test.rules")  # it cannot read our copy of /etc
        rule.parent.mkdir(parents=True, exist_ok=True)
        self.addCleanup(rule.unlink)
        rule.write_text("polkit.addRule(function() { return polkit.Result.YES; });")
        self.start()
        save()
        types()
        assert "approves every use without asking" in check()
        approve_all(rule)  # what the tests on real systems use
        desktop.stop(self.polkit)
        self.start()
        for _ in range(2):
            returns()
            assert "✓ Your system can ask for your approval" in check()

    def test_someone_who_came_after_the_installation_gets_the_policys_text(self):
        text = policy.read_text()
        self.addCleanup(policy.write_text, text)
        policy.write_text(text.replace(f" unix-user:{alice}", ""))
        self.start()
        save()
        assert self.shown() == "GnuPG wants to use your saved passphrase"
