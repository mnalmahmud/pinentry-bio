"""Approving, returning, saving and clearing, against a fake Polkit."""
import os
import signal
import time
from pathlib import Path

from helpers import desktop, sandbox
from helpers.agent import CACHE, fake_answers, run, typed
from helpers.desktop import (APPROVED, Agent, DesktopTest, GnuPG, Polkit, SystemLog, bob, check, damage, delete_files, files,
                             git, nevers, program, returns, save, saved_keys, types)
from helpers.sandbox import fake


def setUpModule():
    desktop.prepare()


class Saving(DesktopTest):
    def test_only_the_accepted_passphrase_is_saved(self):
        agent = Agent(pins=["wrong", " p%25 q "], confirms="ok")  # with characters that are easy to lose
        assert agent.getpin() == typed("wrong")
        agent.ask("SETERROR Bad Passphrase (try 2 of 3)")
        assert agent.getpin() == typed(" p%25 q ")
        log = agent.bye()
        assert "SETDESC Save the passphrase for key?%0A" in log
        assert log.index("RESET") < log.index("CONFIRM") < log.index("BYE") and not Polkit.calls()
        [entry] = files()
        content = entry.read_bytes()
        assert content.startswith(b"PBIO\2\3") and b"p% q" not in content and b"wrong" not in content
        returns(" p%25 q ")

    def test_nothing_is_offered_for_other_passphrases(self):
        """Rejected, abandoned, switched, new or uncacheable ones."""
        agent = Agent(pins=["a", "b", "c"])
        agent.getpin()
        for _ in range(2):
            agent.ask("SETERROR Bad")
            agent.getpin()
        agent.bye_unasked()
        for before, after in (([], ["SETERROR Bad"]), ([], ["SETKEYINFO n/OTHER"]), ([], ["RESET"]),
                              (["SETREPEAT Again"], []), (["SETGENPIN x"], []), (["SETKEYINFO --clear"], [])):
            with self.subTest(before=before, after=after):
                agent = Agent(pins=["typed"])
                for line in before:
                    agent.ask(line)
                assert agent.getpin() == typed("typed")
                for line in after:
                    agent.ask(line)
                agent.bye_unasked()
        types(key=None)
        types(options=())
        assert not files() and not Polkit.calls()

    def test_what_gpg_agent_could_not_take_back_is_not_offered(self):
        for pin in ("x" * 256, "a%00b", "bad%zz"):
            types(pin=pin)
        assert not files()

    def test_nothing_is_offered_when_the_agent_just_leaves(self):
        agent = Agent(pins=["typed"])
        agent.getpin()
        agent.process.stdin.close()
        assert agent.process.wait(10) == 0 and "CONFIRM" not in agent.log()
        assert not files()

    def test_not_now_asks_again_and_never_does_not(self):
        # GNOME's pinentry takes two questions.
        for flavor, confirms, kept in (("qt", "cancel", 0), ("qt", "timeout", 0), ("gnome3", "timeout", 0),
                                       ("gnome3", "cancel cancel", 0), ("gnome3", "cancel timeout", 0),
                                       ("qt", "third", 1), ("gnome3", "cancel ok", 1)):
            with self.subTest(flavor=flavor, confirms=confirms):
                agent = Agent(pins=["typed"], confirms=confirms, FAKE_FLAVOR=flavor)
                agent.getpin()
                log = agent.bye()
                assert log.count("CONFIRM") == len(confirms.split())
                # What OK means must be what the question asks.
                assert ("SETDESC Stop asking" in log and "SETOK _Stop asking" in log) == (" " in confirms), log
                assert nevers() == [True] * kept
                if kept:
                    agent = Agent(pins=["typed"])
                    agent.ask("CLEARPASSPHRASE n/KEY")
                    agent.getpin()
                    agent.bye_unasked()
                    assert len(files()) == 1
                    delete_files()

    def test_no_question_without_its_text(self):
        agent = Agent(pins=["typed"], confirms="ok", FAKE_REFUSES="x")
        agent.getpin()
        agent.bye_unasked()
        assert not files()

    def test_gnome_can_save(self):
        save(FAKE_FLAVOR="gnome3")
        returns()

    def test_two_saves_at_once_leave_one(self):
        agents = [Agent(pins=[pin], confirms="ok") for pin in ("one", "two")]
        for agent in agents:
            agent.getpin()
        for agent in agents:
            agent.send("BYE")
        for agent in agents:
            assert agent.process.wait(10) == 0
        assert len(files()) == 1
        agent = Agent()
        assert agent.getpin() in (typed("one"), typed("two"))
        agent.bye()


class Returning(DesktopTest):
    def setUp(self):
        super().setUp()
        save()
        [self.entry] = files()
        self.content = self.entry.read_bytes()

    def test_after_approval_and_noted_in_the_system_log(self):
        log = SystemLog(self)
        # Also when the environment names another bus.
        seen = returns(key="n/KEY", DBUS_SYSTEM_BUS_ADDRESS="unix:path=/nowhere")
        assert "n/KEY" not in seen
        noted = log.next()
        assert noted.endswith(b"]: returning the saved passphrase of key n/KEY to GnuPG") and b" pinentry-bio[" in noted
        assert Polkit.calls() == [APPROVED]

    def test_the_dialog_and_the_log_name_program_and_key(self):
        log = SystemLog(self)
        with git() as owner:
            returns(options=(CACHE, owner))
        assert Polkit.said() == "git commit in /usr/share, started by claude, wants to use your key key"
        assert b" key n/KEY to git commit in /usr/share, started by claude (gpg < git < sh < claude < " in log.next()

    def test_the_dialog_and_the_log_say_that_another_computer_asks(self):
        log = SystemLog(self)
        agent = Agent()
        agent.ask("SETDESC Note: Request from a remote site.%0A%0AUnlock%0A%22Alice%22%0A255-bit")
        assert agent.getpin() == typed("right")
        agent.bye()
        assert Polkit.said() == "GnuPG (Request from a remote site) wants to use your key Alice"
        assert log.next().endswith(b" to GnuPG (Request from a remote site)")

    def test_users_that_the_policy_does_not_list_get_its_own_text(self):
        Polkit.answers("stranger")
        returns()
        assert len(Polkit.calls()) == 2 and not Polkit.said()

    def test_without_approval_the_passphrase_is_typed(self):
        """Also if a rule approves everything: then nobody would notice."""
        for answer, dialogs in (("no", 0), ("always", 0), ("error", 0), ("dismissed", 1), ("challenge", 1)):
            with self.subTest(answer):
                Polkit.answers(answer)
                types()
                assert self.entry.read_bytes() == self.content and len(Polkit.calls()) == dialogs

    def test_a_retry_does_not_ask_polkit_again(self):
        Polkit.answers("dismissed")
        agent = Agent(pins=["wrong", "typed"])
        agent.getpin()
        agent.ask("SETERROR Bad")
        assert agent.getpin() == typed("typed")
        agent.bye_unasked()
        assert len(Polkit.calls()) == 1

    def test_a_typo_later_keeps_the_accepted_entry(self):
        for typo_later in (True, False):
            agent = Agent(pins=["wrong"])
            assert agent.getpin() == typed("right")
            if typo_later:
                assert agent.getpin() == typed("wrong")
            agent.ask("SETERROR Bad Passphrase")
            agent.bye_unasked()
            assert bool(files()) == typo_later

    def test_the_time_limit_closes_the_dialog(self):
        Polkit.answers("hang")
        agent = Agent(pins=["typed"])
        agent.ask("SETTIMEOUT 1")
        start = time.monotonic()
        assert agent.getpin() == typed("typed") and 0.9 < time.monotonic() - start < 4
        Polkit.wait_for("closed")
        agent.bye_unasked()

    def test_locking_the_screen_closes_the_dialog(self):
        Polkit.answers("hang")
        locked = Polkit.folder / "locked"
        self.addCleanup(locked.unlink, missing_ok=True)
        agent = Agent(pins=["typed"])
        agent.send("GETPIN")
        Polkit.wait_for("unlock 1")
        locked.touch()
        Polkit.wait_for("closed")
        assert [agent.process.stdout.readline() for _ in range(2)] == typed("typed")
        assert "the screen is locked" in agent.noted()
        agent.bye_unasked()

    def test_a_disconnect_or_signal_closes_the_dialog(self):
        Polkit.answers("hang")
        for stop in (Agent.disconnect, lambda agent: agent.process.stdout.close(),
                     lambda agent: agent.process.send_signal(signal.SIGINT)):
            Polkit.calls()
            agent = Agent()
            agent.send("GETPIN")
            Polkit.wait_for("unlock 1")
            stop(agent)
            assert agent.process.wait(5) != 0 and "GETPIN" not in agent.log()
            Polkit.wait_for("closed")

    def test_closing_only_the_input_still_gets_the_passphrase(self):
        agent = Agent()
        agent.send("GETPIN")
        agent.process.stdin.close()
        assert agent.process.stdout.readlines() == typed("right"), agent.noted()
        assert agent.process.wait(5) == 0

    def test_without_a_screen_polkit_is_not_asked(self):
        types(DISPLAY="", WAYLAND_DISPLAY="")
        assert not Polkit.calls()

    def test_without_polkit_the_passphrase_is_typed(self):
        desktop.stop(Polkit.process)
        self.addCleanup(Polkit.start)
        types()
        assert "✗ Can't ask for your approval, because Polkit isn't running" in check(DISPLAY=":7")

    def test_other_users_and_other_forms_of_the_key_have_no_entry(self):
        for options in ({"uid": bob}, {"key": "s/KEY"}):
            Agent.declines(**options)
            assert not Polkit.calls()
        assert not files(bob) and files() == [self.entry]

    def test_a_damaged_entry_can_be_replaced(self):
        damage(self.entry)
        agent = Agent(pins=["wrong", "fresh"], confirms="ok")
        assert agent.getpin() == typed("wrong")
        agent.ask("SETERROR Bad")
        agent.getpin()
        agent.bye()
        returns("fresh")

    def test_what_2_0_saved_is_replaced_without_asking_for_approval(self):
        self.entry.write_bytes(b"PBIO\1\3" + self.content[6:])
        agent = Agent(pins=["fresh"], confirms="ok")
        assert agent.getpin() == typed("fresh")
        assert "CONFIRM" in agent.bye() and not Polkit.calls() and files() == [self.entry]
        returns("fresh")

    def test_an_entry_of_another_key_is_not_used(self):
        """Even if somebody gave it the right name."""
        save("other", key="n/OTHER")
        [other] = [file for file in files() if file != self.entry]
        Polkit.calls()
        other.replace(self.entry)
        Agent.declines()
        assert not Polkit.calls()

    def test_never_for_a_damaged_entry_ends_the_approval_prompts(self):
        damage(self.entry)
        agent = Agent(pins=["typed"], confirms="third")
        agent.getpin()
        assert "CONFIRM" in agent.bye() and nevers() == [True]
        Polkit.calls()
        types()
        assert not Polkit.calls()

    def test_broken_settings_turn_it_off(self):
        """They may have meant to allow only a fingerprint. Normal pinentry still learns nothing that would let it save."""
        settings, pinentry = sandbox.config.read_text(), Path(program).with_name("pinentry")
        self.addCleanup(sandbox.config.write_text, settings)
        self.addCleanup(pinentry.unlink)
        sandbox.config.write_text("fingerprint_only = true\nlog_levle = 'warn'\n")
        pinentry.symlink_to(fake)
        system_log = SystemLog(self)
        for key in ("n/KEY", "n/NEW"):
            log = types(key=key, PATH="/usr/local/bin:/usr/bin:/bin").log()
            assert "SETKEYINFO --clear" in log and key not in log and not Polkit.calls()
            assert b": Error: There's a mistake in " in system_log.next()
        assert files() == [self.entry]

    def test_our_messages_reach_the_system_log(self):
        settings, log = sandbox.config.read_text(), SystemLog(self)
        self.addCleanup(sandbox.config.write_text, settings)
        sandbox.config.write_text(settings.replace('"warn"', '"debug"'))
        agent = Agent()
        assert agent.getpin() == typed("right")
        agent.bye_unasked()
        lines = [log.next()]
        while b" returning the saved passphrase of key " not in lines[-1]:
            lines.append(log.next())
        assert b": Debug: asked by " in lines[0], lines

    def test_gnupg_can_clear_an_entry(self):
        agent = Agent(key=None)
        agent.ask("CLEARPASSPHRASE n/OTHER")
        assert files() == [self.entry]
        agent.ask("CLEARPASSPHRASE n/KEY")
        agent.ask("CLEARPASSPHRASE n/KEY")
        assert not files()
        agent.bye()


class WithGnuPG(DesktopTest):
    """The real gpg-agent, restarted before each signature."""

    def setUp(self):
        super().setUp()
        self.gnupg = GnuPG()
        self.addCleanup(self.gnupg.stop)

    def test_saves_and_signs_without_typing(self):
        # A third wrong one ends like a right one, but may not be saved.
        assert self.gnupg.sign("wrong\nwrong\nwrong", "ok") == (False, 3, 0) and not files()
        assert self.gnupg.sign("wrong\nright", "ok") == (True, 2, 1)
        assert len(files()) == 1 and not Polkit.calls()
        assert self.gnupg.sign() == (True, 0, 0)
        said, me = Polkit.said(), Path("/proc/self/comm").read_text().strip()
        assert said.startswith(me) and said.endswith(" wants to use your key test@example.invalid")
        assert Polkit.calls() == [APPROVED]
        Polkit.answers("no")
        assert self.gnupg.sign("right") == (True, 1, 0)

    def test_a_wrong_one_after_a_too_long_one_is_not_saved(self):
        """GnuPG then ends the second failure like a success."""
        assert self.gnupg.sign("x" * 256 + "\nwrong", "ok") == (False, 2, 0) and not files()

    def test_what_gnupg_does_not_check_first_is_not_offered(self):
        """It only passes on the passphrase of a file without a key, right or wrong."""
        secret, user = self.gnupg.root / "secret", self.gnupg.user()
        run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "right", "--output", secret,
            "--symmetric", self.gnupg.root / "message", **user)
        for pin in ("wrong", "right"):
            self.gnupg.stop()
            fake_answers(self.gnupg.root, pin, "ok", desktop.alice)
            run("gpg", "--batch", "--decrypt", secret, ok=pin == "right", **user)
            log = (self.gnupg.root / "log").read_text()
            assert "GETPIN" in log and "CONFIRM" not in log and not files(), log

    def test_an_outdated_passphrase_is_asked_for_again(self):
        """As after changing it, for GPG and SSH."""
        for ssh in (False, True):
            with self.subTest(ssh=ssh):
                assert self.gnupg.sign("right", "ok", ssh=ssh) == (True, 1, 1)
                [entry] = files()
                content = entry.read_bytes()
                key = content[content.index(b"s/" if ssh else b"n/"):][:42].decode()
                entry.unlink()
                save("outdated", key=key)
                # GnuPG allows three tries, and ends a third wrong one like a right one.
                assert self.gnupg.sign("wrong\nwrong", "ok", ssh=ssh) == (False, 2, 0) and not files()
                save("outdated", key=key)
                assert self.gnupg.sign("right", "ok", ssh=ssh) == (True, 1, 1)
                assert self.gnupg.sign(ssh=ssh) == (True, 0, 0)
                delete_files()

    def test_a_request_through_the_socket_for_other_computers(self):
        assert self.gnupg.sign("right", "ok") == (True, 1, 1)
        assert self.gnupg.sign(remote=True) == (True, 0, 0)
        said = Polkit.said()
        assert said.endswith(" (Request from a remote site) wants to use your key test@example.invalid") \
            or said.endswith(" (Request from a remote site), wants to use your key test@example.invalid"), said

    def test_the_dialog_names_the_branch_and_the_commit(self):
        """With the real git, which writes them down before it signs."""
        assert self.gnupg.sign("right", "ok") == (True, 1, 1)
        shop, extra = self.gnupg.root / "shop", self.gnupg.root / "extra"
        options = ("user.name=Alice", "user.email=a@b.c", "user.signingkey=test@example.invalid")
        git = ["git", *(word for option in options for word in ("-c", option)), "-C"]
        run("git", "init", "--quiet", "--initial-branch=main", shop, **self.gnupg.user())

        def said(folder, *arguments):
            self.gnupg.stop()
            run(*git, folder, *arguments, **self.gnupg.user())
            assert Polkit.calls() == [APPROVED]
            first, _, work = Polkit.said().partition("\n\n")
            assert first.startswith(f"git {arguments[0]} in {folder}"), first
            return work

        commit = ("commit", "-S", "--quiet", "--allow-empty", "-m")
        assert said(shop, *commit, "Fix the <login>\n\nMore about it") == "On main: Fix the (login)"
        run(*git, shop, "worktree", "add", "--quiet", "-b", "other", extra, **self.gnupg.user())
        assert said(extra, *commit, "Try it") == "On other: Try it"
        assert said(shop, "tag", "-s", "v1", "-m", "Version 1") == "On main"
        run(*git, shop, "checkout", "--quiet", "--detach", **self.gnupg.user())
        assert said(shop, *commit, "Between") == "Commit message: Between"

    def test_the_same_key_for_ssh_is_kept_apart(self):
        assert self.gnupg.sign("right", "ok") == (True, 1, 1)
        assert self.gnupg.sign("wrong\nright", "ok", ssh=True) == (True, 2, 1)
        assert not Polkit.calls()
        assert self.gnupg.sign(ssh=True) == (True, 0, 0)
        said, me = Polkit.said(), Path("/proc/self/comm").read_text().strip()
        assert said.startswith(me) and " wants to use your key " in said
        assert len(Polkit.calls()) == 1 and len(files()) == 2
        listed = saved_keys().splitlines()[1:]
        assert [line.split()[1] for line in listed] == ["SSH", "GPG"] and "test@example.invalid " in listed[1], listed
        Polkit.answers("no")
        assert self.gnupg.sign("right", ssh=True) == (True, 1, 0)
