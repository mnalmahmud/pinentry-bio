"""Asking the fingerprint reader directly, with a fake reader and a fake desktop."""
import signal
import time

from helpers import desktop, sandbox
from helpers.agent import typed, wait_until
from helpers.desktop import Agent, DesktopTest, Polkit, check, drain, files, forget, returns, save, shared, types

folder = shared / "reader"
script, log = folder / "script", folder / "log"


def shows(title, finger="", replaces=7):
    return (f"Notify {replaces} {title}: GnuPG wants to use your key key{finger}  To type the passphrase instead, "
            "close this. ['type', 'Type passphrase'] dialog-warning-auth")


TOUCH = shows("Touch the fingerprint reader", replaces=0)
AGAIN = shows("Not recognized. Try again.")
START, STOP = "VerifyStart any", "VerifyStop"


def setUpModule():
    desktop.prepare(session_bus=True)
    folder.mkdir()
    desktop.start_fake("fprintd.py", folder, "reader", "desktop")


def noted():
    return drain(log).splitlines()


class FingerprintOnly(DesktopTest):
    """Polkit would approve in all of these, but it also accepts the password."""

    def setUp(self):
        super().setUp()
        script.write_text("verify-match")
        settings = sandbox.config.read_text()
        self.addCleanup(sandbox.config.write_text, settings)
        self.set = lambda on: sandbox.config.write_text(settings + f"fingerprint_only = {on}\n".lower())
        self.set(True)
        noted()

    def needs_a_finger(self):
        script.write_text("verify-no-match " * 3)
        types()
        script.write_text("verify-match")
        returns()
        assert noted().count(START) == 4 and not Polkit.calls()

    def test_stays_so_after_changing_the_setting(self):
        assert "just use your fingerprint." in save()
        self.needs_a_finger()
        self.set(False)
        self.needs_a_finger()
        forget("n/KEY")
        assert not files()
        assert "just use your fingerprint or login password." in save()
        returns()
        assert len(Polkit.calls()) == 1 and not noted()

    def test_an_entry_whose_rule_was_changed_does_not_open(self):
        save()
        self.set(False)
        [entry] = files()
        content = entry.read_bytes()
        assert content[6] == 2
        entry.write_bytes(content[:6] + b"\1" + content[7:])
        Agent.declines()
        assert len(Polkit.calls()) == 1 and not noted()
        entry.write_bytes(content)
        self.needs_a_finger()

    def test_also_for_what_was_saved_before(self):
        self.set(False)
        save()
        self.set(True)
        self.needs_a_finger()

    def test_closing_the_notification(self):
        save()
        for how in ("close", "button"):
            script.write_text(how)
            start = time.monotonic()
            agent = types()
            assert time.monotonic() - start < 5 and "the notification was closed" in agent.noted()
            assert STOP in noted() and files()

    def test_without_a_finger_nothing_is_saved(self):
        for steps, why in (("NoSuchDevice", "there is no fingerprint reader"), ("NoEnrolledPrints", "you haven't added a finger yet")):
            script.write_text(steps)
            save(fails=True)
            assert not files()
            assert f"✗ `fingerprint_only` can't work, because {why}\n" in check()

    def test_check(self):
        assert "✓ Only your fingerprint can approve\n" in check()
        assert "no program here shows notifications" in check(DBUS_SESSION_BUS_ADDRESS="")
        assert not Polkit.calls() and not noted()


class Fingerprint(DesktopTest):
    def setUp(self):
        super().setUp()
        script.write_text("verify-match")
        save()
        [self.entry] = files()
        Polkit.answers("challenge")  # it has no dialog program
        noted()

    def falls_back(self, steps, **options):
        script.write_text(steps)
        types(**options)
        assert files() == [self.entry]
        return noted()

    def accepted(self, steps):
        script.write_text(steps)
        agent = Agent()
        assert agent.getpin() == typed("right"), steps
        agent.bye()
        wait_until(lambda: "Close 7" in log.read_text())
        return sorted(noted(), key="Close 7".__eq__)  # closing may overlap the release

    def freed(self):
        wait_until(lambda: "freed" in log.read_text() and "Close 7" in log.read_text())
        noted()

    def test_only_used_if_polkit_has_no_dialog_program(self):
        for answer in ("no", "dismissed", "error"):
            Polkit.answers(answer)
            assert not self.falls_back("verify-match"), answer
        Polkit.answers("yes")
        returns()
        assert not noted()

    def test_the_right_finger(self):
        assert self.accepted("verify-match") == ["Claim ''", TOUCH, START, STOP, "Release", "Close 7"]
        assert len(Polkit.calls()) == 1

    def test_a_bad_reading_is_not_a_try_but_a_wrong_finger_is(self):
        assert self.accepted("verify-too-fast verify-retry-scan verify-no-match verify-no-match verify-match") == [
            "Claim ''", TOUCH, START, shows("Too fast. Try again."), shows("That didn't work. Try again."), STOP, AGAIN,
            START, STOP, AGAIN, START, STOP, "Release", "Close 7"]

    def test_a_swipe_of_the_only_finger_that_counts(self):
        finger, swipe = " Use your right index finger.", "Swipe your finger over the fingerprint reader"
        assert self.accepted("swipe right-index-finger verify-no-match right-index-finger verify-match") == [
            "Claim ''", shows(swipe, replaces=0), START, shows(swipe, finger), STOP,
            shows("Not recognized. Try again.", finger), START, STOP, "Release", "Close 7"]

    def test_three_wrong_fingers(self):
        """Also if others claim there was a match."""
        for steps in ("", "forged ", "elsewhere "):
            seen = self.falls_back(steps + "verify-no-match " * 3)
            assert seen.count(START) == seen.count(STOP) == 3 and "Release" in seen and "Close 7" in seen

    def test_a_reader_that_cannot_be_used(self):
        for steps in ("NoSuchDevice", "NoEnrolledPrints", "PermissionDenied"):
            assert not [line for line in self.falls_back(steps) if line.startswith(("Notify", "Verify"))]
        for steps in ("verify-disconnected", "verify-unknown-error"):
            seen = self.falls_back(steps)
            assert seen.index(STOP) < seen.index("Release") and "Close 7" in seen

    def test_no_scan_that_nobody_could_explain(self):
        for steps, options in (("mute", {}), ("verify-match", {"DBUS_SESSION_BUS_ADDRESS": ""})):
            assert START not in self.falls_back(steps, **options)

    def test_a_locked_screen(self):
        """A finger that should unlock it must not approve what nobody can see."""
        for locked in (folder / "locked", Polkit.folder / "locked"):
            self.addCleanup(locked.unlink, missing_ok=True)
            locked.touch()
            assert not self.falls_back("verify-match") and not Polkit.calls()
            locked.unlink()
            script.write_text("hang")
            agent = Agent(pins=["typed"])
            agent.send("GETPIN")
            wait_until(lambda: START in log.read_text())
            locked.touch()
            self.freed()
            assert [agent.process.stdout.readline() for _ in range(2)] == typed("typed")
            assert "the screen is locked" in agent.noted()
            agent.bye_unasked()
            locked.unlink()
            Polkit.calls()

    def test_the_time_limit_frees_the_reader(self):
        script.write_text("hang")
        agent = Agent(pins=["typed"])
        agent.ask("SETTIMEOUT 1")
        start = time.monotonic()
        assert agent.getpin() == typed("typed") and 0.9 < time.monotonic() - start < 4
        self.freed()
        agent.bye_unasked()

    def test_a_disconnect_or_signal_frees_the_reader(self):
        script.write_text("hang")
        for stop in (Agent.disconnect, lambda agent: agent.process.send_signal(signal.SIGTERM)):
            agent = Agent()
            agent.send("GETPIN")
            wait_until(lambda: START in log.read_text())
            stop(agent)
            assert agent.process.wait(5) != 0
            self.freed()

    def test_check(self):
        assert "✓ Fingerprint reader found, with 2 fingers added" in check()
        script.write_text("NoEnrolledPrints")
        assert "• Fingerprint reader found, but you haven't added a finger yet" in check()
        script.write_text("NoSuchDevice")
        assert "• No fingerprint reader" in check()
        assert not noted()
