"""Asking the fingerprint reader directly, with a fake reader and a fake desktop."""
import signal
import time

from helpers import desktop
from helpers.agent import saved, typed, wait_until
from helpers.desktop import Agent, DesktopTest, Polkit, check, drain, files, returns, save, shared, types

folder = shared / "reader"
script, log = folder / "script", folder / "log"
REQUEST = "GnuPG wants to use your key key"
TOUCH = f"Notify 0 Touch the fingerprint reader: {REQUEST}"
AGAIN = f"Notify 7 Not recognized. Try again.: {REQUEST}"
START, STOP = "VerifyStart any", "VerifyStop"


def setUpModule():
    desktop.prepare(session_bus=True)
    folder.mkdir()
    desktop.start_fake("reader.py", folder, "reader", "desktop")


def noted():
    return drain(log).splitlines()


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
        assert agent.getpin() == saved("right"), steps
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
            "Claim ''", TOUCH, START, AGAIN, AGAIN, STOP, AGAIN, START, STOP, AGAIN, START, STOP, "Release", "Close 7"]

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
        for stop in (lambda p: p.stdin.close(), lambda p: p.send_signal(signal.SIGTERM)):
            agent = Agent()
            agent.send("GETPIN")
            wait_until(lambda: START in log.read_text())
            stop(agent.process)
            assert agent.process.wait(5) != 0
            self.freed()

    def test_check(self):
        assert "✓ Fingerprint reader found, with 2 fingers added" in check()
        script.write_text("NoEnrolledPrints")
        assert "• Fingerprint reader found, but you haven't added a finger yet" in check()
        script.write_text("NoSuchDevice")
        assert "• No fingerprint reader" in check()
        assert not noted()
