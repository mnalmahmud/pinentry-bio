"""TPM storage, against emulated TPMs that look like our group's device file."""
import os
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from helpers import desktop
from helpers.agent import CACHE, attempt, typed, wait_until
from helpers.desktop import (Agent, DesktopTest, GnuPG, bob, check, delete_files, fields, files, git, program, returns, save, storage,
                             types)
from helpers.tpm import Emulator

device = Path("/dev/pinentry-bio-tpm")
START_SESSION, CREATE_PRIMARY, LOAD, UNSEAL = 0x176, 0x131, 0x157, 0x15E
LOCKOUT = 0x4000000A


def setUpModule():
    desktop.prepare()


class Chip(Emulator):
    """One that passes for our group's device file."""

    def __init__(self, **options):
        super().__init__(**options)
        device.touch()
        subprocess.run(["mount", "--bind", self.terminal, device], check=True)
        self.allow(True)

    def allow(self, allowed):
        os.chown(device, 0, os.stat(program).st_gid if allowed else 0)
        os.chmod(device, 0o660)

    def close(self):
        subprocess.run(["umount", device], check=True)  # one that was put over another shows that again
        super().close()


class TpmTest(DesktopTest):
    def chip(self, **options):
        chip = Chip(**options)
        self.addCleanup(chip.close)
        return chip


class NoTpm(TpmTest):
    def test_check(self):
        assert "TPM" not in check()
        save()
        system_device = Path("/dev/tpmrm0")
        system_device.touch()
        self.addCleanup(system_device.unlink)
        assert "pinentry-bio has no permission for it. Install it again." in check()
        returns()  # from the folder

    def test_check_does_not_say_that_another_place_is_used_for_a_broken_one(self):
        device.touch()  # a file that is no chip
        self.addCleanup(device.unlink)
        os.chown(device, 0, os.stat(program).st_gid)
        device.chmod(0o660)
        output = check()
        assert "✗ Can't use the TPM chip, because it doesn't work" in output and "are saved in" not in output, output
        save(fails=True)


class WithoutStandardKey(TpmTest):
    """A temporary key is used instead."""

    def setUp(self):
        super().setUp()
        self.tpm = self.chip()

    def test_saves_and_returns(self):
        output = check()
        assert "✓ Your passphrases are locked to this computer's TPM chip" in output and "New passphrases are" not in output
        self.tpm.used()
        save(" p%25 q ")
        assert storage() == 1 and CREATE_PRIMARY in self.tpm.used()
        unsealed = []
        for _ in range(2):
            returns(" p%25 q ")
            unsealed += [answer for code, _, answer in self.tpm.seen if code == UNSEAL]
            assert {START_SESSION, CREATE_PRIMARY, LOAD, UNSEAL} <= self.tpm.used()
        # The key crosses the wire encrypted: otherwise its bytes would be the same each time.
        first, second = unsealed
        assert first[14:48] != second[14:48] and first[14:16] == second[14:16] == b"\0\x20"
        assert self.tpm.keeps_nothing()

    def test_a_changed_entry_is_refused_and_can_be_saved_again(self):
        save(" p%25 q ")
        [entry] = files()
        good = entry.read_bytes()
        for index in fields(good)[2][::23]:
            entry.write_bytes(good[:index] + bytes([good[index] ^ 1]) + good[index + 1:])
            Agent.declines()
        entry.write_bytes(good)
        returns(" p%25 q ")

    def test_works_while_failed_pins_elsewhere_lock_the_tpm(self):
        save("before")
        self.tpm.authorized(0x13A, LOCKOUT, struct.pack(">III", 0, 1000, 1000))
        assert self.tpm.permanent_attributes() & 0x200, "not locked out"
        returns("before")
        delete_files()
        save()
        returns()

    def test_programs_that_we_start_do_not_get_the_chip(self):
        """Such as the one that reads git's files, here a pipe that keeps it waiting."""
        save()
        with tempfile.TemporaryDirectory() as work:
            os.chmod(work, 0o755)
            Path(work, ".git").mkdir()
            os.mkfifo(Path(work, ".git/HEAD"))
            with git(WORK=work) as owner:
                agent = Agent(pins=["typed"], options=(CACHE, owner))
                agent.send("GETPIN")
                # resolve() accepts files that were closed since
                has_chip = lambda pid: device in [file.resolve() for file in Path(f"/proc/{pid}/fd").iterdir()]
                assert has_chip(agent.process.pid)
                children = lambda: attempt("pgrep", "-x", "-P", agent.process.pid, "dd").stdout.split()
                wait_until(children)
                assert not has_chip(*children())
                assert agent.process.stdout.readline() == "D right\n"
                agent.disconnect()
                agent.process.wait(5)

    def test_two_users_share_the_chip(self):
        """Not at once: unlike the real device, a pseudo-terminal has only one stream of answers."""
        save()
        save("bobs", uid=bob)
        returns("bobs", uid=bob)
        returns()

    def test_a_chip_that_hangs(self):
        """Normal pinentry opens after ten seconds, and the entry is kept."""
        save()
        agent = Agent(pins=["typed"])
        self.tpm.hang = True
        start = time.monotonic()
        assert agent.getpin() == typed("typed") and 9 < time.monotonic() - start < 13
        agent.bye_unasked()
        self.tpm.hang = False
        time.sleep(0.5)
        returns()

    def test_without_permission_nothing_is_saved(self):
        """Anywhere else would quietly protect less. What was saved before is kept."""
        self.tpm.allow(False)
        output = check()
        assert "pinentry-bio has no permission for it. Install it again." in output and "are saved in" not in output, output
        save(fails=True)
        assert not files()
        self.tpm.allow(True)
        save()
        self.tpm.allow(False)
        types()
        self.tpm.allow(True)
        returns()

    def test_after_the_chip_was_cleared_it_can_be_saved_again(self):
        save()
        self.tpm.authorized(0x126, LOCKOUT)
        save("new")
        returns("new")

    def test_an_owner_password_stops_us_making_a_key(self):
        """Nothing is saved, also not elsewhere."""
        self.tpm.set_owner_password()
        assert "owner password" in check()
        save(fails=True)
        assert not files()


class WithStandardKey(TpmTest):
    kind = []  # RSA

    def test_an_owner_password_does_not_matter(self):
        tpm = self.chip(standard_key=self.kind)
        tpm.set_owner_password()
        tpm.used()
        save()
        returns()
        used = tpm.used()
        assert UNSEAL in used and CREATE_PRIMARY not in used and storage() == 1
        assert tpm.keeps_nothing()

    def test_another_computers_tpm_cannot_read_it(self):
        self.chip(standard_key=self.kind)
        save()
        stolen = files()[0].read_bytes()
        self.chip(standard_key=self.kind)
        save("typed")
        assert files()[0].read_bytes() != stolen

    def test_with_gnupg(self):
        self.chip(standard_key=self.kind)
        gnupg = GnuPG()
        self.addCleanup(gnupg.stop)
        assert gnupg.sign("wrong\nright", "ok") == (True, 2, 1) and storage() == 1
        assert gnupg.sign() == (True, 0, 0)


class WithStandardEccKey(WithStandardKey):
    kind = ["--ecc"]
