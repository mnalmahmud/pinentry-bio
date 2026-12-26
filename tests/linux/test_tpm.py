"""TPM storage, against emulated TPMs that look like our group's device file."""
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import tty
from pathlib import Path

from helpers import desktop
from helpers.agent import run, typed
from helpers.desktop import (Agent, DesktopTest, GnuPG, bob, check, delete_files, files, program, returns, save, storage)

device = Path("/dev/pinentry-bio-tpm")
START_SESSION, CREATE_PRIMARY, LOAD, UNSEAL = 0x176, 0x131, 0x157, 0x15E
LOCKOUT, OWNER = 0x4000000A, 0x40000001


def setUpModule():
    desktop.prepare()


class Emulator:
    """A TPM, and a pseudo-terminal in raw mode that passes for its device file."""

    def __init__(self, standard_key=None):
        self.state = tempfile.mkdtemp(prefix="pbio-tpm-")
        if standard_key is not None:
            run("swtpm_setup", "--tpm2", "--tpmstate", self.state, "--create-spk", *standard_key,
                "--runas", "root", "--overwrite")
        self.seen, self.hang = [], False
        ours, theirs = socket.socketpair()
        self.chip = ours
        self.process = subprocess.Popen(
            ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.state}", "--fd", str(theirs.fileno()),
             "--flags", "not-need-init,startup-clear"], pass_fds=[theirs.fileno()],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        theirs.close()
        self.lock = threading.Lock()
        self.outer, self.inner = os.openpty()
        tty.setraw(self.inner)
        path = os.ttyname(self.inner)
        device.touch()
        subprocess.run(["mount", "--bind", path, device], check=True)
        self.allow(True)
        threading.Thread(target=self.relay, daemon=True).start()

    def allow(self, allowed):
        os.chown(device, 0, os.stat(program).st_gid if allowed else 0)
        os.chmod(device, 0o660)

    def relay(self):
        waiting = b""
        while True:
            try:
                waiting += os.read(self.outer, 4096)
            except OSError:
                return
            while len(waiting) >= 10 and len(waiting) >= struct.unpack(">I", waiting[2:6])[0]:
                size = struct.unpack(">I", waiting[2:6])[0]
                command, waiting = waiting[:size], waiting[size:]
                if not self.hang:
                    os.write(self.outer, self.send(command))

    def send(self, command):
        with self.lock:
            self.chip.sendall(command)
            answer = b""
            while len(answer) < 10 or len(answer) < struct.unpack(">I", answer[2:6])[0]:
                part = self.chip.recv(4096)
                assert part, "the emulator stopped"
                answer += part
        self.seen.append((struct.unpack(">I", command[6:10])[0], command, answer))
        return answer

    def authorized(self, code, handle, parameters=b""):
        """A command with the empty password."""
        password = struct.pack(">IHBH", 0x40000009, 0, 0, 0)
        body = struct.pack(">II", handle, len(password)) + password + parameters
        answer = self.send(struct.pack(">HII", 0x8002, 10 + len(body), code) + body)
        assert answer[6:10] == bytes(4), answer.hex()

    def permanent_attributes(self):
        answer = self.send(struct.pack(">HIIIII", 0x8001, 22, 0x17A, 6, 0x200, 1))
        assert answer[6:10] == bytes(4)
        return struct.unpack(">I", answer[-4:])[0]

    def handles(self, first):
        answer = self.send(struct.pack(">HIIIII", 0x8001, 22, 0x17A, 1, first, 64))
        return struct.unpack(">I", answer[15:19])[0]

    def set_owner_password(self):
        self.authorized(0x129, OWNER, struct.pack(">H", 4) + b"word")

    def keeps_nothing(self):
        return self.handles(0x80000000) == self.handles(0x02000000) == 0

    def used(self):
        codes = {code for code, _, _ in self.seen}
        self.seen.clear()
        return codes

    def close(self):
        subprocess.run(["umount", device], check=True)  # one that was put over another shows that again
        self.process.kill()
        self.process.wait()


class TpmTest(DesktopTest):
    def chip(self, **options):
        chip = Emulator(**options)
        self.addCleanup(chip.close)
        return chip


class NoTpm(TpmTest):
    def test_check(self):
        assert "TPM" not in check()
        system_device = Path("/dev/tpmrm0")
        system_device.touch()
        self.addCleanup(system_device.unlink)
        assert "✗ Can't use the TPM chip. Run install.sh again." in check()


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
        body = len(good) - 24 - 16 - len(" p% q ")
        for index in range(good.index(b"n/KEY") + 5, body, 23):
            entry.write_bytes(good[:index] + bytes([good[index] ^ 1]) + good[index + 1:])
            agent = Agent(pins=["typed"], confirms="cancel")
            assert agent.getpin() == typed("typed"), index
            assert "CONFIRM" in agent.bye()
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

    def test_no_permission_is_like_no_tpm_but_reported(self):
        save("sealed")
        self.tpm.allow(False)
        assert "✗ Can't use the TPM chip. Run install.sh again." in check()
        save()  # over the entry that cannot be read
        assert storage() == 3
        self.tpm.allow(True)
        returns()  # from the folder
        delete_files()
        save()
        assert storage() == 1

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
