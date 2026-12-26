#!/usr/bin/env python3
"""Tests TPM storage against emulated TPMs that look like /dev/tpmrm0.

Usage: tests/isolated/tpm.py [path to pinentry-bio]
Needs swtpm and swtpm_setup.
"""
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import tty
from pathlib import Path

from desktop import (Agent, GnuPG, asked_nothing, control, files, saved, start_bus, start_polkit, typed)
from isolation import alice, bob, program, run

device = Path("/dev/tpmrm0")
START_SESSION, CREATE_PRIMARY, LOAD, UNSEAL = 0x176, 0x131, 0x157, 0x15E
LOCKOUT, OWNER = 0x4000000A, 0x40000001


class Emulator:
    """A TPM, and a pseudo-terminal in raw mode that passes for its device file."""

    def __init__(self, standard_key=None):
        self.state = tempfile.mkdtemp(prefix="pbio-tpm-")
        if standard_key is not None:
            made = run("swtpm_setup", "--tpm2", "--tpmstate", self.state, "--create-spk", *standard_key,
                       "--runas", "root", "--overwrite")
            assert made.returncode == 0, made.stdout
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
        os.chown(device, 0, group if allowed else 0)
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

    def used(self):
        codes = {code for code, _, _ in self.seen}
        self.seen.clear()
        return codes

    def close(self):
        subprocess.run(["umount", device], check=True)
        device.unlink()
        self.process.kill()
        self.process.wait()


def check(uid=alice):
    return run(program, "--check", uid=uid, FAKE_DIR="/tmp").stdout


def returns(pin="right", uid=alice):
    agent = Agent(uid=uid)
    assert agent.getpin() == saved(pin)
    log = agent.bye()
    assert "GETPIN" not in log and "CONFIRM" not in log


def offered(pin="right", uid=alice):
    """Normal pinentry opens and saving is offered."""
    agent = Agent(uid=uid, pins=[pin], confirms="ok")
    assert agent.getpin() == typed(pin)
    assert "CONFIRM" in agent.bye()


def storage(uid=alice):
    [entry] = files(uid)
    return entry.read_bytes()[5]


def clear(uid=alice):
    for file in files(uid):
        file.unlink()


group = os.stat(program).st_gid
control.write_text("yes")
processes = [start_bus("/run/dbus/system_bus_socket"), start_polkit()]
chips = []


def chip(*args, **options):
    chips.append(Emulator(*args, **options))
    return chips[-1]


try:
    assert "TPM" not in check()

    # No standard key: a temporary one is used. Nothing stays behind in the chip.
    tpm = chip()
    assert "ok       TPM: works" in check() and "keyring" not in check()
    tpm.used()
    offered(" p%25 q ")
    assert storage() == 1
    assert CREATE_PRIMARY in tpm.used()
    [entry] = files()
    good = entry.read_bytes()
    returns(" p%25 q ")
    first = [answer for code, _, answer in tpm.seen if code == UNSEAL]
    assert {START_SESSION, CREATE_PRIMARY, LOAD, UNSEAL} <= tpm.used()
    returns(" p%25 q ")
    second = [answer for code, _, answer in tpm.seen if code == UNSEAL]
    # The key crosses the wire encrypted: otherwise its bytes would be the same each time.
    assert len(first) == len(second) == 1 and first[0][14:48] != second[0][14:48]
    assert first[0][14:16] == second[0][14:16] == b"\0\x20"
    assert tpm.handles(0x80000000) == tpm.handles(0x02000000) == 0

    # Every changed byte of the sealed key is refused, without a crash, and offered again.
    body = len(good) - 24 - 16 - len(" p% q ")
    for index in range(good.index(b"n/KEY") + 5, body, 23):
        entry.write_bytes(good[:index] + bytes([good[index] ^ 1]) + good[index + 1:])
        agent = Agent(pins=["typed"], confirms="cancel")
        assert agent.getpin() == typed("typed"), index
        assert "CONFIRM" in agent.bye()
    entry.write_bytes(good)
    returns(" p%25 q ")

    # Failed PINs elsewhere locked the TPM: reading and saving still work.
    tpm.authorized(0x13A, LOCKOUT, struct.pack(">III", 0, 1000, 1000))
    assert tpm.permanent_attributes() & 0x200, "not locked out"
    returns(" p%25 q ")
    clear()
    offered()
    returns()

    # Two users share the chip. Not at once: unlike the real device, a pseudo-terminal
    # has only one stream of answers.
    offered("bobs", uid=bob)
    returns("bobs", uid=bob)
    returns()

    # It hangs: normal pinentry opens after ten seconds, and the entry is kept.
    agent = Agent(pins=["typed"])
    tpm.hang = True
    start = time.monotonic()
    assert agent.getpin() == typed("typed") and 9 < time.monotonic() - start < 13
    asked_nothing(agent)
    tpm.hang = False
    time.sleep(0.5)
    returns()

    # No permission is like no TPM, but reported. Its entries cannot be read.
    tpm.allow(False)
    assert "problem  TPM: no permission" in check()
    offered()
    assert storage() == 3
    tpm.allow(True)
    returns()  # from the folder
    clear()
    offered()
    assert storage() == 1

    # The chip was cleared: the old entry is useless and replaced.
    tpm.authorized(0x126, LOCKOUT)
    offered("new")
    returns("new")

    # An owner password stops us making a key. Nothing is saved, or saved elsewhere.
    clear()
    tpm.authorized(0x129, OWNER, struct.pack(">H", 4) + b"word")
    assert "owner password" in check()
    offered()
    assert not files()
    tpm.close()

    # With the standard key, of either kind, an owner password does not matter.
    for kind in (["--ecc"], []):
        clear()
        tpm = chip(standard_key=kind)
        tpm.authorized(0x129, OWNER, struct.pack(">H", 4) + b"word")
        tpm.used()
        offered()
        returns()
        used = tpm.used()
        assert UNSEAL in used and CREATE_PRIMARY not in used and storage() == 1
        assert tpm.handles(0x80000000) == tpm.handles(0x02000000) == 0
        # Another computer's TPM cannot read it.
        stolen = files()[0].read_bytes()
        tpm.close()
        tpm = chip(standard_key=kind)
        offered("typed")
        assert files()[0].read_bytes() != stolen
        gnupg = GnuPG()
        try:
            clear()
            assert gnupg.sign("wrong\nright", "ok") == (True, 2, 1) and storage() == 1
            assert gnupg.sign() == (True, 0, 0)
        finally:
            gnupg.stop()
        tpm.close()
finally:
    for process in processes + [chip.process for chip in chips]:
        process.kill()
print("TPM storage: passed")
