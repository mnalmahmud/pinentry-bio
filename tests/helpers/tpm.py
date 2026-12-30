"""An emulated TPM. Needs swtpm, and swtpm_setup for a standard key."""
import os
import socket
import struct
import subprocess
import tempfile
import threading
import tty

from .agent import run

OWNER = 0x40000001


class Emulator:
    """A TPM, and a pseudo-terminal in raw mode that can pass for its device file."""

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
        self.terminal = os.ttyname(self.inner)
        threading.Thread(target=self.relay, daemon=True).start()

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
        self.process.kill()
        self.process.wait()
