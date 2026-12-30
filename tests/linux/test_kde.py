"""KDE's own keyring, if it is installed, with a throwaway wallet."""
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import desktop
from helpers.agent import wait_until
from helpers.desktop import (SESSION_BUS, Agent, DesktopTest, alice, as_user, check, files, forget, returns, save, storage,
                             types)


def setUpModule():
    desktop.prepare(session_bus=True)


@unittest.skipUnless(shutil.which("ksecretd"), "needs ksecretd")
class Kde(DesktopTest):
    def setUp(self):
        super().setUp()
        self.home = tempfile.mkdtemp(prefix="pbio-")
        os.chown(self.home, alice, alice)
        self.wallets = Path(self.home, ".local/share/kwalletd")
        self.start()

    def start(self):
        """Unlocks it the way a login does."""
        read, write = os.pipe()
        os.write(write, bytes(range(56)))
        path = tempfile.mktemp(prefix="pbio-")
        with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
            server.bind(path)
            server.listen()
            # Nothing else of ours, or it would find the real settings.
            env = {"PATH": os.environ["PATH"], "HOME": self.home, "XDG_RUNTIME_DIR": self.home, "QT_QPA_PLATFORM": "offscreen",
                   "PAM_KWALLET5_LOGIN": "1", "DBUS_SESSION_BUS_ADDRESS": f"unix:path={SESSION_BUS}"}
            self.process = subprocess.Popen(["ksecretd", "--pam-login", str(read), str(server.fileno())],
                                            pass_fds=(read, server.fileno()), stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL, **{**as_user(), "env": env})
            self.addCleanup(desktop.stop, self.process)
            client.connect(path)
            client.sendall(b"PBIO=1\n")
        os.close(read)
        os.close(write)
        wait_until(lambda: "are saved in your desktop keyring" in check())

    def stop(self):
        self.process.terminate()
        self.process.wait(10)
        wait_until(lambda: "are saved in a folder only" in check())

    def test_saves_and_returns_also_after_a_restart(self):
        save(" se%25cret ")
        assert storage() == 2
        returns(" se%25cret ")
        wallet = self.wallets / "kdewallet.kwl"
        wait_until(lambda: wallet.exists() and wallet.stat().st_size > 100)  # it writes after five seconds
        [entry] = files()
        content = entry.read_bytes()
        self.stop()
        types()
        assert files() == [entry] and entry.read_bytes() == content
        self.start()  # from its file
        returns(" se%25cret ")

    def test_clears(self):
        save()
        agent = Agent(key=None)
        agent.ask("CLEARPASSPHRASE n/KEY")
        agent.bye()
        assert not files()
        save("second")
        returns("second")

    def test_forget(self):
        save()
        assert "still has" not in forget() and not files()
        assert "pinentry-bio" not in (self.wallets / "kdewallet_attributes.json").read_text()

    def test_what_the_keyring_lost_can_be_saved_again(self):
        save("lost")
        self.stop()  # before it writes
        self.start()
        save("saved again")
        returns("saved again")
