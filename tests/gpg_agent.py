#!/usr/bin/env python3
"""Signs through pinentry-bio with a real gpg-agent and a throwaway key.

Usage: tests/gpg_agent.py [path to pinentry-bio]
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
binary = Path(sys.argv[1] if len(sys.argv) > 1 else here.parent / "target/debug/pinentry-bio").resolve()

with tempfile.TemporaryDirectory(prefix="pbio-") as root:
    root = Path(root)
    home = root / "gnupg"
    home.mkdir(mode=0o700)
    (root / "config.toml").write_text(f'pinentry = "{here / "fake_pinentry.py"}"\n')
    launcher = root / "launcher"  # pinentry-program cannot take arguments
    launcher.write_text(f'#!/bin/sh\nexec "{binary}" --config "{root}/config.toml" "$@"\n')
    launcher.chmod(0o700)
    (home / "gpg-agent.conf").write_text(f"pinentry-program {launcher}\n")
    (root / "message").write_text("test\n")
    env = dict(os.environ, GNUPGHOME=str(home), FAKE_DIR=str(root))

    def gpg(*args):
        return subprocess.run(["gpg", "--batch", "--yes", *args], env=env, capture_output=True, text=True, timeout=60)

    def stop():
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, check=True, timeout=30)

    def sign(*pins):
        """Returns whether signing worked, the unused answers and pinentry's log."""
        stop()  # empties the agent's cache
        (root / "pins").write_text("\n".join(pins))
        (root / "log").write_text("")
        result = gpg("--output", str(root / "sig"), "--detach-sign", str(root / "message"))
        return result.returncode == 0, (root / "pins").read_text(), (root / "log").read_text()

    try:
        made = gpg("--pinentry-mode", "loopback", "--passphrase", "right", "--quick-generate-key", "test@example.invalid", "ed25519", "sign", "1d")
        assert made.returncode == 0, made.stderr

        worked, left, log = sign("right")
        assert worked and not left, log
        assert "SETKEYINFO --clear\n" in log and "SETKEYINFO n/" not in log, log
        assert "allow-external-password-cache" not in log, log
        assert gpg("--verify", str(root / "sig"), str(root / "message")).returncode == 0

        worked, left, log = sign("wrong", "right")
        assert worked and not left and log.count("SETERROR") == 1, log

        worked, left, log = sign("wrong", "wrong", "wrong", "right")
        assert not worked and left == "right", log
    finally:
        stop()
print("real gpg-agent: passed")
