"""Tests the installed program with real GnuPG, on Windows and inside WSL, against the fake
Windows Hello. It changes the computer, so only run it in a throwaway one, as administrator.

Usage: python tests/system/windows.py [WSL distribution with GnuPG]
"""
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from helpers.agent import fake_answers, make_release, run

examples = Path("target/debug/examples").resolve()
folder = Path(os.environ["ProgramFiles"], "pinentry-bio")
program = folder / "pinentry-bio.exe"
settings = Path(os.environ["APPDATA"], "pinentry-bio", "config.toml")
entries = Path(os.environ["LOCALAPPDATA"], "pinentry-bio")
work = Path(tempfile.mkdtemp(prefix="pbio-"))
os.environ.update(FAKE_DIR=str(work), HELLO_DIR=str(work), WSLENV="FAKE_DIR:HELLO_DIR")


def installer(*args):
    print(run("powershell", "-ExecutionPolicy", "Bypass", "-File", "install.ps1", *args), end="")


def take(name):
    file = work / name
    text = file.read_text() if file.exists() else ""
    file.unlink(missing_ok=True)
    return text


def last_noted():
    return run("powershell", "-Command", "(Get-WinEvent -MaxEvents 1 -FilterHashtable "
               "@{LogName='Application'; ProviderName='pinentry-bio'}).Message").strip()


def flow(where, shell, asker):
    """A new key: save its passphrase, then sign with approval, then refuse."""
    def sign(pins="", confirms="", hello=""):
        shell("gpgconf --kill gpg-agent")
        fake_answers(work, pins, confirms)
        (work / "hello").write_text(hello)
        take("hello.log")
        shell("gpg --batch --yes -o signed --sign message")
        return take("hello.log").splitlines(), take("log")

    shell("gpg --batch --pinentry-mode loopback --passphrase right --quick-generate-key test@example.org")
    windows, log = sign("right", "ok")
    assert "CONFIRM" in log and "Couldn't save" not in log and windows, (windows, log)
    windows, log = sign()
    print(windows, last_noted(), flush=True)
    assert len(windows) == 1 and windows[0].startswith(asker) and " wants to use your key " in windows[0], windows
    assert "test@example.org" in windows[0], windows
    assert "GETPIN" not in log and "CONFIRM" not in log, log
    assert f" to {asker}" in last_noted()
    windows, log = sign("right", hello="refuse")
    assert len(windows) == 1 and "GETPIN" in log and "CONFIRM" not in log, (windows, log)
    print(f"{where}: works", flush=True)


assert not entries.exists(), "run this on a throwaway computer"
kind = "aarch64" if platform.machine() == "ARM64" else "x86_64"
os.environ["PINENTRY_BIO_URL"] = make_release(f"windows-{kind}", Path("target/debug/pinentry-bio.exe"), kind="zip")
# As in `irm ... | iex`, where Windows allows no script files. The terminal must stay as it was.
text = run("powershell", "-ExecutionPolicy", "Restricted", "-Command",
           "Get-Content -Raw install.ps1 | iex; \"$ErrorActionPreference, still open\"")
print(text, end="")
assert "Downloading" in text and "Continue, still open" in text and program.exists(), text
assert not folder.with_name("pinentry-bio-download").exists()
sums = Path(url2pathname(urlparse(os.environ["PINENTRY_BIO_URL"]).path), "SHA256SUMS")
sums.write_text("wrong")
text = run("powershell", "-ExecutionPolicy", "Restricted", "-Command", "Get-Content -Raw install.ps1 | iex", ok=False)
assert "The download is damaged" in text, text
installer("-Binary", "target\\debug\\pinentry-bio.exe")  # upgrade
# What WSL's service starts only takes Windows' own libraries, so one beside it is not enough.
library = Path(os.environ["SystemRoot"], "System32", "webauthn.dll")
run("takeown", "/a", "/f", library)
run("icacls", library, "/grant", "*S-1-5-32-544:F")
library.rename(library.with_suffix(".real"))
shutil.copy(examples / "webauthn.dll", library)
# Without settings, it finds the window that came with Gpg4win.
text = run(program, "--check")
assert "Your passphrase window works" in text, text
settings.parent.mkdir(parents=True, exist_ok=True)
settings.write_text(f"pinentry = '{examples / 'pinentry.exe'}'\n")

home = work / "gnupg"
home.mkdir()
(home / "gpg-agent.conf").write_text(f"pinentry-program {program}\n")
os.environ["GNUPGHOME"] = str(home)
(work / "message").write_text("test\n")
text = run(program, "--check")
print(text)
assert "GnuPG uses pinentry-bio" in text and "✗" not in text, text
flow("Windows", lambda command: run(*command.split(), cwd=work), f"{Path(sys.executable).stem} in ")
# Started like this, the agent gives us no valid error output.
run("gpgconf", "--kill", "gpg-agent")
run("gpgconf", "--launch", "gpg-agent")
(work / "hello").write_text("")
run("gpg", "--batch", "--yes", "-o", "signed", "--sign", "message", cwd=work)
assert take("hello.log")
print("Windows, after gpgconf --launch: works", flush=True)
run("gpgconf", "--kill", "gpg-agent")

if len(sys.argv) > 1:
    inside = ["wsl", "-d", sys.argv[1], "--", "sh", "-ec"]
    line = "pinentry-program /mnt/c/Program Files/pinentry-bio/pinentry-bio.exe"
    run(*inside, f"mkdir -m 700 -p ~/.gnupg; echo '{line}' >~/.gnupg/gpg-agent.conf; echo test >~/message")
    # Here systemd starts the agent, without our environment.
    run(*inside, "systemctl --user import-environment WSLENV FAKE_DIR HELLO_DIR")
    flow("WSL", lambda command: run(*inside, "cd; " + command), f"GnuPG in {sys.argv[1]}")
    # Without systemd, the agent outlives the terminal it came from, and must still reach Windows.
    run(*inside, "systemctl --user mask --now gpg-agent.socket gpg-agent.service; gpgconf --kill gpg-agent; "
                 "gpgconf --launch gpg-agent")
    (work / "hello").write_text("")
    print(run(*inside, "ps -eo ppid,args | grep '[g]pg-agent'; cd; gpg --batch --yes -o signed --sign message"))
    assert f"GnuPG in {sys.argv[1]} wants to use your key" in take("hello.log")
    print("WSL, after closing the terminal: works", flush=True)

installer("-Uninstall")
assert not folder.exists() and entries.exists()
