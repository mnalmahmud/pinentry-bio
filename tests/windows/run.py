"""Tests the installed program with real GnuPG, on Windows and inside WSL, against the fake
Windows Hello. It changes the computer, so only run it in a throwaway one, as administrator.

Usage: python tests/windows/run.py [WSL distribution with GnuPG]
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

examples = Path("target/debug/examples").resolve()
folder = Path(os.environ["ProgramFiles"], "pinentry-bio")
program = folder / "pinentry-bio.exe"
settings = Path(os.environ["APPDATA"], "pinentry-bio", "config.toml")
entries = Path(os.environ["LOCALAPPDATA"], "pinentry-bio")
work = Path(tempfile.mkdtemp(prefix="pbio-"))
os.environ.update(FAKE_DIR=str(work), HELLO_DIR=str(work), WSLENV="FAKE_DIR:HELLO_DIR")


def run(*command, good=True, **options):
    result = subprocess.run([str(part) for part in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            encoding="utf-8", errors="replace", timeout=120, **options)
    assert (result.returncode == 0) == good, f"{command}: {result.returncode}\n{result.stdout}"
    return result.stdout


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


def flow(where, shell):
    """A new key: save its passphrase, then sign with approval, then refuse."""
    def sign(pins="", confirms="", hello=""):
        shell("gpgconf --kill gpg-agent")
        for name, text in (("pins", pins), ("confirms", confirms), ("hello", hello)):
            (work / name).write_text(text)
        take("hello.log"), take("log")
        shell("gpg --batch --yes -o signed --sign message")
        return take("hello.log").splitlines(), take("log")

    shell("gpg --batch --pinentry-mode loopback --passphrase right --quick-generate-key test@example.org")
    windows, log = sign("right", "ok")
    assert "CONFIRM" in log and "was not saved" not in log and windows, (windows, log)
    windows, log = sign()
    print(windows, last_noted(), flush=True)
    assert len(windows) == 1 and windows[0].startswith("GnuPG wants to use your key "), windows
    assert "test@example.org" in windows[0], windows
    assert "GETPIN" not in log and "CONFIRM" not in log, log
    assert "returning the saved passphrase of key " in last_noted()
    windows, log = sign("right", hello="refuse")
    assert len(windows) == 1 and "GETPIN" in log and "CONFIRM" not in log, (windows, log)
    print(f"{where}: works", flush=True)


assert not entries.exists(), "run this on a throwaway computer"
installer("-Binary", "target\\debug\\pinentry-bio.exe")
shutil.copy(examples / "webauthn.dll", folder)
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
flow("Windows", lambda command: run(*command.split(), cwd=work))
run("gpgconf", "--kill", "gpg-agent")

if len(sys.argv) > 1:
    inside = ["wsl", "-d", sys.argv[1], "--", "sh", "-ec"]
    line = "pinentry-program /mnt/c/Program Files/pinentry-bio/pinentry-bio.exe"
    run(*inside, f"mkdir -m 700 -p ~/.gnupg; echo '{line}' >~/.gnupg/gpg-agent.conf; echo test >~/message")
    # Here systemd starts the agent, without our environment.
    run(*inside, "systemctl --user import-environment WSLENV FAKE_DIR HELLO_DIR")
    settings.write_text(settings.read_text() + "log_level = 'trace'\n")  # DEBUG
    run(*inside, "printf 'debug-pinentry\\ndebug ipc\\nlog-file /tmp/agent.log\\nverbose\\n' >>~/.gnupg/gpg-agent.conf")
    try: flow("WSL", lambda command: run(*inside, "cd; " + command))
    except AssertionError as error: print(str(error).replace("OPTION default", "OPTION_default"))
    (work / "pins").write_text("right"), (work / "confirms").write_text("ok"), take("log")
    print(run(*inside, "printf 'OPTION allow-external-password-cache\\nSETKEYINFO n/HAND\\nSETDESC x\\nGETPIN\\nBYE\\n' | "
              "'/mnt/c/Program Files/pinentry-bio/pinentry-bio.exe' 2>&1"), "HAND:", take("log"), entries, list(entries.iterdir()))
    print(run(*inside, "grep 'chan_13' /tmp/agent.log | head -20; journalctl -b --no-pager | grep -i 'gpg\\|pinentry' | tail -30"))
    flow("WSL", lambda command: run(*inside, "cd; " + command))
    # Without systemd, the agent outlives the terminal it came from, and must still reach Windows.
    run(*inside, "systemctl --user mask --now gpg-agent.socket gpg-agent.service; gpgconf --kill gpg-agent; "
                 "gpgconf --launch gpg-agent")
    (work / "hello").write_text("")
    print(run(*inside, "ps -eo ppid,args | grep '[g]pg-agent'; cd; gpg --batch --yes -o signed --sign message"))
    assert "wants to use your key" in take("hello.log")
    print("WSL, after closing the terminal: works", flush=True)

installer("-Uninstall")
assert not folder.exists() and entries.exists()
