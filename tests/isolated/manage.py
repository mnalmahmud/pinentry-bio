#!/usr/bin/env python3
"""Tests --check and --forget.

Usage: tests/isolated/manage.py [path to pinentry-bio]
"""
import os
import subprocess
import tempfile
from pathlib import Path

from desktop import Agent, asked_nothing, control, files, forget, polkit_calls, save, start_bus, start_polkit, typed
from isolation import alice, bob, program, run, state

GRIP = "0123456789ABCDEF0123456789ABCDEF01234567"
home = Path(tempfile.mkdtemp(prefix="pbio-"))
home.chmod(0o755)
conf = home / "gpg-agent.conf"
fakes = tempfile.mkdtemp(prefix="pbio-")
os.chmod(fakes, 0o777)


def check(expected, healthy, settings=f"pinentry-program {program}\n", answer="yes", **env):
    conf.write_text(settings)
    control.write_text(answer)
    result = run(program, "--check", uid=alice, **{"FAKE_DIR": fakes, "GNUPGHOME": str(home), "DISPLAY": ":7", **env})
    assert expected in result.stdout and (result.returncode == 0) == healthy, result.stdout
    assert ("✗ " in result.stdout) != healthy and ("Everything works\n" in result.stdout) == healthy, result.stdout
    return result.stdout


processes = [start_bus("/run/dbus/system_bus_socket"), start_polkit()]
try:
    # Everything works. It asks nobody and saves nothing.
    output = check("✓ GnuPG uses pinentry-bio", True)
    assert "again for 10 minutes, or up to 2 hours" in output and "default-cache-ttl" not in output
    if "landlock" in Path("/sys/kernel/security/lsm").read_text():
        assert "Extra protection is on (Landlock" in output
    assert "• No fingerprint reader" in output and "no display" not in output
    assert polkit_calls() == ["io.github.mnalmahmud.pinentry-bio.unlock 0 True"]
    assert not files()

    ours = f"pinentry-program {program}\n"
    check("No screen here", True, DISPLAY="")
    check("again for 400 days.\n    To make that 10 minutes, put `default-cache-ttl 600`", True,
          ours + "default-cache-ttl 34560000\nmax-cache-ttl 34560000\n")
    check(f"✗ GnuPG doesn't use pinentry-bio yet. Add this to {conf}:\n        pinentry-program {program}\n", False, "")
    check("✗ GnuPG uses /bin/true instead of pinentry-bio.", False, "pinentry-program /bin/true\n")
    check("Because of `no-allow-external-cache`", False, ours + "no-allow-external-cache\n")
    check("Because of `ignore-cache-for-signing`", False, ours + "ignore-cache-for-signing\n")
    check("which program wants which key, run install.sh again", True, answer="stranger")
    check("approves every use without asking", False, answer="always")
    check("always refuses", False, answer="no")
    check("isn't fully installed. Install Polkit", False, answer="error")
    conf.chmod(0)  # as when SELinux or AppArmor refuses
    result = run(program, "--check", uid=alice, FAKE_DIR=fakes, GNUPGHOME=str(home), DISPLAY=":7")
    assert f"✗ Can't tell whether GnuPG uses pinentry-bio, because {conf} can't be read" in result.stdout, result.stdout
    conf.chmod(0o644)
    # A user's setting replaces the system's.
    os.makedirs("/etc/gnupg", exist_ok=True)
    Path("/etc/gnupg/gpg-agent.conf").write_text(ours)
    check("✓ GnuPG uses pinentry-bio", True, "")
    check("✗ GnuPG uses /bin/true instead of pinentry-bio.", False, "pinentry-program /bin/true\n")

    # Someone who just tries it out gets the help.
    ours_end, theirs_end = os.openpty()
    result = subprocess.run([program], stdin=theirs_end, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "Usage: pinentry-bio" in result.stdout, result
    os.close(ours_end)
    os.close(theirs_end)

    # Nothing to forget.
    result = forget()
    assert result.returncode == 0 and result.stdout == "Nothing is saved\n", result.stdout

    def never(key):
        agent = Agent(key=key, pins=["typed"], confirms="third")
        agent.getpin()
        agent.bye()

    def fill():
        save(key="n/KEY")
        save(key=f"n/{GRIP}")
        save(key=f"u/{GRIP}")
        never(f"s/{GRIP}")
        assert len(files()) == 4

    agent = Agent(uid=bob, pins=["bobs"], confirms="ok")
    agent.getpin()
    agent.bye()
    theirs = [file.read_bytes() for file in files(bob)]
    fill()

    # Only after typing yes in a terminal.
    result = run(program, "--forget", uid=alice)
    assert result.returncode != 0 and "terminal" in result.stdout, result.stdout
    for answer in ("no", "", "y"):
        result = forget(answer=answer)
        assert result.returncode != 0 and "3 saved passphrases and 1 \"Never" in result.stdout, result.stdout
    for key in ("alice", GRIP[1:], GRIP + "0", ""):
        assert "isn't a keygrip" in forget(key).stdout
    assert "Nothing is saved for this key" in forget("F" * 40).stdout
    assert len(files()) == 4

    # One key, in every form, by its keygrip; or one full identifier.
    result = forget(GRIP.lower())
    assert result.returncode == 0 and "2 saved passphrases and 1 \"Never" in result.stdout, result.stdout
    assert len(files()) == 1
    result = forget("n/KEY")
    assert "This deletes 1 saved passphrase. Your GPG keys stay." in result.stdout, result.stdout
    assert result.returncode == 0 and not files()

    # "Never" is undone: saving is offered again.
    never("n/KEY")
    agent = Agent(pins=["typed"])
    agent.getpin()
    asked_nothing(agent)
    assert "This deletes 1 \"Never\" choice. Your" in forget().stdout and not files()
    save()

    # Everything, also what cannot be read, such as a former account's or unfinished files.
    fill_name = files()[0].name
    for name, content in ((fill_name, b"PBIO\1\3former"), (fill_name + ".77.new", b""), ("f" * 64, b"junk")):
        path = state / str(alice) / name
        path.write_bytes(content)
        os.chown(path, alice, alice)
    result = forget()
    assert result.returncode == 0 and not files(), result.stdout
    assert [file.read_bytes() for file in files(bob)] == theirs

    # Root is never served, and nothing works without the group.
    assert "root is never served" in forget(uid=0).stdout
    save()
    os.chmod(program, 0o755)
    assert "isn't fully installed" in forget().stdout and len(files()) == 1
finally:
    for process in processes:
        process.kill()
print("--check and --forget: passed")
