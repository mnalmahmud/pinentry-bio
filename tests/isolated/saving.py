#!/usr/bin/env python3
"""Tests approving, returning, saving and clearing against a fake Polkit.

Usage: tests/isolated/saving.py [path to pinentry-bio]
"""
import os
import signal
import socket
import time
from pathlib import Path

from desktop import (Agent, GnuPG, asked_nothing, calls, check, control, delete_files, files, git, polkit_calls,
                     requests, returns, save, saved, start_bus, start_polkit, typed, wait_until)
from isolation import bob, fake, program


bus = start_bus("/run/dbus/system_bus_socket")
polkit = None
try:
    polkit = start_polkit()
    # A typo, then the right passphrase, with characters that are easy to lose.
    control.write_text("yes")
    agent = Agent(pins=["wrong", " p%25 q "], confirms="ok")
    assert agent.getpin() == typed("wrong")
    agent.ask("SETERROR Bad Passphrase (try 2 of 3)")
    assert agent.getpin() == typed(" p%25 q ")
    log = agent.bye()
    assert "SETDESC Save the passphrase for key?%0A" in log, log
    assert log.index("RESET") < log.index("CONFIRM") < log.index("BYE") and not polkit_calls()
    [entry] = files()
    content = entry.read_bytes()
    assert content.startswith(b"PBIO\1\3") and b"p% q" not in content and b"wrong" not in content

    # It comes back after approval, also when the environment names another bus. The log says so.
    system_log = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    system_log.bind("/dev/log")
    system_log.settimeout(5)
    os.chmod("/dev/log", 0o666)
    agent = Agent(key="n/KEY", DBUS_SYSTEM_BUS_ADDRESS="unix:path=/nowhere")
    assert agent.getpin() == saved(" p%25 q ")
    noted = system_log.recv(9999)
    assert noted.rstrip(b"\n").endswith(b"]: returning the saved passphrase of key n/KEY to GnuPG") and b" pinentry-bio[" in noted, noted
    log = agent.bye()
    assert "GETPIN" not in log and "CONFIRM" not in log and "n/KEY" not in log, log
    assert polkit_calls() == ["io.github.mnalmahmud.pinentry-bio.unlock 1 True"]

    # The dialog and the log name the program, what started it, and the key. Users that the
    # policy does not list get its own text.
    with git() as owner:
        agent = Agent(options=("allow-external-password-cache", owner))
        assert agent.getpin() == saved(" p%25 q ")
        agent.bye()
    assert requests.read_text() == "git, started by claude, wants to use your key key"
    noted = system_log.recv(9999)
    assert noted.rstrip(b"\n").endswith(b" key n/KEY to git, started by claude"), noted
    system_log.close()
    Path("/dev/log").unlink()
    polkit_calls()
    control.write_text("stranger")
    returns(" p%25 q ")
    assert len(polkit_calls()) == 2 and not requests.read_text()

    # Without approval: normal pinentry, the entry stays, and no question.
    for answer in ("no", "dismissed", "challenge", "error"):
        control.write_text(answer)
        agent = Agent(pins=["typed"])
        assert agent.getpin() == typed("typed"), answer
        asked_nothing(agent)
        assert entry.read_bytes() == content and len(polkit_calls()) == 1
    # A retry does not ask Polkit again.
    control.write_text("no")
    agent = Agent(pins=["wrong", "typed"])
    agent.getpin()
    agent.ask("SETERROR Bad")
    assert agent.getpin() == typed("typed")
    asked_nothing(agent)
    assert len(polkit_calls()) == 1

    # The time limit, a disconnect and a signal all close Polkit's dialog.
    control.write_text("hang")
    agent = Agent(pins=["typed"])
    agent.ask("SETTIMEOUT 1")
    start = time.monotonic()
    assert agent.getpin() == typed("typed") and 0.9 < time.monotonic() - start < 4
    wait_until(lambda: "closed" in calls.read_text())
    asked_nothing(agent)
    for stop in (lambda p: p.stdin.close(), lambda p: p.send_signal(signal.SIGINT)):
        calls.write_text("")
        agent = Agent()
        agent.process.stdin.write("GETPIN\n")
        agent.process.stdin.flush()
        wait_until(lambda: "unlock 1" in calls.read_text())
        stop(agent.process)
        assert agent.process.wait(5) != 0 and "GETPIN" not in agent.log()
        wait_until(lambda: "closed" in calls.read_text())
    polkit_calls()

    # Nobody could see a dialog, so Polkit is not asked.
    control.write_text("yes")
    agent = Agent(pins=["typed"], DISPLAY="", WAYLAND_DISPLAY="")
    assert agent.getpin() == typed("typed") and not polkit_calls()
    asked_nothing(agent)

    # Polkit missing altogether.
    polkit.kill()
    polkit.wait()
    agent = Agent(pins=["typed"])
    assert agent.getpin() == typed("typed")
    asked_nothing(agent)
    assert "✗ Can't ask for your approval, because Polkit isn't running" in check()
    polkit = start_polkit()

    # Another user has no such entry. Other forms of the key are other keys.
    for options in ({"uid": bob}, {"key": "s/KEY"}):
        agent = Agent(pins=["typed"], confirms="cancel", **options)
        assert agent.getpin() == typed("typed") and not polkit_calls()
        assert "CONFIRM" in agent.bye()
    assert not files(bob) and files() == [entry]

    # A damaged entry is replaced only if the user agrees.
    entry.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
    agent = Agent(pins=["wrong", "fresh"], confirms="ok")
    assert agent.getpin() == typed("wrong")
    agent.ask("SETERROR Bad")
    agent.getpin()
    agent.bye()
    returns("fresh")
    polkit_calls()

    # "Never" for a damaged one also ends the approval prompts.
    fresh = entry.read_bytes()
    entry.write_bytes(fresh[:-1] + bytes([fresh[-1] ^ 1]))
    agent = Agent(pins=["typed"], confirms="third")
    agent.getpin()
    assert "CONFIRM" in agent.bye() and [file.suffix for file in files()] == [".never"]
    polkit_calls()
    agent = Agent(pins=["typed"])
    assert agent.getpin() == typed("typed") and not polkit_calls()
    asked_nothing(agent)
    delete_files()
    save("fresh")

    # Broken settings may have meant "off": nothing is returned or offered, and normal
    # pinentry still learns nothing that would let it save by itself.
    config = Path("/etc/pinentry-bio/config.toml")
    settings = config.read_text()
    config.write_text("enabled = false\nlog_levle = 'warn'\n")
    Path(program).with_name("pinentry").symlink_to(fake)
    for key in ("n/KEY", "n/NEW"):
        agent = Agent(key=key, pins=["typed"], PATH="/usr/local/bin:/usr/bin:/bin")
        assert agent.getpin() == typed("typed") and not polkit_calls()
        log = agent.bye()
        assert "CONFIRM" not in log and "SETKEYINFO --clear" in log and key not in log, log
    config.write_text(settings)
    assert files() == [entry]

    # GnuPG clears a passphrase that turned out wrong.
    agent = Agent(key=None)
    agent.ask("CLEARPASSPHRASE n/OTHER")
    assert files() == [entry]
    agent.ask("CLEARPASSPHRASE n/KEY")
    agent.ask("CLEARPASSPHRASE n/KEY")
    assert not files()
    agent.bye()

    # Never offered: rejected, abandoned, switched, new or uncacheable passphrases.
    agent = Agent(pins=["a", "b", "c"])
    agent.getpin()
    for _ in range(2):
        agent.ask("SETERROR Bad")
        agent.getpin()
    asked_nothing(agent)
    for before, after in (([], ["SETERROR Bad"]), ([], ["SETKEYINFO n/OTHER"]), ([], ["RESET"]),
                          (["SETREPEAT Again"], []), (["SETGENPIN x"], []), (["SETKEYINFO --clear"], [])):
        agent = Agent(pins=["typed"])
        for line in before:
            agent.ask(line)
        assert agent.getpin() == typed("typed")
        for line in after:
            agent.ask(line)
        asked_nothing(agent)
    for options in ({"key": None}, {"options": ()}):
        agent = Agent(pins=["typed"], **options)
        agent.getpin()
        asked_nothing(agent)
    for pin in ("x" * 256, "a%00b", "bad%zz"):
        agent = Agent(pins=[pin])
        assert agent.getpin() == typed(pin)
        asked_nothing(agent)
    agent = Agent(pins=["typed"])
    agent.getpin()
    agent.process.stdin.close()
    assert agent.process.wait(10) == 0 and "CONFIRM" not in agent.log()
    assert not files() and not polkit_calls()

    # Not now asks again; never does not. GNOME's pinentry takes two questions.
    for flavor, confirms, kept in (("qt", "cancel", 0), ("qt", "timeout", 0), ("gnome3", "timeout", 0),
                                   ("gnome3", "cancel cancel", 0), ("gnome3", "cancel timeout", 0),
                                   ("qt", "third", 1), ("gnome3", "cancel ok", 1)):
        agent = Agent(pins=["typed"], confirms=confirms, FAKE_FLAVOR=flavor)
        agent.getpin()
        assert agent.bye().count("CONFIRM") == len(confirms.split())
        assert [file.suffix for file in files()] == [".never"] * kept, (flavor, confirms)
        if kept:
            agent = Agent(pins=["typed"])
            agent.ask("CLEARPASSPHRASE n/KEY")
            agent.getpin()
            asked_nothing(agent)
            assert len(files()) == 1
            delete_files()
    save(FAKE_FLAVOR="gnome3")
    delete_files()

    # Two saves at once leave one whole entry.
    agents = [Agent(pins=[pin], confirms="ok") for pin in ("one", "two")]
    for agent in agents:
        agent.getpin()
    for agent in agents:
        agent.process.stdin.write("BYE\n")
        agent.process.stdin.flush()
    for agent in agents:
        assert agent.process.wait(10) == 0
    assert len(files()) == 1
    agent = Agent()
    assert agent.getpin() in (saved("one"), saved("two"))
    agent.bye()
    delete_files()

    # The real gpg-agent: save, restart, sign without typing, then a changed passphrase.
    gnupg = GnuPG()
    try:
        polkit_calls()
        # A third wrong one ends like a right one, but may not be saved.
        assert gnupg.sign("wrong\nwrong\nwrong", "ok") == (False, 3, 0) and not files()
        assert gnupg.sign("wrong\nright", "ok") == (True, 2, 1)
        assert len(files()) == 1 and not polkit_calls()
        assert gnupg.sign() == (True, 0, 0)
        said = requests.read_text()
        me = Path("/proc/self/comm").read_text().strip()
        assert said.startswith(me) and said.endswith(" wants to use your key test@example.invalid"), said
        assert polkit_calls() == ["io.github.mnalmahmud.pinentry-bio.unlock 1 True"]
        control.write_text("no")
        assert gnupg.sign("right") == (True, 1, 0)
        control.write_text("yes")
        # As after a passphrase change: the old one fails once, is cleared, then asked for.
        [entry] = files()
        old = entry.read_bytes()
        entry.unlink()
        identifier = old[old.index(b"n/"):][:42].decode()
        save("outdated", key=identifier)
        assert gnupg.sign("right", "ok")[0] is False and not files()
        assert gnupg.sign("right", "ok") == (True, 1, 1)
        assert gnupg.sign() == (True, 0, 0)
        # The same key as an SSH key, which GnuPG keeps apart.
        assert gnupg.sign("wrong\nright", "ok", ssh=True) == (True, 2, 1)
        polkit_calls()
        assert gnupg.sign(ssh=True) == (True, 0, 0)
        said = requests.read_text()
        assert said.startswith(me) and " wants to use your key " in said, said
        assert len(polkit_calls()) == 1 and len(files()) == 2
        control.write_text("no")
        assert gnupg.sign("right", ssh=True) == (True, 1, 0)
    finally:
        gnupg.stop()
finally:
    if polkit:
        polkit.kill()
    bus.kill()
print("approving, returning, saving and clearing: passed")
