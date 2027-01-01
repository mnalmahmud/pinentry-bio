"""The desktop keyring, against a fake one that can misbehave."""
import json
import os
import signal
import sys
import time
from pathlib import Path

import dbus

from helpers import desktop
from helpers.agent import tests, typed, wait_until
from helpers.desktop import (SERVICES, SESSION_BUS, Agent, DesktopTest, GnuPG, Polkit, check, drain, files, forget, returns,
                             save, shared, storage, types)

folder = shared / "keyring"
mode, items, log = folder / "mode", folder / "items", folder / "log"


def setUpModule():
    desktop.prepare(session_bus=True)
    folder.mkdir()


def stored():
    return json.loads(items.read_text())


def clear(**options):
    agent = Agent(key=None, **options)
    agent.ask("CLEARPASSPHRASE n/KEY")
    agent.bye()
    assert not files()


class KeyringTest(DesktopTest):
    """An empty and unlocked keyring, new for each test."""

    def setUp(self):
        super().setUp()
        mode.write_text("open")
        items.write_text("{}")
        drain(log)
        self.start()

    def start(self):
        self.addCleanup(desktop.stop, desktop.start_fake("keyring.py", folder))


class NoKeyringAtFirst(KeyringTest):
    def start(self):
        pass

    def test_the_folder_is_used_and_still_works_once_a_keyring_runs(self):
        assert "are saved in a folder only" in check()
        save("folder")
        assert storage() == 3
        super().start()
        assert "are saved in your desktop keyring" in check()
        returns("folder")
        assert not drain(log)
        clear()

    def test_one_that_the_system_can_start_is_used(self):
        """As if it ran already. Otherwise the folder would quietly protect less."""
        address = f"unix:path={SESSION_BUS}"
        service = SERVICES / "keyring.service"
        command = f"/usr/bin/env DBUS_SESSION_BUS_ADDRESS={address} {sys.executable} {tests}/fakes/keyring.py {folder}"
        service.write_text(f"[D-BUS Service]\nName=org.freedesktop.secrets\nExec={command}\n")
        bus = dbus.bus.BusConnection(address)
        self.addCleanup(bus.close)
        reload = lambda: bus.call_blocking("org.freedesktop.DBus", "/", "org.freedesktop.DBus", "ReloadConfig", "", ())
        self.addCleanup(reload)
        self.addCleanup(service.unlink)
        reload()
        save()
        self.addCleanup(lambda: os.kill(bus.call_blocking("org.freedesktop.DBus", "/", "org.freedesktop.DBus",
                                                          "GetConnectionUnixProcessID", "s", ("org.freedesktop.secrets",)), signal.SIGKILL))
        assert storage() == 2 and len(stored()) == 1
        returns()


class Saving(KeyringTest):
    def test_the_keyring_learns_neither_passphrase_nor_key(self):
        save(" se%25cret ")
        [entry], [item] = files(), stored().values()
        assert storage() == 2 and item["value"] not in entry.read_bytes().hex()
        received = drain(log)
        assert "CreateItem" in received and "se%cret" not in received and "n/KEY" not in received
        assert "se%cret" not in bytes.fromhex(item["value"]).decode("latin1")
        returns(" se%25cret ")

    def test_a_failure_saves_nothing_anywhere(self):
        """The passphrase was still used, and nothing goes to the folder instead."""
        for state in ("dismissed", "fake-success", "refuses", "forgets", "no-default", "hang"):
            with self.subTest(state):
                mode.write_text(state)
                save(fails=True)
                assert not files() and not stored()
        mode.write_text("open")
        save(fails=True, DBUS_SESSION_BUS_ADDRESS="tcp:host=localhost,port=1")
        assert not files()

    def test_a_locked_keyring_is_unlocked(self):
        mode.write_text("locked")
        save()
        returns()

    def test_a_crash_before_the_file_is_written(self):
        """What the keyring already has is useless, harms nothing, and can be deleted."""
        slow = folder / "slow"
        slow.touch()
        self.addCleanup(slow.unlink, missing_ok=True)
        agent = Agent(pins=["lost"], confirms="ok")
        agent.getpin()
        agent.send("BYE")
        wait_until(stored)
        agent.process.kill()
        agent.process.wait()
        slow.unlink()
        assert not files()
        save()
        returns()
        assert len(stored()) == 2
        forget("n/KEY")
        assert not files() and not stored()

    def test_a_keyring_that_nobody_has_used_yet_is_set_up(self):
        mode.write_text("new")
        assert "will ask you to set it up first. In KeePassXC," in check() and not drain(log)
        save()
        assert drain(log).startswith("Prompt\n") and storage() == 2
        returns()

    def test_a_keyring_that_never_answers_does_not_keep_gnupg_waiting(self):
        """It gets 8 seconds in debug builds, and a minute in others."""
        mode.write_text("silent")
        agent, start = Agent(pins=["typed"], confirms="ok"), time.monotonic()
        agent.getpin()
        assert "CONFIRM" in agent.bye() and 6 < time.monotonic() - start < 20
        assert "Prompt" in drain(log) and not files()

    def test_gpg_agent_hands_the_session_bus_on(self):
        gnupg = GnuPG()
        self.addCleanup(gnupg.stop)
        assert gnupg.sign("wrong\nright", "ok") == (True, 2, 1) and len(stored()) == 1
        assert gnupg.sign() == (True, 0, 0)


class Returning(KeyringTest):
    def setUp(self):
        super().setUp()
        save(" se%25cret ")
        drain(log)

    def falls_back(self, **options):
        """Normal pinentry opens, the entry stays and nothing is asked."""
        before = [file.read_bytes() for file in files()]
        types(**options)
        assert before and [file.read_bytes() for file in files()] == before

    def test_the_keyring_is_not_asked_before_approval(self):
        Polkit.answers("no")
        self.falls_back()
        assert not drain(log)

    def test_a_locked_keyring_is_unlocked(self):
        """Also when it hides its items until then."""
        for state in ("locked", "hidden"):
            mode.write_text(state)
            returns(" se%25cret ")
            assert drain(log).count("Prompt") == 1 and mode.read_text() == "open"

    def test_keepassxc_asks_for_the_item_too(self):
        """It is unlocked by the search, for which the person may need a while, or after it."""
        for state in ("keepassxc-locked", "keepassxc-closed"):
            mode.write_text(state)
            returns(" se%25cret ")
            assert mode.read_text() == "open"

    def test_a_keyring_that_cannot_help_changes_nothing(self):
        """The entry may still be fine, so nothing is offered."""
        for state in ("dismissed", "fake-success", "hang"):
            with self.subTest(state):
                mode.write_text(state)
                self.falls_back()
        mode.write_text("open")
        for address in ("", "unix:path=/nowhere", "unixexec:path=/usr/bin/touch,argv1=/tmp/ran"):
            self.falls_back(DBUS_SESSION_BUS_ADDRESS=address)
        assert not Path("/tmp/ran").exists()

    def test_a_missing_changed_or_older_half_can_be_saved_again(self):
        [old] = stored().values()

        def alter(change):
            [(key, item)] = stored().items()
            items.write_text(json.dumps({key: {**item, "value": change(item["value"])}}))

        flip = lambda: alter(lambda value: f"{int(value[:2], 16) ^ 1:02x}" + value[2:])
        for spoil in (flip, lambda: alter(lambda _: old["value"]), lambda: alter(lambda _: ""),
                      lambda: items.write_text("{}")):
            spoil()
            save("fresh")
            assert len(stored()) == 1 and len(files()) == 1  # only one is left
            returns("fresh")


class Clearing(KeyringTest):
    def test_never_shows_a_prompt(self):
        for state in ("open", "locked", "keepassxc-locked", "keeps"):
            save()
            drain(log)
            mode.write_text(state)
            clear()
            assert not drain(log)
            assert bool(stored()) == (state != "open")
            mode.write_text("open")
            items.write_text("{}")

    def test_the_entry_goes_even_if_the_keyring_cannot_help(self):
        save()
        clear(DBUS_SESSION_BUS_ADDRESS="")
        assert len(stored()) == 1

    def test_forget_also_deletes_the_keyrings_copies(self):
        """For one key, or all, even leftover ones."""
        for key in ("n/KEY", None):  # without any file
            save()
            clear(DBUS_SESSION_BUS_ADDRESS="")
            assert stored() and "Nothing is saved" in forget(key) and not stored()
        save()
        clear(DBUS_SESSION_BUS_ADDRESS="")
        grip = "A1" * 20
        for key in (f"n/{grip}", "n/KEY"):
            save(key=key)
        before = len(stored())
        assert "still has" not in forget(grip)
        assert len(files()) == 1 and len(stored()) == before - 1
        drain(log)
        forget()
        assert not files() and not stored() and "Prompt" not in drain(log)

    def test_forget_lets_the_keyring_ask(self):
        save()
        mode.write_text("asks-to-delete")
        assert "still has" not in forget() and not files() and not stored()

    def test_forget_says_when_the_keyring_keeps_its_copy(self):
        for state in ("keeps", "locked"):
            save()
            mode.write_text(state)
            assert "still has encrypted copies" in forget()
            assert not files() and stored()
            assert "still has" not in forget()  # there was nothing left to tell about
            mode.write_text("open")
        save()
        assert "still has encrypted copies" in forget(DBUS_SESSION_BUS_ADDRESS="")


class OldCopies(KeyringTest):
    """What normal pinentry saved itself, before pinentry-bio."""

    def setUp(self):
        super().setUp()
        self.put("right")

    def put(self, passphrase, key="n/KEY"):
        attributes = {"xdg:schema": "org.gnupg.Passphrase", "stored-by": "GnuPG Pinentry", "keygrip": key}
        items.write_text(json.dumps({"77": {"attributes": attributes, "value": passphrase.encode().hex()}}))

    def uses_it(self, answer):
        """Whether the old copy is still there afterwards."""
        Polkit.calls()
        agent = Agent(pins=["typed"], confirms=answer)
        assert agent.getpin() == typed("right"), agent.noted()
        log = agent.bye()
        assert "GETPIN" not in log and log.count("CONFIRM") == 1 and "Delete the old copy of" in log, log
        assert len(files()) == 1 and Polkit.calls() == [desktop.APPROVED]
        return "77" in stored()

    def test_is_used_after_approval_and_can_be_deleted(self):
        assert "still has 1 passphrase that your passphrase window saved" in check()
        assert not self.uses_it("ok")
        assert "passphrase window saved" not in check()
        returns()

    def test_can_be_kept_and_is_not_asked_about_again(self):
        assert self.uses_it("cancel")
        returns()

    def test_without_approval_it_is_neither_returned_nor_deleted(self):
        Polkit.answers("no")
        types()
        assert "77" in stored()
        Polkit.answers("yes")
        assert not self.uses_it("ok")

    def test_stopped_before_the_first_approval(self):
        Polkit.answers("hang")
        agent = Agent()
        agent.send("GETPIN")
        Polkit.wait_for("unlock 1")
        agent.process.send_signal(signal.SIGINT)
        assert agent.process.wait(5) != 0
        Polkit.wait_for("closed")
        Polkit.answers("yes")
        assert not self.uses_it("ok")

    def test_a_wrong_one_is_not_used_again(self):
        self.put("outdated")
        agent = Agent(pins=["right"], confirms="cancel")
        assert agent.getpin() == typed("outdated")
        agent.ask("SETERROR Bad passphrase")
        agent.getpin()
        assert agent.bye().count("CONFIRM") == 1 and "77" not in stored() and not files()
        Polkit.calls()
        Agent.declines()
        assert not Polkit.calls()

    def test_a_wrong_one_is_replaced(self):
        self.put("outdated")
        agent = Agent(pins=["right"], confirms="ok")
        assert agent.getpin() == typed("outdated")
        agent.ask("SETERROR Bad passphrase")
        assert agent.getpin() == typed("right")
        assert agent.bye().count("CONFIRM") == 1 and "77" not in stored()
        returns()

    def test_other_keys_and_locked_keyrings_are_left_alone(self):
        self.put("right", key="n/OTHER")
        Agent.declines()
        self.put("right")
        for state in ("locked", "keepassxc-locked"):
            mode.write_text(state)
            Agent.declines()
            assert "your passphrase window saved" not in check()
            assert "77" in stored() and not files() and not drain(log)

    def test_never_still_means_never(self):
        mode.write_text("locked")
        agent = Agent(pins=["typed"], confirms="third")
        agent.getpin()
        agent.bye()
        mode.write_text("open")
        types()
        assert "77" in stored() and not Polkit.calls()
