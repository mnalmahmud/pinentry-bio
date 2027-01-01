# Security

## Report a problem

Please [report it privately](https://github.com/mnalmahmud/pinentry-bio/security/advisories/new), not in a public issue. Say:

- what somebody could do, and what they need for it, such as another account on the computer or a program running as you
- how to see it happen
- your system, and what `pinentry-bio --version` and `pinentry-bio --check` say

Never send a real passphrase or private key.

Only the newest release gets fixes.

## What counts

These are security problems, for example:

- a saved passphrase is returned without approval
- another user, or on Linux, macOS and the BSDs another program of yours, reads what is saved
- a passphrase ends up unencrypted on the disk, or in a log

If you are not sure, report it privately anyway.

## Limits

These are known. Ideas against them are welcome as normal issues.

**Root** can do everything.

**A program running as you** can:

- show a fake pinentry or approval dialog, or approve by itself if it knows your login password. On X11, but not Wayland, it can watch you type.
- start pinentry-bio itself. If you approve, it has your passphrase for good.
- use `gpg-agent` while that still remembers a passphrase.
- delete entries or save a wrong one, but not read any this way.
- read what normal pinentry saved in the keyring, until you delete it. pinentry-bio offers that after taking it over.

**On Windows**, it can also:

- ask Hello for our key. Hello's window then names our site, but not the program. If you approve, it gets the keys of up to two entries.
- read our memory just after you approve. So can a program on a Mac with System Integrity Protection turned off.

**Somebody with your whole computer** can start it and use its TPM. Disk encryption prevents that.

**Old copies** of deleted entries can stay in backups and snapshots of `/var/lib/pinentry-bio`, or `/var/db/pinentry-bio` on the BSDs. The installer keeps them out of system snapshots only on btrfs.

Before returning a passphrase, pinentry-bio writes a line to the system log, which your other programs cannot prevent. See [how to read it](README.md#reading-the-log).
