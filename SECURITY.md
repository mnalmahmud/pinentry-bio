# Security

## Report a problem

Please [report it privately](https://github.com/mnalmahmud/pinentry-bio/security/advisories/new), not in a public issue. Say:

- what somebody could do, and what they need for it, such as another account on the computer or a program running as you
- how to see it happen
- your system, and what `pinentry-bio --version` and `pinentry-bio --check` say

Never send a real passphrase or private key.

Only the newest release gets fixes.

## What counts

A way around one of the [rules that must not break](AGENTS.md#rules-that-must-not-break) is a security problem. For example:

- a saved passphrase is returned without approval
- another user, or on Linux, macOS and the BSDs another program of yours, reads what is saved
- a passphrase ends up unencrypted on the disk, or in a log

If you are not sure, report it privately anyway.

## What it cannot stop

These limits are known. A way to improve one is welcome as a normal issue.

- Root.
- A program running as you that shows a fake pinentry or approval dialog, or watches you type. With your login password it can approve by itself. On X11 every program can watch you type; Wayland prevents that.
- A program running as you that starts pinentry-bio itself. If you approve, it has your passphrase for good.
- A program running as you that deletes entries or saves a wrong one. It cannot read any this way.
- A program that uses `gpg-agent` while that still remembers a passphrase.
- Passphrases that normal pinentry saved in the keyring before. They stay there until you delete them, which pinentry-bio offers after it takes one over.
- A stolen computer, not only its disk: the thief can start it and use its TPM. Disk encryption prevents that.
- On Windows, a program running as you that asks Hello for our key itself. Hello's window then names our site, but not the program. If you approve, it gets the keys of up to two entries.
- On Windows, a program running as you that reads our memory just after you approve. Windows does not separate the programs of one user. The same goes for a Mac with System Integrity Protection turned off.
- Old copies of deleted entries in backups and snapshots of `/var/lib/pinentry-bio`, or `/var/db/pinentry-bio` on the BSDs. Only on btrfs does the installer keep them out of system snapshots.

What limits the damage is the line in the system log before each returned passphrase, which other programs of the user cannot prevent. Without systemd it is in `/var/log/auth.log`, `authlog` or `secure`.
