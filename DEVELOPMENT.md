# Development notes

What the code alone does not tell you.

The rules that no change may break are in [AGENTS.md](AGENTS.md#rules-that-must-not-break), for people too.

## Test

[mise](https://mise.jdx.dev) installs the right Rust. CI runs all of this.

```sh
mise run lint
mise run shellcheck
mise run arbitre
mise run audit
mise run test
mise run test-linux
```

| In `tests` | What it has |
| --- | --- |
| `proxy.rs` | Passing messages through, on every system: `mise run test` |
| `linux` | Everything else, in private mounts, so your system is not changed: `mise run test-linux` |
| `system` | Installing and using it on a whole computer, which this changes |
| `fakes` | Stand-ins for normal pinentry, Polkit, the keyring, the fingerprint reader and Windows Hello |
| `helpers` | What the Python tests share: `agent.py` stands in for `gpg-agent` |

`test-linux` needs `dbus-daemon`, `polkitd`, `swtpm`, and Python with `dbus` and `gi`. To run only some tests, name them:

```sh
mise run test-linux test_tpm test_saving.Saving.test_gnome_can_save
```

CI does not have KDE's own keyring, so run `test_kde` on a KDE desktop after changing `src/store/keyring.rs`.

On Windows, only `lint`, `audit`, `test` and `build` work, and `tests/system/windows.py`. They use a fake Windows Hello, `tests/fakes/webauthn.rs`: `mise run test` puts it beside the program, and `windows.py` in the place of Windows' own.

In `tests/system`, `vm.sh` runs `linux.py` in a virtual machine with Fedora and SELinux. It needs podman, qemu, swtpm and `/dev/kvm`. Run the others only in a throwaway computer.

## What it cannot stop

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

## Behaviour that surprises

- The dialog shows the commit message only for `git commit`: other commands of git sign before they write it down. It shows no branch or message if `GIT_DIR` or `--git-dir` names the repository, nor on a Mac in `Desktop`, `Documents`, `Downloads`, `Library` or on another disk, where macOS would ask whether we may look. The system log leaves both out.
- Of a command line, only a few known words are shown or logged, see `src/auth/request/command.rs`: the rest could be a secret.
- `fingerprint_only` is remembered for each entry by an empty `<name>.finger` file, because other programs can change the settings but not our folder. On macOS the chip's key has the rule, and the file only says which fingers were known, to explain why the chip refuses.
- What normal pinentry saved itself is only taken over from an unlocked keyring, and not from KDE's own wallet interface (`PINENTRY_KDE_USE_WALLET`). pinentry-mac keeps one passphrase for a key's GPG and SSH use, so deleting its copy deletes it for both. An empty `<name>.taken` file says that nobody has decided yet about the old copy. If GnuPG rejects what was taken over, the old copy is deleted without asking.
- Under SELinux, a configuration outside `~/.config/pinentry-bio` and `/etc/pinentry-bio` cannot be read, also not through `--config`.
- Windows Hello says little about who asks, so we show a line of text above its window.
- A mistake in the configuration turns saving and returning off until it is fixed.
- While the screen is locked, nothing asks for approval on Linux and the BSDs, so that a finger that should unlock it approves nothing. We ask systemd or elogind, and the desktop's `org.freedesktop.ScreenSaver`. Some lock programs, such as `swaylock`, may tell neither.
- KeePassXC as the keyring keeps old encrypted copies when a passphrase is saved again or GnuPG rejects it, because it may ask before deleting. `--forget` moves them to its recycle bin. The tests only have a fake one; on 2026-12-30 it was tried with a real 2.8.0 pre-release, built from source.
- Without a Polkit agent, a notification asks for the fingerprint reader directly. That needs a notification service.
- `--purge` on macOS runs `--forget` for the user who started it with `sudo`. Other users' Keychains are out of its reach.
- The Linux and FreeBSD programs are static, so they bring their own TPM library, OpenSSL and C library. `.github/build-static.sh` builds them. A security fix in one of them needs a new release: for the TPM library, change its version and checksum there; the others come from Alpine or FreeBSD. Renovate proposes new versions of the TPM library and of Alpine. It also proposes a new checksum when Alpine rebuilds its image, which has the same OpenSSL and C library: then look whether that was a security fix. Nothing watches those of FreeBSD.
- A static program only finds accounts in `/etc/passwd`, so it asks `getent` for all others.

## Entry file format

Changing it makes saved passphrases unreadable, so a change needs a new version number. Numbers are big-endian. Variable fields start with a 2-byte length, except the last.

| Field | Size |
| --- | --- |
| `PBIO` | 4 bytes |
| Version, `1` | 1 byte |
| Storage: 1 TPM, 2 keyring, 3 folder, 4 Windows Hello | 1 byte |
| User ID, or 0 on Windows | 4 bytes |
| Account name, or the SID on Windows | variable |
| Key identifier | variable |
| Key: 32 bytes, or sealed by the TPM. On Windows, the 32 bytes that Hello makes the key from, then the number of our key in Hello | variable |
| Nonce (24 bytes), then the encrypted passphrase with its tag. With storage 2 this part is in the keyring | the rest |

The file is named by the SHA-256 of the key identifier. Everything before the nonce is authenticated. An empty `<name>.never` file means "never ask for this key". `<name>.name` is only for `--list` and `--forget`: the key identifier, then a line with the name from GnuPG's window. macOS uses only these and `<name>.finger`, see below: its entries are Keychain items, whose format is in `src/auth/macos.swift`.

## Platform differences

Code for one platform is in its own file or `cfg_select!` arm, so it is only compiled there.

| | Approval | Storage | Extra protection |
| --- | --- | --- | --- |
| Linux | Polkit, else fprintd | TPM, else keyring, else folder | SELinux, where it is on |
| FreeBSD | Polkit, else fprintd | TPM, else keyring, else folder | none |
| OpenBSD | Polkit, else fprintd | keyring, else folder | none |
| DragonFly BSD | Polkit, else fprintd | keyring, else folder | none |
| macOS | Touch ID or password | login Keychain, encrypted by the Secure Enclave | the Hardened Runtime keeps other code out |
| Windows | Windows Hello | folder, with keys from Windows Hello | none |

## Releasing

1. Choose the version from the commits since the last release: see [Commits and versions](AGENTS.md#commits-and-versions). Set it in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, commit as `chore: release 1.2.3` and push.
2. Rehearse: `gh workflow run ci.yml -f rehearsal=true` runs every check, builds and installs every archive, and publishes nothing.
3. `git tag v1.2.3 && git push origin v1.2.3`. If everything passes, a draft release appears with all archives, checksums and licences.
4. Write what changed in the draft, then publish it on GitHub.

Without the secrets `MACOS_CERTIFICATE_BASE64`, `MACOS_CERTIFICATE_PASSWORD` and `MACOS_SIGNING_IDENTITY`, which need a paid Apple Developer account, the Mac programs come unsigned and `install.sh` signs them on each Mac.

## To tidy later

- **OpenBSD and DragonFly do not use mise in CI.** Every other system runs `mise run lint` and `test`; these run the same `cargo` commands directly, with the system's own Rust, but do not check the formatting. On 2026-12-26 mise had no OpenBSD package or download, and Rust had no official OpenBSD build for mise to install. For DragonFly, look for the same. If both exist, change the `bsd` job in `.github/workflows/ci.yml`. Until then, keep its commands the same as in `mise.toml`.
- **Actions in CI are pinned to exact commits**, so that nobody can change what they do. [Renovate](https://docs.renovatebot.com) proposes new versions once a week, also of our Rust libraries, the tools in `mise.toml`, and the TPM library and Alpine in `.github/build-static.sh`. Its settings are in `.github/renovate.json5`. We use the app [Forking Renovate](https://github.com/apps/forking-renovate), because it can only read our code; the normal one can also change it and the workflows. GitHub may wait for your approval before CI runs on its pull requests. It does not know the BSD, Fedora and Ubuntu versions and GnuPG for Windows in the tests.
- **What the approval dialog says is a hint, not proof.** Malware can take any program name, git command, folder, branch and commit message, or have another program start it, and can start pinentry-bio with any description. Polkit accepts our text only from users that `install.sh` listed in the policy file; accounts made later get a general text until it runs again. A listed user's programs can also show this dialog with a text of their own, but approving that gives them nothing. GnuPG tells us which program asks, except on Windows, on DragonFly, and for SSH keys on FreeBSD. There we look at the system's list of connections, and only name a program if it is the only one that `gpg-agent` talks to. SSH uses no such connection on Windows, so it says GnuPG there. GnuPG inside WSL knows it too, but only by a number that Windows does not know, so there we name the system, from the folder we are started in. Once FreeBSD's GnuPG has [this patch](https://lists.gnupg.org/pipermail/gnupg-devel/2026-December/036658.html), our own search is only for DragonFly and Windows.
- **OpenSSL is most of the Linux and FreeBSD programs**, about 5 of 7 MB, and only the TPM library uses it. Mbed TLS would do the same in a fraction of that, but on 2026-12-27 tpm2-tss only worked with version 3.6, which gets no fixes after March 2027. Once [tpm2-tss supports version 4](https://github.com/tpm2-software/tpm2-tss/issues/3172) in a release, switch in `.github/build-static.sh` with `--with-crypto=mbed`, and update `.github/licenses-static.txt`.

## Not done yet

- Try by hand on real hardware: save, `gpgconf --kill gpg-agent`, approve, sign. Then cancel, a wrong finger, and the login password. Nothing below has been tried with a person yet: Touch ID, a real TPM, the Polkit dialog on a BSD desktop.
- **Windows Hello with a person.** Its answers in the tests are made up from Microsoft's documentation. Try: save, `gpgconf --kill gpg-agent`, approve, sign; then cancel, a restart of the computer, and all of it in WSL. Also look whether Hello's window comes to the front, from a terminal, an editor, over WSL and while saving, and normal pinentry after a cancel. `in_window` in `src/auth/hello.rs` asks for that.
- WSL on an ARM computer: GitHub's ARM machines have no WSL, so CI only tests Windows itself there.
- A Mac with System Integrity Protection on: `tests/system/mac.py` must show that other programs' code is kept out. GitHub's Macs seem to have it off.
- `fingerprint_only` on a Mac with Touch ID: approve, a wrong finger until Touch ID locks, add a finger, and a closed lid. On Linux: whether every desktop reports a closed notification.
- On a Mac and on Windows: what happens to a request while the screen is locked.
- The question of macOS before we read what `pinentry-mac` saved, and whether deleting that asks again.
- ML-KEM in the chip of older Macs. If a chip refuses, entries are saved without it, and `--check` does not mention quantum computers.
- `pinentry-mac` should ignore its own Keychain once the key identifier is hidden. That comes from reading its source.
- Releases: notarizing the macOS build.

## Planned

- **Saving smart card PINs**, once someone with a card can test it. An emulated card is enough for the first tests. A few wrong PINs lock a card, so:
  - Return a saved PIN only if no try has failed since the card was last unlocked, and delete it after one failure. Never rely only on GnuPG's text for that: it can be translated.
  - Never save the admin PIN, a reset code or a new PIN.
  - GnuPG gives no key identifier for a card, only a text with its number. If we cannot read that for certain, do nothing.
