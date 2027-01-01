# Development notes

What the code alone does not tell you, and how we change it. [SECURITY.md](SECURITY.md#limits) lists what pinentry-bio cannot stop.

## Code

- On bad input, return an error, so that normal pinentry opens. A panic ends the program.
- Keep passphrases and keys in `Secret` or `Zeroizing`, and out of errors and logs.
- Before you write something, look whether we already have it. Make a helper when two places need the same code and must change together, not for a single caller or for lines that only look alike. Helpers that are easy to miss: `bus::call` for D-Bus, `fill_with_random`, and `outside::read` for the user's files, which SELinux keeps us out of.
- Keep each part to its job:
  - `src/proxy`: talks with GnuPG and normal pinentry, and decides what happens when
  - `src/auth`: asks the person, and says who wants the key
  - `src/store`: saves, encrypts and decrypts, and asks through `src/auth` before it does
  - `src/commands.rs`: `--check`, `--list`, `--forget` and `--forget-all`
- Put larger code for one system into its own file or `cfg_select!` arm, so that the code around it is the same everywhere. `unsafe` and system calls are fine where they are better.
- Delete code that only helps users of older versions.
- Comments say why, for somebody who never saw the old code. Mark a known limit: `shortcut: <the limit>, <when to change it>`.
- Write short, plain sentences: what happened, and what to do next. Never promise more protection than there is.

### Checklist

- A new file, program or D-Bus service that we reach on Linux must be allowed in `assets/pinentry-bio.cil`. Only `tests/system/vm.sh` notices if it is not, which CI runs.
- What `install.sh` installs, `--uninstall` and `--purge` must remove.
- CI tries `src/store/keyring.rs` only with GNOME's real keyring and a stand-in for KeePassXC. After changing it, also run `mise run test-linux test_kde` where KDE's keyring is installed, or say that you could not.
- Correct what becomes wrong in `README.md`, `CONTRIBUTING.md` and `SECURITY.md`. Put surprises and open points into this file. Add no other guides.

### Commits

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), such as `fix(tpm): keep the chip from helper programs`. Title: at most 72 characters. Body: why.
- One commit holds one change that works by itself, with its tests and docs.
- If users must do something or lose something they use, add `!` and a `BREAKING CHANGE:` footer that says what to do.

## Surprises

### Approval

**What the dialog says is a hint, not proof.** Malware can take any program name, git command, folder, branch and commit message, or have another program start it. It can also start pinentry-bio with any description.

What it shows:

- Of a command line, only the words known to `src/auth/request/command.rs`, also in the log: the rest could be a secret.
- The commit message only for `git commit`: other commands of git sign before they write it down.
- No branch or message if `GIT_DIR` or `--git-dir` names the repository. On a Mac, neither in `Desktop`, `Documents`, `Downloads`, `Library` or on another disk, where macOS would ask whether we may look. The log never has them.
- On Windows, a text above Windows Hello's own window, which says little about who asks.

Which program asks:

- GnuPG tells us, except on Windows, on DragonFly, and for SSH keys on FreeBSD. There we look at the system's list of connections, and name a program only if no other one talks to `gpg-agent`. FreeBSD will not need this once its GnuPG has [this patch](https://lists.gnupg.org/pipermail/gnupg-devel/2026-December/036658.html).
- SSH on Windows uses no such connection, so the dialog says GnuPG.
- GnuPG in WSL gives a number that Windows does not know. So we name the WSL system, from the folder we are started in.

When and how it asks:

- Not while the screen is locked, on Linux and the BSDs: a finger that should unlock it must approve nothing. We ask systemd or elogind, and the desktop's `org.freedesktop.ScreenSaver`. Some lock programs, such as `swaylock`, may tell neither.
- Polkit accepts our text only from users that `install.sh` listed in the policy file. Accounts made later get a general text until it runs again. A listed user's programs can also show this dialog with their own text, but approving that gives them nothing.
- Without a Polkit agent, a notification asks for the fingerprint reader directly. That needs a notification service.

### Saving

- A TPM that we cannot use stops saving, also if we only lack the permission, such as on FreeBSD when another program owns it. What is in the keyring or the folder still opens.
- A keyring counts also if it does not run yet, but the system can start it. One that nobody has used yet asks the person to set it up when we first save.
- Passphrases without a key, such as that of a file from `gpg --symmetric`, are never saved: GnuPG does not tell us whether they were right.
- Without a system log, saved passphrases are still returned. On Linux, `--check` reports that it is missing.
- `fingerprint_only` is remembered for each entry, because other programs can change the settings but not our folder. On macOS the chip's key has the rule too, and the entry says which fingers were known, to explain why the chip refuses.
- With a keyring or the Keychain, the file is written last. After a crash in between, they have an encrypted copy that nothing can open, until `--forget`.
- An entry that we cannot read, such as one from an older version, counts as not there. Saving replaces it, and `--forget-all` deletes all of them. Until then, `--list` shows it without a name.
- KeePassXC keeps old encrypted copies after a passphrase is replaced, because it may ask the person before each deletion. `--forget` moves them to its recycle bin.

Normal pinentry can save passphrases in the keyring itself, where other programs can read them. We save such an old copy our way, return it only after approval, and then offer to delete it.

- Only from an unlocked keyring: we do not ask to unlock one just to look.
- Not if `PINENTRY_KDE_USE_WALLET` is set. KDE's pinentry then saves in KDE's wallet in a way that we cannot read.
- The entry says if nobody has decided yet about the old copy. If GnuPG rejects the passphrase, the old copy is deleted without asking.
- pinentry-mac keeps one passphrase for a key's GPG and SSH use, so deleting its copy deletes it for both.

### Setup

- A mistake in the settings turns saving and returning off until it is fixed.
- Under SELinux, we can only read settings in `~/.config/pinentry-bio` and `/etc/pinentry-bio`, also with `--config`.
- A static program only finds accounts in `/etc/passwd`, so it asks `getent` for all others.
- `--purge` on macOS runs `--forget-all` for the user who started it with `sudo`. It cannot reach other users' Keychains.

## File format

A change makes saved passphrases unreadable, so it needs a new version number.

Each key has one file, named by the SHA-256 of the key identifier. Numbers are big-endian. Variable fields start with a 2-byte length.

| Field | Size |
| --- | --- |
| `PBIO` | 4 bytes |
| Version, `2` | 1 byte |
| Protection: 1 TPM, 2 keyring, 3 folder only, 4 Windows Hello, 5 the Mac's chip and the Keychain. 0: never ask to save for this key | 1 byte |
| Who may approve: 1 any way, 2 only a finger. 0 with protection 0 | 1 byte |
| User ID, or 0 on Windows | 4 bytes |
| Account name, or the SID on Windows | variable |
| Key identifier | variable |
| Guarded key, see below. Empty with protection 0 | variable |
| Encrypted passphrase. Empty with protection 0, and with 2 and 5, where the keyring or Keychain has it | variable |
| Name from GnuPG's window, for `--list` and `--forget` | variable |
| 1 if nobody has decided yet about an [old copy](#saving), else 0 | 1 byte |

- The encrypted passphrase is always 296 bytes, so that it does not show its length: a 24-byte nonce, then the encrypted 256 bytes, then a 16-byte tag. Encrypted are 1 byte with the length, the passphrase, and zeros.
- Everything before it is authenticated: if a byte changes, the passphrase does not open. What comes after it can change without that, and protects nothing.

The guarded key:

| Protection | What the file has |
| --- | --- |
| 1 | The key as the TPM sealed it |
| 2, 3 | The key itself, 32 bytes |
| 4 | The 32 bytes that Hello makes the key from, then the number of our key in Hello |
| 5 | Which fingers the chip knew, as a variable field. Empty unless only a finger may approve. Then the key as the chip encrypted it: see `src/auth/local_authentication.swift` |

In the keyring and the Keychain, the name of an encrypted passphrase has the file's name and the SHA-256 of everything before the encrypted passphrase, so that it belongs to only one version of the file.

## Platforms

| | Approval | Storage | Extra protection |
| --- | --- | --- | --- |
| Linux | Polkit, else fprintd | TPM, else keyring, else folder | SELinux, where it is on |
| FreeBSD | as on Linux | as on Linux | none |
| OpenBSD, DragonFly BSD | as on Linux | keyring, else folder | none |
| macOS | Touch ID or password | login Keychain, and folder with keys from the Secure Enclave | the Hardened Runtime keeps other code out |
| Windows | Windows Hello | folder, with keys from Windows Hello | none |

We support systems that still get security updates, if our program can run there. Before each release, look whether that changed:

- macOS: the last three versions, as Apple publishes no end dates. The oldest is in `.cargo/config.toml` and `install.sh`.
- Windows 11 24H2: older ones do not give us keys from Windows Hello. Business editions get updates until October 2027. It is in `install.ps1` and `src/auth/hello.rs`.
- FreeBSD: the newest version when this was decided, because we build and test on it. It is in `install.sh`.
- OpenBSD and DragonFly: only the version that we build on, because the download has it in its name.
- `README.md` names all of them, and `ci.yml` and `release.yml` have the versions that we test and build on.

Raising one is a breaking change.

## CI

- `ci.yml` tests pull requests, on each system that the change can affect. `.github/needed-systems.sh` knows which files a system never uses. A file that it does not list is tested everywhere.
- A rule on GitHub only lets commits into `main` after the check `passed` succeeded for them. So nothing runs on `main` itself.
- `release.yml` builds tags, and does not test again.
- If a problem in one of our libraries becomes known, every pull request fails until it is [updated](#updates), even if the problem does not concern us.

## Releasing

1. Choose the version from the commits since the last release, by [Semantic Versioning](https://semver.org) as users see it:
   - major if they must do something or lose something they use
   - minor for `feat`
   - patch for `fix` and `perf`
   - no release for anything else
2. Set it in `Cargo.toml`, and run `cargo check` to update `Cargo.lock`. Commit as `chore: release 1.2.3`, last in the pull request.
3. Let GitHub merge the pull request once it passes: `gh pr merge --auto --merge`. This adds a merge commit and deletes the branch on GitHub. Delete yours afterwards. Rebase and squash are turned off, because they drop our signatures. If `main` has moved on, GitHub waits: rebase, and let the pull request pass again.
4. Tag the merged commit: `git tag -s v1.2.3 -m "Release 1.2.3"`, then `git push origin v1.2.3`. This builds, installs and starts every archive. Only if all of them work, a draft release appears, with checksums and licences.
5. Write in the draft what changed and what users must do, then publish it on GitHub.

The Mac programs come unsigned, and `install.sh` signs them on each Mac. To sign them here, set the secrets `MACOS_CERTIFICATE_BASE64`, `MACOS_CERTIFICATE_PASSWORD` and `MACOS_SIGNING_IDENTITY`, which need a paid Apple Developer account.

## Updates

[Renovate](https://docs.renovatebot.com) proposes new versions once a week. They must be 7 days old, except for security fixes, so that others can notice a malicious one. Its settings are in `.github/renovate.json5`. GitHub may wait for your approval before CI runs on its pull requests.

To update a library yourself, run `cargo update -p <name> --precise <version>`. Without a name, it changes all of them, and nobody can review that.

| What | Where | Who notices a new version |
| --- | --- | --- |
| Rust libraries, tools | `Cargo.toml` and `Cargo.lock`, `mise.toml` | Renovate |
| Actions, pinned to exact commits so that nobody can change what they do | `.github/workflows` | Renovate |
| TPM library, with its checksum | `.github/build-static.sh` | Renovate |
| Alpine, which brings OpenSSL and the C library for Linux | `.github/build-static.sh` | Renovate, also when only the checksum changes |
| FreeBSD's OpenSSL and C library | come with FreeBSD | nobody |
| BSD, Fedora and Ubuntu versions, and GnuPG for Windows | `ci.yml`, `release.yml`, `tests/system` | nobody |

- The Linux and FreeBSD programs contain their TPM library, OpenSSL and C library. **A security fix in one of these needs a new release of ours.** If only Alpine's checksum changed, look whether that was one.
- We use the app [Forking Renovate](https://github.com/apps/forking-renovate), because the normal one can change our code and workflows.

## Waiting

- **OpenBSD and DragonFly do not use mise in CI.** They run the same `cargo` commands directly, with the system's own Rust, and do not check the formatting. Keep these commands the same as in `mise.toml`.
  - When: mise and an official Rust exist for them. On 2026-12-26 OpenBSD had neither. Then change the `bsd` job in `.github/workflows/ci.yml`.
- **OpenSSL is about 5 of the 7 MB of the Linux and FreeBSD programs**, and only the TPM library uses it. Mbed TLS is much smaller.
  - When: a release of tpm2-tss [supports Mbed TLS 4](https://github.com/tpm2-software/tpm2-tss/issues/3172). On 2026-12-27 it only worked with 3.6, which gets no fixes after March 2027. Then use `--with-crypto=mbed` in `.github/build-static.sh`, and update `.github/licenses-static.txt`.
- **CI tests all three BSDs even if a change can only affect FreeBSD**, such as one to `.github/build-static.sh` or `src/store/tpm/chip.rs`. That wastes two machines, but hides nothing.
  - When: such changes become frequent. On 2027-01-01, only 1 of 20 pull requests was one. Then give FreeBSD its own job in `ci.yml` and its own answer in `.github/needed-systems.sh`.
- **macOS 15 is the oldest version that we support**, and GitHub [removes its machines](https://github.com/actions/runner-images/issues/15456) on 2027-11-29. On some days from 2027-11-01, they fail on purpose.
  - When: before 2027-11-01. Then require macOS 26, which is a breaking change, and remove macOS 15 from `ci.yml`. If Apple still updates macOS 15, it could also stay without tests, but then say so under **Untested**.

## Untested

These need a person or a computer that CI does not have. [Tell us](https://github.com/mnalmahmud/pinentry-bio/issues/new/choose) how it went.

**On every system:** save a passphrase, run `gpgconf --kill gpg-agent`, approve, and sign. Then cancel, use a wrong finger, and use the login password.

### Linux and the BSDs

A real TPM and fingerprint reader worked on Linux with KDE on 2027-01-01, with version 3.0.0: the steps above, and `fingerprint_only`.

- Linux distributions older than Ubuntu 26.04 and Fedora 45, which CI uses.
- A restart of the computer with a real TPM.
- The Polkit dialog on a BSD desktop: nobody has tried it yet.
- `fingerprint_only`: whether desktops other than KDE report a closed notification.
- The window in which a real keyring that nobody has used yet is set up, when we first save.
- Real keyrings other than GNOME's and KDE's. KeePassXC was tried on 2026-12-30, with a 2.8.0 pre-release built from source.

### macOS

Touch ID [worked on a MacBook Pro M4 Pro](https://github.com/mnalmahmud/pinentry-bio/issues/14) with version 2, but a script stood in for `gpg-agent` there. Nobody has tried the new storage of version 3.

- The steps above with real GnuPG, the login password and an Apple Watch.
- `fingerprint_only`: wrong fingers until Touch ID locks, a new finger, and a closed lid.
- A request while the screen is locked.
- What macOS asks before we read what `pinentry-mac` saved, and whether deleting that asks again.
- Whether `pinentry-mac` ignores its own Keychain once the key identifier is hidden. Its source says so.
- ML-KEM in the chip of older Macs. If a chip refuses, entries are saved without it, and `--check` says so.
- System Integrity Protection turned on: `tests/system/macos.py` must show that other programs' code is kept out. GitHub's Macs seem to have it off.
- Releases: notarizing the macOS build.

### Windows

Windows Hello [worked on Windows 11](https://github.com/mnalmahmud/pinentry-bio/issues/16) with version 2: save, approve, sign, cancel and `--forget`.

- The same with the new storage of version 3.
- After a restart of the computer, in WSL, and over Remote Desktop.
- A request while the screen is locked.
- Whether Hello's window comes to the front: from a terminal, an editor, over WSL and while saving. The same for normal pinentry after a cancel. `in_window` in `src/auth/hello.rs` asks for that.
- WSL on an ARM computer: GitHub's ARM machines have no WSL, so CI only tests Windows itself there.

## Planned

- **Saving smart card PINs**, once someone with a card can test it. An emulated card is enough for the first tests. A few wrong PINs lock a card, so:
  - Return a saved PIN only if no try has failed since the card was last unlocked, and delete it after one failure. Never rely only on GnuPG's text for that: it can be translated.
  - Never save the admin PIN, a reset code or a new PIN.
  - GnuPG gives no key identifier for a card, only a text with its number. If we cannot read that for certain, do nothing.

## Not planned

Suggest one of these again only if its reason no longer holds.

| Idea | Why not |
| --- | --- |
| A secret phrase that proves the window is real | Malware running as the user gets around it |
| Passphrases from password managers, files or commands | Malware gets around that too. Pasting a passphrase once and saving it is simpler and better protected |
| A command that sets up GnuPG | It was built and removed again: not worth it |
| Sandboxes other than SELinux, such as AppArmor, Landlock, pledge and Capsicum | Not worth it |
| Packages for Arch or Homebrew | Nobody wants to maintain them |
