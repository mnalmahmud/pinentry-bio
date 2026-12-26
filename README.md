# pinentry-bio

Unlock your GPG keys with a fingerprint or your login password, instead of typing the passphrase every time.

You type a passphrase once and choose **Save**. Next time GnuPG needs it, you approve with a touch, and pinentry-bio fills it in. If anything goes wrong, your normal passphrase window opens.

Works on Linux, FreeBSD, OpenBSD and macOS. **Still new:** nobody has tried Touch ID or a real fingerprint reader with it yet.

## Install

**1. Install what it needs.** You already need a working GnuPG.

| System | Command |
| --- | --- |
| Debian, Ubuntu | `sudo apt install libtss2-dev` |
| Fedora | `sudo dnf install tpm2-tss` |
| Arch | `sudo pacman -S tpm2-tss` |
| Gentoo | `sudo emerge app-crypt/tpm2-tss` |
| FreeBSD | `sudo pkg install tpm2-tss polkit dbus` |
| OpenBSD | `doas pkg_add polkit dbus` |
| macOS | `brew install pinentry-mac` |

**2. Install pinentry-bio.** On Linux, the archive needs glibc 2.39 or newer, as in Debian 13 and Ubuntu 24.04; on an older system, [build it yourself](#build-it-yourself). Download the archive for your system from the [releases](https://github.com/mnalmahmud/pinentry-bio/releases), unpack it, and run this in its folder:

```sh
sudo ./install.sh
```

**3. Turn it on.** Add this line to `~/.gnupg/gpg-agent.conf`, or to `gpg-agent.conf` in your own folder if you set `GNUPGHOME`:

```text
pinentry-program /usr/local/bin/pinentry-bio
```

Then restart the agent and check that everything works:

```sh
gpgconf --kill gpg-agent
pinentry-bio --check
```

### Build it yourself

You need [Rust](https://rustup.rs) 1.98 or newer. Fedora also needs `tpm2-tss-devel`, and FreeBSD `llvm` and `pkgconf`.

```sh
cargo build --locked --release
sudo ./install.sh
```

## Use

| To | Run |
| --- | --- |
| See what works and how to fix what doesn't | `pinentry-bio --check` |
| Delete everything you saved | `pinentry-bio --forget` |
| Delete one key's passphrase | `pinentry-bio --forget KEYGRIP` (from `gpg -K --with-keygrip`) |
| See when saved passphrases were used | `sudo journalctl -t pinentry-bio` |
| Uninstall, but keep what is saved | `sudo ./install.sh --uninstall` |
| Uninstall and delete everything, for all users | `sudo ./install.sh --purge` (on a Mac, first `pinentry-bio --forget`) |

GnuPG itself remembers a passphrase for 10 minutes, and doesn't ask for approval during that time.

Settings are optional: copy [config.toml](assets/config.toml) to `~/.config/pinentry-bio/config.toml`.

## Is it safe?

Saved passphrases are encrypted, and other users and programs cannot read them. The key is kept in your computer's TPM chip if it has one. On a Mac, they are in your Keychain.

What you should do:

- **Encrypt your disk.** Without a TPM or a desktop keyring, someone who steals the disk could otherwise read what you saved.
- **Cancel any approval you didn't expect.** A malicious program running as you can ask for one, and the dialog cannot say which key it is for.
- **Never add anyone to the `pinentry-bio` group.** It would remove their protection.
- **Use a security key**, such as a YubiKey, for keys that matter most. No software can fully protect a passphrase from malware that already runs as you.

[DEVELOPMENT.md](DEVELOPMENT.md#what-it-cannot-stop) has the full list of what it cannot stop.

## Something doesn't work?

Run `pinentry-bio --check` first. If that doesn't help:

- **No approval dialog on Linux or a BSD:** your desktop must run a Polkit agent. Most do; on Sway, Hyprland and similar, start one yourself. On a BSD, start the desktop with `ck-launch-session`.
- **macOS refuses to open it:** run `xattr -dr com.apple.quarantine .` in the unpacked folder.
- **macOS asks about the Keychain after an upgrade:** choose Always Allow.
- **Everything saved is gone after going back to a btrfs snapshot:** run `install.sh` again and save again. Snapshots leave saved passphrases out on purpose.
