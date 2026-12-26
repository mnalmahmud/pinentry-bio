# pinentry-bio

Unlock your GPG keys with a fingerprint or your login password, instead of typing the passphrase every time.

Type a passphrase once and choose **Save**. Next time, a touch or your login password is enough. If anything goes wrong, you type it as usual.

Works on Linux, FreeBSD, OpenBSD and macOS. **Still new:** nobody has tried Touch ID or a real fingerprint reader with it yet.

[Windows 11](#windows), also with WSL, is a **preview**: only our tests have used it, with a fake Windows Hello.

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

### Windows

You need Windows 11 with a PIN, fingerprint or face set up in Settings > Accounts > Sign-in options, and [Gpg4win](https://www.gpg4win.org), also if you only use GnuPG in WSL. Your passphrase window comes from it.

Download the Windows archive, `aarch64` for an ARM computer and `x86_64` for all others, from the [releases](https://github.com/mnalmahmud/pinentry-bio/releases) and unpack it. In its folder, open a terminal as administrator and run:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

Then add one line to `gpg-agent.conf`, and run `gpgconf --kill gpg-agent`:

| You use GnuPG | File | Line |
| --- | --- | --- |
| on Windows | `%APPDATA%\gnupg\gpg-agent.conf` | `pinentry-program C:\Program Files\pinentry-bio\pinentry-bio.exe` |
| in WSL | `~/.gnupg/gpg-agent.conf` in WSL | `pinentry-program /mnt/c/Program Files/pinentry-bio/pinentry-bio.exe` |

To check that everything works, run this in PowerShell. Wherever this page says `pinentry-bio`, use the same full path:

```powershell
& "C:\Program Files\pinentry-bio\pinentry-bio.exe" --check
```

The first time you save a passphrase, Windows Hello asks you three times: once to make a key, and twice to make sure that it always works.

### Use a fingerprint reader

On a Mac, Touch ID works by itself. On Linux, first add your finger in your desktop's settings or with `fprintd-enroll`. If the approval window still only asks for your password, let your system accept fingerprints. This also applies to `sudo` and logging in.

| System | Command |
| --- | --- |
| Debian, Ubuntu | `sudo apt install libpam-fprintd`, then `sudo pam-auth-update --enable fprintd` |
| Fedora | `sudo dnf install fprintd-pam`, then `sudo authselect enable-feature with-fingerprint` |
| Others | See [fprint in the Arch Wiki](https://wiki.archlinux.org/title/Fprint) |

### Use it for SSH keys

GnuPG can also keep your SSH keys, and then they work the same way. Add this line to `gpg-agent.conf`:

```text
enable-ssh-support
```

Add this one to your shell's startup file, such as `~/.bashrc` or `~/.zshrc`:

```sh
export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)
```

Then run `gpgconf --kill gpg-agent`, open a new terminal, and add your key with `ssh-add ~/.ssh/id_ed25519`. GnuPG asks for its passphrase, and for a new one to keep it with.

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
| See what used your saved passphrases, and when | `sudo journalctl -t pinentry-bio`, or without systemd, look in `/var/log/auth.log`, `authlog` or `secure` |
| Uninstall, but keep what is saved | `sudo ./install.sh --uninstall` |
| Uninstall and delete everything, for all users | `sudo ./install.sh --purge` (on a Mac, first `pinentry-bio --forget`) |

On Windows, what used your passphrases is in the Event Viewer under Windows Logs > Application. To uninstall, run `install.ps1 -Uninstall` the way you installed it, and `--forget` before that to delete everything.

GnuPG remembers a passphrase for 10 minutes, or 30 for SSH keys, so it won't ask every time.

Settings are optional: copy [config.toml](assets/config.toml) to `~/.config/pinentry-bio/config.toml`.

## Is it safe?

Saved passphrases are encrypted, and other users and programs cannot read them. The key is kept in your computer's TPM chip if it has one. On a Mac, they are in your Keychain. On Windows, only Windows Hello can open them, so other programs can copy the files but not read them.

- **Encrypt your disk.** Without a TPM or a desktop keyring, a thief with your disk could read what you saved.
- **Cancel any approval you didn't expect**, and then the passphrase window that opens next. The approval window names the key, the program and what started it, such as "git, started by code", but malware can lie about all of them. On FreeBSD and Windows, the program is always "GnuPG".
- **Never add anyone to the `pinentry-bio` group.** It would remove their protection.
- **Use a security key**, such as a YubiKey, for keys that matter most. Malware on your account can still trick or watch you.

More in [what it cannot stop](DEVELOPMENT.md#what-it-cannot-stop).

## Something doesn't work?

Run `pinentry-bio --check` first. If that doesn't help:

- **No approval dialog on Linux or a BSD:** your desktop must run a Polkit agent. Most do; on Sway, Hyprland and similar, start one yourself. On a BSD, start the desktop with `ck-launch-session`.
- **You use a Mac over SSH:** you type the passphrase in the terminal, because nobody may be at the Mac's screen. In tmux, first run `export PINENTRY_USER_DATA=USE_CURSES=1`.
- **macOS refuses to open it:** run `xattr -dr com.apple.quarantine .` in the unpacked folder.
- **macOS asks about the Keychain after an upgrade:** choose Always Allow.
- **Everything saved is gone after going back to a btrfs snapshot:** run `install.sh` again and save again. Snapshots leave saved passphrases out on purpose.
