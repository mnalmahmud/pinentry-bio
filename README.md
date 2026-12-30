# pinentry-bio

Unlock your GPG and SSH keys with a fingerprint or your login password, instead of typing the passphrase every time.

You type a passphrase once and choose **Save**. The next time GnuPG needs it, you see who is asking and approve it:

> git commit in ~/work/shop, started by code, wants to use your key Alice
>
> On main: Fix the login page

If you refuse, or anything goes wrong, you type the passphrase as usual.

| System | You approve with | Passphrases are protected by |
| --- | --- | --- |
| Linux | Fingerprint or login password | TPM chip, else desktop keyring, else a protected folder |
| FreeBSD 15.2 or newer | Fingerprint or login password | TPM chip, else desktop keyring, else a protected folder |
| OpenBSD 8.0 | Fingerprint or login password | Desktop keyring, else a protected folder |
| DragonFly BSD 6.4 | Fingerprint or login password | Desktop keyring, else a protected folder |
| macOS on Apple silicon | Touch ID, Apple Watch or login password | The Mac's security chip |
| Windows 11 24H2 or newer, and WSL | Windows Hello: fingerprint, face or PIN | Windows Hello |

Not everything works on every system: see [the differences](#differences-between-systems).

## Install

You need a working GnuPG.

### Linux, macOS and the BSDs

1. On a Mac, run `brew install pinentry-mac`. On FreeBSD and DragonFly BSD, run `sudo pkg install polkit dbus`. On OpenBSD, run `doas pkg_add polkit dbus`. Linux needs nothing.

2. Install pinentry-bio. It asks for your password to finish:

   ```sh
   curl -fsSL https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.sh | sh
   ```

   Without `curl`, start the line with `wget -qO-` on Linux, `fetch -o -` on FreeBSD and DragonFly BSD, or `ftp -o -` on OpenBSD.

3. Add this line to `~/.gnupg/gpg-agent.conf`:

   ```text
   pinentry-program /usr/local/bin/pinentry-bio
   ```

4. Restart GnuPG's agent and check that everything works:

   ```sh
   gpgconf --kill gpg-agent
   gpgconf --launch gpg-agent
   pinentry-bio --check
   ```

### Windows and WSL

1. Install the latest Windows updates, from February 2026 or newer. Set up a PIN, fingerprint or face in Settings > Accounts > Sign-in options.

2. Install [Gpg4win](https://www.gpg4win.org), even if you only use GnuPG in WSL. The window you type passphrases in comes from it.

3. Open a terminal as administrator and install pinentry-bio:

   ```powershell
   irm https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.ps1 | iex
   ```

4. Add one line to `gpg-agent.conf`:

   | You use GnuPG | File | Line |
   | --- | --- | --- |
   | on Windows | `%APPDATA%\gnupg\gpg-agent.conf` | `pinentry-program C:\Program Files\pinentry-bio\pinentry-bio.exe` |
   | in WSL | `~/.gnupg/gpg-agent.conf` in WSL | `pinentry-program /mnt/c/Program Files/pinentry-bio/pinentry-bio.exe` |

5. Run `gpgconf --kill gpg-agent` where you use GnuPG. Then check that everything works, in PowerShell:

   ```powershell
   & "C:\Program Files\pinentry-bio\pinentry-bio.exe" --check
   ```

The first time you save a passphrase, Windows Hello asks three times, to make a key and test it. After that, it asks once.

Rather not run a script from the internet? [Install it by hand](#installing-by-hand).

## Upgrade

Run the install command again. Your saved passphrases and settings stay. To hear about new versions, choose Watch > Custom > Releases on GitHub.

## Use

| To | Run |
| --- | --- |
| See what works, and how to fix what doesn't | `pinentry-bio --check` |
| See which keys you saved | `pinentry-bio --list` |
| Delete one key's passphrase | `pinentry-bio --forget alice@example.com` |
| Delete everything you saved | `pinentry-bio --forget` |

For one key, part of its name is enough, or its keygrip from the list. You see what will be deleted first.

On Windows, use the full path from step 5 instead of `pinentry-bio`.

GnuPG itself remembers a passphrase for 10 minutes, or 30 for SSH keys, so you are not asked every time.

### Fingerprint on Linux

Add your finger in your desktop's settings or with `fprintd-enroll`. If you are still only asked for your password, let your system accept fingerprints. This also turns them on for `sudo` and logging in.

| System | Command |
| --- | --- |
| Debian, Ubuntu | `sudo apt install libpam-fprintd && sudo pam-auth-update --enable fprintd` |
| Fedora | `sudo dnf install fprintd-pam && sudo authselect enable-feature with-fingerprint` |
| Others | See [fprint in the Arch Wiki](https://wiki.archlinux.org/title/Fprint) |

### Fingerprint only

Your login password also approves, so whoever knows it can use your keys. To allow only your fingerprint, set `fingerprint_only = true` in the [settings](#settings). If the reader breaks, you type the key's own passphrase.

- What you save while this is on stays that way, even if somebody changes the setting. To undo it, use `--forget`.
- **On a Mac**, the security chip itself refuses the password, and the Apple Watch. After you add or remove a finger, you type each passphrase once and save it again. For what you saved before turning this on, use `--forget` and save it again.
- **On Linux and the BSDs**, a notification asks for your finger. Close it to type the passphrase instead. This is weaker than on a Mac: whoever knows your password can usually add a finger too.
- **On Windows** this does nothing, because Windows Hello always accepts its PIN too.

### SSH keys

GnuPG can also hold your SSH keys. On Linux, macOS and the BSDs:

1. Add `enable-ssh-support` to `~/.gnupg/gpg-agent.conf`.
2. Add this to your shell's startup file, such as `~/.bashrc` or `~/.zshrc`:

   ```sh
   export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)
   gpgconf --launch gpg-agent  # ssh can't start it
   # ssh can't say which screen you are at either
   [ -z "$DISPLAY$WAYLAND_DISPLAY" ] || gpg-connect-agent updatestartuptty /bye >/dev/null
   ```

3. Run `gpgconf --kill gpg-agent`, open a new terminal and add your key with `ssh-add ~/.ssh/id_ed25519`. GnuPG asks for the key's passphrase, then for a new one to keep it with.

### Passphrases saved before

If your passphrase window already saved a passphrase in your desktop keyring or, with pinentry-mac, in your Keychain, you don't need to type it again. The first time you approve it, pinentry-bio takes it over and asks whether to delete that old copy, which other programs may be able to read. On a Mac, macOS first asks whether pinentry-bio may read it. `pinentry-bio --check` says how many are left.

### Settings

You can turn pinentry-bio off, allow only your fingerprint, choose another passphrase window or get more logs. Copy [config.toml](assets/config.toml) to `~/.config/pinentry-bio/config.toml`, or on Windows to `%APPDATA%\pinentry-bio\config.toml`, and change it there.

## Security

Saved passphrases are always encrypted. Other users cannot read them, and neither can your other programs. Every time one is used, the [system log](#reading-the-log) says who asked for which key.

- **Cancel any approval you didn't expect**, and the passphrase window that opens after it. The program's name, folder and commit message help you notice one, but malware can lie about them. [Windows](#differences-between-systems) can't always say who asks.
- **Encrypt your disk.** Without a TPM or a keyring, a thief with your disk could read what you saved. A thief with the whole computer could also use its TPM.
- **Never add anyone to the `pinentry-bio` group.** Their saved passphrases would lose their protection.
- **Use a security key**, such as a YubiKey, for the keys that matter most. Malware running as you can still watch or trick you.

[SECURITY.md](SECURITY.md#what-it-cannot-stop) lists everything it cannot stop.

## Problems

Run `pinentry-bio --check` first. It tells you how to fix most things.

- **No approval window on Linux or a BSD:** your desktop needs a Polkit agent. Most have one. On Sway, Hyprland and similar, start one yourself. On a BSD, start the desktop with `ck-launch-session`. If only `ssh` gets none, add the lines for [SSH keys](#ssh-keys) to your shell's startup file.
- **KeePassXC asks again after each approval:** it asks for every program that reads from it, and can't see that this one is pinentry-bio. To stop that, turn off "Confirm when passwords are retrieved by clients" in its Secret Service settings, and share only a group that has nothing else in it: every program can then read that group. What pinentry-bio saves there is encrypted.
- **`ssh` says "Permission denied (publickey)":** `gpg-agent` may not be running, and `ssh` can't start it. Run `gpgconf --launch gpg-agent`.
- **A Mac over SSH only asks for the passphrase:** this is on purpose, because you may not be at its screen. It notices tmux and mosh too. In `screen` and similar programs, first run `export PINENTRY_USER_DATA=USE_CURSES=1`.
- **macOS asks about the Keychain after an upgrade:** choose Always Allow.
- **Everything is gone after going back to a btrfs snapshot:** snapshots leave saved passphrases out on purpose. Install it again and save them again.

Still stuck? [Open an issue](https://github.com/mnalmahmud/pinentry-bio/issues) with what `--check` says. Report a security problem [privately](https://github.com/mnalmahmud/pinentry-bio/security/advisories/new).

## Uninstall

On Linux, macOS and the BSDs, this removes the program and keeps what you saved:

```sh
curl -fsSL https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.sh | sh -s -- --uninstall
```

With `--purge` instead, it also deletes the saved passphrases of **all users**, but on a Mac only yours.

On Windows, as administrator. To delete what you saved too, first run `--forget`:

```powershell
& ([scriptblock]::Create((irm https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.ps1))) -Uninstall
```

Then remove the `pinentry-program` line from `gpg-agent.conf`, or GnuPG will stop working.

## Differences between systems

| | Linux | FreeBSD | OpenBSD | DragonFly BSD | macOS | Windows |
| --- | --- | --- | --- | --- | --- | --- |
| Says which program asks, and where | Yes | Yes | Yes | Yes | Yes | Yes, but not for SSH keys, and inside WSL only which system |
| Shows git's branch and commit message | Yes | Yes | Yes | Yes | Yes, except in folders macOS protects, such as Documents | Yes, but not inside WSL |
| A chip protects what you saved | With a TPM | With a TPM | No | No | Yes | Windows Hello decides |
| [Fingerprint only](#fingerprint-only) | Yes | Yes | Yes | Yes | Yes, enforced by the chip | No |
| Changed fingerprints lock what you saved | No | No | No | No | With fingerprint only | No |
| Protected from future quantum computers | Yes | Yes | Yes | Yes | From macOS 26 | Yes |
| [Uses passphrases saved before](#passphrases-saved-before) | Yes | Yes | Yes | Yes | Yes | Nothing to use |
| Keeps even other programs of root out | With SELinux | No | No | No | No | No |

## Reading the log

Every time a saved passphrase is used, the system log says for which key, which program, in which folder, and what started that program. Errors are there too, and more with `log_level` in the [settings](#settings).

| System | To read it |
| --- | --- |
| Linux with systemd | `sudo journalctl -t pinentry-bio` |
| Other Linux, and the BSDs | Look in `/var/log/auth.log`, `authlog` or `secure` |
| macOS | `/usr/bin/log show --last 1d --predicate 'eventMessage CONTAINS "returning the saved passphrase"'`. For errors, use `'process == "pinentry-bio" AND eventMessage BEGINSWITH "Error"'`. |
| Windows | Event Viewer > Windows Logs > Application |

## Installing by hand

The install command downloads the newest release, compares it with `SHA256SUMS` and runs the installer inside. To do the same yourself:

1. Download the archive for your system from the [releases](https://github.com/mnalmahmud/pinentry-bio/releases). `aarch64` is for ARM computers, including Macs, and `x86_64` for all others.
2. Compare its checksum with `SHA256SUMS`, and unpack it.
3. In the unpacked folder, run `sudo ./install.sh`, with `doas` on OpenBSD. On Windows, in a terminal opened as administrator, run `powershell -ExecutionPolicy Bypass -File install.ps1`.

If macOS refuses to open it, run `xattr -dr com.apple.quarantine .` in that folder first.

## Build it yourself

You need [Rust](https://rustup.rs) 1.98 or newer. Linux and FreeBSD also need the TPM library and a few tools, and a Mac needs Apple's:

| System | Packages |
| --- | --- |
| Debian, Ubuntu | `gcc pkg-config libtss2-dev` |
| Fedora | `gcc pkgconf tpm2-tss-devel` |
| Arch | `gcc pkgconf tpm2-tss` |
| Gentoo | `app-crypt/tpm2-tss` |
| FreeBSD | `llvm pkgconf tpm2-tss` |
| macOS | Command Line Tools 26 or newer: `xcode-select --install` |

```sh
cargo build --locked --release
sudo ./install.sh
```

To change something, see [CONTRIBUTING.md](CONTRIBUTING.md). [DEVELOPMENT.md](DEVELOPMENT.md) explains the design and the file format.

## License

[MIT](LICENSE)
