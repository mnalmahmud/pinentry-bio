# pinentry-bio

Unlock your GPG and SSH keys with a fingerprint or your login password, instead of typing the passphrase every time.

You type a passphrase once and choose **Save**. The next time GnuPG needs it, you see who is asking and approve it:

> git commit in ~/work/shop, started by code, wants to use your key Alice
>
> On main: Fix the login page

If you refuse, or anything goes wrong, you type the passphrase as usual.

| System | You approve with | Passphrases are protected by |
| --- | --- | --- |
| Linux<br>FreeBSD 15.2 or newer | Fingerprint or login password | TPM chip, else desktop keyring, else a protected folder |
| OpenBSD 8.0 and DragonFly BSD 6.4 | Fingerprint or login password | Desktop keyring, else a protected folder |
| macOS 15 or newer, on Apple silicon | Touch ID, Apple Watch or login password | The Mac's security chip |
| Windows 11 24H2 or newer, and WSL | Windows Hello: fingerprint, face or PIN | Windows Hello |

On Linux, use a version of your distribution that still gets security updates. Systems [differ](#differences-between-systems) in what works.

## Install

You need a working GnuPG. The install command downloads the newest release and checks that it is undamaged. You can also [install it by hand](#installing-by-hand).

### Linux, macOS and the BSDs

1. Install what your system needs first. On Linux, skip this step.

   | System | Run |
   | --- | --- |
   | macOS | `brew install pinentry-mac` |
   | FreeBSD, DragonFly BSD | `sudo pkg install polkit` |
   | OpenBSD | `doas pkg_add polkit` |

2. Install pinentry-bio. It asks for your login password, to install for the whole computer.

   On Linux and macOS:

   ```sh
   curl -fsSL https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.sh | sh
   ```

   On Linux without `curl`:

   ```sh
   wget -qO- https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.sh | sh
   ```

   On FreeBSD and DragonFly BSD:

   ```sh
   fetch -o - https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.sh | sh
   ```

   On OpenBSD:

   ```sh
   ftp -o - https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.sh | sh
   ```

3. Add this line to `~/.gnupg/gpg-agent.conf`:

   ```text
   pinentry-program /usr/local/bin/pinentry-bio
   ```

4. Restart GnuPG's agent and check everything:

   ```sh
   gpgconf --kill gpg-agent
   gpgconf --launch gpg-agent
   pinentry-bio --check
   ```

### Windows and WSL

1. Install the latest Windows updates, from February 2026 or newer. Set up a PIN, fingerprint or face in Settings > Accounts > Sign-in options.

2. Install [Gpg4win](https://www.gpg4win.org), even if you only use GnuPG in WSL. It brings the window you type passphrases in.

3. Open a terminal as administrator and install pinentry-bio:

   ```powershell
   irm https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.ps1 | iex
   ```

4. Add one line to `gpg-agent.conf`:

   | You use GnuPG | File | Line |
   | --- | --- | --- |
   | on Windows | `%APPDATA%\gnupg\gpg-agent.conf` | `pinentry-program C:\Program Files\pinentry-bio\pinentry-bio.exe` |
   | in WSL | `~/.gnupg/gpg-agent.conf` in WSL | `pinentry-program /mnt/c/Program Files/pinentry-bio/pinentry-bio.exe` |

5. Run `gpgconf --kill gpg-agent` where you use GnuPG. Then check everything, in PowerShell:

   ```powershell
   & "C:\Program Files\pinentry-bio\pinentry-bio.exe" --check
   ```

The first time you save a passphrase, Windows Hello asks three times, to make a key and test it. After that, it asks once.

## Upgrade

Run the install command again. Your settings stay, and your saved passphrases too, unless the [release notes](https://github.com/mnalmahmud/pinentry-bio/releases) say otherwise. To hear about new versions, choose Watch > Custom > Releases on GitHub.

## Use

Use your keys as before. After you type a passphrase that GnuPG accepts, you can choose:

- **Save**: from then on, you approve instead of typing.
- **Not now**: you are asked again next time.
- **Never**: you are not asked again for this key, until you run `--forget` for it. Some windows only offer this after "Not now".

| To | Run |
| --- | --- |
| See what works, and how to fix what doesn't | `pinentry-bio --check` |
| See which keys you saved | `pinentry-bio --list` |
| Delete one key's passphrase | `pinentry-bio --forget alice@example.com` |
| Delete everything you saved | `pinentry-bio --forget-all` |

For one key, part of its name is enough, or its keygrip from the list. You see what will be deleted first.

On Windows, use the full path from step 5 instead of `pinentry-bio`.

Only passphrases of keys are saved, not those of files encrypted with just a passphrase (`gpg --symmetric`).

GnuPG itself remembers a passphrase for 10 minutes, or 30 for SSH keys, so you are not asked every time.

### Fingerprint on Linux

Add your finger in your desktop's settings or with `fprintd-enroll`. If you are still only asked for your password, turn fingerprints on for the system, which includes `sudo` and logging in:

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
- **On Windows** this cannot work, because Windows Hello always accepts its PIN too. While it is on, nothing is saved or returned.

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

If your passphrase window already saved a passphrase in your desktop keyring or Keychain, pinentry-bio takes it over the first time you approve. It then asks whether to delete the old copy, which other programs may be able to read. `pinentry-bio --check` says how many are left.

### Settings

You can allow only your fingerprint, choose another passphrase window or get more logs. Copy [config.toml](https://github.com/mnalmahmud/pinentry-bio/blob/main/assets/config.toml) to `~/.config/pinentry-bio/config.toml`, or on Windows to `%APPDATA%\pinentry-bio\config.toml`, and change it there.

## Security

Saved passphrases are always encrypted. Other users cannot read them, and neither can your other programs. On Windows, another program could still ask for them through Windows Hello, so look at who asks before you approve. Every time one is used, the [system log](#reading-the-log) says who asked for which key.

- **Cancel any approval you didn't expect**, and the passphrase window that opens after it. The program's name, folder and commit message help you notice one, but malware can lie about them. [Windows](#differences-between-systems) can't always say who asks.
- **Encrypt your disk.** Without a TPM or a keyring, a thief with your disk could read what you saved. A thief with the whole computer could also use its TPM.
- **Never add anyone to the `pinentry-bio` group.** Their saved passphrases would lose their protection.
- **Use a security key**, such as a YubiKey, for the keys that matter most. Malware running as you can still watch or trick you.

[SECURITY.md](https://github.com/mnalmahmud/pinentry-bio/blob/main/SECURITY.md#limits) lists everything it cannot stop.

## Problems

Run `pinentry-bio --check` first. It tells you how to fix most things.

- **You are no longer asked to save a passphrase:** `pinentry-bio --list` shows `never` for that key. Run `--forget` with its name.
- **No approval window on Linux or a BSD:** your desktop needs a Polkit agent. Most have one. On Sway, Hyprland and similar, start one yourself. On a BSD, also install `consolekit2` and start the desktop with `ck-launch-session`, unless your login screen already does that.
- **Only `ssh` gets no approval window:** add the lines for [SSH keys](#ssh-keys) to your shell's startup file.
- **"D-Bus is not running" on a BSD:** most desktops have you turn it on, but with only a window manager it may be off. Turn it on:
  - FreeBSD: `sudo service dbus enable && sudo service dbus start`
  - DragonFly BSD: `sudo rcenable dbus`
  - OpenBSD: `doas rcctl enable messagebus && doas rcctl start messagebus`
- **KeePassXC asks again after each approval:** turn off "Confirm when passwords are retrieved by clients" in its Secret Service settings. Every program can then read the group you share, so share one that has nothing else in it. What pinentry-bio saves there is encrypted.
- **`ssh` says "Permission denied (publickey)":** `gpg-agent` may not be running, and `ssh` can't start it. Run `gpgconf --launch gpg-agent`.
- **A Mac over SSH only asks for the passphrase:** this is on purpose, because you may not be at its screen. In `screen` and similar programs, but not tmux, first run `export PINENTRY_USER_DATA=USE_CURSES=1`.
- **macOS asks about the Keychain after an upgrade:** choose Always Allow.
- **Everything is gone after going back to a btrfs snapshot:** snapshots leave saved passphrases out on purpose. Install it again and save them again.

Still stuck? [Open an issue](https://github.com/mnalmahmud/pinentry-bio/issues) with what `--check` says. Report a security problem [privately](https://github.com/mnalmahmud/pinentry-bio/blob/main/SECURITY.md). To build or change pinentry-bio, see [CONTRIBUTING.md](https://github.com/mnalmahmud/pinentry-bio/blob/main/CONTRIBUTING.md).

## Uninstall

On Linux, macOS and the BSDs, run your install command again, but end it with `| sh -s -- --uninstall`. With `curl`:

```sh
curl -fsSL https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.sh | sh -s -- --uninstall
```

This keeps what you saved. With `--purge` instead of `--uninstall`, it also deletes the saved passphrases of **all users**, but on a Mac only yours.

On Windows, run this as administrator. It keeps what you saved too. To delete that, run `--forget-all` first:

```powershell
& ([scriptblock]::Create((irm https://github.com/mnalmahmud/pinentry-bio/releases/latest/download/install.ps1))) -Uninstall
```

Then remove the `pinentry-program` line from `gpg-agent.conf`, or GnuPG will stop working.

## Differences between systems

| | Linux and the BSDs | macOS | Windows |
| --- | --- | --- | --- |
| Says which program asks, and where | Yes | Yes | Yes, but not for SSH keys, and inside WSL only which system |
| Shows git's branch and commit message | Yes | Yes, except in folders macOS protects, such as Documents | Yes, but not inside WSL |
| A chip protects what you saved | With a TPM, on Linux and FreeBSD | Yes | Windows Hello decides |
| [Fingerprint only](#fingerprint-only) | Yes | Yes, enforced by the chip | No |
| Changed fingerprints lock what you saved | No | With fingerprint only | No |
| Protected from future quantum computers | Yes | From macOS 26 | Yes |
| [Uses passphrases saved before](#passphrases-saved-before) | Yes | Yes | Nothing to use |
| Keeps even other programs of root out | With SELinux, on Linux | No | No |

## Reading the log

The log also has errors, and more with `log_level` in the [settings](#settings).

| System | To read it |
| --- | --- |
| Linux with systemd | `sudo journalctl -t pinentry-bio` |
| Other Linux, and the BSDs | Look in `/var/log/auth.log`, `authlog` or `secure` |
| macOS | `/usr/bin/log show --last 1d --predicate 'eventMessage CONTAINS "returning the saved passphrase"'`. For errors, use `'process == "pinentry-bio" AND eventMessage BEGINSWITH "Error"'`. |
| Windows | Event Viewer > Windows Logs > Application |

## Installing by hand

This is what the install command does:

1. Download the archive for your system from the [releases](https://github.com/mnalmahmud/pinentry-bio/releases). `aarch64` is for ARM computers, including Macs, and `x86_64` for all others.
2. Compare its checksum with `SHA256SUMS`, and unpack it.
3. In the unpacked folder, run `sudo ./install.sh`, with `doas` on OpenBSD. On Windows, in a terminal opened as administrator, run `powershell -ExecutionPolicy Bypass -File install.ps1`.

If macOS refuses to open it, run `xattr -dr com.apple.quarantine .` in that folder first.

## License

[MIT](LICENSE)
