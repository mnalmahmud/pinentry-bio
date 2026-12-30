# Contributing

Thank you for helping! For a security problem, see [SECURITY.md](SECURITY.md) first.

## Without code

Trying it on real hardware helps most: the tests use stand-ins, and nobody has tried a real finger on a Mac or the real Windows Hello yet. [Not done yet](DEVELOPMENT.md#not-done-yet) says what to try. [Tell us](https://github.com/mnalmahmud/pinentry-bio/issues) how it went, also if everything worked, with what `pinentry-bio --check` says.

For a bug, say what you did, what happened, and what you expected.

## With code

1. For anything bigger than a small fix, open an issue first. Some ideas were [decided against](AGENTS.md#before-you-report-or-suggest-something).
2. Read the [rules that must not break](AGENTS.md#rules-that-must-not-break). The rest of that file is short and holds for people too, such as how to write [commits](AGENTS.md#commits-and-versions). [DEVELOPMENT.md](DEVELOPMENT.md) explains the design.
3. Install the [packages for building](#build).
4. Make the change, with a test that fails without it.
5. Run the checks, and open a pull request that says why the change is needed and what you could not test.

You may use AI tools. Say so in the pull request, and only send what you have read, understood and tried yourself.

Your contribution is under the [MIT license](LICENSE), like the rest.

## Build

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

## Test

[mise](https://mise.jdx.dev) installs the right Rust. CI runs all of this.

```sh
mise run check
```

That runs all checks at once, on Linux. To run only one, see `mise tasks`.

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
