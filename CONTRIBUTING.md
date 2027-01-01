# Contributing

Thank you for helping! For a security problem, see [SECURITY.md](SECURITY.md) first.

## Without code

Trying it on real hardware helps most, because the tests use stand-ins for fingerprint readers, TPM chips and Windows Hello. See [what to try on your system](DEVELOPMENT.md#untested), and [tell us](https://github.com/mnalmahmud/pinentry-bio/issues/new/choose) how it went, also if everything worked. Bugs and ideas go there too.

## With code

1. For anything bigger than a small fix, open an issue first. Some ideas were [decided against](DEVELOPMENT.md#not-planned).
2. Read [how we write code](DEVELOPMENT.md#code) and [what counts as a security problem](SECURITY.md#what-counts). Two things must always hold: if pinentry-bio fails, people can still type their passphrase, and nothing is saved before GnuPG accepted it.
3. [Build](#build) it, and make the change. Add a test that fails without it.
4. Run the [checks](#test), look through what is [easy to forget](DEVELOPMENT.md#checklist), and [commit](DEVELOPMENT.md#commits).
5. Open a pull request that says why the change is needed and what you could not test.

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

The last line installs it on your computer, like a release.

## Test

Install [mise](https://mise.jdx.dev), which brings the right Rust. On Linux, this runs all checks, in about a minute:

```sh
mise run check
```

To run only one, see `mise tasks`. On a Mac or FreeBSD, run `mise run lint` and `mise run test`. OpenBSD and DragonFly BSD have no mise, so run the `cargo` commands of these two from `mise.toml`. CI tests your pull request on every system.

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

On Windows, only `lint`, `audit`, `test` and `build` work, and `tests/system/windows.py`. They use a fake Windows Hello, `tests/fakes/webauthn.rs`: `mise run test` puts it beside the program, and `windows.py` in the place of Windows' own.

In `tests/system`, `vm.sh` runs `linux.py` in a virtual machine with Fedora and SELinux. It needs podman, qemu, swtpm and `/dev/kvm`. Run the others only in a throwaway computer.
