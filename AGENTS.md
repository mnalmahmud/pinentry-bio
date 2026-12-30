# Instructions for coding agents

pinentry-bio stands between `gpg-agent` and normal pinentry, and returns saved passphrases after approval. A mistake can leak a passphrase or lock somebody out, so correct and simple comes before clever.

## Rules that must not break

If a task conflicts with one of these, stop and ask.

- A failure of ours never costs a passphrase that was typed: normal pinentry opens instead.
- A passphrase is never written unencrypted, and never saved before GnuPG accepted it.
- If the TPM or keyring is there but fails, nothing is saved. Never fall back quietly to something weaker. Only a TPM we have no permission for counts as absent, and `--check` reports it.
- Normal pinentry never gets the real key identifier or the caching option. Otherwise it could save a passphrase itself and later return it without approval.
- Two rejected passphrases in a row: do not offer to save. GnuPG ends a third failure just like a success.
- Before a saved passphrase is returned, the system log gets a line with the key and the program. Otherwise malware that got one could hide it by stopping us.
- `Store::load` asks for approval itself, on every system, before it opens an entry. So no other code can forget to.
- On Windows only Hello's key opens an entry, and on macOS only the security chip's. Never add a way around it, such as a stored key with a separate yes or no question: every program of the user could read that key.

## More to read

These sections of [DEVELOPMENT.md](DEVELOPMENT.md), only when they fit:

| Section | When |
| --- | --- |
| Behaviour that surprises | Something looks like a bug |
| Entry file format | You touch what is saved |
| Platform differences | You touch code for one system |
| What it cannot stop | You think about security, or write about it |
| To tidy later, Not done yet | You want to report or suggest something: it may be known |
| Releasing | You are asked for a release |

## This may be somebody's real computer

It can hold real passphrases and a working GnuPG setup.

- To try installing, `--forget` or approval, use `mise run test-linux`, which hides the real system. Never run `install.sh`, `install.ps1` or `pinentry-bio --forget` directly, and never change GnuPG's settings.
- Leave `tests/system` to CI: those tests change the whole computer or start a virtual machine.
- Use the fakes in `tests/fakes`, so that no real fingerprint scan, approval window or sound starts.
- Use made-up passphrases. Never ask for, print or log a real one.
- Leave your work uncommitted and say what changed. Commit, push, tag or publish only when asked.

## Steps for a change

1. Look for an existing helper. Make the smallest change that solves the whole problem, without extra options, layers or dependencies.
2. For a bug, write a test that fails without the fix, and see it fail.
3. While you work, run only the tests you need: `mise run test-linux test_tpm`.
4. At the end, run `mise exec -- cargo fmt`, then all of these:

   ```sh
   mise run lint
   mise run test
   mise run test-linux
   ```

5. Also run `mise run shellcheck` after changing shell scripts, `mise run arbitre` after workflows, `mise run audit` after dependencies.
6. After changing code for Windows, lint it from any system. It needs `mise exec -- rustup target add x86_64-pc-windows-gnu` once:

   ```sh
   mise exec -- cargo clippy --locked --all-targets --target x86_64-pc-windows-gnu -- -D warnings
   ```

7. If a check fails, take it for your own mistake first: `main` passes them all.
8. Say what you could not test. Only CI covers macOS, the BSDs, real Windows and SELinux. Also point out any change to rights, the SELinux or Polkit policy, the entry format, or what is shown and logged.

`test-linux` needs Linux, and a checkout outside `/tmp`, `/usr/local` and `/var/lib`, because it hides those.

## What changes together

| If you change | Also change |
| --- | --- |
| Which files, programs or D-Bus services pinentry-bio reaches on Linux | `assets/pinentry-bio.cil`. Only the Fedora test in CI notices if you forget |
| What `install.sh` puts on a system | Its `--uninstall` and `--purge`, and `tests/linux/test_install.py` |
| A setting | `src/config.rs`, `assets/config.toml`, and "Settings" in the README |
| The commands of `lint` or `test` in `mise.toml` | The `bsd` job in `.github/workflows/ci.yml` |
| Which shell scripts there are | The `shellcheck` task in `mise.toml` |

## What the linter does not tell you

- Use what is there: `outside::read` for the person's own files, `bus::call` for D-Bus, and `fill_with_random` for random bytes. The first two have the time limits that keep a request from hanging.
- Change only the dependency you need: `cargo update -p <name> --precise <version>`.
- Delete code that only helps users of older versions of pinentry-bio. If they must do something, the change is breaking: see below.
- On bad input, return an error so that normal pinentry opens. Release builds end at a panic.
- Hold passphrases and keys in `Secret` or `Zeroizing`, and keep them out of errors and logs.
- Code for one system goes into its own file or `cfg_select!` arm. `unsafe` and system calls are welcome where they are the better way.
- Comments say why, in one or two plain sentences, for somebody who never saw the old code or our conversation. Mark a known limit with `shortcut: <the limit>, <when to change it>`.
- Write windows, errors, docs and commit messages in short, plain sentences: what happened, and what to do next. Never promise more protection than there is.
- Update `README.md` when users notice a change, and `DEVELOPMENT.md` when a surprise or a known open point does, instead of adding new guides.
- Keep private details, such as e-mail addresses and home folders, out of the repository. It is public.

## Commits and versions

- Follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `fix(tpm): keep the chip from helper programs`. Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`. The scope is optional and names a part, such as `tpm`, `keyring`, `hello`, `macos` or `install`.
- The title is an order in the present tense, starts in lower case, has no full stop, and stays within 72 characters. The body says why, and what users notice.
- One commit holds one change that works by itself, with its tests and docs.
- Follow [Semantic Versioning](https://semver.org), seen from the people who use pinentry-bio:

  | Version | When | Commit |
  | --- | --- | --- |
  | Major | They must do something, or something they use is gone: a setting, an option, saved entries, a system | `!` after the type, and a `BREAKING CHANGE:` footer that says what to do |
  | Minor | They can do something new | `feat` |
  | Patch | Something works better than before | `fix`, `perf` |

## Reviews and ideas

Report a problem only with a concrete case: this input or situation leads to that wrong result. Check first whether DEVELOPMENT.md already explains it.

Already decided against, so propose them only if something changed: sandboxes other than SELinux, a command that sets up GnuPG, passphrases from password managers or files, a secret phrase in the window, and packages for Arch or Homebrew.
