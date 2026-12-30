# Instructions for coding agents

pinentry-bio stands between `gpg-agent` and normal pinentry, and returns saved passphrases after approval. A mistake can leak a passphrase or lock somebody out: correct and simple comes before clever.

## Rules that must not break

If a task conflicts with one of these, stop and ask.

- A failure of ours never costs a passphrase that was typed: normal pinentry opens instead.
- A passphrase is never written unencrypted, and never saved before GnuPG accepted it.
- If the TPM or keyring is there but fails, save nothing, instead of falling back to something weaker. Only a TPM we have no permission for counts as absent, and `--check` reports it.
- Normal pinentry never gets the real key identifier or the caching option. It could save the passphrase and return it without approval.
- After two rejected passphrases in a row, do not offer to save. GnuPG ends a third failure just like a success.
- The system log gets a line with the key and the program before a saved passphrase is returned. Later, malware could stop us first.
- `Store::load` itself asks for approval, on every system, before it opens an entry.
- Only Hello's key opens an entry on Windows, and only the security chip's on macOS. A stored key with a separate yes or no question would be open to every program of the user.

## This may be somebody's real computer

- Try installing, `--forget` and approval with `mise run test-linux`, which hides the real system. Never run `install.sh`, `install.ps1` or `pinentry-bio --forget` directly, or change GnuPG's settings.
- Leave `tests/system` to CI: it changes the whole computer.
- Use `tests/fakes` and made-up passphrases. Never cause a real fingerprint scan or approval window, or ask for, print or log a real passphrase.
- Commit, push, tag or publish only when asked.

## Steps for a change

1. Make the smallest change that solves the whole problem, without extra options, layers or dependencies. Use the helpers we have, such as `outside::read` for the person's files, `bus::call` for D-Bus and `fill_with_random`.
2. For a bug, write a test and see it fail without the fix.
3. Test as you go: `mise run test-linux test_tpm` runs one module.
4. At the end, run `mise exec -- cargo fmt`, then `mise run check`, which runs everything in about a minute. If something fails, suspect your change first.
5. Say what is untested: only CI covers macOS, the BSDs, real Windows and SELinux. Point out changes to rights, policies, the entry format, or what is shown and logged.

Easy to forget:

- If pinentry-bio reaches a new file, program or D-Bus service on Linux, allow it in `assets/pinentry-bio.cil`. Only CI's Fedora test notices.
- If `install.sh` installs something new, `--uninstall` and `--purge` must remove it.
- Update `README.md` when users notice a change, and `DEVELOPMENT.md` for a surprise or known open point. Do not add other guides.

## Code and words

- On bad input, return an error, so that normal pinentry opens. A panic ends the program.
- Keep passphrases and keys in `Secret` or `Zeroizing`, and out of errors and logs.
- Put code for one system into its own file or `cfg_select!` arm. `unsafe` and system calls are fine where they are better.
- Delete code that only helps users of older versions. If they must do something, the change is breaking.
- Update one dependency at a time: `cargo update -p <name> --precise <version>`.
- Comments say why, for somebody who never saw the old code. Mark a known limit: `shortcut: <the limit>, <when to change it>`.
- Write everything in short, plain sentences: what happened, and what to do next. Never promise more protection than there is.
- The repository is public: no private details, such as e-mail addresses.

## Commits and versions

- [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), such as `fix(tpm): keep the chip from helper programs`, with at most 72 characters in the title. The body says why.
- One commit holds one change that works by itself, with its tests and docs.
- [Semantic Versioning](https://semver.org), as users see it: major if they must do something or lose something they use, minor for `feat`, patch for `fix` and `perf`. A breaking commit has `!` and a `BREAKING CHANGE:` footer that says what to do.

## Before you report or suggest something

Give a concrete case: this input or situation leads to that wrong result. [DEVELOPMENT.md](DEVELOPMENT.md) may already explain it: see "Behaviour that surprises", "To tidy later" and "Not done yet". So may "What it cannot stop" in [SECURITY.md](SECURITY.md). DEVELOPMENT.md also has the entry file format, the differences between systems, and how to release.

Decided against, unless something changed: sandboxes other than SELinux, a command that sets up GnuPG, passphrases from password managers or files, a secret phrase in the window, and packages for Arch or Homebrew.
