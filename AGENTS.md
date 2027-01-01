pinentry-bio stands between `gpg-agent` and normal pinentry, and returns saved passphrases after approval. A mistake can leak a passphrase or lock somebody out: correct and simple comes before clever.

## Hard rules

If a task conflicts with one, stop and ask.

- If we fail, normal pinentry still opens, and a typed passphrase still reaches GnuPG.
- Never write a passphrase unencrypted, even in an error or log. Never save a typed one before GnuPG accepted it.
- Save with the best protection there is: TPM, else keyring, else our folder. If that one fails, save nothing: the next would quietly protect less.
- Never give normal pinentry the real key identifier or the caching option: it could return the passphrase without approval.
- After two rejected passphrases in a row, do not offer to save. GnuPG allows three tries, and does not tell us whether the last one was right.
- Write the key and the program to the system log, if there is one, before returning a saved passphrase. Afterwards, malware could stop us first.
- Never decrypt a saved passphrase before approval. Each protection in `src/store` asks for it itself, before it gives the key, so that no caller can forget. On Windows and macOS, Windows Hello or the security chip must guard the key: every program of the user could read any other.

## Never

- Ask for, print or log a real passphrase.
- Put something private to the user in a commit or post, such as names, e-mail addresses, keys or folders. Everybody can read those.

## Ask first

- Before you run `install.sh`, `install.ps1`, `pinentry-bio --forget`, `--forget-all` or `tests/system`, or change the settings of GnuPG or git. `mise run test-linux` needs no yes: it hides the real system.
- Before you test with a real fingerprint scan or approval window. Otherwise use `tests/fakes` and made-up passphrases.
- Before you open a pull request, or push a branch that has none. A yes covers later fixes to the same change. Branches and commits on this computer need no yes.
- Before each merge, tag, release or comment. "Merge when green" is a yes for that one pull request: see **Releasing**.

## What to read

The names in bold are sections of `DEVELOPMENT.md`. Read only those that fit your task, not the whole file: `grep -n '^#' DEVELOPMENT.md` shows where each starts.

- Before any change: **Code**
- If your change touches it: **Approval**, **Saving**, **Setup**, **File format**, **Platforms**, **Updates**
- Before you merge or release: **CI**, **Releasing**
- Before you report a problem: **Surprises**, and [the limits](SECURITY.md#limits). Name the input or situation, and the wrong result.
- Before you suggest something: **Waiting**, **Planned**, **Not planned**
- Before you ask a person to try something: **Untested**

If a guide and the code disagree, follow the code and tell the user. Code that breaks a hard rule is a bug.

## Steps

1. Make the smallest change that solves the whole problem, without extra options, layers or dependencies. Do not change, rename or reformat anything that the task does not need.
2. For a bug, see a test fail without the fix, or say why that is not possible and how you checked.
3. Test one module with `mise run test-linux test_tpm`. At the end, run `mise exec -- cargo fmt` and `mise run check`, which takes about a minute.
4. Go through **Checklist** and **Commits**, at the end of **Code**.
5. Report what is untested. CI adds macOS, the BSDs, Windows and SELinux. Only a person can try real fingerprints, TPM chips and Windows Hello, or see how windows look.
6. Report changes to rights, policies, the entry format, or what is shown or logged.
