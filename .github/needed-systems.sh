#!/bin/bash
# Prints which systems must test the changes since the commit $1, such as main. Leaves out only
# files that a system never compiles, lints or runs. So a file that nobody listed is tested
# everywhere.
set -eu
# What only the quick checks look at, or nothing in CI.
untested=(':!*.md' ':!.gitignore' ':!.github/ISSUE_TEMPLATE' ':!.github/check-guides.py'
    ':!.github/licenses*' ':!.github/renovate.json5' ':!.github/workflows/release.yml')
linux=(':!assets/pinentry-bio.cil' ':!src/auth/request/programs/linux.rs' ':!tests/linux'
    ':!tests/fakes/dialog.py' ':!tests/fakes/git.py' ':!tests/fakes/keyring.py'
    ':!tests/fakes/polkit.py' ':!tests/helpers/desktop.py' ':!tests/helpers/sandbox.py'
    ':!tests/system/linux.py' ':!tests/system/selinux.sh' ':!tests/system/vm.sh')
bsd=(':!src/auth/request/programs/bsd.rs' ':!tests/system/bsd.py')
linux_and_bsd=(':!.github/build-static.sh' ':!assets/*.policy' ':!src/auth/fprintd.rs'
    ':!src/auth/polkit.rs' ':!src/auth/screen.rs' ':!src/bus.rs' ':!src/store/folder.rs'
    ':!src/store/keyring.rs' ':!src/store/tpm*' ':!tests/fakes/fprintd.py'
    ':!tests/helpers/machine.py' ':!tests/helpers/tpm.py')
macos=(':!src/*macos.*' ':!src/auth/local_authentication.*' ':!src/store/keychain.*'
    ':!tests/system/macos.py')
windows=(':!install.ps1' ':!src/*windows.rs' ':!src/auth/hello.rs' ':!tests/fakes/webauthn.rs'
    ':!tests/proxy/hello.rs' ':!tests/system/windows.py')
unix=(':!install.sh' ':!src/*unix.rs' ':!src/account.rs' ':!tests/fakes/pinentry.py')

base=$1
look() { # system, what it does not need
    needed=true # also if git fails
    if git diff --quiet "$base" HEAD -- . "${untested[@]}" "${@:2}"; then needed=false; fi
    echo "$1=$needed"
}
look linux "${bsd[@]}" "${macos[@]}" "${windows[@]}"
look bsd "${linux[@]}" "${macos[@]}" "${windows[@]}"
look macos "${linux[@]}" "${bsd[@]}" "${linux_and_bsd[@]}" "${windows[@]}" ':!src/store/format.rs'
look windows "${linux[@]}" "${bsd[@]}" "${linux_and_bsd[@]}" "${macos[@]}" "${unix[@]}"
