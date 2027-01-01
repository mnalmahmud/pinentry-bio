#!/bin/sh
# Installs, upgrades or removes pinentry-bio. In an unpacked release, run it as root. On its
# own, as in `curl … | sh`, it first downloads the newest release.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin

group=pinentry-bio
prefix=${PREFIX:-/usr/local}
target=${prefix%/}/bin/pinentry-bio
config=/etc/pinentry-bio/config.toml
here=$(cd "$(dirname "$0")" && pwd)
url=${PINENTRY_BIO_URL:-https://github.com/mnalmahmud/pinentry-bio/releases/latest/download}
system=$(uname -s)

usage() {
    cat <<EOF
Usage: install.sh [BINARY]        install, or upgrade and keep what is saved
       install.sh --uninstall     remove the program, keep saved passphrases and settings
       install.sh --purge         remove everything, including every user's saved passphrases,
                                  or on macOS only yours

PREFIX sets where to install (now $prefix).
PINENTRY_BIO_URL sets where to download from (now $url).
EOF
}
say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

action=install
binary=
case ${1-} in
    --help | -h) usage; exit 0 ;;
    --uninstall) action=uninstall ;;
    --purge) action=purge ;;
    -*) usage >&2; exit 2 ;;
    */* | '') binary=${1-} ;;
    *) binary=./$1 ;; # or the shell would look for it in PATH
esac
[ $# -le 1 ] || { usage >&2; exit 2; }

needs() { # the oldest version that works and still gets security fixes, then this one
    printf '%s\n' "$2" | awk -F '[.-]' -v oldest="$1" \
        '{ split(oldest, o, "."); exit !($1 > o[1] || ($1 == o[1] && $2 >= o[2])) }' ||
        die "this needs version $1 or newer of your system, and this is $2. Nothing was changed."
}
if [ $action = install ]; then
    case $system in # OpenBSD and DragonFly need the exact version, which the download has in its name
        Darwin) needs 15.0 "$(sw_vers -productVersion)" ;;
        FreeBSD) needs 15.2 "$(uname -r)" ;;
    esac
fi

get() { # name; into the folder $work
    if command -v curl >/dev/null 2>&1; then curl -fsSL --proto-redir =https -o "$work/$1" "$url/$1"
    elif command -v wget >/dev/null 2>&1; then wget -qO "$work/$1" "$url/$1"
    elif command -v fetch >/dev/null 2>&1; then fetch -qo "$work/$1" "$url/$1"
    elif [ "$system" = OpenBSD ]; then ftp -Vo "$work/$1" "$url/$1"
    else die "this needs curl or wget"
    fi || die "can't download $url/$1"
}

checksum() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1
    elif command -v sha256 >/dev/null 2>&1; then sha256 -q "$1"
    else shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

# From a pipe there is no such file. All in one `if`, so that half a script does nothing.
if [ ! -f "$0" ] || [ ! -d "$here/assets" ]; then
    case "$system $(uname -m)" in
        Linux\ x86_64) name=linux-x86_64 ;;
        Linux\ aarch64) name=linux-aarch64 ;;
        Darwin\ arm64) name=macos-aarch64 ;;
        FreeBSD\ amd64) name=freebsd$(uname -r | cut -d . -f 1)-x86_64 ;;
        OpenBSD\ amd64) name=openbsd$(uname -r)-x86_64 ;;
        DragonFly\ x86_64) name=dragonflybsd$(uname -r | cut -d - -f 1)-x86_64 ;;
        *) die "there is no download for $system on $(uname -m)" ;;
    esac
    name=pinentry-bio-$name
    if [ "$(id -u)" = 0 ]; then as_root=
    elif command -v sudo >/dev/null 2>&1; then as_root=sudo
    elif command -v doas >/dev/null 2>&1; then as_root=doas
    else die "this needs sudo or doas, or must run as root"
    fi
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM # some shells would skip the line above
    say "Downloading $name"
    get SHA256SUMS
    get "$name.tar.gz"
    expected=$(awk -v name="$name.tar.gz" '$2 == name { print $1 }' "$work/SHA256SUMS")
    [ -n "$expected" ] && [ "$(checksum "$work/$name.tar.gz")" = "$expected" ] ||
        die "the download is damaged. Nothing was changed."
    tar -xzf "$work/$name.tar.gz" -C "$work"
    # Its questions need the terminal, not the rest of this script.
    input=/dev/null
    if (: </dev/tty) 2>/dev/null; then input=/dev/tty; fi
    $as_root env PREFIX="$prefix" sh "$work/$name/install.sh" "$@" <"$input"
    exit
fi

[ "$(id -u)" = 0 ] || die "this must run as root, for example with sudo"
case $target in /*) ;; *) die "PREFIX must be a full path" ;; esac
# It goes into the policies below, which would not match it otherwise.
case $target in *[!A-Za-z0-9/._-]* | *//*) die "PREFIX can only have letters, digits, and single / . _ -" ;; esac

case $system in
    Linux) state=/var/lib/pinentry-bio policies=/usr/share ;;
    FreeBSD | OpenBSD | DragonFly) state=/var/db/pinentry-bio policies=/usr/local/share ;;
    Darwin) state='' policies='' ;;
    *) die "$system is not supported" ;;
esac

policy=io.github.mnalmahmud.pinentry-bio.policy
policies=$policies/polkit-1/actions
# Some systems, such as Fedora Silverblue, do not let anyone change /usr. Polkit 126 and newer
# also look in /usr/local.
[ "$system" != Linux ] || [ -w "$policies" ] || { [ ! -e "$policies" ] && [ -w /usr/share ]; } ||
    policies=/usr/local/share/polkit-1/actions

rule=/etc/udev/rules.d/70-pinentry-bio.rules
device=/dev/pinentry-bio-tpm
mark='# pinentry-bio' # on each line we add to devfs.conf

group_line() {
    if command -v getent >/dev/null 2>&1; then
        getent group "$group" || true
    else
        grep "^$group:" /etc/group || true
    fi
}

add_group() {
    if [ "$system" = FreeBSD ] || [ "$system" = DragonFly ]; then pw groupadd "$group"
    elif [ "$system" != Linux ]; then groupadd "$group"
    elif command -v groupadd >/dev/null 2>&1; then groupadd --system "$group"
    else addgroup -S "$group"
    fi
}

remove_group() {
    if [ "$system" = FreeBSD ] || [ "$system" = DragonFly ]; then pw groupdel "$group"
    elif command -v groupdel >/dev/null 2>&1; then groupdel "$group"
    else delgroup "$group"
    fi
}

# Lets our group use the TPM, now and after each start, and changes nobody else's access.
# On Linux it gets a device file of its own, because the TPM's usual one has another group.
allow_tpm() {
    if [ "$system" = Linux ]; then
        if [ -d /etc/udev ] || [ -d /usr/lib/udev ] || [ -d /lib/udev ]; then
            mkdir -p /etc/udev/rules.d
            cat >"$rule" <<EOF
KERNEL=="tpmrm0", ACTION=="add", RUN+="/bin/sh -c 'mknod -m 660 $device c %M %m && chgrp $group $device'"
KERNEL=="tpmrm0", ACTION=="remove", RUN+="/bin/rm -f $device"
EOF
            udevadm control --reload >/dev/null 2>&1 || true
        elif [ -e /dev/tpmrm0 ]; then
            say "Warning: without udev, the TPM can only be used until the next restart. Then run this again, or nothing can be saved."
        fi
        if [ -e /dev/tpmrm0 ]; then
            # stat only knows hexadecimal, and Ubuntu's mknod only decimal.
            major=$((0x$(stat -c %t /dev/tpmrm0))) minor=$((0x$(stat -c %T /dev/tpmrm0)))
            if ! { [ -e "$device" ] || mknod -m 660 "$device" c "$major" "$minor"; } || ! chgrp "$group" "$device"; then
                say "Warning: nothing can be saved, because pinentry-bio can't get access to the TPM chip"
            fi
        fi
    elif [ "$system" = FreeBSD ] && ! grep -q "$mark\$" /etc/devfs.conf 2>/dev/null; then
        # A device has one group here, so do not take it from another program.
        if grep -Eq '^[[:space:]]*(own|perm)[[:space:]]+tpm0[[:space:]]' /etc/devfs.conf 2>/dev/null; then
            say "Warning: nothing can be saved, because /etc/devfs.conf already gives tpm0 to something else. If nothing needs that, delete its lines for tpm0 and run this again."
        else
            # The last line may lack its end.
            [ -z "$(tail -c 1 /etc/devfs.conf 2>/dev/null)" ] || echo >>/etc/devfs.conf
            printf '%s\n' "own tpm0 root:$group $mark" "perm tpm0 0660 $mark" >>/etc/devfs.conf
            service devfs restart >/dev/null 2>&1 || true
        fi
    fi
}

forbid_tpm() {
    if [ "$system" = Linux ]; then
        rm -f "$rule" "$device"
        udevadm control --reload >/dev/null 2>&1 || true
    elif [ "$system" = FreeBSD ] && grep -q "$mark\$" /etc/devfs.conf 2>/dev/null; then
        rest=/etc/devfs.conf.new.$$
        # 1 means that nothing is left. After any other error, such as a full disk, keep the old file.
        if grep -v "$mark\$" /etc/devfs.conf >"$rest" || [ $? = 1 ]; then
            mv -f "$rest" /etc/devfs.conf
        else
            rm -f "$rest"
            say "Warning: can't change /etc/devfs.conf. Remove the lines that end with: $mark"
        fi
        [ ! -e /dev/tpm0 ] || { chown 0:0 /dev/tpm0 && chmod 600 /dev/tpm0; }
    fi
}

# On the BSDs, any user can make a second name (hard link) for the program. The old version
# would live on under it, so take away its rights to the saved entries before it goes.
disarm_old() { [ ! -f "$target" ] || chmod 755 "$target"; }

# Whether the folder with the saved entries is as we made it.
is_ours() {
    [ -n "$(group_line)" ] && [ -n "$(find "$state" -prune -type d -user root -group "$group" -perm 1770)" ]
}

# An extra layer, so a system that refuses it still gets a working program.
add_policy() {
    [ "$system" = Linux ] || return 0
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        module=$(mktemp -d)
        sed "s|/usr/local/bin/pinentry-bio|$target|" "$here/assets/pinentry-bio.cil" >"$module/pinentry-bio.cil"
        say "Adding SELinux protection. This can take a minute."
        if semodule -i "$module/pinentry-bio.cil"; then
            restorecon -F "$target" || say "Warning: can't set the SELinux label of $target"
            [ ! -e "$device" ] || restorecon -F "$device" || say "Warning: can't set the SELinux label of $device"
            # Once labelled, not even root can look inside, and new files get the label.
            case $(stat -c %C "$state") in
                *:pinentry_bio_state_t:*) ;;
                *) restorecon -RF "$state" || say "Warning: can't set the SELinux labels of $state" ;;
            esac
        else
            say "Warning: this system doesn't accept our SELinux module, so it goes on without that protection"
        fi
        rm -rf "$module"
    fi
}

remove_policy() {
    if command -v semodule >/dev/null 2>&1 && semodule -l 2>/dev/null | grep -qx pinentry-bio; then
        semodule -r pinentry-bio || say "Warning: can't remove the SELinux module"
        [ ! -e "$state" ] || restorecon -RF "$state" || true
    fi
}

if [ "$action" != install ]; then
    whose="each user's"
    # Only the user's own program can reach their Keychain.
    if [ "$action$system" = purgeDarwin ] && [ "${SUDO_USER:-root}" != root ] && [ -x "$target" ]; then
        sudo -H -u "$SUDO_USER" "$target" --forget-all ||
            die "nothing was removed. To remove only the program, use --uninstall"
        whose="every other user's"
    fi
    disarm_old
    rm -f "$target"
    if [ -n "$state" ]; then
        rm -f "$policies/$policy"
        forbid_tpm
        remove_policy
    fi
    say "Removed $target"
    if [ "$action" = purge ]; then
        rm -rf /etc/pinentry-bio
        if [ -n "$state" ]; then
            rm -rf "$state"
            [ -z "$(group_line)" ] || remove_group
            say "Removed all saved passphrases and settings"
        else
            say "Removed the settings"
        fi
    elif [ -n "$state" ] && [ -d "$state" ]; then
        say "Your saved passphrases are still in $state. To delete them, run this again with --purge"
    fi
    [ "$system" != Darwin ] ||
        say "Saved passphrases are still in $whose Keychain. To delete them, search for pinentry-bio in Keychain Access."
    say "Now remove the pinentry-program line from your gpg-agent.conf, or GnuPG will stop working"
    exit 0
fi

if [ -z "$binary" ]; then
    for binary in "$here/pinentry-bio" "$here/target/release/pinentry-bio"; do
        [ ! -f "$binary" ] || break
    done
fi
[ -f "$binary" ] || die "there is no program to install. Run cargo build --release first."
version_of() { "$1" --version | awk '{ print $NF }'; }
version=$(version_of "$binary")
[ -n "$version" ] || die "$binary can't start"
old=
[ ! -x "$target" ] || old=$(version_of "$target" 2>/dev/null)

if [ "$system$policies" = Linux/usr/local/share/polkit-1/actions ]; then
    polkit=$(pkaction --version 2>/dev/null | awk '{ print int($NF) }')
    [ "${polkit:-0}" -ge 126 ] || die "/usr can't be changed here, so this needs Polkit 126 or newer. Nothing was changed."
fi
if [ -n "$state" ]; then
    # Refuse anything unexpected, before changing anything: a wrong owner may mean someone
    # else prepared it. Going back to a btrfs snapshot leaves an empty folder here, which is
    # safe to replace.
    if [ -L "$state" ] || { [ -e "$state" ] && ! is_ours && ! rmdir "$state" 2>/dev/null; }; then
        die "$state doesn't look like one install.sh made. Nothing was changed.
Look inside, then move it away and install again:
    mv $state $state.old"
    fi

    [ -n "$(group_line)" ] || add_group
    members=$(group_line | cut -d: -f4)
    [ -z "$members" ] || say "Warning: nothing can be saved for $members until you remove them from the group $group"

    if [ ! -e "$state" ]; then
        # On btrfs, a subvolume of its own keeps deleted entries out of the system's snapshots.
        btrfs subvolume create "$state" >/dev/null 2>&1 || mkdir "$state"
        chmod 700 "$state"
        chown "root:$group" "$state"
        chmod 1770 "$state"
    fi

    mkdir -p "$policies"
    # Only people, by number: not the system's accounts, which nobody can log in to.
    owners=$({ getent passwd 2>/dev/null || cat /etc/passwd; } |
        awk -F: '$3 >= 1000 && $3 != 65534 && $7 !~ /(nologin|false)$/ { printf " unix-user:%d", $3 }')
    # That list often leaves out accounts from a company's server.
    me=$(id -u "${SUDO_USER:-${DOAS_USER:-root}}" 2>/dev/null) || me=0
    case "unix-user:0$owners " in *":$me "*) ;; *) owners="$owners unix-user:$me" ;; esac
    sed "s|unix-user:0|unix-user:0$owners|" "$here/assets/$policy" >"$policies/$policy"
    chmod 644 "$policies/$policy"
    allow_tpm
fi

# Finish the new file before it replaces the old one. chown clears setgid, so chmod last.
mkdir -p "$prefix/bin"
new=$target.new.$$
trap 'rm -f "$new"' EXIT
trap 'exit 1' HUP INT TERM # some shells would skip the line above
rm -f "$new"
cp "$binary" "$new"
if [ -n "$state" ]; then
    chown "root:$group" "$new"
    chmod 2755 "$new"
else
    # Without this, other programs could run their code inside ours and read what is saved.
    # Release builds have it already, with a signature that must stay.
    codesign -d -v "$new" 2>&1 | grep -q 'flags=.*runtime' ||
        codesign --force --sign - --options runtime --identifier io.github.mnalmahmud.pinentry-bio "$new" ||
        die "can't sign the program"
    chmod 755 "$new"
fi
disarm_old
mv -f "$new" "$target"
add_policy

if [ ! -e "$config" ]; then
    mkdir -p /etc/pinentry-bio
    cp "$here/assets/config.toml" "$config"
    chmod 644 "$config"
fi

# Not run from here: root has neither the user's desktop nor their GNUPGHOME.
case $old in
    '') say "Installed pinentry-bio $version" ;;
    "$version") say "Installed pinentry-bio $version again. You already had this version." ;;
    *) say "Upgraded pinentry-bio from $old to $version" ;;
esac
say "Next, run this as your normal user:"
say "    $target --check"
