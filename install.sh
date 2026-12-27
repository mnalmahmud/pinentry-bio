#!/bin/sh
# Installs or removes pinentry-bio. Run it as root.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin

group=pinentry-bio
prefix=${PREFIX:-/usr/local}
target=${prefix%/}/bin/pinentry-bio
config=/etc/pinentry-bio/config.toml
here=$(cd "$(dirname "$0")" && pwd)

usage() {
    cat <<EOF
Usage: install.sh [BINARY]        install, or upgrade and keep what is saved
       install.sh --uninstall     remove the program, keep saved passphrases and settings
       install.sh --purge         remove everything, including every user's saved passphrases,
                                  or on macOS only yours

PREFIX sets where to install (now $prefix).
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
    *) binary=${1-} ;;
esac
[ $# -le 1 ] || { usage >&2; exit 2; }
[ "$(id -u)" = 0 ] || die "this must run as root, for example with sudo"
case $target in /*) ;; *) die "PREFIX must be a full path" ;; esac
# It goes into the policies below, which would not match it otherwise.
case $target in *[!A-Za-z0-9/._-]* | *//*) die "PREFIX can only have letters, digits, and single / . _ -" ;; esac

system=$(uname -s)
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
            say "Warning: without udev, the TPM can only be used until the next restart"
        fi
        if [ -e /dev/tpmrm0 ]; then
            # stat only knows hexadecimal, and Ubuntu's mknod only decimal.
            major=$((0x$(stat -c %t /dev/tpmrm0))) minor=$((0x$(stat -c %T /dev/tpmrm0)))
            if ! { [ -e "$device" ] || mknod -m 660 "$device" c "$major" "$minor"; } || ! chgrp "$group" "$device"; then
                say "Warning: can't give pinentry-bio access to the TPM chip"
            fi
        fi
    elif [ "$system" = FreeBSD ] && ! grep -q "$mark\$" /etc/devfs.conf 2>/dev/null; then
        # A device has one group here, so do not take it from another program.
        if grep -Eq '^[[:space:]]*(own|perm)[[:space:]]+tpm0[[:space:]]' /etc/devfs.conf 2>/dev/null; then
            say "Warning: the TPM is not used, because /etc/devfs.conf already gives tpm0 to something else"
        else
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
        rest=$(grep -v "$mark\$" /etc/devfs.conf || true)
        printf '%s\n' "$rest" >/etc/devfs.conf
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

profile=/etc/apparmor.d/pinentry-bio

# Both are extra layers, so a system that refuses one still gets a working program.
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
    if grep -q Y /sys/module/apparmor/parameters/enabled 2>/dev/null && command -v apparmor_parser >/dev/null 2>&1; then
        mkdir -p /etc/apparmor.d
        sed "s|/usr/local/bin/pinentry-bio|$target|" "$here/assets/pinentry-bio.apparmor" >"$profile"
        apparmor_parser -r "$profile" || {
            rm -f "$profile"
            say "Warning: this system doesn't accept our AppArmor profile, so it goes on without that protection"
        }
    fi
}

remove_policy() {
    if [ -e "$profile" ]; then
        apparmor_parser -R "$profile" 2>/dev/null || true
        rm -f "$profile"
    fi
    if command -v semodule >/dev/null 2>&1 && semodule -l 2>/dev/null | grep -qx pinentry-bio; then
        semodule -r pinentry-bio || say "Warning: can't remove the SELinux module"
        [ ! -e "$state" ] || restorecon -RF "$state" || true
    fi
}

if [ "$action" != install ]; then
    whose="each user's"
    # Only the user's own program can reach their Keychain.
    if [ "$action$system" = purgeDarwin ] && [ "${SUDO_USER:-root}" != root ] && [ -x "$target" ]; then
        sudo -H -u "$SUDO_USER" "$target" --forget ||
            die "nothing was removed. To remove only the program: install.sh --uninstall"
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
        say "Your saved passphrases are still in $state. To delete them: install.sh --purge"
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
"$binary" --version >/dev/null || die "$binary can't start"

if [ "$system$policies" = Linux/usr/local/share/polkit-1/actions ]; then
    version=$(pkaction --version 2>/dev/null | awk '{ print int($NF) }')
    [ "${version:-0}" -ge 126 ] || die "/usr can't be changed here, so this needs Polkit 126 or newer. Nothing was changed."
fi
if [ -n "$state" ]; then
    # Refuse anything unexpected, before changing anything: a wrong owner may mean someone
    # else prepared it. Going back to a btrfs snapshot leaves an empty folder here, which is
    # safe to replace.
    if [ -L "$state" ] || { [ -e "$state" ] && ! is_ours && ! rmdir "$state" 2>/dev/null; }; then
        die "$state is not from this version. Nothing was changed.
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
    sed "s|unix-user:0|unix-user:0$owners|" "$here/assets/$policy" >"$policies/$policy"
    chmod 644 "$policies/$policy"
    allow_tpm
fi

# Finish the new file before it replaces the old one. chown clears setgid, so chmod last.
mkdir -p "$prefix/bin"
new=$target.new.$$
trap 'rm -f "$new"' EXIT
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
say "Installed. Next, run this as your normal user:"
say "    $target --check"
