#!/bin/sh
# Loads the SELinux module into Fedora's real policy, without enforcing it, and lists who
# can reach the saved entries. Run it in a throwaway Fedora container as root, with
# selinux-policy-targeted, policycoreutils and setools-console installed.
set -eu
cd "$(dirname "$0")/../.."
sed -i 's/^expand-check *=.*/expand-check = 1/' /etc/selinux/semanage.conf # also check neverallow rules
semodule -n -i assets/pinentry-bio.cil
policy=$(ls /etc/selinux/targeted/policy/policy.*)

expect() { # what, expected, actual
    [ "$2" = "$3" ] || { printf '%s:\nexpected: %s\nfound:    %s\n' "$1" "$2" "$3" >&2; exit 1; }
}
allowed() { sesearch --allow "$@" "$policy" | grep '^allow' || true; }
sources() { allowed "$@" | awk '{ print $2 }' | sort -u | tr '\n' ' '; }
yes() { [ -n "$(allowed "$@")" ] || { echo "not allowed: $*" >&2; exit 1; }; }
no() { expect "allowed: $*" "" "$(allowed "$@")"; }

ours="pinentry_bio_domain "
expect "who can read entries" "$ours" "$(sources -t pinentry_bio_state_t -c file -p open)"
expect "who can write entries" "$ours" "$(sources -t pinentry_bio_state_t -c file -p write)"
expect "who can delete entries" "$ours" "$(sources -t pinentry_bio_state_t -c file -p unlink)"
expect "who can list entries" "${ours}setfiles_t " "$(sources -t pinentry_bio_state_t -c dir -p read)"
expect "who can take the label away" "setfiles_t " "$(sources -t pinentry_bio_state_t -c file -p relabelfrom)"
for type in pinentry_bio_t pinentry_bio_confined_t; do
    no -t $type -c process -p ptrace
    expect "who can become $type" "" "$(sources -t $type -c process -p dyntransition)"
done
expect "who can start it" "gpg_agent_t staff_t sysadm_t unconfined_t user_t " \
    "$( (sesearch -T -t pinentry_bio_exec_t -c process "$policy") | awk '/^type_transition/ { print $2 }' | sort -u | tr '\n' ' ')"
# The same question answers yes for ordinary files and processes, so it means something.
yes -s unconfined_t -t var_lib_t -c file -p open
yes -s unconfined_t -t gpg_pinentry_t -c process -p ptrace

for type in pinentry_bio_t pinentry_bio_confined_t; do
    yes -s $type -t tpm_device_t -c chr_file -p open
    yes -s $type -t passwd_file_t -c file -p open
    yes -s $type -t etc_t -c file -p open
    yes -s $type -t system_dbusd_t -c unix_stream_socket -p connectto
    yes -s $type -t policykit_t -c dbus -p send_msg
    yes -s policykit_t -t $type -c file -p read
    yes -s $type -t fprintd_t -c dbus -p send_msg
    yes -s fprintd_t -t $type -c dbus -p send_msg
    yes -s $type -t systemd_logind_t -c dbus -p send_msg
    yes -s systemd_logind_t -t $type -c dbus -p send_msg
    yes -s $type -t lib_t -c file -p execute
    no -s $type -t shell_exec_t -c file -p execute_no_trans
    no -s $type -t bin_t -c file -p execute_no_trans
    no -s $type -t user_home_t -c file -p open
    no -s $type -t ssh_home_t -c file -p open
    no -s $type -t gpg_secret_t -c file -p open
    no -s $type -t gpg_secret_t -c file -p read
    no -s $type -t shadow_t -c file -p read
    no -s $type -c tcp_socket -p name_connect
done

type_of() { matchpathcon -n "$1" | cut -d: -f3; }
expect "label" pinentry_bio_exec_t "$(type_of /usr/local/bin/pinentry-bio)"
expect "label" pinentry_exec_t "$(type_of /usr/bin/pinentry)"
expect "label" tpm_device_t "$(type_of /dev/pinentry-bio-tpm)"
expect "label" pinentry_bio_state_t "$(type_of /var/lib/pinentry-bio)"
expect "label" pinentry_bio_state_t "$(type_of /var/lib/pinentry-bio/1000/entry)"
semodule -n -r pinentry-bio
expect "label after removal" var_lib_t "$(type_of /var/lib/pinentry-bio)"
echo "SELinux module in Fedora's policy: passed (not enforced here)"
