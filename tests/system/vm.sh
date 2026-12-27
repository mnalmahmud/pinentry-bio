#!/bin/sh
# Runs linux.py in a throwaway virtual machine, with the system's own kernel, the files
# of a container image, and an emulated TPM. The kernel matters: some do not enforce
# AppArmor's D-Bus rules. Needs podman, qemu, swtpm and /dev/kvm, not root.
# Usage: vm.sh fedora|ubuntu
set -eu
cd "$(dirname "$0")/../.."
name=$1
common="systemd fprintd sudo python3 gnome-keyring e2fsprogs"
case $name in
    fedora)
        from=registry.fedoraproject.org/fedora:45 lsm=selinux
        get="dnf -y -q install $common selinux-policy-targeted policycoreutils setools-console libselinux-utils systemd-udev systemd-pam polkit dbus-broker gnupg2 pinentry util-linux util-linux-script passwd shadow-utils python3-dbus procps-ng kernel-core dracut"
        # shellcheck disable=SC2016 # the image's shell expands it
        kernel='dracut -q --no-hostonly --kver "$(ls /lib/modules)" /boot/start-initrd && cp /lib/modules/*/vmlinuz /boot/start-kernel' ;;
    ubuntu)
        from=docker.io/library/ubuntu:26.04 lsm=apparmor
        kernel='cp /boot/initrd.img-* /boot/start-initrd && cp /boot/vmlinuz-* /boot/start-kernel'
        get="apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $common apparmor systemd-sysv udev polkitd dbus dbus-user-session libpam-systemd gnupg pinentry-curses python3-dbus procps linux-image-virtual initramfs-tools" ;;
    *) echo "unknown: $name" >&2; exit 2 ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/pbio-vm.XXXXXX")
trap 'kill $(cat "$work/tpm.pid" 2>/dev/null) 2>/dev/null || true; rm -rf "$work"' EXIT

mkdir "$work/src"
cp -R install.sh assets tests target/debug/pinentry-bio "$work/src"
# First start: give every file its SELinux label. Also log what Fedora's policy hides.
cat >"$work/src/label" <<'EOF'
#!/bin/bash
export PATH=/usr/sbin:/usr/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t selinuxfs selinux /sys/fs/selinux
mount -t tmpfs tmp /run
semodule -n -DB && load_policy && setfiles -F /etc/selinux/targeted/contexts/files/file_contexts / && echo labelled
sync; mount -o remount,ro /; echo o >/proc/sysrq-trigger; sleep 9
EOF
cat >"$work/src/start" <<'EOF'
[ "$(tty)" = /dev/ttyS0 ] || return 0
export PYTHON_COLORS=0
sysctl -q kernel.printk="1 4 1 7" kernel.printk_ratelimit=0
python3 /src/tests/system/linux.py 2>&1 || { echo "linux: FAILED"; journalctl -b -o cat --no-pager | grep -i denied | tail -20; }
systemctl poweroff -ff
EOF
cat >"$work/Containerfile" <<EOF
FROM $from
RUN { $get && $kernel; } >/tmp/log 2>&1 || { tail /tmp/log; exit 1; }
COPY src /src
RUN chmod +x /src/label; cp /src/start /root/.bash_profile; \
 mkdir -p /etc/systemd/system/serial-getty@ttyS0.service.d; \
 printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200 - linux\n' >/etc/systemd/system/serial-getty@ttyS0.service.d/auto.conf
EOF
old=$(podman images -q "pbio-vm-$name")
podman build -t "pbio-vm-$name" "$work" >"$work/build" 2>&1 || { tail -20 "$work/build"; exit 1; }
[ -z "$old" ] || podman rmi "$old" >/dev/null 2>&1 || true # keeps the cached packages
truncate -s 4G "$work/disk"
podman unshare sh -c 'files=$(podman image mount "$1") && cp "$files"/boot/start-* "$2" && mkfs.ext4 -q -d "$files" "$2/disk" && podman image unmount "$1" >/dev/null' - "pbio-vm-$name" "$work"

boot() {
    mkdir -p "$work/tpm"
    swtpm socket --tpm2 --tpmstate "dir=$work/tpm" --ctrl "type=unixio,path=$work/tpm.sock" \
        --pid "file=$work/tpm.pid" --daemon
    timeout "${LIMIT:-400}" qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2G -nic none -display none -no-reboot \
        -serial stdio -monitor none -drive "file=$work/disk,format=raw,if=virtio,cache=unsafe" \
        -chardev "socket,id=tpm,path=$work/tpm.sock" -tpmdev emulator,id=tpm,chardev=tpm -device tpm-crb,tpmdev=tpm \
        -kernel "$work/start-kernel" -initrd "$work/start-initrd" -append "root=/dev/vda rw console=ttyS0 quiet lsm=landlock,yama,$lsm $*" </dev/null
}
if [ "$lsm" = selinux ]; then
    # Also checks the policy for confined users, whom the machine does not have.
    podman run --rm "pbio-vm-$name" /src/tests/system/selinux.sh
    boot selinux=1 enforcing=0 init=/src/label | grep labelled
fi
boot selinux=1 enforcing=1 apparmor=1 systemd.unit=multi-user.target | tee "$work/log"
grep -q 'linux: passed' "$work/log"
