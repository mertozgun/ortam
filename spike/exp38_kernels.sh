#!/bin/bash
# exp38 G4: other kernels on the lab host, booted once with kexec: nothing is installed into the boot loader, so a power reset always
# comes back to the default kernel (the boot entries are never touched). Run as root on the lab host.
#   exp38_kernels.sh fetch <version>...    e.g. 6.11.0-29: downloads image (unsigned: the same vmlinuz), modules, modules-extra when
#                                          there is one; unpacks them, modules into /lib/modules, vmlinuz and initrd into /root/exp38
#   exp38_kernels.sh boot <version>        kexec into it (the ssh session ends)
#   exp38_kernels.sh remove <version>      removes what fetch added
set -eu
W=/root/exp38
mkdir -p $W
case $1 in
fetch)
    shift
    for v in "$@"; do
        mkdir -p $W/deb/$v $W/root/$v
        cd $W/deb/$v
        for p in "linux-image-unsigned-$v-generic" "linux-modules-$v-generic" "linux-modules-extra-$v-generic"; do
            apt-get download -q "$p" >/dev/null 2>&1 && echo "got $p" || echo "no $p"
        done
        for d in *.deb; do dpkg -x "$d" $W/root/$v; done
        m=$W/root/$v/lib/modules/$v-generic
        [ -d "$m" ] || m=$W/root/$v/usr/lib/modules/$v-generic
        rm -rf "/lib/modules/$v-generic"
        cp -a "$m" /lib/modules/
        cp $W/root/$v/boot/vmlinuz-$v-generic $W/vmlinuz-$v
        depmod "$v-generic"
        mkinitramfs -o $W/initrd-$v "$v-generic"
        ls -la $W/vmlinuz-$v $W/initrd-$v
    done
    ;;
boot)
    v=$2
    cmd=$(sed -E 's/BOOT_IMAGE=[^ ]* //' /proc/cmdline)
    kexec -l $W/vmlinuz-$v --initrd=$W/initrd-$v --command-line="$cmd panic=30"
    sync
    nohup sh -c 'sleep 2; systemctl kexec' >/dev/null 2>&1 &
    ;;
remove)
    v=$2
    rm -rf "/lib/modules/$v-generic" "$W/deb/$v" "$W/root/$v" "$W/vmlinuz-$v" "$W/initrd-$v"
    ;;
esac
