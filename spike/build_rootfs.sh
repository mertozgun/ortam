#!/usr/bin/env bash
set -euo pipefail

SPIKE_DIR="/srv/ortam-spike"
IMG="$SPIKE_DIR/base/ubuntu-24.04-base.img"
MNT=$(mktemp -d)
IMG_SIZE_GB="${1:-12}"

cleanup() {
    set +e
    umount -lf "$MNT/dev/pts" "$MNT/dev" "$MNT/proc" "$MNT/sys" "$MNT/run" 2>/dev/null
    umount -lf "$MNT" 2>/dev/null
    rmdir "$MNT" 2>/dev/null
}
trap cleanup EXIT

if [ -f "$IMG" ] && [ "${REBUILD_ROOTFS:-0}" != "1" ]; then
    echo "Rootfs already exists at $IMG (set REBUILD_ROOTFS=1 to rebuild)"
    exit 0
fi

echo "=== Creating ${IMG_SIZE_GB}G sparse ext4 rootfs at $IMG ==="
rm -f "$IMG"
truncate -s "${IMG_SIZE_GB}G" "$IMG"
mkfs.ext4 -F -q -L ortam-root "$IMG"
mount -o loop "$IMG" "$MNT"

echo "=== Running debootstrap (Ubuntu 24.04 noble) ==="
debootstrap --variant=minbase --include=systemd,systemd-sysv,dbus,udev,kmod,ca-certificates,apt-utils,gnupg \
    noble "$MNT" http://archive.ubuntu.com/ubuntu

mount --bind /dev "$MNT/dev"
mount --bind /dev/pts "$MNT/dev/pts"
mount -t proc proc "$MNT/proc"
mount -t sysfs sysfs "$MNT/sys"
mount -t tmpfs tmpfs "$MNT/run"

cat > "$MNT/etc/apt/sources.list" <<'EOF'
deb http://archive.ubuntu.com/ubuntu noble main universe
deb http://archive.ubuntu.com/ubuntu noble-updates main universe
deb http://archive.ubuntu.com/ubuntu noble-security main universe
EOF

cp /etc/resolv.conf "$MNT/etc/resolv.conf"

echo "=== Installing guest packages (Docker, Postgres, SSH, bubblewrap, strace, tmux) ==="
chroot "$MNT" /bin/bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    sudo openssh-server openssh-sftp-server rsync git curl wget \
    iproute2 iputils-ping iptables nftables dnsutils netcat-openbsd \
    bubblewrap strace tmux postgresql postgresql-client \
    docker.io docker-compose-v2 python3 procps file jq \
    e2fsprogs util-linux locales less nano

# Configure locale and hostname
locale-gen en_US.UTF-8 >/dev/null || true
echo "ortam" > /etc/hostname
cat > /etc/hosts <<HOSTS
127.0.0.1 localhost ortam
::1 localhost ip6-localhost ip6-loopback
HOSTS

# Create developer user (UID 1000) with passwordless sudo & docker access
if ! id developer >/dev/null 2>&1; then
    useradd -m -u 1000 -s /bin/bash developer
fi
usermod -aG sudo,docker developer
echo "developer ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/developer
chmod 0440 /etc/sudoers.d/developer

# Configure SSHD (pubkey auth only, fast startup)
mkdir -p /run/sshd /home/developer/.ssh
chown developer:developer /home/developer/.ssh
chmod 0700 /home/developer/.ssh
ssh-keygen -A >/dev/null
cat > /etc/ssh/sshd_config.d/90-ortam.conf <<SSHD
PasswordAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
UseDNS no
AllowTcpForwarding yes
GatewayPorts no
X11Forwarding no
SSHD

# Ensure Docker uses overlay2 and socket-activates cleanly
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<DOCKER
{
  "storage-driver": "overlay2",
  "iptables": true
}
DOCKER

# Disable slow/unneeded services for fast microVM boot
systemctl disable apt-daily.timer apt-daily-upgrade.timer e2scrub_all.timer fstrim.timer 2>/dev/null || true
systemctl mask systemd-networkd-wait-online.service 2>/dev/null || true
systemctl disable postgresql.service 2>/dev/null || true
systemctl enable ssh.service docker.socket docker.service 2>/dev/null || true

# Clean apt cache to keep base image compact
apt-get clean
rm -rf /var/lib/apt/lists/*
'

# Copy host Ubuntu kernel modules so stock Ubuntu kernel has overlay, nf_tables, erofs, vsock, etc.
HOST_KVER=$(uname -r)
if [ -d "/lib/modules/${HOST_KVER}" ]; then
    echo "=== Copying /lib/modules/${HOST_KVER} into guest rootfs ==="
    mkdir -p "$MNT/lib/modules"
    cp -a "/lib/modules/${HOST_KVER}" "$MNT/lib/modules/"
fi

# Install ortam-guest agent and systemd unit
cp "$SPIKE_DIR/bin/ortam-guest" "$MNT/usr/local/sbin/ortam-guest"
chmod 0755 "$MNT/usr/local/sbin/ortam-guest"

cat > "$MNT/etc/systemd/system/ortam-guest.service" <<'EOF'
[Unit]
Description=Ortam Guest Agent
After=local-fs.target
Before=multi-user.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/ortam-guest
Restart=always
RestartSec=1
OOMScoreAdjust=-1000
MemoryMin=64M

[Install]
WantedBy=multi-user.target
EOF

# Enable ortam-guest.service directly via symlink
mkdir -p "$MNT/etc/systemd/system/multi-user.target.wants"
ln -sf /etc/systemd/system/ortam-guest.service "$MNT/etc/systemd/system/multi-user.target.wants/ortam-guest.service"

# Add simple boot network script reading kernel cmdline ortam_ip=... ortam_gw=...
cat > "$MNT/usr/local/sbin/ortam-net-init.sh" <<'EOF'
#!/bin/sh
set -eu
CMDLINE=$(cat /proc/cmdline)
IP=""
GW=""
for tok in $CMDLINE; do
    case "$tok" in
        ortam_ip=*) IP="${tok#ortam_ip=}" ;;
        ortam_gw=*) GW="${tok#ortam_gw=}" ;;
    esac
done
if [ -n "$IP" ]; then
    IFACE=$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}')
    if [ -n "$IFACE" ]; then
        ip link set lo up || true
        ip addr flush dev "$IFACE" || true
        ip addr add "$IP" dev "$IFACE"
        ip link set "$IFACE" up
        if [ -n "$GW" ]; then
            ip route replace default via "$GW" dev "$IFACE"
        fi
    fi
fi
printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf
EOF
chmod 0755 "$MNT/usr/local/sbin/ortam-net-init.sh"

cat > "$MNT/etc/systemd/system/ortam-net-init.service" <<'EOF'
[Unit]
Description=Ortam Static VM Network Setup
DefaultDependencies=no
After=systemd-udevd.service local-fs.target
Before=network.target ssh.service docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ortam-net-init.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
ln -sf /etc/systemd/system/ortam-net-init.service "$MNT/etc/systemd/system/multi-user.target.wants/ortam-net-init.service"

# Allow unprivileged user namespaces (for bubblewrap / Claude / Codex)
mkdir -p "$MNT/etc/sysctl.d"
cat > "$MNT/etc/sysctl.d/90-ortam.conf" <<'EOF'
kernel.apparmor_restrict_unprivileged_userns = 0
kernel.unprivileged_userns_clone = 1
net.ipv4.ip_forward = 1
EOF

# Ensure fstab mounts root cleanly
cat > "$MNT/etc/fstab" <<'EOF'
/dev/vda / ext4 rw,noatime,errors=remount-ro 0 1
EOF

sync
umount "$MNT/dev/pts" "$MNT/dev" "$MNT/proc" "$MNT/sys" "$MNT/run"
umount "$MNT"
e2fsck -fy "$IMG" >/dev/null 2>&1 || true

echo "=== Built base rootfs ==="
ls -lh "$IMG"
du -sh "$IMG"
