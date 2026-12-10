#!/usr/bin/env bash
set -euo pipefail

SPIKE_DIR="/srv/ortam-spike"
mkdir -p "$SPIKE_DIR"/{bin,kernels,base,runs,evidence}

echo "=== Host Info ==="
uname -a
lscpu | grep -E "Model name|CPU\(s\):|Thread|Core|Virtualization" || true
free -h
ls -la /dev/kvm
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL

# Ensure KSM is OFF (strict multi-tenant security invariant)
if [ -f /sys/kernel/mm/ksm/run ]; then
    echo 0 > /sys/kernel/mm/ksm/run
fi

# Enable IPv4 forwarding for VM TAP NAT
sysctl -w net.ipv4.ip_forward=1 >/dev/null

echo "=== Installing host packages ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
    debootstrap xfsprogs lvm2 erofs-utils nftables fio jq curl zstd unzip \
    python3 python3-pip e2fsprogs build-essential pkg-config iproute2 iptables \
    socat binutils kmod cpio gzip lz4 xz-utils rsync openssh-client strace \
    parted gdisk util-linux

# Install Rust if missing
if ! command -v cargo >/dev/null 2>&1; then
    echo "=== Installing Rust ==="
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
fi
export PATH="$HOME/.cargo/bin:$PATH"

# Build ortam-guest natively on x86_64
if [ -d "$SPIKE_DIR/src/guest-agent" ]; then
    echo "=== Building ortam-guest ==="
    (cd "$SPIKE_DIR/src/guest-agent" && cargo build --release)
    cp "$SPIKE_DIR/src/guest-agent/target/release/ortam-guest" "$SPIKE_DIR/bin/ortam-guest"
    chmod 0755 "$SPIKE_DIR/bin/ortam-guest"
fi

# Download Cloud Hypervisor (latest release)
if [ ! -x "$SPIKE_DIR/bin/cloud-hypervisor" ]; then
    echo "=== Downloading Cloud Hypervisor ==="
    CH_TAG=$(curl -fsSL https://api.github.com/repos/cloud-hypervisor/cloud-hypervisor/releases/latest | jq -r .tag_name)
    echo "Cloud Hypervisor tag: $CH_TAG"
    curl -fsSL "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_TAG}/cloud-hypervisor-static" \
        -o "$SPIKE_DIR/bin/cloud-hypervisor"
    curl -fsSL "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_TAG}/ch-remote-static" \
        -o "$SPIKE_DIR/bin/ch-remote"
    chmod 0755 "$SPIKE_DIR/bin/cloud-hypervisor" "$SPIKE_DIR/bin/ch-remote"
fi

# Download Firecracker (latest release)
if [ ! -x "$SPIKE_DIR/bin/firecracker" ]; then
    echo "=== Downloading Firecracker ==="
    FC_TAG=$(curl -fsSL https://api.github.com/repos/firecracker-microvm/firecracker/releases/latest | jq -r .tag_name)
    echo "Firecracker tag: $FC_TAG"
    TMP_FC=$(mktemp -d)
    curl -fsSL "https://github.com/firecracker-microvm/firecracker/releases/download/${FC_TAG}/firecracker-${FC_TAG}-x86_64.tgz" \
        -o "$TMP_FC/fc.tgz"
    tar -xzf "$TMP_FC/fc.tgz" -C "$TMP_FC"
    cp "$TMP_FC/release-${FC_TAG}-x86_64/firecracker-${FC_TAG}-x86_64" "$SPIKE_DIR/bin/firecracker"
    cp "$TMP_FC/release-${FC_TAG}-x86_64/jailer-${FC_TAG}-x86_64" "$SPIKE_DIR/bin/jailer"
    chmod 0755 "$SPIKE_DIR/bin/firecracker" "$SPIKE_DIR/bin/jailer"
    rm -rf "$TMP_FC"
fi

# Prepare Kernels:
# 1) Stock Ubuntu kernel + initrd from host
HOST_KVER=$(uname -r)
cp "/boot/vmlinuz-${HOST_KVER}" "$SPIKE_DIR/kernels/ubuntu-stock.vmlinuz"
cp "/boot/initrd.img-${HOST_KVER}" "$SPIKE_DIR/kernels/ubuntu-stock.initrd"

# Extract uncompressed ELF vmlinux from stock Ubuntu bzImage (for Firecracker / direct ELF boot)
if [ ! -f "$SPIKE_DIR/kernels/ubuntu-stock.vmlinux" ]; then
    echo "=== Extracting uncompressed ELF vmlinux from stock Ubuntu kernel ==="
    EXTRACT_SCRIPT="/usr/src/linux-headers-${HOST_KVER}/scripts/extract-vmlinux"
    if [ ! -x "$EXTRACT_SCRIPT" ]; then
        curl -fsSL https://raw.githubusercontent.com/torvalds/linux/master/scripts/extract-vmlinux \
            -o "$SPIKE_DIR/bin/extract-vmlinux"
        chmod +x "$SPIKE_DIR/bin/extract-vmlinux"
        EXTRACT_SCRIPT="$SPIKE_DIR/bin/extract-vmlinux"
    fi
    "$EXTRACT_SCRIPT" "$SPIKE_DIR/kernels/ubuntu-stock.vmlinuz" > "$SPIKE_DIR/kernels/ubuntu-stock.vmlinux" || true
fi

# 2) Cloud Hypervisor official vmlinux kernel (trimmed microVM kernel with virtio + overlay + netfilter)
if [ ! -f "$SPIKE_DIR/kernels/ch-trimmed.vmlinux" ]; then
    echo "=== Downloading Cloud Hypervisor trimmed vmlinux kernel ==="
    CH_KTAG=$(curl -fsSL https://api.github.com/repos/cloud-hypervisor/linux/releases/latest | jq -r .tag_name)
    echo "Cloud Hypervisor Linux tag: $CH_KTAG"
    curl -fsSL "https://github.com/cloud-hypervisor/linux/releases/download/${CH_KTAG}/vmlinux-x86_64" \
        -o "$SPIKE_DIR/kernels/ch-trimmed.vmlinux" || true
fi

# 3) Firecracker official CI vmlinux kernel (for comparison)
if [ ! -f "$SPIKE_DIR/kernels/fc-ci.vmlinux" ]; then
    echo "=== Downloading Firecracker official vmlinux kernel ==="
    FC_CI_KEY=$(curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/?prefix=firecracker-ci/&list-type=2" \
        | grep -oE 'firecracker-ci/v[0-9]+\.[0-9]+/x86_64/vmlinux-[0-9]+\.[0-9]+\.[0-9]+' | sort -V | tail -n 1 || true)
    if [ -n "$FC_CI_KEY" ]; then
        echo "Firecracker CI kernel: $FC_CI_KEY"
        curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/${FC_CI_KEY}" \
            -o "$SPIKE_DIR/kernels/fc-ci.vmlinux" || true
    fi
fi

# Record exact versions & SHA-256 digests
python3 - <<'PY'
import json, hashlib, subprocess, os, glob

def sha256(p):
    if not os.path.isfile(p):
        return None
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()

def cmd(c):
    try:
        return subprocess.check_output(c, stderr=subprocess.STDOUT, text=True).strip()
    except Exception as e:
        return str(e)

out = {
    "host_uname": cmd(["uname", "-a"]),
    "cpu_model": cmd(["bash", "-c", "lscpu | grep 'Model name' | head -n1"]),
    "cpus": os.cpu_count(),
    "mem_kb": int(cmd(["bash", "-c", "awk '/MemTotal/ {print $2}' /proc/meminfo"])),
    "cloud_hypervisor_version": cmd(["/srv/ortam-spike/bin/cloud-hypervisor", "--version"]),
    "firecracker_version": cmd(["/srv/ortam-spike/bin/firecracker", "--version"]),
    "xfs_version": cmd(["mkfs.xfs", "-V"]),
    "lvm_version": cmd(["lvm", "version"]),
    "erofs_version": cmd(["mkfs.erofs", "-V"]),
    "digests": {
        os.path.basename(p): {"size": os.path.getsize(p), "sha256": sha256(p)}
        for p in sorted(glob.glob("/srv/ortam-spike/bin/*") + glob.glob("/srv/ortam-spike/kernels/*"))
        if os.path.isfile(p)
    }
}
with open("/srv/ortam-spike/evidence/host-env.json", "w") as f:
    json.dump(out, f, indent=2)
print(json.dumps(out, indent=2))
PY
