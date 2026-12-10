# Base image and kernel

Two scripts build what a Sandbox is made of besides its own files: `build-base.sh` the disk it starts as, `build-kernel.sh` the kernel it boots ([below](#kernel)). Both take every package from one pinned snapshot of the Ubuntu archive (`common.sh`).

`build-base.sh` builds the disk every new Sandbox starts as: Ubuntu 24.04 with the tools a development machine needs, as one ext4 filesystem. It holds no program of this repository: `ortam-guest` comes from the node at every Start ([below](#what-is-in-the-image)).

```
sudo images/build-base.sh --out /var/cache/ortam-images/out
```

It writes three files to the output directory and prints the path of the first:

| File | What it is |
|---|---|
| `ubuntu-24.04-<sha12>.json` | The manifest: version, SHA-256 and size of the raw image, the Ubuntu archive snapshot, the hash of the package list. |
| `ubuntu-24.04-<sha12>.img.zst` | The image, a 4 GiB raw ext4 filesystem compressed with zstd (about 290 MB). |
| `ubuntu-24.04-<sha12>.packages` | Every installed package with its version. |

Register the image on the Control machine, as `ortam-control` and with Control's settings:

```
sudo -u ortam-control sh -ac '. /etc/ortam/control.env; exec ortam-control $ORTAM_CONTROL_ARGS "$@"' _ base add <manifest> <image>
```

Give absolute paths to files the user `ortam-control` can read; those in `/var/cache/ortam-images/out` are. [Platform artifacts](../docs/operations/platform-artifacts.md) says how to make it the default.

## The version is the content

`<sha12>` is the first 12 hex digits of the SHA-256 of the raw image. The same inputs give the same bytes, so the same version: two builds on the test server gave the same image and the same archive, byte for byte (`docs/evidence/base-image-*.json`). The inputs are:

- the pinned values at the top of `build-base.sh` and in `common.sh`: the Ubuntu archive snapshot (`snapshot.ubuntu.com`), the package list, the image size, the e2fsprogs version;
- `mke2fs.conf`, `clamp-times.py` and the files under `rootfs/` (and `check_base.py`, which changes no byte of the image).

Changing any of them gives a new version. To pick up Ubuntu security updates, move `APT_SNAPSHOT` forward and build again.

A build with the same inputs as an image already in the output directory prints that image instead of building. `--rebuild` builds anyway.

What makes it repeatable: packages come from one archive snapshot; files the build writes get the snapshot's time; the filesystem is made by `mke2fs -d` from a pinned e2fsprogs with a fixed UUID and hash seed, which takes file order and timestamps from the inputs alone. Ubuntu 24.04's own e2fsprogs (1.47.0) copies each file's change time from the build host, so the script builds 1.47.2 once into its cache directory (`/var/cache/ortam-images`, or `$ORTAM_IMAGE_CACHE`).

The build host does not matter either. `clamp-times.py`, which sets the timestamps, follows no symbolic link, because following one changes its access time in an order that depends on the build host's filesystem. It fails the build if a timestamp changed after it was set. Builds on two filesystems of one server gave the same archive (`docs/evidence/base-image-repro-5c1a702-lab2.json`).

## What is in the image

- Ubuntu 24.04 minimal (`debootstrap --variant=minbase`) with systemd, and all updates as of the snapshot.
- Docker (`docker.io`, `docker-compose-v2`), enabled.
- Development tools: `build-essential`, `git`, `curl`, `wget`, `rsync`, `python3`, `jq`, `file`, `less`, `nano`, `tmux`, `strace`, `bubblewrap`.
- Network tools: `iproute2`, `iputils-ping`, `iptables`, `nftables`, `dnsutils`, `netcat-openbsd`.
- `openssh-client` (for `git` over SSH and `scp`) and `openssh-sftp-server` (the `sftp-server` program `ortam-guest` runs for SFTP). There is no SSH server: SSH ends at `ortam-ssh` on the host.
- The user `developer` (UID 1000) with passwordless `sudo`, in the `docker` group.
- The three units that find the disk the node delivers `ortam-guest` on and run it: early in the boot (it mounts the kernel's modules), for the network, and as the guest agent. Nothing else of the platform: what a base image may rely on and must provide is [ADR 0023](../docs/decisions/0023-base-image-contract.md), and `check_base.py`, which the build runs, refuses an image that breaks it.

Not in the image: `ortam-guest` itself, a kernel or kernel modules (they are the kernel artifact), PostgreSQL, an SSH server, SSH host keys, a machine id (each boot is given the Sandbox's id), package lists, logs.

The filesystem is 4 GiB. On boot `ortam-guest` grows it to the size of the Sandbox's disk.

## Build host

Ubuntu 24.04 x86-64, as root, with `debootstrap`, `zstd`, `curl`, `gcc`, `make` and `python3`, and network access to `snapshot.ubuntu.com` and `kernel.org`. The first build of a snapshot downloads about 300 MB of packages, so its time depends on the snapshot server: 398 s in one run, and in another, where the server sent about 0.27 MB/s, 1,761 s for the build and its registration together. The packages are kept in the cache directory; a second build took 89 s (`docs/evidence/release-repro-8ec97e7-fresh1.json`, `install-layout1-99f1aff.json`).

## Kernel

`build-kernel.sh` builds the kernel a Sandbox boots: one stock Ubuntu 24.04 kernel with its modules, as one read-only ext4 image ([ADR 0017](../docs/decisions/0017-kernel-artifact.md)).

```
sudo images/build-kernel.sh --out /var/cache/ortam-images/out
```

It writes three files and prints the path of the first:

| File | What it is |
|---|---|
| `linux-<release>-<sha12>.json` | The manifest: version, SHA-256 and size of the raw image, the kernel release (what `uname -r` says in a Sandbox), the SHA-256 of `vmlinuz`, the Ubuntu archive snapshot. |
| `linux-<release>-<sha12>.img.zst` | The image, compressed with zstd (211 MiB raw, 145 MiB compressed for `6.8.0-151`). |
| `linux-<release>-<sha12>.packages` | The three packages it was made from, each with its version and SHA-256. |

Register it as the base image above, with `kernel add` in place of `base add`.

The image holds `/vmlinuz` and `/<release>/`, the kernel's modules directory with its index (`depmod`). A Sandbox mounts the image at `/lib/modules`; the node copies `vmlinuz` out of it to boot from.

The packages are `linux-image-<abi>-generic`, `linux-modules-<abi>-generic` and `linux-modules-extra-<abi>-generic` of the pinned snapshot, downloaded with `apt` and checked against the snapshot's signed index. `KERNEL_ABI` at the top of the script pins the kernel (`6.8.0-151`); `--abi 6.8.0-149` builds another one of the snapshot. The script refuses a kernel that lacks one of `REQUIRED_BUILTIN` built in, such as `virtio-blk` or `ext4`: a Sandbox boots without an initrd, and finds its first disks before it has any module.

The version is the content, as for the base image: `<sha12>` is the first 12 hex digits of the image's SHA-256, and two builds from scratch on the test server gave the same archive. The inputs are the script, `common.sh`, `clamp-times.py`, `mke2fs.conf`, the kernel's ABI name and the version of `depmod`. Nothing of the repository's own build goes in, so a kernel is built once and kept across Ortam releases.

Build host: as for the base image, with `apt-get`, `dpkg-deb`, `depmod` (`kmod`) and Ubuntu's archive keyring. `depmod` writes the module index; it is run without the host's configuration, and the manifest records its version (the two lab builds used Ubuntu 24.04's kmod 31). A build with the packages in the cache took 12 s, the first 109 s (`docs/evidence/release-repro-8ec97e7-fresh1.json`).
