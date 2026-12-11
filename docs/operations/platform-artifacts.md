# Platform artifacts: base images and kernels

Two things a Sandbox is made of are built once and registered with Control:

- A **base image** is the disk a new Sandbox starts as. Every save of a Sandbox stores only what differs from its base, so a Sandbox can be restored only while its base image exists.
- A **kernel** is what a Sandbox boots: one Ubuntu kernel with its modules. It is not on the Sandbox's disk, so it can be replaced under an existing Sandbox ([ADR 0017](../decisions/0017-kernel-artifact.md)). Sandboxes never boot the server's own kernel.

Each is archived in object storage and has a version that ends in the first 12 digits of the SHA-256 of its raw image. Until one of each is registered as the default, creating a Sandbox answers `409`, which says so.

A release pins one of each in [`deploy/artifacts/`](../../deploy/artifacts/): `base.json` and `kernel.json` are the manifests of the release's builds, with the SHA-256 of each compressed archive and of each raw image. `deploy/setup.sh control` downloads both archives, refuses one whose SHA-256 is not the pinned one, and registers both ([install](install.md)). With `--build-images` it builds both on the Control machine and registers what it built, without comparing it with the pins; [Check a release's images](#check-a-releases-images) does that comparison. The steps below are for building them yourself: to check a release, or to make a newer image.

The third thing a Sandbox boots, the guest program `ortam-guest`, is not registered: each node delivers its own ([below](#the-guest-program)).

## Base image: build, add, make default

1. Build the image ([images/README.md](../../images/README.md) says what is in it):
   ```
   sudo images/build-base.sh --out /var/cache/ortam-images/out
   ```
   The last line printed is the manifest, for example `/var/cache/ortam-images/out/ubuntu-24.04-1f8ccbf594d6.json`. The image is next to it with the ending `.img.zst`.
   The build refuses a root filesystem that breaks the base image contract ([ADR 0023](../decisions/0023-base-image-contract.md)). To check one you made in another way, mount it and run `sudo python3 images/check_base.py <directory>`, and put `"contract": 1` into its manifest.
2. On the Control machine, register it. `ortam-control` reads its database and storage settings as its own user, from `/etc/ortam/control.env`, so every `ortam-control` command on this page runs in this form. Give absolute paths to files that the user `ortam-control` can read, such as those in `/var/cache/ortam-images/out`:
   ```
   sudo -u ortam-control sh -ac '. /etc/ortam/control.env; exec ortam-control $ORTAM_CONTROL_ARGS "$@"' _ base add <manifest> <image>
   ```
   Control refuses a manifest of another contract than `1`. It unpacks the image, checks that its size and SHA-256 are the ones in the manifest and that the version ends in the first 12 digits of that hash, uploads the archive to `bases/<version>/<sha256>.img.zst`, and registers it. Running the command again changes nothing: an archive already under that key is read back and must be this image. The first image registered becomes the default.
3. To make a later image the one new Sandboxes use:
   ```
   sudo -u ortam-control sh -ac '. /etc/ortam/control.env; exec ortam-control $ORTAM_CONTROL_ARGS "$@"' _ base default <version>
   ```
4. `base list`, in the same form, shows every image, which one is the default, whether anything still uses it (`in_use`), and how many Sandboxes are on it (`sandboxes`).

## Check a release's images

The same commit gives the same images: two builds of the base image of contract `1` gave byte-identical archives ([`base-image-repro-32c0fe7-lab1`](../evidence/base-image-repro-32c0fe7-lab1.json)), and, before that contract, two builds from different checkouts gave byte-identical base images and kernels ([`release-repro-8ec97e7-fresh1`](../evidence/release-repro-8ec97e7-fresh1.json)). To check the ones a release pins, build them from that release and compare the raw SHA-256 with the pinned one:

```
sudo images/build-base.sh --out /tmp/check --rebuild
sudo images/build-kernel.sh --out /tmp/check --rebuild
jq -r .sha256 /tmp/check/*.json deploy/artifacts/base.json deploy/artifacts/kernel.json
```

Each image's hash must appear twice.

## Update a base image

A new image is a new version; nothing changes an image in place. After `base default`, new Sandboxes start from the new image. Existing Sandboxes and Snapshots stay on the base they were created from, and a Sandbox created from a Snapshot uses the Snapshot's base. To move work to a newer base, create a new Sandbox.

To get Ubuntu security updates into the image, move `APT_SNAPSHOT` in `images/common.sh` forward, build, add, and make the new image the default.

## Kernel: build, add, make default

1. Build the kernel artifact ([images/README.md](../../images/README.md) says what is in it):
   ```
   sudo images/build-kernel.sh --out /var/cache/ortam-images/out
   ```
   The last line printed is the manifest, for example `/var/cache/ortam-images/out/linux-6.8.0-151-generic-5b908c7e9c63.json`.
2. On the Control machine, in the same form as `base add`:
   ```
   sudo -u ortam-control sh -ac '. /etc/ortam/control.env; exec ortam-control $ORTAM_CONTROL_ARGS "$@"' _ kernel add <manifest> <image>
   ```
   Control checks and archives it like a base image. The first kernel registered becomes the default. `kernel add` refuses a base image's manifest, and `base add` a kernel's.
3. `kernel list`, in the same form, shows every kernel, which one is the default, how many Sandboxes are recorded on it (`sandboxes`), and how many run on it now (`running`).

## Update the kernel

A Sandbox records the kernel it boots: the default one when it was created. It keeps that kernel until you move it. To put every Sandbox on a new kernel, for example one with a security fix:

```
sudo images/build-kernel.sh --abi 6.8.0-151 --out /var/cache/ortam-images/out   # or a newer pin
control() { sudo -u ortam-control sh -ac '. /etc/ortam/control.env; exec ortam-control $ORTAM_CONTROL_ARGS "$@"' _ "$@"; }
control kernel add <manifest> <image>
control kernel default <new version>              # new Sandboxes
control kernel move <old version> <new version>   # existing Sandboxes
```

`kernel move` answers with how many Sandboxes it moved (`sandboxes_moved`) and how many still run on the old kernel (`still_running_on_from`). A moved Sandbox boots the new kernel at its next Start; its disk is not touched. One that is running keeps the kernel it booted until it is stopped and started, by its user, by you, or by idle auto-stop. `GET /v1/sandboxes/{id}` shows `kernel_version` (what it boots next) and `running_kernel_version` (what it runs now), and `kernel list` shows `running` for the old kernel going down to 0.

No server is rebooted for this, and no base image is rebuilt. A server's own kernel is a separate matter ([host requirements](host-requirements.md#kernel)).

The pinned kernel is `KERNEL_ABI` in `images/build-kernel.sh`; `--abi` builds another kernel of the pinned Ubuntu archive snapshot. For a kernel newer than the snapshot has, move `APT_SNAPSHOT` in `images/common.sh` forward, which also gives a new base image version at its next build.

## The guest program

`ortam-guest`, the program in every Sandbox that runs commands and SSH channels for the node, is not on the Sandbox's disk. A node is installed with its own `ortam-guest` (`--guest-bin`; default: `ortam-guest` next to `ortam-node`). At startup the node puts it into a small read-only image, `<state dir>/guest/ortam-guest.img`, and logs the program's SHA-256. Every VM it starts attaches that image as a disk with the serial `ortam-guest`; the base image finds it by that serial, mounts it at `/run/ortam-guest` and starts the guest from there ([ADR 0022](../decisions/0022-guest-program-from-the-node.md)).

So upgrading `ortam-node` and its `ortam-guest` upgrades the guest of every Sandbox at its next Start on that server, with no new base image. A running Sandbox keeps the guest it booted until it is stopped and started. Nobody in a Sandbox, root included, can write to the image.

The node takes only a statically linked `ortam-guest`, because it runs on every base image a Sandbox was created from: `deploy/build-release.sh` builds it for `x86_64-unknown-linux-musl`.

## What nodes do

A node fetches the default base image and the default kernel when it first hears of them from Control, so the first Start does not wait for a download. It fetches any other kernel when a Start needs it, and any other base when a Start or the promotion of a quarantined disk needs it. It asks Control for a download link, unpacks the archive while it hashes it, and keeps the result only if the size and SHA-256 match what Control has registered. Starts that need the same image at the same time share one download.

- **Base images** are volumes of the node's volume group, `base_<version>`, tagged with the SHA-256 they were verified against. A download needs room in the group by the [room rule](capacity.md#disk-the-room-rule), and waits up to two minutes for room that is being wiped. A volume is marked complete only after the hash matched; an incomplete one is given up and wiped, also when the node finds one at its start.
- **Kernels** are files in `--kernel-dir` (default: `kernels` in the node's `--state-dir`): `<version>.img`, the read-only image every VM of that kernel attaches as `/lib/modules`; `<version>.vmlinuz`, the kernel copied out of it; and `<version>.sha256`, written last, which marks the kernel as verified. To make a node fetch a kernel again, delete its three files.
- A download during a Start reports no progress until it ends ([Start](../contract.md#start)), so one that takes longer than 300 s from the Start's beginning and 240 s since the Start's last progress makes the Start answer `502`. The download goes on; start again when it is done.
- A node refuses a Start whose base image or kernel it holds under another SHA-256 than the registered one; the error names both hashes. It also refuses a save that would compare against a base copy recorded under a hash that is not its version's.
- `GET /v1/nodes` lists the bases and kernels each node holds.

A server that lost its drives needs nothing special: once it is enrolled again, it downloads the bases and kernels it is asked to start Sandboxes from.

## Removal

Garbage collection deletes the archive of a base image or a kernel only when all of these are true:

- it is not the default of its kind;
- for a base image: no Sandbox other than deleted ones, no completed Snapshot, no restore point whose manifest still exists, and no quarantined disk that is not yet discarded or promoted was created from it;
- for a kernel: no Sandbox other than deleted ones is recorded on it, and none runs on it;
- garbage collection found that to be so before the oldest database backup you still keep was started, and at least `--gc-grace-secs` ago, so no backup you could still restore has anything on it;
- a recent successful backup is reported (garbage collection deletes nothing otherwise).

Garbage collection first retires the image (no more download links, and it cannot become the default), then deletes the archive; if storage fails in between, the next run deletes it. The image's row stays, marked deleted. Nodes that hold a copy remove it after their next heartbeat, unless a disk there was filled from that base. `base add` or `kernel add` with the same manifest and image brings a deleted one back.

There is no command to delete an image or a kernel by hand. Make another one the default and, for a base image, delete what uses the old one, or, for a kernel, move the Sandboxes off it; garbage collection does the rest.
