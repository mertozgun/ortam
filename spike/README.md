# Bare-metal scripts

These scripts run on a bare-metal server as root. They start real virtual machines, create LVM volumes and change the host's firewall, so do not run them on a machine you care about. `cargo test` runs none of them.

Each script writes a JSON receipt. Receipts are committed under [`docs/evidence/`](../docs/evidence/README.md).

## Current harness

These scripts run the programs built from this tree. `deploy/setup.sh` is how an install starts the programs ([install](../docs/operations/install.md)); the harness starts them with the options its gates need. `exp14` and `lab_stack.py` start the nodes, `ortam-resume` and `ortam-ssh` in systemd units that take their settings from the unit files in `deploy/systemd/` (`lab_units.py`), so who a service runs as and what it is kept from is what an install gets.

| Script | What it does |
|---|---|
| `exp14_vertical_slice_2node.py` | Starts PostgreSQL, a RustFS S3 server, `ortam-control`, two `ortam-node` with their `ortam-resume` and two `ortam-ssh` on one host, then runs gates `14A` to `14O` against them. Its docstring lists what each gate checks |
| `exp16_restore_drill.py` | Uses the `exp14` setup, but runs `ortam-node` as a plain process, without a unit, `ortam-resume` or `ortam-ssh`. Destroys the Control database four times, restores it with pgBackRest, runs `ortam-control mark-restored` and checks every Sandbox |
| `exp40_disks.py` | Running disks and their saves ([ADR 0025](../docs/decisions/0025-local-disks-and-captures.md)): `g1` runs light writers (and heavy ones, a stalled upload, or the phases of `--sandwich`) and judges gate G1 from what Control recorded and the node logged |
| `exp36_resize.py` | A Sandbox's disk and compute size changed while it is stopped ([ADR 0027](../docs/decisions/0027-size-and-disk.md)): warm, cold and cloned Starts of a grown disk, a node killed while it grows one, boot time, and the save and restore of a full disk |
| `exp52_start_progress.py` | A Start bounded by its progress ([ADR 0027](../docs/decisions/0027-size-and-disk.md)): a cold Start whose restore, held by a throttle on the object store's answers, takes longer than 300 s answers `200` with an Execute waiting for it; a restore whose object store is paused fails with `restore_stalled` and the Sandbox is `Stopped` |
| `exp53_save_progress.py` | A save bounded by its progress ([ADR 0027](../docs/decisions/0027-size-and-disk.md)): a disk rewritten whole with data that does not compress is saved by a Snapshot of the running disk or by a Stop, longer than the 540 s a save used to have, and restored byte for byte by a cold Start; a save whose object store is paused mid-upload fails as `stalled` about its stall bound after the pause |
| `exp34_output_bound.py` | Fills the node's output directory (a filesystem of its own) from 270 Executions at once, restarts the node meanwhile, and fills the disk: the bound of [ADR 0026](../docs/decisions/0026-execution-output-bound.md) |
| `exp35_idle_heartbeat_stall.py` | Leaves two Sandboxes unused and records, once a second, when Control last counted each as used, while LVM's lock of the node's volume group is held and while a third Sandbox is started, stopped and deleted ([ADR 0019](../docs/decisions/0019-idle-means-no-activity.md)) |
| `exp22_upgrade_and_reboot.py` | The [upgrade](../docs/operations/upgrade.md) and [reboot](../docs/operations/reboot-a-server.md) runbooks on one host. It switches `ortam-control`, `ortam-node` and `ortam-ssh` to the next build. It starts `ortam-resume` but never stops or replaces it, so upgrade.md's `ortam-resume` step is not rehearsed |
| `exp51_clean_shutdown.py` | A planned reboot of a server set up by `deploy/setup.sh` that runs Control and a node (layout 1), driven from the operator's computer: Sandboxes writing, idle and just saved; their states through the shutdown and after the boot, every 4 KiB of what they wrote, and how long a Stop takes while Sandboxes write |
| `exp18_boot_time.py` | How long a Sandbox takes to boot, as the node measures it; run before and after a change and compare |
| `exp19_idle_signals.py` | What a server can see of a Sandbox from outside, per minute, for guests that do different things |
| `exp20_host_coexistence.py` | The node beside other network software: a real `tailscaled` joined to a self-hosted headscale (`tailnet_lab.sh`) |
| `exp25_slot_count.sh` | What the node's network costs at a given number of VM slots |
| `exp29_extra_disk.py` | The base image contract ([ADR 0023](../docs/decisions/0023-base-image-contract.md)): a later node, built with `exp29_extra_disk.patch`, attaches one more disk before, between and after the delivered ones; the `PATH` of every way to run a command |
| `exp30_guest_throughput.py` | Bytes per second over SSH through `ortam-guest`, and its memory |
| `exp32_interface_name.py` | The name of a Sandbox's network interface at the first command after a Start and 30 s later, over many boots |
| `exp15_upload_length.py` | Qualifies object storage for upload links that sign their body's length: `exp15_s3_probe decision3-links` and `benchmark 13` on RustFS, SeaweedFS and a Hetzner bucket |
| `base_image_repro.sh` | Builds the base image twice from scratch and compares the results byte for byte |
| `exp37_guest_memory.py` | Sandboxes that run out of memory, and heavy work that must not be ended: how long the guest thrashes, what is killed, and whether SSH and Executions stay responsive, with the delivered `ortam-guest` and with other remedies for comparison ([ADR 0028](../docs/decisions/0028-guest-memory-low.md)) |
| `exp47_control_scale.py`, `exp47_replay.py` | What one Control spends per server report, per save and per scheduler tick beside a running `exp40 g1`, and recorded reports replayed as many servers ([capacity](../docs/operations/capacity.md#how-many-servers-one-control-runs)) |
| `exp47_list_probe.py` | Whether one listing of a pack's prefix can stand in for Control's HEAD per object, on a given object store |
| `exp49_slow_start.py` | Light Sandboxes' write latency, minute by minute, right after a node takes and wipes its volume group, with `exp49_layers.py` sampling the layers below |

`lab_stack.py` starts one Control, one node with its `ortam-resume` and its `ortam-ssh` for the measurement scripts, from the same pieces as `exp14`, without its gates.

## Prepare the host

- Run `deploy/host-prepare.sh --lab`. Besides what every server gets, it installs PostgreSQL, pgBackRest with a test cluster for the restore drill, RustFS, the pinned Rust toolchain, the image build tools and Docker (switched off), creates VM users for three nodes, and links Cloud Hypervisor into `/srv/ortam-spike/bin`.
- Before anything removes receipts from the host (replacing `/srv/ortam-bm-slice`, a reinstall), run `qualification/host_receipts.py check root@<host>` on your computer: it names every receipt there that your checkout does not hold (as a committed blob, or by its SHA-256 in `docs/evidence/`), and `host_receipts.py fetch root@<host> <directory>` copies them. `qualification/reinstall.py` refuses to reinstall a host that holds one.
- Put the repository at `/srv/ortam-bm-slice` and build there: `cargo build --release`, and `cargo build --release -p ortam-guest --target x86_64-unknown-linux-musl` for the static guest program that the nodes deliver.
- Leave room on the filesystem of `/var/lib/ortam-slice`. The scripts make each node a volume group of its own on a sparse file there (`lab_groups.py`), and the node writes zeros over all of it before it uses it, so the files take their full size. `exp14` needs 516 GiB for its groups and `lab_stack.py` 20 GiB per Sandbox its script runs at once plus 52 GiB; both check for 20 GiB more than that. `exp36` and `exp40` take `--pool-device <device>` to put the group on an empty device instead.

## Run

```console
# python3 spike/exp14_vertical_slice_2node.py --git-commit "$(git rev-parse HEAD)"
# python3 spike/exp16_restore_drill.py --git-commit "$(git rev-parse HEAD)"
# spike/base_image_repro.sh "$(git rev-parse HEAD)" > docs/evidence/base-image-repro-<sha7>.json
```

`exp14 --gates A,B,G,H,K,M,O` runs only those gates; its receipt names them (`gates_requested`), and its `all_passed` is about them alone. `exp14` prints the path of its receipt (`RECEIPT_PATH=`). `exp16` writes its receipt into `docs/evidence/`.

The base image and the kernels the scripts register are the pinned archives (`lab_images.py`): the ones `deploy/artifacts/` pins, and in `lab-artifacts/` the kernel `6.8.0-149`, which only `exp14` boots (its gate `14H` needs a second kernel). An archive is taken from `/var/cache/ortam-images/out`, or fetched there from `--artifacts <directory or URL>` (by default the URL in `deploy/artifacts/url`, if there is one), and used only when its SHA-256 is the pinned one; other bytes stop the run. `images/build-*.sh` run only with `--rebuild-images`, when the tree's inputs of a build are not the pin's, or when the pinned archive is nowhere; the script prints why. `exp14` and `exp16` take these two flags; the scripts built on `lab_stack.py` take neither and use the cache, the release URL, or a build, in that order. The receipt lists under `images` how each artifact was obtained, with its hashes. `python3 -m unittest discover -s spike -p 'test_lab_images.py'` tests this without a lab host.

## Historical experiments

These scripts produced the receipts that the decision records cite. They test stand-alone prototypes or designs that are gone, not the programs in `crates/` as they are, and are kept so that a receipt can be traced to the code that wrote it. Nobody maintains them.

| Script | Question it answered |
|---|---|
| `exp1_vmm_kernel.py` | Which VMM and which guest kernel |
| `exp2_storage_snapshots.py` | Which copy-on-write storage |
| `exp3_isolation.py` | Whether root in a guest can reach the host or another VM |
| `exp4_density_oom.py` | How many VMs fit; behaviour under memory pressure |
| `exp5_erofs_creds.py` | Client delivery on a read-only disk; credentials in tmpfs |
| `exp6_ssh_mux.py` | Waking a stopped VM from an incoming SSH connection |
| `exp7_jailer_and_ufw.py` | An unprivileged VM process; coexistence with UFW |
| `exp8_resize_and_fiemap.py` | Online resize; rebuilding a disk from changed extents |
| `exp9_guest_cgroups.py` | Killing and classifying work through guest cgroups |
| `exp10_egress_policies.py` | Per-Sandbox egress modes in one `nftables` table |
| `exp11_rigor_audit.py`, `exp12_falsification_suite.py`, `exp13_hardening_suite.py`, `exp13a_crash_consistency_50.py` | Audit, falsification and hardening runs on the results above |
| `exp15_hetzner_s3.py` | Whether an object storage provider enforces create-only presigned uploads (uses `crates/storage/examples/exp15_s3_probe.rs`) |
| `exp17_thin_pool_*.sh` | What a thin pool does when it fills ([ADR 0016](../docs/decisions/0016-capacity-eviction-idle-stop-disk-limits.md)) |
| `exp22_pool_metadata.py`, `exp23_pool_at_the_limit.py` | Thin-pool metadata at worst, and the pool rule at its limit ([ADR 0021](../docs/decisions/0021-pool-capacity-rule.md)) |
| `exp24_dm_era.py`, `exp24_receipt.py`, `exp28_*` | Change trackers weighed for [ADR 0025](../docs/decisions/0025-local-disks-and-captures.md): dm-era, dm-snapshot and the write marker |
| `exp38_*`, `exp42_*` (the G1 prototype, also the save library of `exp38_*`), `exp39_*`, `exp41_*`, `exp41d*`, `exp43_*`, `exp44_*` | Gates G4, G3 and G2 of ADR 0025 and its questions, on prototypes of its design: the marker on other kernels, the wipe beside neighbours, the resume of a held disk, the wipe rate, md RAID 1 |
| `exp31_stored_format.sh` | What the stored format ([ADR 0024](../docs/decisions/0024-stored-format.md)) costs on real disk content: compression, saves and cold restores, on a volume of the storage design before ADR 0025 |
| `exp33_real_use.py`, `exp33_precopy_mid.py`, `exp33_summary.py`, `exp33_workloads/` | What realistic Sandboxes use on disk, in memory and in saves, measured before ADR 0025 (the sizes of [ADR 0027](../docs/decisions/0027-size-and-disk.md) rest on its receipt) |

`vmm_lib.py`, `build_rootfs.sh`, `guest-agent/` and `setup_host.sh` are helpers of the first experiments.
