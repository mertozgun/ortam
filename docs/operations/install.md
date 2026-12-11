# Install Ortam

This page takes you from fresh servers to a working Ortam: Control with its database and backups, one or more servers that run Sandboxes, and the `ortam` CLI on your computer. It covers the three [layouts](layouts.md).

v0.1.2's release qualification ran this page on reinstalled servers, with no person at the terminal. In layout 3 at `633b850`, step 1, the build tools and Rust included, took 3.2 minutes and step 4's wipe of a 443.9 GiB volume group 8.8 minutes ([`qual-a-layout3`](../evidence/qual-a-layout3-633b850-1.json)). A fresh install of layout 1 at `633b850`, with the partition taken out of the delivered RAID 1 in step 2, took 3.1 minutes for step 1 and 17.3 minutes to wipe an 861.2 GiB group ([`qual-a-fresh-fixed`](../evidence/qual-a-fresh-fixed-633b850-1.json)). The wipe takes about a minute per 50 GiB on these drives; it runs once, when the server takes its group.

## What you need

- **Servers that run Sandboxes:** Ubuntu 24.04 on x86-64, with hardware virtualization (KVM), and root access. Each needs one or more whole drives or partitions for the Sandbox disks that Ortam alone uses: empty, not mounted, and not part of a RAID array or a volume group. An md RAID array, a device-mapper device or a loop device is refused. [Host requirements](host-requirements.md) has the details.
- **For Control on a machine of its own** (layout 3): Ubuntu 24.04 on x86-64. It needs no KVM ([host requirements](host-requirements.md#the-control-machine)).
- **Two S3-compatible buckets** at one endpoint, outside the servers, and one access key and secret key that can read, write, list and delete in both. The Sandboxes' bucket holds the Sandbox saves, the base images and the kernels. The backup bucket holds the database backups and the WAL archive. They must be two: when the Sandboxes' bucket is full, the backups and the WAL archive go on ([capacity](capacity.md#when-the-bucket-is-full)). The stores that pass the qualification probe are listed in the [contract](../contract.md#supported-platform). The endpoint is `https://<host>`, without a port or a path. Control and the servers trust the certificate authorities of the operating system's trust store and no others: if the store's certificate comes from a private authority, add it on the Control machine and on every server before step 3 (copy it as a `.crt` file to `/usr/local/share/ca-certificates/`, then run `sudo update-ca-certificates`). The Sandboxes' bucket must have versioning and Object Lock off: on a bucket with either, Hetzner Object Storage ignores `If-None-Match: *` and a second upload of a key replaces the first ([`exp15-hetzner-s3`](../evidence/exp15-hetzner-s3-20261201T1135Z.json)), and Control's checks of a save rely on uploads that can only create. If a bucket has lifecycle rules, none may expire objects: Ortam deletes what it no longer needs itself. On Hetzner Object Storage, a new bucket answered `NoSuchBucket` to about 5% of requests for about 11 minutes in one test ([`exp16-pgbackrest-prototype`](../evidence/exp16-pgbackrest-prototype-20261201T2341Z.json)): wait until a new bucket answers every request before step 3.
- **The bucket policy** below on the Sandboxes' bucket, on Hetzner Object Storage.
- **A name or IPv4 address for each machine** that your users reach it at, and **an IPv4 address for each machine** that your other machines reach it at (step 4 says why).
- **Room for one Sandbox at least** on each server that runs them: for one `medium` Sandbox with the default disk, about 8.2 GiB of memory and a 66 GiB drive or partition for the volume group ([host requirements](host-requirements.md#how-small-a-server-can-be)).
- **Outbound access to these sites** while you install:

  | Site | For | Step |
  |---|---|---|
  | `github.com` and `release-assets.githubusercontent.com` | the repository; Cloud Hypervisor; the base image and the kernel Sandboxes boot | 1, 2, 3 |
  | `sh.rustup.rs` and `static.rust-lang.org` | Rust | 1 |
  | `index.crates.io` and `static.crates.io` | the Rust crates the build downloads | 1 |
  | the Ubuntu package archive that `apt` uses | packages | 1, 2, 3 |
  | the buckets' endpoint | Sandbox saves and database backups, from Control and from every server, always | 3, 4 |

  `--build-images` in step 3 also needs `snapshot.ubuntu.com` and `mirrors.edge.kernel.org` ([images](../../images/README.md)).
- **Open ports:**

  | Port | On | Open to |
  |---|---|---|
  | 8443 | Control | your users (the API) |
  | 8081 | Control | your servers |
  | 9101 | every server | the Control machine |
  | 2222 | every server | your users (SSH into Sandboxes) |

## The bucket policy

Ortam sets no bucket policy. You set it, before step 3, with a key that Control does not hold, for example the key that created the bucket.

On Hetzner Object Storage (Ceph RGW), an `x-amz-copy-source` header that the signature does not cover turns a create-only upload link into a copy that replaces an existing object. The policy denies Control's key `s3:PutObject` when the request has an `x-amz-copy-source` header. It also denies Control's key `s3:PutBucketPolicy`, `s3:DeleteBucketPolicy` and `s3:PutBucketVersioning`, so that Control's key cannot change or remove the policy or turn on versioning.

This is the policy the qualification probe passed with on Hetzner ([`exp15-decision3`](../evidence/exp15-decision3-de7c7aa.json)): the copy was refused (`403`), and so were a policy change and a policy delete with Control's key. The probe did not try to turn on versioning, so that refusal is untested. A later version of the probe, which also checks the length of uploads, ran on a Hetzner bucket without the policy: the length checks passed, and the copy was accepted and replaced the object ([`exp15-upload-length`](../evidence/exp15-upload-length-d456344.json)). No run has checked upload lengths on Hetzner with the policy in place. RustFS and SeaweedFS passed both versions of the probe without a policy.

Replace `<bucket>` with the name of the Sandboxes' bucket, `<project>` with the id of the Hetzner project that holds the bucket (`p` followed by digits), and `<Control's access key>` with the access key you give Control in step 3:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyControlPolicyChanges",
      "Effect": "Deny",
      "Principal": {"AWS": ["arn:aws:iam:::user/<project>:<Control's access key>"]},
      "Action": ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketVersioning"],
      "Resource": ["arn:aws:s3:::<bucket>"]
    },
    {
      "Sid": "DenyCopySourceOnControlPut",
      "Effect": "Deny",
      "Principal": {"AWS": ["arn:aws:iam:::user/<project>:<Control's access key>"]},
      "Action": ["s3:PutObject"],
      "Resource": ["arn:aws:s3:::<bucket>/*"],
      "Condition": {"StringLike": {"s3:x-amz-copy-source": "*"}}
    }
  ]
}
```

Save it as `policy.json` and set it with any S3 client that calls `PutBucketPolicy`, using the other key, for example the AWS CLI:

```console
$ aws s3api put-bucket-policy --endpoint-url https://fsn1.your-objectstorage.com \
    --bucket <bucket> --policy file://policy.json
```

## 1. Build a release, once

On one of your servers (the first one is fine), as a normal user:

```console
$ sudo apt-get update
$ sudo apt-get install -y build-essential pkg-config git curl
$ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
$ . ~/.cargo/env
$ git clone --branch v0.1.2 https://github.com/mertozgun/ortam ortam && cd ortam
$ deploy/build-release.sh
...
<checkout>/target/ortam-1a2b3c4d5e6f-x86_64-linux.tar.gz
```

`--branch` names the release to build: a tag on the repository's releases page. The script builds every program with the Rust toolchain the releases are tested with and packs them with the setup scripts and the documentation. It refuses a checkout with uncommitted changes. Copy the file to every machine of your install (`scp`) and unpack it there, on this machine too:

```console
$ cd
$ tar -xzf ortam/target/ortam-1a2b3c4d5e6f-x86_64-linux.tar.gz   # or the copied file
$ cd ortam-1a2b3c4d5e6f-x86_64-linux
```

The commands below run in that directory. Setup downloads the base image and the kernel that Sandboxes boot, about 440 MB, from the release's assets on GitHub at the address `deploy/artifacts/url` names. It checks each against the SHA-256 that `deploy/artifacts/` in this release pins. If `deploy/artifacts/url` names no address, give setup `--artifacts-url <URL>` or `--build-images` in step 3.

## 2. Prepare each server that runs Sandboxes

On every server that runs Sandboxes, including the Control machine in layouts 1 and 2:

```console
$ sudo deploy/host-prepare.sh --pool-device /dev/nvme1n1
```

Name the empty drive or partition Ortam may use, and give `--pool-device` once per drive. The script refuses a device that holds anything. It installs packages, Cloud Hypervisor, the users Ortam's processes run as, the LVM volume group the node keeps its Sandboxes' disks in, and a udev rule, and ends with its checks. The node takes the volume group when it first starts and wipes all of it.

Many servers are delivered with every drive in the system's RAID 1. Then free one partition first: take the second drive's large partition out of the mirror and clear it. Check the names with `lsblk` and `cat /proc/mdstat` first. This example is for a root mirror `md1` of `nvme0n1p4` and `nvme1n1p3`, and leaves `/` on one drive:

```console
$ sudo mdadm /dev/md1 --fail /dev/nvme1n1p3
$ sudo mdadm /dev/md1 --remove /dev/nvme1n1p3     # "busy": see below
$ sudo mdadm --zero-superblock /dev/nvme1n1p3
$ sudo deploy/host-prepare.sh --pool-device /dev/nvme1n1p3
```

If `--remove` answers "Device or resource busy", the mirror's resync has not started yet: on a freshly installed server md resyncs the mirrors that share a drive one after another, and `/proc/mdstat` shows `resync=DELAYED` for the one that waits. Wait until it no longer shows `resync=DELAYED` for that mirror (minutes), then run `--remove` again. A mirror that is resyncing lets you remove the member.

If `host-prepare.sh` says the partition is not empty (it lists a filesystem signature), run it again with `--force`, which wipes the signatures first. [Host requirements](host-requirements.md) says what each step is for.

## 3. Set up Control

On the Control machine, put the buckets' keys in a file of two lines:

```console
$ (umask 077; cat > s3.credentials)
access_key=<your access key>
secret_key=<your secret key>
```

Then:

```console
$ sudo deploy/setup.sh control --address ortam.example.com --internal-address <Control's IPv4 address> \
    --s3-endpoint https://fsn1.your-objectstorage.com --s3-region fsn1 \
    --s3-bucket my-ortam --backup-bucket my-ortam-backups --s3-credentials-file s3.credentials
$ rm s3.credentials
```

`--s3-bucket` is the Sandboxes' bucket and `--backup-bucket` the backup bucket; setup refuses the same name for both. The backup bucket must hold no pgBackRest repository yet: setup refuses one that holds another install's backups, or an earlier install's, because a new install cannot read them. It does so before it shows the keys and before it records the backup bucket, so you can run it again with another `--backup-bucket`. Give it an empty bucket, or empty that one if nothing in it is needed. To bring back the install whose backups they are, follow [disaster recovery](disaster-recovery.md) instead. `--address` is the name or IPv4 address that users reach the API at; setup makes the API's certificate for it. `--internal-address` is the IPv4 address of this machine that your servers reach Control at, which each gives as `--control` in step 4: Control's internal listener is put on it alone ([expose Control](expose-control.md#the-internal-listeners-on-one-address)). If the servers reach Control through NAT, at an address that is not this machine's, give `--internal-address 0.0.0.0`: the listener is then on every address. On a machine with one IPv4 address the option may be left out; on one with more, setup refuses to go on without it. Setup does the following:

1. It creates the Master Key, the database password and the backup passphrase, and shows the Master Key and the passphrase **once**. Store both outside the server, for example in your password manager. After you press Enter, setup clears the screen and you paste both back from your copy; setup does not go on until they match. Without them no saved Sandbox and no backup can be read after a disaster ([disaster recovery](disaster-recovery.md)).
2. It sets up PostgreSQL with WAL archiving into the backup bucket (under `pgbackrest/`) and checks that archiving works.
3. It makes a certificate for the API and the certificate authority that signed it, `/etc/ortam/api-ca.crt`.
4. It creates the cluster's certificate authorities and the first operator API key, `/etc/ortam/operator.key`.
5. It starts `ortam-control`, takes the first full backup and schedules the next ones ([disaster recovery](disaster-recovery.md#backups)).
6. It downloads the base image and the kernel that Sandboxes boot (about 440 MB), checks each against the SHA-256 the release pins in `deploy/artifacts/`, refuses one that differs, and registers both. `--artifacts-url <URL>` downloads them from another place. `--build-images` builds them on this machine from source instead, and registers what it built without comparing it with the pins. On the first test server, in an install of the design before ADR 0025, the build took 35 minutes, nearly all of it spent downloading Ubuntu packages ([`install-layout1-99f1aff.json`](../evidence/install-layout1-99f1aff.json)).
7. It runs `ortam-doctor`.

Setup must run at a terminal, for item 1. You can run it again at any time: it does what is missing, refuses to change what it recorded, and restarts `ortam-control` and the backup timer. Setup on a server restarts `ortam-resume@<group>`, `ortam-node` and `ortam-ssh` the same way, as an upgrade does; the Sandboxes run on.

## 4. Add each server

Do this for each server that runs Sandboxes, and for the Control machine too in layouts 1 and 2. On the Control machine, create a join token with a node id of its own for the server (`node-1`, `node-2`, and so on) and the server's addresses:

```console
$ (umask 077; sudo -u ortam-control ortam-control node-token node-1 \
    --rpc-addr <server's IPv4 address>:9101 --ssh-addr <server address>:2222 > join.token)
```

Copy `join.token` to the server (it works once, for one hour). There, run:

```console
$ sudo deploy/setup.sh node --control <Control's IPv4 address> --token-file join.token
$ rm join.token
```

Give `--rpc-addr` and `--control` as IPv4 addresses, not names, and `--control` as the `--internal-address` of step 3 (with `0.0.0.0` there, the address the servers reach Control at). Setup puts the node's RPC listener on the `--rpc-addr` address when it is one of the server's ([expose Control](expose-control.md#the-internal-listeners-on-one-address)). Each server keeps its Sandboxes away from Control's internal port and from every server's RPC port at these addresses, and that is certain only for IPv4 addresses ([expose Control](expose-control.md#the-ports)). `--ssh-addr` is what users connect to, and may be a name.

Setup checks that the server is prepared, enrolls it, starts `ortam-resume@<group>` and `ortam-node`, waits for the node's first heartbeat, and starts `ortam-ssh`. At a terminal it then shows how far the node has wiped its volume group and waits until the wipe is done, which on a large drive can take long ([Capacity](capacity.md#wiping-before-reuse)); after that it runs `ortam-doctor`. Ctrl-C during the wait ends setup there: the node goes on wiping, and you run `sudo ortam-doctor` yourself. [Add a server](add-a-server.md) says what enrolling stores and how to change a node later.

## 5. Connect from your computer

Copy the `ortam` CLI from the release (`bin/ortam`, for Linux on x86-64), or build it for your computer with `cargo build --release -p ortam-cli` ([CLI](../cli.md)). Put it in a directory on your `PATH`. Then:

```console
$ scp <control>:/etc/ortam/api-ca.crt ortam-api-ca.crt
$ ssh <control> sudo cat /etc/ortam/operator.key | ortam login --url https://ortam.example.com:8443 --ca-cert ortam-api-ca.crt
$ ssh <control> sudo rm /etc/ortam/operator.key
$ ortam create dev
$ ortam exec dev -- uname -a
$ ortam ssh dev
```

`ortam login` keeps a copy of the key under `~/.config/ortam/`, and a later `ortam login` with another key deletes it. Setup makes the operator key only once, so also keep a copy of your own, for example in your password manager. Of `--ca-cert` it keeps only the path, and every later command reads the file there, so leave `ortam-api-ca.crt` where it is. The pipe works only if `sudo` on the Control machine asks for no password. If it does ask, run `ssh -t <control> sudo cat /etc/ortam/operator.key`, then run `ortam login` with the same options and paste the key at its prompt. The operator key can do everything. Give people organization keys instead (step 6).

## 6. Give people their keys

Each person gets an organization key of their own. Create one with your operator key; curl reads the header from a file (`-H @<file>`), so the key appears in no command line:

```console
$ (umask 077; printf 'Authorization: Bearer %s\n' "$(cat <your key file>)" > auth.header)
$ (umask 077; curl -sS --fail-with-body --cacert ortam-api-ca.crt -H @auth.header \
    -H 'Content-Type: application/json' -d '{"name": "alice"}' \
    https://ortam.example.com:8443/v1/api-keys > alice.json)
$ rm auth.header
```

`<your key file>` is the copy `ortam login` keeps, `~/.config/ortam/api-key-<key id>` (`ortam status` prints the key id). `alice.json` holds the key's `id`, `name`, `scope` (`org`) and, in `key`, the key itself, which is shown only this once. Give the key to the person over a channel only they read, with the address and `ortam-api-ca.crt`, and delete `alice.json`. They run `ortam login` as in step 5 and paste the key at its prompt. `ortam login` without `--key-file` reads the key from standard input. To revoke a key, `DELETE /v1/api-keys/<id>` with your key, or `sudo -u ortam-control ortam-control revoke-key <id>` on the Control machine ([contract](../contract.md#api-keys)).

## The three layouts

| Step | 1. One server | 2. Several servers | 3. Control on its own machine |
|---|---|---|---|
| 2. Prepare | the server | every server | every server but the Control machine |
| 3. Control | on the server | on one of the servers | on the Control machine |
| 4. Add a server | the server itself | every server | every server |

## Check an install

```console
$ sudo ortam-doctor
$ sudo ortam-doctor --json
```

`ortam-doctor` checks what the machine runs, one line per check, says how to fix what fails, and exits with status 1 when a check fails. [ortam-doctor](doctor.md) explains each check.

## After a reboot

Every service starts by itself. A reboot through systemd stops each Sandbox that was running before the server goes down: it is `Stopped` afterwards, with `stop_reason` `server_shutdown`, its disk saved and still on the server; a save that did not finish in time is done once the server is back. After a power cut or a crash a Sandbox that was running is `Lost` instead, with its disk on the server, and Control saves that disk in the background ([Reboot a server](reboot-a-server.md)). Either way it stays off until someone uses it. `ortam start`, `ortam exec`, `ortam ssh` or a plain `ssh` to it each start it from its own disk, with everything on it. On a lab server rebooted through systemd, five such Starts each answered in 1.5 to 1.7 seconds ([`exp51-clean-shutdown-7412011`](../evidence/exp51-clean-shutdown-7412011.json)). Nobody has to start it first. What ran in it before the reboot does not run again. For a minute or so after boot, `ortam-doctor` may say the clock is not synchronized yet.

## Unattended upgrades

Ubuntu's unattended upgrades stay on. When one upgrades PostgreSQL on the Control machine, it restarts the database. Control loses the connection that holds its [instance lock](../architecture.md#one-control-per-database), stops, and systemd starts it again 2 seconds later. Until it serves again, the API answers nothing and `ortam` commands fail. Sandboxes keep running ([contract](../contract.md#when-control-or-a-server-restarts)). To choose when this happens, hold the PostgreSQL packages (`sudo apt-mark hold postgresql-16`) and upgrade them yourself.

## What setup does not do

- **Upgrade.** Setup installs one release on the machine and records it in `/etc/ortam/installed`. On a machine already set up, it refuses to run from another release, and refuses a file that is not its release's. `sudo deploy/setup.sh upgrade` moves the machine to another release ([Upgrade](upgrade.md)).
- **Set up the firewall.** Ubuntu 24.04 comes with its firewall, `ufw`, switched off, and neither `host-prepare.sh` nor setup changes it. Ortam's own rules on a server filter only its Sandboxes' traffic. So after setup, the ports above are open to every address that reaches the machine. Limit 8081 and 9101 to the addresses in the table, yourself ([networking](networking.md#ports-to-open) has the rules for UFW; allow your own SSH before you turn it on).
- **Change a setting.** The settings are in `/etc/ortam/control.env`, `/etc/ortam/node.env` and `/etc/ortam/ssh.env`. Edit them and restart the service. The bucket settings are in two more places: the storage keys in `/etc/ortam/control/s3.credentials`, and the endpoint, region, backup bucket and keys in `/etc/pgbackrest.conf`, which the backups use. Setup keeps both files as they are, so change a bucket setting or key in every place it is.
