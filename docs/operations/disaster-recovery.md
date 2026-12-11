# Disaster recovery

Control keeps all its state in PostgreSQL ([ADR 0012](../decisions/0012-postgres-is-the-only-control-state.md)). Sandbox data is in the Sandboxes' bucket. The database backups and the WAL archive are in the backup bucket, under `pgbackrest/`. To recover from losing the Control machine, keep these outside it:

1. the Master Key;
2. the backup passphrase;
3. the endpoint and region, the names of the Sandboxes' bucket and the backup bucket, and Control's storage keys. New keys for the same bucket work too; then change the [bucket policy](install.md#the-bucket-policy) to name the new key;
4. your changes to `/etc/ortam/control.env`, if any: setup writes a new one;
5. the release Control runs, which a restore sets up again ([step 2](#2-set-up-the-new-machine)): its tarball (`ortam-<commit>-x86_64-linux.tar.gz`), or its commit, to build it again ([install](install.md#1-build-a-release-once)). After an [upgrade](upgrade.md), keep the new release.

Setup shows the first two once and asks you to paste them back ([install](install.md#3-set-up-control)). Without the backup passphrase no backup can be read. Without the Master Key the restored database's keys cannot be unwrapped: nothing saved can be read. Never make a new Master Key for an existing database.

What a restore loses and what it keeps is in the [contract](../contract.md#database-restore).

## Backups

`deploy/setup.sh control` sets them up ([install](install.md)), and does not finish until they work:

1. It writes `/etc/pgbackrest.conf` (owner `postgres`, mode `0640`) from [`deploy/pgbackrest/pgbackrest.conf.example`](../../deploy/pgbackrest/pgbackrest.conf.example). The repository is in the backup bucket under `pgbackrest/`, encrypted with the backup passphrase, and keeps seven full backups (`repo1-retention-full=7`).
2. It puts [`deploy/pgbackrest/postgresql.conf.snippet`](../../deploy/pgbackrest/postgresql.conf.snippet) in `/etc/postgresql/16/main/conf.d/ortam.conf` (WAL archiving with `archive_timeout = 10`) and restarts PostgreSQL. A file already there is kept as it is. It lets Control's database user end a WAL segment and see which segments wait to be archived (`GRANT EXECUTE ON FUNCTION pg_switch_wal(), pg_ls_waldir(), pg_ls_archive_statusdir() TO ortam`). Control uses them to get revocations and deletes into the archive before it answers them.
3. It creates the pgBackRest stanza `ortam` and runs `pgbackrest check`, which archives a WAL segment.
4. It installs [`deploy/pgbackrest/backup-and-report.sh`](../../deploy/pgbackrest/backup-and-report.sh) as `/usr/local/sbin/ortam-backup`, and the units [`ortam-backup@.service`](../../deploy/systemd/ortam-backup@.service) and `ortam-backup-full.timer` (a full backup every day at 02:30 UTC). It takes the first full backup through `ortam-backup@full.service` and enables the timer.

The backup script runs the backup and then tells Control two things: that a backup succeeded, and when the oldest backup the repository still keeps was started (`ortam-control report-backup-ok --oldest-backup-start <unix seconds>`, read from `pgbackrest info --output=json`). Control deletes an unreferenced storage object only if it found the object unreferenced before that time, so every backup you can still restore finds all its objects. With seven daily full backups kept, the oldest is up to 7 days old, and garbage collection keeps an unused object about that long; each daily backup that fails keeps the oldest a day longer ([capacity](capacity.md#how-many-servers-one-bucket-holds)). If the last report is older than two days, or there is none, that cleanup pauses and cluster status says why. To take a backup by hand, run `sudo systemctl start ortam-backup@full.service`.

`sudo ortam-doctor` on the Control machine checks that the repository is in a bucket of its own, the WAL archive, the newest backup, the last report and the age of the oldest backup ([ortam-doctor](doctor.md)). [Watch a cluster](monitoring.md) says what to alert on.

### A bucket of their own

The repository must not be in the Sandboxes' bucket. When that bucket is full, archiving and backups would stop with it, WAL would pile up on the Control machine until PostgreSQL runs out of disk, and garbage collection, which waits for backup reports, would pause and never free the bucket. Setup refuses the same bucket for both, and `ortam-doctor` fails while the repository is in the Sandboxes' bucket. To move the repository to a bucket of its own, as root on the Control machine:

1. Create the new bucket at the same endpoint, and wait until it answers every request (see `NoSuchBucket` in [install](install.md#what-you-need)).
2. Stop `ortam-control` (`sudo systemctl stop ortam-control`; Sandboxes run on) until step 4 is done. From step 3 on, the WAL goes to the new repository, which holds no backup to restore it onto until step 4: a revocation or a delete answered meanwhile would be archived where no restore reaches it.
3. In `/etc/pgbackrest.conf`, set `repo1-s3-bucket` to the new bucket, then create the stanza there: `sudo -u postgres pgbackrest --stanza=ortam stanza-create`.
4. Take a full backup with `sudo systemctl start ortam-backup@full.service`, then start `ortam-control`. From that backup's report on, Control counts its horizon from the new repository.
5. Delete the old repository, everything under `pgbackrest/` in the Sandboxes' bucket. Ortam does not read it any more.

## Restore onto a new Control machine

You need a machine that meets the requirements for Control ([host requirements](host-requirements.md#the-control-machine)), with ports 8443 and 8081 open as in [install](install.md#what-you-need), and what you kept outside it (above), the release the old Control ran among them. The restore drill measured a restore of a 1 GiB database at 28 to 36 s, and PostgreSQL writable 4 to 9 s after its start ([`exp16-restore-drill-4f3ae29`](../evidence/exp16-restore-drill-4f3ae29.json)).

### 1. Stop the old Control

Make sure the old Control machine is off and cannot come back: power it off or destroy it. Two Controls must never serve copies of one database.

### 2. Set up the new machine

Copy the release to the new machine and unpack it ([install](install.md#1-build-a-release-once)). The commands below run in its directory.

1. Install PostgreSQL and pgBackRest:
   ```console
   $ sudo apt-get update
   $ sudo apt-get install -y postgresql-16 pgbackrest
   ```
2. Create the user Control runs as and its directory of secrets, and put the Master Key there. Paste the Master Key from your copy, press Enter, then Ctrl-D:
   ```console
   $ sudo useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ortam-control
   $ sudo install -d -m 0755 /etc/ortam
   $ sudo install -d -m 0700 -o ortam-control -g ortam-control /etc/ortam/control
   $ sudo sh -c 'umask 0277; cat > /etc/ortam/control/master.key'
   $ sudo chown ortam-control:ortam-control /etc/ortam/control/master.key
   ```
   The file holds the 64 hex characters of the key, is `ortam-control`'s and has mode `0400`. It must be in place before setup runs: setup keeps a Master Key file it finds and makes a new key only where there is none.

   If the old Control used an API certificate of your own ([Expose Control](expose-control.md#the-api-tls-in-control)), put it back now as `/etc/ortam/api.crt` (mode `0644`, so that `ortam-control` can read it), and its key as `/etc/ortam/control/api.key` (`ortam-control`'s, mode `0400`). If your own authority issued it, also put that authority's certificate in `/etc/ortam/api-ca.crt`. The certificate must name the `--address` you give setup in step 4. Setup makes a new certificate only when `api.key` is missing, so it keeps yours.
3. Write the pgBackRest configuration:
   ```console
   $ sudo install -m 0640 -o postgres -g postgres deploy/pgbackrest/pgbackrest.conf.example /etc/pgbackrest.conf
   $ sudoedit /etc/pgbackrest.conf
   ```
   Replace every value in angle brackets: `<s3-endpoint-host>` with the endpoint without `https://`, `<region>` with its region, `<backup-bucket>` with the backup bucket's name, `<access-key>` and `<secret-key>` with Control's storage keys, `<long-random-passphrase>` with the backup passphrase from your copy, and `<pg-version>` with `16`. Setup keeps this file because it has the `[ortam]` stanza and a passphrase.
4. Turn on WAL archiving before the restored database first starts, so that it archives from its first moment:
   ```console
   $ sudo install -m 0644 -o postgres -g postgres deploy/pgbackrest/postgresql.conf.snippet /etc/postgresql/16/main/conf.d/ortam.conf
   ```

### 3. Restore the database

Empty PostgreSQL's data directory, restore into it, and start PostgreSQL:

```console
$ sudo systemctl stop postgresql@16-main
$ sudo find /var/lib/postgresql/16/main -mindepth 1 -delete
$ sudo -u postgres pgbackrest --stanza=ortam restore
$ sudo systemctl start postgresql@16-main
$ sudo -u postgres psql -Atc 'SELECT pg_is_in_recovery()'
```

`restore` replays the WAL archive to its end. Run the last command until it prints `f`: the database is then writable.

### 4. Run setup

Put Control's storage keys in a file of two lines, as in [install](install.md#3-set-up-control), and run setup with the same bucket settings as before. Setup takes the backup bucket from `/etc/pgbackrest.conf`; if you give `--backup-bucket`, it must name the same bucket. `--address` is the name or IPv4 address of the new machine; it is the old one if you moved that name or address to this machine.

```console
$ (umask 077; cat > s3.credentials)
access_key=<Control's access key>
secret_key=<Control's secret key>
$ sudo deploy/setup.sh control --address ortam.example.com --internal-address <the new machine's IPv4 address> \
    --s3-endpoint https://fsn1.your-objectstorage.com --s3-region fsn1 \
    --s3-bucket my-ortam --backup-bucket my-ortam-backups --s3-credentials-file s3.credentials
$ rm s3.credentials
```

Setup shows the Master Key and the backup passphrase and asks you to paste them back. It keeps the Master Key and the pgBackRest configuration, gives the database user a new password, checks that WAL archiving works, and makes a new API certificate for `--address` unless you put back your own in step 2. It does not bootstrap the database, which the restore brought back bootstrapped; never run `ortam-control bootstrap` on a restored database.

Before it installs the release's files, setup asks this release's `ortam-control` about the database (`ortam-control check --schema`). On a restored database the answer is that it is not marked restored yet. Setup then installs everything, but leaves `ortam-control` stopped and disabled, because Control refuses to serve a restored database until you mark it restored. It prints the commands of steps 5 and 7 and ends there: it takes no backup, registers no image and does not run `ortam-doctor` yet.

### 5. Mark the database restored

`ortam-control` is stopped, as setup left it. List the nodes the restored database knows:

```console
$ sudo -u ortam-control ortam-control mark-restored --confirm-old-control-stopped
```

Without `--nodes-verified` it prints the nodes in the restored database and changes nothing. Compare that list with your real servers, then run it again:

```console
$ sudo -u ortam-control ortam-control mark-restored --confirm-old-control-stopped --nodes-verified
```

Add `--missing-node <id>` for each real server that is not in the list, such as one added just before the disaster. Such a server must also enroll again, because the restored database does not know its key ([Add a server](add-a-server.md#after-a-database-restore)).

`mark-restored` makes every Sandbox that is not deleted `Lost`, to come back from its last restore point, and every node that is not fenced `unreachable` until it reports in. Every node holds the restore barrier until it reports in or is fence-confirmed ([step 10](#10-fence-the-servers-that-are-gone)), a fenced one too. It refuses to run while an `ortam-control` serves the database.

### 6. Review what changed shortly before the restore point

Read the `review` part of what `mark-restored` printed. It lists the API keys created or revoked, the organizations created and the nodes enrolled or revoked in the 24 hours before the restore point (`--review-window-hours <n>` for a longer look back). After a restore to the end of the WAL archive, a revocation that was answered with `"durable_off_server": true` is still in force. A restore to an earlier point ([below](#go-back-to-one-backup)) undoes every change after that point, such revocations too: revoke again every key and node that was revoked after it. A revocation that was answered with `false`, or made while archiving was off, may be undone: revoke again whatever should not work, with `sudo -u ortam-control ortam-control revoke-key <key id>` and `sudo -u ortam-control ortam-control node revoke <node id>`. A revocation made here answers `false` too, until the backup of step 7, which then holds it.

### 7. Take a new full backup and start Control

```console
$ sudo systemctl start ortam-backup@full.service
$ sudo deploy/setup.sh control
```

Take the backup first. Until a backup taken after `mark-restored` is reported, revocations and deletes are answered with `"durable_off_server": false`, and `ortam-doctor` fails its WAL archive check: the archive may lack WAL from before the restore, and only a backup taken since makes later changes restorable. The backup needs no running Control. Control takes no backup report before the database is marked restored: a backup that ran earlier, from a timer say, fails with `is not marked restored`.

The second run of setup needs no options, except one that setup does not record: if you installed with `--build-images` or `--artifacts-url <URL>`, give it again. Setup enables and starts `ortam-control` and enables the backup timer. It takes no other backup when one was reported after the restore. Then it registers the release's pinned base image and kernel, unless the restored database has them registered and not deleted: one that garbage collection removed is registered again, and is not made the default. Last, it records Control's setup as finished and runs `ortam-doctor`.

With `--build-images`, the second run builds both images again on a machine that has not built them, which takes as long as it did at install. Run it all the same: until setup has finished, `ortam-doctor` fails and an upgrade refuses the machine ([Upgrade](upgrade.md#when-ortam-doctor-finds-a-release-that-does-not-match)).

If you had changed `/etc/ortam/control.env` (item 4 at the top of this page), put those changes back now and run `sudo systemctl restart ortam-control`. Keep the `--internal-listen` setup wrote: an address of the old machine is not this one's, and Control would not start.

### 8. Point the servers at the new Control

A node trusts the cluster's certificate authority, which it stored when it enrolled. Control's certificate for the nodes is issued by that authority, and it names Control, not an address. The restored database holds the authority, so the nodes trust the new machine at any address.

- **The same address** in `--control-url` (you moved it to the new machine: the IPv4 address [install](install.md#4-add-each-server) gives, or the name, if the servers were given one): nothing to do on the servers. Each reconnects by itself.
- **A new address** (also when the servers were given the old IPv4 address and only the name moved): on each server, edit `/etc/ortam/node.env`. In `ORTAM_NODE_ARGS`, change `--control-url https://<old address>:8081` to `--control-url https://<new address>:8081`. Then run `sudo systemctl restart ortam-node`.

Control calls each node on its port 9101, which the firewall opens only to the Control machine's IP address ([networking](networking.md#ports-to-open)). If the new machine has another IP address than the old one, also when you moved the name to it, allow the new address on port 9101 on every server and remove the old one. Without that the nodes report in, but every Start and every promotion fails.

When a node reaches Control, it stops all its VMs, moves every local Sandbox disk into quarantine, and reports in. In the restore drill at `6b9d9e9` all nodes had reported 4.8 to 5.8 s after `mark-restored` ([`exp16-restore-drill-6b9d9e9-fresh-2`](../evidence/exp16-restore-drill-6b9d9e9-fresh-2.json)). Once your computer is connected (step 9), `ortam cluster status` shows each server's status.

If Control refuses a node's heartbeats with `node_epoch_ahead_of_control`, the node holds a higher cluster epoch than the restored database. The message names the `<n>` to run `mark-restored` with again. Stop `ortam-control`, run `sudo -u ortam-control ortam-control mark-restored --confirm-old-control-stopped --nodes-verified --min-epoch <n>`, take a new full backup as in step 7 (this run of `mark-restored` counts as a new restore), and start `ortam-control`.

### 9. Connect your computer to the new Control

Unless you put back your own certificate in step 2, the new machine has a new API certificate. API keys that are valid in the restored database stay valid, and so does the SSH host key line in your `known_hosts`. On each computer that uses the CLI:

```console
$ scp <new control>:/etc/ortam/api-ca.crt ortam-api-ca.crt
$ ortam login --url https://ortam.example.com:8443 --ca-cert ortam-api-ca.crt --key-file <your key file>
```

If you put back a certificate from a public authority in step 2, leave out the `scp` and `--ca-cert`, here and below. `ortam login` without `--key-file` reads the key from standard input. Setup does not make a new operator key for a restored database: use the one you kept from the install. If you lost it, make a new one on the Control machine:

```console
$ sudo -u ortam-control ortam-control create-key --operator --name recovery --key-file /etc/ortam/control/recovery.key
```

Then, on your computer, log in with it and delete the file:

```console
$ ssh <new control> sudo cat /etc/ortam/control/recovery.key | ortam login --url https://ortam.example.com:8443 --ca-cert ortam-api-ca.crt
$ ssh <new control> sudo rm /etc/ortam/control/recovery.key
```

### 10. Fence the servers that are gone

No Sandbox can start until every server in the restored database has reported in or has been fence-confirmed. That includes a server the restored database has as fenced, also one you fenced long before the backup and never brought back: it may have enrolled again after the backup and run Sandboxes, under a key the restored database does not know. A fenced server that is still off is fence-confirmed again; one that is on reports in. A server that was lost with the old Control (the Control machine's own node in layouts 1 and 2), or in the same disaster, never reports, and neither does a server you revoked or one that enrolled again after the backup. A server that enrolled again after the backup is not off: it still runs, and Control refuses its requests because the restored database does not know its key (cluster status lists it in `refused_nodes`, with `not_the_enrolled_key`). Enroll it again with a new join token rather than fence-confirming it, the way a server missing from the database comes back ([Add a server](add-a-server.md#after-a-database-restore)). It then reports its disks quarantined and clears the barrier. Make sure each other such server is off, then confirm it:

```console
$ ortam fence-confirm node-1
```

Its Sandboxes can then start on other servers from their last restore point. `fence-confirm` refuses a server that still reports (`node_online`): one that is online, one that sent a heartbeat within `--node-timeout-secs` (60 seconds by default), or one whose requests Control refused within that time. Add `--force` only when you know it runs nothing. Right after Control starts it has heard from no server yet, so for `--node-timeout-secs` it refuses every `fence-confirm` that way and says how long to wait: wait, or add `--force` for a server you made sure is off. Control knows only of the requests it refused since it started, not of one refused at the TLS handshake (an expired certificate) or of a heartbeat that failed otherwise.

### 11. Promote or discard the quarantined disks

Every local disk from before the restore is in quarantine on its server. A disk whose Sandbox saved or wrote after the restore point holds that newer data:

```console
$ ortam quarantine ls
$ ortam quarantine promote <id>      # this copy becomes the Sandbox's restore point
$ ortam quarantine discard <id>      # frees the disk's space
```

Promote the copies you want before you start their Sandboxes, and discard the rest. A disk whose Sandbox is not in the restored database (one created after the backup) cannot be promoted: the promote answers `404`. Promote a disk before its Sandbox saves again: once the Sandbox has saved or been promoted after the run the disk is from, the promote is refused (`newer_restore_point_exists`), because it would replace that newer restore point and garbage collection would delete it. So is the promote of a disk whose server no longer knows which run it is from, when the Sandbox has a restore point of its own (not only the one of the Snapshot it was created from). If the database's clock went backwards across the restore, an older restore point can also be taken for a newer one. `--force` promotes the disk anyway. A promotion keeps the disk on its server, listed as `promoted`, and its room stays taken: discard it too once it is promoted. A promoted Sandbox is `Stopped` and starts as usual. Every other Sandbox stays `Lost` after the restore, so its Start needs `ortam start --recover`, which starts it from its last restore point, or empty if it was never saved ([contract](../contract.md#a-lost-sandbox-is-rolled-back-only-when-asked)). Then start the Sandboxes as users need them. A server that lost its disks, or a new one, needs no image copied to it: it downloads each [base image](platform-artifacts.md) from the bucket before the first Sandbox starts there.

To run Sandboxes on the new Control machine too, prepare it and add it as a server under a node id of its own ([install](install.md#2-prepare-each-server-that-runs-sandboxes), steps 2 and 4).

## A restore in place

To restore the database on the Control machine it was taken on, stop `ortam-control` (and keep it from starting), then follow [step 3](#3-restore-the-database), [step 5](#5-mark-the-database-restored), [step 6](#6-review-what-changed-shortly-before-the-restore-point) and [step 7](#7-take-a-new-full-backup-and-start-control), running setup in step 7 from the release directory of the release you run. Then follow [step 10](#10-fence-the-servers-that-are-gone) and [step 11](#11-promote-or-discard-the-quarantined-disks): `mark-restored` makes every Sandbox `Lost` and the nodes quarantine their disks here too. The machine keeps its secrets, its configuration and its API certificate, so the servers and the clients need no change.

A restore that keeps the same PostgreSQL timeline, such as the rollback of a filesystem snapshot, is not detected: run `mark-restored` after every restore.

The restore drill `spike/exp16_restore_drill.py` restores in place on a real server: the restore, `mark-restored`, the nodes reporting in, a fence-confirm and a promotion. Its latest receipts are v0.1.2's, with the garbage collection loop off and on ([`exp16-restore-drill-633b850-bm-a`](../evidence/exp16-restore-drill-633b850-bm-a.json), [`exp16-restore-drill-633b850-gc5-bm-b-gc5`](../evidence/exp16-restore-drill-633b850-gc5-bm-b-gc5.json)). v0.1.2's release qualification ran this page on layout 2 at `633b850`, onto a machine reinstalled for it after an earlier item's install: the scripts ran steps 1 to 11 in the page's order, with no person at the terminal, steps 10 and 11 through the API the `ortam` commands call ([`qual-c`](../evidence/qual-c-633b850-1.json)). The [Qualification Ledger](../architecture.md#qualification-ledger) has the earlier runs.

### Go back to one backup

To go back to one backup rather than to the end of the WAL archive, read its label with `sudo -u postgres pgbackrest --stanza=ortam info`, and in step 3 restore with `sudo -u postgres pgbackrest --stanza=ortam --set=<label> --type=immediate --target-action=promote restore`. The restore drill restored a backup this way ([`exp16-restore-drill-4f3ae29`](../evidence/exp16-restore-drill-4f3ae29.json), disaster `d4`). Everything after that backup is gone, revocations of keys and nodes too: in step 6, revoke again what was revoked after it.
