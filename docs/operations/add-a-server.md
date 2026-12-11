# Add a server

A server becomes a node by enrolling once. Enrolling gives it a key and a certificate from the cluster's own certificate authority (CA), which Control keeps in its database. From then on Control and the node recognize each other by certificate, and every call between them is encrypted.

A node can be on the Control machine or on another server. For another server, Control's internal listener must be on an address that server can reach (`--internal-listen <address>:8081`, the `--internal-address` given to `deploy/setup.sh control`, or `0.0.0.0:8081` without it), and the firewall must let it through; see [Expose Control on the network](expose-control.md).

## Enroll

1. On the Control machine, create a join token for the new node, and state the node's two addresses. The node id is 1 to 63 of `a-z`, `0-9` and `-`, not starting or ending with `-`.
   ```
   (umask 077; sudo -u ortam-control ortam-control node-token node-3 \
     --rpc-addr <new server's IPv4 address>:9101 \
     --ssh-addr <new server>:2222 > join.token)
   ```
   `--rpc-addr` is where Control reaches the node's `--listen` address; give an IPv4 address, as for `--control` below ([install](install.md#4-add-each-server) says why). `--ssh-addr` is where users reach its `ortam-ssh`: users are told this address as `ssh_host`, and the node's SSH host certificate is issued for its host part, so use the name or address users will really dial. The server that joins with the token is enrolled at these addresses; it cannot choose others. When Control's internal listener is on a network, both must be addresses other machines can reach: the command refuses loopback ones and says so.
   The `umask` makes the file mode `0600` from the start. `ortam-control` reads its database settings from `/etc/ortam/control/`, which only the user `ortam-control` may read.
   The token works once, for one hour. It carries the fingerprint of the cluster CA. Creating a new token for the same node id cancels the earlier one.
2. Copy `join.token` to the new server, which `deploy/host-prepare.sh` prepared.
3. On the new server, from the release directory:
   ```
   sudo deploy/setup.sh node --control <Control's IPv4 address> --token-file join.token
   ```
   Setup copies the token into a file of root's with mode `0400` and runs `ortam-node join --control-url https://<Control's IPv4 address>:8081 --identity-dir /var/lib/ortam/identity`. The node creates its key, checks that the server it reached holds the CA the token names, and stores two files in the identity directory, both mode `0400`: `identity.pem` (key and certificate) and `ca.pem`. The key never leaves the server. Setup then creates the SSH host key `/var/lib/ortam-ssh/ssh_host_ed25519` and writes `/etc/ortam/node.env` (`--node-id`, `--listen <address>:9101`, `--control-url`, `--vg`). The address is the one of `--rpc-addr` when it is an IPv4 address of the server and the port is 9101, which setup asks Control for (`ortam-node enrollment`); otherwise `0.0.0.0`, and setup says why ([expose Control](expose-control.md#the-internal-listeners-on-one-address)). Setup also writes `/etc/ortam/ssh.env` (`--listen 0.0.0.0:2222`). It starts `ortam-resume@<group>` and `ortam-node`, waits until the node has written its SSH host certificate after its first heartbeat, starts `ortam-ssh`, shows how far the node has wiped its volume group, and runs `ortam-doctor`.
4. Delete `join.token`.

`ortam-node` runs as root and `ortam-ssh` as the user `ortam-ssh`; the unit files in `deploy/systemd/` start them that way. The SSH host key belongs to `ortam-ssh` (mode `0400`, in `/var/lib/ortam-ssh`). `ortam-ssh` needs no token and no certificate: it reaches Control only through the node ([architecture](../architecture.md)).

The node shows up in `GET /v1/nodes` as `unreachable` when it has joined and as `online` after its first heartbeat. It gets no Sandbox before that.

If the answer to the join is lost (a network error after Control accepted it), run setup again with the same token. The node kept its key, and Control answers the same token again for that key only.

To move a node to another address, create a new token with the new `--rpc-addr` and `--ssh-addr`, and [enroll the node again](#enroll-a-node-again) with it. That is the only way to change a node's addresses; until the join, the node keeps the old ones. Its SSH host certificate is issued for the new address on the next heartbeat; operators then fetch `GET /v1/cluster/ssh-host-ca` again for the updated `known_hosts` line.

## Enroll a node again

Setup enrolls a server only once. To change a node's addresses, or to bring back a node whose certificate expired or that was fenced or revoked, create a new token for the same node id on the Control machine, as in step 1, and copy it to the server. There, run:

```console
$ sudo install -m 0400 join.token /var/lib/ortam/join.token
$ sudo ortam-node join --control-url https://<Control's IPv4 address>:8081 \
    --token-file /var/lib/ortam/join.token --identity-dir /var/lib/ortam/identity
$ sudo rm /var/lib/ortam/join.token join.token
$ sudo systemctl restart ortam-node
```

`ortam-node join` reads a token only from a file of root's with mode `0400`. It makes a new key and replaces the node's certificate; the node uses them after the restart. When the node moves to another address and `--listen` in `ORTAM_NODE_ARGS` in `/etc/ortam/node.env` names the old one, first change it (keep the port): to the new address when that is an IPv4 address of the server, otherwise (NAT) to `0.0.0.0`. A node that still listens at the old address is not reached at the new one, and one whose address is not the server's does not start.

## Certificates renew by themselves

A certificate lasts 90 days. In its last 30 days Control sends the node a new one in a heartbeat answer; the node stores it and uses it from the next connection on. Nothing needs to be done. The log lines are `node_certificate_issued` on Control and `node_certificate_renewed` on the node.

## When a certificate expired

A node that was off or cut off from Control for the whole renewal window has an expired certificate. Its heartbeats fail and Control marks it `unreachable`. [Enroll it again](#enroll-a-node-again). The node gets a new key; its Sandboxes and local disks are untouched.

## Remove a node's access

```console
$ sudo -u ortam-control ortam-control node revoke node-3
```

Control refuses the node from its next request, stops calling it, and marks it unreachable at once. Its Sandboxes that are `Running`, `Starting` or `Stopping` become `Lost`, exactly as when a server stops answering; handle them the same way (stop the server's VMs, then `fence-confirm`). Control keeps refusing a `fence-confirm` of it while its requests still arrive, and for `--node-timeout-secs` (60 seconds by default) after the last one; add `--force` only if you know it runs nothing. A revoked node comes back only by enrolling again with a new token (see the next section). The same command cancels a join token that was created for a node which has not joined yet.

## Bring back a fenced or revoked server

A server you confirmed off with `fence-confirm`, or revoked, does not come back through its heartbeats: however often it reports, it remains `fenced` (or refused). A fenced server that is switched on again stops any VM it still runs and moves its local Sandbox disks into quarantine. It deletes none of them, so it does not matter whether you start the service before or after the new join. It comes back only when you enroll it again.

Create a new token for the same node id and run `ortam-node join` on the server, then restart `ortam-node`, as in [Enroll a node again](#enroll-a-node-again). The token the server first enrolled with does not work again: `fence-confirm` and `node revoke` cancel it.

Control then treats everything the server still holds as untrusted, because its Sandboxes were recovered elsewhere, or still will be. A Sandbox whose newest state existed only on that server goes back to its last restore point; the newer copy is one of the quarantined disks below, and you can promote it before starting the Sandbox if you want it. The node stops any VM it still runs and moves every local Sandbox disk into quarantine, the same way it does after a database restore. Until it reports that this is done, with no VM and no disk outside quarantine, it keeps its status (`fenced`, or `unreachable` after a revocation) and gets no Sandbox; `GET /v1/nodes` shows `rejoin_quarantine_pending: true` for it. After that report it is `online` again.

The Sandboxes of a fenced server can be started on other servers the whole time. Those of a revoked server that you never fenced cannot, until that report: nobody confirmed the server off, so its own report that it runs nothing is what frees them. A `Stopped` Sandbox whose last save succeeded (`save_status: "current"`) is the exception: its disk in object storage is its newest, so it starts on another server at once. If you fence a server while it is on its way back, it is fenced again and needs another join; while it still reports, that takes `fence-confirm --force`.

The quarantined disks are in `GET /v1/quarantined-disks`. For each, either discard it or promote it (which makes it the Sandbox's restore point, if that copy is the one you want). Once the Sandbox has saved on another server since (a Stop saves), or when the server no longer knows which run the disk is from and the Sandbox has a restore point of its own, the promote is refused unless you add `--force`, which replaces the Sandbox's restore point; garbage collection then deletes it ([disaster recovery](disaster-recovery.md#11-promote-or-discard-the-quarantined-disks)). A promotion keeps the disk on the server: discard it afterwards to free its room. The server's old certificate stays refused.

## Take over a volume group that holds disks

The node knows its volume group by a tag on the group (`ortam.binding=`) and the file `volumes.json` in its state directory `/var/lib/ortam/node`. When the two do not agree (the state directory was lost or replaced, or the group is another server's), `ortam-node` refuses to start and changes nothing; its log says "the group is not the one of this state directory", "the state directory is of another group", or "the group belongs to a node with another state directory" when the state directory records no group. To give the group to a new node anyway:

1. Stop what runs on the server: `sudo systemctl stop ortam-node`, then every VM, `sudo systemctl stop 'ortam-vm-*'`.
2. On your computer, fence the server: `ortam fence-confirm <node id>`. Its Sandboxes are recovered from their restore points. For `--node-timeout-secs` (60 seconds by default) after its last heartbeat, Control refuses that: wait, or add `--force`, since you stopped its VMs.
3. Give the node a new, empty state directory. The VMs' run directories may be on a filesystem of their own inside it; unmount it if it is mounted, then move the old directory aside if there is one:
   ```console
   $ if sudo mountpoint -q /var/lib/ortam/node/runs; then sudo umount /var/lib/ortam/node/runs; fi
   $ if sudo test -e /var/lib/ortam/node; then sudo mv /var/lib/ortam/node /var/lib/ortam/node.old; fi
   $ sudo install -d -m 0700 /var/lib/ortam/node
   ```
4. Mark the group to be taken. The group is `ortam_vg` unless `/etc/ortam/node.env` names another with `--vg`: read its binding with `sudo vgs -o vg_tags <group>`, then `sudo vgchange --deltag ortam.binding=<binding> --addtag ortam.take <group>`.
5. Enroll the server again: create a new token for the same node id, run `ortam-node join` on the server and restart `ortam-node`, as in [Enroll a node again](#enroll-a-node-again).

At its start the node takes the group: every disk on it goes to quarantine (promote or discard them as above), and the tag `ortam.take` is removed. It refuses while any volume of the group is open; stop what has it open first. Moving a physical volume to another drive by hand (`pvcreate --uuid`, `vgcfgrestore`) is not a way to do this: the node serves nothing from a physical volume on a drive it does not know.

## After a database restore

The CA is in the database, so it comes back with the restore and enrolled nodes keep working. Two cases need a new enrollment:

- A node that enrolled (or enrolled again) after the point the database was restored to. Control does not know its key and refuses it. Name it with `--missing-node` when you run `mark-restored`, then [enroll it again](#enroll-a-node-again).
- A node you revoked after that point is trusted again by the restored database. Revoke it again before you start Control.

## What is logged

Control: `node_join_token_created`, `node_joined`, `node_join_refused` (with the reason), `node_certificate_issued`, `node_revoked`, `internal_auth_failure` (with the reason and the node id), `auth_throttled` (an address sent too many refused join tokens or API keys; its wrong ones get `429` for the rest of the minute, valid ones still work). A join token or a private key is never logged.
