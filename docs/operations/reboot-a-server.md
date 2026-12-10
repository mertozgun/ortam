# Reboot a server

A reboot ends every VM on the server. The Sandboxes' disks stay on the server, so nothing that reached a disk is lost, but what a program had not written out yet is. Stop the Sandboxes first.

This was rehearsed on a lab server, on the storage design from before [ADR 0025](../decisions/0025-local-disks-and-captures.md), before `ortam-resume` existed ([`exp22-reboot`](../evidence/exp22-reboot-9394099.json), `spike/exp22_upgrade_and_reboot.py reboot-before`, a reboot, then `reboot-after`), through the API that the `ortam` commands below call. Control ran on the same server, so it was rebooted too. One Sandbox was stopped first and one was left running on purpose, to see what happens to it. The release qualification rebooted a server that runs only a node, on the current design at `2ce1a60`, with a Sandbox left running, twice ([`qual-f-final3`](../evidence/qual-f-final3-273ffaf-1.json), [`qual-f-final4`](../evidence/qual-f-final4-273ffaf-1.json)); [below](#a-sandbox-left-running) says what it showed.

## Before the reboot

1. Find the Sandboxes on the server: with an operator key, `ortam ls` has a `NODE` column, and `ortam cluster status` shows how many each server runs (`RUNNING`). `ortam ls` lists the operator key's organization only. For another organization, use a key of it: an organization key gets no `NODE` column, so match the `ssh_host` that `ortam --json ls` shows with the server's SSH address in `ortam nodes`.
2. Stop each of them: `ortam stop <sandbox>`. A Stop saves the disk to object storage and keeps it on the server.
3. Check that `ortam cluster status` shows `0` running for the server.

A Sandbox can also be stopped by its user, or left running; see [below](#a-sandbox-left-running).

## The reboot

Reboot as usual. Setup installs and enables the units ([`deploy/systemd`](../../deploy/systemd)), so the services start at boot, `ortam-resume@<group>` before `ortam-node`. In the rehearsal they were started by hand (the node and `ortam-ssh` in units with those files' settings, Control as a plain process) and were serving 1.3 s later. At start the node sets up the Sandbox network again and finds the Sandbox disks where they were.

Check that `ortam cluster status` shows the server `online`.

## After the reboot

A stopped Sandbox starts as usual, warm, from its disk on the server: in the rehearsal in 1.7 s, with no restore from object storage and its files as they were.

### A Sandbox left running

Its VM ended with the reboot. Once the server reports again, the Sandbox is `Lost` with `recovery_state: "local_disk_intact"`: its disk is on the server and holds everything that was written to it. Control saves that disk to object storage in the background, unless `--save-retry-base-secs` is `0`. Once the save is done, the Sandbox is `Stopped` with `stop_reason: "vm_lost"`. Until that save is done or the Sandbox starts, whichever comes first, cluster status lists it under `saves.attention` with `newest_data_only_on_server`: do not wipe that server. A plain Start, an Execute or an SSH login starts it from that disk in a new VM; no `"recover"` is needed and nothing that reached the disk is lost. In the rehearsal a file written and synced before the reboot was there, and the Start took 1.6 s without a restore. In the qualification the Sandbox was `Lost` with `local_disk_intact`, then `Stopped` with `vm_lost` once the save ended, its `save_status` `current`; it then started from its disk with its bytes. Its server's heartbeats were at most 66.6 and 68.9 s apart, and it was never shown `unreachable`.

Until Control has seen in the server's reports that the VM is gone, such a Start is refused with `409` (`sandbox still has an open activation`). In the rehearsal that took 3 seconds after the server was back; `RUNNING` in `ortam cluster status` drops to `0` when it is over.

If the server stays away longer than `--node-timeout-secs` (60 s by default; at that default Control checks every 10 s, so it notices within about 70 s of the last heartbeat), its Sandboxes become `Lost` meanwhile and cannot be started anywhere else unless you confirm that the server is off (`ortam fence-confirm`); see [the contract](../contract.md#a-lost-sandbox-is-rolled-back-only-when-asked). Once it is back they start on it as above.
