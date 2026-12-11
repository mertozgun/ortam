# Reboot a server

Reboot or shut down a server the usual way, through systemd: `sudo systemctl reboot`, `sudo systemctl poweroff` or `sudo shutdown -r now`. Before its virtual machines end, the server's node has Control stop each Sandbox that runs there, as `ortam stop` would: the guest syncs, the disk is saved to object storage, and the Sandbox is `Stopped` with `stop_reason: "server_shutdown"`. Its disk stays on the server, and its next Start there boots from it.

On a lab server that runs Control and a node ([`exp51-clean-shutdown-7412011`](../evidence/exp51-clean-shutdown-7412011.json)), five Sandboxes ran: three writing 20 MiB/s, about 2.4 GiB each since their last save, one idle and one saved shortly before. `systemctl reboot` waited 92 s for the node, nearly all of it for the three writers' saves. When the server was back, every Sandbox was `Stopped` with `server_shutdown` and `save_status: "current"`, none had been `Lost`, each started warm from its own disk, and no file written before the reboot was lost. A save there uploaded about 70 MiB/s (a Stop with 2.4 GiB to save took 35 s), so the 120 seconds below save about 8 GiB of changes in all. The release qualification's reboot of a server that runs only a node ended the same way ([`qual-f-633b850-1`](../evidence/qual-f-633b850-1.json)).

## What the reboot waits for

The node gives the Sandboxes' saves 120 seconds in all, then Control 20 seconds to record them, and then ends; systemd ends the virtual machines after it. A server with nothing running reboots without waiting. While the node stops its Sandboxes:

- A Start sent to that server is refused there. One that names no server goes on to the other online servers with the room, as when a server cannot be reached ([contract](../contract.md#start)), and gets their answer. It is answered `503` with `Retry-After: 60` (an operator key sees `server_shutting_down`) when it named that server (`preferred_node_id`, an SSH login), when the Sandbox's newest disk is only there, or when no other server is online.
- Logins over SSH to that server end when `ortam-ssh` stops, at the start of the shutdown.
- A Sandbox whose save does not finish in time is `Stopped` with `save_status: "failed"`: its newest data is on the server's disk only. Control saves it once the server is back, as any failed save at Stop ([contract](../contract.md#a-failed-save-at-stop-is-retried)), unless `--save-retry-base-secs` is `0`. Until then cluster status lists it under `saves.attention`: do not wipe that server.

To have every save finish however long it takes, stop the Sandboxes before the reboot: `ortam stop <sandbox>` waits for its save. With an operator key, `ortam ls` has a `NODE` column, and `ortam cluster status` shows how many each server runs (`RUNNING`). `ortam ls` lists the operator key's organization only; for another organization, use a key of it and match the `ssh_host` that `ortam --json ls` shows with the server's SSH address in `ortam nodes`.

## When a Sandbox is not stopped

Each of these ends the virtual machines without a Stop:

- a power cut, a crash or a hardware reset;
- a reboot that does not go through systemd (`reboot -f`, SysRq);
- a shutdown while Control cannot be reached: the node syncs each guest and ends, and Control does not stop the Sandboxes.

What reached a disk stays on the server. Once the server reports again, such a Sandbox is `Lost` with `recovery_state: "local_disk_intact"`. Control saves its disk in the background, unless `--save-retry-base-secs` is `0`, and the Sandbox becomes `Stopped` with `stop_reason: "vm_lost"`. Until that save is done or the Sandbox starts, cluster status lists it under `saves.attention` with `newest_data_only_on_server`. The release qualification showed this path with a hard reset of a server that runs only a node ([`qual-f-reset-633b850-1`](../evidence/qual-f-reset-633b850-1.json)). A plain Start, an Execute or an SSH login starts it from that disk in a new VM; no `"recover"` is needed. Until Control has seen in the server's reports that the VM is gone, such a Start is refused with `409` (`sandbox still has an open activation`); try again a few seconds later.

A shutdown Stop that Control could not record before the node's time ran out (on a server that also runs Control, Control stops right after the node) leaves its Sandbox `Stopping`. Once the server reports again it goes the same way, `Lost` and then saved, but keeps `stop_reason: "server_shutdown"`.

If the server stays away longer than `--node-timeout-secs` (60 s by default; at that default Control checks every 10 s, so it notices within about 70 s of the last heartbeat), its running Sandboxes become `Lost` meanwhile and cannot be started anywhere else unless you confirm that the server is off (`ortam fence-confirm`); see [the contract](../contract.md#a-lost-sandbox-is-rolled-back-only-when-asked). Once it is back they start on it as above.

## After the reboot

Setup installs and enables the units ([`deploy/systemd`](../../deploy/systemd)), so the services start at boot, `ortam-resume@<group>` before `ortam-node`. At start the node sets up the Sandbox network again and finds the Sandbox disks where they were. Check that `ortam cluster status` shows the server `online`. A stopped Sandbox starts as usual, warm, from its disk on the server.
