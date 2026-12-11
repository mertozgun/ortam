# Expose Control on the network

Each service listens on loopback unless told otherwise. `deploy/setup.sh` tells them otherwise: Control serves the API on `0.0.0.0:8443` with TLS and its internal listener on port 8081 of the address `--internal-address` names, and every node listens on port 9101 of the address it is enrolled at and on `0.0.0.0:2222` ([install](install.md), [below](#the-internal-listeners-on-one-address)). This page says what those settings are and how to change them.

## The ports

| Service | Option | Default | Who connects | Protection |
|---|---|---|---|---|
| `ortam-control` API (`/v1`) | `--listen` | `127.0.0.1:8080` | API users | TLS, API keys |
| `ortam-control` internal | `--internal-listen` | `127.0.0.1:8081` | nodes only | mutual TLS with the cluster's own certificates |
| `ortam-node` RPC | `--listen` | `127.0.0.1:9101` | Control only | mutual TLS; only Control's certificate is accepted |
| `ortam-ssh` | `--listen` | `127.0.0.1:2221` | SSH users | SSH with a host certificate; keys checked by Control |

`ortam-node` and `ortam-ssh` also talk to each other over two Unix sockets, each open to the other's user only, and each VM's agent is reached over a per-VM socket on its server that only the node can open. None of these is on the network.

Firewall:

- API port: open to your users.
- Internal port (8081): open only to your servers.
- Node RPC port (9101): open only to the Control host.
- SSH port: open to your users.
- PostgreSQL: not open to anyone but Control.

The firewall is also what limits how fast one machine can open new connections; Ortam limits how many are open at once.

A firewall cannot tell a server's own connections from those of the Sandboxes on it: both come from the server's address. So each node keeps its Sandboxes away from Control's internal port and from every server's RPC port, at the addresses Control and the servers are known by: the one in the nodes' `--control-url` and each server's enrolled `rpc_addr`, as the node resolves them ([networking](networking.md)). The listeners count connections by the address they come from, whatever address they were sent to. So on a server with more than one IPv4 address, `--internal-listen` and the node's `--listen` must name that one address rather than `0.0.0.0`, or a Sandbox reaches the port through another: for example, the servers talk over a private network, whose addresses no Sandbox reaches, and a Sandbox of another server reaches the port at the server's public address. Setup puts them on one address where it can ([below](#the-internal-listeners-on-one-address)). The same holds for a name that the servers resolve differently from public resolvers. The drop is certain only for endpoints given as IPv4 addresses: a name is dropped at the addresses a node has resolved it to, and one whose lookup has never worked on a node is not dropped there. `setup.sh` takes either for `--control`, and `node-token --rpc-addr` takes what you give it, so give addresses. The API and SSH ports of other servers stay open to Sandboxes, as to any user, and their limits of connections per address are shared by all the Sandboxes of one server. Connections that have not logged in give way to newcomers when a listener is full (below), so Sandboxes without credentials cannot keep anyone out; Sandboxes on four other servers that log in with keys on access lists, or send requests with a valid API key, can still hold all of one listener's connections.

## The internal listeners on one address

| Listener | Setup puts it on | When it cannot |
|---|---|---|
| Control's internal listener, 8081 | `setup.sh control --internal-address <address>`: an IPv4 address of the Control machine, the one every server gives as `--control`. Setup refuses one that is not this machine's. | Your servers reach Control through NAT, at an address that is not this machine's: give `--internal-address 0.0.0.0`, and it listens on every address. On a machine with one IPv4 address (loopback and Sandboxes' interfaces left out) the option may be left out: every address is that one. On a machine with more, setup refuses to go on without it. |
| A node's RPC listener, 9101 | The address the node is enrolled at (`node-token --rpc-addr`), which setup asks Control for with `ortam-node enrollment`, when it is an IPv4 address of the server and its port is the one the node listens on. | A name, an address that is not the server's (NAT), another port, or no answer from Control: `0.0.0.0:9101`, and setup says why. |

Setup writes this into `/etc/ortam/control.env` (`--internal-listen`) and `/etc/ortam/node.env` (`--listen`) at the first setup. `setup.sh upgrade` puts a node whose `--listen` is on `0.0.0.0` on the address it is enrolled at, as a first setup would, before it restarts the node; Control calls the node at that address, so nothing it does changes. It leaves a `--listen` on any other address as it is. When Control did not answer, run the upgrade again once it does.

The API (8443) and SSH (2222) stay on every address: users reach them, often at a name or through NAT, and Sandboxes reach them like any user. `ortam-doctor` also checks the API at `127.0.0.1`.

The address must be the server's when the service starts. One that comes up late (a second network that is configured after the network is said to be online) makes the start fail with `Cannot assign requested address`; systemd starts the service again every 2 seconds until it works. An address that leaves the server while the service runs leaves the listener unreachable there until the address comes back.

**An install whose Control listens on every address.** `setup.sh upgrade` does not move Control's internal listener: nothing on the Control machine says which address every server reaches it at, and a listener on another address would cut those servers off. On a machine with more than one IPv4 address, setup says so after every upgrade, and `ortam-doctor` warns, until it is moved; if the servers reach Control through NAT, add the line `ORTAM_INTERNAL_ADDRESS=0.0.0.0` to `/etc/ortam/control.env` instead, as setup records `--internal-address 0.0.0.0`. To move it:

1. On every server, read `--control-url` in `/etc/ortam/node.env` (the node on the Control machine too, in layouts 1 and 2). Each must name the same IPv4 address of the Control machine. Change any other to it, while Control still listens on every address, and run `sudo systemctl restart ortam-node`; check with `ortam cluster status` that the server is `online`.
2. On the Control machine, in `ORTAM_CONTROL_ARGS` in `/etc/ortam/control.env`, change `--internal-listen 0.0.0.0:8081` to `--internal-listen <that address>:8081`, and run `sudo systemctl restart ortam-control`.
3. Check with `ortam cluster status` that every server stays `online`.

## The API: TLS in Control

Setup makes a certificate for the `--address` it was given, signed by a certificate authority of its own whose key it does not keep: `/etc/ortam/api.crt`, its key `/etc/ortam/control/api.key`, and the authority `/etc/ortam/api-ca.crt`, which clients trust with `ortam login --ca-cert`. To use a certificate from your own authority or a public one instead, replace the first two files and restart `ortam-control`. For your own authority, also put its certificate in `/etc/ortam/api-ca.crt`: `ortam-doctor` checks the API against that file, or against the system's trusted authorities when the certificate does not match it. Clients that trust your authority need no `--ca-cert`. A client given `--ca-cert` trusts that authority alone: after you change the authority, users run `ortam login` again with the new one, or without `--ca-cert` for a public certificate.

Control takes the certificate for the name users will use, and its key, as options. Setup puts these options in `ORTAM_CONTROL_ARGS` in `/etc/ortam/control.env`:

```
ortam-control \
  --listen 0.0.0.0:8443 \
  --tls-cert /etc/ortam/api.crt \
  --tls-key /etc/ortam/control/api.key \
  ...
```

- `--tls-cert`: PEM, your certificate first, then its issuers' certificates.
- `--tls-key`: PEM, a regular file owned by the user Control runs as, mode `0400`. Another owner or a looser mode is refused.
- Control refuses to start on an address beyond loopback without both options.
- TLS 1.3 only. A client that can only do TLS 1.2 needs the reverse proxy below.
- The files are read once, at start. To replace the certificate, replace the files and restart Control. There is no built-in ACME client; a renewal tool can write the files and restart the service.

## The API: a reverse proxy instead

Keep Control on loopback (`--listen 127.0.0.1:8080`, no TLS options) and let a proxy on the same host terminate TLS and forward to it.

`ortam-doctor` assumes TLS in Control. It checks that `/etc/ortam/api.crt` and `/etc/ortam/control/api.key` are in place and the certificate is valid for 7 days more. It sends `GET /health` for `ORTAM_API_URL` (from `/etc/ortam/control.env`, which must keep its port) to `127.0.0.1` at that port. It trusts `/etc/ortam/api-ca.crt` alone while `/etc/ortam/api.crt` is signed by it, and the system's authorities otherwise. So behind a proxy, these checks pass only if the proxy answers on `127.0.0.1` at that port, and `/etc/ortam/api.crt` holds the proxy's certificate. Leave setup's key in `/etc/ortam/control/api.key`: `ortam-doctor` checks only its owner and mode, and Control does not need the proxy's key.

Control then sees every request as coming from the proxy. Its per-address limits (one address's share of the connections, and the throttling of wrong API keys) do not apply to connections from loopback (any `127.x.x.x` address or `::1`). Set rate limits in the proxy. The proxy must pass the `Authorization` header through unchanged, and give a request up to 4,260 seconds to be answered: a Start answers when the Sandbox runs, also after a long restore ([Start](../contract.md#start)), and so does an Execute that starts one; a Stop, a Snapshot and a promote answer when the disk is saved, also after a long save. A proxy that ends a request with no answer sooner (many do after a minute by default) cuts such a request off; `ortam` then asks again with the same `Idempotency-Key`.

## Servers on other hosts

Setup does all three of these:

1. Control's internal listener is on an address the servers reach (`--internal-listen <--internal-address>:8081`, or `0.0.0.0:8081` without that option). It always uses mutual TLS with the cluster's own certificate authority; there is nothing to configure.
2. Each server is enrolled as in [Add a server](add-a-server.md), with a `--rpc-addr` and `--ssh-addr` that other machines reach. `node-token` refuses loopback addresses once Control's internal listener is on a network.
3. Each server runs `ortam-node --listen <its enrolled address>:9101` (or `0.0.0.0:9101`, as above) and `ortam-ssh --listen 0.0.0.0:2222` (`/etc/ortam/node.env`, `/etc/ortam/ssh.env`).

## SSH host keys for users

Each server's SSH host certificate is issued for the host part of the `--ssh-addr` you gave its join token. Ask for the authority with an operator key. curl reads the header from a file (`-H @<file>`), so the key appears in no command line; `printf` is built into the shell:

```console
$ (umask 077; printf 'Authorization: Bearer %s\n' "$(cat <your key file>)" > auth.header)
$ curl --cacert ortam-api-ca.crt -H @auth.header https://ortam.example.com:8443/v1/cluster/ssh-host-ca
{"public_key": "ssh-ed25519 AAAA...", "ssh_hosts": ["[node-1.example.com]:2222", "[node-2.example.com]:2222"]}
$ rm auth.header
```

One line in `known_hosts` then verifies every server:

```
@cert-authority [node-1.example.com]:2222,[node-2.example.com]:2222 ssh-ed25519 AAAA...
```

Fetch it again after adding a server or moving one. The list holds the addresses you gave when creating each server's join token. An organization key gets `public_key` only. It writes the line with the `ssh_host` of its Sandbox, which is `<host>:<port>`, in the form `known_hosts` takes: `[<host>]:<port>`, or `<host>` alone for port 22.

## Secrets come from files

Control takes no secret on its command line or from its environment. Each of these is a regular file owned by the user Control runs as, mode `0400`:

| Option | Content |
|---|---|
| `--master-key-file` | the Master Key, 64 hex characters |
| `--database-url-file` | the PostgreSQL URL, with its password |
| `--s3-credentials-file` | two lines: `access_key=...` and `secret_key=...` |
| `--tls-key` | the API's private key, PEM |

The paths may also come from `ORTAM_MASTER_KEY_FILE`, `ORTAM_DATABASE_URL_FILE` and `ORTAM_S3_CREDENTIALS_FILE`. Without either, Control reads `/etc/ortam/control/master.key`, `database.url` and `s3.credentials`, where setup puts them. The database password is the one in the URL file: Control refuses to start when `PGPASSWORD` is set and does not read a `.pgpass` file. Nodes hold no storage credentials.

## Limits you may run into

- The API serves 256 connections at once, 64 of them from one address. Control's internal listener: 256, 32 from one address. A node's RPC listener: 512, 256 from one address. `ortam-ssh`: 256, 64 from one address. Connections from loopback (any `127.x.x.x` address or `::1`) are not counted per address, and an IPv6 `/64` counts as one address. A connection beyond a limit is closed at once, without an HTTP answer; the client retries. A connection is held for as long as its request runs, so 64 is also how many requests one address can have in flight on the API.
- A connection waits until it shows a credential: on `ortam-ssh`, a login signed with a key on the Sandbox's access list (also while its Sandbox starts; a refused login waits again); on Control's internal listener and a node's RPC listener, a client certificate of the cluster; on the API, a request with a valid key to a route that needs one (until a request on it comes without one, with a key that is not valid, to `/health`, to a path or method with no route, or while the key cannot be checked). When a listener is full, a new connection takes the place of a waiting connection of the address with the most waiting connections, if that address has at least two more waiting than the new connection's address (and the new one's address is below its own limit): the one that has waited longest, among those not busy with a request or a key check if there are any. So keeping others out without credentials takes as many addresses as the listener has connections. A connection that has shown a credential is not closed for a newcomer. A connection whose place was taken is closed: one that has not started a request is closed at once, one serving a request answers it first (at most a quarter of the listener's limit of them at a time; beyond that they are closed at once), one that has neither served a request nor written to its client for a second is closed then, and an SSH client that had not logged in is disconnected. An SSH connection whose session has ended keeps its slot while its socket drains, as a waiting connection: a newcomer may take its place, and the socket is then reset. Its slot counts no more from the moment it was taken, so while such connections close the open sockets can briefly exceed these limits. Loopback counts as one address here.
- These limits bound what one address can take. Use the firewall against a flood from many addresses. Connections that have logged in, from 4 addresses, can still fill the API or `ortam-ssh`: `ortam-ssh` logs every login with its key's fingerprint (`event="ssh_login"`), and taking the key off the Sandbox's access list ends its sessions.
- A connection that sends nothing for 30 seconds is closed, so a client's idle keep-alive connections are too. Clients reconnect by themselves.
- A request body must arrive within 30 seconds of its headers and be at most 2 MiB (`408`, `413`).
- 20 wrong API keys or join tokens from one address within a minute: every further request from that address with a wrong key or token gets `429` with `Retry-After` until the minute is over. A valid key or token is still accepted, so others behind the same address (one NAT, one IPv6 `/64`) keep working. A request without a key is not counted, but it gets the `429` too while the address is throttled. Control logs `auth_throttled` once, when the address becomes throttled.
- An SSH connection that has not logged in after 30 seconds is closed. The wait while the node answers for its key, and starts a `Stopped` Sandbox, does not count: it has 4,230 seconds of its own.
- When connections are refused, the service (Control, a node or `ortam-ssh`) logs `connections_refused` at most every ten seconds, with the latest reason (`listener_full` or `source_full`) and how many were refused since the last line.
