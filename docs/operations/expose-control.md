# Expose Control on the network

Each service listens on loopback unless told otherwise. `deploy/setup.sh` tells them otherwise: Control serves the API on `0.0.0.0:8443` with TLS and its internal listener on `0.0.0.0:8081`, and every node listens on `0.0.0.0:9101` and `0.0.0.0:2222` ([install](install.md)). This page says what those settings are and how to change them.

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

A firewall cannot tell a server's own connections from those of the Sandboxes on it: both come from the server's address. So each node keeps its Sandboxes away from Control's internal port and from every server's RPC port, at the addresses Control and the servers are known by: the one in the nodes' `--control-url` and each server's enrolled `rpc_addr`, as the node resolves them ([networking](networking.md)). The listeners count connections by the address they come from, whatever address they were sent to. So on a server with more than one IPv4 address, give `--internal-listen` or `--listen` that one address rather than `0.0.0.0`, or a Sandbox reaches the port through another. The same holds for a name that the servers resolve differently from public resolvers. The drop is certain only for endpoints given as IPv4 addresses: a name is dropped at the addresses a node has resolved it to, and one whose lookup has never worked on a node is not dropped there. `setup.sh` takes either for `--control`, and `node-token --rpc-addr` takes what you give it, so give addresses. The API and SSH ports of other servers stay open to Sandboxes, as to any user, and their limits of connections per address are shared by all the Sandboxes of one server: Sandboxes on four other servers can hold all of one listener's connections.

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

Control then sees every request as coming from the proxy. Its per-address limits (one address's share of the connections, and the throttling of wrong API keys) do not apply to connections from loopback (any `127.x.x.x` address or `::1`). Set rate limits in the proxy. The proxy must pass the `Authorization` header through unchanged.

## Servers on other hosts

Setup does all three of these:

1. Control's internal listener is on an address the servers reach (`--internal-listen 0.0.0.0:8081`). It always uses mutual TLS with the cluster's own certificate authority; there is nothing to configure.
2. Each server is enrolled as in [Add a server](add-a-server.md), with a `--rpc-addr` and `--ssh-addr` that other machines reach. `node-token` refuses loopback addresses once Control's internal listener is on a network.
3. Each server runs `ortam-node --listen 0.0.0.0:9101` and `ortam-ssh --listen 0.0.0.0:2222` (`/etc/ortam/node.env`, `/etc/ortam/ssh.env`).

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
- These limits bound what one address can take. Use the firewall against a flood from many addresses.
- A connection that sends nothing for 30 seconds is closed, so a client's idle keep-alive connections are too. Clients reconnect by themselves.
- A request body must arrive within 30 seconds of its headers and be at most 2 MiB (`408`, `413`).
- 20 wrong API keys or join tokens from one address within a minute: every further request from that address with a wrong key or token gets `429` with `Retry-After` until the minute is over. A valid key or token is still accepted, so others behind the same address (one NAT, one IPv6 `/64`) keep working. A request without a key is not counted, but it gets the `429` too while the address is throttled. Control logs `auth_throttled` once, when the address becomes throttled.
- An SSH connection that has not logged in after 30 seconds is closed. The wait while the node answers for its key, and starts a `Stopped` Sandbox, does not count: it has 330 seconds of its own.
- When connections are refused, the service (Control, a node or `ortam-ssh`) logs `connections_refused` at most every ten seconds, with the latest reason (`listener_full` or `source_full`) and how many were refused since the last line.
