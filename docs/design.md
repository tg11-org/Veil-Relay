# Design

Relay configures the WireGuard kernel module, IP forwarding and nftables. The kernel moves the packets, so after `up` no Relay process is left. The only exceptions are the optional services for [direct paths](#direct-paths) and for [watching a device](#watching-a-device).

## Access

WireGuard is the only way in. It ignores packets from unknown keys without replying. Each client may use only its own addresses, and Relay rejects configurations in which clients share keys or addresses.

Relay offers no open proxy. The optional HTTP CONNECT and SOCKS5 services of Phase 4 will listen only inside the tunnel, and will need authentication.

## What clients can reach

| Destination | Default |
| --- | --- |
| Internet, over IPv4 and IPv6 | Allowed, through the interface of the default route or `egress.interface` |
| DNS on the gateway | Allowed. `services` lists the open ports |
| Anything else on the gateway, also through its public address | Closed |
| Other clients in the same `group` | Allowed, in both directions and on all ports |
| All other clients | Closed, unless `peer_to_peer` is `true` |
| Private networks behind the gateway, containers, and cloud metadata services | Closed, unless `allow_private_destinations` is `true` |

A client is in one group or in none. WireGuard ties each address to a key, so a client cannot claim the address of a group member. A client that leaves its group, or is removed, loses its open connections to the group too.

A client can have a `hostname`. Relay writes the hostnames and addresses of each group to `names.file`, for the DNS service on the server, and does so only when they change. Clients without a group are left out. If the file cannot be written, that is a warning, because the gateway works without it.

Nothing on the internet can open a connection to a client. The gateway's tunnel address answers only inside the tunnel.

NAT is on by default for both address families. A gateway with a routed IPv6 prefix can turn it off.

The rules are in the nftables table `inet veilrelay`. They run before other firewalls, and set the packet mark `0x1000` on packets between clients that may reach each other, so that another firewall can require it. Relay never reads or changes other tables. A packet has to be accepted by every table, so other firewalls can still block it.

## Direct paths

Off by default. With `direct.enabled`, `veilrelay direct` runs as a service and tells devices of the same group where the others are, so that they can connect without the gateway. The [design and protocol](https://github.com/tg11-org/Veil/blob/main/docs/architecture/direct-paths.md) are in the Veil repository.

- It listens only on the tunnel addresses. WireGuard has already proven who asks.
- It mentions a device only while that device asks too. A device without the program is never mentioned, and nobody learns its address.
- It reads the groups again for each question, so a device that leaves its group is no longer mentioned.
- Devices of a group learn each other's public address, and behind the same router also the local one. Relay reveals this nowhere else.
- It answers at most 64 connections at a time, and 4 from one device.
- When it stops, devices go back to the gateway.

## Watching a device

Off by default. With `inspect.enabled`, the operator can send the traffic of single clients through mitmproxy and read it. The [guide](inspect.md) says how, and what it shows.

- Only `veilrelay inspect start NAME`, as root on the gateway, starts it. The website cannot. Other clients are never sent through mitmproxy.
- It is no hidden way to read encrypted traffic. That works only on a device on which somebody has installed mitmproxy's certificate. Without it, the log has the names of servers and the amount of data, which the operator can see anyway.
- The rules are in the nftables table `inet veilrelay_inspect`. The addresses of watched clients are in a set with a timeout, so the kernel ends the watching, even if every program of Relay has failed. Connections that are then still open are reset.
- If mitmproxy ends for any reason, its service removes the table, and the client goes past it again. The second service ends with it. After a restart of the gateway, nobody is watched, and neither service starts again by itself.
- mitmproxy runs as a user of its own, without rights, and the firewall keeps it from opening connections to the gateway, private networks and other clients. It checks the certificates of servers, and connections that it cannot check pass through, so that the program decides.
- The log is only in memory. The page needs a random password and is open only to the clients in `inspect.viewers`. Service messages do not say where clients connect.
- The page about the internet provider has a service of its own, `veilrelay-inspect-outside`, because mitmproxy is not allowed to see packets. Its only right is to read packets, and a filter in the kernel gives it only those of watched clients. It keeps names, addresses, times and sizes in memory, but no contents, and passes them to mitmproxy's page through a local socket.
- When a client is removed, its watching ends, so that the next client with the address is not watched.

## Changes

`up`, `reload`, `down` and every command that changes `relay.toml` hold a lock on its directory, so they run one after another. If the running gateway cannot apply a change, Relay puts the old file back, so a change that was reported as failed never takes effect later.

## Restarts

A client does not notice that the gateway restarted, and keeps using a session that the new gateway cannot read. WireGuard notices this after 15 seconds if the client sends something, and after up to 2 minutes if it only waits for others. Therefore `down` saves where the connected clients are, and `up` connects to them at once. After a crash or a power failure nothing was saved, and clients need the longer time. The same is true for a stop of more than 10 minutes.

After `veilrelay direct` restarts, it gives a device no answer while that device hears another one that has not asked yet. Devices keep their direct paths for 10 seconds without an answer, so a short restart does not interrupt them.

## Keys

The private key is in a file of its own, and Relay refuses one that other users can read. It is given to `wg` on standard input, never on a command line. Clients create their own keys. Relay needs only the public key, and cannot show a client's private key to anyone.

## What the operator can see

A Relay operator can see each client's address and destinations. Relay does not record them, except while [watching a device](#watching-a-device), and with one more exception: `down` writes the addresses of the connected clients to `/var/lib/veilrelay/places.json`, which only root can read, and the next `up` deletes it. `status` shows the name, the last handshake and byte counters of each client, and leaves out its network address.

## Known limits

- The gateway learns the internet interface when it starts or reloads. After a change of that interface, run `veilrelay reload`.
- There are no limits for the bandwidth or connections of a client.
- Restarting `nftables.service` clears every table on many systems. `status` then reports `damaged`, and `reload` repairs it. Until then, the isolation rules are missing. The ufw lines in the [deployment guide](deployment.md#let-devices-reach-each-other) keep clients apart in that case.

## Tests

`scripts/integration-test.sh` runs the real program in a container without any network. It builds three clients, an internet with a web server, the gateway, and a private network behind it from network namespaces. The tests cover:

- forwarding with and without NAT, for IPv4, IPv6, TCP, UDP and ICMP
- no reply to unknown clients, and no use of another client's address
- every closed destination in the table above
- groups: every pair of three clients, for IPv4, IPv6, TCP, UDP and ICMP, while clients join, change and leave groups
- a second firewall that keeps clients apart when the rules of Relay are missing
- adding and removing clients without losing a packet of another client
- a restart of the gateway, after which waiting clients can be reached at once
- watching: what the log shows, who can open it, that nobody else is affected, and that everything ends
- a failed start, and the exact restoration of routes, firewall and kernel settings

The Veil repository has another test, with systemd, reboots, ufw, Cloak and Umbra: `integration-tests/full-tunnel.sh`.
