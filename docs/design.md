# Design

Relay configures the WireGuard kernel module, IP forwarding and nftables. The kernel moves the packets, so after `up` no Relay process is left.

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

## Changes

`up`, `reload`, `down` and every command that changes `relay.toml` hold a lock on its directory, so they run one after another. If the running gateway cannot apply a change, Relay puts the old file back, so a change that was reported as failed never takes effect later.

## Keys

The private key is in a file of its own, and Relay refuses one that other users can read. It is given to `wg` on standard input, never on a command line. Clients create their own keys. Relay needs only the public key, and cannot show a client's private key to anyone.

## What the operator can see

A Relay operator can see each client's address and destinations. Relay does not record them. `status` shows the name, the last handshake and byte counters of each client, and leaves out its network address.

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
- a failed start, and the exact restoration of routes, firewall and kernel settings

The Veil repository has another test, with systemd, reboots, ufw, Cloak and Umbra: `integration-tests/full-tunnel.sh`.
