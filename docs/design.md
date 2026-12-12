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
| Other clients | Closed, unless `peer_to_peer` is `true` |
| Private networks behind the gateway, containers, and cloud metadata services | Closed, unless `allow_private_destinations` is `true` |

Nothing on the internet can open a connection to a client. The gateway's tunnel address answers only inside the tunnel.

NAT is on by default for both address families. A gateway with a routed IPv6 prefix can turn it off.

The rules are in the nftables table `inet veilrelay`. Relay never reads or changes other tables. A packet has to be accepted by every table, so other firewalls can still block it.

## Keys

The private key is in a file of its own, and Relay refuses one that other users can read. It is given to `wg` on standard input, never on a command line. Clients create their own keys. Relay needs only the public key, and cannot show a client's private key to anyone.

## What the operator can see

A Relay operator can see each client's address and destinations. Relay does not record them. `status` shows the name, the last handshake and byte counters of each client, and leaves out its network address.

## Known limits

- The gateway learns the internet interface when it starts or reloads. After a change of that interface, run `veilrelay reload`.
- There are no limits for the bandwidth or connections of a client.
- Restarting `nftables.service` clears every table on many systems. `status` then reports `damaged`, and `reload` repairs it. Until then, the isolation rules are missing.

## Tests

`scripts/integration-test.sh` runs the real program in a container without any network. It builds three clients, an internet with a web server, the gateway, and a private network behind it from network namespaces. The tests cover:

- forwarding with and without NAT, for IPv4, IPv6, TCP, UDP and ICMP
- no reply to unknown clients, and no use of another client's address
- every closed destination in the table above
- adding and removing clients without losing a packet of another client
- a failed start, and the exact restoration of routes, firewall and kernel settings

The Veil repository has another test, with systemd, reboots, ufw, Cloak and Umbra: `integration-tests/full-tunnel.sh`.
