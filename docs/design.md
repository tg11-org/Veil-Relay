# Design for Phase 2

This describes planned behavior. Version 0.1.0 only validates configuration and checks the system.

## Approach

Relay configures the WireGuard kernel module, IP forwarding and nftables. The kernel moves the packets, so Relay needs little memory and no packet buffers of its own.

## Access

WireGuard is the only way in. It ignores packets from unknown keys without replying. Each peer may use only its own addresses, and `veilrelay check` already rejects configurations in which peers share keys or addresses.

Relay offers no open proxy. The optional HTTP CONNECT and SOCKS5 services of Phase 4 will listen only inside the tunnel, and will need authentication.

## Forwarding

- IPv4 and IPv6, for TCP, UDP and ICMP.
- NAT is on by default for both families. A gateway with a routed IPv6 prefix can turn it off.
- Peers cannot reach each other unless `peer_to_peer` is `true`.
- The nftables rules use a table of their own. Relay never changes rules that it did not create.

## DNS

Umbra runs on the same host or next to it, and listens on the gateway's tunnel address with the tunnel network in `allow_from`.

## What the operator can see

A Relay operator sees each client's address and destinations. Relay will not record them. Peer status shows only what WireGuard itself keeps: the last handshake, the endpoint and byte counters.

## Open questions

- How peers are provisioned, so that private keys are created on the client and never sent.
- How to apply peer changes without interrupting other peers.
- Limits per peer, beyond the total number of peers.

## Required tests

All run in network namespaces: IPv4 and IPv6 forwarding, NAT, rejection of unknown peers, spoofed source addresses, isolation between peers, and removal of every rule at shutdown.
