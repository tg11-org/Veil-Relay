# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 0.2.0 (unreleased)

### Added

- `up`, `down` and `reload`: a WireGuard gateway with forwarding and NAT for IPv4 and IPv6.
- Closed by default: other clients, private networks, and every port on the gateway except DNS. The new settings `services` and `egress.allow_private_destinations` change that.
- `peer add` and `peer remove`, which also update a running gateway. `peer add` prints the client's configuration, and needs the new setting `interface.public_endpoint`.
- Groups: clients with the same `group` can reach each other, and all others stay isolated. `peer add --group` and `peer group` set it, `group rename` and `group remove` change a whole group, and `status` shows it. Approved packets carry a mark, so that ufw can be a second barrier.
- Host names: `peer hostname` names a client, and the new setting `names.file` passes the names to Umbra, so that clients in a group find each other.
- Direct paths, off by default: `veilrelay direct` and the service `veilrelay-direct` tell devices of the same group where the others are, if both ask. The new settings are under `direct`.
- Watching, off by default: `veilrelay inspect` sends the traffic of one chosen client through mitmproxy for a limited time, and shows it on a page that only chosen clients can open. A second page shows what an internet provider sees of the same traffic, with and without Veil. The new settings are under `inspect`.
- `genkey`, and a `status` that lists clients.
- systemd unit, deployment guide, and tests in network namespaces.

### Fixed

- After a restart of the gateway, clients are connected again within about a second. Before, it took 15 seconds, and up to 2 minutes for a client that only waits. This needs the new `veilrelay.service`.
- A restart of `veilrelay direct`, or a few lost questions, no longer interrupts direct paths that work.
- A single device can no longer keep the gateway busy by asking `veilrelay direct` without a pause.
- Two changes at the same time no longer undo each other. Commands that change the gateway wait for each other.
- A change that the running gateway cannot apply is removed from `relay.toml` again. Before, it stayed there, and the next change applied it.

## 0.1.0 (unreleased)

### Added

- Configuration schema, version 1, and its validation.
- `veilrelay check`, `doctor`, `status` and `version`. `up` and `down` report that they are unavailable.
- Design for the Phase 2 gateway.
