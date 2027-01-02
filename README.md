# Relay

Relay is the self-hosted gateway of [Veil](https://github.com/tg11-org/Veil). It accepts authenticated WireGuard clients and forwards their traffic to the internet.

> **Status: 0.2.0, early development.** It works on Linux and has automated network tests, but nobody has reviewed the code independently yet.

| Command | What it does |
| --- | --- |
| `veilrelay check` | Validates the configuration, and rejects clients that share keys or addresses |
| `veilrelay doctor` | Checks for WireGuard, nftables and iproute2, without changing anything |
| `veilrelay genkey` | Creates the private key, and prints the public key |
| `veilrelay up`, `down` | Starts the gateway, or stops it and undoes its changes |
| `veilrelay reload` | Applies a changed configuration. Unchanged clients stay connected |
| `veilrelay status` | Shows the gateway and its clients |
| `veilrelay peer add`, `peer remove` | Adds or removes a client |
| `veilrelay peer group` | Puts clients in a group, so that they can reach each other |
| `veilrelay group rename`, `group remove` | Changes a whole group at once |
| `veilrelay direct` | Helps devices of a group to connect without the gateway. Off by default |
| `veilrelay inspect` | Shows you what one of your own devices sends. Off by default |

Add `--json` for machine-readable output. All commands except `check`, `doctor` and `genkey` need root.

Clients can use [Cloak](https://github.com/tg11-org/Veil-Cloak) or any other WireGuard program.

## Documentation

- [Deployment](docs/deployment.md): installation, firewalls, adding clients, and removal
- [Watch what a device sends](docs/inspect.md), with mitmproxy
- [Example configuration](config/relay.toml) and its [schema](config/relay.v1.schema.json)
- [Design, tests and known limits](docs/design.md)

## License

[Mozilla Public License 2.0](LICENSE)
