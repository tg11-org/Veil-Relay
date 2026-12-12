# Relay

Relay is the self-hosted gateway of [Veil](https://github.com/tg11-org/Veil). It will accept authenticated WireGuard clients and forward their traffic.

> **Status: 0.1.0. Relay does not forward traffic yet.** This version validates configuration and checks the system. It opens no ports and changes no network settings.

| Command | State |
| --- | --- |
| `veilrelay check` | Validates the configuration, and rejects peers that share keys or addresses |
| `veilrelay doctor` | Checks for WireGuard, nftables and iproute2, without changing anything |
| `veilrelay status`, `version` | Works |
| `veilrelay up`, `down` | Phase 2. They fail with exit status 69 |

Add `--json` for machine-readable output.

```
cargo run -- --config config/relay.toml check
```

## Documentation

- [Example configuration](config/relay.toml) and its [schema](config/relay.v1.schema.json)
- [Design for the gateway](docs/design.md)
- [Veil roadmap](https://github.com/tg11-org/Veil/blob/main/docs/roadmap.md)

## License

[Mozilla Public License 2.0](LICENSE)
