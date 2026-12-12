# Deployment

These steps are for a server with Debian 12, Ubuntu 22.04 or later, and a public IP address. There are no packages yet.

> Relay sees which addresses its clients use and where they connect to. Run it on a machine that you trust. The hosting provider can see the traffic that leaves it.

## Install

```
sudo apt install wireguard-tools nftables iproute2
cargo build --release --locked
sudo install -m 0755 target/release/veilrelay /usr/bin/
sudo install -d -m 0700 /etc/veilrelay
sudo install -m 0600 config/relay.toml /etc/veilrelay/
sudo install -m 0644 packaging/systemd/veilrelay.service /etc/systemd/system/
```

Edit `/etc/veilrelay/relay.toml`: set `public_endpoint` to the server's address, and remove the two example clients. Then:

```
sudo veilrelay genkey
sudo veilrelay check
sudo systemctl enable --now veilrelay
```

## Open the firewall

Relay opens nothing in other firewalls, including the one of your hosting provider. Three things must be allowed. With ufw, where `eth0` leads to the internet:

```
sudo ufw allow 51820/udp
sudo ufw allow in on veilrelay0 to any port 53
sudo ufw route allow in on veilrelay0 out on eth0
```

Docker sets the default for forwarded packets to "drop", so a server with Docker needs the last rule, or one like it, even without ufw.

## Add DNS

Clients use the gateway for DNS. Install [Umbra](https://github.com/tg11-org/Veil-Umbra/blob/main/docs/deployment.md) on the same server, with these settings in `umbra.toml`:

```
[listen]
dns = ["127.0.0.1:53", "10.77.0.1:53", "[fd77::1]:53"]
allow_from = ["10.77.0.0/24", "fd77::/64"]
```

## Add a client

The client creates its own keys with `veil-cloak genkey`, and sends you only the public key:

```
sudo veilrelay peer add laptop --public-key KEY
```

This prints the client's `cloak.toml`, which contains no secret. A running gateway accepts the client immediately. `sudo veilrelay peer remove laptop` ends its access immediately.

## What changes on the server

| Change | Undone by `down` |
| --- | --- |
| Network interface `veilrelay0` | Yes |
| nftables table `inet veilrelay` | Yes |
| IPv4 and IPv6 forwarding turned on | Yes, if they were off before |
| `accept_ra` from 1 to 2 on the internet interface, so that the server keeps its own IPv6 route | Yes, if it was changed |

A gateway with only an IPv4 address in `interface.addresses` changes no IPv6 setting. Clients with Cloak then block IPv6, so it does not leak.

systemd-networkd accepts router advertisements by default only while forwarding is off. If it manages your server and gets the IPv6 route that way, set `IPv6AcceptRA=yes` in its `.network` file before you turn on IPv6 in Relay.

If another program, such as Docker, started to need forwarding after Relay did, restart that program after `down`.

## Remove

```
sudo systemctl disable --now veilrelay
sudo ufw delete allow 51820/udp
sudo ufw delete allow in on veilrelay0 to any port 53
sudo ufw route delete allow in on veilrelay0 out on eth0
sudo rm -r /etc/veilrelay /usr/bin/veilrelay /etc/systemd/system/veilrelay.service
```
