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

## Let devices reach each other

Clients cannot reach each other, unless they are in the same group. To put one person's devices in a group:

```
sudo veilrelay peer group laptop home
sudo veilrelay peer group phone home
```

`sudo veilrelay peer add NAME --public-key KEY --group home` does the same for a new client, and `sudo veilrelay peer group phone --none` takes a client out again. `sudo veilrelay group rename home family` and `sudo veilrelay group remove family` change all clients of a group at once. Running clients stay connected. The devices then reach each other at their tunnel addresses, such as `10.77.0.2`.

Two other firewalls can still block this:

- **On the gateway.** ufw and Docker drop forwarded packets by default. Relay marks the packets between clients of the same group, so ufw can let only those through. Add these lines to `/etc/ufw/before.rules`, directly below `# End required lines`:

  ```
  # Veil: only what Relay approved may pass between clients
  -A ufw-before-forward -i veilrelay0 -o veilrelay0 -m mark --mark 0x1000/0x1000 -j ACCEPT
  -A ufw-before-forward -i veilrelay0 -o veilrelay0 -j DROP
  ```

  For IPv6, add the same lines to `/etc/ufw/before6.rules`, with `ufw6-before-forward`. Then run `sudo ufw reload`.

  You do this once. Later changes to groups need nothing in ufw. If Relay's own rules are ever missing, nothing is marked, and ufw keeps all clients apart.
- **On the device.** Windows, for example, blocks incoming connections unless a rule allows the program.

## Reach devices by name

With [Umbra](https://github.com/tg11-org/Veil-Umbra/blob/main/docs/deployment.md#device-names) on the same server, devices of a group can find each other by name, such as `phone.veil`. Set up Umbra's side first, then add this to `relay.toml`, above the clients, and run `sudo veilrelay reload`:

```
[names]
file = "/run/veil-names/devices.json"
```

Then name the devices:

```
sudo veilrelay peer hostname phone phone
```

The first `phone` is the client, and the second is its name in DNS. `--none` removes the name. A name works after a few seconds, and only for devices in the same group. Two groups can use the same name.

## Let devices connect directly

Optional, and off by default. Devices of a group can then send to each other without the gateway, if they run a program for it, such as [Veil's for Windows](https://github.com/tg11-org/Veil/tree/main/direct). They learn each other's public address, so ask the people in the group first. In `relay.toml`:

```
[direct]
enabled = true
```

Then start the service. With ufw, also open its port inside the tunnel:

```
sudo veilrelay reload
sudo ufw allow in on veilrelay0 to any port 7765 proto tcp
sudo install -m 0644 packaging/systemd/veilrelay-direct.service /etc/systemd/system/
sudo systemctl enable --now veilrelay-direct
```

To turn it off, run `sudo systemctl disable --now veilrelay-direct`. All devices use the gateway again after about 10 seconds. Then set `enabled = false`, run `sudo veilrelay reload`, and remove the ufw rule.

## Watch what a device sends

Optional, and off by default. See [its own guide](inspect.md).

## What changes on the server

| Change | Undone by `down` |
| --- | --- |
| Network interface `veilrelay0` | Yes |
| nftables table `inet veilrelay` | Yes |
| nftables table `inet veilrelay_inspect`, while a device is watched | Yes |
| `/var/lib/veilrelay/places.json`, where clients were when the gateway stopped | No. The next `up` deletes it |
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
sudo rm -rf /var/lib/veilrelay
sudo rm -r /etc/veilrelay /usr/bin/veilrelay /etc/systemd/system/veilrelay.service
```

If you added the lines for groups to `/etc/ufw/before.rules`, remove them and run `sudo ufw reload`.
