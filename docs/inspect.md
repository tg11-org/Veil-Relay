# Watch what a device sends

Optional, and off by default. `veilrelay inspect` sends the traffic of one client through [mitmproxy](https://www.mitmproxy.org) on the gateway and shows it to you on a web page, for example to see what a program reports although its telemetry is turned off. A second page shows what an internet provider sees of the same traffic.

> Use it only for your own devices. The log shows everything that the device sends, including passwords and sign-in tokens.

## What you can see

| Traffic | In the log |
| --- | --- |
| Programs that accept mitmproxy's certificate | Everything: addresses, headers and contents, up to 1 MB each |
| Programs that refuse it, or all of them before you install the certificate | The server's name, and how many bytes were sent and received |
| SSH to other servers | The server's address, and how many bytes were sent and received. Search for `~comment SSH` |
| Other TCP connections | Address and contents |
| UDP, such as calls and games | Nothing here, but the [second page](#what-an-internet-provider-sees) shows it |
| DNS | Nothing here, but the second page shows the names |
| The gateway itself, such as SSH to it, and devices in the same group | Nothing here, but the second page lists them |

- The gateway sees a device, not its programs. Close other programs, or compare the log with and without the one that interests you.
- QUIC (HTTP/3) is blocked for a watched device. Programs then use HTTPS over TCP, which mitmproxy can read.
- Windows [pins the certificate](https://learn.microsoft.com/windows/privacy/configure-windows-diagnostic-data-in-your-organization) for its own diagnostic data, so that goes to `*.events.data.microsoft.com` unread. You see that it is sent, when, and how much. Microsoft's Diagnostic Data Viewer shows the contents on the device itself.
- The first connection to a server fails if the program refuses the certificate. The next ones pass through unread for 10 minutes, and then it is tried again. After you download the certificate, it is tried again every minute for 10 minutes.

## What an internet provider sees

`veilrelay inspect` prints the address of a second page, for the same device and with the same password. It compares two cases:

- **With Veil:** one encrypted connection to the gateway, when it is used, and how much is sent. The gateway works these numbers out from the device's packets, so they leave out what only WireGuard adds, such as reconnecting. The gateway's own provider sees the connections themselves, but coming from the gateway.
- **Without Veil:** the servers that the device contacts and the names that it looks up, when, and how much is sent. UDP is included.

Below that, **Only inside Veil** lists connections that no provider sees: to the gateway's address in the tunnel, other devices and private networks. They go past mitmproxy, so that watching a device cannot lock you out of the gateway.

A connection that does not go through the tunnel, for example SSH over Tailscale, is in neither list. The gateway never sees it, or sees only the other tunnel.

The page never shows contents, and needs no certificate on the device. A few things differ from a device that is really without Veil:

- QUIC is blocked while you watch, so programs use TCP instead. A provider can usually read the server's name in both.
- The page shows lookups that go through the tunnel unencrypted. If a browser encrypts its lookups, a provider cannot read them either.
- A server that hides its name (Encrypted Client Hello) shows only the name that it wants to be seen. A name with a `*` was not in the connection itself, but the device had just looked it up.

Only the watched device's packets are read, and only while you watch it. `inspect stop` deletes this page too.

## Set up once

mitmproxy needs Python 3.12 or later:

```
sudo useradd --system --no-create-home --shell /usr/sbin/nologin veilrelay-inspect
sudo python3 -m venv /opt/veilrelay-inspect
sudo /opt/veilrelay-inspect/bin/pip install mitmproxy==12.3.2
sudo install -D -m 0644 -t /usr/lib/veilrelay inspect/*
sudo install -m 0644 packaging/systemd/veilrelay-inspect*.service /etc/systemd/system/
sudo systemctl daemon-reload
```

With an older Python, put `mitmweb` from the [standalone release](https://www.mitmproxy.org/downloads/) into `/opt/veilrelay-inspect/bin/` instead.

In `relay.toml`, above the clients, with the name of the client on which you want to read the log:

```
[inspect]
enabled = true
viewers = ["my-pc"]
```

Then run `sudo veilrelay reload`. With ufw, also open the two ports inside the tunnel, the second only for the viewer's address:

```
sudo ufw allow in on veilrelay0 to any port 7766 proto tcp
sudo ufw allow in on veilrelay0 from 10.77.0.5 to any port 7767 proto tcp
```

Without `viewers`, only the gateway itself can open the page, for example through `ssh -L 7767:10.77.0.1:7767 SERVER`. The page is then at `127.0.0.1` instead of `10.77.0.1`.

## Watch a device

1. Connect the device to Veil, with all of its traffic in the tunnel.
2. Start, for an hour or the time that you choose:

   ```
   sudo veilrelay inspect start dev-box --minutes 60
   ```

   This prints the addresses of the log and of the page about the internet provider. They contain the password, so keep them to yourself. `sudo veilrelay inspect status` prints them again.
3. Install the certificate on the device. On Windows, open a Command Prompt as administrator there, and run these two lines:

   ```
   curl -f -o "%USERPROFILE%\Downloads\mitmproxy-ca-cert.cer" http://mitm.it/cert/cer
   certutil -addstore root "%USERPROFILE%\Downloads\mitmproxy-ca-cert.cer"
   ```

   On other systems, open `http://mitm.it` in a browser. Firefox has its own list of certificates, and the page explains how to add it there. If you get a "404", the device is not being watched.
4. Wait a minute, so that servers which your programs refused before are tried again. Then restart the programs that you want to watch, and open the log on the viewer.

In the search field, `~d microsoft` shows what was read from servers with that name, and `~comment microsoft` shows connections to them that could not be read. `~b TEXT` searches the contents. "File", "Save" downloads the log.

## Stop

```
sudo veilrelay inspect stop
```

This also deletes the log. `--keep-log` only stops watching. Watching always ends after the chosen time and when the gateway stops or restarts. The log is only in memory, and is deleted after a day at most. Above about 300 MB, the oldest entries are deleted.

Afterwards, remove the certificate from the device. On Windows: `certutil -delstore root mitmproxy`. As long as it is there, whoever has the key in `/var/lib/veilrelay-inspect` on the gateway can read the device's traffic.

## Remove

```
sudo veilrelay inspect stop
sudo rm -r /opt/veilrelay-inspect /var/lib/veilrelay-inspect /usr/lib/veilrelay /etc/systemd/system/veilrelay-inspect*.service
sudo userdel veilrelay-inspect
```

Then set `enabled = false`, run `sudo veilrelay reload`, and remove the two ufw rules.
