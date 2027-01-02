# Watch what a device sends

Optional, and off by default. `veilrelay inspect` sends the traffic of one client through [mitmproxy](https://www.mitmproxy.org) on the gateway and shows it to you on a web page, for example to see what a program reports although its telemetry is turned off.

> Use it only for your own devices. The log shows everything that the device sends, including passwords and sign-in tokens.

## What you can see

| Traffic | In the log |
| --- | --- |
| Programs that accept mitmproxy's certificate | Everything: addresses, headers and contents, up to 1 MB each |
| Programs that refuse it, or all of them before you install the certificate | The server's name, and how many bytes were sent and received |
| Other TCP connections | Address and contents |
| UDP, such as calls and games | Nothing |
| DNS, and devices in the same group | Nothing |

- The gateway sees a device, not its programs. Close other programs, or compare the log with and without the one that interests you.
- QUIC (HTTP/3) is blocked for a watched device. Programs then use HTTPS over TCP, which mitmproxy can read.
- Windows [pins the certificate](https://learn.microsoft.com/windows/privacy/configure-windows-diagnostic-data-in-your-organization) for its own diagnostic data, so that goes to `*.events.data.microsoft.com` unread. You see that it is sent, when, and how much. Microsoft's Diagnostic Data Viewer shows the contents on the device itself.
- The first connection to a server fails if the program refuses the certificate. The next ones pass through unread for 10 minutes, and then it is tried again.

## Set up once

mitmproxy needs Python 3.12 or later:

```
sudo useradd --system --no-create-home --shell /usr/sbin/nologin veilrelay-inspect
sudo python3 -m venv /opt/veilrelay-inspect
sudo /opt/veilrelay-inspect/bin/pip install mitmproxy==12.3.2
sudo install -D -m 0644 inspect/inspect.py /usr/lib/veilrelay/inspect.py
sudo install -m 0644 packaging/systemd/veilrelay-inspect.service /etc/systemd/system/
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

   This prints the address of the log. It contains the password, so keep it to yourself. `sudo veilrelay inspect status` prints it again.
3. Open `http://mitm.it` on the device, and install the certificate. On Windows, download `http://mitm.it/cert/cer` instead, open a Command Prompt as administrator in that folder, and run `certutil -addstore root mitmproxy-ca-cert.cer`. Firefox has its own list of certificates, and the page explains how to add it there.
4. Restart the programs that you want to watch, and open the log on the viewer.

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
sudo rm -r /opt/veilrelay-inspect /var/lib/veilrelay-inspect /usr/lib/veilrelay /etc/systemd/system/veilrelay-inspect.service
sudo userdel veilrelay-inspect
```

Then set `enabled = false`, run `sudo veilrelay reload`, and remove the two ufw rules.
