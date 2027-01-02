"""The part of "veilrelay inspect" that runs inside mitmproxy.

It applies the settings from Relay, and it handles programs that do not accept
mitmproxy's certificate: after a failed attempt, connections to that server pass
through unread for a while. The program then works, and the log still shows
where it connects and how much it sends.
"""

import asyncio
import collections
import json
import logging
import os
import pathlib
import re
import socket
import time

from mitmproxy import ctx, http, tcp, tls
from mitmproxy.proxy.layers.tls import parse_client_hello
from mitmproxy.tools.web.app import RequestHandler

# How long a server stays unread. Then it is tried again, for example because
# the certificate was installed in the meantime.
UNREAD_SECONDS = 600
# After somebody downloads the certificate, it is probably installed soon. Until
# this time is over, servers are tried again much sooner.
INSTALL_SECONDS = 600
SOON_SECONDS = 60
# What a program says when it does not accept a certificate. Some only close
# the connection, which also happens for other reasons, so that has to repeat.
REFUSALS = ("unknown ca", "bad certificate", "certificate unknown")
# Larger contents pass through, and only their size is in the log.
LARGEST_BODY = "1m"
LARGEST_STREAM = 1024 * 1024
# The log is in memory. Beyond this, the oldest entries are deleted.
LARGEST_LOG = 300 * 1024 * 1024
# What an entry needs in addition to its contents, roughly.
ENTRY = 10 * 1024
# The service that sees packets. This program has no right to.
OUTSIDE = "/run/veilrelay-inspect-outside/socket"


def tell_systemd(text):
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.connect("\0" + address[1:] if address.startswith("@") else address)
            notify.sendall(text.encode())


class OutsidePage(RequestHandler):
    """What an internet provider sees, next to the log and with its password."""

    FILES = {"outside": ("outside.html", "text/html"), "outside.css": ("outside.css", "text/css"),
             "outside.js": ("outside.js", "text/javascript")}

    def get(self, name):
        file, kind = self.FILES[name]
        self.set_header("Content-Type", f"{kind}; charset=UTF-8")
        self.set_header("Referrer-Policy", "no-referrer")  # The address has the password.
        self.write(pathlib.Path(__file__).with_name(file).read_bytes())


class OutsideData(RequestHandler):
    def initialize(self, relay):
        self.relay = relay

    async def get(self):
        self.set_header("Cache-Control", "no-store")
        try:
            reader, writer = await asyncio.open_unix_connection(OUTSIDE)
            try:
                report = json.loads(await asyncio.wait_for(reader.read(), 5))
            finally:
                writer.close()
        except (OSError, ValueError, asyncio.TimeoutError):
            self.set_status(503)
            self.write("veilrelay-inspect-outside does not run.")
            return
        self.write({**report, "relay": self.relay})


def server_name(data):
    """Which server an encrypted connection asks for. None without encryption."""
    if data.startswith(b"SSH-"):
        return "SSH"
    if data[:2] != b"\x16\x03":
        return None
    try:
        hello = parse_client_hello(data)
    except ValueError:
        hello = None
    return hello and hello.sni or "No server name"


class Inspect:
    def __init__(self):
        self.unread = {}
        self.installing = 0  # until when
        self.closed = collections.Counter()
        self.sizes = collections.OrderedDict()
        self.total = 0

    def load(self, loader):
        path = pathlib.Path(os.environ["CREDENTIALS_DIRECTORY"], "settings")
        settings = json.loads(path.read_text())
        # Not where the proxy listens: a script is too late for that, and the
        # proxy would listen on all addresses first.
        ctx.options.update(
            web_host=settings["address"],
            web_port=settings["page_port"],
            web_password=settings["password"],
            web_open_browser=False,
            show_ignored_hosts=True,
            stream_large_bodies=LARGEST_BODY,
            web_columns=["tls", "icon", "path", "method", "status", "size", "time", "comment"],
        )

        ctx.master.app.add_handlers(".*", [
            (r"/(outside(?:\.css|\.js)?)", OutsidePage),
            (r"/outside\.json", OutsideData, {"relay": settings["relay"]}),
        ])

    def running(self):
        tell_systemd("READY=1")

    # ----------------------------------------- programs that refuse to be read

    def leave_unread(self, data, why):
        name, address = data.context.client.sni, data.context.server.address
        # mitmproxy itself answers for this name, with its certificate. Browsers
        # try https first, and go on with http only if that fails.
        if not address or name == ctx.options.onboarding_host:
            return
        # Only this port. Without encryption, there is nothing to refuse.
        host = f"{name or address[0]}:{address[1]}"
        now = time.monotonic()
        seconds = SOON_SECONDS if now < self.installing else UNREAD_SECONDS
        self.unread = {host: end for host, end in self.unread.items() if end > now}
        if host not in self.unread:
            logging.warning("%s: %s. Its connections pass through unread for %d minutes.",
                            host, why, seconds // 60)
        self.unread[host] = now + seconds
        self.apply()

    def apply(self):
        hosts = [rf"^{re.escape(host)}$" for host in sorted(self.unread)]
        if list(ctx.options.ignore_hosts) != hosts:
            ctx.options.update(ignore_hosts=hosts)

    def client_connected(self, _client):
        now = time.monotonic()
        if any(end <= now for end in self.unread.values()):
            self.unread = {host: end for host, end in self.unread.items() if end > now}
            self.closed.clear()
            self.apply()

    def tls_failed_client(self, data: tls.TlsData):
        error = data.conn.error or ""
        host = data.context.client.sni or data.context.server.address
        self.closed[host] += 1
        if any(text in error for text in REFUSALS) or self.closed[host] > 1:
            self.leave_unread(data, "the program does not accept mitmproxy's certificate")

    def tls_failed_server(self, data: tls.TlsData):
        # The program decides itself whether it trusts the server. mitmproxy
        # must neither hide a wrong certificate nor break a private one.
        self.leave_unread(data, "mitmproxy does not trust the server's certificate")

    # ------------------------------------------------------ size of the log

    def keep(self, flow, size):
        self.total += size + ENTRY - self.sizes.pop(flow.id, (None, 0))[1]
        self.sizes[flow.id] = (flow, size + ENTRY)
        old = []
        while self.total > LARGEST_LOG and len(self.sizes) > 1:
            _, (oldest, size) = self.sizes.popitem(last=False)
            self.total -= size
            old.append(oldest)
        if old:
            ctx.master.commands.call("view.flows.remove", old)

    def response(self, flow: http.HTTPFlow):
        if (flow.request.pretty_host == ctx.options.onboarding_host
                and flow.request.path.startswith("/cert/") and flow.response.status_code == 200):
            now = time.monotonic()
            self.installing = now + INSTALL_SECONDS
            self.unread = {host: min(end, now + SOON_SECONDS) for host, end in self.unread.items()}
        self.keep(flow, sum(len(part.raw_content or b"") for part in (flow.request, flow.response)))

    def error(self, flow: http.HTTPFlow):
        self.keep(flow, len(flow.request.raw_content or b""))

    def websocket_message(self, flow: http.HTTPFlow):
        messages = flow.websocket.messages
        size = flow.metadata.get("veil_size", 0) + len(messages[-1].content)
        if size > LARGEST_STREAM:
            size = len(messages[-1].content)
            del messages[:-1]
            flow.comment = "Only the newest messages are kept."
        flow.metadata["veil_size"] = size
        self.keep(flow, size)

    def tcp_message(self, flow: tcp.TCPFlow):
        """Encrypted contents are useless, so only their size stays."""
        message = flow.messages[-1]
        if "veil" not in flow.metadata:
            flow.metadata["veil"] = {"sent": 0, "received": 0, "kept": 0,
                                     "server": None, "messages": 0}
        state = flow.metadata["veil"]
        state["messages"] += 1
        # With SSH, either side can be the first to speak.
        if state["server"] is None and state["messages"] <= 2:
            state["server"] = server_name(message.content)
        state["sent" if message.from_client else "received"] += len(message.content)
        state["kept"] += len(message.content)
        unread = state["server"] is not None
        if unread or state["kept"] > LARGEST_STREAM:
            del flow.messages[:-1]
            state["kept"] = len(message.content)
            what = f"{state['server']} (encrypted, unread)" if unread else "Only the newest part is kept"
            flow.comment = f"{what}: {state['sent']} bytes sent, {state['received']} bytes received"
        self.keep(flow, state["kept"])


addons = [Inspect()]
