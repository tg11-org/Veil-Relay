#!/usr/bin/python3 -I
"""What somebody on the way sees of a watched device, for "veilrelay inspect".

Reads the packets of the watched devices in the tunnel, as they left the device,
and decrypts nothing. From them it works out two views: what an internet
provider sees when the device does not use Veil, and when it does.

The kernel passes on only packets of the watched devices. The result is only in
memory, and goes to whoever connects to the socket, which only mitmproxy's page
can do. Uses only the standard library, and works with Python 3.8.
"""

import collections
import ctypes
import ipaddress
import json
import os
import re
import selectors
import socket
import struct
import sys
import time

WATCHED = "/run/veilrelay-watched.json"
ETH_P_ALL = 3
SO_ATTACH_FILTER = 26
SOL_PACKET, PACKET_STATISTICS = 263, 6
# How much of a packet is read. Names are at the start of a connection.
SNAP = 4096
LARGEST_HELLO = 16 * 1024
# Limits for a day of watching. Beyond them, the oldest entries are dropped.
MOST_PLACES, MOST_LOOKUPS, MOST_CONNECTIONS, MOST_ADDRESSES = 3000, 3000, 20000, 20000
# The time line has one bar for each of these.
SECONDS = 10
MOST_BARS = 24 * 3600 // SECONDS
PRIVATE = [ipaddress.ip_network(net) for net in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "::/96", "fc00::/7", "fe80::/10")]
# Announcements to everybody in a network. They lead nowhere in the tunnel.
EVERYBODY = [ipaddress.ip_network(net) for net in ("224.0.0.0/3", "ff00::/8")]


def is_in(address, networks):
    return any(address in net for net in networks if net.version == address.version)


def packet_filter(addresses):
    """A program for the kernel: only packets from or to these addresses."""
    take, drop = (0x06, 0, 0, SNAP), (0x06, 0, 0, 0)

    def load(offset):
        return (0x20, 0, 0, offset)

    four, six = [], []
    for source_offset, target_offset, block in ((12, 16, four), (8, 24, six)):
        for address in addresses:
            packed = address.packed
            if (len(packed) == 4) != (block is four):
                continue
            words = struct.unpack(f"!{len(packed) // 4}I", packed)
            for offset in (source_offset, target_offset):
                for index, word in enumerate(words):
                    # A word that differs skips the rest of this address.
                    block += [load(offset + 4 * index),
                              (0x15, 0, 2 * (len(words) - index) - 1, word)]
                block.append(take)
        block.append(drop)
    # The IP version decides which block runs.
    return [(0x30, 0, 0, 0), (0x54, 0, 0, 0xF0), (0x15, 0, 1, 0x40), (0x05, 0, 0, 3),
            (0x15, 0, 1, 0x60), (0x05, 0, 0, len(four) + 1), drop, *four, *six]


def attach(sock, program):
    code = b"".join(struct.pack("HBBI", *step) for step in program)
    buffer = ctypes.create_string_buffer(code)
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER,
                    struct.pack("HP", len(program), ctypes.addressof(buffer)))


# --- what packets give away ---------------------------------------------------


def dns_name(data, offset):
    labels, end, jumps = [], None, 0
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:
            end = end or offset + 2
            offset = struct.unpack_from("!H", data, offset)[0] & 0x3FFF
            jumps += 1
            if jumps > 20:
                raise ValueError("a loop")
        elif length:
            labels.append(data[offset + 1:offset + 1 + length].decode("ascii", "replace"))
            offset += 1 + length
        else:
            return ".".join(labels).lower(), end or offset + 1


def dns(data):
    """The name that a DNS message is about, and the addresses in its answer."""
    _, flags, questions, answers = struct.unpack_from("!4H", data)
    if questions != 1:
        raise ValueError("not an ordinary question")
    name, offset = dns_name(data, 12)
    offset += 4
    found = []
    for _ in range(answers):
        _, offset = dns_name(data, offset)
        kind, _, _, length = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        if (kind, length) in ((1, 4), (28, 16)):
            found.append(ipaddress.ip_address(data[offset:offset + length]))
        offset += length
    return name, bool(flags & 0x8000), found


def name_in(data):
    """The server's name at the start of a connection: (finished, name)."""
    if data[:1] == b"\x16":
        # The first message can be in several records, and in several packets.
        hello, offset = b"", 0
        while offset + 5 <= len(data) and data[offset] == 0x16:
            length = struct.unpack_from("!H", data, offset + 3)[0]
            hello += data[offset + 5:offset + 5 + length]
            offset += 5 + length
        if len(hello) < 4 or len(hello) < 4 + int.from_bytes(hello[1:4], "big"):
            return len(data) > LARGEST_HELLO, None
        try:
            offset = 4 + 2 + 32
            offset += 1 + hello[offset]
            offset += 2 + struct.unpack_from("!H", hello, offset)[0]
            offset += 1 + hello[offset]
            end = offset + 2 + struct.unpack_from("!H", hello, offset)[0]
            offset += 2
            while offset + 4 <= end:
                kind, length = struct.unpack_from("!HH", hello, offset)
                offset += 4
                if kind == 0 and length > 5:
                    return True, hello[offset + 5:offset + length].decode("ascii", "replace").lower()
                offset += length
        except (IndexError, struct.error):
            pass
        return True, None
    if re.match(rb"[A-Z]{3,10} ", data):
        host = re.search(rb"\r\nhost: *([^\r\n:]+)", data, re.IGNORECASE)
        if host:
            return True, host.group(1).decode("ascii", "replace").lower()
        return b"\r\n\r\n" in data or len(data) > LARGEST_HELLO, None
    return True, None


def outer_size(size):
    """An IP packet of this size inside WireGuard: padding to 16 bytes, its
    header and checksum, and the IPv4 and UDP headers. And how many packets."""
    parts = max(1, -(-size // 1420))
    return size + -size % 16 + 60 * parts, parts


def newest(entries, most):
    while len(entries) > most:
        entries.popitem(last=False)


class Device:
    def __init__(self):
        self.places = collections.OrderedDict()
        self.lookups = collections.OrderedDict()
        self.connections = collections.OrderedDict()
        self.names = collections.OrderedDict()
        self.bars = collections.OrderedDict()
        self.total = {"sent": 0, "received": 0, "packets": 0}

    def packet(self, data, mine, now):
        version = data[0] >> 4
        if version == 4:
            start, size, protocol = 4 * (data[0] & 15), struct.unpack_from("!H", data, 2)[0], data[9]
            source, target = data[12:16], data[16:20]
            later_part = struct.unpack_from("!H", data, 6)[0] & 0x1FFF
        else:
            start, size, protocol = 40, 40 + struct.unpack_from("!H", data, 4)[0], data[6]
            source, target = data[8:24], data[24:40]
            later_part = False
        outgoing = ipaddress.ip_address(source) in mine
        side = "sent" if outgoing else "received"
        remote = ipaddress.ip_address(target if outgoing else source)

        outer, parts = outer_size(size)
        bar = self.bars.setdefault(int(now) // SECONDS, {"sent": 0, "received": 0})
        bar[side] += outer
        self.total[side] += outer
        self.total["packets"] += parts
        newest(self.bars, MOST_BARS)

        body, port, own_port = data[start:], 0, 0
        if protocol in (6, 17) and not later_part:
            ports = struct.unpack_from("!HH", body)
            own_port, port = ports if outgoing else reversed(ports)
        if port == 53 and protocol in (6, 17):
            if protocol == 17:
                self.lookup(body[8:], now)
            return
        if is_in(remote, EVERYBODY):
            return
        kind = {6: "TCP", 17: "UDP", 1: "Ping", 58: "Ping"}.get(protocol, f"Protocol {protocol}")
        if protocol != 6:
            self.count(self.place(None, kind, remote, port, now), side, size, now)
            return

        key = (own_port, remote, port)
        flags = body[13]
        connection = self.connections.get(key)
        if connection is None or (outgoing and flags & 0x12 == 0x02 and connection["place"]):
            # One that was open before has already sent its server's name.
            connection = {"place": None, "start": b"", "sent": 0, "received": 0, "since": now,
                          "new": outgoing and flags & 0x12 == 0x02}
            self.connections[key] = connection
            self.connections.move_to_end(key)
            newest(self.connections, MOST_CONNECTIONS)
        if connection["place"] is None:
            connection[side] += size
            finished, name = not connection["new"], None
            payload = body[4 * (body[12] >> 4):]
            if outgoing and payload and not finished:
                connection["start"] += payload
                finished, name = name_in(connection["start"])
            if finished or flags & 0x05:
                self.settle(key, connection, name, now)
        else:
            self.count(connection["place"], side, size, now)

    def settle(self, key, connection, name, now):
        place = self.place(name, "TCP", key[1], key[2], connection["since"])
        place["connections"] += connection["new"]
        for side in ("sent", "received"):
            self.count(place, side, connection[side], now)
        connection["place"], connection["start"] = place, b""

    def place(self, name, kind, remote, port, now):
        said_by = "connection" if name else None
        if not name:
            name = self.names.get(remote)
            said_by = "lookup" if name else None
        key = (name, kind, remote, port)
        if key not in self.places:
            self.places[key] = {
                "name": name, "said_by": said_by, "kind": kind, "address": str(remote), "port": port,
                # Only reachable through Veil, so a provider never sees it.
                "inside": is_in(remote, PRIVATE),
                "connections": 0, "sent": 0, "received": 0, "first": now, "last": now}
            newest(self.places, MOST_PLACES)
        place = self.places[key]
        place["said_by"] = said_by or place["said_by"]
        return place

    @staticmethod
    def count(place, side, size, now):
        place[side] += size
        place["last"] = now

    def lookup(self, data, now):
        name, answered, addresses = dns(data)
        for address in addresses:
            self.names[address] = name
        newest(self.names, MOST_ADDRESSES)
        entry = self.lookups.setdefault(name, {"name": name, "count": 0, "first": now, "last": now})
        entry["count"] += not answered
        entry["last"] = now
        newest(self.lookups, MOST_LOOKUPS)

    def report(self, now):
        for key, connection in self.connections.items():
            if connection["place"] is None and now - connection["since"] > 2:
                self.settle(key, connection, None, now)
        return {"places": list(self.places.values()), "lookups": list(self.lookups.values()),
                "total": self.total, "seconds": SECONDS,
                "bars": [{"time": start * SECONDS, **bar} for start, bar in self.bars.items()]}


# --- the service --------------------------------------------------------------


class Outside:
    def __init__(self, path):
        self.devices = {}
        self.watched = {}
        self.read = None
        self.missed = 0
        # Protocol 0 receives nothing until there is a filter.
        self.packets = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
        attach(self.packets, packet_filter([]))
        with open(WATCHED) as file:
            self.packets.bind((json.load(file)["interface"], ETH_P_ALL))
        self.packets.setblocking(False)
        self.packets.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        if os.path.exists(path):
            os.unlink(path)
        self.page = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.page.bind(path)
        os.chmod(path, 0o660)
        self.page.listen(8)

    def update(self, now):
        """Follows the list of watched devices, and when their time is over."""
        try:
            with open(WATCHED) as file:
                devices = json.load(file)["devices"]
        except (OSError, ValueError, KeyError):
            devices = []  # Nobody, if that is not certain.
        watched = {ipaddress.ip_address(device["address"]): device["name"]
                   for device in devices if device["until"] > now}
        if watched != self.watched:
            attach(self.packets, packet_filter(watched))
            self.watched = watched
            for name in watched.values():
                self.devices.setdefault(name, Device())

    def receive(self):
        for _ in range(1000):
            try:
                data = self.packets.recv(SNAP)
            except BlockingIOError:
                return
            try:
                self.packet(data)
            except (IndexError, struct.error, ValueError):
                pass  # Not a complete packet. Devices can send anything.

    def packet(self, data):
        source, target = (data[12:16], data[16:20]) if data[0] >> 4 == 4 else (data[8:24], data[24:40])
        for address in (source, target):
            name = self.watched.get(ipaddress.ip_address(address))
            if name:
                mine = {own for own, owner in self.watched.items() if owner == name}
                self.devices[name].packet(data, mine, time.time())

    def answer(self):
        connection, _ = self.page.accept()
        now = time.time()
        statistics = self.packets.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
        self.missed += struct.unpack("II", statistics)[1]
        report = {"now": now, "missed": self.missed,
                  "devices": [{"name": name, "watched": name in self.watched.values(),
                               **device.report(now)} for name, device in self.devices.items()]}
        with connection:
            connection.settimeout(2)
            try:
                connection.sendall(json.dumps(report).encode())
            except OSError:
                pass  # The page was closed.

    def run(self):
        selector = selectors.DefaultSelector()
        selector.register(self.packets, selectors.EVENT_READ, self.receive)
        selector.register(self.page, selectors.EVENT_READ, self.answer)
        checked = 0.0
        while True:
            now = time.time()
            if not 0 <= now - checked < 0.5:
                self.update(now)
                checked = now
            for key, _ in selector.select(0.5):
                key.data()


if __name__ == "__main__":
    Outside(sys.argv[1]).run()
