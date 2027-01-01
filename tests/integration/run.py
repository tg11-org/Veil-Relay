#!/usr/bin/env python3
"""Tests for veilrelay, in network namespaces.

Run this only inside the test container, through scripts/integration-test.sh.
The container has no network. This script builds one:

  laptop --+
  phone  --+-- isp ---- gateway ---- lan
  stranger +  (internet)  (Relay)   (private network)

The clients use plain WireGuard, so the tests do not depend on Cloak. The ISP
namespace is also the internet, with a web server.
"""

import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

WORK = pathlib.Path("/work")
CONFIG = WORK / "relay.toml"
WEB4, WEB6 = "198.18.0.80", "2001:db8:80::80"
PUBLIC4, PUBLIC6 = "192.0.2.2", "2001:db8:2::2"
LAN4, LAN6 = "10.9.0.2", "fd09::2"
CLIENTS = {"laptop": 2, "phone": 3, "stranger": 4}

CONFIG_TEXT = f"""
schema_version = 1
[interface]
addresses = ["10.77.0.1/24", "fd77::1/64"]
public_endpoint = "{PUBLIC4}:51820"
private_key_file = "/work/gateway.key"
[egress]
nat_ipv6 = true
peer_to_peer = false
allow_private_destinations = false
"""


def sh(*args, check=True, timeout=30, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if check and result.returncode != 0:
        raise RuntimeError(f"{args} failed:\n{result.stdout}{result.stderr}")
    return result


def ns(name):
    return ("nsenter", f"--net=/run/netns/{name}")


def wait_for(condition, what, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {what}")


def helper_web(*ports):
    """On every address: tells TCP and UDP clients where they come from.

    UDP answers have to come from the address that was asked, so the web
    server's own addresses get a socket each.
    """
    def tcp(port):
        server = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
        while True:
            connection, client = server.accept()
            connection.sendall(client[0].removeprefix("::ffff:").encode())
            connection.close()

    def udp(port, address):
        server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        server.bind((address, port))
        while True:
            _, client = server.recvfrom(99)
            server.sendto(client[0].removeprefix("::ffff:").encode(), client)
    for port in ports:
        threading.Thread(target=tcp, args=(int(port),)).start()
        own = sh("ip", "address", "show", "dev", "lo").stdout
        for address in (f"::ffff:{WEB4}", WEB6) if WEB4 in own else ("::",):
            threading.Thread(target=udp, args=(int(port), address)).start()


def start_web(namespace, *ports):
    return subprocess.Popen([*ns(namespace), sys.executable, __file__, "--helper", "web",
                             *map(str, ports)])


# --- test network -----------------------------------------------------------


def configure(namespace, interface, *addresses):
    for address in addresses:
        sh("ip", "-n", namespace, "address", "add", address, "dev", interface,
           *(("nodad",) if ":" in address else ()))
    sh("ip", "-n", namespace, "link", "set", interface, "up")


def cable(left, left_if, left_addresses, right, right_if, right_addresses):
    sh("ip", "link", "add", left_if, "netns", left, "type", "veth",
       "peer", "name", right_if, "netns", right)
    configure(left, left_if, *left_addresses)
    configure(right, right_if, *right_addresses)


def sysctl(namespace, key, value=None):
    if value is None:
        return sh(*ns(namespace), "sysctl", "-n", key).stdout.strip()
    return sh(*ns(namespace), "sysctl", "-qw", f"{key}={value}")


def keys(name):
    private = sh("wg", "genkey").stdout
    path = WORK / f"{name}.key"
    path.write_text(private)
    path.chmod(0o600)
    return sh("wg", "pubkey", input=private).stdout.strip()


def setup():
    for name in (*CLIENTS, "isp", "gateway", "lan"):
        sh("ip", "netns", "add", name)
        sh("ip", "-n", name, "link", "set", "lo", "up")
        for scope in ("all", "default"):
            sysctl(name, f"net.ipv6.conf.{scope}.disable_ipv6", 0)
    sysctl("gateway", "net.ipv4.ip_forward", 0)
    cable("gateway", "eth0", [f"{PUBLIC4}/24", f"{PUBLIC6}/64"],
          "isp", "gw", ["192.0.2.1/24", "2001:db8:2::1/64"])
    cable("gateway", "lan0", ["10.9.0.1/24", "fd09::1/64"],
          "lan", "eth0", [f"{LAN4}/24", f"{LAN6}/64", "169.254.169.254/32"])
    configure("isp", "lo", f"{WEB4}/32", f"{WEB6}/128")
    sh("ip", "-n", "gateway", "route", "add", "default", "via", "192.0.2.1")
    sh("ip", "-n", "gateway", "-6", "route", "add", "default", "via", "2001:db8:2::1")
    sh("ip", "-n", "gateway", "route", "add", "169.254.169.254", "via", LAN4)
    sh("ip", "-n", "lan", "route", "add", "default", "via", "10.9.0.1")
    sh("ip", "-n", "lan", "-6", "route", "add", "default", "via", "fd09::1")
    sysctl("isp", "net.ipv4.ip_forward", 1)
    sysctl("isp", "net.ipv6.conf.all.forwarding", 1)

    WORK.mkdir(exist_ok=True)
    public = {name: keys(name) for name in ("gateway", *CLIENTS)}
    for name, number in CLIENTS.items():
        cable(name, "eth0", [f"172.31.{number}.2/24"], "isp", name, [f"172.31.{number}.1/24"])
        sh("ip", "-n", name, "route", "add", PUBLIC4, "via", f"172.31.{number}.1")
        sh("ip", "-n", name, "link", "add", "wg0", "type", "wireguard")
        sh(*ns(name), "wg", "set", "wg0", "private-key", str(WORK / f"{name}.key"),
           "peer", public["gateway"], "endpoint", f"{PUBLIC4}:51820",
           "allowed-ips", "0.0.0.0/0,::/0")
        configure(name, "wg0", f"10.77.0.{number}/32", f"fd77::{number}/128")
        sh("ip", "-n", name, "link", "set", "wg0", "mtu", "1420")
        sh("ip", "-n", name, "route", "add", "default", "dev", "wg0")
        sh("ip", "-n", name, "-6", "route", "add", "default", "dev", "wg0")
    wait_for(lambda: not any(sh("ip", "-n", name, "address", "show", "tentative").stdout
                             for name in ("gateway", "isp", "lan")), "IPv6 addresses")
    start_web("isp", 80)
    start_web("lan", 80)
    start_web("gateway", 22, 53)
    for name in CLIENTS:
        start_web(name, 80)
    return public


# --- helpers for the tests --------------------------------------------------


def relay(*args):
    result = sh(*ns("gateway"), "veilrelay", "-c", str(CONFIG), "--json", *args, check=False)
    reply = json.loads(result.stdout)
    assert reply["ok"] == (result.returncode == 0), reply
    return result.returncode, reply["data"]


def seen_as(namespace, address, port=80, kind="tcp", source=""):
    """The address that a server sees, or None without an answer."""
    code = f"""
import socket
source = ({source!r}, 0) if {source!r} else None
if {kind!r} == "tcp":
    s = socket.create_connection(({address!r}, {port}), 1, source)
else:
    s = socket.socket(socket.AF_INET6 if ":" in {address!r} else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    s.connect(({address!r}, {port}))
    s.send(b"x")
print(s.recv(99).decode())
"""
    return sh(*ns(namespace), sys.executable, "-c", code, check=False).stdout.strip() or None


def ping(namespace, address):
    return sh(*ns(namespace), "ping", "-c", "1", "-W", "1", address, check=False).returncode == 0


def network_settings():
    """Everything that Relay changes, in a comparable form."""
    return {
        "routes": [sh("ip", "-n", "gateway", f, "route", "show", "table", "all").stdout
                   for f in ("-4", "-6")],
        "links": re.findall(r"^\d+: ([^:@]+)", sh("ip", "-n", "gateway", "link").stdout, re.M),
        "firewall": sh(*ns("gateway"), "nft", "list", "ruleset").stdout,
        "sysctls": [sysctl("gateway", key) for key in (
            "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding",
            "net.ipv6.conf.eth0.forwarding", "net.ipv6.conf.eth0.accept_ra")],
    }


class Capture:
    def __init__(self, interface, *expression):
        self.command = [*ns("isp"), "tcpdump", "-i", interface, "-nn", "-t", "-l",
                        "--immediate-mode", *expression]

    def __enter__(self):
        output, errors = WORK / "capture.txt", WORK / "capture.err"
        with open(output, "w") as out, open(errors, "w") as err:
            self.process = subprocess.Popen(self.command, stdout=out, stderr=err)
        wait_for(lambda: "listening on" in errors.read_text(), "tcpdump")
        self.output = output
        return self

    def __exit__(self, *_):
        time.sleep(0.2)
        self.process.terminate()
        self.process.wait(5)
        self.lines = [line for line in self.output.read_text().splitlines() if line]


class RelayTest(unittest.TestCase):
    public = {}

    def setUp(self):
        CONFIG.write_text(CONFIG_TEXT)
        self.before = network_settings()
        self.addCleanup(lambda: relay("down"))
        for name, number in CLIENTS.items():
            # A client that still has a session from an earlier test sends data
            # that the restarted gateway cannot read, until it times out.
            sh("ip", "-n", name, "link", "set", "wg0", "down")
            # Linux removes IPv6 addresses when an interface goes down.
            configure(name, "wg0", f"fd77::{number}/128")
            sh("ip", "-n", name, "route", "replace", "default", "dev", "wg0")
            sh("ip", "-n", name, "-6", "route", "replace", "default", "dev", "wg0")

    def change(self, old, new):
        text = CONFIG.read_text()
        assert old in text, old
        CONFIG.write_text(text.replace(old, new))

    def add(self, name, *options):
        code, data = relay("peer", "add", name, "--public-key", self.public[name], *options)
        self.assertEqual(code, 0, data)
        number = CLIENTS[name]
        self.assertEqual(data["addresses"], [f"10.77.0.{number}/32", f"fd77::{number}/128"])
        return data

    def start(self, *changes):
        for old, new in changes:
            self.change(old, new)
        self.add("laptop")
        self.add("phone")
        code, data = relay("up")
        self.assertEqual(code, 0, data)
        # Otherwise "no answer" would prove nothing. WireGuard repeats a
        # handshake only every 5 seconds.
        for name in ("laptop", "phone"):
            wait_for(lambda: ping(name, WEB4), f"{name} to connect")


# --- tests ------------------------------------------------------------------


class Forwarding(RelayTest):
    def test_internet_access_with_nat(self):
        self.start()
        for name in ("laptop", "phone"):
            for kind in ("tcp", "udp"):
                self.assertEqual(seen_as(name, WEB4, kind=kind), PUBLIC4)
                self.assertEqual(seen_as(name, WEB6, kind=kind), PUBLIC6)
            self.assertTrue(ping(name, WEB4))
            self.assertTrue(ping(name, WEB6))
        code, status = relay("status")
        self.assertEqual((code, status["state"]), (0, "running"))
        self.assertEqual([(p["name"], p["connected"]) for p in status["peers"]],
                         [("laptop", True), ("phone", True)])
        self.assertNotIn("172.31", json.dumps(status), "must not show where clients are")

    def test_routed_ipv6_without_nat(self):
        self.start(("nat_ipv6 = true", "nat_ipv6 = false"))
        sh("ip", "-n", "isp", "-6", "route", "add", "fd77::/64", "via", PUBLIC6)
        self.addCleanup(sh, "ip", "-n", "isp", "-6", "route", "del", "fd77::/64")
        self.assertEqual(seen_as("laptop", WEB6), "fd77::2")
        self.assertEqual(seen_as("laptop", WEB4), PUBLIC4)
        self.assertIsNone(seen_as("isp", "fd77::2"), "unsolicited connections stay out")

    def test_ipv4_only_leaves_ipv6_settings_alone(self):
        self.change(', "fd77::1/64"]', "]")
        code, data = relay("peer", "add", "laptop", "--public-key", self.public["laptop"])
        self.assertEqual((code, data["addresses"]), (0, ["10.77.0.2/32"]))
        self.assertIn('allowed_ips = ["0.0.0.0/0"]', data["client_config"])
        self.assertEqual(relay("up")[0], 0)
        wait_for(lambda: ping("laptop", WEB4), "the client to connect")
        self.assertEqual(network_settings()["sysctls"], ["1", *self.before["sysctls"][1:]])
        self.assertIsNone(seen_as("laptop", WEB6))

    def test_large_transfers_fit_the_tunnel(self):
        self.start()
        with Capture("gw", "tcp[tcpflags] & tcp-syn != 0 and dst port 80") as capture:
            seen_as("laptop", WEB4)
        sizes = [int(size) for size in re.findall(r"mss (\d+)", "\n".join(capture.lines))]
        self.assertTrue(sizes)
        self.assertLessEqual(max(sizes), 1380)

    def test_clients_are_connected_again_after_a_restart(self):
        self.start()
        places = pathlib.Path("/var/lib/veilrelay/places.json")
        self.assertEqual(relay("down")[0], 0)
        self.assertEqual(places.stat().st_mode & 0o777, 0o600)
        self.assertEqual(relay("peer", "remove", "phone")[0], 0)
        self.assertEqual(relay("up")[0], 0)
        self.assertFalse(places.exists(), "where clients are is private")
        # The clients send nothing, so they cannot notice it themselves.
        wait_for(lambda: relay("status")[1]["peers"][0]["connected"], "the laptop", 5)
        self.assertEqual([p["name"] for p in relay("status")[1]["peers"]], ["laptop"])
        self.assertTrue(ping("laptop", WEB4))

    def test_down_restores_everything(self):
        self.assertEqual(self.before["sysctls"], ["0", "0", "0", "1"])
        self.start()
        self.assertTrue(ping("laptop", WEB4))
        # Router advertisements must still work for the gateway itself.
        self.assertEqual(network_settings()["sysctls"], ["1", "1", "1", "2"])
        self.assertEqual(relay("down")[0], 0)
        self.assertEqual(network_settings(), self.before)
        self.assertEqual(relay("status")[1]["state"], "stopped")
        self.assertIsNone(seen_as("laptop", WEB4))


class Access(RelayTest):
    def test_unknown_client_gets_no_answer(self):
        self.start()
        with Capture("stranger", "udp") as capture:
            self.assertIsNone(seen_as("stranger", WEB4))
        self.assertTrue(any(f"> {PUBLIC4}.51820" in line for line in capture.lines))
        self.assertFalse([line for line in capture.lines if f"{PUBLIC4}.51820 >" in line])

    def test_client_cannot_use_the_address_of_another(self):
        self.start()
        self.assertEqual(seen_as("laptop", WEB4, source="10.77.0.2"), PUBLIC4)
        configure("laptop", "wg0", "10.77.0.3/32", "fd77::3/128")
        self.addCleanup(sh, "ip", "-n", "laptop", "address", "del", "10.77.0.3/32", "dev", "wg0")
        self.addCleanup(sh, "ip", "-n", "laptop", "address", "del", "fd77::3/128", "dev", "wg0")
        self.assertIsNone(seen_as("laptop", WEB4, source="10.77.0.3"))
        self.assertIsNone(seen_as("laptop", WEB6, source="fd77::3"))

    def test_clients_are_isolated(self):
        self.start()
        self.assertTrue(ping("phone", WEB4))
        for address in ("10.77.0.3", "fd77::3"):
            self.assertIsNone(seen_as("laptop", address))
            self.assertFalse(ping("laptop", address))
        self.change("peer_to_peer = false", "peer_to_peer = true")
        self.assertEqual(relay("reload")[0], 0)
        self.assertEqual(seen_as("laptop", "10.77.0.3"), "10.77.0.2")
        self.assertEqual(seen_as("laptop", "fd77::3"), "fd77::2")

    def reach(self):
        """Every pair of clients in which the first one can reach the second."""
        def probe(route):
            source, target, prefix = route
            address, own = f"{prefix}{CLIENTS[target]}", f"{prefix}{CLIENTS[source]}"
            answers = {seen_as(source, address, kind=kind) for kind in ("tcp", "udp")}
            answers.add(own if ping(source, address) else None)
            return route, own, answers

        found = set()
        routes = [(source, target, prefix) for source in CLIENTS for target in CLIENTS
                  if source != target for prefix in ("10.77.0.", "fd77::")]
        # At the same time, because each blocked attempt takes a second.
        with ThreadPoolExecutor(len(routes)) as pool:
            for route, own, answers in pool.map(probe, routes):
                self.assertEqual(len(answers), 1, (route, answers))
                if answers != {None}:
                    # The other device sees the real tunnel address.
                    self.assertEqual(answers, {own})
                    found.add(route)
        both = {(a, b) for a, b, _ in found}
        self.assertEqual(len(found), 2 * len(both), f"IPv4 and IPv6 differ: {found}")
        return both

    def test_names_are_written_for_the_dns_service(self):
        folder = WORK / "names"
        folder.mkdir(exist_ok=True)
        folder.chmod(0o750)
        file, marker = folder / "devices.json", folder / "changed"
        self.addCleanup(lambda: [path.unlink(missing_ok=True) for path in (file, marker)])

        def groups():
            """The groups in the file, after a change that Umbra was told about."""
            self.assertTrue(marker.exists())
            marker.unlink()
            return json.loads(file.read_text())["groups"]

        def peer(*arguments):
            code, data = relay("peer", *arguments)
            self.assertEqual((code, data.get("applied")), (0, True), data)
            self.assertNotIn("warning", data)

        self.start(("[egress]", f'[names]\nfile = "{file}"\n[egress]'))
        self.assertEqual(groups(), [])
        self.assertEqual(file.stat().st_mode & 0o777, 0o640)
        peer("hostname", "phone", "phone")
        self.assertFalse(marker.exists(), "nobody can look up a client without a group")
        peer("group", "phone", "home")
        self.assertEqual(groups(), [{
            "networks": ["10.77.0.3/32", "fd77::3/128"],
            "devices": [{"hostname": "phone", "addresses": ["10.77.0.3", "fd77::3"]}]}])
        peer("group", "laptop", "home")
        self.assertEqual(len(groups()[0]["networks"]), 4)
        self.assertEqual(relay("peer", "hostname", "laptop", "phone")[0], 1, "taken")
        self.assertEqual(relay("reload")[0], 0)
        self.assertFalse(marker.exists(), "nothing changed")
        hostnames = {p["name"]: p["hostname"] for p in relay("status")[1]["peers"]}
        self.assertEqual(hostnames, {"laptop": None, "phone": "phone"})
        peer("hostname", "phone", "--none")
        self.assertEqual(groups(), [])

        # The gateway must keep working when the names cannot be written.
        self.change(str(file), "/missing/devices.json")
        code, data = relay("reload")
        self.assertEqual(code, 0)
        self.assertIn("device names were not updated", data["warning"])
        self.assertEqual(seen_as("laptop", WEB4), PUBLIC4)

    def test_only_clients_of_the_same_group_reach_each_other(self):
        def group(*arguments):
            code, data = relay("peer", "group", *arguments)
            self.assertEqual((code, data.get("applied")), (0, True), data)

        self.start()
        self.assertTrue(self.add("stranger")["applied"])
        wait_for(lambda: ping("stranger", WEB4), "the third client to connect")
        self.assertEqual(self.reach(), set())

        group("laptop", "home")
        self.assertEqual(self.reach(), set(), "a group of one")
        group("phone", "home")
        pair = {("laptop", "phone"), ("phone", "laptop")}
        self.assertEqual(self.reach(), pair, "a client without a group stays out")
        group("stranger", "other")
        self.assertEqual(self.reach(), pair, "a client of another group stays out")
        self.assertEqual({p["name"]: p["group"] for p in relay("status")[1]["peers"]},
                         {"laptop": "home", "phone": "home", "stranger": "other"})

        # A group opens nothing else.
        for address in (LAN4, LAN6, "169.254.169.254"):
            self.assertIsNone(seen_as("laptop", address))
        self.assertIsNone(seen_as("laptop", "10.77.0.1", 22))
        self.assertEqual(seen_as("laptop", WEB4), PUBLIC4)

        # The rules come from the file, so they survive a restart.
        self.assertEqual(relay("down")[0], 0)
        self.assertEqual(relay("up")[0], 0)
        for name in CLIENTS:
            sh("ip", "-n", name, "link", "set", "wg0", "down")
            configure(name, "wg0", f"fd77::{CLIENTS[name]}/128")
            sh("ip", "-n", name, "route", "replace", "default", "dev", "wg0")
            sh("ip", "-n", name, "-6", "route", "replace", "default", "dev", "wg0")
            wait_for(lambda: ping(name, WEB4), f"{name} to connect again")
        self.assertEqual(self.reach(), pair)

        group("phone", "other")
        self.assertEqual(self.reach(), {("phone", "stranger"), ("stranger", "phone")})
        group("phone", "--none")
        self.assertEqual(self.reach(), set())

    def test_leaving_a_group_ends_open_connections(self):
        self.add("laptop", "--group", "home")
        self.add("phone", "--group", "home")
        self.assertEqual(relay("up")[0], 0)
        for name in ("laptop", "phone"):
            wait_for(lambda: ping(name, WEB4), f"{name} to connect")
        pings = subprocess.Popen([*ns("laptop"), "ping", "-i", "0.1", "-c", "40", "10.77.0.3"],
                                 stdout=subprocess.PIPE, text=True)
        time.sleep(1.5)
        self.assertEqual(relay("peer", "group", "phone", "--none")[0], 0)
        received = int(re.search(r"(\d+) received", pings.communicate(timeout=30)[0]).group(1))
        self.assertTrue(5 <= received <= 30, received)

    def test_another_firewall_keeps_clients_apart_without_our_rules(self):
        """The two rules that docs/deployment.md gives for ufw."""
        for command in ("iptables", "ip6tables"):
            def rule(*arguments, command=command):
                sh(*ns("gateway"), command, *arguments)
            between = ("-i", "veilrelay0", "-o", "veilrelay0")
            rule("-A", "FORWARD", *between, "-m", "mark", "--mark", "0x1000/0x1000", "-j", "ACCEPT")
            rule("-A", "FORWARD", *between, "-j", "DROP")
        self.addCleanup(sh, *ns("gateway"), "nft", "delete table ip filter; delete table ip6 filter")

        self.add("laptop", "--group", "home")
        self.add("phone", "--group", "home")
        self.add("stranger")
        self.assertEqual(relay("up")[0], 0)
        for name in CLIENTS:
            wait_for(lambda: ping(name, WEB4), f"{name} to connect")
        pair = {("laptop", "phone"), ("phone", "laptop")}
        self.assertEqual(self.reach(), pair)
        # New groups need no change in the other firewall.
        relay("group", "rename", "home", "family")
        relay("peer", "group", "stranger", "family")
        self.assertEqual(len(self.reach()), 6)

        sh(*ns("gateway"), "nft", "delete", "table", "inet", "veilrelay")
        self.assertEqual(self.reach(), set())
        self.assertEqual(relay("reload")[0], 0)
        self.assertEqual(len(self.reach()), 6)

    def test_whole_groups_change_at_once(self):
        self.add("laptop", "--group", "home")
        self.add("phone", "--group", "home")
        self.add("stranger", "--group", "work")
        self.assertEqual(relay("up")[0], 0)
        for name in CLIENTS:
            wait_for(lambda: ping(name, WEB4), f"{name} to connect")
        pair = {("laptop", "phone"), ("phone", "laptop")}
        self.assertEqual(self.reach(), pair)
        pings = subprocess.Popen([*ns("laptop"), "ping", "-i", "0.05", "-c", "40", "10.77.0.3"],
                                 stdout=subprocess.PIPE, text=True)
        code, data = relay("group", "rename", "home", "family")
        self.assertEqual((code, data["applied"], data["peers"]), (0, True, ["laptop", "phone"]))
        self.assertIn(" 0% packet loss", pings.communicate(timeout=30)[0])
        self.assertEqual(self.reach(), pair)
        self.assertEqual(relay("group", "rename", "family", "work")[0], 1, "groups never merge")
        self.assertEqual(self.reach(), pair)
        self.assertEqual(relay("group", "remove", "family")[0], 0)
        self.assertEqual(self.reach(), set())
        self.assertEqual(seen_as("laptop", WEB4), PUBLIC4, "the clients stay on the gateway")

    def test_a_removed_client_leaves_nothing_to_its_successor(self):
        self.add("laptop", "--group", "home")
        self.add("phone", "--group", "home")
        self.assertEqual(relay("up")[0], 0)
        wait_for(lambda: ping("laptop", WEB4), "the client to connect")
        self.assertEqual(relay("peer", "remove", "phone")[0], 0)
        self.assertNotIn("10.77.0.3", sh(*ns("gateway"), "nft", "list", "ruleset").stdout)
        self.assertIsNone(self.add("phone")["group"])
        wait_for(lambda: ping("phone", WEB4), "the client with the same address to connect")
        self.assertFalse(ping("phone", "10.77.0.2"))
        self.assertFalse(ping("laptop", "10.77.0.3"))

    def test_private_networks_are_closed(self):
        self.start()
        for address in (LAN4, LAN6, "169.254.169.254"):
            self.assertIsNone(seen_as("laptop", address))
        self.change("allow_private_destinations = false", "allow_private_destinations = true")
        self.assertEqual(relay("reload")[0], 0)
        self.assertEqual(seen_as("laptop", LAN4), "10.9.0.1")
        self.assertEqual(seen_as("laptop", LAN6), "fd09::1")

    def test_gateway_offers_only_dns(self):
        self.start()
        for address in ("10.77.0.1", "fd77::1", PUBLIC4, PUBLIC6, "10.9.0.1"):
            if address != PUBLIC4:  # The client reaches this one without the tunnel.
                self.assertIsNone(seen_as("laptop", address, 22), address)
        for address, own in (("10.77.0.1", "10.77.0.2"), ("fd77::1", "fd77::2")):
            for kind in ("tcp", "udp"):
                self.assertEqual(seen_as("laptop", address, 53, kind), own)
            self.assertTrue(ping("laptop", address))
        self.assertEqual(seen_as("isp", PUBLIC4, 22), "192.0.2.1", "unrelated services stay open")

    def test_tunnel_addresses_are_closed_to_the_internet(self):
        self.start()
        self.assertTrue(ping("laptop", WEB4))
        for family, network, via in (("-4", "10.77.0.0/24", PUBLIC4), ("-6", "fd77::/64", PUBLIC6)):
            sh("ip", "-n", "isp", family, "route", "add", network, "via", via)
            self.addCleanup(sh, "ip", "-n", "isp", family, "route", "del", network)
        for address in ("10.77.0.1", "fd77::1"):
            self.assertIsNone(seen_as("isp", address, 53))
            self.assertIsNone(seen_as("isp", address, 53, "udp"))
        for address in ("10.77.0.2", "fd77::2"):
            self.assertIsNone(seen_as("isp", address))


class Direct(RelayTest):
    """The answers that devices need for direct paths. Real direct paths are
    tested in the Veil repository."""

    def serve(self):
        with open(WORK / "direct.log", "w") as log:
            process = subprocess.Popen(
                [*ns("gateway"), "veilrelay", "-c", str(CONFIG), "direct"], stdout=log, stderr=log)
        self.addCleanup(process.wait, 5)
        self.addCleanup(process.terminate)
        wait_for(lambda: "listening" in (WORK / "direct.log").read_text(), "veilrelay direct")

    def ask(self, name, heard=(), text=None):
        question = {"version": 1, "local": ["192.168.1.5:7"], "heard": [self.public[n] for n in heard]}
        code = f"""
import socket
s = socket.create_connection(("10.77.0.1", 7765), 2)
s.sendall({(json.dumps(question) if text is None else text).encode() + bytes([10])!r})
print(s.makefile().readline())
"""
        answer = sh(*ns(name), sys.executable, "-c", code, check=False).stdout.strip()
        if not answer:
            return None
        names = {key: name for name, key in self.public.items()}
        return {names[d["key"]]: d for d in json.loads(answer)["devices"]}

    def test_off_by_default(self):
        self.start()
        code, data = relay("direct")
        self.assertEqual(code, 1)
        self.assertIn("direct paths are off", data["error"])
        self.assertNotIn("7765", sh(*ns("gateway"), "nft", "list", "ruleset").stdout)

    def test_introduces_only_devices_of_a_group(self):
        self.start(("[egress]", "[direct]\nenabled = true\n[egress]"))
        self.add("stranger")
        wait_for(lambda: ping("stranger", WEB4), "the third client to connect")
        self.serve()
        for name in ("laptop", "phone", "stranger", "laptop"):
            self.assertEqual(self.ask(name), {}, "nobody is in a group")
        for name in ("laptop", "phone"):
            relay("peer", "group", name, "home")
        relay("peer", "group", "stranger", "other")
        self.assertEqual(self.ask("laptop"), {}, "phone does not take part yet")
        found = self.ask("phone")
        self.assertEqual(list(found), ["laptop"])
        port = sh(*ns("laptop"), "wg", "show", "wg0", "listen-port").stdout.strip()
        # Not the local address, because phone is in another network.
        self.assertEqual(found["laptop"]["endpoints"], [f"172.31.2.2:{port}"])
        self.assertEqual(found["laptop"]["addresses"], ["10.77.0.2/32", "fd77::2/128"])
        self.assertIsNone(found["laptop"]["direct_in"])
        self.assertEqual(self.ask("stranger"), {})

        self.ask("laptop", heard=["phone"])
        self.assertIsNotNone(self.ask("phone", heard=["laptop"])["laptop"]["direct_in"])
        # Leaving the group works for the very next question.
        relay("peer", "group", "laptop", "--none")
        self.assertEqual(self.ask("phone", heard=["laptop"]), {})
        self.assertEqual(self.ask("laptop", heard=["phone"]), {})

        for text in ("", "{}", "[" * 9000, "x" * 40000, '{"version": 2}'):
            self.assertIsNone(self.ask("phone", text=text), text[:20])
        self.assertEqual(self.ask("phone"), {}, "it still works")
        self.assertIsNone(seen_as("isp", PUBLIC4, 7765), "closed to the internet")


class Management(RelayTest):
    def test_clients_change_without_interrupting_others(self):
        self.start()
        self.assertTrue(ping("laptop", WEB4))
        pings = subprocess.Popen([*ns("laptop"), "ping", "-i", "0.05", "-c", "60", WEB4],
                                 stdout=subprocess.PIPE, text=True)
        self.assertTrue(self.add("stranger")["applied"])
        self.assertEqual(seen_as("stranger", WEB4), PUBLIC4)
        code, data = relay("peer", "remove", "stranger")
        self.assertEqual((code, data["applied"]), (0, True))
        self.assertIsNone(seen_as("stranger", WEB4))
        self.assertIn(" 0% packet loss", pings.communicate(timeout=30)[0])

    def test_refused_changes_leave_the_file_alone(self):
        self.add("laptop")
        text = CONFIG.read_text()
        mode = CONFIG.stat().st_mode
        for arguments in (("add", "laptop", "--public-key", self.public["phone"]),
                          ("add", "phone", "--public-key", self.public["laptop"]),
                          ("add", "phone", "--public-key", "abc"),
                          ("add", "phone", "--public-key", self.public["phone"], "--group", "A b"),
                          ("group", "laptop", "Home"),
                          ("group", "phone", "home"),
                          ("remove", "phone")):
            code, data = relay("peer", *arguments)
            self.assertEqual(code, 1)
            self.assertIn("was not changed", data["error"])
            self.assertEqual((CONFIG.read_text(), CONFIG.stat().st_mode), (text, mode))

    def test_changes_at_the_same_time_are_all_kept(self):
        self.start()
        names = [f"device-{number}" for number in range(8)]

        def add(name):
            private = sh("wg", "genkey").stdout
            public = sh("wg", "pubkey", input=private).stdout.strip()
            return relay("peer", "add", name, "--public-key", public)
        with ThreadPoolExecutor(len(names)) as pool:
            results = list(pool.map(add, names))
        self.assertEqual([code for code, _ in results], [0] * len(names), results)
        addresses = {data["addresses"][0] for _, data in results}
        self.assertEqual(len(addresses), len(names))
        connected = {peer["name"] for peer in relay("status")[1]["peers"]}
        self.assertEqual(connected, {"laptop", "phone", *names})

    def test_a_change_that_cannot_be_applied_is_undone(self):
        self.start()
        text = CONFIG.read_text()
        routes = [(family, sh("ip", "-n", "gateway", family, "route", "show", "default")
                   .stdout.split()) for family in ("-4", "-6")]
        for family, _ in routes:
            sh("ip", "-n", "gateway", family, "route", "delete", "default")
        for arguments in (("add", "stranger", "--public-key", self.public["stranger"]),
                          ("remove", "phone")):
            code, data = relay("peer", *arguments)
            self.assertEqual(code, 1)
            self.assertIn("was not changed", data["error"])
            self.assertEqual(CONFIG.read_text(), text)
        for family, route in routes:
            sh("ip", "-n", "gateway", family, "route", "add", *route)

        # The failed changes do not come back with a later one.
        self.assertEqual(relay("peer", "group", "laptop", "home")[0], 0)
        self.assertIsNone(seen_as("stranger", WEB4))
        self.assertEqual(seen_as("phone", WEB4), PUBLIC4)
        self.assertEqual(relay("peer", "remove", "phone")[0], 0)
        self.assertIsNone(seen_as("phone", WEB4))

    def test_failed_start_undoes_everything(self):
        blocker = subprocess.Popen([*ns("gateway"), sys.executable, "-c",
                                    "import socket,time\ns=socket.socket(2,2)\n"
                                    "s.bind(('',51820))\nprint(flush=True)\ntime.sleep(99)"],
                                   stdout=subprocess.PIPE)
        self.addCleanup(blocker.communicate)
        self.addCleanup(blocker.kill)
        blocker.stdout.readline()
        code, data = relay("up")
        self.assertEqual(code, 1)
        self.assertIn("all changes were undone", data["error"])
        self.assertIn("51820", data["error"])
        self.assertEqual(network_settings(), self.before)

    def test_refuses_before_changing_anything(self):
        (WORK / "gateway.key").chmod(0o640)
        self.assertIn("other users", relay("up")[1]["error"])
        (WORK / "gateway.key").chmod(0o600)
        self.change("[egress]", '[egress]\ninterface = "missing0"')
        self.assertIn("does not exist", relay("up")[1]["error"])
        self.assertEqual(network_settings(), self.before)

    def test_reports_damage(self):
        self.start()
        sh(*ns("gateway"), "nft", "delete", "table", "inet", "veilrelay")
        code, data = relay("status")
        self.assertEqual((code, data["state"]), (1, "damaged"))
        self.assertEqual(relay("reload")[0], 0)
        self.assertEqual(relay("status")[1]["state"], "running")


def main():
    if sys.argv[1:2] == ["--helper"]:
        return globals()[f"helper_{sys.argv[2]}"](*sys.argv[3:])
    if os.environ.get("VEIL_TEST_CONTAINER") != "1":
        sys.exit("This script changes network settings. Run scripts/integration-test.sh instead.")
    RelayTest.public = setup()
    program = unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]], exit=False)
    sys.stdout.flush()
    sys.stderr.flush()
    # The helper programs end together with the container.
    os._exit(not program.result.wasSuccessful())


if __name__ == "__main__":
    main()
