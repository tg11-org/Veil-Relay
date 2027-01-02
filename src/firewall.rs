//! The nftables rules: who may go where, and address translation.
//!
//! All rules live in one table that only Relay uses. Other tables are never
//! read or changed. A packet must be accepted by every table, so these rules
//! cannot open anything that another firewall closes.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use anyhow::{Context, Result};

use crate::config::Config;
use crate::inspect;
use crate::sys;

pub const TABLE: &str = "veilrelay";
/// Set on packets between clients that may reach each other. Another firewall
/// on the server can require it, and then blocks clients from each other when
/// this table is missing. See docs/deployment.md.
const APPROVED_MARK: u32 = 0x1000;

/// Addresses that are not on the public internet (RFC 6890).
pub const PRIVATE_V4: &str = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, \
                          172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }";
pub const PRIVATE_V6: &str = "{ ::/96, fc00::/7, fe80::/10, ff00::/8 }";

pub fn family(v4: bool) -> &'static str {
    if v4 { "ip" } else { "ip6" }
}

/// `egress` holds the interfaces that lead to the internet. Every value
/// written here is a parsed address, a number or a validated name, so
/// configuration text cannot add rules.
pub fn render(config: &Config, egress: &BTreeSet<String>) -> Result<String> {
    let tunnel = &config.interface.name;
    let egress: Vec<_> = egress.iter().map(|name| format!("\"{name}\"")).collect();
    let egress = format!("{{ {} }}", egress.join(", "));
    let mut out = String::new();

    // Declaring, deleting and defining the table in one transaction replaces
    // it without a moment in which no rules are active.
    writeln!(out, "table inet {TABLE}")?;
    writeln!(out, "delete table inet {TABLE}")?;
    writeln!(out, "table inet {TABLE} {{")?;

    writeln!(out, "  chain prerouting {{")?;
    writeln!(
        out,
        "    type filter hook prerouting priority raw; policy accept;"
    )?;
    // Linux answers on any interface for all of its addresses. Without this,
    // neighbors on the public network could reach Umbra.
    for address in &config.interface.addresses {
        writeln!(
            out,
            "    iifname != {{ \"lo\", \"{tunnel}\" }} {} daddr {} drop",
            family(address.addr().is_ipv4()),
            address.addr()
        )?;
    }
    writeln!(out, "  }}")?;

    writeln!(out, "  chain input {{")?;
    writeln!(
        out,
        "    type filter hook input priority filter; policy accept;"
    )?;
    writeln!(out, "    iifname != \"{tunnel}\" accept")?;
    writeln!(out, "    ct state established,related accept")?;
    writeln!(out, "    icmp type echo-request accept")?;
    writeln!(out, "    icmpv6 type echo-request accept")?;
    for (protocol, ports) in [("tcp", &config.services.tcp), ("udp", &config.services.udp)] {
        let mut ports: BTreeSet<_> = ports.iter().collect();
        if protocol == "tcp" && config.direct.enabled {
            ports.insert(&config.direct.port);
        }
        if !ports.is_empty() {
            let ports: Vec<_> = ports.iter().map(ToString::to_string).collect();
            writeln!(
                out,
                "    {protocol} dport {{ {} }} accept",
                ports.join(", ")
            )?;
        }
    }
    if config.inspect.enabled {
        // Only connections that were sent there, never ones to the port itself.
        writeln!(
            out,
            "    tcp dport {} ct status dnat accept",
            config.inspect.proxy_port
        )?;
        for network in inspect::viewers(config).flat_map(|peer| &peer.allowed_ips) {
            writeln!(
                out,
                "    {} saddr {} tcp dport {} accept",
                family(network.addr().is_ipv4()),
                network.trunc(),
                config.inspect.page_port
            )?;
        }
    }
    writeln!(out, "    counter drop")?;
    writeln!(out, "  }}")?;

    writeln!(out, "  chain forward {{")?;
    writeln!(
        out,
        // Before other firewalls, so that they can see the mark.
        "    type filter hook forward priority filter - 5; policy accept;"
    )?;
    // The tunnel's packets are smaller. Some networks drop the ICMP messages
    // that would tell a server so, and connections would hang.
    for direction in ["iifname", "oifname"] {
        writeln!(
            out,
            "    {direction} \"{tunnel}\" tcp flags syn tcp option maxseg size set rt mtu"
        )?;
    }
    let approve = format!("meta mark set meta mark | {APPROVED_MARK:#x} accept");
    // Both ends must be in the same group. There is no exception for
    // established connections, so leaving a group also ends open ones.
    // WireGuard has already checked that the source address is the client's own.
    for (group, networks) in config.groups() {
        for v4 in [true, false] {
            let members: Vec<_> = networks
                .iter()
                .filter(|network| network.addr().is_ipv4() == v4)
                .map(|network| network.trunc().to_string())
                .collect();
            if !members.is_empty() {
                let family = family(v4);
                let members = members.join(", ");
                writeln!(
                    out,
                    "    iifname \"{tunnel}\" oifname \"{tunnel}\" \
                     {family} saddr {{ {members} }} {family} daddr {{ {members} }} \
                     {approve} comment \"group {group}\""
                )?;
            }
        }
    }
    writeln!(
        out,
        "    iifname \"{tunnel}\" oifname \"{tunnel}\" {}",
        if config.egress.peer_to_peer {
            approve.as_str()
        } else {
            "counter drop"
        }
    )?;
    writeln!(
        out,
        "    oifname \"{tunnel}\" ct state established,related accept"
    )?;
    writeln!(out, "    oifname \"{tunnel}\" counter drop")?;
    // Private networks can be behind any interface.
    let private = if config.egress.allow_private_destinations {
        "accept"
    } else {
        "counter drop"
    };
    writeln!(
        out,
        "    iifname \"{tunnel}\" ip daddr {PRIVATE_V4} {private}"
    )?;
    writeln!(
        out,
        "    iifname \"{tunnel}\" ip6 daddr {PRIVATE_V6} {private}"
    )?;
    writeln!(
        out,
        "    iifname \"{tunnel}\" oifname != {egress} counter drop"
    )?;
    writeln!(out, "  }}")?;

    writeln!(out, "  chain postrouting {{")?;
    writeln!(
        out,
        "    type nat hook postrouting priority srcnat; policy accept;"
    )?;
    for address in &config.interface.addresses {
        let v4 = address.addr().is_ipv4();
        let enabled = if v4 {
            config.egress.nat_ipv4
        } else {
            config.egress.nat_ipv6
        };
        if enabled {
            writeln!(
                out,
                "    iifname \"{tunnel}\" oifname != \"{tunnel}\" {} saddr {} masquerade",
                family(v4),
                address.trunc()
            )?;
        }
    }
    writeln!(out, "  }}")?;
    writeln!(out, "}}")?;
    Ok(out)
}

pub fn apply(config: &Config, egress: &BTreeSet<String>) -> Result<()> {
    sys::run_with_input("nft", &["-f", "-"], &render(config, egress)?)
        .map(drop)
        .context("cannot load the firewall rules")
}

/// Has the kernel check the rules without loading them.
pub fn check(config: &Config, egress: &BTreeSet<String>) -> Result<()> {
    sys::run_with_input("nft", &["-c", "-f", "-"], &render(config, egress)?)
        .map(drop)
        .context("the kernel does not accept the firewall rules")
}

pub fn is_active() -> bool {
    sys::succeeds("nft", &["list", "table", "inet", TABLE])
}

pub fn remove() -> Result<()> {
    let script = format!("table inet {TABLE}\ndelete table inet {TABLE}\n");
    sys::run_with_input("nft", &["-f", "-"], &script)
        .map(drop)
        .context("cannot remove the firewall rules")
}
