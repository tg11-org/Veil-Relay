//! Adds and removes clients in `relay.toml`, and writes client configurations.
//!
//! A client creates its own key pair and sends only the public key. Relay
//! never sees a client's private key.

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, value};

use crate::config::Config;

/// Returns the changed text of `relay.toml`, and the new client's addresses.
pub fn add(
    text: &str,
    name: &str,
    public_key: &str,
    group: Option<&str>,
) -> Result<(String, Vec<IpNet>)> {
    let config = Config::parse(text)?;
    let addresses = config
        .interface
        .addresses
        .iter()
        .map(|network| free_address(&config, network))
        .collect::<Result<Vec<_>>>()?;

    let mut document: DocumentMut = text.parse()?;
    let mut peer = Table::new();
    peer["name"] = value(name);
    peer["public_key"] = value(public_key);
    let allowed: Array = addresses.iter().map(ToString::to_string).collect();
    peer["allowed_ips"] = value(allowed);
    if let Some(group) = group {
        peer["group"] = value(group);
    }
    document
        .entry("peer")
        .or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()))
        .as_array_of_tables_mut()
        .context("\"peer\" must be written as [[peer]] sections")?
        .push(peer);
    let changed = document.to_string();
    // Checks the name, the key, the group and the peer limit.
    Config::parse(&changed)?;
    Ok((changed, addresses))
}

pub fn remove(text: &str, name: &str) -> Result<String> {
    let config = Config::parse(text)?;
    ensure!(
        config.peers.iter().any(|peer| peer.name == name),
        "there is no peer named {name:?}"
    );
    let mut document: DocumentMut = text.parse()?;
    document["peer"]
        .as_array_of_tables_mut()
        .context("\"peer\" must be written as [[peer]] sections")?
        .retain(|peer| peer.get("name").and_then(Item::as_str) != Some(name));
    let changed = document.to_string();
    let left = Config::parse(&changed)?;
    ensure!(
        left.peers.len() + 1 == config.peers.len(),
        "cannot remove {name:?}; edit the file instead"
    );
    Ok(changed)
}

/// Moves a client to a group, or out of its group with `None`.
pub fn set_group(text: &str, name: &str, group: Option<&str>) -> Result<String> {
    set(text, name, "group", group)
}

/// Changes the name under which its group finds a client, or removes it.
pub fn set_hostname(text: &str, name: &str, hostname: Option<&str>) -> Result<String> {
    set(text, name, "hostname", hostname)
}

fn set(text: &str, name: &str, key: &str, new: Option<&str>) -> Result<String> {
    Config::parse(text)?;
    let mut document: DocumentMut = text.parse()?;
    let peer = document
        .get_mut("peer")
        .and_then(Item::as_array_of_tables_mut)
        .and_then(|peers| {
            peers
                .iter_mut()
                .find(|peer| peer.get("name").and_then(Item::as_str) == Some(name))
        })
        .with_context(|| format!("there is no [[peer]] section named {name:?}"))?;
    match new {
        Some(new) => peer[key] = value(new),
        None => {
            peer.remove(key);
        }
    }
    let changed = document.to_string();
    Config::parse(&changed)?;
    Ok(changed)
}

/// Renames a group, or removes it with `None`, for all of its clients at once.
/// Returns the names of those clients.
pub fn change_group(text: &str, old: &str, new: Option<&str>) -> Result<(String, Vec<String>)> {
    let config = Config::parse(text)?;
    let members: Vec<String> = config
        .peers
        .iter()
        .filter(|peer| peer.group.as_deref() == Some(old))
        .map(|peer| peer.name.clone())
        .collect();
    ensure!(!members.is_empty(), "there is no group named {old:?}");
    if let Some(new) = new {
        // Otherwise a typing mistake could connect two people's devices.
        ensure!(
            !config.groups().contains_key(new),
            "there is already a group named {new:?}; move the clients one by one to join it"
        );
    }
    let mut changed = text.to_owned();
    for name in &members {
        changed = set_group(&changed, name, new)?;
    }
    Ok((changed, members))
}

/// The first address that neither the gateway nor another client uses.
fn free_address(config: &Config, network: &IpNet) -> Result<IpNet> {
    let gateway = IpNet::from(network.addr());
    // The first address of a network has a special meaning in IPv4 and IPv6,
    // and the last one in IPv4.
    let mut candidate = next(network.network());
    let last = network.broadcast();
    loop {
        let address = candidate
            .filter(|address| network.contains(address) && (last.is_ipv6() || *address != last))
            .with_context(|| format!("no address is left in {}", network.trunc()))?;
        let taken = config
            .peers
            .iter()
            .flat_map(|peer| &peer.allowed_ips)
            .chain([&gateway])
            .find(|net| net.contains(&address));
        match taken {
            // Skips the whole block at once, because it can be very large.
            Some(block) => candidate = next(block.broadcast()),
            None => return Ok(IpNet::from(address)),
        }
    }
}

fn next(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(v4) => u32::from(v4).checked_add(1).map(|n| IpAddr::V4(n.into())),
        IpAddr::V6(v6) => u128::from(v6).checked_add(1).map(|n| IpAddr::V6(n.into())),
    }
}

/// Replaces the file atomically, and keeps its owner and permissions.
pub fn replace_file(path: &Path, text: &str) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, chown};
    let replace = || -> std::io::Result<()> {
        let metadata = fs::metadata(path)?;
        let staged = path.with_extension("toml.new");
        let mut file = fs::File::create(&staged)?;
        file.set_permissions(metadata.permissions())?;
        chown(&staged, Some(metadata.uid()), Some(metadata.gid()))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&staged, path)
    };
    replace().with_context(|| format!("cannot replace {}", path.display()))
}

/// A `cloak.toml` for the new client. Contains no secret.
pub fn client_config(config: &Config, gateway_key: &str, addresses: &[IpNet]) -> Result<String> {
    let endpoint = config.interface.public_endpoint.context(
        "set interface.public_endpoint to the IP address and port that clients connect to",
    )?;
    let quoted = |items: Vec<String>| {
        let items: Vec<_> = items.iter().map(|item| format!("\"{item}\"")).collect();
        items.join(", ")
    };
    let own = &config.interface.addresses;
    let routes = own.iter().map(|a| match a.addr() {
        IpAddr::V4(_) => "0.0.0.0/0".to_owned(),
        IpAddr::V6(_) => "::/0".to_owned(),
    });
    Ok(format!(
        r#"# Configuration for veil-cloak, written by veilrelay.
# Save it as /etc/veil-cloak/cloak.toml on the client.

schema_version = 1

[interface]
name = "veil0"
addresses = [{addresses}]
private_key_file = "/etc/veil-cloak/private.key"

[peer]
public_key = "{gateway_key}"
endpoint = "{endpoint}"
allowed_ips = [{routes}]

[protection]
kill_switch = true
allow_lan = false
restore_network_on_disconnect = true

[dns]
# Umbra has to listen on these addresses of the gateway.
servers = [{servers}]
block_other_dns = true
"#,
        addresses = quoted(addresses.iter().map(ToString::to_string).collect()),
        routes = quoted(routes.collect()),
        servers = quoted(own.iter().map(|a| a.addr().to_string()).collect()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config/relay.toml");
    const KEY: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";

    fn addresses(text: &str) -> Vec<String> {
        let (_, addresses) = add(text, "tablet", KEY, None).unwrap();
        addresses.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn adds_and_removes_a_peer_and_keeps_the_rest() {
        let (added, _) = add(EXAMPLE, "tablet", KEY, None).unwrap();
        assert!(added.starts_with(EXAMPLE.trim_end()));
        assert_eq!(addresses(EXAMPLE), ["10.77.0.4/32", "fd77::4/128"]);
        assert_eq!(remove(&added, "tablet").unwrap(), EXAMPLE);
        assert!(remove(EXAMPLE, "tablet").is_err());
        let one = remove(EXAMPLE, "laptop").unwrap();
        assert!(one.contains("\"phone\"") && !one.contains("\"laptop\""));
        assert_eq!(addresses(&one), ["10.77.0.2/32", "fd77::2/128"]);
    }

    #[test]
    fn changes_only_the_group() {
        let (added, _) = add(EXAMPLE, "tablet", KEY, Some("home")).unwrap();
        let group = |text: &str, name: &str| {
            let config = Config::parse(text).unwrap();
            let peer = config.peers.into_iter().find(|peer| peer.name == name);
            peer.unwrap().group
        };
        assert_eq!(group(&added, "tablet").as_deref(), Some("home"));
        assert_eq!(group(&added, "laptop"), None);
        let moved = set_group(&added, "tablet", Some("work")).unwrap();
        assert_eq!(
            moved,
            added.replace("\ngroup = \"home\"", "\ngroup = \"work\"")
        );
        let (without, _) = add(EXAMPLE, "tablet", KEY, None).unwrap();
        assert_eq!(set_group(&moved, "tablet", None).unwrap(), without);
        assert_eq!(set_group(&without, "tablet", None).unwrap(), without);
        assert!(set_group(EXAMPLE, "tablet", Some("home")).is_err());
        assert!(set_group(EXAMPLE, "laptop", Some("Home")).is_err());
        assert!(add(EXAMPLE, "tablet", KEY, Some("")).is_err());
    }

    #[test]
    fn changes_only_the_hostname() {
        let named = set_hostname(EXAMPLE, "laptop", Some("pc")).unwrap();
        let peers = Config::parse(&named).unwrap().peers;
        assert_eq!(peers[0].hostname.as_deref(), Some("pc"));
        assert_eq!(peers[1].hostname, None);
        assert_eq!(set_hostname(&named, "laptop", None).unwrap(), EXAMPLE);
        assert!(set_hostname(EXAMPLE, "laptop", Some("a.b")).is_err());
        assert!(set_hostname(EXAMPLE, "tablet", Some("pc")).is_err());

        // Joining a group in which the name is taken fails.
        let text = set_hostname(&named, "phone", Some("pc")).unwrap();
        let text = set_group(&text, "laptop", Some("home")).unwrap();
        assert!(set_group(&text, "phone", Some("home")).is_err());
        assert!(set_group(&text, "phone", Some("work")).is_ok());
    }

    #[test]
    fn renames_and_removes_whole_groups() {
        let (text, _) = add(EXAMPLE, "tablet", KEY, Some("work")).unwrap();
        let text = set_group(&text, "laptop", Some("home")).unwrap();
        let text = set_group(&text, "phone", Some("home")).unwrap();
        let groups = |text: &str| -> Vec<Option<String>> {
            let peers = Config::parse(text).unwrap().peers;
            peers.into_iter().map(|peer| peer.group).collect()
        };
        let some = |name: &str| Some(name.to_owned());

        let (renamed, members) = change_group(&text, "home", Some("family")).unwrap();
        assert_eq!(members, ["laptop", "phone"]);
        assert_eq!(
            groups(&renamed),
            [some("family"), some("family"), some("work")]
        );
        let (removed, _) = change_group(&text, "home", None).unwrap();
        assert_eq!(groups(&removed), [None, None, some("work")]);

        for (old, new) in [
            ("home", Some("work")),
            ("home", Some("home")),
            ("home", Some("Bad")),
            ("missing", Some("new")),
            ("missing", None),
        ] {
            assert!(change_group(&text, old, new).is_err(), "{old} {new:?}");
        }
    }

    #[test]
    fn adds_the_first_peer() {
        let (text, _) = EXAMPLE.split_once("# Example keys").unwrap();
        assert_eq!(addresses(text), ["10.77.0.2/32", "fd77::2/128"]);
    }

    #[test]
    fn skips_used_blocks_and_reports_a_full_network() {
        let block = EXAMPLE.replace("fd77::3/128", "fd77::/127");
        assert!(Config::parse(&block).is_err(), "includes the gateway");
        let block = EXAMPLE.replace("fd77::3/128", "fd77::4/126");
        assert_eq!(addresses(&block)[1], "fd77::3/128");
        let block = block.replace("fd77::2/128", "fd77::2/127");
        assert_eq!(addresses(&block)[1], "fd77::8/128");
        let full = EXAMPLE.replace("10.77.0.1/24", "10.77.0.1/30");
        let full = full.replace("10.77.0.3/32", "10.77.0.0/32");
        let error = add(&full, "tablet", KEY, None).unwrap_err();
        assert!(format!("{error:#}").contains("no address is left"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(add(EXAMPLE, "laptop", KEY, None).is_err());
        assert!(add(EXAMPLE, "tablet", "abc", None).is_err());
        let config = Config::parse(EXAMPLE).unwrap();
        assert!(add(EXAMPLE, "tablet", &config.peers[0].public_key, None).is_err());
    }

    #[test]
    fn client_configuration_is_complete() {
        let config = Config::parse(EXAMPLE).unwrap();
        let text = client_config(&config, KEY, &config.peers[0].allowed_ips).unwrap();
        let client: toml::Table = text.parse().unwrap();
        assert_eq!(
            client["peer"]["endpoint"].as_str(),
            Some("203.0.113.10:51820")
        );
        assert_eq!(client["dns"]["servers"][1].as_str(), Some("fd77::1"));
        assert_eq!(
            client["interface"]["addresses"][0].as_str(),
            Some("10.77.0.2/32")
        );
    }
}
