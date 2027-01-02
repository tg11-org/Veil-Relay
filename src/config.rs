//! The versioned `relay.toml` configuration and its validation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Relay configuration (relay.toml), schema version 1")]
pub struct Config {
    /// Must be 1.
    pub schema_version: u32,
    pub interface: Interface,
    #[serde(default)]
    pub egress: Egress,
    #[serde(default)]
    pub services: Services,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub names: Names,
    #[serde(default)]
    pub direct: Direct,
    #[serde(default)]
    pub inspect: Inspect,
    /// Clients that may connect. Every other client is ignored.
    #[serde(default, rename = "peer")]
    pub peers: Vec<Peer>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    /// Name of the tunnel interface, at most 15 characters.
    #[serde(default = "default_interface")]
    pub name: String,
    /// The gateway's address and network inside the tunnel, at most one for
    /// IPv4 and one for IPv6.
    #[schemars(with = "Vec<String>")]
    pub addresses: Vec<IpNet>,
    #[serde(default = "default_port")]
    pub listen_port: u16,
    /// Public IP address and port of this gateway. `veilrelay peer add` writes
    /// it into client configurations. A host name does not work there, because
    /// a client has no DNS before it is connected.
    #[schemars(with = "Option<String>")]
    pub public_endpoint: Option<SocketAddr>,
    /// File that holds the WireGuard private key. Keys never go in this file.
    pub private_key_file: PathBuf,
}

fn default_interface() -> String {
    "veilrelay0".into()
}

fn default_port() -> u16 {
    51820
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Egress {
    /// Network interface for outgoing traffic. Uses the default route when unset.
    pub interface: Option<String>,
    /// Translate client IPv4 addresses to the gateway's address.
    pub nat_ipv4: bool,
    /// Translate client IPv6 addresses. Not needed with routed IPv6 prefixes.
    pub nat_ipv6: bool,
    /// Let all clients reach each other. To allow it only between some clients,
    /// give those a `group` instead.
    pub peer_to_peer: bool,
    /// Let clients reach private networks behind the gateway, such as a home
    /// network. Cloud metadata services use such addresses too.
    pub allow_private_destinations: bool,
}

/// Ports on the gateway itself that clients may reach through the tunnel.
/// Everything else on the gateway is closed to them.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Services {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
}

impl Default for Services {
    /// DNS, for Umbra.
    fn default() -> Self {
        Self {
            tcp: vec![53],
            udp: vec![53],
        }
    }
}

impl Default for Egress {
    fn default() -> Self {
        Self {
            interface: None,
            nat_ipv4: true,
            nat_ipv6: true,
            peer_to_peer: false,
            allow_private_destinations: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub max_peers: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_peers: 64 }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Names {
    /// Where to write the clients' host names for Umbra (`device_names.file` in
    /// umbra.toml). The directory has to exist. Not written when unset.
    pub file: Option<PathBuf>,
}

/// Direct paths between devices of the same group, for `veilrelay direct`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Direct {
    /// Tell devices of a group where the others are, if both ask for it. They
    /// then learn each other's public address.
    pub enabled: bool,
    /// TCP port on the gateway's tunnel addresses.
    pub port: u16,
}

impl Default for Direct {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 7765,
        }
    }
}

/// Watching the traffic of single clients, for `veilrelay inspect`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Inspect {
    /// Allow `veilrelay inspect start`. Nothing is watched before that.
    pub enabled: bool,
    /// Names of the clients that can open the page with the log, if they know
    /// its password. Without any, only the gateway itself can.
    pub viewers: Vec<String>,
    /// TCP port of mitmproxy on the gateway's tunnel addresses.
    pub proxy_port: u16,
    /// TCP port of the page with the log.
    pub page_port: u16,
}

impl Default for Inspect {
    fn default() -> Self {
        Self {
            enabled: false,
            viewers: Vec::new(),
            proxy_port: 7766,
            page_port: 7767,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    /// WireGuard public key, in base64.
    pub public_key: String,
    /// Addresses this client may use inside the tunnel.
    #[schemars(with = "Vec<String>")]
    pub allowed_ips: Vec<IpNet>,
    /// Clients in the same group can reach each other. A client without a
    /// group can reach no other client.
    #[serde(default)]
    pub group: Option<String>,
    /// Short name under which the clients of the same group find this one in
    /// DNS. "phone" becomes phone.veil. Two groups can use the same name.
    #[serde(default)]
    pub hostname: Option<String>,
}

impl Config {
    /// The tunnel addresses of each group's clients.
    pub fn groups(&self) -> BTreeMap<&str, Vec<IpNet>> {
        let mut groups: BTreeMap<&str, Vec<IpNet>> = BTreeMap::new();
        for peer in &self.peers {
            if let Some(group) = &peer.group {
                groups.entry(group).or_default().extend(&peer.allowed_ips);
            }
        }
        groups
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid configuration {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Version {
            schema_version: Option<u32>,
        }
        let version: Version = toml::from_str(text)?;
        match version.schema_version {
            Some(SCHEMA_VERSION) => {}
            Some(other) => bail!(
                "schema_version {other} is not supported; this build supports {SCHEMA_VERSION}"
            ),
            None => bail!("schema_version is missing; set it to {SCHEMA_VERSION}"),
        }
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        let interface = &self.interface;
        check_interface_name(&interface.name)?;
        if let Some(name) = &self.egress.interface {
            check_interface_name(name).context("egress.interface")?;
            ensure!(
                *name != interface.name,
                "egress.interface cannot be the tunnel interface"
            );
        }
        ensure!(interface.listen_port != 0, "interface.listen_port is 0");
        if let Some(endpoint) = interface.public_endpoint {
            ensure!(
                endpoint.port() != 0 && !endpoint.ip().is_unspecified(),
                "interface.public_endpoint needs the gateway's public address and port"
            );
        }
        ensure!(
            !self.services.tcp.contains(&0) && !self.services.udp.contains(&0),
            "services contains port 0"
        );
        ensure!(self.direct.port != 0, "direct.port is 0");
        let (proxy, page) = (self.inspect.proxy_port, self.inspect.page_port);
        for port in [proxy, page] {
            // An open port for all clients would open the log to all of them.
            ensure!(
                port != 0
                    && proxy != page
                    && !self.services.tcp.contains(&port)
                    && self.direct.port != port,
                "inspect.proxy_port and inspect.page_port need ports that nothing else uses"
            );
        }
        ensure!(
            interface.private_key_file.is_absolute(),
            "interface.private_key_file must be an absolute path"
        );
        ensure!(
            self.names.file.as_ref().is_none_or(|f| f.is_absolute()),
            "names.file must be an absolute path"
        );
        let v4 = interface.addresses.iter().filter(|a| a.addr().is_ipv4());
        let v4 = v4.count();
        ensure!(
            !interface.addresses.is_empty() && v4 <= 1 && interface.addresses.len() - v4 <= 1,
            "interface.addresses needs one IPv4 address, one IPv6 address, or one of each"
        );
        ensure!(
            self.peers.len() <= self.limits.max_peers,
            "{} peers are configured, but limits.max_peers is {}",
            self.peers.len(),
            self.limits.max_peers
        );
        self.validate_peers()
    }

    /// Overlapping addresses would let one client receive another's traffic.
    fn validate_peers(&self) -> Result<()> {
        let mut names = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut hostnames = BTreeSet::new();
        let mut assigned: Vec<(&IpNet, &str)> = Vec::new();
        for peer in &self.peers {
            let name = peer.name.as_str();
            ensure!(!name.is_empty(), "a peer has an empty name");
            ensure!(names.insert(name), "peer name {name:?} is used twice");
            check_key(&peer.public_key).with_context(|| format!("peer {name:?} public_key"))?;
            ensure!(
                keys.insert(&peer.public_key),
                "peer {name:?} has the same public key as another peer"
            );
            if let Some(group) = &peer.group {
                check_group(group).with_context(|| format!("peer {name:?} group"))?;
            }
            if let Some(hostname) = &peer.hostname {
                check_hostname(hostname).with_context(|| format!("peer {name:?} hostname"))?;
                if let Some(group) = &peer.group {
                    ensure!(
                        hostnames.insert((group, hostname)),
                        "another client in group {group:?} already has the hostname {hostname:?}"
                    );
                }
            }
            ensure!(
                !peer.allowed_ips.is_empty(),
                "peer {name:?} has no allowed_ips"
            );
            for net in &peer.allowed_ips {
                ensure!(
                    self.interface
                        .addresses
                        .iter()
                        .any(|own| own.trunc().contains(net)),
                    "peer {name:?} address {net} is outside the tunnel network"
                );
                ensure!(
                    !self
                        .interface
                        .addresses
                        .iter()
                        .any(|own| net.contains(&own.addr())),
                    "peer {name:?} address {net} includes the gateway's own address"
                );
                for (other, owner) in &assigned {
                    ensure!(
                        !(net.contains(*other) || other.contains(net)),
                        "peer {name:?} address {net} overlaps {other} of peer {owner:?}"
                    );
                }
                assigned.push((net, name));
            }
        }
        Ok(())
    }
}

/// Linux limits interface names to 15 bytes.
pub fn check_interface_name(name: &str) -> Result<()> {
    ensure!(
        (1..=15).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "interface name {name:?} must be 1 to 15 letters, digits, '-', '_' or '.'"
    );
    Ok(())
}

/// Lowercase only, so that "Home" and "home" cannot become two groups.
pub fn check_group(name: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !name.starts_with('-'),
        "group name {name:?} must be 1 to 32 lowercase letters, digits or '-', \
         and cannot start with '-'"
    );
    Ok(())
}

/// One part of a DNS name, and lowercase only, like group names.
pub fn check_hostname(name: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !name.starts_with('-')
            && !name.ends_with('-'),
        "hostname {name:?} must be 1 to 32 lowercase letters, digits or '-', \
         and cannot start or end with '-'"
    );
    Ok(())
}

/// Checks that the text is the canonical base64 form of 32 bytes.
pub fn check_key(key: &str) -> Result<()> {
    let body = key.strip_suffix('=').unwrap_or_default();
    ensure!(
        body.len() == 43
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
            // The last character carries only 4 bits, so its low 2 bits are 0.
            && body.ends_with(|c| "AEIMQUYcgkosw048".contains(c)),
        "not a WireGuard key (expected 44 base64 characters)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config/relay.toml");

    fn error_after(from: &str, to: &str) -> String {
        assert!(EXAMPLE.contains(from), "{from}");
        format!(
            "{:#}",
            Config::parse(&EXAMPLE.replace(from, to)).unwrap_err()
        )
    }

    #[test]
    fn example_is_valid() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.peers.len(), 2);
        assert!(!config.egress.peer_to_peer);
    }

    #[test]
    fn peers_cannot_take_each_others_addresses() {
        assert!(error_after("10.77.0.3/32", "10.77.0.2/32").contains("overlaps"));
        assert!(error_after("10.77.0.3/32", "10.77.0.2/31").contains("overlaps"));
        assert!(error_after("10.77.0.3/32", "10.77.0.1/32").contains("gateway"));
        assert!(error_after("10.77.0.3/32", "0.0.0.0/0").contains("outside"));
        assert!(error_after("10.77.0.3/32", "10.78.0.3/32").contains("outside"));
    }

    #[test]
    fn peers_are_distinct() {
        assert!(error_after("\"phone\"", "\"laptop\"").contains("twice"));
        let config = Config::parse(EXAMPLE).unwrap();
        let (first, second) = (&config.peers[0].public_key, &config.peers[1].public_key);
        assert!(error_after(second, first).contains("same public key"));
        assert!(error_after(second, "abc").contains("not a WireGuard key"));
    }

    #[test]
    fn rejects_bad_values() {
        assert!(error_after("schema_version = 1", "schema_version = 2").contains("not supported"));
        assert!(error_after("max_peers = 64", "max_peers = 1").contains("max_peers"));
        assert!(error_after("max_peers", "max_peer").contains("max_peer"));
        assert!(error_after("\"veilrelay0\"", "\"x;reboot\"").contains("interface name"));
        for ports in ["tcp = [53, 7767]", "tcp = [7766]"] {
            assert!(error_after("tcp = [53]", ports).contains("nothing else uses"));
        }
    }

    #[test]
    fn groups_collect_the_addresses_of_their_clients() {
        assert!(Config::parse(EXAMPLE).unwrap().groups().is_empty());
        let group = |name: &str| format!("[[peer]]\ngroup = \"{name}\"");
        let config = Config::parse(&EXAMPLE.replace("[[peer]]", &group("home"))).unwrap();
        let groups = config.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups["home"].len(), 4);
        for bad in ["", "Home", "-home", "a b", "x\\\" accept", &"a".repeat(33)] {
            let error = error_after(
                "name = \"laptop\"",
                &format!("name = \"laptop\"\ngroup = \"{bad}\""),
            );
            assert!(error.contains("group name"), "{error}");
        }
    }

    #[test]
    fn hostnames_are_unique_in_a_group() {
        let with = |name: &str, group: &str, hostname: &str| {
            format!("name = \"{name}\"\ngroup = \"{group}\"\nhostname = \"{hostname}\"")
        };
        let laptop = EXAMPLE.replace("name = \"laptop\"", &with("laptop", "home", "pc"));
        let both = |group: &str, hostname: &str| {
            Config::parse(&laptop.replace("name = \"phone\"", &with("phone", group, hostname)))
        };
        both("home", "phone").unwrap();
        both("work", "pc").unwrap();
        let error = format!("{:#}", both("home", "pc").unwrap_err());
        assert!(error.contains("already has the hostname"), "{error}");
        for bad in ["", "Phone", "-a", "a-", "a.b", "a_b", &"a".repeat(33)] {
            assert!(both("home", bad).is_err(), "{bad:?}");
        }
        assert!(error_after("# file = \"/run", "file = \"run").contains("absolute"));
    }

    #[test]
    fn published_schema_is_current() {
        let generated = serde_json::to_string_pretty(&schemars::schema_for!(Config)).unwrap();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/config/relay.v1.schema.json");
        if std::env::var_os("UPDATE_SCHEMA").is_some() {
            std::fs::write(path, generated + "\n").unwrap();
            return;
        }
        let published = std::fs::read_to_string(path).unwrap().replace('\r', "");
        assert!(
            published.trim_end() == generated,
            "the published schema is stale; run: UPDATE_SCHEMA=1 cargo test"
        );
    }
}
