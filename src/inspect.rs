//! Lets the operator watch the traffic of single, named clients with mitmproxy.
//! Off by default, and never for a client that was not named.
//!
//! mitmproxy runs as the service veilrelay-inspect, as a user of its own. Relay
//! starts it, and sends the connections of the watched clients through it. The
//! rules are in a table of their own, in which the kernel itself ends the
//! watching when the time is over. See docs/inspect.md.

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, chown};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};

use crate::config::{Config, Peer};
use crate::firewall::{PRIVATE_V4, PRIVATE_V6, family};
use crate::gateway;
use crate::sys;

const TABLE: &str = "veilrelay_inspect";
const SERVICE: &str = "veilrelay-inspect.service";
/// The user of the service. Its connections must not reach private addresses.
const USER: &str = "veilrelay-inspect";
/// Given to the service as a systemd credential, because it has the password.
const SETTINGS_FILE: &str = "/run/veilrelay/inspect.json";
/// Tells veilrelay-inspect-outside whom it may look at. Not in /run/veilrelay,
/// because only root can read that.
const WATCHED_FILE: &str = "/run/veilrelay-watched.json";
/// Where mitmproxy listens, for its command line.
const ENVIRONMENT_FILE: &str = "/run/veilrelay/inspect.env";

#[derive(Debug, Serialize)]
pub struct Watched {
    pub name: String,
    pub seconds_left: u64,
}

#[derive(Debug, Serialize)]
pub struct Status {
    /// Whether mitmproxy runs. Its log stays readable after the watching ends.
    pub running: bool,
    pub watched: Vec<Watched>,
    /// Opens the log. Contains its password.
    pub page: Option<String>,
    /// Shows what an internet provider sees. Contains the password too.
    pub outside_page: Option<String>,
    /// Clients that can open the pages.
    pub viewers: Vec<String>,
}

fn set(v4: bool) -> &'static str {
    if v4 { "watched4" } else { "watched6" }
}

/// Connections to private addresses are not watched, such as those to the DNS
/// service of the gateway and to others in the client's group.
fn rules(config: &Config, user: u32) -> String {
    let tunnel = &config.interface.name;
    let port = config.inspect.proxy_port;
    let mut steer = String::new();
    let mut input = String::new();
    let mut forward = String::new();
    let mut output = String::new();
    for (v4, private) in [(true, PRIVATE_V4), (false, PRIVATE_V6)] {
        let ip = family(v4);
        let set = set(v4);
        let public = format!("iifname \"{tunnel}\" {ip} saddr @{set} {ip} daddr != {private}");
        steer +=
            &format!("    {public} fib daddr type != local meta l4proto tcp redirect to :{port}\n");
        // Also ends connections that are still open when the time is over.
        input += &format!(
            "    iifname \"{tunnel}\" {ip} saddr != @{set} tcp dport {port} reject with tcp reset\n"
        );
        // Connections from before the start would stay unseen. Programs open
        // them again. Without QUIC, they use TCP, which mitmproxy can read.
        forward += &format!("    {public} meta l4proto tcp reject with tcp reset\n");
        forward += &format!("    {public} udp dport 443 reject\n");
        // mitmproxy connects to where clients ask. It must not become a way
        // around the gateway's own rules.
        output += &format!("    meta skuid {user} ct state new {ip} daddr {private} reject\n");
    }
    format!(
        "table inet {TABLE}
flush table inet {TABLE}
table inet {TABLE} {{
  set watched4 {{ type ipv4_addr; flags timeout; }}
  set watched6 {{ type ipv6_addr; flags timeout; }}
  chain steer {{
    type nat hook prerouting priority dstnat; policy accept;
{steer}  }}
  chain input {{
    type filter hook input priority filter - 5; policy accept;
{input}  }}
  chain forward {{
    type filter hook forward priority filter - 6; policy accept;
{forward}  }}
  chain output {{
    type filter hook output priority filter; policy accept;
{output}    meta skuid {user} ct state new fib daddr type local reject
  }}
}}
"
    )
}

/// Adding before deleting makes the deletion work for a new address too.
fn watch(addresses: &[IpAddr], seconds: u64) -> String {
    let element = |action: &str, address: &IpAddr, options: &str| {
        let set = set(address.is_ipv4());
        format!("{action} element inet {TABLE} {set} {{ {address}{options} }}\n")
    };
    let time = format!(" timeout {seconds}s");
    addresses
        .iter()
        .flat_map(|address| {
            [
                element("add", address, &time),
                element("delete", address, ""),
                element("add", address, &time),
            ]
        })
        .collect()
}

fn load(script: &str) -> Result<()> {
    sys::run_with_input("nft", &["-f", "-"], script)
        .map(drop)
        .context("cannot change the rules for watching")
}

/// The single addresses of a client. A whole network has none.
fn addresses(peer: &Peer) -> impl Iterator<Item = IpAddr> + '_ {
    peer.allowed_ips
        .iter()
        .filter(|net| net.prefix_len() == net.max_prefix_len())
        .map(|net| net.addr())
}

fn watched_addresses() -> Result<Vec<(IpAddr, u64)>> {
    if !sys::succeeds("nft", &["list", "table", "inet", TABLE]) {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for v4 in [true, false] {
        let text = sys::run("nft", &["-j", "list", "set", "inet", TABLE, set(v4)])?;
        found.extend(parse_set(&text)?);
    }
    Ok(found)
}

fn parse_set(text: &str) -> Result<Vec<(IpAddr, u64)>> {
    let reply: Value = serde_json::from_str(text).context("cannot read the output of nft")?;
    let parts = reply["nftables"].as_array().into_iter().flatten();
    parts
        .filter_map(|part| part["set"]["elem"].as_array())
        .flatten()
        .map(|item| {
            let item = &item["elem"];
            let address = item["val"].as_str().and_then(|text| text.parse().ok());
            address
                .zip(item["expires"].as_u64())
                .context("cannot read the output of nft")
        })
        .collect()
}

/// Ends the watching of every address that no client has any more. Otherwise
/// the next client with that address would be watched.
pub fn forget_removed(config: &Config) -> Result<()> {
    let known: Vec<IpAddr> = config.peers.iter().flat_map(addresses).collect();
    let script: String = watched_addresses()?
        .iter()
        .filter(|(address, _)| !known.contains(address))
        .map(|(address, _)| {
            let set = set(address.is_ipv4());
            format!("delete element inet {TABLE} {set} {{ {address} }}\n")
        })
        .collect();
    if script.is_empty() {
        return Ok(());
    }
    load(&script)?;
    publish_watched(config)
}

/// Writes down who is watched, and until when.
fn publish_watched(config: &Config) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let found = watched_addresses()?;
    let devices: Vec<Value> = config
        .peers
        .iter()
        .flat_map(|peer| addresses(peer).map(move |address| (peer, address)))
        .filter_map(|(peer, address)| {
            let (_, left) = found.iter().find(|(watched, _)| *watched == address)?;
            Some(json!({ "name": peer.name, "address": address, "until": now + left }))
        })
        .collect();
    let group = sys::run("id", &["-g", USER])?;
    let text = json!({ "interface": config.interface.name, "devices": devices }).to_string();
    let staged = format!("{WATCHED_FILE}.new");
    let _ = fs::remove_file(&staged);
    write_private(&staged, &text)?;
    let publish = || -> Result<()> {
        chown(&staged, None, Some(group.trim().parse()?))?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o640))?;
        fs::rename(&staged, WATCHED_FILE)?;
        Ok(())
    };
    publish().with_context(|| format!("cannot write {WATCHED_FILE}"))
}

/// Creates a file that only root can read.
fn write_private(path: &str, text: &str) -> Result<()> {
    let save = || -> std::io::Result<()> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .write_all(text.as_bytes())
    };
    save().with_context(|| format!("cannot write {path}"))
}

/// Sends the traffic of all clients past mitmproxy again.
pub fn stop_watching() -> Result<()> {
    load(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n"))
}

fn service_runs() -> bool {
    sys::succeeds("systemctl", &["is-active", "--quiet", SERVICE])
}

fn write_settings(config: &Config) -> Result<()> {
    let mut random = [0; 24];
    fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    let password: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let addresses: Vec<IpAddr> = config
        .interface
        .addresses
        .iter()
        .map(|net| net.addr())
        .collect();
    let settings = json!({
        "address": addresses[0],
        "page_port": config.inspect.page_port,
        "password": password,
        "relay": config.interface.public_endpoint,
    });
    let modes: Vec<String> = addresses
        .iter()
        .map(|address| {
            // mitmproxy splits this at the last colon, and would take brackets
            // around an IPv6 address as a part of it.
            format!("--mode=transparent@{address}:{}", config.inspect.proxy_port)
        })
        .collect();
    let environment = format!("LISTEN={}\n", modes.join(" "));
    for (path, text) in [
        (SETTINGS_FILE, settings.to_string()),
        (ENVIRONMENT_FILE, environment),
    ] {
        let _ = fs::remove_file(path);
        write_private(path, &text)?;
    }
    Ok(())
}

fn remove_settings() {
    for path in [SETTINGS_FILE, ENVIRONMENT_FILE, WATCHED_FILE] {
        let _ = fs::remove_file(path);
    }
}

pub fn start(config: &Config, name: &str, minutes: u32) -> Result<Status> {
    gateway::require_root()?;
    ensure!(
        config.inspect.enabled,
        "watching is turned off; set enabled = true under [inspect] in relay.toml, \
         and run \"veilrelay reload\""
    );
    ensure!(gateway::is_running()?, "the gateway is not running");
    let peer = config.peers.iter().find(|peer| peer.name == name);
    let peer = peer.with_context(|| format!("there is no client named {name:?}"))?;
    let addresses: Vec<IpAddr> = addresses(peer).collect();
    ensure!(
        addresses.len() == peer.allowed_ips.len(),
        "{name} has a whole network, and only clients with single addresses can be watched"
    );
    let user = sys::run("id", &["-u", USER])
        .with_context(|| format!("the user {USER} is missing; see docs/inspect.md"))?;
    let user: u32 = user
        .trim()
        .parse()
        .context("cannot read the output of id")?;

    if !service_runs() {
        // The rules come first, so that the service is never without limits.
        stop_watching()?;
        load(&rules(config, user))?;
        write_settings(config)?;
        publish_watched(config)?;
        // Waits until mitmproxy accepts connections.
        if let Err(error) = sys::run("systemctl", &["start", SERVICE]) {
            let _ = stop_watching();
            remove_settings();
            return Err(error.context(format!(
                "mitmproxy did not start, and nothing is watched; \
                 \"journalctl -u {SERVICE}\" says why"
            )));
        }
    }
    load(&(rules(config, user) + &watch(&addresses, u64::from(minutes) * 60)))?;
    publish_watched(config)?;
    status(config)
}

/// For when the gateway stops. systemd stops the services then, and starts them
/// again after a restart of the gateway. Without these files, they do not start.
/// Otherwise they would run without limits, and go on looking at the client.
pub fn forget() -> Result<()> {
    stop_watching()?;
    remove_settings();
    Ok(())
}

/// Ends the watching. Without `keep_log`, also deletes the log.
pub fn stop(keep_log: bool) -> Result<()> {
    gateway::require_root()?;
    if keep_log && service_runs() {
        // The rules stay, because they also limit mitmproxy itself.
        let _ = fs::remove_file(WATCHED_FILE);
        return load(&format!(
            "table inet {TABLE}\n\
             flush set inet {TABLE} watched4\n\
             flush set inet {TABLE} watched6\n"
        ));
    }
    // First, so that the watched clients do not lose their connection.
    stop_watching()?;
    if service_runs() {
        sys::run("systemctl", &["stop", SERVICE])?;
    }
    remove_settings();
    Ok(())
}

pub fn status(config: &Config) -> Result<Status> {
    gateway::require_root()?;
    let running = service_runs();
    let found = watched_addresses()?;
    let watched = config.peers.iter().filter_map(|peer| {
        let left = found
            .iter()
            .filter(|(address, _)| addresses(peer).any(|own| own == *address))
            .map(|(_, seconds)| *seconds)
            .max()?;
        Some(Watched {
            name: peer.name.clone(),
            seconds_left: left,
        })
    });
    Ok(Status {
        running,
        watched: watched.collect(),
        page: page("").filter(|_| running),
        outside_page: page("outside").filter(|_| running),
        viewers: viewers(config).map(|peer| peer.name.clone()).collect(),
    })
}

/// None if nothing was started, or if the gateway stopped since then.
fn page(path: &str) -> Option<String> {
    let text = fs::read_to_string(SETTINGS_FILE).ok()?;
    let settings: Value = serde_json::from_str(&text).ok()?;
    let host: IpAddr = settings["address"].as_str()?.parse().ok()?;
    let port = settings["page_port"].as_u64().unwrap_or_default();
    let place = SocketAddr::new(host, u16::try_from(port).ok()?);
    let password = settings["password"].as_str().unwrap_or_default();
    Some(format!("http://{place}/{path}?token={password}"))
}

/// A viewer that was removed is no error, because the website can remove
/// clients, and could not do so otherwise.
pub fn viewers(config: &Config) -> impl Iterator<Item = &Peer> {
    let names = &config.inspect.viewers;
    config
        .peers
        .iter()
        .filter(|peer| names.contains(&peer.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_sets_of_nft() {
        let text = r#"{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {
            "family": "inet", "name": "watched4", "elem": [
                {"elem": {"val": "10.77.0.7", "timeout": 3600, "expires": 3590}}]}}]}"#;
        let found = parse_set(text).unwrap();
        assert_eq!(found, [("10.77.0.7".parse().unwrap(), 3590)]);
        let empty = r#"{"nftables": [{"set": {"name": "watched4"}}]}"#;
        assert!(parse_set(empty).unwrap().is_empty());
        assert!(parse_set(r#"{"nftables": [{"set": {"elem": ["x"]}}]}"#).is_err());
    }
}
