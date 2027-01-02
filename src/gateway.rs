//! Starts, updates, stops and reports the gateway.
//!
//! The kernel does all the work after `up`: WireGuard authenticates and
//! decrypts, and nftables decides what may pass. No Relay process keeps
//! running.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::{Config, check_interface_name};
use crate::direct;
use crate::firewall;
use crate::inspect;
use crate::sys;

/// In /run, because a restart of the system also clears what this describes.
const STATE_DIR: &str = "/run/veilrelay";
const STATE_FILE: &str = "/run/veilrelay/state.json";
/// Where the clients were when the gateway stopped. Unlike the state, it has to
/// survive a restart of the system.
const PLACES_DIR: &str = "/var/lib/veilrelay";
const PLACES_FILE: &str = "/var/lib/veilrelay/places.json";
/// Afterwards, most clients have connected again or are somewhere else.
const PLACES_LIFETIME: Duration = Duration::from_secs(600);
/// WireGuard renews a session in use every 2 minutes and drops it after 3.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(180);

#[derive(Debug, Serialize, Deserialize)]
struct State {
    interface: String,
    addresses: Vec<IpNet>,
    /// Kernel settings before Relay changed them, in the order of the changes.
    sysctls: Vec<(String, String)>,
}

impl State {
    fn load() -> Result<Option<Self>> {
        match fs::read_to_string(STATE_FILE) {
            Ok(text) => Ok(Some(
                serde_json::from_str(&text).with_context(|| format!("{STATE_FILE} is damaged"))?,
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("cannot read {STATE_FILE}")),
        }
    }

    fn save(&self) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let save = || -> io::Result<()> {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(STATE_DIR)?;
            let staged = Path::new(STATE_FILE).with_extension("new");
            fs::write(&staged, serde_json::to_string(self)?)?;
            fs::rename(&staged, STATE_FILE)
        };
        save().with_context(|| format!("cannot save {STATE_FILE}"))
    }
}

/// The places of the clients that were connected when the gateway stopped.
///
/// A client does not notice a restart. It keeps using a session that the new
/// gateway cannot read: for 15 seconds if it sends something, and for up to 2
/// minutes if it only waits. So the gateway connects to the clients instead.
#[derive(Debug, Serialize, Deserialize)]
struct Places {
    saved: SystemTime,
    clients: BTreeMap<String, SocketAddr>,
}

impl Places {
    fn save(interface: &str) -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let places = Self {
            saved: SystemTime::now(),
            clients: direct::connected(interface)?,
        };
        let save = || -> io::Result<()> {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(PLACES_DIR)?;
            let file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(PLACES_FILE)?;
            serde_json::to_writer(file, &places)?;
            Ok(())
        };
        save().with_context(|| format!("cannot save {PLACES_FILE}"))
    }

    /// Also removes the file, because where clients are is private.
    fn take() -> BTreeMap<String, SocketAddr> {
        let text = fs::read_to_string(PLACES_FILE).unwrap_or_default();
        let _ = fs::remove_file(PLACES_FILE);
        serde_json::from_str::<Self>(&text)
            .ok()
            .filter(|places| {
                places
                    .saved
                    .elapsed()
                    .is_ok_and(|age| age < PLACES_LIFETIME)
            })
            .map(|places| places.clients)
            .unwrap_or_default()
    }
}

/// Starts a handshake with each of these clients at once.
fn reconnect(config: &Config, places: &BTreeMap<String, SocketAddr>) -> Result<()> {
    let mut arguments = vec!["set".to_owned(), config.interface.name.clone()];
    for peer in &config.peers {
        if let Some(place) = places.get(&peer.public_key) {
            let place = place.to_string();
            // Turning the keepalive on sends a packet, which needs a session.
            for words in [
                ["endpoint", &place],
                ["persistent-keepalive", "25"],
                ["persistent-keepalive", "off"],
            ] {
                arguments.extend(["peer", &peer.public_key].map(str::to_owned));
                arguments.extend(words.map(str::to_owned));
            }
        }
    }
    if arguments.len() > 2 {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        sys::run("wg", &arguments)?;
    }
    Ok(())
}

pub fn require_root() -> Result<()> {
    ensure!(sys::is_root(), "this command needs root; run it with sudo");
    Ok(())
}

pub fn is_running() -> Result<bool> {
    Ok(State::load()?.is_some())
}

/// The interfaces that lead to the internet, one for each address family
/// unless one is configured.
fn egress_interfaces(config: &Config) -> Result<BTreeSet<String>> {
    if let Some(name) = &config.egress.interface {
        ensure!(
            sys::interface_exists(name),
            "egress.interface {name} does not exist"
        );
        return Ok([name.clone()].into());
    }
    let mut found = BTreeSet::new();
    for family in ["-4", "-6"] {
        let routes = sys::run("ip", &["-j", family, "route", "show", "default"])?;
        // Some versions print nothing at all when there is no route.
        let routes: serde_json::Value = match routes.trim() {
            "" => continue,
            text => serde_json::from_str(text).context("cannot read the output of ip")?,
        };
        // The first route has the best metric.
        if let Some(name) = routes[0]["dev"].as_str() {
            check_interface_name(name)?;
            found.insert(name.to_owned());
        }
    }
    ensure!(
        !found.is_empty(),
        "there is no default route; set egress.interface"
    );
    ensure!(
        !found.contains(&config.interface.name),
        "the default route uses the tunnel itself; set egress.interface"
    );
    Ok(found)
}

struct Prepared {
    key: String,
    egress: BTreeSet<String>,
}

/// Checks everything that can be checked without changing anything.
fn preflight(config: &Config) -> Result<Prepared> {
    require_root()?;
    for (program, package) in [
        ("wg", "wireguard-tools"),
        ("nft", "nftables"),
        ("ip", "iproute2"),
    ] {
        ensure!(
            crate::host::in_path(program),
            "{program} was not found; install {package}"
        );
    }
    let key = sys::read_private_key(&config.interface.private_key_file)?;
    if has_family(config, false) {
        ensure!(
            sys::read_sysctl("net/ipv6/conf/all/disable_ipv6").is_ok_and(|v| v == "0"),
            "IPv6 is disabled on this system; remove the IPv6 address from interface.addresses"
        );
    }
    let egress = egress_interfaces(config)?;
    firewall::check(config, &egress)?;
    Ok(Prepared { key, egress })
}

fn has_family(config: &Config, v4: bool) -> bool {
    let mut addresses = config.interface.addresses.iter();
    addresses.any(|address| address.addr().is_ipv4() == v4)
}

/// Starts the gateway. If any step fails, all changes are undone.
pub fn up(config: &Config) -> Result<()> {
    let prepared = preflight(config)?;
    ensure!(
        State::load()?.is_none(),
        "already running; run \"veilrelay reload\" to apply a changed configuration"
    );
    ensure!(
        !sys::interface_exists(&config.interface.name),
        "a network interface named {} already exists",
        config.interface.name
    );
    start(config, &prepared).map_err(|error| match down() {
        Ok(()) => error.context("the gateway could not be started; all changes were undone"),
        Err(undo) => error.context(format!(
            "the gateway could not be started, and undoing the changes failed too ({undo:#})"
        )),
    })
}

/// The kernel settings that forwarding needs, in the order to change them.
fn forwarding(config: &Config, egress: &BTreeSet<String>) -> Result<Vec<(String, &'static str)>> {
    let mut wanted = Vec::new();
    if has_family(config, true) {
        wanted.push(("net/ipv4/ip_forward".to_owned(), "1"));
    }
    if has_family(config, false) {
        // With forwarding, the kernel ignores router advertisements unless
        // accept_ra is 2, and the gateway would lose its own IPv6 route.
        for interface in egress {
            // "/" as the separator, because interface names can contain dots.
            let path = format!("net/ipv6/conf/{interface}/accept_ra");
            if sys::read_sysctl(&path)? == "1" {
                wanted.push((path, "2"));
            }
        }
        wanted.push(("net/ipv6/conf/all/forwarding".to_owned(), "1"));
    }
    Ok(wanted)
}

fn start(config: &Config, prepared: &Prepared) -> Result<()> {
    let interface = &config.interface;
    let name = interface.name.as_str();

    let wanted = forwarding(config, &prepared.egress)?;
    let mut state = State {
        interface: name.to_owned(),
        addresses: interface.addresses.clone(),
        sysctls: Vec::new(),
    };
    for (path, value) in &wanted {
        let current = sys::read_sysctl(path)?;
        if current != *value {
            state.sysctls.push((path.clone(), current));
        }
    }
    state.save()?;

    // The rules come first, so there is no moment without restrictions.
    firewall::apply(config, &prepared.egress)?;
    for (path, value) in &wanted {
        sys::write_sysctl(path, value)?;
    }
    sys::run("ip", &["link", "add", name, "type", "wireguard"])?;
    sys::run_with_input(
        "wg",
        &["setconf", name, "/dev/stdin"],
        &wireguard(config, &prepared.key),
    )?;
    for address in &interface.addresses {
        sys::run("ip", &["address", "add", &address.to_string(), "dev", name])?;
    }
    sys::run("ip", &["link", "set", name, "mtu", "1420", "up"])
        .map(drop)
        .with_context(|| {
            format!(
                "cannot open UDP port {}; another program may use it",
                interface.listen_port
            )
        })?;
    if let Err(error) = reconnect(config, &Places::take()) {
        // They connect by themselves, only later.
        eprintln!("veilrelay: clients need up to 2 minutes to connect again: {error:#}");
    }
    Ok(())
}

/// Applies a changed configuration. Unchanged clients stay connected.
pub fn reload(config: &Config) -> Result<()> {
    let prepared = preflight(config)?;
    let state = State::load()?.context("not running; run \"veilrelay up\"")?;
    ensure!(
        state.interface == config.interface.name && state.addresses == config.interface.addresses,
        "interface.name and interface.addresses cannot change while the gateway runs; \
         run \"veilrelay down\" and \"veilrelay up\""
    );
    // First, so that removed clients lose access even if the rules fail.
    sys::run_with_input(
        "wg",
        &["syncconf", &config.interface.name, "/dev/stdin"],
        &wireguard(config, &prepared.key),
    )?;
    firewall::apply(config, &prepared.egress)?;
    inspect::forget_removed(config)
}

fn wireguard(config: &Config, key: &str) -> String {
    let mut text = format!(
        "[Interface]\nPrivateKey = {key}\nListenPort = {}\n",
        config.interface.listen_port
    );
    for peer in &config.peers {
        let allowed: Vec<_> = peer.allowed_ips.iter().map(ToString::to_string).collect();
        text.push_str(&format!(
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n",
            peer.public_key,
            allowed.join(", ")
        ));
    }
    text
}

/// Stops the gateway and restores the kernel settings. Parts that are missing
/// are skipped, so that this also cleans up after an incomplete start.
pub fn down() -> Result<()> {
    require_root()?;
    let state = State::load()?.context("not running")?;
    if sys::interface_exists(&state.interface) {
        if let Err(error) = Places::save(&state.interface) {
            eprintln!("veilrelay: after a restart, clients connect more slowly: {error:#}");
        }
        sys::run("ip", &["link", "delete", &state.interface])?;
    }
    for (path, value) in state.sysctls.iter().rev() {
        sys::write_sysctl(path, value)?;
    }
    inspect::stop_watching()?;
    firewall::remove()?;
    fs::remove_file(STATE_FILE).with_context(|| format!("cannot remove {STATE_FILE}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    Stopped,
    Running,
    /// The interface or the firewall rules are missing.
    Damaged,
}

/// Deliberately without the client's network address, which says where the
/// client is. `wg show` has it, for solving connection problems.
#[derive(Debug, Serialize)]
pub struct PeerStatus {
    pub name: String,
    pub group: Option<String>,
    pub hostname: Option<String>,
    pub connected: bool,
    pub seconds_since_handshake: Option<u64>,
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub state: Phase,
    pub interface: Option<String>,
    pub peers: Vec<PeerStatus>,
}

pub fn status(config: &Config) -> Result<Status> {
    require_root()?;
    let mut status = Status {
        state: Phase::Stopped,
        interface: None,
        peers: Vec::new(),
    };
    let Some(state) = State::load()? else {
        return Ok(status);
    };
    if !firewall::is_active() || !sys::interface_exists(&state.interface) {
        status.state = Phase::Damaged;
        return Ok(status);
    }
    // Line 1 describes the interface and includes the private key. The others
    // are peers: key, preshared key, endpoint, allowed IPs, handshake, rx, tx.
    let dump = sys::run("wg", &["show", &state.interface, "dump"])?;
    for line in dump.lines().skip(1) {
        let fields: Vec<&str> = line.split('\t').collect();
        let number = |index: usize| {
            let field = fields.get(index).and_then(|text| text.parse::<u64>().ok());
            field.unwrap_or_default()
        };
        let age = (number(4) != 0).then(|| {
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH + Duration::from_secs(number(4)))
                .unwrap_or_default()
        });
        let configured = config.peers.iter().find(|p| p.public_key == fields[0]);
        status.peers.push(PeerStatus {
            name: configured.map_or("(not in the configuration)".into(), |p| p.name.clone()),
            group: configured.and_then(|p| p.group.clone()),
            hostname: configured.and_then(|p| p.hostname.clone()),
            connected: age.is_some_and(|age| age < SESSION_LIFETIME),
            seconds_since_handshake: age.map(|age| age.as_secs()),
            received_bytes: number(5),
            sent_bytes: number(6),
        });
    }
    status.peers.sort_by(|a, b| a.name.cmp(&b.name));
    status.interface = Some(state.interface);
    status.state = Phase::Running;
    Ok(status)
}
