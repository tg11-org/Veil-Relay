//! Tells the devices of a group where the others are, so that they can connect
//! directly. Off by default. The devices decide themselves whether to use it.
//!
//! The protocol is defined in the Veil repository (docs/protocols/direct-paths.md).
//! WireGuard has already proven who asks: a source address belongs to one key.
//! Only devices that ask are ever mentioned to others.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::gateway::SESSION_LIFETIME;
use crate::sys;

const PROTOCOL_VERSION: u32 = 1;
const MAX_QUESTION: u64 = 16 * 1024;
const MAX_LOCAL: usize = 4;
const TIMEOUT: Duration = Duration::from_secs(5);
/// Connections at the same time, in total and from one device.
const MAX_CONNECTIONS: usize = 64;
const MAX_FROM_ONE: usize = 4;

#[derive(Debug, Deserialize)]
struct Question {
    version: u32,
    /// Where the device is in its home network.
    #[serde(default)]
    local: Vec<String>,
    /// Keys of the devices that it hears directly.
    #[serde(default)]
    heard: Vec<String>,
}

#[derive(Debug, PartialEq, Serialize)]
struct Answer {
    version: u32,
    /// Seconds until the device should ask again.
    interval: f64,
    devices: Vec<Device>,
}

#[derive(Debug, PartialEq, Serialize)]
struct Device {
    key: String,
    addresses: Vec<IpNet>,
    /// Where it may be reachable, best first.
    endpoints: Vec<SocketAddr>,
    /// Seconds until both use the direct path. None while they must not.
    direct_in: Option<f64>,
}

struct Report {
    time: Instant,
    local: Vec<SocketAddr>,
    heard: BTreeSet<String>,
}

struct Coordinator {
    interval: Duration,
    reports: BTreeMap<String, Report>,
    /// When both devices of a pair switch, with the smaller key first.
    switches: BTreeMap<(String, String), Instant>,
}

fn pair(one: &str, other: &str) -> (String, String) {
    let (first, second) = if one < other {
        (one, other)
    } else {
        (other, one)
    };
    (first.to_owned(), second.to_owned())
}

/// Only addresses of home networks. Otherwise a device could make the others
/// send packets to any address on the internet.
fn usable_local(text: &str, config: &Config) -> Option<SocketAddr> {
    let place: SocketAddrV4 = text.parse().ok()?;
    let ip = IpAddr::V4(*place.ip());
    let mut tunnel = config.interface.addresses.iter();
    (place.ip().is_private() && place.port() != 0 && !tunnel.any(|net| net.contains(&ip)))
        .then_some(place.into())
}

impl Coordinator {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            reports: BTreeMap::new(),
            switches: BTreeMap::new(),
        }
    }

    /// `connected` has the place from which the gateway receives each client.
    fn answer(
        &mut self,
        config: &Config,
        connected: &BTreeMap<String, SocketAddr>,
        source: IpAddr,
        question: &Question,
        now: Instant,
    ) -> Answer {
        let mut answer = Answer {
            version: PROTOCOL_VERSION,
            interval: self.interval.as_secs_f64(),
            devices: Vec::new(),
        };
        let fresh = 4 * self.interval;
        self.reports
            .retain(|_, report| now.duration_since(report.time) <= fresh);
        let me = config
            .peers
            .iter()
            .find(|peer| peer.allowed_ips.iter().any(|net| net.contains(&source)));
        let Some((me, group)) = me.and_then(|me| Some((me, me.group.as_ref()?))) else {
            return answer;
        };
        let own_key = me.public_key.as_str();
        let own_place = connected.get(own_key);
        let local = question.local.iter();
        let report = Report {
            time: now,
            local: local
                .filter_map(|text| usable_local(text, config))
                .take(MAX_LOCAL)
                .collect(),
            heard: config
                .peers
                .iter()
                .filter(|peer| question.heard.contains(&peer.public_key))
                .map(|peer| peer.public_key.clone())
                .collect(),
        };
        self.reports.insert(own_key.to_owned(), report);

        for other in &config.peers {
            let key = other.public_key.as_str();
            if key == own_key {
                continue;
            }
            let found = (other.group.as_ref() == Some(group))
                .then(|| Some((own_place?, connected.get(key)?, self.reports.get(key)?)))
                .flatten();
            let Some((own_place, place, report)) = found else {
                self.switches.remove(&pair(own_key, key));
                continue;
            };
            let mut endpoints = Vec::new();
            // Two devices behind the same router. Many routers do not pass
            // packets from the inside to their own public address.
            if place.ip() == own_place.ip() {
                endpoints.extend(&report.local);
            }
            endpoints.push(*place);
            answer.devices.push(Device {
                key: key.to_owned(),
                addresses: other.allowed_ips.clone(),
                endpoints,
                direct_in: self.direct_in(own_key, key, now),
            });
        }
        answer
    }

    /// WireGuard drops packets that arrive on a path which the receiver does
    /// not use for that address, so both have to switch at the same moment.
    fn direct_in(&mut self, one: &str, other: &str, now: Instant) -> Option<f64> {
        let hears = |a: &str, b: &str| self.reports.get(a).is_some_and(|r| r.heard.contains(b));
        let pair = pair(one, other);
        if !(hears(one, other) && hears(other, one)) {
            self.switches.remove(&pair);
            return None;
        }
        let switch = *self.switches.entry(pair).or_insert(now + 2 * self.interval);
        Some(switch.saturating_duration_since(now).as_secs_f64())
    }
}

/// Not "wg show dump", because that includes the private key.
fn connected(interface: &str) -> Result<BTreeMap<String, SocketAddr>> {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    let handshakes = sys::run("wg", &["show", interface, "latest-handshakes"])?;
    let active: BTreeSet<&str> = handshakes
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter(|(_, time)| {
            let time = Duration::from_secs(time.parse().unwrap_or(0));
            now.saturating_sub(time) < SESSION_LIFETIME
        })
        .map(|(key, _)| key)
        .collect();
    let endpoints = sys::run("wg", &["show", interface, "endpoints"])?;
    Ok(endpoints
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter(|(key, _)| active.contains(key))
        .filter_map(|(key, place)| Some((key.to_owned(), place.parse().ok()?)))
        .collect())
}

struct Shared {
    config: PathBuf,
    coordinator: Mutex<Coordinator>,
    connections: Mutex<BTreeMap<IpAddr, usize>>,
}

/// Counts a connection for as long as it exists.
struct Slot<'a>(&'a Shared, IpAddr);

impl<'a> Slot<'a> {
    fn take(shared: &'a Shared, source: IpAddr) -> Option<Self> {
        let mut open = shared
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let total: usize = open.values().sum();
        let own = open.entry(source).or_default();
        if total >= MAX_CONNECTIONS || *own >= MAX_FROM_ONE {
            return None;
        }
        *own += 1;
        Some(Self(shared, source))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let open = self.0.connections.lock();
        let mut open = open.unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = open.get_mut(&self.1) {
            *own -= 1;
            if *own == 0 {
                open.remove(&self.1);
            }
        }
    }
}

fn handle(shared: &Shared, stream: &TcpStream, source: IpAddr) -> Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut line = String::new();
    BufReader::new(stream.take(MAX_QUESTION)).read_line(&mut line)?;
    let question: Question = serde_json::from_str(&line).context("not a question")?;
    ensure!(
        question.version == PROTOCOL_VERSION,
        "unknown protocol version {}",
        question.version
    );
    // Read again each time, so that a change of a group works immediately.
    let config = Config::load(&shared.config)?;
    let connected = connected(&config.interface.name)?;
    let answer = shared
        .coordinator
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .answer(&config, &connected, source, &question, Instant::now());
    let mut text = serde_json::to_string(&answer)?;
    text.push('\n');
    let mut stream = stream;
    stream.write_all(text.as_bytes())?;
    Ok(())
}

/// Runs until it is stopped. An error means no answer, and the devices then
/// use the gateway.
pub fn serve(path: &Path, interval: f64) -> Result<Infallible> {
    let config = Config::load(path)?;
    ensure!(
        config.direct.enabled,
        "direct paths are off; set enabled = true under [direct]"
    );
    ensure!(
        (0.5..=30.0).contains(&interval),
        "the interval must be between 0.5 and 30 seconds"
    );
    let shared = Arc::new(Shared {
        config: path.to_owned(),
        coordinator: Mutex::new(Coordinator::new(Duration::from_secs_f64(interval))),
        connections: Mutex::default(),
    });
    // Only on the tunnel addresses. The firewall rules close them to others.
    let mut listeners = Vec::new();
    for address in &config.interface.addresses {
        let place = SocketAddr::new(address.addr(), config.direct.port);
        listeners.push(
            TcpListener::bind(place)
                .with_context(|| format!("cannot listen on {place}; does the gateway run?"))?,
        );
    }
    println!(
        "listening on port {} of the tunnel addresses",
        config.direct.port
    );
    let threads: Vec<_> = listeners
        .into_iter()
        .map(|listener| {
            let shared = Arc::clone(&shared);
            thread::spawn(move || accept(&listener, &shared))
        })
        .collect();
    for thread in threads {
        let _ = thread.join();
    }
    anyhow::bail!("stopped listening")
}

fn accept(listener: &TcpListener, shared: &Arc<Shared>) {
    loop {
        let Ok((stream, source)) = listener.accept() else {
            // For example too many open files. Trying again at once would
            // only use up the processor.
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        let shared = Arc::clone(shared);
        thread::spawn(move || {
            let source = source.ip();
            if let Some(_slot) = Slot::take(&shared, source)
                && let Err(error) = handle(&shared, &stream, source)
            {
                eprintln!("veilrelay: no answer for {source}: {error:#}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAPTOP: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const PHONE: &str = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=";

    struct Test {
        coordinator: Coordinator,
        config: Config,
        connected: BTreeMap<String, SocketAddr>,
        now: Instant,
    }

    impl Test {
        fn new(laptop: &str, phone: &str) -> Self {
            let text = include_str!("../config/relay.toml")
                .replace("name = \"laptop\"", &format!("name = \"laptop\"\n{laptop}"))
                .replace("name = \"phone\"", &format!("name = \"phone\"\n{phone}"));
            Self {
                coordinator: Coordinator::new(Duration::from_secs(2)),
                config: Config::parse(&text).unwrap(),
                connected: [
                    (LAPTOP.to_owned(), "198.51.100.2:1000".parse().unwrap()),
                    (PHONE.to_owned(), "203.0.113.2:2000".parse().unwrap()),
                ]
                .into(),
                now: Instant::now(),
            }
        }

        fn ask(&mut self, source: &str, local: &[&str], heard: &[&str]) -> Vec<Device> {
            let list = |items: &[&str]| items.iter().map(ToString::to_string).collect();
            let question = Question {
                version: 1,
                local: list(local),
                heard: list(heard),
            };
            let source = source.parse().unwrap();
            self.coordinator
                .answer(&self.config, &self.connected, source, &question, self.now)
                .devices
        }
    }

    const HOME: &str = "group = \"home\"";

    #[test]
    fn mentions_only_devices_of_the_group_that_ask() {
        let mut test = Test::new(HOME, HOME);
        assert_eq!(test.ask("10.77.0.2", &[], &[]), []);
        let found = test.ask("fd77::3", &[], &[]);
        assert_eq!(found[0].key, LAPTOP);
        assert_eq!(found[0].endpoints, ["198.51.100.2:1000".parse().unwrap()]);
        assert_eq!(test.ask("10.77.0.99", &[], &[]), [], "an unknown address");
        test.now += Duration::from_secs(9);
        assert_eq!(test.ask("10.77.0.3", &[], &[]), [], "laptop stopped asking");

        for (laptop, phone) in [("", ""), (HOME, ""), (HOME, "group = \"work\"")] {
            let mut test = Test::new(laptop, phone);
            for source in ["10.77.0.2", "10.77.0.3", "10.77.0.2"] {
                assert_eq!(test.ask(source, &[], &[]), [], "{laptop} {phone}");
            }
        }
    }

    #[test]
    fn local_addresses_stay_inside_one_home() {
        let mut test = Test::new(HOME, HOME);
        let local = [
            "192.168.1.5:7",
            "8.8.8.8:53",
            "127.0.0.1:1",
            "10.77.0.3:1",
            "192.168.1.5:0",
            "x",
        ];
        test.ask("10.77.0.2", &local, &[]);
        assert_eq!(test.ask("10.77.0.3", &[], &[])[0].endpoints.len(), 1);
        test.connected
            .insert(PHONE.to_owned(), "198.51.100.2:3000".parse().unwrap());
        assert_eq!(
            test.ask("10.77.0.3", &[], &[])[0].endpoints,
            [
                "192.168.1.5:7".parse().unwrap(),
                "198.51.100.2:1000".parse().unwrap()
            ]
        );
    }

    #[test]
    fn both_switch_at_the_same_moment() {
        let mut test = Test::new(HOME, HOME);
        test.ask("10.77.0.2", &[], &[PHONE]);
        assert_eq!(test.ask("10.77.0.3", &[], &[])[0].direct_in, None);
        assert_eq!(
            test.ask("10.77.0.3", &[], &[LAPTOP])[0].direct_in,
            Some(4.0)
        );
        test.now += Duration::from_secs(1);
        assert_eq!(test.ask("10.77.0.2", &[], &[PHONE])[0].direct_in, Some(3.0));
        test.now += Duration::from_secs(5);
        assert_eq!(
            test.ask("10.77.0.3", &[], &[LAPTOP])[0].direct_in,
            Some(0.0)
        );
        // One of them no longer hears the other, so both go back.
        assert_eq!(test.ask("10.77.0.2", &[], &[])[0].direct_in, None);
        assert_eq!(test.ask("10.77.0.3", &[], &[LAPTOP])[0].direct_in, None);
    }

    #[test]
    fn one_device_cannot_use_up_all_connections() {
        let shared = Shared {
            config: PathBuf::new(),
            coordinator: Mutex::new(Coordinator::new(Duration::from_secs(2))),
            connections: Mutex::default(),
        };
        let (one, other) = ("10.77.0.2".parse().unwrap(), "10.77.0.3".parse().unwrap());
        let taken: Vec<_> = (0..MAX_FROM_ONE)
            .map(|_| Slot::take(&shared, one).unwrap())
            .collect();
        assert!(Slot::take(&shared, one).is_none());
        assert!(Slot::take(&shared, other).is_some());
        drop(taken);
        assert!(Slot::take(&shared, one).is_some());
    }
}
