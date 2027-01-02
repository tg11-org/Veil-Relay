//! `veilrelay`: the Veil gateway.
//!
//! `up` accepts the configured WireGuard clients and forwards their traffic.
//! `down` undoes every change. See docs/design.md.

#[cfg(not(target_os = "linux"))]
compile_error!("veilrelay currently supports Linux only");

mod config;
mod direct;
mod firewall;
mod gateway;
mod host;
mod inspect;
mod names;
mod peers;
mod sys;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use crate::config::Config;

/// Version of the machine-readable output, defined in the Veil repository
/// (docs/protocols/component-contract.md).
const CONTRACT_VERSION: u32 = 1;

#[derive(Parser)]
#[command(name = "veilrelay", version, about = "Relay, the Veil gateway")]
struct Cli {
    /// Configuration file
    #[arg(
        long,
        short,
        global = true,
        env = "VEILRELAY_CONFIG",
        default_value = "/etc/veilrelay/relay.toml"
    )]
    config: PathBuf,
    /// Print one JSON object instead of text
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the configuration
    Check,
    /// Check what this system provides, without changing anything
    Doctor,
    /// Start the gateway
    Up,
    /// Apply a changed configuration. Unchanged clients stay connected
    Reload,
    /// Stop the gateway and undo its changes
    Down,
    /// Show the gateway state and its clients
    Status,
    /// Add or remove clients
    #[command(subcommand)]
    Peer(PeerCommand),
    /// Rename or remove a whole group. "peer group" moves single clients
    #[command(subcommand)]
    Group(GroupCommand),
    /// Help devices of a group to connect directly, until stopped. Off by default
    Direct {
        /// Seconds between two questions of a device
        #[arg(long, default_value_t = 2.0)]
        interval: f64,
    },
    /// Watch the traffic of single clients with mitmproxy. Off by default
    #[command(subcommand)]
    Inspect(InspectCommand),
    /// Create the private key file and print the public key
    Genkey,
    /// Show version information
    Version,
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Add a client, and print its configuration for veil-cloak
    Add {
        name: String,
        /// Printed by "veil-cloak genkey" on the client
        #[arg(long)]
        public_key: String,
        /// Let the client and the others in this group reach each other
        #[arg(long)]
        group: Option<String>,
    },
    /// Move a client to a group, whose clients can reach each other
    Group {
        name: String,
        #[arg(required_unless_present = "none", conflicts_with = "none")]
        group: Option<String>,
        /// Take the client out of its group, so that it can reach no other client
        #[arg(long)]
        none: bool,
    },
    /// Name a client in DNS, for the other clients of its group
    Hostname {
        name: String,
        /// Without the zone, for example "phone" for phone.veil
        #[arg(required_unless_present = "none", conflicts_with = "none")]
        hostname: Option<String>,
        /// Remove the client's name
        #[arg(long)]
        none: bool,
    },
    /// Remove a client. Its access ends immediately
    Remove { name: String },
}

#[derive(Subcommand)]
enum GroupCommand {
    /// Rename a group. Its clients stay connected to each other
    Rename { old: String, new: String },
    /// Remove a group. Its clients stay on the gateway, but can no longer reach each other
    Remove { name: String },
}

#[derive(Subcommand)]
enum InspectCommand {
    /// Watch a client for a limited time, and print the address of the log
    Start {
        name: String,
        /// How long. The log stays until "stop", and at most a day
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..=1440))]
        minutes: u32,
    },
    /// Stop watching, and delete the log
    Stop {
        /// Only stop watching
        #[arg(long)]
        keep_log: bool,
    },
    /// Show who is watched, and the address of the log
    Status,
}

struct Report {
    exit: u8,
    text: String,
    data: Value,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let report = execute(&cli).unwrap_or_else(|error| Report {
        exit: 1,
        text: String::new(),
        data: json!({ "error": format!("{error:#}") }),
    });
    if cli.json {
        let envelope = json!({
            "contract_version": CONTRACT_VERSION,
            "component": "relay",
            "ok": report.exit == 0,
            "data": report.data,
        });
        println!("{envelope}");
    } else {
        if !report.text.is_empty() {
            println!("{}", report.text.trim_end());
        }
        if let Some(error) = report.data["error"].as_str() {
            eprintln!("veilrelay: {error}");
        }
    }
    ExitCode::from(report.exit)
}

fn execute(cli: &Cli) -> Result<Report> {
    Ok(match cli.command {
        Command::Check => {
            let peers = Config::load(&cli.config)?.peers.len();
            Report {
                exit: 0,
                text: format!("{} is valid ({peers} peers)", cli.config.display()),
                data: json!({ "valid": true, "peers": peers }),
            }
        }
        Command::Doctor => {
            let checks = host::checks();
            let text = checks
                .iter()
                .map(|check| {
                    let mark = if check.ok { "ok   " } else { "FAIL " };
                    format!("{mark} {}: {}\n", check.check, check.detail)
                })
                .collect();
            Report {
                exit: u8::from(checks.iter().any(|check| !check.ok)),
                text,
                data: json!({ "checks": checks }),
            }
        }
        Command::Up => {
            let _lock = lock(&cli.config)?;
            let config = Config::load(&cli.config)?;
            gateway::up(&config)?;
            running("running", &config)
        }
        Command::Reload => {
            let _lock = lock(&cli.config)?;
            let config = Config::load(&cli.config)?;
            gateway::reload(&config)?;
            running("reloaded", &config)
        }
        Command::Down => {
            // Stopping has to work without a configuration too.
            let _lock = lock(&cli.config).ok();
            gateway::down()?;
            Report {
                exit: 0,
                text: "stopped".into(),
                data: json!({ "state": "stopped" }),
            }
        }
        Command::Status => status(cli)?,
        Command::Peer(ref command) => edit(cli, |text| change_peers(text, command))?,
        Command::Group(ref command) => edit(cli, |text| change_groups(text, command))?,
        Command::Direct { interval } => {
            gateway::require_root()?;
            match direct::serve(&cli.config, interval)? {}
        }
        Command::Inspect(ref command) => inspect(cli, command)?,
        Command::Genkey => {
            let file = Config::load(&cli.config)?.interface.private_key_file;
            let public = sys::generate_key(&file)?;
            Report {
                exit: 0,
                text: format!("created {}\npublic key: {public}", file.display()),
                data: json!({ "private_key_file": file, "public_key": public }),
            }
        }
        Command::Version => Report {
            exit: 0,
            text: format!("veilrelay {}", env!("CARGO_PKG_VERSION")),
            data: json!({
                "version": env!("CARGO_PKG_VERSION"),
                "config_schema_version": config::SCHEMA_VERSION,
            }),
        },
    })
}

fn running(what: &str, config: &Config) -> Report {
    let mut report = Report {
        exit: 0,
        text: format!("{what} with {} peers", config.peers.len()),
        data: json!({ "state": "running", "peers": config.peers.len() }),
    };
    publish_names(config, &mut report);
    report
}

/// A failure is only a warning, because the gateway works without names.
fn publish_names(config: &Config, report: &mut Report) {
    if let Some(warning) = names::publish(config) {
        eprintln!("veilrelay: warning: {warning}");
        report.data["warning"] = json!(warning);
    }
}

fn inspect(cli: &Cli, command: &InspectCommand) -> Result<Report> {
    let _lock = lock(&cli.config)?;
    let status = match command {
        InspectCommand::Start { name, minutes } => {
            inspect::start(&Config::load(&cli.config)?, name, *minutes)?
        }
        InspectCommand::Stop { keep_log } => {
            // Stopping has to work with a broken configuration too.
            inspect::stop(*keep_log)?;
            return Ok(Report {
                exit: 0,
                text: if *keep_log {
                    "nobody is watched; \"veilrelay inspect stop\" deletes the log".into()
                } else {
                    "nobody is watched, and the log is deleted".into()
                },
                data: json!({ "watched": [] }),
            });
        }
        InspectCommand::Status => inspect::status(&Config::load(&cli.config)?)?,
    };
    let mut text = String::new();
    for watched in &status.watched {
        let minutes = watched.seconds_left.div_ceil(60);
        text.push_str(&format!(
            "watching {} for {minutes} minutes\n",
            watched.name
        ));
    }
    if status.watched.is_empty() {
        text.push_str("nobody is watched\n");
    }
    if let Some(page) = &status.page {
        let viewers = match status.viewers.as_slice() {
            [] => "nobody through the tunnel, see docs/inspect.md".to_owned(),
            names => names.join(", "),
        };
        text.push_str(&format!(
            "log: {page}\nwhat an internet provider sees: {}\n\
             who can open them: {viewers}\n\
             The log can contain passwords. Keep the addresses to yourself.",
            status.outside_page.as_deref().unwrap_or_default()
        ));
    }
    Ok(Report {
        exit: 0,
        text,
        data: serde_json::to_value(&status)?,
    })
}

fn status(cli: &Cli) -> Result<Report> {
    let status = gateway::status(&Config::load(&cli.config)?)?;
    let mut data = serde_json::to_value(&status)?;
    data["version"] = json!(env!("CARGO_PKG_VERSION"));
    let mut text = format!("state: {}", data["state"].as_str().unwrap_or_default());
    for peer in &status.peers {
        let seen = match peer.seconds_since_handshake {
            _ if peer.connected => "connected".to_owned(),
            Some(seconds) => format!("last seen {} minutes ago", seconds / 60),
            None => "not seen since the gateway started".to_owned(),
        };
        let group = peer.group.as_ref();
        let hostname = peer.hostname.as_ref();
        text.push_str(&format!(
            "\n{}{}{}: {seen}, {} bytes received, {} bytes sent",
            peer.name,
            hostname.map_or(String::new(), |hostname| format!(" (hostname {hostname})")),
            group.map_or(String::new(), |group| format!(" (group {group})")),
            peer.received_bytes,
            peer.sent_bytes
        ));
    }
    Ok(Report {
        exit: u8::from(status.state == gateway::Phase::Damaged),
        text,
        data,
    })
}

/// Waits until no other command changes the gateway. Two changes at once would
/// both start from the same file, and the second would undo the first. The lock
/// ends with the returned value. It is on the directory, because each change
/// replaces the file itself.
fn lock(config: &Path) -> Result<File> {
    let directory = match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let wait = || -> std::io::Result<File> {
        let directory = File::open(directory)?;
        directory.lock()?;
        Ok(directory)
    };
    wait().with_context(|| format!("cannot lock {}", directory.display()))
}

/// Changes the configuration file, and applies it if the gateway runs. If that
/// fails, the old file is put back. Otherwise the next change would apply this
/// one too, long after it was reported as failed.
fn edit(cli: &Cli, change: impl Fn(&str) -> Result<(String, Report)>) -> Result<Report> {
    gateway::require_root()?;
    let _lock = lock(&cli.config)?;
    let path = cli.config.display();
    let old =
        std::fs::read_to_string(&cli.config).with_context(|| format!("cannot read {path}"))?;
    let (new, mut report) = change(&old).with_context(|| format!("{path} was not changed"))?;
    let running = gateway::is_running()?;
    peers::replace_file(&cli.config, &new)?;
    if running {
        let config = Config::parse(&new)?;
        if let Err(error) = gateway::reload(&config) {
            peers::replace_file(&cli.config, &old)
                .with_context(|| format!("{error:#}; {path} was changed all the same"))?;
            // In case the failed attempt was already partly applied.
            let _ = gateway::reload(&Config::parse(&old)?);
            return Err(error.context(format!(
                "{path} was not changed, because the running gateway could not be updated"
            )));
        }
        publish_names(&config, &mut report);
    }
    report.data["applied"] = json!(running);
    Ok(report)
}

fn change_groups(text: &str, command: &GroupCommand) -> Result<(String, Report)> {
    let (old, new) = match command {
        GroupCommand::Rename { old, new } => (old, Some(new.as_str())),
        GroupCommand::Remove { name } => (name, None),
    };
    let (text, members) = peers::change_group(text, old, new)?;
    let report = Report {
        exit: 0,
        text: match new {
            Some(new) => format!("renamed {old} to {new} ({} clients)", members.len()),
            None => format!("removed {old} ({} clients)", members.len()),
        },
        data: json!({ "group": new, "previous": old, "peers": members }),
    };
    Ok((text, report))
}

fn change_peers(text: &str, command: &PeerCommand) -> Result<(String, Report)> {
    Ok(match command {
        PeerCommand::Add {
            name,
            public_key,
            group,
        } => {
            let (text, addresses) = peers::add(text, name, public_key, group.as_deref())?;
            let config = Config::parse(&text)?;
            let key = sys::read_private_key(&config.interface.private_key_file)?;
            let gateway_key = sys::run_with_input("wg", &["pubkey"], &key)?;
            let client = peers::client_config(&config, gateway_key.trim(), &addresses)?;
            let data = json!({ "name": name, "addresses": addresses, "group": group, "client_config": client });
            let report = Report {
                exit: 0,
                text: client,
                data,
            };
            (text, report)
        }
        PeerCommand::Group { name, group, .. } => {
            let report = Report {
                exit: 0,
                text: match group {
                    Some(group) => format!("{name} is in group {group}"),
                    None => format!("{name} is in no group"),
                },
                data: json!({ "name": name, "group": group }),
            };
            (peers::set_group(text, name, group.as_deref())?, report)
        }
        PeerCommand::Hostname { name, hostname, .. } => {
            let report = Report {
                exit: 0,
                text: match hostname {
                    Some(hostname) => format!("{name} has the hostname {hostname}"),
                    None => format!("{name} has no hostname"),
                },
                data: json!({ "name": name, "hostname": hostname }),
            };
            (
                peers::set_hostname(text, name, hostname.as_deref())?,
                report,
            )
        }
        PeerCommand::Remove { name } => {
            let report = Report {
                exit: 0,
                text: format!("removed {name}"),
                data: json!({ "name": name }),
            };
            (peers::remove(text, name)?, report)
        }
    })
}
