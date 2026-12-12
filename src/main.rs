//! `veilrelay`: the Veil gateway.
//!
//! This version validates configuration and checks the system. It cannot
//! forward traffic yet, and it never changes network settings.

mod config;
mod host;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use crate::config::Config;

/// Version of the machine-readable output, defined in the Veil repository
/// (docs/protocols/component-contract.md).
const CONTRACT_VERSION: u32 = 1;
/// Exit status for features that do not exist yet (EX_UNAVAILABLE).
const EXIT_UNAVAILABLE: u8 = 69;

#[derive(Parser)]
#[command(
    name = "veilrelay",
    version,
    about = "Relay, the Veil gateway. This version cannot forward traffic yet."
)]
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
    /// [unavailable] Start the gateway (Phase 2)
    Up,
    /// [unavailable] Stop the gateway (Phase 2)
    Down,
    /// Show the gateway state
    Status,
    /// Show version information
    Version,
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
        Command::Up | Command::Down => Report {
            exit: EXIT_UNAVAILABLE,
            text: String::new(),
            data: json!({
                "error": "the gateway is not implemented yet; it is planned for phase 2",
                "unavailable": true,
            }),
        },
        Command::Status => Report {
            exit: 0,
            text: "not running; this version cannot forward traffic".into(),
            data: json!({
                "version": env!("CARGO_PKG_VERSION"),
                "state": "not-implemented",
            }),
        },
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
