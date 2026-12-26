//! Tells the DNS service on this server the names of the clients.
//!
//! Relay only writes a file. Umbra, or another program, reads it. The format is
//! defined in the Veil repository (docs/protocols/component-contract.md).

use std::fs;
use std::io;
use std::path::Path;

use anyhow::Context;
use serde_json::{Value, json};

use crate::config::Config;

const FORMAT_VERSION: u32 = 1;

/// Writes the names, if `names.file` is set. Returns a warning on failure,
/// because the gateway itself works without names.
pub fn publish(config: &Config) -> Option<String> {
    let path = config.names.file.as_deref()?;
    let written = write(path, &render(config).to_string()).with_context(|| {
        format!(
            "device names were not updated: cannot write {}",
            path.display()
        )
    });
    written.err().map(|error| format!("{error:#}"))
}

/// Only groups, because other clients cannot reach the device anyway, and must
/// not learn that it exists.
fn render(config: &Config) -> Value {
    let groups: Vec<Value> = config
        .groups()
        .iter()
        .filter_map(|(group, networks)| {
            let devices: Vec<Value> = config
                .peers
                .iter()
                .filter(|peer| peer.group.as_deref() == Some(*group))
                .filter_map(|peer| {
                    let single = peer.allowed_ips.iter();
                    let single = single.filter(|net| net.prefix_len() == net.max_prefix_len());
                    let addresses: Vec<_> = single.map(|net| net.addr()).collect();
                    let hostname = peer.hostname.as_ref()?;
                    Some(json!({ "hostname": hostname, "addresses": addresses }))
                })
                .collect();
            let networks: Vec<_> = networks.iter().map(|net| net.trunc()).collect();
            (!devices.is_empty()).then(|| json!({ "networks": networks, "devices": devices }))
        })
        .collect();
    json!({ "contract_version": FORMAT_VERSION, "groups": groups })
}

/// An unchanged file is left alone, because each change makes Umbra reload.
fn write(path: &Path, text: &str) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if fs::read_to_string(path).is_ok_and(|current| current == text) {
        return Ok(());
    }
    let staged = path.with_extension("new");
    fs::write(&staged, text)?;
    // The reader is in the group of the directory, which new files inherit.
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o640))?;
    fs::rename(&staged, path)?;
    // Last, because Umbra reads the names as soon as this exists.
    fs::write(path.with_file_name("changed"), "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_named_clients_by_group() {
        let example = include_str!("../config/relay.toml");
        let config = |name: &str, extra: &str| {
            let name = format!("name = \"{name}\"");
            Config::parse(&example.replace(&name, &format!("{name}\n{extra}"))).unwrap()
        };
        let none = render(&config("phone", "hostname = \"phone\""));
        assert_eq!(none["groups"], json!([]), "a client without a group");
        let none = render(&config("phone", "group = \"home\""));
        assert_eq!(none["groups"], json!([]), "a client without a name");
        let named = render(&config("phone", "group = \"home\"\nhostname = \"phone\""));
        assert_eq!(
            named,
            json!({ "contract_version": 1, "groups": [{
                "networks": ["10.77.0.3/32", "fd77::3/128"],
                "devices": [{ "hostname": "phone", "addresses": ["10.77.0.3", "fd77::3"] }],
            }] })
        );
    }
}
