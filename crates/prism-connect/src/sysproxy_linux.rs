//! Linux desktop system proxy (GNOME / Cinnamon / MATE via `gsettings`, KDE Plasma 5/6 via
//! `kwriteconfig6`/`kwriteconfig5`) with atomic backup/restore so disconnecting or crash recovery
//! always leaves the user's pre-VPN proxy settings intact.
//!
//! On headless Linux or OpenWrt routers where neither GNOME nor KDE is installed, `enable` returns
//! an informative error suggesting TUN / TPROXY mode, while `disable` safely cleans up any backup.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
#[cfg(target_os = "linux")]
use crate::util::write_atomic;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GnomeBackup {
    pub mode: String,
    pub http_host: String,
    pub http_port: i64,
    pub https_host: String,
    pub https_port: i64,
    pub socks_host: String,
    pub socks_port: i64,
    pub ignore_hosts: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdeBackup {
    pub proxy_type: String,
    pub http_proxy: String,
    pub https_proxy: String,
    pub socks_proxy: String,
    pub no_proxy_for: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinuxProxyBackup {
    pub server: String,
    pub gnome: Option<GnomeBackup>,
    pub kde: Option<KdeBackup>,
}

/// Split `"127.0.0.1:7890"` (or `"[::1]:7890"`) into `(host, port)`.
pub fn parse_host_port(server: &str) -> Result<(String, u16)> {
    let trimmed = server.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_str) = rest
            .split_once("]:")
            .ok_or_else(|| Error::msg(format!("invalid proxy address: {server}")))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| Error::msg(format!("invalid proxy port in {server}")))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| Error::msg(format!("invalid proxy address: {server}")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| Error::msg(format!("invalid proxy port in {server}")))?;
    Ok((host.to_string(), port))
}

/// Parse a Windows/semicolon/comma/whitespace bypass string into clean Linux entries.
pub fn parse_bypass_list(bypass: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in bypass.split([';', ',', ' ', '\n', '\r', '\t']) {
        let item = raw.trim();
        if item.is_empty() || item.eq_ignore_ascii_case("<local>") {
            continue;
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(item)) {
            out.push(item.to_string());
        }
    }
    for required in ["localhost", "127.0.0.0/8", "::1"] {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(required)) {
            out.push(required.to_string());
        }
    }
    out
}

/// Format bypass hosts as a GVariant string array for `gsettings set org.gnome.system.proxy ignore-hosts`.
pub fn format_gsettings_list(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")))
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// Format bypass hosts for KDE `kioslaverc` (`NoProxyFor`).
pub fn format_kde_no_proxy(items: &[String]) -> String {
    items.join(",")
}

#[cfg(target_os = "linux")]
fn cmd_ok(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(target_os = "linux")]
fn has_gsettings() -> bool {
    cmd_ok("gsettings", &["get", "org.gnome.system.proxy", "mode"]).is_some()
}

#[cfg(target_os = "linux")]
fn kde_tools() -> Option<(&'static str, &'static str)> {
    for (read_bin, write_bin) in [
        ("kreadconfig6", "kwriteconfig6"),
        ("kreadconfig5", "kwriteconfig5"),
    ] {
        if Command::new(write_bin).arg("--version").output().is_ok() {
            return Some((read_bin, write_bin));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_gnome() -> Option<GnomeBackup> {
    let get = |schema: &str, key: &str| cmd_ok("gsettings", &["get", schema, key]);
    let strip_q = |s: String| s.trim_matches('\'').to_string();
    Some(GnomeBackup {
        mode: strip_q(get("org.gnome.system.proxy", "mode")?),
        http_host: strip_q(get("org.gnome.system.proxy.http", "host").unwrap_or_default()),
        http_port: get("org.gnome.system.proxy.http", "port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        https_host: strip_q(get("org.gnome.system.proxy.https", "host").unwrap_or_default()),
        https_port: get("org.gnome.system.proxy.https", "port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        socks_host: strip_q(get("org.gnome.system.proxy.socks", "host").unwrap_or_default()),
        socks_port: get("org.gnome.system.proxy.socks", "port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        ignore_hosts: get("org.gnome.system.proxy", "ignore-hosts")
            .unwrap_or_else(|| "['localhost', '127.0.0.0/8', '::1']".to_string()),
    })
}

#[cfg(target_os = "linux")]
fn apply_gnome(host: &str, port: u16, bypass: &[String]) -> Result<()> {
    let port_s = port.to_string();
    let ignore = format_gsettings_list(bypass);
    let ops: [(&str, &str, &str); 8] = [
        ("org.gnome.system.proxy.http", "host", host),
        ("org.gnome.system.proxy.http", "port", &port_s),
        ("org.gnome.system.proxy.https", "host", host),
        ("org.gnome.system.proxy.https", "port", &port_s),
        ("org.gnome.system.proxy.socks", "host", host),
        ("org.gnome.system.proxy.socks", "port", &port_s),
        ("org.gnome.system.proxy", "ignore-hosts", &ignore),
        ("org.gnome.system.proxy", "mode", "manual"),
    ];
    for (schema, key, val) in ops {
        let st = Command::new("gsettings")
            .args(["set", schema, key, val])
            .status()
            .map_err(|e| Error::msg(format!("gsettings failed: {e}")))?;
        if !st.success() {
            return Err(Error::msg(format!("gsettings set {schema} {key} failed")));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_gnome(b: &GnomeBackup) -> Result<()> {
    let ops = [
        ("org.gnome.system.proxy", "mode", b.mode.clone()),
        ("org.gnome.system.proxy.http", "host", b.http_host.clone()),
        ("org.gnome.system.proxy.http", "port", b.http_port.to_string()),
        ("org.gnome.system.proxy.https", "host", b.https_host.clone()),
        ("org.gnome.system.proxy.https", "port", b.https_port.to_string()),
        ("org.gnome.system.proxy.socks", "host", b.socks_host.clone()),
        ("org.gnome.system.proxy.socks", "port", b.socks_port.to_string()),
        ("org.gnome.system.proxy", "ignore-hosts", b.ignore_hosts.clone()),
    ];
    for (schema, key, val) in ops {
        let _ = Command::new("gsettings")
            .args(["set", schema, key, &val])
            .status();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_kde(read_bin: &str) -> KdeBackup {
    let get = |key: &str| {
        cmd_ok(read_bin, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key])
            .unwrap_or_default()
    };
    KdeBackup {
        proxy_type: get("ProxyType"),
        http_proxy: get("httpProxy"),
        https_proxy: get("httpsProxy"),
        socks_proxy: get("socksProxy"),
        no_proxy_for: get("NoProxyFor"),
    }
}

#[cfg(target_os = "linux")]
fn notify_kde_kio() {
    let _ = Command::new("dbus-send")
        .args([
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ])
        .status();
}

#[cfg(target_os = "linux")]
fn apply_kde(write_bin: &str, host: &str, port: u16, bypass: &[String]) -> Result<()> {
    let http_url = format!("http://{host} {port}");
    let socks_url = format!("socks://{host} {port}");
    let no_proxy = format_kde_no_proxy(bypass);
    let ops = [
        ("ProxyType", "1"),
        ("httpProxy", http_url.as_str()),
        ("httpsProxy", http_url.as_str()),
        ("socksProxy", socks_url.as_str()),
        ("NoProxyFor", no_proxy.as_str()),
    ];
    for (key, val) in ops {
        let st = Command::new(write_bin)
            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, val])
            .status()
            .map_err(|e| Error::msg(format!("{write_bin} failed: {e}")))?;
        if !st.success() {
            return Err(Error::msg(format!("{write_bin} failed for {key}")));
        }
    }
    notify_kde_kio();
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_kde(write_bin: &str, b: &KdeBackup) {
    let ptype = if b.proxy_type.is_empty() { "0" } else { b.proxy_type.as_str() };
    for (key, val) in [
        ("ProxyType", ptype),
        ("httpProxy", b.http_proxy.as_str()),
        ("httpsProxy", b.https_proxy.as_str()),
        ("socksProxy", b.socks_proxy.as_str()),
        ("NoProxyFor", b.no_proxy_for.as_str()),
    ] {
        let _ = Command::new(write_bin)
            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, val])
            .status();
    }
    notify_kde_kio();
}

#[cfg(target_os = "linux")]
pub fn is_active_for(server: &str) -> bool {
    let Ok((host, port)) = parse_host_port(server) else {
        return false;
    };
    if let Some(g) = read_gnome() {
        if g.mode == "manual" && g.http_host == host && g.http_port == i64::from(port) {
            return true;
        }
    }
    if let Some((read_bin, _)) = kde_tools() {
        let k = read_kde(read_bin);
        if k.proxy_type == "1" && k.http_proxy.contains(&host) && k.http_proxy.contains(&port.to_string()) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
pub fn enable(server: &str, bypass: &str, backup_path: &Path) -> Result<()> {
    let (host, port) = parse_host_port(server)?;
    let bypass_items = parse_bypass_list(bypass);

    let mut applied_any = false;
    let mut backup = if backup_path.exists() {
        std::fs::read_to_string(backup_path)
            .ok()
            .and_then(|s| serde_json::from_str::<LinuxProxyBackup>(&s).ok())
            .unwrap_or_default()
    } else {
        LinuxProxyBackup::default()
    };
    backup.server = server.to_string();

    if has_gsettings() {
        if backup.gnome.is_none() {
            backup.gnome = read_gnome();
        }
        let json = serde_json::to_vec_pretty(&backup)?;
        write_atomic(backup_path, &json)?;
        apply_gnome(&host, port, &bypass_items)?;
        applied_any = true;
    }

    if let Some((read_bin, write_bin)) = kde_tools() {
        if backup.kde.is_none() {
            backup.kde = Some(read_kde(read_bin));
        }
        let json = serde_json::to_vec_pretty(&backup)?;
        write_atomic(backup_path, &json)?;
        apply_kde(write_bin, &host, port, &bypass_items)?;
        applied_any = true;
    }

    if !applied_any {
        return Err(Error::msg(
            "No supported Linux desktop proxy backend (GNOME gsettings or KDE kwriteconfig) found; use TUN mode instead",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn disable(backup_path: &Path, expected_server: &str) -> Result<()> {
    let Ok(text) = std::fs::read_to_string(backup_path) else {
        // No backup file: only clear if current proxy explicitly points to us.
        if is_active_for(expected_server) {
            if has_gsettings() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy", "mode", "none"])
                    .status();
            }
            if let Some((_, write_bin)) = kde_tools() {
                let _ = Command::new(write_bin)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                    .status();
                notify_kde_kio();
            }
        }
        return Ok(());
    };
    if let Ok(backup) = serde_json::from_str::<LinuxProxyBackup>(&text) {
        if let Some(g) = &backup.gnome {
            let _ = restore_gnome(g);
        }
        if let (Some(k), Some((_, write_bin))) = (&backup.kde, kde_tools()) {
            restore_kde(write_bin, k);
        }
    }
    let _ = std::fs::remove_file(backup_path);
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn recover(backup_path: &Path, expected_server: &str) {
    let _ = disable(backup_path, expected_server);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_proxy_addresses() {
        assert_eq!(parse_host_port("127.0.0.1:7890").unwrap(), ("127.0.0.1".into(), 7890));
        assert_eq!(parse_host_port("[::1]:10808").unwrap(), ("::1".into(), 10808));
        assert!(parse_host_port("127.0.0.1").is_err());
        assert!(parse_host_port("127.0.0.1:abc").is_err());
    }

    #[test]
    fn formats_bypass_lists_for_gnome_and_kde() {
        let list = parse_bypass_list("localhost;127.*;10.*;<local>;*.local");
        assert!(list.contains(&"localhost".to_string()));
        assert!(list.contains(&"10.*".to_string()));
        assert!(list.contains(&"127.0.0.0/8".to_string()));
        assert!(!list.iter().any(|x| x.contains("local>")));

        let gs = format_gsettings_list(&["localhost".into(), "10.0.0.0/8".into()]);
        assert_eq!(gs, "['localhost', '10.0.0.0/8']");
        assert_eq!(format_kde_no_proxy(&["localhost".into(), "*.local".into()]), "localhost,*.local");
    }
}
