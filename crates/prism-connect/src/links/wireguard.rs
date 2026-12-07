//! WireGuard and AmneziaWG `.conf` parser.
use std::collections::HashMap;

use serde_yaml::{Mapping, Value};

use crate::util::{put, strs};
use super::{csv, protocols::split_host_port, Q};

pub fn looks_like_wireguard(text: &str) -> bool {
    let t = text.to_lowercase();
    t.contains("[interface]") && t.contains("[peer]") && t.contains("privatekey")
}

/// WireGuard / AmneziaWG `.conf` -> mihomo `wireguard` proxy (first peer only).
pub fn parse_wireguard(text: &str, fallback_name: &str) -> Result<Mapping, String> {
    let mut section = String::new();
    let mut iface: Q = HashMap::new();
    let mut peer: Q = HashMap::new();
    let mut peers = 0;
    let mut name: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(c) = line.strip_prefix('#').or_else(|| line.strip_prefix(';')) {
            let c = c.trim();
            if name.is_none() && !c.is_empty() && c.chars().count() < 60 {
                name = Some(c.to_string());
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_lowercase();
            if section == "peer" {
                peers += 1;
            }
            continue;
        }
        if let Some((a, b)) = line.split_once('=') {
            let key = a.trim().to_lowercase();
            let val = b.trim().to_string();
            match section.as_str() {
                "interface" => {
                    iface.insert(key, val);
                }
                "peer" if peers == 1 => {
                    peer.insert(key, val);
                }
                _ => {}
            }
        }
    }
    let private_key = iface.get("privatekey").ok_or("missing PrivateKey")?;
    let public_key = peer.get("publickey").ok_or("missing PublicKey")?;
    let endpoint = peer.get("endpoint").ok_or("missing Endpoint")?;
    let (host, port) = split_host_port(endpoint)?;

    let mut m = Mapping::new();
    put(&mut m, "name", name.unwrap_or_else(|| fallback_name.to_string()));
    put(&mut m, "type", "wireguard");
    put(&mut m, "server", host);
    put(&mut m, "port", port);
    put(&mut m, "private-key", private_key.as_str());
    put(&mut m, "public-key", public_key.as_str());
    if let Some(p) = peer.get("presharedkey") {
        put(&mut m, "pre-shared-key", p.as_str());
    }
    for addr in csv(iface.get("address").map(String::as_str).unwrap_or("")) {
        let ip = addr.split('/').next().unwrap_or("").to_string();
        if ip.contains(':') {
            if !m.contains_key("ipv6") {
                put(&mut m, "ipv6", ip);
            }
        } else if !m.contains_key("ip") {
            put(&mut m, "ip", ip);
        }
    }
    let allowed = csv(peer.get("allowedips").map(String::as_str).unwrap_or("0.0.0.0/0, ::/0"));
    put(&mut m, "allowed-ips", strs(allowed));
    put(&mut m, "udp", true);
    if let Some(mtu) = iface.get("mtu").and_then(|v| v.parse::<u32>().ok()) {
        put(&mut m, "mtu", mtu);
    }
    if let Some(ka) = peer.get("persistentkeepalive").and_then(|v| v.parse::<u32>().ok()) {
        put(&mut m, "persistent-keepalive", ka);
    }
    let dns: Vec<String> = csv(iface.get("dns").map(String::as_str).unwrap_or(""))
        .into_iter()
        .filter(|d| d.parse::<std::net::IpAddr>().is_ok())
        .collect();
    if !dns.is_empty() {
        put(&mut m, "remote-dns-resolve", true);
        put(&mut m, "dns", strs(dns));
    }
    if let Some(r) = iface.get("reserved").or_else(|| peer.get("reserved")) {
        let nums: Vec<Value> = csv(r)
            .iter()
            .filter_map(|n| n.parse::<u8>().ok())
            .map(|n| Value::from(n as u64))
            .collect();
        if nums.len() == 3 {
            put(&mut m, "reserved", Value::Sequence(nums));
        } else if let Some(raw) = super::b64_decode_any(r) {
            if raw.len() == 3 {
                put(
                    &mut m,
                    "reserved",
                    Value::Sequence(raw.into_iter().map(|n| Value::from(n as u64)).collect()),
                );
            }
        }
    }
    // AmneziaWG 1.0 / 1.5 / 2.0 obfuscation parameters (`amnezia-wg-option`).
    let mut awg = Mapping::new();
    for (src, dst) in [
        ("jc", "jc"),
        ("jmin", "jmin"),
        ("jmax", "jmax"),
        ("s1", "s1"),
        ("s2", "s2"),
        ("s3", "s3"),
        ("s4", "s4"),
        ("j1", "j1"),
        ("j2", "j2"),
        ("j3", "j3"),
        ("itime", "itime"),
    ] {
        if let Some(v) = iface.get(src).and_then(|v| v.parse::<u64>().ok()) {
            put(&mut awg, dst, v);
        }
    }
    // H1..H4 accept either single integers (AWG 1.x) or "min-max" ranges (AWG 2.0).
    for (src, dst) in [("h1", "h1"), ("h2", "h2"), ("h3", "h3"), ("h4", "h4")] {
        if let Some(raw) = iface.get(src) {
            let trimmed = raw.trim();
            if let Ok(v) = trimmed.parse::<u64>() {
                put(&mut awg, dst, v);
            } else if !trimmed.is_empty() {
                put(&mut awg, dst, trimmed);
            }
        }
    }
    // I1..I5 CPS signature packets (AmneziaWG 1.5/2.0: `<r 2><b 0x...>`).
    for (src, dst) in [("i1", "i1"), ("i2", "i2"), ("i3", "i3"), ("i4", "i4"), ("i5", "i5")] {
        if let Some(raw) = iface.get(src) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                put(&mut awg, dst, trimmed);
            }
        }
    }
    if !awg.is_empty() {
        put(&mut m, "amnezia-wg-option", awg);
    }
    Ok(m)
}
