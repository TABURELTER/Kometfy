//! Platform-specific TUN configuration transforms (macOS utun & Android VpnService).
#![allow(unused_imports)]
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;
use serde_yaml::{Mapping, Value};

use crate::{
    chain::{self, Chain},
    error::{Error, Result},
    rules::UserRule,
    settings::Settings,
    subscription,
    util::{k, put, str_of, strs},
    xray_conf::{self, XrayRun},
};
use super::{ensure_seq, parse_root, safe_rule_part, FAKE_IP_FILTER};

/// Keep mihomo's own outbound sockets off the utun once the split routes are
/// installed. A profile-specified outbound binding must not override this.
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(feature = "macos-native-bridge"), allow(dead_code))]
pub(crate) fn bind_macos_tun_outbound(yaml: &str, interface: &str) -> Result<String> {
    if !crate::tun_macos::valid_outbound_interface(interface) { return Err(Error::msg("invalid TUN outbound interface")); }
    let mut root = parse_root(Some(yaml))?;
    if let Some(providers) = root.get("proxy-providers") {
        let providers = providers.as_mapping().ok_or_else(|| Error::msg("invalid proxy providers"))?;
        // Provider contents may be downloaded or refreshed after startup and
        // can override the global interface binding. Refuse this mode until
        // their effective per-node settings can be checked continuously.
        // The app's own files are not such: it writes them itself and never binds a node in them.
        let own = |id: &Value, p: &Value| {
            id.as_str().is_some_and(|id| {
                id.strip_prefix(super::OWN_PROVIDER).is_some_and(|n| n.parse::<usize>().is_ok())
                    && p.as_mapping().is_some_and(|p| str_of(p, "type") == Some("file") && str_of(p, "path") == Some(format!("./{id}.yaml").as_str()))
            })
        };
        if !providers.iter().all(|(id, p)| own(id, p)) {
            return Err(Error::msg("macOS TUN does not yet support external proxy providers; use an imported server list or system proxy"));
        }
    }
    if let Some(proxies) = root.get("proxies").and_then(Value::as_sequence) {
        for proxy in proxies.iter().filter_map(Value::as_mapping) {
            if let Some(binding) = proxy.get("interface-name") {
                let binding = binding.as_str().ok_or_else(|| Error::msg("invalid proxy outbound interface"))?;
                if !binding.is_empty() && binding != interface {
                    return Err(Error::msg("a proxy specifies a different outbound interface; TUN cannot be enabled safely"));
                }
            }
        }
    }
    put(&mut root, "interface-name", interface);
    let tun = root.get_mut("tun").and_then(Value::as_mapping_mut)
        .ok_or_else(|| Error::msg("missing TUN configuration"))?;
    if tun.get("enable").and_then(Value::as_bool) != Some(true) { return Err(Error::msg("TUN must be enabled")); }
    put(tun, "auto-detect-interface", false);
    Ok(serde_yaml::to_string(&root)?)
}

/// Prepare an experimental pre-opened macOS utun for a core inheriting this fd.
/// Interface setup must use the same plan. Routes and DNS remain unimplemented.
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(feature = "macos-native-bridge"), allow(dead_code))]
pub(crate) fn configure_preopened_tun(
    yaml: &str,
    fd: i32,
    plan: crate::tun_macos_interface::TunInterfacePlan,
) -> Result<String> {
    if fd < 3 { return Err(Error::msg("invalid TUN descriptor")); }
    let mut root = parse_root(Some(yaml))?;
    // In mihomo 1.19.33, the utun IPv4 host is derived from dns.fake-ip-range
    // even when DNS interception is disabled, and its interface prefix is /30.
    // Preserve compatible user ranges, and reject conflicting ones rather
    // than silently change a user's fake-IP pool.
    let dns = root.entry(k("dns")).or_insert_with(|| Value::Mapping(Mapping::new()))
        .as_mapping_mut().ok_or_else(|| Error::msg("invalid DNS configuration"))?;
    if let Some(range) = dns.get("fake-ip-range") {
        let range = range.as_str().ok_or_else(|| Error::msg("invalid fake-IP range"))?;
        if !range.is_empty() {
            let (host, prefix) = range.split_once('/').ok_or_else(|| Error::msg("invalid fake-IP range"))?;
            let host: std::net::Ipv4Addr = host.parse().map_err(|_| Error::msg("invalid fake-IP range"))?;
            let bits = prefix.parse::<u8>().map_err(|_| Error::msg("invalid fake-IP range"))?;
            if bits > 32 || bits.to_string() != prefix || host != plan.ipv4() {
                return Err(Error::msg("fake-IP range conflicts with experimental TUN interface"));
            }
        }
    } else {
        put(dns, "fake-ip-range", format!("{}/16", plan.ipv4()));
    }
    put(dns, "enable", true);
    let tun = root.get_mut("tun").and_then(Value::as_mapping_mut)
        .ok_or_else(|| Error::msg("missing TUN configuration"))?;
    if tun.get("enable").and_then(Value::as_bool) != Some(true) {
        return Err(Error::msg("TUN must be enabled before supplying a descriptor"));
    }
    // mihomo 1.19.33 ignores this YAML key and instead derives the IPv4 host
    // from dns.fake-ip-range. Reject it rather than give a false impression
    // that a caller-selected interface address is honored.
    if tun.contains_key("inet4-address") {
        return Err(Error::msg("explicit inet4-address is unsupported by experimental TUN"));
    }
    put(tun, "file-descriptor", fd);
    put(tun, "auto-route", false);
    put(tun, "auto-redirect", false);
    // The kernel default route remains on the physical interface; mihomo
    // must bind its outbound connections there to avoid recapturing itself.
    put(tun, "auto-detect-interface", true);
    put(tun, "strict-route", false);
    put(tun, "mtu", plan.mtu());
    // Unlike removing the key, explicit empty arrays override mihomo's
    // nonempty defaults. IPv6 capture is not part of this experiment.
    put(tun, "inet6-address", Vec::<String>::new());
    put(tun, "dns-mode", "disabled");
    put(tun, "dns-hijack", strs(["any:53", "tcp://any:53"]));
    Ok(serde_yaml::to_string(&root)?)
}

/// Android: the VPN service opened the tunnel and handed its descriptor to the core. The service's
/// builder owns the interface and the routes, and the app is kept out of the VPN, so the core's own
/// connections already leave by the real network: it must not set up routes or look for a default
/// interface (an app may not read the routing table on current Android).
/// The tunnel's MTU on Android. Big packets inside the tunnel never reach the network (the core's own connections
/// leave by the real one), and gvisor, the core's stack there, then handles a few big packets instead of many
/// small ones: a quarter less of the core's processor time per megabyte at the same speed (Huawei tablet, 84 Mbit/s:
/// 79 ms/MB against 100-115 at 1500). Clash Meta for Android and sing-box use 9000 too.
pub const ANDROID_MTU: u32 = 9000;

/// Android's free mode: the core hands fake addresses only to the names its rules do something with (the bypass
/// engine, the AI proxy, ad blocking) and real ones to every other name, so the tunnel can take only the fake
/// range and the rest of a phone's traffic never passes the core's network stack, which costs a phone's
/// processor for traffic the core would only send direct. A whitelist is safe with a whole-traffic tunnel too:
/// the core then finds the names in the connections, as before.
/// None when the rules do something with traffic it cannot tell by name (by address, port or app, a keyword, or
/// a catch-all that is not DIRECT): then the whole traffic has to go through the core.
pub fn fake_ip_only_for_core(yaml: &str) -> Result<Option<String>> {
    let mut root = parse_root(Some(yaml))?;
    let behavior = |name: &str| {
        root.get("rule-providers")
            .and_then(|p| p.get(name))
            .and_then(|p| p.get("behavior"))
            .and_then(Value::as_str)
            .unwrap_or("classical")
            .to_string()
    };
    let rules: Vec<String> = root.get("rules").and_then(Value::as_sequence).map(|r| r.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
    let mut names: Vec<String> = Vec::new();
    let mut ends_direct = false;
    for rule in &rules {
        let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
        let (kind, target) = match parts.first() {
            Some(&"MATCH") => {
                ends_direct = parts.get(1) == Some(&"DIRECT");
                break;
            }
            Some(&("AND" | "OR" | "NOT")) => (parts[0], parts.iter().rev().find(|p| !p.ends_with(')')).copied().unwrap_or("")),
            Some(k) => (*k, parts.get(2).copied().unwrap_or("")),
            None => continue,
        };
        if target == "DIRECT" {
            continue;
        }
        let mut terms: Vec<(String, String)> = Vec::new();
        if matches!(kind, "AND" | "OR" | "NOT") {
            // the names inside a logic rule; one with none (by port or network alone) needs the whole traffic
            let flat = rule.replace(['(', ')'], ",");
            let tokens: Vec<&str> = flat.split(',').map(str::trim).filter(|t| !t.is_empty()).collect();
            for w in tokens.windows(2) {
                if matches!(w[0], "DOMAIN" | "DOMAIN-SUFFIX" | "RULE-SET" | "GEOSITE") {
                    terms.push((w[0].to_string(), w[1].to_string()));
                }
            }
            if terms.is_empty() {
                return Ok(None);
            }
        } else {
            terms.push((kind.to_string(), parts.get(1).copied().unwrap_or("").to_string()));
        }
        for (kind, value) in terms {
            let name = match kind.as_str() {
                "DOMAIN" => value,
                "DOMAIN-SUFFIX" => format!("+.{value}"),
                "GEOSITE" => format!("geosite:{value}"),
                "RULE-SET" if behavior(&value) == "domain" => format!("rule-set:{value}"),
                _ => return Ok(None),
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    let Some(dns) = root.get_mut("dns").and_then(Value::as_mapping_mut) else { return Ok(None) };
    if !ends_direct || dns.get("enhanced-mode").and_then(Value::as_str) != Some("fake-ip") {
        return Ok(None);
    }
    put(dns, "fake-ip-filter-mode", "whitelist");
    put(dns, "fake-ip-filter", strs(names));
    Ok(Some(serde_yaml::to_string(&root)?))
}

#[cfg(any(target_os = "android", test))]
pub(crate) fn configure_android_tun(yaml: &str, fd: i32) -> Result<String> {
    if fd < 3 {
        return Err(Error::msg("invalid TUN descriptor"));
    }
    let mut root = parse_root(Some(yaml))?;
    let dns = root
        .entry(k("dns"))
        .or_insert_with(|| Value::Mapping(Mapping::new()))
        .as_mapping_mut()
        .ok_or_else(|| Error::msg("invalid DNS configuration"))?;
    put(dns, "enable", true);
    if !dns.contains_key("fake-ip-range") {
        put(dns, "fake-ip-range", "198.18.0.1/16");
    }
    let tun = root
        .get_mut("tun")
        .and_then(Value::as_mapping_mut)
        .ok_or_else(|| Error::msg("missing TUN configuration"))?;
    tun.remove("device");
    put(tun, "enable", true);
    put(tun, "file-descriptor", fd);
    // the system and mixed stacks carry nothing over the service's descriptor (measured on Android 12)
    put(tun, "stack", "gvisor");
    put(tun, "mtu", ANDROID_MTU);
    put(tun, "auto-route", false);
    put(tun, "auto-redirect", false);
    put(tun, "auto-detect-interface", false);
    put(tun, "strict-route", false);
    put(tun, "inet6-address", Vec::<String>::new());
    put(tun, "dns-hijack", strs(["any:53", "tcp://any:53"]));
    // an app cannot read the process table of other apps on Android 10 and later
    put(&mut root, "find-process-mode", "off");
    Ok(serde_yaml::to_string(&root)?)
}
