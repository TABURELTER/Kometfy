//! Runtime config builder: profile YAML + settings + chains -> mihomo `config.yaml`.
#![allow(unused_imports)]
mod overlays;
mod tun;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_matrix;

pub use overlays::{
    proxy_sites, with_ai, with_dpi, with_games, with_more_ads, with_smart_routing,
    with_telegram_web_fallback, with_warp_probe_bypass, with_warp_throttle, SmartDpiTarget, ADS_MORE, ADS_MORE_URL, ADS_RULE, AI_SITES, DPI_PROXY,
    GAME_PROCESSES, GAME_SITES, RU_DIRECT_SITES, TG_WEB_GROUP, WARP_LIMITED_PROXY,
};
#[cfg(any(target_os = "macos", test))]
pub(crate) use tun::{bind_macos_tun_outbound, configure_preopened_tun};
#[cfg(any(target_os = "android", test))]
pub(crate) use tun::configure_android_tun;
pub use tun::{fake_ip_only_for_core, ANDROID_MTU};

use overlays::ADS_LIST;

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

/// Keys the app owns: whatever the profile says is dropped.
const OWNED_KEYS: &[&str] = &[
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "mixed-port",
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "secret",
    "bind-address",
    "allow-lan",
    "authentication",
    "skip-auth-prefixes",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "tun",
];

const LAN_RULES: &[&str] = &[
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
];

const FAKE_IP_FILTER: &[&str] = &[
    "*.lan",
    "+.lan",
    "*.local",
    "+.local",
    "*.localdomain",
    "+.home.arpa",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "connectivitycheck.gstatic.com",
    "detectportal.firefox.com",
    "captive.apple.com",
    "time.*.com",
    "time.*.gov",
    "time.*.apple.com",
    "ntp.*.com",
    "+.pool.ntp.org",
    "stun.*.*",
    "stun.*.*.*",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "+.turn.*.*",
    "+.xboxlive.com",
    "xbox.*.*.microsoft.com",
    "+.stun.playstation.net",
    "*.n.n.srv.nintendo.net",
    "localhost.ptlogin2.qq.com",
    "WORKGROUP",
];

const SNIFFER_YAML: &str = "enable: true
force-dns-mapping: true
parse-pure-ip: true
sniff:
  HTTP:
    ports: [80, 8080-8880]
    override-destination: true
  TLS:
    ports: [443, 8443]
  QUIC:
    ports: [443, 8443]
skip-domain:
  - '+.push.apple.com'
";

pub const LINUX_ROUTING_MARK: u32 = 6666;

#[derive(Debug, Clone, Default, Serialize)]
pub struct BuildInfo {
    /// Selector groups that carry the default route (chains are offered there).
    pub main_groups: Vec<String>,
    pub chain_exits: Vec<String>,
    pub broken_chains: Vec<String>,
    /// A chain enters through the built-in WARP.
    pub warp_entry: bool,
    pub proxy_count: usize,
    /// Rules in front of the profile's own (always-direct lists + user rules + LAN): the UI skips
    /// this many entries of the core's rule list to show "rules from the profile".
    pub injected_rules: usize,
    /// User rules that were left out of the config, with the reason.
    pub rule_issues: Vec<RuleIssue>,
    /// Servers handed to Xray: name -> protocol in the profile (`vless`, `vmess`, `trojan`, `ss`).
    pub xray_kinds: BTreeMap<String, String>,
    /// Of those, how many get their TLS handshake cut up.
    pub xray_dpi_nodes: usize,
    /// Servers Xray should have run but cannot: "name: reason".
    pub xray_skipped: Vec<String>,
    /// Of those, how many are switched off because mihomo cannot run them either.
    pub xray_blocked: usize,
    /// A chosen VPN profile with no server left: traffic is held back, not sent from the person's own address.
    pub paused: bool,
}

/// What the person sees while a VPN profile has no server left (the app's own requests still go out).
pub const PAUSED_NO_SERVERS: &str = "the subscription has no servers left: traffic is paused, not sent without the VPN. Update the subscription or pick another one";

/// The app's own processes: they keep going out directly while the VPN is paused, so the subscription can be updated.
const OWN_PROCESSES: [&str; 5] = ["Kometfy.exe", "prismroute.exe", "Kometfy", "prismroute", "dev.prismroute.console"];

/// A server that vanishes from a subscription makes a selector fall back to its first member: `DIRECT` goes last
/// in every selector, so the fallback is another server, never the person's own address. A `DIRECT` chosen on
/// purpose stays chosen (the core remembers the choice by name). A group whose server list is not downloaded yet holds
/// the traffic back too: by default the core sends it directly.
fn direct_last(root: &mut Mapping) {
    let Some(Value::Sequence(groups)) = root.get_mut("proxy-groups") else { return };
    for g in groups.iter_mut().filter_map(Value::as_mapping_mut) {
        if g.contains_key("use") && !g.contains_key("empty-fallback") {
            put(g, "empty-fallback", "REJECT");
        }
        if str_of(g, "type") != Some("select") {
            continue;
        }
        if let Some(Value::Sequence(members)) = g.get_mut("proxies") {
            let has_server = members.iter().any(|m| !matches!(m.as_str(), Some("DIRECT" | "REJECT" | "REJECT-DROP" | "PASS")));
            if has_server && members.first().and_then(Value::as_str) == Some("DIRECT") {
                let direct = members.remove(0);
                members.push(direct);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleIssue {
    pub id: String,
    pub reason: String,
}

/// The Xray side of a build: the config for the helper process and where it listens.
pub struct XrayBuilt {
    pub json: String,
    pub nodes: usize,
    pub port: u16,
    pub secret: String,
    /// Outbound tag in `json` -> server name (to tell which server the core objects to).
    pub tags: BTreeMap<String, String>,
}

pub struct Built {
    pub yaml: String,
    pub info: BuildInfo,
    pub xray: Option<XrayBuilt>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeInfo {
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: u64,
}

fn parse_root(text: Option<&str>) -> Result<Mapping> {
    let Some(t) = text.filter(|t| !t.trim().is_empty()) else {
        return Ok(Mapping::new());
    };
    let mut v: Value = serde_yaml::from_str(t)?;
    v.apply_merge()?;
    match v {
        Value::Mapping(m) => Ok(m),
        _ => Err(Error::msg("profile root must be a YAML mapping")),
    }
}

fn ensure_seq(root: &mut Mapping, key: &str) {
    if !matches!(root.get(key), Some(Value::Sequence(_))) {
        root.insert(k(key), Value::Sequence(vec![]));
    }
}

fn names_of(root: &Mapping, key: &str) -> Vec<String> {
    root.get(key)
        .and_then(Value::as_sequence)
        .map(|s| {
            s.iter()
                .filter_map(|v| v.as_mapping().and_then(|m| str_of(m, "name")).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn seq_len(root: &Mapping, key: &str) -> usize {
    root.get(key).and_then(Value::as_sequence).map_or(0, Vec::len)
}

fn safe_rule_part(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains([',', '\n', '\r'])
}

fn dns_block(s: &Settings, profile_dns: Option<&Mapping>) -> Mapping {
    if !s.dns.override_profile {
        if let Some(p) = profile_dns {
            let mut d = p.clone();
            put(&mut d, "enable", true);
            if !d.contains_key("enhanced-mode") {
                put(&mut d, "enhanced-mode", s.dns.enhanced_mode.as_str());
                if s.dns.enhanced_mode == "fake-ip" && !d.contains_key("fake-ip-range") {
                    put(&mut d, "fake-ip-range", s.dns.fake_ip_range.as_str());
                }
            }
            if d.get("default-nameserver")
                .and_then(Value::as_sequence)
                .is_none_or(|v| v.is_empty())
            {
                put(&mut d, "default-nameserver", strs(s.dns.default_nameserver.clone()));
            }
            if d.get("nameserver")
                .and_then(Value::as_sequence)
                .is_none_or(|v| v.is_empty())
            {
                put(&mut d, "nameserver", strs(s.dns.nameserver.clone()));
            }
            return d;
        }
    }
    let mut d = Mapping::new();
    put(&mut d, "enable", true);
    put(&mut d, "ipv6", s.ipv6);
    put(&mut d, "enhanced-mode", s.dns.enhanced_mode.as_str());
    if s.dns.enhanced_mode == "fake-ip" {
        put(&mut d, "fake-ip-range", s.dns.fake_ip_range.as_str());
        let mut filter: Vec<String> = FAKE_IP_FILTER.iter().map(|x| x.to_string()).collect();
        if let Some(extra) = profile_dns
            .and_then(|p| p.get("fake-ip-filter"))
            .and_then(Value::as_sequence)
        {
            for item in extra.iter().filter_map(Value::as_str) {
                if !filter.iter().any(|existing| existing == item) {
                    filter.push(item.to_string());
                }
            }
        }
        put(&mut d, "fake-ip-filter", strs(filter));
    }
    put(&mut d, "default-nameserver", strs(s.dns.default_nameserver.clone()));
    put(&mut d, "nameserver", strs(s.dns.nameserver.clone()));
    // plain DNS only when no encrypted resolver found an address, so its forged "no such site" never wins
    // (not `fallback-lazy-query`: with it, mihomo 1.19.34 never asks the fallback when every encrypted one fails)
    put(&mut d, "fallback", strs(s.dns.default_nameserver.clone()));
    let mut filter = Mapping::new();
    put(&mut filter, "geoip", false);
    d.insert(k("fallback-filter"), Value::Mapping(filter));
    if !s.dns.proxy_server_nameserver.is_empty() {
        put(
            &mut d,
            "proxy-server-nameserver",
            strs(s.dns.proxy_server_nameserver.clone()),
        );
    }
    if let Some(policy) = profile_dns.and_then(|p| p.get("nameserver-policy")) {
        d.insert(k("nameserver-policy"), policy.clone());
    }
    d
}

fn tun_block(s: &Settings, enable: bool) -> Mapping {
    let mut t = Mapping::new();
    put(&mut t, "enable", enable);
    put(&mut t, "stack", s.tun.stack.as_str());
    put(&mut t, "device", s.tun.device.as_str());
    put(&mut t, "auto-route", s.tun.auto_route);
    put(&mut t, "auto-detect-interface", true);
    put(&mut t, "strict-route", s.tun.strict_route);
    put(&mut t, "endpoint-independent-nat", true);
    put(&mut t, "mtu", s.tun.mtu);
    if s.tun.dns_hijack {
        put(&mut t, "dns-hijack", strs(["any:53", "tcp://any:53"]));
    }
    t
}

fn main_groups(root: &Mapping) -> Vec<String> {
    let groups: Vec<&Mapping> = root
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .map(|s| s.iter().filter_map(Value::as_mapping).collect())
        .unwrap_or_default();
    let is_select = |name: &str| {
        groups
            .iter()
            .any(|g| str_of(g, "name") == Some(name) && str_of(g, "type") == Some("select"))
    };
    let mut out: Vec<String> = Vec::new();
    if let Some(rules) = root.get("rules").and_then(Value::as_sequence) {
        for r in rules.iter().rev() {
            if let Some(rest) = r.as_str().and_then(|s| s.strip_prefix("MATCH,")) {
                let target = rest.split(',').next().unwrap_or("").trim();
                if is_select(target) {
                    out.push(target.to_string());
                }
                break;
            }
        }
    }
    if let Some(first) = groups.iter().find(|g| str_of(g, "type") == Some("select")) {
        if let Some(n) = str_of(first, "name") {
            if !out.iter().any(|o| o == n) {
                out.push(n.to_string());
            }
        }
    }
    out
}

fn resolve_target(
    t: &str,
    main: &[String],
    exits: &HashMap<String, String>,
    known: &HashSet<String>,
) -> std::result::Result<String, String> {
    match t {
        "@proxy" => main
            .first()
            .cloned()
            .ok_or_else(|| "this profile has no proxy group".to_string()),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" => Ok(t.to_string()),
        _ if t.starts_with("@chain:") => exits
            .get(&t["@chain:".len()..])
            .cloned()
            .ok_or_else(|| "the chain is not active in this profile".to_string()),
        _ if known.contains(t) => Ok(t.to_string()),
        _ => Err(format!("“{t}” is not in this profile")),
    }
}

/// YouTube and Discord as rule sets, for the route to the DPI engine (with a spelled-out list beside them,
/// for the moment before the sets are downloaded).
const YOUTUBE_LIST: &str = "https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geosite/release/mihomo/youtube.mrs";
const DISCORD_LIST: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/discord.mrs";

/// A domain rule set (`.mrs`) the core fetches itself, under a name of ours so a profile's own sets stay apart.
fn add_rule_set(root: &mut Mapping, name: &str, url: &str) {
    if !matches!(root.get("rule-providers"), Some(Value::Mapping(_))) {
        root.insert(k("rule-providers"), Value::Mapping(Mapping::new()));
    }
    let mut set = Mapping::new();
    set.insert(k("type"), Value::from("http"));
    set.insert(k("behavior"), Value::from("domain"));
    set.insert(k("format"), Value::from("mrs"));
    set.insert(k("url"), Value::from(url));
    set.insert(k("path"), Value::from(format!("./ruleset/{name}.mrs")));
    set.insert(k("interval"), Value::from(86400));
    if let Some(Value::Mapping(sets)) = root.get_mut("rule-providers") {
        sets.insert(k(name), Value::Mapping(set));
    }
}

/// Xray servers since v26.9.8 let a Reality client in only with an X25519MLKEM768 key share in its hello, and
/// mihomo leaves it out unless it is told to keep it. A profile that decides for itself is obeyed.
fn keep_reality_key_share(root: &mut Mapping) {
    let Some(Value::Sequence(proxies)) = root.get_mut("proxies") else { return };
    for m in proxies.iter_mut().filter_map(Value::as_mapping_mut) {
        if let Some(Value::Mapping(r)) = m.get_mut("reality-opts") {
            r.entry(k("support-x25519mlkem768")).or_insert(Value::Bool(true));
        }
    }
}

/// What "TLS compatibility" replaces with Firefox: on some networks VLESS + Reality with these breaks off, while
/// Firefox gets through. Edge is no way out either: current Reality servers refuse its hello.
const FIREFOX_REPLACES: [&str; 4] = ["chrome", "safari", "ios", "edge"];

/// mihomo before this one leaves the post-quantum key share out of its Firefox hello, so current Reality servers
/// refuse it (checked on loopback against Xray 26.10.31: 1.19.33 fails, 1.19.34 gets in).
pub const FIREFOX_MIHOMO: &str = "v1.19.34";

fn firefox_fingerprint(root: &mut Mapping) {
    let Some(Value::Sequence(proxies)) = root.get_mut("proxies") else { return };
    for m in proxies.iter_mut().filter_map(Value::as_mapping_mut) {
        let replace = match str_of(m, "client-fingerprint") {
            Some(f) => FIREFOX_REPLACES.contains(&f.to_ascii_lowercase().as_str()),
            // a Reality server without one is Chrome to both cores
            None => m.contains_key("reality-opts"),
        };
        if replace {
            put(m, "client-fingerprint", "firefox");
        }
    }
}

/// Name (with a number) of the providers the app writes itself, next to the core's config: the nodes of its WARP, which
/// it replaces one by one while the core runs.
pub const OWN_PROVIDER: &str = "kometfy-warp-";

/// Build the runtime config without user rules (validation of freshly imported profiles).
pub fn build(
    profile_yaml: Option<&str>,
    active_profile: Option<&str>,
    s: &Settings,
    chains: &[Chain],
    tun_on: bool,
) -> Result<Built> {
    build_with_rules(profile_yaml, active_profile, s, chains, &[], tun_on)
}

/// Build the runtime config. `tun_on` is the live TUN state to bake into the file, so a hot reload
/// never flips it.
pub fn build_with_rules(
    profile_yaml: Option<&str>,
    active_profile: Option<&str>,
    s: &Settings,
    chains: &[Chain],
    user_rules: &[UserRule],
    tun_on: bool,
) -> Result<Built> {
    build_all(profile_yaml, active_profile, s, chains, user_rules, tun_on, None, None)
}

/// [`build_with_rules`] plus the Xray helper: with `xray` set, the servers it takes over are
/// replaced by SOCKS5 nodes that point to it and `Built::xray` holds its config. `warp` is the
/// built-in WARP for the chains that have it as a hop.
#[allow(clippy::too_many_arguments)]
pub fn build_all(
    profile_yaml: Option<&str>,
    active_profile: Option<&str>,
    s: &Settings,
    chains: &[Chain],
    user_rules: &[UserRule],
    tun_on: bool,
    xray: Option<&XrayRun>,
    warp: Option<&chain::WarpHop>,
) -> Result<Built> {
    let mut root = parse_root(profile_yaml)?;
    let profile_dns = root.get("dns").and_then(Value::as_mapping).cloned();
    for key in OWNED_KEYS {
        root.remove(*key);
    }
    ensure_seq(&mut root, "proxies");
    ensure_seq(&mut root, "proxy-groups");
    ensure_seq(&mut root, "rules");

    let proxy_names = names_of(&root, "proxies");
    let has_providers = root
        .get("proxy-providers")
        .and_then(Value::as_mapping)
        .is_some_and(|m| !m.is_empty());
    // a chosen VPN profile with no server left must not quietly send everything from the person's own address
    let paused = active_profile.is_some() && profile_yaml.is_some() && proxy_names.is_empty() && !has_providers;
    if proxy_names.is_empty() && !has_providers {
        root.insert(k("proxy-groups"), Value::Sequence(vec![]));
        if paused {
            let mut rules: Vec<String> = OWN_PROCESSES.iter().map(|p| format!("PROCESS-NAME,{p},DIRECT")).collect();
            rules.push("MATCH,REJECT".into());
            root.insert(k("rules"), strs(rules));
        } else {
            root.insert(k("rules"), strs(["MATCH,DIRECT"]));
        }
    } else {
        direct_last(&mut root);
        if seq_len(&root, "proxy-groups") == 0 && !has_providers {
            root.insert(
                k("proxy-groups"),
                Value::Sequence(subscription::default_groups(&proxy_names)),
            );
        }
        if seq_len(&root, "rules") == 0 {
            let target = names_of(&root, "proxy-groups")
                .into_iter()
                .next()
                .unwrap_or_else(|| "DIRECT".into());
            root.insert(k("rules"), strs([format!("MATCH,{target}")]));
        }
    }

    // "always direct" lists from older versions (the rule editor owns this now, see Manager::new)
    let mut pre: Vec<String> = Vec::new();
    pre.extend(
        s.bypass
            .processes
            .iter()
            .filter(|p| safe_rule_part(p))
            .map(|p| format!("PROCESS-NAME,{},DIRECT", p.trim())),
    );
    pre.extend(
        s.bypass
            .domains
            .iter()
            .filter(|d| safe_rule_part(d))
            .map(|d| format!("DOMAIN-SUFFIX,{},DIRECT", d.trim())),
    );
    pre.extend(s.bypass.cidrs.iter().filter(|c| safe_rule_part(c)).map(|c| {
        let kind = if c.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
        format!("{kind},{},DIRECT,no-resolve", c.trim())
    }));

    let mut info = BuildInfo {
        main_groups: main_groups(&root),
        proxy_count: proxy_names.len(),
        paused,
        ..Default::default()
    };
    let report = chain::inject(&mut root, chains, &info.main_groups, warp);
    info.warp_entry = report.warp_entry;
    info.chain_exits = report.exits;
    info.broken_chains = report.broken;
    keep_reality_key_share(&mut root);
    if s.tls_fingerprint == crate::settings::TlsFingerprint::Firefox {
        firefox_fingerprint(&mut root);
    }

    // After the chains: their hops after the first carry a `dialer-proxy` and stay with mihomo,
    // while a first hop that Xray runs is simply a SOCKS5 node to them.
    let mut xray_built = None;
    if let Some(run) = xray {
        let plan = xray_conf::plan(&mut root, run);
        info.xray_skipped = plan.skipped.iter().map(|(n, why)| format!("{n}: {why}")).collect();
        if plan.nodes > 0 {
            info.xray_kinds = plan.kinds;
            info.xray_dpi_nodes = plan.dpi_nodes;
            xray_built = Some(XrayBuilt {
                json: plan.json,
                nodes: plan.nodes,
                port: run.port,
                secret: run.secret.clone(),
                tags: plan.tags,
            });
            // Xray's own connections to the servers must not enter the TUN again and come back to it
            if safe_rule_part(&run.exe_name) {
                pre.insert(0, format!("PROCESS-NAME,{},DIRECT", run.exe_name.trim()));
            }
        }
    }

    for name in xray_conf::block_orphans(&mut root) {
        info.xray_blocked += 1;
        if !info.xray_skipped.iter().any(|s| s.starts_with(&format!("{name}: "))) {
            info.xray_skipped.push(format!("{name}: works only through the Xray core"));
        }
    }

    // User rules: resolve their symbolic targets against what this profile really has (after the
    // chain clones exist). A rule that cannot be resolved is skipped and reported, never half-applied.
    let exits_by_id: HashMap<String, String> = chains
        .iter()
        .map(|c| (c.id.clone(), chain::exit_name(c)))
        .filter(|(_, exit)| info.chain_exits.contains(exit))
        .collect();
    let mut known: HashSet<String> = names_of(&root, "proxies")
        .into_iter()
        .chain(names_of(&root, "proxy-groups"))
        .collect();
    known.insert("GLOBAL".into());
    let rule_sets: HashSet<String> = root
        .get("rule-providers")
        .and_then(Value::as_mapping)
        .map(|m| m.keys().filter_map(|k| k.as_str().map(String::from)).collect())
        .unwrap_or_default();
    for r in user_rules.iter().filter(|r| r.enabled) {
        if r.kind == "RULE-SET" && !rule_sets.contains(&r.value) {
            info.rule_issues.push(RuleIssue {
                id: r.id.clone(),
                reason: format!("rule set “{}” is not in this profile", r.value),
            });
            continue;
        }
        match resolve_target(&r.target, &info.main_groups, &exits_by_id, &known) {
            Ok(target) => pre.push(r.rule_line(&target)),
            Err(reason) => info.rule_issues.push(RuleIssue {
                id: r.id.clone(),
                reason,
            }),
        }
    }
    // Online games in one piece, direct (configurable in Smart mode; full VPN mode ignores rules)
    if s.smart.direct_games {
        pre.extend(GAME_PROCESSES.iter().map(|p| format!("PROCESS-NAME,{p},DIRECT")));
    }
    // Ads below the user's rules, so a site the user lets through on purpose wins
    if s.adblock {
        add_rule_set(&mut root, "kometfy-ads-all", ADS_LIST);
        pre.push(ADS_RULE.to_string());
    }
    // LAN stays below the user's rules (so "send 192.168.1.5 through the proxy" can win), above the profile's
    pre.extend(LAN_RULES.iter().map(|r| r.to_string()));
    info.injected_rules = pre.len();
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        let mut merged: Vec<Value> = pre.into_iter().map(Value::String).collect();
        merged.append(rules);
        *rules = merged;
    }

    put(&mut root, "mixed-port", s.mixed_port);
    put(&mut root, "allow-lan", s.allow_lan);
    if s.allow_lan {
        put(&mut root, "bind-address", "*");
    }
    put(&mut root, "mode", s.mode.as_str());
    put(&mut root, "log-level", s.log_level.as_str());
    put(&mut root, "ipv6", s.ipv6);
    put(&mut root, "external-controller", format!("127.0.0.1:{}", s.controller_port));
    put(&mut root, "secret", s.secret.as_str());
    put(&mut root, "unified-delay", s.unified_delay);
    put(&mut root, "tcp-concurrent", s.tcp_concurrent);
    put(&mut root, "keep-alive-idle", 15u64);
    put(&mut root, "keep-alive-interval", 15u64);
    put(&mut root, "find-process-mode", s.find_process_mode.as_str());
    #[cfg(target_os = "linux")]
    put(&mut root, "routing-mark", LINUX_ROUTING_MARK);
    put(&mut root, "geo-auto-update", false);
    let mut prof = Mapping::new();
    put(&mut prof, "store-selected", true);
    put(&mut prof, "store-fake-ip", true);
    put(&mut root, "profile", prof);

    put(&mut root, "tun", tun_block(s, tun_on));
    root.insert(k("dns"), Value::Mapping(dns_block(s, profile_dns.as_ref())));
    if !root.contains_key("sniffer") {
        root.insert(k("sniffer"), serde_yaml::from_str(SNIFFER_YAML)?);
    }

    Ok(Built {
        yaml: serde_yaml::to_string(&Value::Mapping(root))?,
        info,
        xray: xray_built,
    })
}

/// Extract `(server, port)` from a mihomo proxy mapping, supporting both top-level `server`/`port`
/// and WireGuard / AmneziaWG `peers: [{ server, port }]` syntax.
fn proxy_endpoint(m: &Mapping) -> (String, u64) {
    let top_server = str_of(m, "server").unwrap_or("").trim().to_string();
    let top_port = m.get("port").and_then(Value::as_u64).unwrap_or(0);
    if !top_server.is_empty() {
        return (top_server, top_port);
    }
    if let Some(peer) = m
        .get("peers")
        .and_then(Value::as_sequence)
        .and_then(|seq| seq.first())
        .and_then(Value::as_mapping)
    {
        let s = str_of(peer, "server").unwrap_or("").trim().to_string();
        let p = peer.get("port").and_then(Value::as_u64).unwrap_or(0);
        return (s, p);
    }
    (String::new(), top_port)
}

/// Plain proxies of a profile, for pickers (chain builder) that work with the core stopped.
/// A profile's servers by name (the first of a repeated name), for a chain that reaches into another subscription.
pub fn proxies_by_name(profile_yaml: &str) -> HashMap<String, Mapping> {
    let Ok(root) = parse_root(Some(profile_yaml)) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for m in root.get("proxies").and_then(Value::as_sequence).into_iter().flatten().filter_map(Value::as_mapping) {
        if let Some(name) = str_of(m, "name") {
            out.entry(name.to_string()).or_insert_with(|| m.clone());
        }
    }
    out
}

pub fn list_nodes(profile_yaml: &str) -> Vec<NodeInfo> {
    let Ok(root) = parse_root(Some(profile_yaml)) else {
        return vec![];
    };
    let mut seen = HashSet::new();
    root.get("proxies")
        .and_then(Value::as_sequence)
        .map(|seq| {
            seq.iter()
                .filter_map(Value::as_mapping)
                .filter_map(|m| {
                    let name = str_of(m, "name")?.to_string();
                    let (server, port) = proxy_endpoint(m);
                    seen.insert(name.clone()).then(|| NodeInfo {
                        kind: str_of(m, "type").unwrap_or("?").to_string(),
                        server,
                        port,
                        name,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Extract every proxy server host (literal IP or domain) from a profile YAML, including WireGuard
/// `peers:` arrays, so WinDivert (`ipset-exclude-vpn.txt`) never touches VPN/WARP server packets.
pub fn extract_server_hosts(profile_yaml: &str) -> Vec<String> {
    let Ok(root) = parse_root(Some(profile_yaml)) else {
        return vec![];
    };
    let mut hosts = Vec::new();
    let mut push = |raw: &str| {
        let h = raw.trim().trim_matches(|c| c == '[' || c == ']');
        if !h.is_empty()
            && h != "127.0.0.1"
            && h != "::1"
            && !h.eq_ignore_ascii_case("localhost")
            && !hosts.iter().any(|x: &String| x.eq_ignore_ascii_case(h))
        {
            hosts.push(h.to_string());
        }
    };
    if let Some(seq) = root.get("proxies").and_then(Value::as_sequence) {
        for m in seq.iter().filter_map(Value::as_mapping) {
            if let Some(s) = str_of(m, "server") {
                push(s);
            }
            if let Some(peers) = m.get("peers").and_then(Value::as_sequence) {
                for p in peers.iter().filter_map(Value::as_mapping) {
                    if let Some(s) = str_of(p, "server") {
                        push(s);
                    }
                }
            }
        }
    }
    hosts
}
