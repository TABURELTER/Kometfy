//! Optional routing overlays: DPI bypass, extra ad lists, games, and AI sites.
#![allow(unused_imports)]
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;
use serde_yaml::{Mapping, Value};

use crate::{
    chain::{self, Chain},
    error::{Error, Result},
    rules::UserRule,
    settings::{RoutePreference, Settings, SmartSettings},
    subscription,
    util::{k, put, str_of, strs},
    xray_conf::{self, XrayRun},
};
use super::{add_rule_set, ensure_seq, parse_root, DISCORD_LIST, LAN_RULES, YOUTUBE_LIST};

/// The name of the engine in the core's config.
pub const DPI_PROXY: &str = "DPI";

/// MetaCubeX Russian domains `.mrs` rule-set for Smart mode's `direct_ru` split.
pub(super) const RU_DIRECT_LIST: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ru.mrs";

/// Fast built-in Russian TLD & service suffixes routed `DIRECT` before `MATCH` in Smart mode
/// (works immediately before `.mrs` rule sets finish downloading).
pub const RU_DIRECT_SITES: [&str; 16] = [
    "ru",
    "su",
    "xn--p1ai",
    "by",
    "vk.com",
    "vk.me",
    "vk.cc",
    "yandex.com",
    "yandex.net",
    "ya.ru",
    "ozon.com",
    "wildberries.by",
    "avito.st",
    "2gis.com",
    "sber.ru",
    "gosuslugi.ru",
];

/// How combined `SmartHybridVPN` + `Zapret2` mode offloads DPI-bypassable traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartDpiTarget {
    /// Windows kernel `winws2.exe` (WinDivert): mihomo routes matching traffic `DIRECT` and
    /// WinDivert applies Lua desync on the physical NIC (while excluding `198.18.0.0/15` & VPN IPs).
    DirectWinDivert,
    /// In-process `zapret2-rs` SOCKS5 listener on `127.0.0.1:<port>` (Android, macOS, Linux, or
    /// Windows userspace mode): mihomo routes matching traffic to the `DPI` SOCKS5 proxy.
    SocksProxy(u16),
}

/// Apply Smart Hybrid VPN routing overlays on top of a built profile YAML (only used in
/// `SmartHybridVPN` + `mode: rule`; never in `FullTunnelVPN` or `FreeAntiDPI`):
///
/// 1. **Above profile rules (right after `LAN_RULES`)**:
///    - Explicit / benchmark-learned `smart.domain_routes` (`Zapret` / `Vpn` / `Direct`).
///    - Combined Zapret2 offload (`YouTube`, `Discord`, optional `user_domains`) when `dpi_target`
///      is `Some` and `smart.combine_zapret` is enabled. This beats subscription rules that would
///      otherwise force YouTube/Discord through a slow VPN server, while still staying *below* the
///      user's own rules, AdBlock, Games DNS, and LAN rules.
/// 2. **Below profile rules (right before `MATCH,...`)**:
///    - `smart.route_ai_via_vpn`: ensures AI services (`kometfy-ai`) use `main_group` even on
///      whitelist profiles ending in `MATCH,DIRECT`.
///    - `smart.direct_ru`: ensures `.ru`/`.su`/`.рф` and Russian services stay `DIRECT` on raw
///      `vless://`, WireGuard, and WARP profiles without overriding explicit profile rules.
///
/// Returns `(updated_yaml, added_top_rules)` so `BuildInfo::injected_rules` stays accurate.
pub fn with_smart_routing(
    yaml: &str,
    smart: &SmartSettings,
    dpi_target: Option<SmartDpiTarget>,
    zapret_user_domains: &[String],
    main_group: Option<&str>,
    extra_ai: &[String],
) -> Result<(String, usize)> {
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    ensure_seq(&mut root, "proxies");
    ensure_seq(&mut root, "rules");

    let mut need_dpi_proxy_port: Option<u16> = None;
    let dpi_rule_target: Option<&str> = match dpi_target {
        Some(SmartDpiTarget::DirectWinDivert) => Some("DIRECT"),
        Some(SmartDpiTarget::SocksProxy(port)) => {
            need_dpi_proxy_port = Some(port);
            Some(DPI_PROXY)
        }
        None => None,
    };

    let mut top_rules: Vec<Value> = Vec::new();
    let mut used_socks_dpi = false;

    // 1a. Per-domain explicit / benchmarked routes (highest priority among Smart rules).
    for dr in &smart.domain_routes {
        let Some(domain) = crate::zapret::clean_domain(&dr.domain) else {
            continue;
        };
        let target = match dr.route {
            RoutePreference::Auto => continue,
            RoutePreference::Direct => "DIRECT",
            RoutePreference::Vpn => match main_group {
                Some(g) => g,
                None => continue,
            },
            RoutePreference::Zapret => match dpi_rule_target {
                Some(t) => {
                    if t == DPI_PROXY {
                        used_socks_dpi = true;
                    }
                    t
                }
                // Fallback to VPN if Zapret2 is currently inactive so the site still opens.
                None => match main_group {
                    Some(g) => g,
                    None => continue,
                },
            },
        };
        if target == DPI_PROXY {
            top_rules.push(Value::from(format!(
                "AND,((NETWORK,UDP),(DOMAIN-SUFFIX,{domain})),{DPI_PROXY}"
            )));
        }
        top_rules.push(Value::from(format!("DOMAIN-SUFFIX,{domain},{target}")));
    }

    // 1b. Combined Zapret2 offload for YouTube, Discord, and optional user domains.
    if smart.combine_zapret {
        if let Some(target) = dpi_rule_target {
            if smart.zapret_youtube {
                add_rule_set(&mut root, "kometfy-youtube", YOUTUBE_LIST);
                if target == DPI_PROXY {
                    used_socks_dpi = true;
                    top_rules.push(Value::from(format!(
                        "AND,((NETWORK,UDP),(DOMAIN-SUFFIX,googlevideo.com)),{DPI_PROXY}"
                    )));
                }
                top_rules.push(Value::from(format!("RULE-SET,kometfy-youtube,{target}")));
                for d in crate::zapret2_proxy::YOUTUBE_SITES {
                    top_rules.push(Value::from(format!("DOMAIN-SUFFIX,{d},{target}")));
                }
            }
            if smart.zapret_discord {
                add_rule_set(&mut root, "kometfy-discord", DISCORD_LIST);
                if target == DPI_PROXY {
                    used_socks_dpi = true;
                }
                top_rules.push(Value::from(format!("RULE-SET,kometfy-discord,{target}")));
                for d in crate::zapret2_proxy::DISCORD_SITES {
                    top_rules.push(Value::from(format!("DOMAIN-SUFFIX,{d},{target}")));
                }
            }
            if smart.zapret_user_domains {
                for raw in zapret_user_domains {
                    if let Some(d) = crate::zapret::clean_domain(raw) {
                        if target == DPI_PROXY {
                            used_socks_dpi = true;
                        }
                        top_rules.push(Value::from(format!("DOMAIN-SUFFIX,{d},{target}")));
                    }
                }
            }
        }
    }

    // Register local `DPI` SOCKS5 proxy only when at least one rule actually points to it.
    if used_socks_dpi {
        if let Some(port) = need_dpi_proxy_port {
            let already = root
                .get("proxies")
                .and_then(Value::as_sequence)
                .is_some_and(|list| {
                    list.iter()
                        .filter_map(Value::as_mapping)
                        .any(|m| str_of(m, "name") == Some(DPI_PROXY))
                });
            if !already {
                let mut proxy = Mapping::new();
                proxy.insert(k("name"), Value::from(DPI_PROXY));
                proxy.insert(k("type"), Value::from("socks5"));
                proxy.insert(k("server"), Value::from("127.0.0.1"));
                proxy.insert(k("port"), Value::from(port));
                proxy.insert(k("udp"), Value::from(true));
                if let Some(Value::Sequence(list)) = root.get_mut("proxies") {
                    list.push(Value::Mapping(proxy));
                }
            }
        }
    }

    // 2. Tail rules placed right before final `MATCH,...` (below profile's explicit rules).
    let mut tail_rules: Vec<Value> = Vec::new();
    if smart.route_ai_via_vpn {
        if let Some(group) = main_group {
            let builtin: Vec<&str> = AI_SITES.to_vec();
            let sites = merged(&builtin, extra_ai);
            if !matches!(root.get("rule-providers"), Some(Value::Mapping(_))) {
                root.insert(k("rule-providers"), Value::Mapping(Mapping::new()));
            }
            let mut set = Mapping::new();
            set.insert(k("type"), Value::from("inline"));
            set.insert(k("behavior"), Value::from("domain"));
            set.insert(
                k("payload"),
                Value::Sequence(sites.iter().map(|d| Value::from(format!("+.{d}"))).collect()),
            );
            if let Some(Value::Mapping(sets)) = root.get_mut("rule-providers") {
                sets.insert(k("kometfy-smart-ai"), Value::Mapping(set));
            }
            for d in AI_DIRECT {
                tail_rules.push(Value::from(format!("DOMAIN-SUFFIX,{d},DIRECT")));
            }
            tail_rules.push(Value::from(format!("RULE-SET,kometfy-smart-ai,{group}")));
        }
    }
    if smart.direct_ru {
        add_rule_set(&mut root, "kometfy-ru-direct", RU_DIRECT_LIST);
        tail_rules.push(Value::from("RULE-SET,kometfy-ru-direct,DIRECT"));
        for d in RU_DIRECT_SITES {
            tail_rules.push(Value::from(format!("DOMAIN-SUFFIX,{d},DIRECT")));
        }
    }

    let added_top = top_rules.len();
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        if !top_rules.is_empty() {
            // Insert right after the last LAN rule (preserving user rules, games, adblock, LAN at the top).
            let after_lan = LAN_RULES
                .last()
                .and_then(|last_lan| rules.iter().position(|r| r.as_str() == Some(*last_lan)))
                .map_or(0, |i| i + 1);
            rules.splice(after_lan..after_lan, top_rules);
        }
        if !tail_rules.is_empty() {
            let before_match = match rules.last().and_then(Value::as_str) {
                Some(last) if last.starts_with("MATCH,") => rules.len() - 1,
                _ => rules.len(),
            };
            rules.splice(before_match..before_match, tail_rules);
        }
    }

    Ok((serde_yaml::to_string(&root)?, added_top))
}

/// The free mode's DPI route (Android, macOS): `sites` (YouTube, Discord, the user's own) go to the local
/// engine at `port`, just above the final catch-all rule. YouTube's QUIC is refused, so the browser falls
/// back to TCP, which the engine can change. Plain domain rules: no geosite.dat needed.
pub fn with_dpi(yaml: &str, port: u16, sites: &[String]) -> Result<String> {
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    let mut proxy = Mapping::new();
    proxy.insert(k("name"), Value::from(DPI_PROXY));
    proxy.insert(k("type"), Value::from("socks5"));
    proxy.insert(k("server"), Value::from("127.0.0.1"));
    proxy.insert(k("port"), Value::from(port));
    // UDP too: the engine sends a fake before the video servers' QUIC (`-a1`)
    proxy.insert(k("udp"), Value::from(true));
    ensure_seq(&mut root, "proxies");
    ensure_seq(&mut root, "rules");
    if let Some(Value::Sequence(list)) = root.get_mut("proxies") {
        list.push(Value::Mapping(proxy));
    }
    add_rule_set(&mut root, "kometfy-youtube", YOUTUBE_LIST);
    add_rule_set(&mut root, "kometfy-discord", DISCORD_LIST);
    // QUIC to the video servers goes through the engine (a fake first); the rest of QUIC stays direct,
    // which the provider measured on 12 November 2026 let through while it cut the same sites' TLS
    let mut ours: Vec<Value> = vec![
        Value::from(format!("AND,((NETWORK,UDP),(DOMAIN-SUFFIX,googlevideo.com)),{DPI_PROXY}")),
        Value::from("AND,((NETWORK,UDP),(DST-PORT,443)),DIRECT"),
        Value::from(format!("RULE-SET,kometfy-youtube,{DPI_PROXY}")),
        Value::from(format!("RULE-SET,kometfy-discord,{DPI_PROXY}")),
    ];
    ours.extend(sites.iter().map(|d| Value::from(format!("DOMAIN-SUFFIX,{d},{DPI_PROXY}"))));
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        let at = match rules.last().and_then(Value::as_str) {
            Some(last) if last.starts_with("MATCH,") => rules.len() - 1,
            _ => rules.len(),
        };
        rules.splice(at..at, ours);
    }
    Ok(serde_yaml::to_string(&root)?)
}

/// Online games whose whole traffic goes direct in the smart mode, under the user's own rules (so a rule that sends
/// one through the VPN still wins). Their sign-in domains are on the lists of what is blocked while their game
/// servers are not, so a game's session came half through the VPN's address and half from the user's own, and the
/// game threw it out: Battlefield 6 with "UNKNOWN ERROR 0:85011S". Players in Russia do the same by hand (the VPN
/// for the EA app, the game itself outside it). Windows names; elsewhere they match nothing.
pub const GAME_PROCESSES: &[&str] = &[
    "bf6.exe",
    "bf2042.exe",
    "bf1.exe",
    "bfv.exe",
    "FC25.exe",
    "FC26.exe",
    "r5apex.exe",
    "r5apex_dx12.exe",
    "cs2.exe",
    "dota2.exe",
    "VALORANT-Win64-Shipping.exe",
    "FortniteClient-Win64-Shipping.exe",
    "TslGame.exe",
    "RainbowSix.exe",
    "cod.exe",
    "GTA5.exe",
    "GTA5_Enhanced.exe",
    "EscapeFromTarkov.exe",
    "RustClient.exe",
    "Overwatch.exe",
    "destiny2.exe",
    "Warframe.x64.exe",
    "DeadByDaylight-Win64-Shipping.exe",
];

/// Ad and tracker blocking: the domains of the community's `category-ads-all` list (MetaCubeX's build) are
/// refused. A rule set the core downloads by itself (and refreshes daily), so it works where geosite.dat
/// is missing, as on a phone. (roscomvpn's `category-ads` used before had shrunk to an empty file.)
pub const ADS_RULE: &str = "RULE-SET,kometfy-ads-all,REJECT";
pub(super) const ADS_LIST: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ads-all.mrs";
/// The bigger list beside it: HaGeZi's Multi PRO mini (about 100 000 ad, tracker and malware domains, Russian
/// ad networks among them). The app downloads it and has the core pack it ([`with_more_ads`]).
pub const ADS_MORE: &str = "kometfy-ads-more";
pub const ADS_MORE_URL: &str = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.mini-onlydomains.txt";

/// Refuse the domains of the packed bigger list too, right below the first one. It is a file the app keeps
/// in `ruleset/` of the core's folder.
pub fn with_more_ads(yaml: &str) -> Result<String> {
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    if !matches!(root.get("rule-providers"), Some(Value::Mapping(_))) {
        root.insert(k("rule-providers"), Value::Mapping(Mapping::new()));
    }
    let mut set = Mapping::new();
    set.insert(k("type"), Value::from("file"));
    set.insert(k("behavior"), Value::from("domain"));
    set.insert(k("format"), Value::from("mrs"));
    set.insert(k("path"), Value::from(format!("./ruleset/{ADS_MORE}.mrs")));
    if let Some(Value::Mapping(sets)) = root.get_mut("rule-providers") {
        sets.insert(k(ADS_MORE), Value::Mapping(set));
    }
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        let at = rules.iter().position(|r| r.as_str() == Some(ADS_RULE)).map_or(0, |i| i + 1);
        rules.insert(at, Value::from(format!("RULE-SET,{ADS_MORE},REJECT")));
    }
    Ok(serde_yaml::to_string(&root)?)
}

/// The free route to AI services: a free public HTTP proxy, which lets through only the domains on its list (its full
/// PAC file; the short "free" one dropped the AI services on 20 November 2026 while the proxy still lets them through).
/// These are the AI ones of the full list, with Google's sign-in and the internal APIs its AI apps call, taken on
/// 20 November 2026: AI Studio broke without `*.clients6.google.com`, the account pages and three `-pa` APIs.
/// Left out on purpose though the list has them: `googleapis.com`, `gstatic.com`, `googleusercontent.com` and
/// `www.google.com` as a whole. Through one shared free proxy they would take YouTube's API, Android's Play services,
/// Chrome's updates and Google search (with its captchas for shared addresses). The backend's `ai_sites` adds names
/// without a release when a service needs more.
/// shortcut: a fixed copy of the proxy's list; read its PAC file at run time if the list changes often.
/// The proxies themselves come from the app build (`builtin::Builtin::ai_proxies`), not from this source.
pub(super) const AI_GROUP: &str = "Kometfy AI";
pub const AI_SITES: [&str; 112] = [
    // OpenAI
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com", "sora.com", "livekit.cloud",
    "openai-api.arkoselabs.com", "openaicom.imgix.net", "featuregates.org", "statsig.com", "statsigapi.net",
    // Anthropic
    "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com",
    // Google: the AI apps and their APIs
    "gemini.google.com", "gemini.google", "aistudio.google.com", "google.dev", "generativelanguage.googleapis.com",
    "clients6.google.com", "aisandbox-pa.googleapis.com", "content-aisandbox-pa.googleapis.com",
    "cloudcode-pa.googleapis.com", "content-cloudcode-pa.googleapis.com", "notebooklm.google.com", "notebooklm.google",
    "notebook.google.com", "notebook.google", "notebooklm-pa.googleapis.com", "labs.google", "withgoogle.com",
    "jules.google.com", "bard.google.com", "proactivebackend-pa.googleapis.com", "robinfrontend-pa.googleapis.com",
    "appcatalyst.pa.googleapis.com", "developerprofiles-pa.googleapis.com", "subscriptionsfirstparty-pa.googleapis.com",
    "idx.google.com", "colab.research.google.com", "opal.google", "learning.google.com", "cloud.google.com",
    "console.cloud.google.com",
    // Google: the account they sign in with (a page through the proxy and its sign-in direct would not agree)
    "accounts.google.com", "ogs.google.com", "myaccount.google.com", "apis.google.com", "consent.google.com",
    "lh3.google.com",
    // xAI, Microsoft, GitHub
    "x.ai", "grok.com", "grokusercontent.com", "copilot.microsoft.com", "copilot.com", "sydney.bing.com",
    "edgeservices.bing.com", "speech.platform.bing.com", "login.live.com", "githubcopilot.com",
    "copilot-proxy.githubusercontent.com", "designer.microsoft.com", "designerapp.officeapps.live.com",
    "designerapp.osi.office.net",
    // editors and agents
    "cursor.com", "api2.cursor.sh", "api3.cursor.sh", "agent.api5.cursor.sh", "agentn.api5.cursor.sh",
    "agent.global.api5.cursor.sh", "agentn.global.api5.cursor.sh", "prod.authentication.cursor.sh", "codeium.com",
    "windsurf.com", "jetbrains.ai", "account.jetbrains.com", "api.app.prod.grazie.aws.intellij.net", "trae.ai",
    "traecdn.ai", "marscode.com", "marscoding.com", "trae-api-sg.mchost.guru", "kilo.ai", "kilocode.ai",
    "app.cline.bot", "docs.cline.bot", "factory.ai",
    // other AI services
    "deepl.com", "elevenlabs.io", "openrouter.ai", "groq.com", "cloud.cerebras.ai", "api.cerebras.ai", "genspark.ai",
    "manus.im", "t3.chat", "duck.ai", "recraft.ai", "jina.ai", "hedra.com", "lightning.ai", "reve.art", "app.reve.com",
    "assemblyai.com", "deepgram.com", "granola.ai", "granola.so", "granola.club", "openevidence.com",
    "ai-chat.bsg.brave.com",
];
/// Supercell's games through a gaming DNS: it answers
/// the names of the game servers with its own relays, which reach Supercell from Russia and Belarus, and every
/// other name as it is. Measured on 13 November 2026: Brawl Stars, Clash Royale, Clash of Clans and Squad
/// Busters get relays (port 9339 open); it speaks DoH (HTTP/2 only) and DoT, not plain DNS.
/// The DNS servers come from the app build (`builtin::Builtin::games_dns`), not from this source.
pub const GAME_SITES: [&str; 8] = [
    "brawlstarsgame.com", "brawlstars.com", "clashroyaleapp.com", "clashroyale.com", "clashofclans.com",
    "squadbustersgame.com", "haydaygame.com", "boombeachgame.com",
];

/// Roblox's pictures (game icons, the catalog, avatars: tr.rbxcdn.com and the rest of rbxcdn.com). Roblox's DNS gives
/// a resolver in Russia a chain of names with no address at its end, so the pictures stay grey, while the same CDN
/// answers a resolver abroad and its edges open fine from Russia. Asked through Google's DNS as if from Finland (EDNS
/// Client Subnet), the names get those edges. Measured from Russia on 16 November 2026: no address without the
/// subnet, an Akamai edge with it, and the icon loaded in 0.17 s. Only the name is resolved this way: Roblox's
/// traffic keeps its route (through the VPN where the mode sends it there).
pub(super) const ROBLOX_CDN: &str = "+.rbxcdn.com";
pub(super) const ROBLOX_DNS: &str = "https://dns.google/dns-query#ecs=95.216.0.0/24&ecs-override=true";

/// The "Games" switch. Roblox's pictures get a resolver that finds them ([`ROBLOX_CDN`]). With the gaming DNS from the
/// app build (`servers`), Supercell's games ask it for their names and their traffic goes direct (past a VPN, for
/// the lowest ping), right above the LAN rules: below the user's own rules and ad blocking, above a profile's rules.
/// It reaches the games whose names and traffic go through the core: on a phone, and with TUN on a computer.
pub fn with_games(yaml: &str, extra: &[String], servers: &[String]) -> Result<String> {
    let sites = merged(&GAME_SITES, extra);
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    let dns = root.entry(k("dns")).or_insert_with(|| Value::Mapping(Mapping::new()));
    if let Value::Mapping(dns) = dns {
        if !matches!(dns.get("nameserver-policy"), Some(Value::Mapping(_))) {
            dns.insert(k("nameserver-policy"), Value::Mapping(Mapping::new()));
        }
        if let Some(Value::Mapping(policy)) = dns.get_mut("nameserver-policy") {
            policy.insert(k(ROBLOX_CDN), Value::Sequence(vec![Value::from(ROBLOX_DNS)]));
            if !servers.is_empty() {
                for d in &sites {
                    policy.insert(k(&format!("+.{d}")), Value::Sequence(servers.iter().map(|s| Value::from(s.as_str())).collect()));
                }
            }
        }
    }
    if servers.is_empty() {
        return Ok(serde_yaml::to_string(&root)?);
    }
    if !matches!(root.get("rule-providers"), Some(Value::Mapping(_))) {
        root.insert(k("rule-providers"), Value::Mapping(Mapping::new()));
    }
    let mut set = Mapping::new();
    set.insert(k("type"), Value::from("inline"));
    set.insert(k("behavior"), Value::from("domain"));
    set.insert(k("payload"), Value::Sequence(sites.iter().map(|d| Value::from(format!("+.{d}"))).collect()));
    if let Some(Value::Mapping(sets)) = root.get_mut("rule-providers") {
        sets.insert(k("kometfy-games"), Value::Mapping(set));
    }
    ensure_seq(&mut root, "rules");
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        let at = rules.iter().position(|r| r.as_str() == Some(LAN_RULES[0])).unwrap_or(0);
        rules.insert(at, Value::from("RULE-SET,kometfy-games,DIRECT"));
    }
    Ok(serde_yaml::to_string(&root)?)
}

/// The rest of what the AI proxy carries, with the AI services: the services that closed for Russia (Notion, Canva,
/// Adobe, Figma, the antiviruses' updates...). Written from the proxy's full PAC by scripts/proxy-sites.mjs, less the
/// names that stay off a shared proxy (Google as a whole, Windows' updates, big CDNs, telemetry); one name per line,
/// each with the names under it.
pub(super) const PROXY_SITES: &str = include_str!("../proxy_sites.txt");

/// The names of [`PROXY_SITES`].
pub fn proxy_sites() -> impl Iterator<Item = &'static str> {
    PROXY_SITES.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// The built-in list and the remote one (docs/BACKEND.md: it only adds), each name once.
fn merged(builtin: &[&str], extra: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(builtin.len() + extra.len());
    for d in builtin {
        if !out.iter().any(|o| o == d) {
            out.push(d.to_string());
        }
    }
    for d in extra {
        if !out.contains(d) {
            out.push(d.clone());
        }
    }
    out
}

/// What the proxy's list sends direct although it is under a name above (big downloads, a forum that refuses
/// data-centre addresses, Google's Antigravity, which the proxy's owner sends direct).
pub(super) const AI_DIRECT: [&str; 3] = ["community.openai.com", "downloads.cursor.com", "antigravity.google"];

/// Send AI services through the AI proxy, just above the final catch-all rule (and above the free mode's
/// QUIC rule: their QUIC is refused, so browsers fall back to TCP, which an HTTP proxy carries).
/// `proxies`: the AI proxies as `host:port`; without them the YAML is left as it is.
pub fn with_ai(yaml: &str, extra: &[String], proxies: &[String]) -> Result<String> {
    let proxies: Vec<(String, &str, u16)> = proxies
        .iter()
        .filter_map(|p| p.rsplit_once(':'))
        .filter_map(|(host, port)| Some((host, port.parse().ok()?)))
        .enumerate()
        .map(|(i, (host, port))| (format!("{AI_GROUP} {}", i + 1), host, port))
        .collect();
    if proxies.is_empty() {
        return Ok(yaml.to_string());
    }
    let builtin: Vec<&str> = AI_SITES.iter().copied().chain(proxy_sites()).collect();
    let sites = merged(&builtin, extra);
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    ensure_seq(&mut root, "proxies");
    ensure_seq(&mut root, "proxy-groups");
    ensure_seq(&mut root, "rules");
    if let Some(Value::Sequence(list)) = root.get_mut("proxies") {
        for (name, server, port) in &proxies {
            let mut p = Mapping::new();
            p.insert(k("name"), Value::from(name.as_str()));
            p.insert(k("type"), Value::from("http"));
            p.insert(k("server"), Value::from(*server));
            p.insert(k("port"), Value::from(*port));
            list.push(Value::Mapping(p));
        }
    }
    if let Some(Value::Sequence(list)) = root.get_mut("proxy-groups") {
        let mut g = Mapping::new();
        g.insert(k("name"), Value::from(AI_GROUP));
        g.insert(k("type"), Value::from("fallback"));
        g.insert(k("proxies"), Value::Sequence(proxies.iter().map(|(n, _, _)| Value::from(n.as_str())).collect()));
        // a name on the proxy's list, so the check goes through
        g.insert(k("url"), Value::from("https://www.gstatic.com/generate_204"));
        g.insert(k("interval"), Value::from(600));
        list.push(Value::Mapping(g));
    }
    if !matches!(root.get("rule-providers"), Some(Value::Mapping(_))) {
        root.insert(k("rule-providers"), Value::Mapping(Mapping::new()));
    }
    let mut set = Mapping::new();
    set.insert(k("type"), Value::from("inline"));
    set.insert(k("behavior"), Value::from("domain"));
    set.insert(k("payload"), Value::Sequence(sites.iter().map(|d| Value::from(format!("+.{d}"))).collect()));
    if let Some(Value::Mapping(sets)) = root.get_mut("rule-providers") {
        sets.insert(k("kometfy-ai"), Value::Mapping(set));
    }
    let mut ours: Vec<Value> = AI_DIRECT.iter().map(|d| Value::from(format!("DOMAIN-SUFFIX,{d},DIRECT"))).collect();
    ours.push(Value::from("AND,((NETWORK,UDP),(RULE-SET,kometfy-ai)),REJECT"));
    ours.push(Value::from(format!("RULE-SET,kometfy-ai,{AI_GROUP}")));
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        let at = match rules.last().and_then(Value::as_str) {
            Some(last) if last.starts_with("MATCH,") => rules.len() - 1,
            _ => rules.len(),
        };
        rules.splice(at..at, ours);
    }
    Ok(serde_yaml::to_string(&root)?)
}

pub const WARP_LIMITED_PROXY: &str = "WARP-LIMITED";

/// Telegram's web domains (links like t.me/channel, telegram.org, telegra.ph and the pictures of their previews).
/// Telegram's servers do not always answer Cloudflare WARP's addresses, while some providers restrict t.me directly:
/// the domains go through a `fallback` group that tries the tunnel first and, when the tunnel cannot reach
/// `https://t.me/`, goes direct. The app's own MTProto traffic is not touched: it is addressed by IP.
pub const TG_WEB_GROUP: &str = "Kometfy Telegram";
const TG_WEB_DOMAINS: [&str; 7] = ["t.me", "telegram.me", "telegram.org", "telegra.ph", "telesco.pe", "telegram-cdn.org", "tdesktop.com"];

pub fn with_telegram_web_fallback(yaml: &str, tunnel_group: &str) -> Result<String> {
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    ensure_seq(&mut root, "proxy-groups");
    ensure_seq(&mut root, "rules");
    if let Some(Value::Sequence(groups)) = root.get_mut("proxy-groups") {
        groups.retain(|g| g.as_mapping().and_then(|m| str_of(m, "name")) != Some(TG_WEB_GROUP));
        let mut g = Mapping::new();
        g.insert(k("name"), Value::from(TG_WEB_GROUP));
        g.insert(k("type"), Value::from("fallback"));
        g.insert(k("proxies"), Value::Sequence(vec![Value::from(tunnel_group), Value::from("DIRECT")]));
        g.insert(k("url"), Value::from("https://t.me/"));
        g.insert(k("interval"), Value::from(300));
        g.insert(k("timeout"), Value::from(4000));
        g.insert(k("lazy"), Value::from(true));
        groups.push(Value::Mapping(g));
    }
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        rules.retain(|r| !r.as_str().is_some_and(|r| r.ends_with(&format!(",{TG_WEB_GROUP}"))));
        // right after the LAN rules: above the profile's own catch-alls, below the user's rules
        let at = LAN_RULES
            .last()
            .and_then(|last| rules.iter().position(|r| r.as_str() == Some(*last)))
            .map_or(0, |i| i + 1);
        let ours = TG_WEB_DOMAINS.iter().map(|d| Value::from(format!("DOMAIN-SUFFIX,{d},{TG_WEB_GROUP}")));
        rules.splice(at..at, ours);
    }
    Ok(serde_yaml::to_string(&root)?)
}

/// Inject a loopback SOCKS5 listener bound to the active WARP upstream (`AUTO` or single WARP proxy)
/// (`upstream_port`) and a `WARP-LIMITED` outbound pointing to our local Tokio token-bucket relay
/// (`relay_port`) so `Manager` can seamlessly throttle WARP traffic after the daily quota expires
/// without dropping the tunnel.
/// Route UDP endpoint probes from Kometfy's own binary directly to the ISP so background
/// WarpScout scanning measures true ISP reachability/RTT even while desktop TUN is active
/// (and never feeds probe bytes back into the WARP tunnel or quota counter).
pub fn with_warp_probe_bypass(yaml: &str) -> Result<String> {
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    ensure_seq(&mut root, "rules");
    let bypass_rules: &[&str] = if cfg!(windows) {
        &[
            "AND,((PROCESS-NAME,prismroute.exe),(NETWORK,UDP)),DIRECT",
            "AND,((PROCESS-NAME,Kometfy.exe),(NETWORK,UDP)),DIRECT",
        ]
    } else {
        &[
            "AND,((PROCESS-NAME,prismroute),(NETWORK,UDP)),DIRECT",
            "AND,((PROCESS-NAME,Kometfy),(NETWORK,UDP)),DIRECT",
        ]
    };
    if let Some(Value::Sequence(rules)) = root.get_mut("rules") {
        for rule in bypass_rules.iter().rev() {
            let exists = rules.iter().any(|v| v.as_str() == Some(*rule));
            if !exists {
                rules.insert(0, Value::from(*rule));
            }
        }
    }
    Ok(serde_yaml::to_string(&root)?)
}

pub fn with_warp_throttle(yaml: &str, upstream_port: u16, relay_port: u16) -> Result<String> {
    let mut root: Mapping = serde_yaml::from_str(yaml)?;
    let upstream_target = root
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .and_then(|groups| {
            groups
                .iter()
                .filter_map(Value::as_mapping)
                .find(|g| str_of(g, "name") == Some("PROXY"))
        })
        .and_then(|g| g.get("proxies").and_then(Value::as_sequence))
        .and_then(|members| {
            members.iter().filter_map(Value::as_str).find(|m| {
                !matches!(*m, WARP_LIMITED_PROXY | "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS")
            })
        })
        .map(str::to_string);
    let Some(upstream_target) = upstream_target else {
        return Ok(yaml.to_string());
    };

    ensure_seq(&mut root, "listeners");
    if let Some(Value::Sequence(listeners)) = root.get_mut("listeners") {
        listeners.retain(|v| v.as_mapping().and_then(|m| str_of(m, "name")) != Some("warp-throttle-in"));
        let mut l = Mapping::new();
        l.insert(k("name"), Value::from("warp-throttle-in"));
        l.insert(k("type"), Value::from("socks"));
        l.insert(k("listen"), Value::from("127.0.0.1"));
        l.insert(k("port"), Value::from(upstream_port));
        l.insert(k("proxy"), Value::from(upstream_target));
        listeners.push(Value::Mapping(l));
    }

    ensure_seq(&mut root, "proxies");
    if let Some(Value::Sequence(proxies)) = root.get_mut("proxies") {
        proxies.retain(|v| v.as_mapping().and_then(|m| str_of(m, "name")) != Some(WARP_LIMITED_PROXY));
        let mut p = Mapping::new();
        p.insert(k("name"), Value::from(WARP_LIMITED_PROXY));
        p.insert(k("type"), Value::from("socks5"));
        p.insert(k("server"), Value::from("127.0.0.1"));
        p.insert(k("port"), Value::from(relay_port));
        p.insert(k("udp"), Value::from(false));
        proxies.push(Value::Mapping(p));
    }

    if let Some(Value::Sequence(groups)) = root.get_mut("proxy-groups") {
        for g in groups.iter_mut().filter_map(Value::as_mapping_mut) {
            if str_of(g, "name") == Some("PROXY") {
                if let Some(Value::Sequence(members)) = g.get_mut("proxies") {
                    if !members.iter().any(|m| m.as_str() == Some(WARP_LIMITED_PROXY)) {
                        members.push(Value::from(WARP_LIMITED_PROXY));
                    }
                }
            }
        }
    }

    Ok(serde_yaml::to_string(&root)?)
}
