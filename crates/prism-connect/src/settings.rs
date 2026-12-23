use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    dpi::Dpi,
    error::Result,
    util::write_atomic,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Rule => "rule",
            Mode::Global => "global",
            Mode::Direct => "direct",
        }
    }
}

/// How traffic reaches the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    #[default]
    SystemProxy,
    Tun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunSettings {
    pub stack: String,
    pub device: String,
    pub auto_route: bool,
    pub strict_route: bool,
    pub mtu: u32,
    pub dns_hijack: bool,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            stack: default_tun_stack().into(),
            device: default_tun_device().into(),
            auto_route: true,
            strict_route: false,
            mtu: 1500,
            dns_hijack: true,
        }
    }
}

/// On Linux and OpenWrt, mihomo's userspace `gvisor` stack handles TCP+UDP cleanly inside TUN
/// without hitting kernel `mixed` stack / `rp_filter` rejections; Windows/macOS keep `mixed`.
fn default_tun_stack() -> &'static str {
    if cfg!(target_os = "linux") {
        "gvisor"
    } else {
        "mixed"
    }
}

/// macOS only accepts utun interface names. This default is a requested name,
/// not a guarantee that the interface is free; startup must still verify it.
fn default_tun_device() -> &'static str {
    if cfg!(target_os = "macos") { "utun1024" } else { "PrismTun" }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsSettings {
    /// true: use the resolvers below; false: keep the profile's own `dns` section.
    pub override_profile: bool,
    pub enhanced_mode: String,
    pub fake_ip_range: String,
    /// Asked all at once, and the first answer wins, a forged "no such site" too: only encrypted ones by default.
    pub nameserver: Vec<String>,
    /// Plain resolvers: they find the encrypted ones' own names, and answer when no encrypted one found an address.
    pub default_nameserver: Vec<String>,
    /// Empty: servers' names are looked up like any other.
    pub proxy_server_nameserver: Vec<String>,
}

/// The defaults up to 1.1.1, with plain DNS racing the encrypted one: Russian providers now forge its answers.
const PLAIN_RACE: [&str; 3] = ["https://dns.google/dns-query", "https://1.1.1.1/dns-query", "77.88.8.8"];
const PLAIN_RACE_PROXY: [&str; 3] = ["77.88.8.8", "https://dns.google/dns-query", "https://1.1.1.1/dns-query"];

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            override_profile: true,
            enhanced_mode: "fake-ip".into(),
            fake_ip_range: "198.18.0.1/16".into(),
            // by address, so no plain lookup can hide them; Yandex's is the one left under whitelists
            nameserver: vec![
                "https://8.8.8.8/dns-query".into(),
                "https://1.1.1.1/dns-query".into(),
                "https://common.dot.dns.yandex.net/dns-query".into(),
            ],
            default_nameserver: vec!["77.88.8.8".into(), "8.8.8.8".into(), "1.1.1.1".into()],
            proxy_server_nameserver: Vec::new(),
        }
    }
}

/// When servers are run by the Xray core instead of mihomo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XrayMode {
    /// Never. DPI bypass is ignored too.
    Off,
    /// Only the servers that need it: those that use what mihomo lacks and, with DPI bypass on,
    /// those that start a TLS handshake.
    #[default]
    Auto,
    /// Every server Xray can run (VLESS, VMess, Trojan, Shadowsocks).
    All,
}

/// The TLS fingerprint (uTLS) servers show the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsFingerprint {
    /// What each server asks for.
    #[default]
    Auto,
    /// Firefox in place of Chrome, Safari, iOS and Edge: some networks break VLESS + Reality with those.
    Firefox,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct XraySettings {
    pub mode: XrayMode,
    /// Own xray.exe. None: the one in the app folder.
    pub path: Option<String>,
}

/// DPI bypass. `enabled` is the user's own order; otherwise the subscription decides.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DpiSettings {
    pub enabled: bool,
    /// Obey the `fragmentation-*` instruction of a subscription when `enabled` is off.
    pub follow_subscription: bool,
    pub packets: String,
    pub length: String,
    pub interval: String,
    pub max_split: String,
}

impl Default for DpiSettings {
    fn default() -> Self {
        let d = Dpi::default();
        Self {
            enabled: false,
            follow_subscription: true,
            packets: d.packets,
            length: d.length,
            interval: d.interval,
            max_split: d.max_split,
        }
    }
}

impl DpiSettings {
    pub fn spec(&self) -> Dpi {
        Dpi {
            packets: self.packets.clone(),
            length: self.length.clone(),
            interval: self.interval.clone(),
            max_split: self.max_split.clone(),
        }
    }

    /// Validate the numbers and write them back canonically.
    pub fn normalize(&mut self) -> Result<()> {
        let d = self.spec().normalize()?;
        (self.packets, self.length, self.interval, self.max_split) = (d.packets, d.length, d.interval, d.max_split);
        Ok(())
    }
}

/// Traffic that always goes DIRECT, whatever the profile says.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bypass {
    pub processes: Vec<String>,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
}

impl Bypass {
    pub fn is_empty(&self) -> bool {
        self.processes.is_empty() && self.domains.is_empty() && self.cidrs.is_empty()
    }
}

/// What the big button does, in the words of the Home screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AppMode {
    /// No VPN: only the free tools (the Telegram bridge now, Zapret later). The IP stays the same.
    #[serde(rename = "FreeAntiDPI")]
    FreeAntiDpi,
    /// The VPN for what is blocked (the core's `rule` mode).
    #[default]
    #[serde(rename = "SmartHybridVPN")]
    SmartHybridVpn,
    /// Everything through the VPN (the core's `global` mode).
    #[serde(rename = "FullTunnelVPN")]
    FullTunnelVpn,
}

/// Which DPI packet-desync backend to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZapretEngine {
    /// Windows: kernel `winws2.exe` (WinDivert); Android / TV / macOS / Linux: built-in `zapret2-rs`.
    #[default]
    Auto,
    /// Force Windows kernel `winws2.exe` (WinDivert, requires admin rights).
    #[serde(rename = "windivert")]
    WinDivert,
    /// Force built-in cross-platform `zapret2-rs` in-process SOCKS5 engine (zero admin / zero root).
    Userspace,
    /// Force bundled `byedpi` (`libbyedpi.so` on Android, `byedpi` on macOS) local SOCKS5 engine.
    #[serde(rename = "byedpi")]
    ByeDpi,
}

/// The free bypass for YouTube and Discord (see `zapret` and `zapret2_proxy`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ZapretSettings {
    pub enabled: bool,
    /// The strategy preset name: `"z2-ultimate"`, `"z2-circular"`, etc.
    pub strategy: String,
    /// The user's own sites, cleaned: "example.com".
    pub domains: Vec<String>,
    /// Also games: TCP and UDP ports 1024-65535 for the addresses in the release's IP list.
    pub game_filter: bool,
    /// Backend selector: `auto` (WinDivert on Windows, `zapret2-rs` elsewhere), `windivert`, or `userspace`.
    pub engine: ZapretEngine,
}

impl Default for ZapretSettings {
    fn default() -> Self {
        // sites that often do not open in Russia; the user edits them
        let domains = ["facebook.com", "instagram.com", "t.me", "telegram.org", "whatsapp.com", "whatsapp.net"].map(String::from).to_vec();
        // chosen on a fresh install like the bridge; it runs once installed and the free mode is switched on
        // no strategy yet: the first start picks one by trying them (`Manager::set_zapret`)
        Self { enabled: true, strategy: String::new(), domains, game_filter: false, engine: ZapretEngine::Auto }
    }
}

/// Explicit per-domain route preference used by Smart Hybrid / Combined mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutePreference {
    #[default]
    Auto,
    /// Send directly via Zapret2 (`DIRECT` on WinDivert, `DPI` SOCKS5 on `zapret2-rs`).
    Zapret,
    /// Force through the active VPN proxy group (`@proxy`).
    Vpn,
    /// Send directly bypassing both VPN and DPI proxy.
    Direct,
}

/// One domain-level routing override in Smart Hybrid mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainRoute {
    pub domain: String,
    pub route: RoutePreference,
}

/// Smart Hybrid VPN routing policy: combines Zapret2 (fast direct DPI bypass) with VPN split-tunneling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SmartSettings {
    /// Combined mode: keep Zapret2 running alongside `SmartHybridVPN` instead of pausing it, so
    /// DPI-bypassable services (YouTube, Discord) stay at full ISP speed while IP/geo-blocked sites use VPN.
    pub combine_zapret: bool,
    /// Offload YouTube (`youtube.com`, `googlevideo.com`, `ytimg.com`, ...) to Zapret2 in combined mode.
    pub zapret_youtube: bool,
    /// Offload Discord (+ voice/media) to Zapret2 in combined mode.
    pub zapret_discord: bool,
    /// Offload custom `zapret.domains` to Zapret2 in combined mode (off by default so IP-blocked sites stay on VPN).
    pub zapret_user_domains: bool,
    /// Route Russian domains (`.ru`, `.su`, `.рф`, banks, local services) directly before `MATCH` in Smart mode.
    pub direct_ru: bool,
    /// Keep major online game executables direct in Smart mode to preserve native ping.
    pub direct_games: bool,
    /// Force AI services (`ChatGPT`, `Claude`, `Gemini`, `Cursor`, ...) through the VPN group in Smart mode
    /// even when the subscription uses a whitelist ending in `MATCH,DIRECT`.
    pub route_ai_via_vpn: bool,
    /// Per-domain overrides (manual or learned by `smart_benchmark`).
    pub domain_routes: Vec<DomainRoute>,
}

impl Default for SmartSettings {
    fn default() -> Self {
        Self {
            combine_zapret: true,
            zapret_youtube: true,
            zapret_discord: true,
            zapret_user_domains: false,
            direct_ru: true,
            direct_games: true,
            route_ai_via_vpn: true,
            domain_routes: Vec::new(),
        }
    }
}

/// The local Telegram proxy (see `tgbridge`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TgSettings {
    pub enabled: bool,
    pub port: u16,
    /// 32 hex characters, made on first use. It sits in the `tg://proxy` link anyway.
    pub secret: String,
    /// Base domains on Cloudflare (see docs/TELEGRAM_CF.md): where the provider blocks Telegram's own
    /// addresses, the bridge reaches data centre N as `kwsN.<domain>` through Cloudflare.
    pub cf_domains: Vec<String>,
}

fn on() -> bool {
    true
}

impl Default for TgSettings {
    fn default() -> Self {
        // chosen on a fresh install, so the free mode's first press has something to start; it starts only with the press
        Self { enabled: true, port: 1443, secret: String::new(), cf_domains: Vec::new() }
    }
}

/// Which free transport engine runs inside `AppMode::FreeAntiDpi`.
/// Mutually exclusive: `Zapret` runs DPI bypass + Telegram + filters without WARP;
/// `Warp` runs built-in Cloudflare WARP (blocked sites -> WARP, `.ru` -> DIRECT) without Zapret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreeEngine {
    #[default]
    Zapret,
    Warp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub core_path: Option<String>,
    pub mixed_port: u16,
    pub controller_port: u16,
    pub secret: String,
    pub allow_lan: bool,
    pub ipv6: bool,
    pub mode: Mode,
    pub log_level: String,
    pub method: Method,
    /// User intent: traffic capture (system proxy / TUN) is on.
    pub connected: bool,
    /// The free mode's main switch (the big button): the free tools the user chose (`tg.enabled`, `zapret.enabled`,
    /// the core's filters) run only while it is on, and the button never changes those choices. Off on a fresh
    /// install; on in a settings file from before it, so those installs keep running what they ran.
    #[serde(default = "on")]
    pub free_on: bool,
    /// Selected engine inside `FreeAntiDPI`: mutually exclusive `zapret` (unlimited) or `warp` (daily quota + throttle).
    #[serde(default)]
    pub free_engine: FreeEngine,
    pub auto_connect: bool,
    pub auto_start_core: bool,
    pub unified_delay: bool,
    pub tcp_concurrent: bool,
    pub find_process_mode: String,
    pub delay_url: String,
    pub delay_timeout_ms: u32,
    pub sysproxy_bypass: String,
    pub tun: TunSettings,
    pub dns: DnsSettings,
    pub bypass: Bypass,
    pub active_profile: Option<String>,
    pub lang: String,
    pub theme: String,
    /// Enable seasonal/holiday theme decorations (New Year, Halloween, etc.).
    #[serde(default = "on")]
    pub holiday_themes: bool,
    /// Disable intensive WebGL, snowfall, and spring UI animations (`true` disables animations).
    #[serde(default)]
    pub reduce_motion: bool,
    pub close_to_tray: bool,
    /// The main window in its compact size (a phone-like column) rather than its full one.
    pub window_compact: bool,
    pub ip_check: bool,
    /// Look for a new Kometfy version on GitHub (at start and every few hours).
    pub check_updates: bool,
    pub xray: XraySettings,
    pub dpi: DpiSettings,
    /// TLS compatibility mode: the fingerprint servers show, in mihomo and in Xray alike.
    #[serde(default)]
    pub tls_fingerprint: TlsFingerprint,
    /// Send the device id (HWID) and the OS name when a subscription is downloaded.
    pub hwid: bool,
    /// Keep local statistics about connections, failures and resource use. They never leave this PC.
    pub metrics: bool,
    pub app_mode: AppMode,
    pub smart: SmartSettings,
    pub tg: TgSettings,
    pub zapret: ZapretSettings,
    /// Refuse connections to ad and tracker domains (the `category-ads-all` site list), wherever traffic
    /// goes through the core.
    pub adblock: bool,
    /// In the free mode, send AI services (ChatGPT, Claude, Gemini and others) through a free public proxy.
    pub ai_access: bool,
    /// "Games": Roblox's pictures through a resolver that finds them, Supercell's games (Brawl Stars and others)
    /// through a gaming DNS, direct, in every mode.
    pub games_dns: bool,
    /// The welcome screen has been through: it asks the questions below once.
    pub onboarded: bool,
    /// This settings file was created for a fresh install and the first welcome has not been completed yet.
    /// Older settings files default to false so their existing privacy choices remain untouched.
    pub consent_fresh: bool,
    /// Which set of questions the user has answered: when the welcome screen asks something new, it shows again
    /// (see `CONSENT_REV`).
    pub consent_rev: u32,
    /// The user agreed to send anonymous statistics (the day's totals: connections, failures, version, platform,
    /// load) to Kometfy's backend. Nothing is sent without it.
    pub consent_stats: bool,
    /// With the statistics: the kind of network and its operator (Wi-Fi or mobile, the SIM's operator; the
    /// backend then also tells the operator from the request). Without it the backend learns no operator from
    /// the statistics.
    pub consent_network: bool,
    /// With the statistics: how many subscriptions and the names their providers gave them.
    pub consent_subs: bool,
    /// The ads' shown and pressed counts (no id of the device).
    pub consent_ads: bool,
    /// The user agreed to run network checks on request (Kometfy's backend and the VPN provider's own) and
    /// send what they found.
    pub consent_tests: bool,
    /// A random id made on this device the first time a consent is given; it names nothing but the install.
    pub install_id: String,
    /// Kometfy's backend (remote settings, ads, statistics, tests); empty = the built-in one. A development build
    /// may point it at a local `wrangler dev`: only https, or http to this device itself, is taken.
    pub backend_url: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            core_path: None,
            mixed_port: crate::channel::NOW.mixed_port,
            controller_port: crate::channel::NOW.controller_port,
            secret: String::new(),
            allow_lan: false,
            ipv6: false,
            mode: Mode::Rule,
            log_level: "info".into(),
            method: Method::SystemProxy,
            connected: false,
            free_on: false,
            free_engine: FreeEngine::Zapret,
            auto_connect: false,
            auto_start_core: true,
            unified_delay: true,
            tcp_concurrent: true,
            find_process_mode: "always".into(),
            delay_url: "https://www.gstatic.com/generate_204".into(),
            delay_timeout_ms: 5000,
            sysproxy_bypass: "localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;<local>".into(),
            tun: TunSettings::default(),
            dns: DnsSettings::default(),
            bypass: Bypass::default(),
            active_profile: None,
            lang: "auto".into(),
            theme: "dark".into(),
            holiday_themes: true,
            reduce_motion: false,
            close_to_tray: true,
            window_compact: false,
            ip_check: true,
            check_updates: true,
            xray: XraySettings::default(),
            dpi: DpiSettings::default(),
            tls_fingerprint: TlsFingerprint::Auto,
            hwid: true,
            metrics: true,
            app_mode: AppMode::default(),
            smart: SmartSettings::default(),
            tg: TgSettings::default(),
            zapret: ZapretSettings::default(),
            adblock: false,
            ai_access: false,
            games_dns: false,
            onboarded: false,
            consent_fresh: false,
            consent_rev: 0,
            consent_stats: false,
            consent_network: false,
            consent_subs: false,
            consent_ads: false,
            consent_tests: false,
            install_id: String::new(),
            backend_url: String::new(),
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Self {
        let mut s = match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str(&t).unwrap_or_default(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self { consent_fresh: true, ..Self::default() },
            Err(_) => Self::default(),
        };
        // the old defaults move to the new ones; lists the user wrote stay theirs
        let new = DnsSettings::default();
        if s.dns.nameserver == PLAIN_RACE {
            s.dns.nameserver = new.nameserver;
        }
        if s.dns.proxy_server_nameserver == PLAIN_RACE_PROXY {
            s.dns.proxy_server_nameserver = new.proxy_server_nameserver;
        }
        s
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, serde_json::to_string_pretty(self)?.as_bytes())
    }

    /// Deep-merge a JSON patch into the settings.
    pub fn apply_patch(&mut self, patch: Value) -> Result<()> {
        let mut cur = serde_json::to_value(&*self)?;
        merge(&mut cur, patch);
        *self = serde_json::from_value(cur)?;
        Ok(())
    }

    pub fn proxy_addr(&self) -> String {
        format!("127.0.0.1:{}", self.mixed_port)
    }
}

fn merge(dst: &mut Value, src: Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                merge(d.entry(k).or_insert(Value::Null), v);
            }
        }
        (d, s) => *d = s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_default_matches_platform() {
        let actual = TunSettings::default().device;
        #[cfg(target_os = "macos")]
        assert_eq!(actual, "utun1024");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(actual, "PrismTun");
    }


    #[test]
    fn old_settings_files_get_the_new_sections() {
        let s: Settings = serde_json::from_str(r#"{"mixed_port": 1234, "tun": {"stack": "system"}}"#).unwrap();
        assert_eq!(s.mixed_port, 1234);
        assert_eq!(s.xray.mode, XrayMode::Auto);
        assert_eq!(s.tls_fingerprint, TlsFingerprint::Auto);
        assert!(!s.dpi.enabled && s.dpi.follow_subscription && s.hwid);
        assert_eq!((s.app_mode, s.tg.port), (AppMode::SmartHybridVpn, 1443));
        // a settings file from before the free mode's main switch keeps running what it ran
        assert!(s.free_on);
        assert!(s.holiday_themes);
        assert!(!Settings::default().free_on, "a fresh install starts nothing before the first press");
        let s: Settings = serde_json::from_str(r#"{"app_mode": "FreeAntiDPI"}"#).unwrap();
        assert_eq!(s.app_mode, AppMode::FreeAntiDpi);
    }

    #[test]
    fn the_old_dns_defaults_move_off_plain_dns_and_a_users_own_lists_stay() {
        let dir = std::env::temp_dir().join(format!("kometfy-dns-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("settings.json");
        let old = serde_json::json!({"dns": {"nameserver": PLAIN_RACE, "proxy_server_nameserver": PLAIN_RACE_PROXY}});
        std::fs::write(&file, old.to_string()).unwrap();
        let s = Settings::load(&file);
        assert_eq!(s.dns.nameserver, DnsSettings::default().nameserver);
        assert!(s.dns.proxy_server_nameserver.is_empty());
        let own = serde_json::json!({"dns": {"nameserver": ["77.88.8.8"], "proxy_server_nameserver": ["1.1.1.1"]}});
        std::fs::write(&file, own.to_string()).unwrap();
        let s = Settings::load(&file);
        assert_eq!((s.dns.nameserver, s.dns.proxy_server_nameserver), (vec!["77.88.8.8".to_string()], vec!["1.1.1.1".to_string()]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_missing_settings_mark_a_fresh_install_until_welcome_is_finished() {
        let dir = std::env::temp_dir().join(format!("kometfy-consent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("settings.json");
        let fresh = Settings::load(&file);
        assert!(fresh.consent_fresh);
        assert!(!fresh.consent_stats, "suggested choices are not yet saved as consent");
        fresh.save(&file).unwrap();
        assert!(Settings::load(&file).consent_fresh, "the marker survives restart before onboarding");

        std::fs::write(&file, r#"{"onboarded":false,"consent_rev":0,"consent_stats":false,"consent_ads":true}"#).unwrap();
        let previous = Settings::load(&file);
        assert!(!previous.consent_fresh);
        assert!(!previous.consent_stats && previous.consent_ads, "existing selections are retained");
        std::fs::write(&file, "{invalid").unwrap();
        assert!(!Settings::load(&file).consent_fresh, "corrupt settings are not a fresh installation");
        assert!(!Settings::load(&dir).consent_fresh, "a non-readable settings path is not a fresh installation");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dpi_patch_is_validated_and_canonical() {
        let mut s = Settings::default();
        s.apply_patch(serde_json::json!({"dpi": {"enabled": true, "length": " 50 - 90 "}, "xray": {"mode": "all"}}))
            .unwrap();
        assert_eq!(s.xray.mode, XrayMode::All);
        s.apply_patch(serde_json::json!({"tls_fingerprint": "firefox"})).unwrap();
        assert_eq!(s.tls_fingerprint, TlsFingerprint::Firefox);
        assert!(s.clone().apply_patch(serde_json::json!({"tls_fingerprint": "edge"})).is_err(), "only what the app offers");
        s.dpi.normalize().unwrap();
        assert_eq!((s.dpi.length.as_str(), s.dpi.interval.as_str()), ("50-90", "10-20"));
        s.dpi.length = "abc".into();
        assert!(s.dpi.normalize().is_err());
    }

    #[test]
    fn patch_merges_nested() {
        let mut s = Settings::default();
        s.apply_patch(serde_json::json!({"tun": {"stack": "gvisor"}, "mode": "global"}))
            .unwrap();
        assert_eq!(s.tun.stack, "gvisor");
        assert_eq!(s.tun.device, default_tun_device());
        assert_eq!(s.mode, Mode::Global);
    }
}
