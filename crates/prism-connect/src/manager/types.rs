#![allow(unused_imports)]

use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering::SeqCst},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::{
    chain::{self, Chain, ChainStore, CHAINS_GROUP},
    config::{self, BuildInfo, NodeInfo, RuleIssue},
    controller::{self, Controller},
    coredl::{self, Kind},
    device, diagnostics,
    discover::{self, CoreCandidate},
    dpi::Dpi,
    elevate,
    error::{Error, Result},
    happ,
    lan::{self, Lan},
    launch, logfile,
    metrics::{self, Metrics, Sampler, Stage, Step},
    mihomo::{self, Core, LineSink},
    opener,
    paths::Paths,
    profiles::{new_id, ProfileMeta, ProfileStore},
    rules::{RuleStore, UserRule},
    settings::{Bypass, Method, Settings, XrayMode},
    subscription, sysproxy,
    xray,
    xray_conf::{self, XrayRun},
};
#[cfg(windows)]
use crate::util::CREATE_NO_WINDOW;



pub(super) const LOG_RING: usize = 500;
/// How many bypass strategies the search tries at once where the engine is a proxy (Android, macOS).
pub(super) const SIDE_BY_SIDE: usize = 4;
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
#[cfg(windows)]
pub(super) const CONFLICT_PROCESSES: &[(&str, &str)] = &[
    ("clash-verge.exe", "Clash Verge"),
    ("verge-mihomo.exe", "Clash Verge core"),
    ("verge-mihomo-alpha.exe", "Clash Verge core"),
    ("clash for windows.exe", "Clash for Windows"),
    ("flclash.exe", "FlClash"),
    ("flclashcore.exe", "FlClash core"),
    ("flclashx.exe", "FlClashX"),
    ("v2rayn.exe", "v2rayN"),
    ("nekoray.exe", "NekoRay"),
    ("nekobox.exe", "NekoBox"),
    ("throne.exe", "Throne"),
    ("hiddify.exe", "Hiddify"),
    ("sing-box.exe", "sing-box"),
    ("xray.exe", "Xray"),
    ("mihomo.exe", "mihomo"),
];

#[derive(Debug, Clone, Serialize)]
pub struct CoreInfo {
    pub running: bool,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub path: Option<String>,
    pub missing: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LaunchInfo {
    pub task: bool,
    pub autostart: bool,
    pub installable: bool,
}

/// The Xray helper core as the UI sees it.
#[derive(Debug, Clone, Serialize)]
pub struct XrayInfo {
    pub installed: bool,
    pub version: Option<String>,
    pub path: Option<String>,
    pub running: bool,
    /// Servers that Xray runs right now, and how many of them have their TLS handshake cut up.
    pub nodes: usize,
    pub dpi_nodes: usize,
    /// DPI bypass in force and who ordered it: `manual` (Settings) or `subscription`.
    pub dpi: Option<Dpi>,
    pub dpi_source: String,
    /// Why Xray is not doing what was asked: `missing`, or `failed: <reason>`.
    pub issue: Option<String>,
    /// Server name -> protocol in the profile, for the servers Xray runs (mihomo only sees SOCKS5).
    pub kinds: BTreeMap<String, String>,
    /// Servers Xray could not take over, "name: reason".
    pub skipped: Vec<String>,
    /// Of those, how many are switched off: mihomo cannot run them either.
    pub blocked: usize,
    /// The installed core is older than the oldest one the app calls current.
    pub outdated: bool,
    /// The installed core knows the `fragment` mask (older ones use a deprecated outbound).
    pub fragment_mask: bool,
}

/// Result of asking GitHub for the newest version of a core.
#[derive(Debug, Clone, Serialize)]
pub struct CoreUpdate {
    pub kind: &'static str,
    pub installed: Option<String>,
    pub latest: String,
    pub newer: bool,
}

/// Lightweight real-time telemetry streamed to the UI and tray without re-serializing profiles/rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveStatus {
    pub config_rev: u64,
    pub connected: bool,
    pub core_running: bool,
    pub core_pid: Option<u32>,
    pub sysproxy: bool,
    pub tun: bool,
    pub tg_running: bool,
    pub zapret_running: bool,
    pub recovery_required: bool,
    pub traffic_up: u64,
    pub traffic_down: u64,
    pub last_error: Option<String>,
    pub last_error_code: Option<crate::error::ErrorCode>,
}

/// Versioned full UI snapshot: the frontend re-fetches this only when `rev` advances.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigSnapshot {
    pub rev: u64,
    pub state: AppState,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppState {
    pub config_rev: u64,
    pub platform: &'static str,
    pub recovery_required: bool,
    pub core: CoreInfo,
    pub xray: XrayInfo,
    /// This PC's addresses: what other devices type as the proxy host, and which sources are the PC itself.
    pub lan: Lan,
    pub elevated: bool,
    /// Admin-once setup: the elevated-start task exists, start with Windows is on, the app sits where a task is allowed.
    pub launch: LaunchInfo,
    pub settings: Settings,
    /// Traffic capture is really on (system proxy set / TUN adapter up).
    pub connected: bool,
    pub sysproxy: bool,
    pub tun: bool,
    pub profile: Option<ProfileMeta>,
    pub profiles: Vec<ProfileMeta>,
    pub chains: Vec<Chain>,
    pub chain_exits: Vec<String>,
    pub broken_chains: Vec<String>,
    /// Selector groups that carry the default route (the UI follows them to find the active node).
    pub main_groups: Vec<String>,
    /// Kometfy's remote settings and the ads to show (checked; see `remote`).
    pub remote: crate::remote::RemoteDoc,
    pub rules: Vec<UserRule>,
    pub rule_issues: Vec<RuleIssue>,
    /// How many entries at the top of the core's rule list are ours (bypass + user rules + LAN).
    pub injected_rules: usize,
    pub data_dir: String,
    pub candidates: Vec<CoreCandidate>,
    pub geodata_missing: Vec<String>,
    pub last_error: Option<String>,
    pub last_error_code: Option<crate::error::ErrorCode>,
    pub tg: TgState,
    pub zapret: ZapretState,
    pub warp_quota: crate::warp::WarpQuota,
}

/// The auto-search for a Zapret strategy: which one is being tried.
#[derive(Debug, Clone, Serialize)]
pub struct ZapretProgress {
    pub done: usize,
    pub total: usize,
    pub name: String,
}

/// Zapret2 as the UI sees it.
#[derive(Debug, Clone, Serialize)]
pub struct ZapretState {
    pub supported: bool,
    pub installed: bool,
    pub version: Option<String>,
    pub running: bool,
    /// Turned on, but waiting while Full VPN (or Smart mode with `combine_zapret = false`) is on.
    pub paused: bool,
    /// Active alongside `SmartHybridVPN` in combined mode (YouTube/Discord via Zapret2, rest via VPN).
    pub combined: bool,
    /// Active engine identifier: `"winws2"` (Windows WinDivert), `"zapret2-rs"`, or `"byedpi"`.
    pub engine: String,
    /// Engines available on this platform/build (e.g. `["zapret2-rs", "byedpi"]` on Android & macOS).
    pub available_engines: Vec<String>,
    pub strategy: String,
    pub strategies: Vec<String>,
    pub error: Option<String>,
    pub error_code: Option<crate::error::ErrorCode>,
    pub finding: Option<ZapretProgress>,
}

/// The Telegram bridge as the UI sees it.
#[derive(Debug, Clone, Serialize)]
pub struct TgState {
    pub running: bool,
    pub port: u16,
    /// `tg://proxy?...`: opens Telegram's "add proxy" dialog filled in. None until a secret exists.
    pub link: Option<String>,
    pub error: Option<String>,
    /// Telegram keeps coming with an old link: it should be applied again.
    pub stale_link: bool,
}

/// The Xray process as it was started: enough to compare with a new config and to start it again.
pub(super) struct XrayRunning {
    pub(super) bin: PathBuf,
    pub(super) port: u16,
    pub(super) secret: String,
    pub(super) json: String,
}
