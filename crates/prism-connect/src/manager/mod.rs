//! Central coordinator: owns settings, profiles, core process, system proxy, and state events.
#![allow(unused_imports)]
mod cores;
mod state;
mod dpi;
mod helpers;
mod lifecycle;
mod macos;
mod profiles;
mod remote;
mod types;
mod warp;
mod xray_sidecar;
#[cfg(test)]
mod tests;

pub use types::{
    AppState, ConfigSnapshot, CoreInfo, CoreUpdate, LaunchInfo, LiveStatus, TgState, XrayInfo, ZapretProgress, ZapretState,
};
pub use warp::{WarpGenerateRequest, WarpStatus};


use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering::SeqCst},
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
    error::{Error, ErrorCode, Result},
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


use helpers::*;
use types::{LOG_RING, SIDE_BY_SIDE, XrayRunning};
#[cfg(windows)]
use types::CONFLICT_PROCESSES;

/// The system proxy cannot take effect: the device is on no network (macOS).
pub const NO_NETWORK: &str = "no network connection: the system proxy takes effect only on a live network";

/// Host callback used to push events (`state`, `traffic`, `core-logs`) to the UI.
pub type Emitter = Arc<dyn Fn(&str, Value) + Send + Sync>;

pub struct Manager {
    pub paths: Paths,
    settings: RwLock<Settings>,
    profiles: Mutex<ProfileStore>,
    chains: Mutex<ChainStore>,
    rules: Mutex<RuleStore>,
    core: Core,
    /// The Xray helper process (see `xray`). Its output joins the core log.
    xray: Core,
    /// What the helper runs now. Some while it is wanted, even after the process died: that is
    /// how the monitor knows to bring it back.
    xray_run: Mutex<Option<XrayRunning>>,
    xray_issue: Mutex<Option<String>>,
    xray_revivals: Mutex<VecDeque<Instant>>,
    xray_version_cache: Mutex<Option<(PathBuf, Option<String>)>>,
    http: reqwest::Client,
    stream_http: reqwest::Client,
    emit: Emitter,
    /// Serializes every mutating operation (core, capture, settings, profiles, rules, DPI, Telegram bridge).
    op: tokio::sync::Mutex<()>,
    /// Serializes WarpScout account registration / scan / generation operations.
    warp_op: tokio::sync::Mutex<()>,
    /// Most recent WarpScout scan result cached in memory for one-click profile generation.
    warp_last_scan: Mutex<Option<crate::warp::ScanReport>>,
    /// Timestamp of the last completed WARP endpoint scan (cleared on network switch to force refresh).
    warp_last_scan_at: Mutex<Option<Instant>>,
    /// Currently active auto/manual WARP profile protocol (`Awg` / `Masque` / `Wg` / `WarpInWarp`).
    warp_active_mode: Mutex<crate::warp::WarpProfileMode>,
    /// The endpoint the user pinned: used whenever it works.
    warp_pinned_endpoint: Mutex<Option<String>>,
    /// The protocol the user asked for by name: used whenever it works.
    warp_wish: Mutex<Option<crate::warp::WarpProfileMode>>,
    /// Which AmneziaWG disguise a replaced WARP node takes next.
    warp_disguise: std::sync::atomic::AtomicUsize,
    /// True while background WARP pre-warm or live route optimization is running.
    warp_optimizing: AtomicBool,
    /// The network changed: the WARP optimizer checks the tunnel again at once and forgets what was dead before.
    warp_net_changed: AtomicBool,
    /// Persistent local daily quota tracker (`500 MB/day` default) for built-in WARP profiles.
    warp_quota: Arc<crate::warp::WarpQuotaTracker>,
    /// Running loopback token-bucket relay for soft-throttled WARP mode.
    warp_throttle: Mutex<Option<crate::warp::WarpThrottleRelay>>,
    /// Whether mihomo's `PROXY` selector points at `WARP-LIMITED` now. Cleared whenever the core loads a
    /// config (it starts on the full-speed outbound again), so the quota poll re-applies the throttle.
    warp_route_throttled: AtomicBool,
    /// Last WARP `used_bytes` value synced to `/v1/warp/quota`.
    warp_last_sync_bytes: std::sync::atomic::AtomicU64,
    /// The operation under `op` and since when: a hang is counted and logged (watchdog.rs).
    watch: crate::watchdog::Watch,
    log_ring: Arc<Mutex<VecDeque<String>>>,
    stream_tasks: Mutex<Vec<JoinHandle<()>>>,
    monitor: Mutex<Option<JoinHandle<()>>>,
    build_info: Mutex<BuildInfo>,
    tun_on: AtomicBool,
    expected_running: AtomicBool,
    #[cfg(target_os = "macos")]
    recovery_required: AtomicBool,
    /// A legacy backup is outside the guard's journal and cannot be cleared by
    /// a successful guard response, even if the file later disappears.
    #[cfg(target_os = "macos")]
    legacy_recovery_required: AtomicBool,
    #[cfg(target_os = "macos")]
    proxy_guard: Mutex<Option<Arc<crate::macos_proxy_session::GuardSession>>>,
    /// Exact supervised core instance for which the guard was enabled.
    #[cfg(target_os = "macos")]
    proxy_guard_core: Mutex<Option<crate::mihomo::CoreIdentity>>,
    /// Network location whose services were configured by the active guard.
    #[cfg(target_os = "macos")]
    proxy_location: Mutex<Option<String>>,
    #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
    tun_guard: Mutex<Option<Arc<crate::macos_proxy_session::GuardSession>>>,
    #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
    tun_device: Mutex<Option<String>>,
    #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
    proxy_guard_prepare: tokio::sync::Mutex<()>,
    #[cfg(target_os = "macos")]
    handoff: Mutex<Option<(bool, bool)>>,
    last_error: Mutex<Option<String>>,
    last_error_code: Mutex<Option<ErrorCode>>,
    core_revivals: Mutex<VecDeque<Instant>>,
    last_net_mutation: Mutex<Instant>,
    #[cfg(target_os = "android")]
    last_android_net_gen: AtomicU64,
    config_rev: AtomicU64,
    last_state_hash: Mutex<Option<u64>>,
    traffic_rates: Mutex<(u64, u64)>,
    live_tx: tokio::sync::watch::Sender<LiveStatus>,
    version_cache: Mutex<Option<(PathBuf, Option<String>)>>,
    /// `mihomo -v` is run for every candidate; remember the answer for a while.
    candidates_cache: Mutex<Option<(std::time::Instant, Vec<CoreCandidate>)>>,
    /// Adapters change rarely and listing them is not free: look again after a few seconds.
    lan_cache: Mutex<Option<(std::time::Instant, Lan)>>,
    geodata_missing: Mutex<Vec<String>>,
    /// Local statistics (see `metrics`); only the day's totals leave the device, and only with the user's consent
    /// (see `remote`).
    metrics: Arc<Metrics>,
    /// Kometfy's backend: remote settings and ads; statistics and remote tests with consent.
    remote: crate::remote::Remote,
    /// Zero-PII daily/weekly anonymous pulse (`POST /v1/pulse`, no install_id or carrier).
    pulse: crate::pulse::PulseTracker,
    pulse_attempt_at: Mutex<Option<Instant>>,
    pulse_ok_at: Mutex<Option<Instant>>,
    sampler: Sampler,
    last_sample: Mutex<Instant>,
    /// Android: the host's VPN service, set once at start (see `android`).
    #[cfg(target_os = "android")]
    android: Mutex<Option<Arc<dyn crate::android::AndroidVpn>>>,
    tg: Mutex<Option<crate::tgbridge::Bridge>>,
    tg_error: Mutex<Option<String>>,
    /// How far the connection being made has got (a `metrics::Step`), for its failure's code.
    connect_step: AtomicU8,
    /// Zapret2 external process (`winws2.exe` on Windows, optional root `nfqws2` on Android).
    zapret: Core,
    /// Built-in in-process `zapret2-rs` SOCKS5 TCP+UDP DPI engine (Android, Android TV, macOS, Linux).
    zapret2_proxy: Mutex<Option<crate::zapret2_proxy::Zapret2Proxy>>,
    /// winws's own last lines: what it said when it quit.
    zapret_out: Arc<Mutex<VecDeque<String>>>,
    zapret_error: Mutex<Option<String>>,
    zapret_error_code: Mutex<Option<ErrorCode>>,
    zapret_find: Mutex<Option<ZapretProgress>>,
    /// The DPI engine was started and should be running: the monitor brings it back when it exits on its own (a
    /// phone's battery saver kills it, or it crashes). Cleared whenever it is stopped on purpose.
    dpi_alive: AtomicBool,
    /// The bigger ad list is being downloaded.
    ads_more_busy: AtomicBool,
}

impl Manager {
    pub fn new(root: PathBuf, emit: Emitter) -> Result<Arc<Self>> {
        let paths = Paths::new(root);
        paths.ensure()?;
        let remote = crate::remote::Remote::new(paths.root.join("remote.json"));
        let pulse = crate::pulse::PulseTracker::new(paths.root.join("pulse.json"));
        let mut settings = Settings::load(&paths.settings_file());
        if settings.secret.is_empty() {
            settings.secret = uuid::Uuid::new_v4().simple().to_string();
            settings.save(&paths.settings_file())?;
        }
        // a previous run that died with the system proxy set leaves a backup behind
        #[cfg(not(target_os = "macos"))]
        sysproxy::recover(&paths.sysproxy_backup(), &settings.proxy_addr());
        #[cfg(target_os = "macos")]
        let recovery_required = !matches!(std::fs::symlink_metadata(paths.sysproxy_backup()), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
        settings.connected = false;
        let profiles = ProfileStore::load(&paths);
        let chains = ChainStore::load(&paths);
        let mut rules = RuleStore::load(&paths);
        // the old "always direct" lists in Settings became ordinary rules
        if !RuleStore::exists(&paths) && !settings.bypass.is_empty() {
            let direct = |kind: &str, value: &String| UserRule {
                enabled: true,
                kind: kind.into(),
                value: value.clone(),
                target: "DIRECT".into(),
                no_resolve: kind.starts_with("IP-CIDR"),
                ..Default::default()
            };
            let b = &settings.bypass;
            let migrated: Vec<UserRule> = b
                .processes
                .iter()
                .map(|v| direct("PROCESS-NAME", v))
                .chain(b.domains.iter().map(|v| direct("DOMAIN-SUFFIX", v)))
                .chain(b.cidrs.iter().map(|v| direct("IP-CIDR", v)))
                .filter_map(|r| r.normalize().ok())
                .collect();
            if rules.replace(migrated).is_ok() {
                settings.bypass = Bypass::default();
                let _ = settings.save(&paths.settings_file());
            }
        }
        let metrics = Arc::new(Metrics::open(metrics::file_in(&paths.root), settings.metrics));
        metrics.start_session();
        let warp_quota = Arc::new(crate::warp::WarpQuotaTracker::open(paths.root.join("warp-quota.json")));
        let emit_logs = emit.clone();
        crate::incidents::set_log_listener(Arc::new(move |entry| {
            emit_logs("app-log", serde_json::to_value(entry).unwrap_or(json!(null)));
        }));
        Ok(Arc::new(Self {
            paths,
            settings: RwLock::new(settings),
            profiles: Mutex::new(profiles),
            chains: Mutex::new(chains),
            rules: Mutex::new(rules),
            core: Core::default(),
            xray: Core::default(),
            xray_run: Mutex::new(None),
            xray_issue: Mutex::new(None),
            xray_revivals: Mutex::new(VecDeque::new()),
            xray_version_cache: Mutex::new(None),
            http: controller::http_client(),
            stream_http: controller::stream_client(),
            emit,
            op: tokio::sync::Mutex::new(()),
            warp_op: tokio::sync::Mutex::new(()),
            warp_last_scan: Mutex::new(None),
            warp_last_scan_at: Mutex::new(None),
            warp_active_mode: Mutex::new(crate::warp::WarpProfileMode::Awg),
            warp_pinned_endpoint: Mutex::new(None),
            warp_wish: Mutex::new(None),
            warp_disguise: std::sync::atomic::AtomicUsize::new(0),
            warp_optimizing: AtomicBool::new(false),
            warp_net_changed: AtomicBool::new(false),
            warp_quota,
            warp_throttle: Mutex::new(None),
            warp_route_throttled: AtomicBool::new(false),
            warp_last_sync_bytes: std::sync::atomic::AtomicU64::new(0),
            watch: Default::default(),
            log_ring: Arc::new(Mutex::new(VecDeque::new())),
            stream_tasks: Mutex::new(Vec::new()),
            monitor: Mutex::new(None),
            build_info: Mutex::new(BuildInfo::default()),
            tun_on: AtomicBool::new(false),
            expected_running: AtomicBool::new(false),
            #[cfg(target_os = "macos")]
            recovery_required: AtomicBool::new(recovery_required),
            #[cfg(target_os = "macos")]
            legacy_recovery_required: AtomicBool::new(recovery_required),
            #[cfg(target_os = "macos")]
            proxy_guard: Mutex::new(None),
            #[cfg(target_os = "macos")]
            proxy_guard_core: Mutex::new(None),
            #[cfg(target_os = "macos")]
            proxy_location: Mutex::new(None),
            #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
            tun_guard: Mutex::new(None),
            #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
            tun_device: Mutex::new(None),
            #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
            proxy_guard_prepare: tokio::sync::Mutex::new(()),
            #[cfg(target_os = "macos")]
            handoff: Mutex::new(None),
            last_error: Mutex::new(None),
            last_error_code: Mutex::new(None),
            core_revivals: Mutex::new(VecDeque::new()),
            last_net_mutation: Mutex::new(Instant::now() - Duration::from_secs(10)),
            #[cfg(target_os = "android")]
            last_android_net_gen: AtomicU64::new(0),
            config_rev: AtomicU64::new(1),
            last_state_hash: Mutex::new(None),
            traffic_rates: Mutex::new((0, 0)),
            live_tx: tokio::sync::watch::channel(LiveStatus {
                config_rev: 1,
                connected: false,
                core_running: false,
                core_pid: None,
                sysproxy: false,
                tun: false,
                tg_running: false,
                zapret_running: false,
                recovery_required: {
                    #[cfg(target_os = "macos")]
                    { recovery_required }
                    #[cfg(not(target_os = "macos"))]
                    { false }
                },
                traffic_up: 0,
                traffic_down: 0,
                last_error: None,
                last_error_code: None,
            }).0,
            version_cache: Mutex::new(None),
            candidates_cache: Mutex::new(None),
            lan_cache: Mutex::new(None),
            geodata_missing: Mutex::new(Vec::new()),
            metrics,
            remote,
            pulse,
            pulse_attempt_at: Mutex::new(None),
            pulse_ok_at: Mutex::new(None),
            sampler: Sampler::default(),
            last_sample: Mutex::new(Instant::now()),
            #[cfg(target_os = "android")]
            android: Mutex::new(None),
            tg: Mutex::new(None),
            tg_error: Mutex::new(None),
            connect_step: AtomicU8::new(0),
            zapret: Core::default(),
            zapret2_proxy: Mutex::new(None),
            dpi_alive: AtomicBool::new(false),
            zapret_out: Arc::new(Mutex::new(VecDeque::new())),
            zapret_error: Mutex::new(None),
            zapret_error_code: Mutex::new(None),
            zapret_find: Mutex::new(None),
            ads_more_busy: AtomicBool::new(false),
        }))
    }

    // ---------------------------------------------------------------- helpers

    /// The settings as they apply now. Without a VPN key only the free tools exist, whatever mode is stored (the
    /// Home shows the same): a fresh install, whose stored mode is smart, would otherwise keep the bypass paused
    /// "while the VPN is on" with no VPN at all. The stored choice applies again once a key is added.
    fn settings(&self) -> Settings {
        let mut s = self.settings.read().unwrap().clone();
        if self.profiles.lock().unwrap().items().is_empty() {
            s.app_mode = crate::settings::AppMode::FreeAntiDpi;
        }
        // macOS: the free mode captures with the system proxy. In the TUN the DPI engine's own connections come back
        // in, and mihomo sees no process names there to send them out (measured 2026-11-14: YouTube and Discord
        // dead in a loop); the free mode needs no TUN, Telegram has its own bridge.
        #[cfg(target_os = "macos")]
        if s.app_mode == crate::settings::AppMode::FreeAntiDpi && s.method == Method::Tun {
            s.method = Method::SystemProxy;
        }
        s
    }

    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Subscribe to lightweight real-time `LiveStatus` updates without cloning full config state.
    pub fn subscribe_live(&self) -> tokio::sync::watch::Receiver<LiveStatus> {
        self.live_tx.subscribe()
    }

    /// The operation lock (`op`), with the operation watched for a hang while it is held.
    async fn op_lock(&self, op: &'static str) -> crate::watchdog::OpGuard<'_> {
        crate::watchdog::OpGuard::new(self.op.lock().await, &self.watch, op)
    }

    /// Every 5 s on a thread of its own (a stuck async runtime must not stop it): a hung operation is counted and
    /// logged once, the errors the log saw go into the statistics per module, and the error journal is saved.
    fn spawn_watchdog(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let _ = std::thread::Builder::new().name("watchdog".into()).spawn(move || {
            let mut ticks = 0u32;
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let Some(m) = me.upgrade() else { return };
                if let Some((op, took)) = m.watch.check(crate::watchdog::HANG_AFTER) {
                    let step = crate::metrics::Step::from_u8(m.connect_step.load(SeqCst));
                    tracing::warn!("hang: {op} has run for {} s (connect step {step:?})", took.as_secs());
                    m.metrics.hang(op);
                }
                for (module, n) in crate::journal::take_counts() {
                    m.metrics.add(&format!("{}.{module}", crate::metrics::name::LOG_ERROR), n);
                }
                ticks += 1;
                if ticks.is_multiple_of(6) {
                    crate::journal::save(&m.paths.root);
                }
            }
        });
    }

    /// Android: hand over the host's VPN service. Connecting is not possible before this.
    #[cfg(target_os = "android")]
    pub fn set_android_vpn(&self, vpn: Arc<dyn crate::android::AndroidVpn>) {
        *self.android.lock().unwrap() = Some(vpn);
    }

    fn save_settings(&self) -> Result<()> {
        // Persist the raw stored settings, never the derived `self.settings()` view (which
        // temporarily overrides `app_mode` when no VPN profile exists yet or `method` on macOS).
        self.settings.read().unwrap().save(&self.paths.settings_file())
    }

    fn controller(&self) -> Controller {
        let s = self.settings.read().unwrap();
        Controller::new(self.http.clone(), s.controller_port, s.secret.clone())
    }

    fn running(&self) -> bool {
        self.core.pid().is_some()
    }

    fn cached_lan(&self, skip: &str) -> Lan {
        let mut g = self.lan_cache.lock().unwrap();
        if let Some((at, lan)) = g.as_ref() {
            if at.elapsed() < Duration::from_secs(10) {
                return lan.clone();
            }
        }
        let lan = lan::scan(skip);
        *g = Some((std::time::Instant::now(), lan.clone()));
        lan
    }

    fn set_error(&self, e: impl ToString) {
        *self.last_error.lock().unwrap() = Some(e.to_string());
        *self.last_error_code.lock().unwrap() = None;
    }

    fn set_err(&self, e: &Error) {
        *self.last_error.lock().unwrap() = Some(e.to_string());
        *self.last_error_code.lock().unwrap() = e.code();
    }

    /// A VPN profile without servers runs paused: the person is told instead of being sent out directly.
    pub(super) fn note_paused(&self) {
        if self.build_info.lock().unwrap().paused {
            warn!("{}", config::PAUSED_NO_SERVERS);
            self.set_error(config::PAUSED_NO_SERVERS);
        }
    }

    pub(super) fn clear_last_error(&self) {
        *self.last_error.lock().unwrap() = None;
        *self.last_error_code.lock().unwrap() = None;
    }

    pub(super) fn mark_net_mutation(&self) {
        *self.last_net_mutation.lock().unwrap() = Instant::now();
    }

    fn consume_core_revival_budget(&self) -> bool {
        let mut q = self.core_revivals.lock().unwrap();
        q.retain(|t| t.elapsed() < Duration::from_secs(300));
        if q.len() >= 3 {
            return false;
        }
        q.push_back(Instant::now());
        true
    }

    fn net_recovery_blocked(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.handoff_prepared() || self.recovery_required.load(SeqCst)
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn set_zapret_err(&self, err: Option<&Error>) {
        *self.zapret_error.lock().unwrap() = err.map(|e| e.to_string());
        *self.zapret_error_code.lock().unwrap() = err.and_then(Error::code);
    }

    fn step(&self, step: Step) {
        self.connect_step.store(step as u8, SeqCst);
    }

    fn log_tail(&self, n: usize) -> String {
        let r = self.log_ring.lock().unwrap();
        r.iter().rev().take(n).rev().cloned().collect::<Vec<_>>().join("\n")
    }

    /// Surface an app-level error (e.g. macOS helper failure before the core starts) in the Logs view.
    fn push_log(&self, level: &str, msg: impl AsRef<str>) {
        let clean = msg.as_ref().replace(['\r', '\n'], " ").replace('"', "'");
        let line = format!("time=\"{}\" level={level} msg=\"{clean}\"", chrono::Utc::now().to_rfc3339());
        {
            let mut r = self.log_ring.lock().unwrap();
            r.push_back(line.clone());
            while r.len() > LOG_RING {
                r.pop_front();
            }
        }
        (self.emit)("core-logs", Value::Array(vec![parse_log(&line)]));
    }

    /// The core's log lines go to the ring and to the window. A busy core logs every connection, and on Android
    /// every event is a call into the WebView on its main thread: lines go out together, one event (`core-logs`,
    /// a list) at most every 300 ms, instead of one call per line.
    fn sink(&self) -> LineSink {
        let ring = self.log_ring.clone();
        let emit = self.emit.clone();
        let pending: Arc<Mutex<Vec<Value>>> = Arc::default();
        Arc::new(move |line: String| {
            {
                let mut r = ring.lock().unwrap();
                r.push_back(line.clone());
                while r.len() > LOG_RING {
                    r.pop_front();
                }
            }
            let first = {
                let mut p = pending.lock().unwrap();
                p.push(parse_log(&line));
                p.len() == 1
            };
            if !first {
                return;
            }
            let (pending, emit) = (pending.clone(), emit.clone());
            let flush = move || {
                let lines = std::mem::take(&mut *pending.lock().unwrap());
                if !lines.is_empty() {
                    emit("core-logs", Value::Array(lines));
                }
            };
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn(async move {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        flush();
                    });
                }
                Err(_) => flush(),
            }
        })
    }

    pub async fn startup(self: &Arc<Self>, connect_now: bool) {
        self.spawn_watchdog();
        self.spawn_monitor();
        self.spawn_remote();
        #[cfg(target_os = "macos")]
        if self.recovery_required.load(SeqCst) && self.retry_proxy_recovery().await.is_err() {
            self.emit_state();
            return;
        }
        let s = self.settings();
        if s.tg.enabled && tools_allowed(&s) {
            if let Err(e) = self.start_tg().await {
                warn!("telegram bridge: {e}");
            }
        }
        let result = if connect_now || helpers::connects_on_start(&s) {
            self.connect().await
        } else if s.auto_start_core && self.resolve_core().is_ok() {
            self.start_core().await
        } else {
            Ok(())
        };
        if let Err(e) = result {
            warn!("startup: {e}");
            self.set_error(e);
        }
        // Zapret needs administrator rights and a whole install; it waits while the VPN is on
        self.resume_zapret().await;
        self.reroute_dpi().await;
        self.emit_state();
        self.spawn_first_run_prewarm();
    }

    pub fn settings_snapshot(&self) -> Settings {
        self.settings()
    }

    /// Cleanup on app exit: never leave a dead system proxy, a zombie Wintun adapter, or an orphaned core behind.
    pub fn shutdown(&self) {
        self.expected_running.store(false, SeqCst);
        #[cfg(not(target_os = "macos"))]
        {
            let raw_settings = self.settings.read().unwrap().clone();
            let _ = sysproxy::disable(&self.paths.sysproxy_backup(), &raw_settings.proxy_addr());
            if self.core.pid().is_some() && self.tun_on.swap(false, SeqCst) {
                // Gracefully close connections and tear down Wintun routes before killing mihomo.
                Controller::disable_tun_sync(raw_settings.controller_port, &raw_settings.secret);
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        #[cfg(target_os = "macos")]
        if !self.handoff_prepared() {
            warn!("app exited without guarded proxy recovery; recovery on next start may be required");
        }
        self.abort_streams();
        if let Some(h) = self.monitor.lock().unwrap().take() {
            h.abort();
        }
        self.tg.lock().unwrap().take();
        self.stop_dpi();
        self.core.stop();
        self.stop_xray();
        lifecycle::sync_linux_mark_rule(false);
        // leaving on purpose: no marker is left for the next start to count as a crash
        self.metrics.end_session();
    }

    fn abort_streams(&self) {
        for h in self.stream_tasks.lock().unwrap().drain(..) {
            h.abort();
        }
    }

    /// Every half a minute: memory and processor load of the app and of the cores, and a write of the statistics.
    /// On Windows the app counts with the WebView2 processes of its window (its drawing happens there); on
    /// Android the WebView's page process belongs to another user and cannot be read, but the drawing itself
    /// (the GPU and compositor threads) runs inside the app's own process.
    fn sample_resources(&self) {
        let secs = {
            let mut last = self.last_sample.lock().unwrap();
            let gone = last.elapsed();
            if gone < Duration::from_secs(30) {
                return;
            }
            *last = Instant::now();
            // a sleep or a stuck loop is not time of use
            gone.as_secs().min(90)
        };
        // how long each part is used, for the statistics (only sent with consent revision 4)
        if self.settings().connected {
            self.metrics.add(crate::metrics::name::USE_VPN_S, secs);
            if self.active_warp_running() {
                self.metrics.add(crate::metrics::name::USE_WARP_S, secs);
            }
        }
        if self.dpi_running() {
            self.metrics.add(crate::metrics::name::USE_ZAPRET_S, secs);
        }
        let (core, xray) = (self.core.pid(), self.xray.pid());
        #[allow(unused_mut)]
        let mut app = vec![std::process::id()];
        #[cfg(windows)]
        app.extend(crate::metrics::descendants(std::process::id()).into_iter().filter(|p| Some(*p) != core && Some(*p) != xray));
        self.sampler.take(&self.metrics, "app", &app);
        if let Some(pid) = core {
            self.sampler.take(&self.metrics, "core", &[pid]);
        }
        if let Some(pid) = xray {
            self.sampler.take(&self.metrics, "xray", &[pid]);
        }
        // Flush background resource samples to disk at most once every ~5 minutes (10 × 30s)
        // instead of rewriting metrics.json every 30s; shutdown/end_session always flushes immediately.
        static FLUSH_TICKS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
        if FLUSH_TICKS.fetch_add(1, SeqCst).is_multiple_of(10) {
            self.metrics.flush();
        }
    }

    fn spawn_monitor(self: &Arc<Self>) {
        let mut slot = self.monitor.lock().unwrap();
        if slot.is_some() {
            return;
        }
        let me = self.clone();
        *slot = Some(tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            let mut proxy_ticks = 0u8;
            #[cfg(target_os = "macos")]
            let mut proxy_failures = 0u8;
            loop {
                #[cfg(target_os = "macos")]
                tokio::time::sleep(Duration::from_millis(250)).await;
                #[cfg(not(target_os = "macos"))]
                tokio::time::sleep(Duration::from_secs(2)).await;
                #[cfg(target_os = "macos")]
                let orphaned_proxy = !me.recovery_required.load(SeqCst) && me.proxy_guard_orphaned();
                #[cfg(not(target_os = "macos"))]
                let orphaned_proxy = false;
                if orphaned_proxy || (me.expected_running.load(SeqCst) && me.core.pid().is_none()) {
                    me.handle_core_exit().await;
                } else if me.expected_running.load(SeqCst) && me.xray.pid().is_none() && me.xray_run.lock().unwrap().is_some() {
                    me.revive_xray().await;
                }
                if me.dpi_alive.load(SeqCst) && !me.dpi_running() && me.zapret_find.lock().unwrap().is_none() {
                    me.revive_dpi().await;
                }
                #[cfg(target_os = "android")]
                me.poll_android_vpn_integrity().await;
                me.sample_resources();
                #[cfg(target_os = "macos")]
                {
                    proxy_ticks += 1;
                    if proxy_ticks >= 8 {
                        proxy_ticks = 0;
                        proxy_failures = me.poll_macos_proxy_integrity(proxy_failures).await;
                    }
                }
            }
        }));
        #[cfg(not(target_os = "android"))]
        self.spawn_network_watcher();
        self.spawn_warp_optimizer();
    }

    #[cfg(not(target_os = "android"))]
    fn spawn_network_watcher(self: &Arc<Self>) {
        use crate::network_watch::{NetworkFingerprint, NetworkTracker, NetworkTransition};

        let me = self.clone();
        let h = tokio::spawn(async move {
            #[cfg(windows)]
            let notify = Arc::new(tokio::sync::Notify::new());
            #[cfg(windows)]
            let _win_notifier = match crate::network_watch::WindowsNetworkNotifier::start(notify.clone()) {
                Ok(n) => Some(n),
                Err(e) => {
                    warn!("Windows network notifier unavailable, using polling fallback: {e}");
                    None
                }
            };

            let mut tracker = NetworkTracker::new();
            let mut pending_since: Option<Instant> = None;
            let mut last_recover = Instant::now() - Duration::from_secs(10);

            loop {
                #[cfg(windows)]
                let os_event = tokio::select! {
                    _ = notify.notified() => true,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => false,
                };
                #[cfg(not(windows))]
                let os_event = {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    false
                };

                let settings = me.settings();
                if !settings.connected && me.core.pid().is_none() && !me.dpi_running() {
                    pending_since = None;
                    let fp = NetworkFingerprint::capture(&settings.tun.device);
                    let _ = tracker.observe(fp, false);
                    continue;
                }

                let skip_tun = settings.tun.device.clone();
                let Ok(fp) = tokio::task::spawn_blocking(move || NetworkFingerprint::capture(&skip_tun)).await else {
                    continue;
                };

                let recently_mutated = me.last_net_mutation.lock().unwrap().elapsed() < Duration::from_millis(2500);
                if recently_mutated {
                    let _ = tracker.observe(fp, false);
                    continue;
                }

                match tracker.observe(fp.clone(), os_event) {
                    NetworkTransition::WentOffline => {
                        pending_since = None;
                    }
                    NetworkTransition::RecoveredOnline | NetworkTransition::InterfaceChanged => {
                        pending_since.get_or_insert_with(Instant::now);
                    }
                    NetworkTransition::Unchanged => {}
                }

                if let Some(since) = pending_since {
                    if since.elapsed() >= Duration::from_millis(1200)
                        && last_recover.elapsed() >= Duration::from_secs(3)
                        && !fp.is_empty()
                    {
                        pending_since = None;
                        last_recover = Instant::now();
                        me.handle_network_change("interface-changed").await;
                    }
                }
            }
        });
        self.stream_tasks.lock().unwrap().push(h);
    }

    /// Seamlessly adapt an active connection after a Wi-Fi AP / gateway / interface switch without
    /// dropping user state when recoverable.
    pub async fn handle_network_change(self: &Arc<Self>, reason: &str) {
        let _g = self.op_lock("network_change").await;
        *self.lan_cache.lock().unwrap() = None;
        *self.warp_last_scan_at.lock().unwrap() = None;
        let settings = self.settings();
        if !settings.connected && self.core.pid().is_none() && !self.dpi_running() {
            self.emit_state();
            return;
        }
        self.mark_net_mutation();
        if self.running() {
            self.controller().reset_network_state().await;
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            if settings.connected
                && settings.method == Method::SystemProxy
                && !sysproxy::is_active_for(&settings.proxy_addr())
            {
                let _ = sysproxy::enable(&settings.proxy_addr(), &settings.sysproxy_bypass, &self.paths.sysproxy_backup());
            }
            #[cfg(windows)]
            if combined_mode_wanted(&settings) && self.dpi_running() {
                self.sync_vpn_excludes_for_active_profile().await;
            }
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            if settings.connected && self.tun_on.load(SeqCst) {
                let ctl_ready = self.controller().ready().await;
                let reloaded = if ctl_ready {
                    self.reload_locked().await.is_ok()
                } else {
                    false
                };
                if !reloaded {
                    let _ = self.restart_locked().await;
                }
            }
            self.warp_net_changed.store(true, SeqCst);
            self.clear_last_error();
        } else if settings.connected && !self.net_recovery_blocked() && self.consume_core_revival_budget() {
            if let Err(e) = self.connect_locked().await {
                warn!("network recovery connect failed ({reason}): {e}");
            } else {
                self.clear_last_error();
            }
        }
        self.mark_net_mutation();
        info!("network changed ({reason}): connection seamlessly restored");
        self.emit_state();
    }

    /// Android can revoke our VpnService (another VPN took over, user disabled VPN in system settings,
    /// or Android 15-17 dropped the tunnel) without killing mihomo. Reconcile Rust state with the live
    /// Android tunnel so the UI never shows Connected when the tunnel is gone, or leaves an orphan tunnel.
    #[cfg(target_os = "android")]
    async fn poll_android_vpn_integrity(self: &Arc<Self>) {
        let (active, net_gen) = {
            let Ok(_operation) = self.op.try_lock() else { return };
            let vpn = self.android.lock().unwrap().clone();
            let Some(vpn) = vpn else { return };
            let Ok(Some(status)) = vpn.vpn_status().await else { return };
            let tun = self.tun_on.load(SeqCst);
            if tun && !status.0 {
                warn!("Android VPN tunnel was closed by the system; stopping core to keep state in sync");
                self.push_log("warning", "VPN tunnel was closed by Android");
                self.expected_running.store(false, SeqCst);
                self.abort_streams();
                self.core.stop();
                self.tun_on.store(false, SeqCst);
                self.settings.write().unwrap().connected = false;
                let _ = self.save_settings();
                self.emit_state();
                return;
            } else if !tun && !self.running() && status.0 {
                warn!("Android VPN tunnel remained active without a running core; closing orphan tunnel");
                let _ = vpn.stop().await;
                return;
            }
            status
        };
        if active && net_gen > 0 {
            let prev = self.last_android_net_gen.swap(net_gen, SeqCst);
            if prev > 0 && net_gen != prev {
                self.handle_network_change("android-network-switch").await;
            }
        }
    }

    async fn handle_core_exit(self: &Arc<Self>) {
        let _g = self.op_lock("handle_core_exit").await;
        let running = self.core.pid().is_some();
        #[cfg(target_os = "macos")]
        let orphaned_proxy = !self.recovery_required.load(SeqCst) && self.proxy_guard_orphaned();
        #[cfg(not(target_os = "macos"))]
        let orphaned_proxy = false;
        if running && !orphaned_proxy { return; }
        let was_expected = if !running { self.expected_running.swap(false, SeqCst) } else { false };
        if !running && !was_expected && !orphaned_proxy { return; }
        let was_connected = self.settings().connected;
        let exit = self.core.last_exit();
        let crash = mihomo::line_with(&self.log_tail(LOG_RING), mihomo::CRASH).unwrap_or_default();
        let msg = format!("Core stopped unexpectedly ({exit}). {crash}").trim_end().to_string();
        if !running {
            warn!("core exited unexpectedly ({exit}) {crash}");
            warn!("the core's last lines:\n{}", self.log_tail(6));
            self.metrics.count(&format!("{}.mihomo", metrics::name::CORE_EXIT));
            self.metrics.event("core_exit", "mihomo");
            self.abort_streams();
            self.stop_xray();
            self.tun_on.store(false, SeqCst);
            #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
            if let Err(error) = self.close_macos_tun_guard().await {
                warn!("could not close TUN helper after core exit: {error}");
            }
        }
        let restore = self.restore_proxy_for_stop().await;
        self.settings.write().unwrap().connected = false;
        let _ = self.save_settings();
        let can_revive = !running
            && was_expected
            && !orphaned_proxy
            && restore.is_ok()
            && !self.net_recovery_blocked()
            && self.consume_core_revival_budget();
        if can_revive {
            info!("core exited unexpectedly; starting it again (connected: {was_connected})");
            // without a connection the core only keeps the servers visible: it comes back the same way, quietly
            let again = if was_connected { self.connect_locked().await } else { self.start_core_locked().await };
            if let Err(e) = again {
                warn!("automatic core restart failed: {e}");
                self.resume_zapret_locked().await;
                self.set_err(&e);
                self.report_incident("core_exit", "core.exit", "fatal", &format!("{msg} It did not start again: {e}"));
            } else {
                // a phone's system kills background processes as it likes: that is no fault to look into
                if !exit.contains("SIGKILL") {
                    self.report_incident("core_exit", "core.exit", "warn", &format!("{msg} It was started again."));
                }
                self.clear_last_error();
                self.emit_state();
                return;
            }
        } else {
            self.resume_zapret_locked().await;
        }
        #[cfg(target_os = "android")]
        if !running {
            let vpn = self.android.lock().unwrap().clone();
            if let Some(vpn) = vpn {
                let _ = vpn.stop().await;
            }
        }
        if let Err(e) = restore {
            let msg = format!("Core stopped unexpectedly; system proxy recovery required: {e}");
            self.set_error(&msg);
            self.report_incident("core_exit", "core.exit", "fatal", &msg);
        } else if running {
            self.set_error("System proxy was restored because its core instance changed");
        } else if !can_revive {
            self.set_error(&msg);
            self.report_incident("core_exit", "core.exit", "fatal", &msg);
        }
        self.emit_state();
    }

    /// Recent structured application / Zapret 2 / WarpScout log lines (oldest first).
    pub fn app_logs(&self, limit: usize) -> Vec<crate::incidents::AppLogEntry> {
        crate::incidents::recent_app_logs(limit)
    }

    /// Whether runtime `DEBUG` logging is currently active.
    pub fn debug_logging(&self) -> bool {
        crate::incidents::debug_logging_enabled()
    }

    /// Toggle runtime `DEBUG` logging on or off without restarting the app.
    pub fn set_debug_logging(&self, on: bool) -> bool {
        let now = crate::incidents::set_debug_logging(on);
        info!("logging level changed: {}", if now { "debug" } else { "info" });
        now
    }

    fn spawn_streams(self: &Arc<Self>) {
        self.abort_streams();
        // a freshly started core runs its config's default (full-speed) WARP outbound
        self.warp_route_throttled.store(false, SeqCst);
        let me = self.clone();
        let h = tokio::spawn(async move {
            let mut last_live = Instant::now() - Duration::from_secs(1);
            let mut last_smart_poll = Instant::now() - Duration::from_secs(5);
            let smart_quota_busy = Arc::new(AtomicBool::new(false));
            let smart_conn_prev = Arc::new(Mutex::new(std::collections::HashMap::<String, u64>::new()));
            while me.core.pid().is_some() {
                let emit = me.emit.clone();
                let me_stream = me.clone();
                let ctl = me.controller();
                let mut tick_emit = last_live;
                let mut tick_smart = last_smart_poll;
                let smart_busy_cb = smart_quota_busy.clone();
                let smart_prev_cb = smart_conn_prev.clone();
                let _ = ctl
                    .stream(&me.stream_http, "/traffic", move |line| {
                        if let Ok(v) = serde_json::from_str::<Value>(line) {
                            let up = v.get("up").and_then(Value::as_u64).unwrap_or(0);
                            let down = v.get("down").and_then(Value::as_u64).unwrap_or(0);
                            *me_stream.traffic_rates.lock().unwrap() = (up, down);
                            emit("traffic", v);
                            let st = me_stream.settings();
                            if !st.connected {
                                smart_prev_cb.lock().unwrap().clear();
                            } else if me_stream.active_warp_running() {
                                // Count strictly user bytes routed over WARP proxy chains across ALL modes
                                // (Free WARP, Smart WARP, Full WARP), automatically ignoring DIRECT, DPI,
                                // REJECT, WARP-LIMITED, and Kometfy's own background probes/healthchecks.
                                if tick_smart.elapsed() >= Duration::from_secs(5)
                                    && !smart_busy_cb.swap(true, SeqCst)
                                {
                                    tick_smart = Instant::now();
                                    let m = me_stream.clone();
                                    let poll_ctl = me_stream.controller();
                                    let prev_map = smart_prev_cb.clone();
                                    let busy = smart_busy_cb.clone();
                                    tokio::spawn(async move {
                                        if let Ok(conns) = poll_ctl.request("GET", "/connections", None).await {
                                            let w_delta = crate::warp::warp_connections_delta(
                                                &conns,
                                                &mut prev_map.lock().unwrap(),
                                            );
                                            // Checked on every poll, not only when bytes moved: throttled traffic is
                                            // never counted, so the midnight reset must lift the throttle by itself.
                                            if w_delta > 0 {
                                                m.metrics.add(crate::metrics::name::WARP_BYTES, w_delta);
                                            }
                                            let q = if w_delta > 0 {
                                                m.warp_quota
                                                    .record_bytes(w_delta, m.warp_base_limit_mb(), m.warp_throttle_kbps())
                                                    .0
                                            } else {
                                                m.warp_quota()
                                            };
                                            let acted = m.enforce_warp_quota(&q).await;
                                            if w_delta > 0 && !acted {
                                                m.maybe_sync_warp_quota_bg(q.used_bytes);
                                                m.emit_state();
                                            }
                                        }
                                        busy.store(false, SeqCst);
                                    });
                                }
                            }
                            if tick_emit.elapsed() >= Duration::from_millis(500) {
                                tick_emit = Instant::now();
                                me_stream.emit_live();
                            }
                        }
                    })
                    .await;
                last_live = tick_emit;
                last_smart_poll = tick_smart;
                tokio::time::sleep(Duration::from_millis(800)).await;
            }
        });
        self.stream_tasks.lock().unwrap().push(h);
    }

    // ---------------------------------------------------------------- config & core

}
