//! Core start/stop/reload/connect/disconnect lifecycle and settings application.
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


use super::{helpers::*, types::*, Manager};

/// On Linux/OpenWrt, mihomo's `auto-route` installs `pref 9002: from all iif lo lookup 2022`
/// without excluding `routing-mark` (`6666`). Installing a higher-priority policy rule
/// (`pref 8999 fwmark 6666 lookup main`) guarantees that Xray sidecar (`sockopt.mark = 6666`)
/// and Zapret 2 (`SO_MARK = 6666`) always bypass `PrismTun` cleanly with zero routing loop.
#[cfg(target_os = "linux")]
pub(super) fn sync_linux_mark_rule(enable: bool) {
    let mark = config::LINUX_ROUTING_MARK.to_string();
    for v6 in [false, true] {
        let mut del = std::process::Command::new("ip");
        if v6 {
            del.arg("-6");
        }
        let _ = del
            .args(["rule", "del", "pref", "8999", "fwmark", &mark, "lookup", "main"])
            .status();

        if enable {
            let mut add = std::process::Command::new("ip");
            if v6 {
                add.arg("-6");
            }
            let _ = add
                .args(["rule", "add", "pref", "8999", "fwmark", &mark, "lookup", "main"])
                .status();
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn sync_linux_mark_rule(_enable: bool) {}

impl Manager {
    /// Windows may reserve blocks of ports at any start of the system (Hyper-V, WSL and Docker take them from the
    /// dynamic range, which can begin at 1024), or another local VPN/Clash instance may already hold the default
    /// controller/proxy port. Before the core starts, unavailable ports are swapped for free ports handed out by
    /// the OS (checking `0.0.0.0` for `mixed_port` when `allow_lan` is enabled) so startup never collides silently
    /// with a foreign controller or fails on Hyper-V reservations.
    pub(super) fn swap_reserved_ports(&self) {
        let (mixed, controller, allow_lan) = {
            let s = self.settings.read().unwrap();
            (s.mixed_port, s.controller_port, s.allow_lan)
        };
        // Keep listeners open until both ports are picked, so the two never get the same one.
        let mut held = Vec::new();
        // The proxy (mixed) takes UDP on its port as well, and mihomo opens neither without the other. Windows
        // reserves blocks of UDP ports of their own, so there a port free over TCP is not enough.
        let mut pick = |host: &str, port: u16, udp: bool| -> Option<(u16, std::io::ErrorKind)> {
            let both = |p: u16| {
                let l = std::net::TcpListener::bind((host, p))?;
                if udp {
                    std::net::UdpSocket::bind((host, p))?;
                }
                Ok::<_, std::io::Error>(l)
            };
            match both(port) {
                Ok(l) => {
                    held.push(l);
                    None
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AddrInUse
                    ) =>
                {
                    // a port the system hands out for UDP is outside its reserved UDP blocks
                    let l = (0..20).find_map(|_| {
                        let p = if udp { std::net::UdpSocket::bind((host, 0)).ok()?.local_addr().ok()?.port() } else { 0 };
                        both(p).ok()
                    })?;
                    let p = l.local_addr().ok()?.port();
                    held.push(l);
                    Some((p, e.kind()))
                }
                Err(_) => None,
            }
        };
        let new_controller = pick("127.0.0.1", controller, false);
        let mixed_host = if allow_lan { "0.0.0.0" } else { "127.0.0.1" };
        let new_mixed = pick(mixed_host, mixed, true);
        if new_controller.is_none() && new_mixed.is_none() {
            return;
        }
        {
            let mut s = self.settings.write().unwrap();
            if let Some((p, kind)) = new_controller {
                let why = if kind == std::io::ErrorKind::AddrInUse { "busy" } else { "reserved by the system" };
                warn!("port {controller} is {why}; the core's controller moves to {p}");
                s.controller_port = p;
            }
            if let Some((p, kind)) = new_mixed {
                let why = if kind == std::io::ErrorKind::AddrInUse { "busy" } else { "reserved by the system" };
                warn!("port {mixed} is {why}; the proxy moves to {p}");
                s.mixed_port = p;
            }
        }
        drop(held);
        if let Err(e) = self.save_settings() {
            warn!("the new ports are used but not saved: {e}");
        }
    }

    pub(super) fn build_config(&self, with_xray: bool, refused: &BTreeMap<String, String>) -> Result<config::Built> {
        let mut s = self.settings();
        // Firefox on an older mihomo would break the Reality servers that work as they are
        if s.tls_fingerprint == crate::settings::TlsFingerprint::Firefox
            && self.resolve_core().ok().and_then(|b| self.cached_version(&b)).is_some_and(|v| coredl::is_newer(&v, config::FIREFOX_MIHOMO))
        {
            s.tls_fingerprint = crate::settings::TlsFingerprint::Auto;
        }
        let remote_settings = self.remote.doc().settings;
        // Remote kill-switches: disable broken built-in filters in generated configs without altering saved user prefs.
        s.adblock = s.adblock && remote_settings.feature_enabled("adblock");
        s.games_dns = s.games_dns && remote_settings.feature_enabled("games_dns");
        s.ai_access = s.ai_access && remote_settings.feature_enabled("ai_access");
        // In Free mode: `Zapret` runs filters/DPI only (no profile); `Warp` loads the semi-hidden
        // built-in WARP profile with `.ru` direct and all blocked sites through WARP (no Zapret).
        let free = s.app_mode == crate::settings::AppMode::FreeAntiDpi;
        let free_warp = free && s.free_engine == crate::settings::FreeEngine::Warp;
        let active = if free_warp {
            self.warp_profile_id()
        } else if free {
            None
        } else {
            s.active_profile.clone()
        };
        let yaml = active.as_deref().and_then(|id| self.profiles.lock().unwrap().read(id).ok());
        let mut chains = if free { Vec::new() } else { self.chains.lock().unwrap().items().to_vec() };
        self.fill_chain_pools(&mut chains, active.as_deref(), yaml.as_deref());
        let rules = self.rules.lock().unwrap().items().to_vec();
        let run = if with_xray && !free { self.xray_plan_input(&s, refused) } else { None };
        let warp = self.warp_hop_for(&chains);
        let mut built = config::build_all(
            yaml.as_deref(),
            active.as_deref(),
            &s,
            &chains,
            &rules,
            self.tun_on.load(SeqCst),
            run.as_ref(),
            warp.as_ref(),
        )?;
        if built.info.xray_blocked > 0 && with_xray && s.xray.mode != XrayMode::Off && self.resolve_xray().is_none() {
            self.set_xray_issue(Some("missing".into()));
        }
        if s.adblock && self.ads_more_file().is_file() {
            built.yaml = config::with_more_ads(&built.yaml)?;
        }
        // "Games": Roblox's pictures found, Supercell's games through the gaming DNS, direct, in every mode
        if s.games_dns {
            built.yaml = config::with_games(&built.yaml, &remote_settings.game_sites, &crate::builtin::get().games_dns)?;
        }
        // AI services through the public AI proxy in Free+Zapret mode only (WARP/VPN routes AI through tunnel).
        if free && !free_warp && s.ai_access {
            built.yaml = config::with_ai(&built.yaml, &remote_settings.ai_sites, &crate::builtin::get().ai_proxies)?;
        }
        // Built-in DPI proxy in Free+Zapret mode only (mutually exclusive with Free+WARP).
        if free && !free_warp {
            if let Some(dpi_port) = self.dpi_proxy_port() {
                let sites: Vec<String> = crate::zapret2_proxy::SITES
                    .iter()
                    .map(|d| d.to_string())
                    .chain(s.zapret.domains.iter().cloned())
                    .collect();
                built.yaml = config::with_dpi(&built.yaml, dpi_port, &sites)?;
            }
        } else if free_warp {
            // Free WARP: blocked sites (YouTube, Instagram, AI, etc.) -> WARP, `.ru`/banks/games -> DIRECT, Zapret OFF.
            let warp_smart = crate::settings::SmartSettings {
                combine_zapret: false,
                zapret_youtube: false,
                zapret_discord: false,
                zapret_user_domains: false,
                direct_ru: true,
                direct_games: true,
                route_ai_via_vpn: true,
                domain_routes: Vec::new(),
            };
            let main_group = built.info.main_groups.first().cloned();
            let (yaml, added_top) = config::with_smart_routing(
                &built.yaml,
                &warp_smart,
                None,
                &[],
                main_group.as_deref(),
                &remote_settings.ai_sites,
            )?;
            built.yaml = yaml;
            built.info.injected_rules += added_top;
        } else if s.app_mode == crate::settings::AppMode::SmartHybridVpn
            && s.mode == crate::settings::Mode::Rule
        {
            // Smart Hybrid / Combined Mode: keep YouTube/Discord on Zapret2 when active, keep RU
            // domains direct on raw profiles, and route AI services via VPN.
            let main_group = built.info.main_groups.first().cloned();
            let (yaml, added_top) = config::with_smart_routing(
                &built.yaml,
                &s.smart,
                self.active_dpi_target(),
                &s.zapret.domains,
                main_group.as_deref(),
                &remote_settings.ai_sites,
            )?;
            built.yaml = yaml;
            built.info.injected_rules += added_top;
        }
        // Built-in WARP soft speed throttling + UDP probe bypass (so background scans measure
        // direct ISP latency even on desktop TUN and never count against daily WARP quota).
        let active_warp = self.active_warp_running();
        if active_warp || built.info.warp_entry {
            built.yaml = config::with_warp_probe_bypass(&built.yaml)?;
        }
        if active_warp {
            // t.me and Telegram's other web domains: the tunnel when it reaches them, direct when it does not
            let tunnel = built.info.main_groups.first().cloned().unwrap_or_else(|| "PROXY".to_string());
            built.yaml = config::with_telegram_web_fallback(&built.yaml, &tunnel)?;
            if let Some((up_port, relay_port)) = self.ensure_warp_throttle_relay() {
                built.yaml = config::with_warp_throttle(&built.yaml, up_port, relay_port)?;
            }
        }
        if active_warp || built.info.warp_entry {
            // last: each node into a file of its own, so that a dead one is replaced without a reload
            built.yaml = crate::warp::config::with_slots(&built.yaml, &self.paths.runtime_dir(), active_warp)?;
        }
        Ok(built)
    }

    /// The config with the Xray helper brought up to match it.
    ///
    /// The core checks the whole config and one server it dislikes spoils it for all. It names that
    /// server, so the server is left to mihomo and the rest is tried again. When Xray cannot do
    /// its part at all, the config is built for mihomo alone: the connection works, the issue is
    /// shown.
    pub(super) async fn build_and_sync_xray(&self) -> Result<config::Built> {
        let mut refused: BTreeMap<String, String> = BTreeMap::new();
        for _ in 0..10 {
            let built = self.build_config(true, &refused)?;
            if built.xray.is_none() && self.xray_run.lock().unwrap().is_none() {
                return Ok(built);
            }
            let err = match self.sync_xray_locked(&built).await {
                Ok(()) => return Ok(built),
                Err(e) => e.to_string(),
            };
            let culprit = built
                .xray
                .as_ref()
                .and_then(|x| x.tags.get(&xray::failing_tag(&err)?).cloned())
                .filter(|name| !refused.contains_key(name));
            let Some(name) = culprit else {
                warn!("xray: {err}");
                self.stop_xray();
                self.set_xray_issue(Some(format!("failed: {err}")));
                return self.build_config(false, &refused);
            };
            warn!("xray refused “{name}”: {err}");
            refused.insert(name, err);
        }
        self.stop_xray();
        self.set_xray_issue(Some("failed: Xray turned down too many servers".into()));
        self.build_config(false, &refused)
    }

    pub(super) async fn validate(&self, bin: &Path, cfg: &Path) -> Result<()> {
        let (b, h, c) = (bin.to_path_buf(), self.paths.runtime_dir(), cfg.to_path_buf());
        tokio::task::spawn_blocking(move || {
            let seeded = mihomo::seed_rule_sets(&h, &c);
            if !seeded.is_empty() {
                info!("rule sets {} start empty and download in the background", seeded.join(", "));
            }
            mihomo::validate(&b, &h, &c)
        })
            .await
            .map_err(|e| Error::msg(e.to_string()))?
    }

    pub(super) async fn start_core_locked(self: &Arc<Self>) -> Result<()> {
        #[cfg(target_os = "macos")]
        if self.handoff_prepared() || self.recovery_required.load(SeqCst) {
            return Err(Error::msg("proxy recovery or app exit is in progress"));
        }
        if self.running() {
            return Ok(());
        }
        let bin = self.resolve_core()?;
        *self.geodata_missing.lock().unwrap() = discover::ensure_geodata(&bin, &self.paths);
        self.log_ring.lock().unwrap().clear();
        self.stop_xray();
        self.swap_reserved_ports();
        let built = self.build_and_sync_xray().await?;
        let r = self.launch_mihomo(&bin, &built).await;
        if r.is_err() {
            self.stop_xray();
        }
        r
    }

    /// Write the config, check it with the core, start the core and wait for its controller.
    pub(super) async fn launch_mihomo(self: &Arc<Self>, bin: &Path, built: &config::Built) -> Result<()> {
        let cfg = self.paths.runtime_config();
        crate::util::write_atomic(&cfg, built.yaml.as_bytes())?;
        self.step(Step::Check);
        self.validate(bin, &cfg).await?;
        *self.build_info.lock().unwrap() = built.info.clone();
        self.step(Step::Launch);
        let pid = self.core.start(bin, &self.paths.runtime_dir(), &cfg, self.sink())?;
        info!("mihomo started, pid {pid}");
        self.step(Step::Ready);
        // generous: the core downloads rule/proxy providers before it opens the controller,
        // but abort immediately if the child process exits early instead of waiting 40s.
        if !self
            .controller()
            .wait_ready_while(Duration::from_secs(40), || self.core.pid().is_some())
            .await
        {
            let tail = self.log_tail(8);
            self.core.stop();
            return Err(Error::msg(mihomo::not_ready(&tail, 40)));
        }
        self.expected_running.store(true, SeqCst);
        self.spawn_streams();
        self.clear_last_error();
        self.note_paused();
        Ok(())
    }

    /// Android: bring the connection up. The tunnel lives only while the core holds its descriptor, so
    /// the service opens the tunnel first and the core starts after it; a core that already runs
    /// without a tunnel (to browse servers) is replaced.
    #[cfg(target_os = "android")]
    pub(super) async fn connect_android_locked(self: &Arc<Self>) -> Result<()> {
        let vpn = self
            .android
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| Error::msg("the VPN service is not available"))?;
        let bin = self.resolve_core()?;
        if self.running() {
            self.stop_core_locked().await?;
        }
        self.log_ring.lock().unwrap().clear();
        self.tun_on.store(true, SeqCst);
        self.swap_reserved_ports();
        let result: Result<()> = async {
            // Xray is not part of the Android app (yet): mihomo runs every server
            let built = self.build_config(false, &BTreeMap::new())?;
            let s = self.settings();
            // the free mode (Zapret/filters only): the tunnel takes only what the core works on;
            // Free WARP needs full smart routing through the WARP tunnel.
            let only = if s.app_mode == crate::settings::AppMode::FreeAntiDpi
                && s.free_engine != crate::settings::FreeEngine::Warp
            {
                config::fake_ip_only_for_core(&built.yaml)?
            } else {
                None
            };
            let fd = vpn
                .establish(crate::android::VpnParams { mtu: config::ANDROID_MTU, address: "198.18.0.1".into(), prefix: 30, dns: "198.18.0.2".into(), split: only.is_some() })
                .await?;
            let yaml = config::configure_android_tun(only.as_deref().unwrap_or(&built.yaml), fd)?;
            let cfg = self.paths.runtime_config();
            crate::util::write_atomic(&cfg, yaml.as_bytes())?;
            self.step(Step::Check);
            self.validate(&bin, &cfg).await?;
            *self.build_info.lock().unwrap() = built.info.clone();
            self.step(Step::Launch);
            let pid = self.core.start_with_fd(&bin, &self.paths.runtime_dir(), &cfg, self.sink(), fd)?;
            info!("mihomo started with the VPN tunnel, pid {pid}");
            self.step(Step::Ready);
            if !self
                .controller()
                .wait_ready_while(Duration::from_secs(40), || self.core.pid().is_some())
                .await
            {
                let tail = self.log_tail(8);
                return Err(Error::msg(mihomo::not_ready(&tail, 40)));
            }
            self.expected_running.store(true, SeqCst);
            self.spawn_streams();
            Ok(())
        }
        .await;
        if result.is_err() {
            self.core.stop();
            self.tun_on.store(false, SeqCst);
            let _ = vpn.stop().await;
        }
        result
    }

    /// Android: close the tunnel (stopping the core is what closes it) and start the plain core again, so
    /// the servers stay visible and testable.
    #[cfg(target_os = "android")]
    pub(super) async fn disconnect_android_locked(self: &Arc<Self>) -> Result<()> {
        self.stop_core_locked().await?;
        let vpn = self.android.lock().unwrap().clone();
        if let Some(vpn) = vpn {
            let _ = vpn.stop().await;
        }
        if self.settings().auto_start_core {
            if let Err(e) = self.start_core_locked().await {
                self.set_error(&e);
            }
        }
        Ok(())
    }

    pub(super) async fn stop_core_locked(&self) -> Result<()> {
        #[cfg(target_os = "macos")]
        if self.handoff_prepared() { return Err(Error::msg("an exit or update is in progress")); }
        self.warp_quota.flush();
        self.stop_warp_throttle_relay();
        self.restore_proxy_for_stop().await?;
        self.expected_running.store(false, SeqCst);
        self.abort_streams();
        // Close active sockets and tear down Wintun gracefully before killing mihomo, so Windows
        // never keeps a zombie TUN adapter or stale auto-route entries after TerminateProcess.
        #[cfg(not(target_os = "macos"))]
        if self.running() {
            let ctl = self.controller();
            ctl.close_all_connections().await;
            if self.tun_on.load(SeqCst) {
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    ctl.request("PATCH", "/configs", Some(json!({ "tun": { "enable": false } }))),
                )
                .await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        self.core.stop();
        *self.traffic_rates.lock().unwrap() = (0, 0);
        #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
        self.close_macos_tun_guard().await?;
        self.stop_xray();
        sync_linux_mark_rule(false);
        self.tun_on.store(false, SeqCst);
        self.settings.write().unwrap().connected = false;
        let _ = self.save_settings();
        self.mark_net_mutation();
        self.emit_live();
        Ok(())
    }

    pub async fn start_core(self: &Arc<Self>) -> Result<()> {
        let _g = self.op_lock("start_core").await;
        let r = self.start_core_locked().await;
        if let Err(e) = &r {
            self.set_err(e);
        }
        self.emit_state();
        r
    }

    pub async fn stop_core(self: &Arc<Self>) -> Result<()> {
        let _g = self.op_lock("stop_core").await;
        self.stop_core_locked().await?;
        self.resume_zapret_locked().await;
        self.emit_state();
        Ok(())
    }

    pub(super) async fn restart_locked(self: &Arc<Self>) -> Result<()> {
        let was_connected = self.settings().connected;
        self.stop_core_locked().await?;
        #[cfg(all(target_os = "macos", feature = "macos-tun-integration"))]
        if was_connected && self.settings().method == Method::Tun {
            self.start_macos_tun_locked().await?;
            self.settings.write().unwrap().connected = true;
            self.save_settings()?;
            return Ok(());
        }
        self.start_core_locked().await?;
        if was_connected {
            self.apply_method_locked().await?;
            self.settings.write().unwrap().connected = true;
            self.save_settings()?;
        }
        Ok(())
    }

    pub async fn restart_core(self: &Arc<Self>) -> Result<()> {
        let _g = self.op_lock("restart_core").await;
        let r = self.restart_locked().await;
        if let Err(e) = &r {
            self.set_err(e);
        }
        self.emit_state();
        r
    }

    /// Hot-apply the current profile/settings/chains without dropping the core.
    pub(super) async fn reload_locked(self: &Arc<Self>) -> Result<()> {
        if !self.running() {
            return Ok(());
        }
        let began = Instant::now();
        let r = self.reload_inner().await;
        match &r {
            Ok(()) => {
                // in the log, so a network hiccup can be set against what the app did at that moment
                info!("core config reloaded in {} ms", began.elapsed().as_millis());
                self.metrics.count(metrics::name::RELOAD_OK);
                self.metrics.millis(metrics::name::RELOAD_MS, began.elapsed());
            }
            Err(e) => self.metrics.failed(metrics::name::RELOAD_FAILED, metrics::classify(Stage::Start, e)),
        }
        r
    }

    pub(super) async fn reload_inner(self: &Arc<Self>) -> Result<()> {
        if !self.running() {
            return Ok(());
        }
        // A reload would discard the inherited TUN descriptor. Restart the
        // supervised core and reauthorize its replacement instead.
        #[cfg(all(target_os = "macos", feature = "macos-tun-integration"))]
        if self.tun_on.load(SeqCst) { return self.restart_locked().await; }
        // Android too: the core holds the tunnel as a descriptor it was handed at start, and a reloaded config
        // would open that number again after it is gone, leaving the tunnel unread. Connect afresh instead,
        // preserving `settings.connected = true` (since `connect_android_locked` stops the old core first).
        #[cfg(target_os = "android")]
        if self.tun_on.load(SeqCst) {
            let was_connected = self.settings().connected;
            self.connect_android_locked().await?;
            if was_connected {
                self.settings.write().unwrap().connected = true;
                self.save_settings()?;
            }
            return Ok(());
        }
        let bin = self.resolve_core()?;
        let next = self.paths.runtime_dir().join("config.next.yaml");
        // mihomo is asked first: a config it refuses must leave the Xray helper alone, or the
        // helper would no longer match the config the core keeps running
        let probe = self.build_config(true, &BTreeMap::new())?;
        crate::util::write_atomic(&next, probe.yaml.as_bytes())?;
        let val = self.validate(&bin, &next).await;
        if val.is_err() {
            let _ = std::fs::remove_file(&next);
            return val;
        }
        // then Xray: the new mihomo config points at its listener
        let built = self.build_and_sync_xray().await?;
        if built.yaml != probe.yaml {
            // the core turned a server down, so some servers are back to their own form
            crate::util::write_atomic(&next, built.yaml.as_bytes())?;
            let val2 = self.validate(&bin, &next).await;
            if val2.is_err() {
                let _ = std::fs::remove_file(&next);
                return val2;
            }
        }
        let _ = std::fs::remove_file(&next);
        let cfg = self.paths.runtime_config();
        let prev_yaml = std::fs::read(&cfg).ok();
        crate::util::write_atomic(&cfg, built.yaml.as_bytes())?;
        let ctl = self.controller();
        if let Err(e) = ctl
            .request(
                "PUT",
                "/configs?force=true",
                Some(json!({ "path": cfg.to_string_lossy(), "payload": "" })),
            )
            .await
        {
            // Roll back on-disk config.yaml if mihomo rejected the hot reload so disk stays
            // consistent with the running core.
            if let Some(old_bytes) = prev_yaml {
                let _ = crate::util::write_atomic(&cfg, &old_bytes);
            }
            return Err(e);
        }
        // the reloaded config starts on the full-speed WARP outbound; the quota poll throttles it again if due
        self.warp_route_throttled.store(false, SeqCst);
        // Close active sockets so existing sockets move cleanly to the reloaded profile/rules.
        ctl.close_all_connections().await;
        *self.build_info.lock().unwrap() = built.info;
        self.clear_last_error();
        self.note_paused();
        self.mark_net_mutation();
        Ok(())
    }

    // ---------------------------------------------------------------- capture (system proxy / TUN)

    pub(super) async fn set_tun_locked(&self, on: bool) -> Result<()> {
        #[cfg(target_os = "macos")]
        if on {
            let device = self.settings().tun.device;
            crate::tun_macos::validate_device(&device)?;
            if crate::tun_macos::interface_exists(&device) {
                return Err(Error::msg(format!("TUN interface '{device}' already exists")));
            }
        }
        #[cfg(target_os = "linux")]
        if on && !std::path::Path::new("/dev/net/tun").exists() {
            return Err(Error::msg(
                "TUN device /dev/net/tun is missing; load the kernel module (modprobe tun, or install kmod-tun on OpenWrt)",
            ));
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        if on {
            return Err(Error::msg("TUN is not yet supported on this platform"));
        }
        let ctl = self.controller();
        let began = Instant::now();
        ctl.request("PATCH", "/configs", Some(json!({ "tun": { "enable": on } })))
            .await?;
        if on {
            let device = self.settings().tun.device;
            if !wait_adapter(&device, Duration::from_secs(8)).await {
                let _ = ctl
                    .request("PATCH", "/configs", Some(json!({ "tun": { "enable": false } })))
                    .await;
                let why = mihomo::line_with(&self.log_tail(LOG_RING), mihomo::TUN_ERROR).unwrap_or_default();
                self.metrics.count(metrics::name::TUN_FAILED);
                return Err(Error::msg(format!("TUN adapter '{device}' did not start. {why}").trim_end()));
            }
            sync_linux_mark_rule(true);
            self.metrics.millis(metrics::name::TUN_MS, began.elapsed());
        } else {
            sync_linux_mark_rule(false);
        }
        self.tun_on.store(on, SeqCst);
        Ok(())
    }

    pub(super) async fn apply_method_locked(&self) -> Result<()> {
        let s = self.settings();
        match s.method {
            Method::Tun => {
                #[cfg(target_os = "macos")]
                return Err(Error::msg("macOS TUN requires a fresh supervised core"));
                #[cfg(not(target_os = "macos"))]
                {
                if !elevate::is_elevated() {
                    return Err(Error::NeedAdmin);
                }
                let _ = sysproxy::disable(&self.paths.sysproxy_backup(), &s.proxy_addr());
                self.set_tun_locked(true).await?;
                }
            }
            Method::SystemProxy => {
                if self.tun_on.load(SeqCst) {
                    self.set_tun_locked(false).await?;
                }
                #[cfg(target_os = "macos")]
                {
                    let guard = self.proxy_guard.lock().map_err(|_| Error::msg("proxy guard state unavailable"))?
                        .clone().ok_or_else(|| Error::msg("proxy guard is not available"))?;
                    let identity = self.core.live_identity().ok_or_else(|| Error::msg("core is not running"))?;
                    // A ready controller does not imply that mihomo managed to
                    // bind its mixed port. Do not change system settings until
                    // a local SOCKS handshake succeeds and the same core is
                    // still alive. This is a readiness check, not proof that a
                    // competing local process cannot own the port.
                    verify_macos_proxy_listener(s.mixed_port).await?;
                    if !self.core.identity_is_running(&identity) {
                        return Err(Error::msg("core stopped while checking its proxy listener"));
                    }
                    let location = crate::sysproxy_macos_read::current_location_id().map_err(Error::msg)?;
                    *self.proxy_guard_core.lock().map_err(|_| Error::msg("proxy core identity unavailable"))? = Some(identity);
                    let port = s.mixed_port;
                    let bypass = s.sysproxy_bypass.clone();
                    let joined = tokio::task::spawn_blocking(move || {
                        let result = guard.enable(port, &bypass);
                        (result, guard.state())
                    }).await;
                    let (result, state) = match joined {
                        Ok(result) => result,
                        Err(e) => {
                            self.recovery_required.store(true, SeqCst);
                            return Err(Error::msg(format!("proxy guard failed: {e}")));
                        }
                    };
                    if result.is_err() && !matches!(state, Ok(crate::macos_proxy_client::State::Idle)) {
                        self.recovery_required.store(true, SeqCst);
                    } else if result.is_err() {
                        if let Ok(mut owner) = self.proxy_guard_core.lock() { *owner = None; }
                    }
                    if let Err(e) = result {
                        // macOS puts a proxy into effect only while some network is up: without one nothing is broken
                        if e.contains("did not become active") && !crate::zapret::online().await {
                            return Err(Error::msg(super::NO_NETWORK));
                        }
                        return Err(Error::msg(e));
                    }
                    if !crate::sysproxy_macos_read::current_location_id().is_ok_and(|current| current == location) {
                        self.restore_proxy_for_stop().await?;
                        return Err(Error::msg("network location changed while enabling system proxy"));
                    }
                    *self.proxy_location.lock().map_err(|_| Error::msg("proxy location state unavailable"))? = Some(location);
                }
                #[cfg(not(target_os = "macos"))]
                sysproxy::enable(&s.proxy_addr(), &s.sysproxy_bypass, &self.paths.sysproxy_backup())?;
            }
        }
        Ok(())
    }

    pub async fn connect(self: &Arc<Self>) -> Result<()> {
        // Authorization can show a system dialog and attaching the guard acquires `op`.
        // Do this before taking `op_lock`, then verify state again under `op_lock`.
        #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
        {
            self.ensure_macos_preview_can_connect()?;
            if matches!(self.settings().method, Method::SystemProxy | Method::Tun) {
                self.prepare_macos_proxy_guard().await?;
            }
        }
        let r = {
            let _g = self.op_lock("connect").await;
            self.connect_locked().await
        };
        // The guard did not answer in time (a Mac that has just started is slow) and its channel closed: what the
        // "recover" button does, a new guard that restores the proxy first, and then one more try.
        #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
        if r.is_err() && self.recovery_required.load(SeqCst) && !self.legacy_recovery_required.load(SeqCst) {
            warn!("the proxy guard was lost while connecting; recovering and trying once more");
            if self.retry_proxy_recovery().await.is_ok() {
                let _g = self.op_lock("connect").await;
                return self.connect_locked().await;
            }
        }
        r
    }

    pub(super) async fn connect_locked(self: &Arc<Self>) -> Result<()> {
        let began = Instant::now();
        // how far it gets: the failure's code says where it stopped
        self.step(Step::Prepare);
        {
            if self.active_warp_running() {
                if !self.remote.doc().settings.feature_enabled("warp") {
                    return Err(Error::msg("WARP is temporarily unavailable"));
                }
                let _ = self.sync_warp_quota().await;
                let q = self.warp_quota();
                if q.exhausted && q.throttle_kbps == 0 {
                    return Err(Error::WarpQuotaExceeded(format!(
                        "Daily WARP limit ({} MB) reached",
                        q.limit_mb
                    )));
                }
            }
        }
        // Combined SmartHybridVPN mode: bring Zapret2 up (with active VPN servers excluded from
        // WinDivert) BEFORE mihomo builds its config, so YouTube/Discord offload works on the very
        // first packet. Never fail VPN connect if Zapret2 cannot start (e.g. non-elevated Windows).
        let dpi_started_before_connect = {
            let pre_s = self.settings();
            if combined_mode_wanted(&pre_s)
                && self.dpi_installed()
                && (self.use_userspace_dpi() || elevate::is_elevated())
            {
                self.sync_vpn_excludes_for_active_profile().await;
                if !self.dpi_running() {
                    match self.set_zapret_locked(true).await {
                        Ok(()) => true,
                        Err(e) => {
                            warn!("combined smart mode: zapret2 did not start ({e}); continuing with VPN only");
                            false
                        }
                    }
                } else {
                    false
                }
            } else {
                false
            }
        };
        #[allow(unreachable_code)]
        let r = async {
            #[cfg(target_os = "macos")]
            self.ensure_macos_preview_can_connect()?;
            #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
            if self.settings().method == Method::Tun {
                self.start_macos_tun_locked().await?;
                self.settings.write().unwrap().connected = true;
                if let Err(error) = self.save_settings() {
                    self.stop_core_locked().await?;
                    return Err(error);
                }
                return Ok(());
            }
            #[cfg(target_os = "android")]
            {
                self.connect_android_locked().await?;
                self.step(Step::Capture);
                self.settings.write().unwrap().connected = true;
                self.save_settings()?;
                self.clear_last_error();
                return Ok(());
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            if self.settings().method == Method::Tun {
                return Err(Error::msg("TUN is not yet supported on this platform"));
            }
            if self.settings().method == Method::Tun && !elevate::is_elevated() {
                return Err(Error::NeedAdmin);
            }
            let was_running = self.running();
            self.start_core_locked().await?;
            // If mihomo was already pre-started before Zapret2 came up, reload once so combined
            // Smart rules reflect the now-active Zapret2 target.
            if was_running && dpi_started_before_connect {
                let _ = self.reload_locked().await;
            }
            self.step(Step::Capture);
            self.apply_method_locked().await?;
            self.settings.write().unwrap().connected = true;
            self.save_settings()?;
            self.clear_last_error();
            Ok(())
        }
        .await;
        self.metrics.count(metrics::name::CONNECT_ATTEMPTS);
        match &r {
            Ok(()) => {
                let post_s = self.settings();
                if zapret_paused_by_vpn(&post_s) {
                    self.pause_zapret();
                }
                if post_s.adblock {
                    self.spawn_ads_more();
                }
                if self.active_warp_running() && self.warp_quota().throttled {
                    self.apply_warp_throttle_route(true).await;
                }
                self.metrics.count(metrics::name::CONNECT_OK);
                self.metrics.millis(metrics::name::CONNECT_MS, began.elapsed());
            }
            Err(e) => {
                let step = Step::from_u8(self.connect_step.load(SeqCst));
                let kind = metrics::classify(if step == Step::Capture { Stage::Capture } else { Stage::Start }, e);
                let code = metrics::code(kind, step, e);
                // the whole text stays in the local log; the statistics get the code only
                warn!("connect failed ({code}): {e}");
                self.push_log("error", format!("connect failed ({code}): {e}"));
                self.metrics.connect_failed(kind, code);
                let msg = e.to_string();
                let send_incident = matches!(kind, metrics::Fail::App | metrics::Fail::Core)
                    || crate::incidents::extract_os_errno(&msg).is_some();
                if send_incident {
                    self.report_incident("connect", code, "error", &msg);
                }
            }
        }
        if let Err(e) = &r {
            if !matches!(e, Error::NeedAdmin) {
                self.set_err(e);
            }
        }
        self.mark_net_mutation();
        self.emit_state();
        r
    }

    pub async fn disconnect(self: &Arc<Self>) -> Result<()> {
        let _g = self.op_lock("disconnect").await;
        self.disconnect_locked().await
    }

    #[cfg_attr(target_os = "android", allow(unreachable_code))]
    pub(super) async fn disconnect_locked(self: &Arc<Self>) -> Result<()> {
        #[cfg(target_os = "android")]
        {
            self.disconnect_android_locked().await?;
            self.emit_state();
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        if self.handoff_prepared() { return Err(Error::msg("an exit or update is in progress")); }
        #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
        if self.tun_on.load(SeqCst) {
            self.stop_core_locked().await?;
            self.emit_state();
            return Ok(());
        }
        if self.running() {
            self.controller().close_all_connections().await;
            if self.tun_on.load(SeqCst) {
                let _ = self.set_tun_locked(false).await;
            }
        }
        self.restore_proxy_for_stop().await?;
        self.warp_quota.flush();
        if self.active_warp_running() {
            let m = self.clone();
            tokio::spawn(async move {
                let _ = m.sync_warp_quota().await;
            });
        }
        self.settings.write().unwrap().connected = false;
        self.save_settings()?;
        self.resume_zapret_locked().await;
        self.mark_net_mutation();
        self.emit_state();
        Ok(())
    }

    // ---------------------------------------------------------------- settings

    pub async fn update_settings(self: &Arc<Self>, patch: Value) -> Result<()> {
        let _g = self.op_lock("update_settings").await;
        #[cfg(target_os = "macos")]
        if self.handoff_prepared() || self.recovery_required.load(SeqCst) {
            return Err(Error::msg("proxy recovery or app exit is in progress"));
        }
        let (old, new) = {
            let mut g = self.settings.write().unwrap();
            let old = g.clone();
            let mut next = old.clone();
            next.apply_patch(patch)?;
            // The first-run marker is internal: patches may not turn it on or reset completed onboarding.
            next.consent_fresh = old.consent_fresh && !next.onboarded;
            #[cfg(target_os = "macos")]
            if next.connected != old.connected { return Err(Error::msg("use connect or disconnect to change connection state")); }
            // Switching capture methods requires the current helper session
            // and its interface to be closed first.
            #[cfg(target_os = "macos")]
            if old.connected && old.method != next.method {
                return Err(Error::msg("disconnect before switching capture methods on macOS"));
            }
            next.dpi.normalize()?;
            // Cloudflare domains for the Telegram bridge: plain host names only, each once
            let mut cf: Vec<String> = next.tg.cf_domains.iter().filter_map(|d| crate::zapret::clean_domain(d)).collect();
            cf.dedup();
            cf.truncate(10);
            next.tg.cf_domains = cf;
            if next.mixed_port == 0 || next.controller_port == 0 || next.mixed_port == next.controller_port {
                return Err(Error::msg("ports must be non-zero and different"));
            }
            if next.secret.is_empty() {
                next.secret = old.secret.clone();
            }
            // the install id is made here, never taken from outside: with the first consent it appears, with the
            // last it goes (a later consent starts a new one)
            next.install_id = old.install_id.clone();
            if !next.consent_stats && !next.consent_tests {
                next.install_id.clear();
            } else if next.install_id.is_empty() {
                next.install_id = uuid::Uuid::new_v4().to_string();
            }
            // the day's totals come from the local statistics
            if next.consent_stats && !old.consent_stats {
                next.metrics = true;
            }
            // the network and the subscriptions go only with the statistics they belong to
            if !next.consent_stats {
                next.consent_network = false;
                next.consent_subs = false;
            }
            if !next.backend_url.trim().is_empty() && crate::remote::base_url(&next.backend_url).is_none() {
                return Err(Error::msg("backend_url: https, or http to this device"));
            }
            // the UI never receives the secret, so a blank value means "unchanged"
            *g = next.clone();
            (old, next)
        };
        new.save(&self.paths.settings_file())?;
        self.metrics.set_on(new.metrics);
        if !old.consent_stats && new.consent_stats {
            // A new install can report itself immediately even before it records its first measurement.
            self.metrics.ensure_today();
            self.spawn_initial_stats();
        }
        // a running Telegram bridge picks up new Cloudflare domains at once
        if old.tg.cf_domains != new.tg.cf_domains && self.tg.lock().unwrap().is_some() {
            if let Err(e) = self.start_tg().await {
                warn!("telegram bridge: {e}");
            }
        }

        // Switching a live connection to TUN needs elevation. Keep the choice, drop the current
        // capture (so the screen tells the truth) and let the UI offer the elevated restart.
        #[cfg(not(target_os = "macos"))]
        if new.method == Method::Tun && old.method != Method::Tun && old.connected && !elevate::is_elevated() {
            let _ = sysproxy::disable(&self.paths.sysproxy_backup(), &old.proxy_addr());
            self.settings.write().unwrap().connected = false;
            self.save_settings()?;
            self.emit_state();
            return Err(Error::NeedAdmin);
        }

        if self.running() {
            let needs_restart = old.mixed_port != new.mixed_port
                || old.controller_port != new.controller_port
                || old.core_path != new.core_path
                || old.allow_lan != new.allow_lan;
            let mode_only = old.mode != new.mode
                && config_fingerprint(&Settings { mode: old.mode, ..new.clone() }) == config_fingerprint(&old);
            let r: Result<()> = async {
                // A guard session accepts only one activation at a time. Give
                // the existing settings back before applying a changed bypass
                // list; a failed reactivation must not leave UI reporting a
                // connected proxy which is no longer configured.
                #[cfg(target_os = "macos")]
                let reconfigure_proxy = old.connected && old.method == Method::SystemProxy
                    && new.method == Method::SystemProxy && old.sysproxy_bypass != new.sysproxy_bypass
                    && !needs_restart;
                #[cfg(target_os = "macos")]
                if reconfigure_proxy {
                    self.restore_proxy_for_stop().await?;
                    self.settings.write().unwrap().connected = false;
                    self.save_settings()?;
                }
                if needs_restart {
                    #[cfg(not(target_os = "macos"))]
                    if old.connected && old.mixed_port != new.mixed_port {
                        let _ = sysproxy::disable(&self.paths.sysproxy_backup(), &old.proxy_addr());
                    }
                    self.restart_locked().await?;
                } else if mode_only {
                    let ctl = self.controller();
                    ctl.request("PATCH", "/configs", Some(json!({ "mode": new.mode.as_str() })))
                        .await?;
                    // Drop existing connections so already-open sockets respect the new mode immediately.
                    ctl.close_all_connections().await;
                } else if config_fingerprint(&old) != config_fingerprint(&new) {
                    self.reload_locked().await?;
                }
                if new.adblock && !old.adblock {
                    self.spawn_ads_more();
                }
                if new.connected
                    && (old.method != new.method || old.sysproxy_bypass != new.sysproxy_bypass)
                    && !needs_restart
                    && (cfg!(not(target_os = "macos")) || new.method == Method::SystemProxy)
                {
                    self.apply_method_locked().await?;
                    #[cfg(target_os = "macos")]
                    if reconfigure_proxy {
                        self.settings.write().unwrap().connected = true;
                        self.save_settings()?;
                    }
                }
                Ok(())
            }
            .await;
            if let Err(e) = r {
                // Roll back broken settings when core apply fails (except NeedAdmin, where the user
                // intentionally chose TUN and is about to relaunch elevated).
                if !matches!(e, Error::NeedAdmin) {
                    *self.settings.write().unwrap() = old.clone();
                    let _ = old.save(&self.paths.settings_file());
                }
                self.set_error(&e);
                self.emit_state();
                return Err(e);
            }
        }
        let dpi_policy_changed = old.app_mode != new.app_mode
            || old.mode != new.mode
            || old.smart.combine_zapret != new.smart.combine_zapret
            || old.zapret.engine != new.zapret.engine;
        if dpi_policy_changed {
            let cur = self.settings();
            if zapret_paused_by_vpn(&cur) {
                self.pause_zapret();
            } else if old.zapret.engine != new.zapret.engine && self.dpi_running() {
                self.stop_dpi();
                self.resume_zapret_locked().await;
                self.reroute_dpi_locked().await;
            } else {
                let before = self.dpi_running();
                self.resume_zapret_locked().await;
                if before != self.dpi_running() {
                    self.reroute_dpi_locked().await;
                }
            }
        }
        self.emit_state();
        Ok(())
    }

    // ---------------------------------------------------------------- rules

    /// After an edit: hot-reload when the core runs, otherwise prove the core would accept the config.
    pub(super) async fn apply_config_locked(self: &Arc<Self>) -> Result<()> {
        if self.running() {
            return self.reload_locked().await;
        }
        let Ok(bin) = self.resolve_core() else {
            return Ok(());
        };
        discover::ensure_geodata(&bin, &self.paths);
        let built = self.build_config(true, &BTreeMap::new())?;
        let next = self.paths.runtime_dir().join("config.next.yaml");
        crate::util::write_atomic(&next, built.yaml.as_bytes())?;
        let r = self.validate(&bin, &next).await;
        let _ = std::fs::remove_file(&next);
        *self.build_info.lock().unwrap() = built.info;
        r
    }
}
