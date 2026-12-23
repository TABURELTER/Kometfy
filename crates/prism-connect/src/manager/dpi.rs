//! DPI bypass (byedpi / Zapret), free mode toggle, and Telegram local bridge.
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
    dpi_backend::{self, DpiBackend, DpiBackendKind, TargetPlatform},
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

impl Manager {
    /// Bundled `byedpi` binary on Android (`libbyedpi.so` next to `libmihomo.so`), macOS (`byedpi`
    /// inside `Kometfy.app/Contents/MacOS`), or `PRISM_BYEDPI_BIN` override (for automated tests).
    pub(super) fn byedpi_binary(&self) -> Option<PathBuf> {
        if let Ok(p) = std::env::var("PRISM_BYEDPI_BIN") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        #[cfg(target_os = "android")]
        let bin = self
            .settings()
            .core_path
            .map(PathBuf::from)
            .and_then(|core| core.parent().map(|d| d.join("libbyedpi.so")));
        #[cfg(target_os = "macos")]
        let bin = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|d| d.join("byedpi")));
        #[cfg(not(any(target_os = "android", target_os = "macos")))]
        let bin: Option<PathBuf> = None;
        bin.filter(|p| p.is_file())
    }

    /// Active DPI backend instance resolved for the host platform and user settings.
    pub(super) fn dpi_backend(&self) -> Box<dyn DpiBackend> {
        dpi_backend::select_backend(
            TargetPlatform::current(),
            self.settings().zapret.engine,
            self.byedpi_binary().is_some(),
        )
    }

    /// True when `byedpi` is the active DPI engine for this run.
    pub(super) fn use_byedpi(&self) -> bool {
        self.dpi_backend().kind() == DpiBackendKind::ByeDpi
    }

    /// True when this run uses a local SOCKS5 DPI engine (`zapret2-rs` or `byedpi`) instead of
    /// Windows kernel `winws2.exe` (WinDivert).
    pub(super) fn use_userspace_dpi(&self) -> bool {
        self.dpi_backend().uses_local_socks()
    }

    /// Engines available to switch between on this platform/build.
    pub(super) fn available_dpi_engines(&self) -> Vec<String> {
        dpi_backend::available_engines_for(
            TargetPlatform::current(),
            self.byedpi_binary().is_some(),
        )
        .into_iter()
        .map(String::from)
        .collect()
    }

    /// Loopback SOCKS5 port of the running local DPI proxy (`zapret2-rs` or `byedpi`), if active.
    pub(super) fn dpi_proxy_port(&self) -> Option<u16> {
        if let Some(p) = self.zapret2_proxy.lock().unwrap().as_ref() {
            return Some(p.port);
        }
        if self.zapret.pid().is_some() && self.use_byedpi() {
            return Some(crate::byedpi::PORT);
        }
        None
    }

    /// How active DPI engine should receive offloaded traffic in Combined Smart mode.
    pub(super) fn active_dpi_target(&self) -> Option<config::SmartDpiTarget> {
        if let Some(port) = self.dpi_proxy_port() {
            Some(config::SmartDpiTarget::SocksProxy(port))
        } else if self.zapret.pid().is_some() {
            Some(config::SmartDpiTarget::DirectWinDivert)
        } else {
            None
        }
    }

    /// True while `winws2.exe`, `byedpi`, or built-in `zapret2-rs` is actively running.
    pub(super) fn dpi_running(&self) -> bool {
        self.zapret.pid().is_some() || self.zapret2_proxy.lock().unwrap().is_some()
    }

    /// Is the selected bypass engine ready to run?
    pub(super) fn dpi_installed(&self) -> bool {
        let bin = self.byedpi_binary();
        self.dpi_backend().is_installed(&self.paths.zapret2_dir(), bin.as_deref())
    }

    pub(super) fn dpi_strategies(&self) -> Vec<crate::zapret::Strategy> {
        self.dpi_backend()
            .strategies(&self.paths.zapret2_dir(), self.settings().zapret.game_filter)
    }

    /// Extract active profile VPN/WARP server IPs and write `zapret2/lists/ipset-exclude-vpn.txt`
    /// so `winws2.exe` never intercepts VPN handshakes/tunnels in combined SmartHybridVPN mode.
    pub(super) async fn sync_vpn_excludes_for_active_profile(&self) {
        if !cfg!(windows) {
            return;
        }
        let dir = self.paths.zapret2_dir();
        if !dir.exists() {
            return;
        }
        let active = self.settings.read().unwrap().active_profile.clone();
        let yaml = active.as_deref().and_then(|id| self.profiles.lock().unwrap().read(id).ok());
        let mut hosts = yaml.as_deref().map(config::extract_server_hosts).unwrap_or_default();
        // a chain that enters through WARP dials WARP's endpoints from here too
        let warp_entry = self.chains.lock().unwrap().items().iter().any(|c| c.hops.first().is_some_and(|h| h == crate::chain::WARP_HOP));
        if let Some(id) = warp_entry.then(|| self.warp_profile_id()).flatten() {
            hosts.extend(self.profiles.lock().unwrap().read(&id).map(|y| config::extract_server_hosts(&y)).unwrap_or_default());
        }
        let mut ips: Vec<std::net::IpAddr> = Vec::new();
        let mut to_resolve: Vec<String> = Vec::new();
        for h in hosts {
            if let Ok(ip) = h.parse::<std::net::IpAddr>() {
                ips.push(ip);
            } else if to_resolve.len() < 16 {
                to_resolve.push(h);
            }
        }
        if !to_resolve.is_empty() {
            let futs = to_resolve.into_iter().map(|host| async move {
                tokio::time::timeout(Duration::from_millis(1200), tokio::net::lookup_host((host.as_str(), 443)))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>())
                    .unwrap_or_default()
            });
            for resolved in futures_util::future::join_all(futs).await {
                ips.extend(resolved);
            }
        }
        if let Err(e) = crate::zapret::write_vpn_excludes(&dir, &ips) {
            warn!("zapret2: could not write ipset-exclude-vpn.txt: {e}");
        }
    }

    /// The bypass on or off, plus hot-reloading mihomo rules in both Free mode (`zapret2-rs`) and
    /// Combined Smart mode (all platforms, including Windows, so YouTube/Discord flip immediately).
    pub async fn set_dpi(self: &Arc<Self>, on: bool) -> Result<()> {
        let _g = self.op_lock("set_dpi").await;
        let before = self.dpi_running();
        let r = self.set_zapret_locked(on).await;
        if let Err(ref e) = r {
            if !matches!(e, Error::NeedAdmin) {
                let (code, severity) = dpi_incident(e);
                self.report_incident("zapret", code, severity, &e.to_string());
            }
        }
        if before != self.dpi_running() {
            self.reroute_dpi_locked().await;
        }
        r
    }

    /// The free mode's big button. On: the tools the user chose start, the Telegram bridge first (so it is on and
    /// remembered if the DPI engine then needs administrator rights), then the DPI engine, then the core when its
    /// filters or, off Windows, the engine need it. Off: all of them stop, and the choices stay as they were, so the
    /// next press brings back exactly what was chosen.
    pub async fn set_free(self: &Arc<Self>, on: bool) -> Result<()> {
        #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
        if on {
            let pre = self.settings();
            if pre.adblock || pre.ai_access || pre.games_dns || pre.zapret.enabled || pre.free_engine == crate::settings::FreeEngine::Warp {
                self.ensure_macos_preview_can_connect()?;
                self.prepare_macos_proxy_guard().await?;
            }
        }
        if on && self.settings().free_engine == crate::settings::FreeEngine::Warp {
            // Prepare semi-hidden WARP profile before taking `op_lock` (may scan/register over net).
            self.ensure_free_warp_profile().await?;
        }
        let _g = self.op_lock("set_free").await;
        {
            let mut s = self.settings.write().unwrap();
            s.free_on = on;
            if s.tg.secret.is_empty() {
                s.tg.secret = crate::tgbridge::new_secret();
            }
        }
        self.save_settings()?;
        let s = self.settings();
        if !on {
            self.tg.lock().unwrap().take();
            *self.tg_error.lock().unwrap() = None;
            self.stop_dpi();
            let r = if s.connected { self.disconnect_locked().await } else { Ok(()) };
            self.emit_state();
            return r;
        }
        let rf = self.remote.doc().settings;
        if s.tg.enabled && rf.feature_enabled("tg_bridge") {
            if let Err(e) = self.start_tg_locked().await {
                warn!("telegram bridge: {e}");
            }
        }
        // Mutually exclusive Free engine: WARP stops Zapret and connects the built-in WARP tunnel
        // (blocked foreign sites -> WARP, `.ru` / Russian sites -> DIRECT, soft-throttled on quota).
        if s.free_engine == crate::settings::FreeEngine::Warp {
            self.stop_dpi();
            let r = if self.settings().connected {
                self.reload_locked().await
            } else {
                self.connect_locked().await
            };
            if r.is_ok() && self.warp_quota().throttled {
                self.apply_warp_throttle_route(true).await;
            }
            self.emit_state();
            return r;
        }
        // Free engine == Zapret: if WARP was previously connected, tear down its tunnel first.
        if self.settings().connected && self.warp_profile_id().is_some() {
            let _ = self.disconnect_locked().await;
        }
        let dpi = s.zapret.enabled && rf.feature_enabled("zapret") && self.dpi_installed();
        let engine = if dpi {
            let before = self.dpi_running();
            let res = self.set_zapret_locked(true).await;
            if before != self.dpi_running() {
                self.reroute_dpi_locked().await;
            }
            res
        } else {
            Ok(())
        };
        // administrator rights: the app restarts elevated and its start brings the rest up
        if matches!(engine, Err(Error::NeedAdmin)) {
            self.emit_state();
            return engine;
        }
        // a strategy that failed still leaves the filters (ads, AI, games) to run
        let need_core = (s.adblock && rf.feature_enabled("adblock"))
            || (s.ai_access && rf.feature_enabled("ai_access"))
            || (s.games_dns && rf.feature_enabled("games_dns"))
            || (dpi && engine.is_ok() && self.dpi_proxy_port().is_some());
        let core = if need_core && !self.settings().connected { self.connect_locked().await } else { Ok(()) };
        self.emit_state();
        engine.and(core)
    }

    /// The auto-search, then the core's route to the engine that won.
    pub async fn find_dpi(self: &Arc<Self>) -> Result<String> {
        let _g = self.op_lock("find_dpi").await;
        let before = self.dpi_running();
        let r = self.zapret_find_locked().await;
        if let Err(ref e) = r {
            if !matches!(e, Error::NeedAdmin) {
                let (code, severity) = dpi_incident(e);
                self.report_incident("zapret", code, severity, &e.to_string());
            }
        }
        if before != self.dpi_running() {
            self.reroute_dpi_locked().await;
        }
        r
    }

    /// Hot-reload mihomo whenever the DPI engine starts or stops while connected in either Free mode
    /// (using `zapret2-rs` SOCKS5) or Combined SmartHybridVPN mode (all platforms, including Windows,
    /// so YouTube/Discord switch seamlessly between Zapret2 and VPN).
    pub(super) async fn reroute_dpi(self: &Arc<Self>) {
        let _g = self.op_lock("reroute_dpi").await;
        self.reroute_dpi_locked().await;
    }

    pub(super) async fn reroute_dpi_locked(self: &Arc<Self>) {
        let s = self.settings();
        if !s.connected {
            return;
        }
        let free_proxy = s.app_mode == crate::settings::AppMode::FreeAntiDpi && self.use_userspace_dpi();
        let smart_combined = s.app_mode == crate::settings::AppMode::SmartHybridVpn
            && s.mode == crate::settings::Mode::Rule
            && s.smart.combine_zapret;
        if !free_proxy && !smart_combined {
            return;
        }
        if let Err(e) = self.reload_locked().await {
            warn!("dpi route: {e}");
        }
    }

    // ---------------------------------------------------------------- telegram bridge

    /// Turn the local Telegram proxy on or off and remember the choice.
    pub async fn set_tg_bridge(&self, on: bool) -> Result<()> {
        let _g = self.op_lock("set_tg_bridge").await;
        {
            let mut s = self.settings.write().unwrap();
            if s.tg.secret.is_empty() {
                s.tg.secret = crate::tgbridge::new_secret();
            }
            s.tg.enabled = on;
        }
        if let Err(e) = self.save_settings() {
            warn!("telegram bridge: settings not saved to {}: {e}", self.paths.settings_file().display());
            return Err(e);
        }
        info!("telegram bridge {}: saved to {}", if on { "on" } else { "off" }, self.paths.settings_file().display());
        // chosen while the free mode's main switch is off: it starts with the switch
        let r = if on && !tools_allowed(&self.settings()) {
            Ok(())
        } else if on {
            self.start_tg_locked().await
        } else {
            self.tg.lock().unwrap().take();
            *self.tg_error.lock().unwrap() = None;
            Ok(())
        };
        self.emit_state();
        r
    }

    /// Ask Telegram for an answer through the running bridge, as Telegram Desktop would. Milliseconds.
    pub async fn tg_check(&self) -> Result<u64> {
        let t = self.settings().tg;
        if self.tg.lock().unwrap().is_none() {
            return Err(Error::msg("the Telegram accelerator is off"));
        }
        let took = crate::tgbridge::self_test(t.port, &t.secret).await?;
        Ok(took.as_millis() as u64)
    }

    pub(super) async fn start_tg(&self) -> Result<()> {
        let _g = self.op_lock("start_tg").await;
        self.start_tg_locked().await
    }

    pub(super) async fn start_tg_locked(&self) -> Result<()> {
        // a bridge chosen before it ever ran (a fresh install's default) has no secret yet: make it now
        let fresh = {
            let mut s = self.settings.write().unwrap();
            let fresh = s.tg.secret.is_empty();
            if fresh {
                s.tg.secret = crate::tgbridge::new_secret();
            }
            fresh
        };
        if fresh {
            self.save_settings()?;
        }
        let t = self.settings().tg;
        // the user's own domains first, then the project's from the backend (the built-in one comes last)
        let mut domains = t.cf_domains.clone();
        for d in self.remote.doc().settings.tg_domains {
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
        if self.tg.lock().unwrap().as_ref().is_some_and(|b| b.port == t.port && b.secret == t.secret && b.cf_domains == domains) {
            return Ok(());
        }
        self.tg.lock().unwrap().take();
        // If Windows Hyper-V / WSL reserved `t.port` (PermissionDenied), transparently pick a free
        // loopback port so Telegram acceleration keeps working; AddrInUse stays visible to the user.
        let mut port = t.port;
        if let Err(e) = std::net::TcpListener::bind(("127.0.0.1", port)) {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                let swapped = free_port();
                warn!("telegram bridge: port {port} is reserved by the system; moving to {swapped}");
                port = swapped;
                self.settings.write().unwrap().tg.port = port;
                let _ = self.save_settings();
            }
        }
        match crate::tgbridge::Bridge::start(port, &t.secret, &domains).await {
            Ok(b) => {
                *self.tg.lock().unwrap() = Some(b);
                *self.tg_error.lock().unwrap() = None;
                Ok(())
            }
            Err(e) => {
                *self.tg_error.lock().unwrap() = Some(e.to_string());
                Err(e)
            }
        }
    }

    // ---------------------------------------------------------------- zapret2

    /// Download the newest official `bol-van/zapret2` release and unpack it (Windows), or confirm
    /// the built-in `zapret2-rs` engine is ready (Android, Android TV, macOS, Linux).
    pub async fn zapret_install(&self) -> Result<()> {
        if !cfg!(windows) {
            self.emit_state();
            return Ok(());
        }
        let _g = self.op_lock("zapret_install").await;
        // straight to GitHub first; while connected it may only be reachable through our own proxy
        let via = self.running().then(|| format!("http://127.0.0.1:{}", self.settings().mixed_port));
        let rel = match crate::zapret::latest(None).await {
            Ok(r) => r,
            Err(direct) => match &via {
                Some(p) => crate::zapret::latest(Some(p)).await.map_err(|_| direct)?,
                None => return Err(direct),
            },
        };
        let dl = match crate::zapret::download(&rel, None).await {
            Ok(d) => d,
            Err(direct) => match &via {
                Some(p) => crate::zapret::download(&rel, Some(p)).await.map_err(|_| direct)?,
                None => return Err(direct),
            },
        };
        let was = self.dpi_running();
        self.stop_dpi();
        let (dir, tag) = (self.paths.zapret2_dir(), rel.tag.clone());
        tokio::task::spawn_blocking(move || crate::zapret::unpack(&dl.zip, &dl.bin_sha256, &dir, &tag))
            .await
            .map_err(|e| Error::msg(e.to_string()))??;
        // Best-effort cleanup of legacy Zapret v1 directory after Zapret2 is cleanly installed.
        let legacy = self.paths.zapret_dir();
        if legacy.is_dir() {
            let _ = std::fs::remove_dir_all(&legacy);
        }
        info!("zapret2 {} installed", rel.tag);
        if was {
            let _ = self.set_zapret_locked(true).await;
        }
        self.emit_state();
        Ok(())
    }

    pub(super) fn zapret_strategy(&self, name: &str) -> Result<crate::zapret::Strategy> {
        let all = self.dpi_strategies();
        all.iter()
            .find(|x| x.name == name)
            .or(all.first())
            .cloned()
            .ok_or_else(|| Error::msg("Zapret2 is not installed"))
    }

    /// Start `winws2.exe` (Windows WinDivert), bundled `byedpi` (Android/macOS alternative), or
    /// built-in `zapret2-rs` (userspace), replacing any running instance cleanly.
    pub(super) async fn start_zapret_with(&self, strat: &crate::zapret::Strategy) -> Result<()> {
        let res = self.start_zapret_inner(strat).await;
        match &res {
            Ok(()) => self.metrics.count(metrics::name::DPI_OK),
            Err(e) if !matches!(e, Error::NeedAdmin) => self.metrics.count(metrics::name::DPI_FAIL),
            Err(_) => {}
        }
        res
    }

    async fn start_zapret_inner(&self, strat: &crate::zapret::Strategy) -> Result<()> {
        match self.dpi_backend().kind() {
            DpiBackendKind::ByeDpi => return self.start_byedpi(strat).await,
            DpiBackendKind::Zapret2Rs => return self.start_engine(strat).await,
            DpiBackendKind::WinWs2 => {}
        }
        if !elevate::is_elevated() {
            return Err(Error::NeedAdmin);
        }
        let dir = self.paths.zapret2_dir();
        crate::zapret::write_user_lists(&dir, &self.settings().zapret.domains)?;
        self.sync_vpn_excludes_for_active_profile().await;
        self.stop_dpi();
        let expected_sys = dir.join("bin").join("WinDivert64.sys");
        if let Ok(Err(stuck)) = tokio::task::spawn_blocking(move || crate::windivert::ensure_healthy(&expected_sys)).await {
            return Err(Error::msg(stuck));
        }
        let mut cmd = std::process::Command::new(dir.join("bin").join("winws2.exe"));
        // Run with `cwd = zapret2/` so all `@lua/...`, `@fake/...`, `lists/...` paths are pure ASCII
        // relative paths (immune to spaces/Cyrillic in `%LOCALAPPDATA%`), while Windows loads
        // `WinDivert.dll` and `cygwin1.dll` from `bin/` (the executable's own folder).
        cmd.args(&strat.args).current_dir(&dir);
        let inner = self.sink();
        let out = self.zapret_out.clone();
        out.lock().unwrap().clear();
        self.zapret.spawn(
            cmd,
            Arc::new(move |line: String| {
                if line.contains("WARNING") || line.contains("ERROR") || line.contains("unreachable") {
                    warn!("zapret2: {line}");
                }
                {
                    let mut o = out.lock().unwrap();
                    o.push_back(line.clone());
                    while o.len() > 20 {
                        o.pop_front();
                    }
                }
                inner(format!("zapret2: {line}"))
            }),
        )?;
        // winws2 quits at once when the driver cannot be opened or Lua fails: give it a moment, then check
        tokio::time::sleep(Duration::from_millis(700)).await;
        if self.zapret.pid().is_none() {
            let said: Vec<String> = self.zapret_out.lock().unwrap().iter().rev().take(4).rev().cloned().collect();
            let why = if said.is_empty() {
                "winws2 closed at once without output; try Update or check antivirus quarantine for WinDivert64.sys".to_string()
            } else {
                said.join(" / ")
            };
            warn!("zapret2: winws2 stopped right after the start: {why}");
            return Err(Error::ZapretStartFailed(format!("Zapret2 stopped right after the start: {why}")));
        }
        info!("zapret2 runs strategy {}", strat.name);
        self.dpi_alive.store(true, SeqCst);
        Ok(())
    }

    /// Start the built-in in-process `zapret2-rs` SOCKS5 TCP+UDP DPI desync engine
    /// (Android, Android TV, macOS, Linux — zero root, zero external binary, immune to background process killers).
    pub(super) async fn start_engine(&self, strat: &crate::zapret::Strategy) -> Result<()> {
        self.stop_dpi_async().await;
        let game = self.settings().zapret.game_filter;
        let proxy = crate::zapret2_proxy::Zapret2Proxy::start(
            crate::zapret2_proxy::PORT,
            &strat.name,
            game,
        )
        .await?;
        *self.zapret2_proxy.lock().unwrap() = Some(proxy);
        info!("zapret2-rs runs strategy {}", strat.name);
        self.dpi_alive.store(true, SeqCst);
        Ok(())
    }

    /// Start the bundled `byedpi` SOCKS5 engine (`libbyedpi.so` on Android, `byedpi` on macOS)
    /// as an alternative to `zapret2-rs`, replacing any previously running DPI engine cleanly.
    pub(super) async fn start_byedpi(&self, strat: &crate::zapret::Strategy) -> Result<()> {
        let bin = self
            .byedpi_binary()
            .ok_or_else(|| Error::msg("ByeDPI is not bundled in this build"))?;
        self.stop_dpi_async().await;
        let mut cmd = std::process::Command::new(&bin);
        cmd.args(crate::byedpi::command_args(strat));
        let inner = self.sink();
        self.zapret
            .spawn(cmd, Arc::new(move |line: String| inner(format!("byedpi: {line}"))))?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        if self.zapret.pid().is_none() {
            return Err(Error::ZapretStartFailed("ByeDPI stopped right after the start".to_string()));
        }
        info!("byedpi runs strategy {}", strat.name);
        self.dpi_alive.store(true, SeqCst);
        Ok(())
    }

    /// Turn the free bypass on (with the chosen strategy) or off, and remember the choice.
    pub async fn set_zapret(&self, on: bool) -> Result<()> {
        let _g = self.op_lock("set_zapret").await;
        self.set_zapret_locked(on).await
    }

    pub(super) async fn set_zapret_locked(&self, on: bool) -> Result<()> {
        if self.zapret_find.lock().unwrap().is_some() {
            return Err(Error::msg("a strategy is being chosen right now"));
        }
        let cur = self.settings();
        let r = if on && (zapret_paused_by_vpn(&cur) || !tools_allowed(&cur)) {
            // Zapret2 waits while Full VPN (or Smart mode with `combine_zapret = false`) is active,
            // and in Free mode it waits for the main switch.
            Ok(())
        } else if on && !self.strategy_chosen() {
            // never chosen, or a legacy v1 name ("general (ALT2)"): auto-find a working zapret2 strategy
            // (when VPN TUN is active, fall back to the top curated preset instead of failing on TUN probe).
            if vpn_on(&cur) && self.tun_on.load(SeqCst) && !cfg!(target_os = "android") {
                match self.zapret_strategy("") {
                    Ok(strat) => self.start_zapret_with(&strat).await,
                    Err(e) => Err(e),
                }
            } else {
                self.zapret_find_locked().await.map(|_| ())
            }
        } else if on {
            let name = self.settings().zapret.strategy;
            match self.zapret_strategy(&name) {
                Ok(strat) => self.start_zapret_with(&strat).await,
                Err(e) => Err(e),
            }
        } else {
            self.stop_dpi();
            Ok(())
        };
        self.set_zapret_err(r.as_ref().err().filter(|e| !matches!(e, Error::NeedAdmin)));
        if r.is_ok() || (on && matches!(r, Err(Error::NeedAdmin))) {
            self.settings.write().unwrap().zapret.enabled = on;
            self.save_settings()?;
        }
        self.emit_state();
        r
    }

    /// Is the stored strategy one this platform & backend has?
    pub(super) fn strategy_chosen(&self) -> bool {
        let name = self.settings().zapret.strategy;
        !name.is_empty() && self.dpi_strategies().iter().any(|x| x.name == name)
    }

    /// Stop the DPI engine on purpose: the monitor does not bring it back.
    pub(super) fn stop_dpi(&self) {
        self.dpi_alive.store(false, SeqCst);
        self.zapret2_proxy.lock().unwrap().take();
        self.zapret.stop();
    }

    /// Stop the DPI engine and await full TCP listener teardown on `zapret2-rs` so an immediate
    /// restart on the same loopback port never races into `EADDRINUSE`.
    pub(super) async fn stop_dpi_async(&self) {
        self.dpi_alive.store(false, SeqCst);
        let old = self.zapret2_proxy.lock().unwrap().take();
        if let Some(proxy) = old {
            proxy.stop().await;
        }
        self.zapret.stop();
    }

    /// The DPI engine exited on its own while it should run: start it again with the same strategy.
    /// An engine that dies right after its start is left down with its error, so a broken one is not restarted in a loop.
    pub(super) async fn revive_dpi(&self) {
        let Ok(_g) = self.op.try_lock() else {
            return;
        };
        if !self.dpi_alive.load(SeqCst) || self.dpi_running() {
            return;
        }
        warn!("the DPI engine exited on its own; starting it again");
        self.dpi_alive.store(false, SeqCst);
        let name = self.settings().zapret.strategy;
        let r = match self.zapret_strategy(&name) {
            Ok(strat) => self.start_zapret_with(&strat).await,
            Err(e) => Err(e),
        };
        if let Err(e) = &r {
            warn!("the DPI engine did not come back: {e}");
            self.set_zapret_err(Some(e));
        }
        self.emit_state();
    }

    pub(super) fn pause_zapret(&self) {
        if zapret_paused_by_vpn(&self.settings()) && self.dpi_running() {
            self.stop_dpi();
            info!("zapret2 waits while Full VPN is on");
        }
    }

    /// Start Zapret2 when wanted (Free mode with switch on, or Combined SmartHybridVPN mode).
    pub(super) async fn resume_zapret(&self) {
        let _g = self.op_lock("resume_zapret").await;
        self.resume_zapret_locked().await;
    }

    pub(super) async fn resume_zapret_locked(&self) {
        let s = self.settings();
        if s.zapret.enabled
            && !zapret_paused_by_vpn(&s)
            && tools_allowed(&s)
            && !self.dpi_running()
            && (self.use_userspace_dpi() || elevate::is_elevated())
            && self.dpi_installed()
        {
            if let Err(e) = self.set_zapret_locked(true).await {
                warn!("zapret2: {e}");
            }
        }
    }

    /// Try the strategies one by one and keep the first that opens Discord and YouTube's video servers.
    /// Allowed in SystemProxy mode (probes bypass the proxy); blocked only when desktop TUN captures all traffic.
    pub async fn zapret_find(&self) -> Result<String> {
        let _g = self.op_lock("zapret_find").await;
        self.zapret_find_locked().await
    }

    pub(super) async fn zapret_find_locked(&self) -> Result<String> {
        if vpn_on(&self.settings()) && self.tun_on.load(SeqCst) && !cfg!(target_os = "android") {
            return Err(Error::msg("turn the VPN TUN off first: through TUN every strategy looks like it works"));
        }
        let userspace = self.use_userspace_dpi();
        if !userspace && !elevate::is_elevated() {
            return Err(Error::NeedAdmin);
        }
        // a WinDivert driver stuck waiting for removal: every strategy would "start" and filter nothing, and the
        // search would end in a wrong verdict (no internet, or the provider) instead of the real cause
        if !userspace && self.dpi_backend().kind() == DpiBackendKind::WinWs2 {
            let sys = self.paths.zapret2_dir().join("bin").join("WinDivert64.sys");
            if let Ok(Err(stuck)) = tokio::task::spawn_blocking(move || crate::windivert::ensure_healthy(&sys)).await {
                let err = Error::msg(stuck);
                self.set_zapret_err(Some(&err));
                self.emit_state();
                return Err(err);
            }
        }
        {
            let mut f = self.zapret_find.lock().unwrap();
            if f.is_some() {
                return Err(Error::msg("a strategy is being chosen right now"));
            }
            *f = Some(ZapretProgress { done: 0, total: 0, name: String::new() });
        }
        let mut all = self.dpi_strategies();
        // the strategy in use goes first: when it still works, the search is over in seconds
        let saved = self.settings().zapret.strategy;
        if let Some(i) = all.iter().position(|x| x.name == saved) {
            let first = all.remove(i);
            all.insert(0, first);
        }
        // the user's own sites are checked too: what they want to open should open
        let sites = self.settings().zapret.domains;
        // Pre-warm the in-memory DNS cache in parallel before probing so cold DNS lookups never
        // consume the per-strategy TLS handshake timeout budget on Android/macOS/Linux.
        if userspace {
            let mut warm_hosts: Vec<String> = vec![
                "www.youtube.com".into(),
                "youtubei.googleapis.com".into(),
                "i.ytimg.com".into(),
                "redirector.googlevideo.com".into(),
                "discord.com".into(),
                "gateway.discord.gg".into(),
                "cdn.discordapp.com".into(),
            ];
            warm_hosts.extend(sites.iter().take(12).cloned());
            crate::zapret2_proxy::warm_dns(&warm_hosts).await;
        }
        // round two re-checks the best few: the provider's filter wavers, and one lucky round should not win
        const FINALISTS: usize = 3;
        // winws2 takes every connection of the system, so WinDivert tries one strategy at a time;
        // on Android we probe 2 at a time (with pre-warmed DNS + Happy Eyeballs) for a fast scan
        // without saturating mobile/Wi-Fi radios.
        let at_once = if !userspace {
            1
        } else if cfg!(target_os = "android") {
            2
        } else {
            SIDE_BY_SIDE
        };
        let total = all.len() + FINALISTS;
        let mut found = None;
        let mut scored: Vec<(crate::zapret::Probe, crate::zapret::Strategy)> = Vec::new();
        let mut video = None;
        let mut done = 0;
        'search: for batch in all.chunks(at_once) {
            let got = self.probe_batch(batch, done, total, &mut video, &sites, userspace).await;
            done += batch.len();
            for (strat, got) in batch.iter().zip(got) {
                let Some(got) = got else { continue };
                // Stop immediately once a strategy achieves 100% YouTube + 100% Discord so IP-blocked
                // custom sites (e.g. facebook.com/instagram.com) don't force a full scan & random tie-breaks.
                if got.all() || got.core_all() {
                    found = Some(strat.clone());
                    break 'search;
                }
                if got.youtube > 0 {
                    scored.push((got, strat.clone()));
                }
            }
            if !userspace {
                self.stop_dpi();
            }
        }
        // winws2 already runs the perfect one; in userspace mode start the real engine on PORT
        let mut start_err: Option<Error> = None;
        let mut found = match found {
            Some(strat) if userspace => match self.start_zapret_with(&strat).await {
                Ok(()) => Some(strat.name),
                Err(e) => {
                    warn!("zapret2: perfect strategy {} failed to start: {e}", strat.name);
                    start_err = Some(e);
                    None
                }
            },
            other => other.map(|s| s.name),
        };
        // not one strategy opened YouTube: maybe there is no network at all, not a blocking provider
        let none_opened = scored.is_empty();
        // none got everything through every time: the best few once more, and the best sum wins
        if found.is_none() && start_err.is_none() {
            scored.sort_by(|a, b| if a.0.beats(&b.0) { std::cmp::Ordering::Less } else if b.0.beats(&a.0) { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Equal });
            scored.truncate(FINALISTS);
            let (firsts, finalists): (Vec<_>, Vec<_>) = scored.into_iter().unzip();
            let mut again = Vec::new();
            for batch in finalists.chunks(at_once) {
                again.extend(self.probe_batch(batch, done, total, &mut video, &sites, userspace).await);
                done += batch.len();
                if !userspace {
                    self.stop_dpi();
                }
            }
            let mut best: Option<(crate::zapret::Probe, crate::zapret::Strategy)> = None;
            for ((first, strat), again) in firsts.into_iter().zip(finalists).zip(again) {
                let sum = first.plus(again.unwrap_or_default());
                if best.as_ref().is_none_or(|(b, _)| sum.beats(b)) {
                    best = Some((sum, strat));
                }
            }
            if let Some((got, strat)) = best {
                match self.start_zapret_with(&strat).await {
                    Ok(()) => {
                        info!("zapret2: best strategy {} over two rounds (YouTube {}/{}, Discord {}/{}, own sites {}/{})", strat.name, got.youtube, got.youtube_of, got.discord, got.discord_of, got.sites, got.sites_of);
                        found = Some(strat.name);
                    }
                    Err(e) => {
                        warn!("zapret2: winning strategy {} failed to start: {e}", strat.name);
                        start_err = Some(e);
                    }
                }
            }
        }
        *self.zapret_find.lock().unwrap() = None;
        let r = match found {
            Some(name) => {
                {
                    let mut g = self.settings.write().unwrap();
                    g.zapret.strategy = name.clone();
                    g.zapret.enabled = true;
                }
                self.save_settings()?;
                self.set_zapret_err(None);
                info!("zapret2: strategy {name} works");
                Ok(name)
            }
            None => {
                if let Some(e) = start_err {
                    self.set_zapret_err(Some(&e));
                    Err(e)
                } else {
                    let err = if total == 0 {
                        Error::msg("Zapret2 is not installed")
                    } else if none_opened && !crate::zapret::online().await {
                        Error::msg(crate::zapret::OFFLINE)
                    } else {
                        Error::ZapretNoStrategy(
                            "none of the strategies got Discord and YouTube video through; the provider blocks them in another way. Smart mode helps here".to_string(),
                        )
                    };
                    self.set_zapret_err(Some(&err));
                    Err(err)
                }
            }
        };
        self.emit_state();
        r
    }

    /// Every bypass strategy measured and none kept: how well each opens YouTube, Discord and the user's own sites
    /// here, and how long its check took. For the auto-diagnostics and the remote benchmark test. Unlike the search
    /// it never stops at the first good one, and the engine that ran before is put back as it was.
    pub async fn dpi_benchmark(&self) -> Result<Vec<Value>> {
        let _g = self.op_lock("dpi_benchmark").await;
        if vpn_on(&self.settings()) && self.tun_on.load(SeqCst) && !cfg!(target_os = "android") {
            return Err(Error::msg("turn the VPN TUN off first: through TUN every strategy looks like it works"));
        }
        if !self.dpi_installed() {
            return Err(Error::msg("Zapret2 is not installed"));
        }
        let userspace = self.use_userspace_dpi();
        if !userspace && !elevate::is_elevated() {
            return Err(Error::NeedAdmin);
        }
        {
            let mut f = self.zapret_find.lock().unwrap();
            if f.is_some() {
                return Err(Error::msg("a strategy is being chosen right now"));
            }
            *f = Some(ZapretProgress { done: 0, total: 0, name: String::new() });
        }
        let was_running = self.dpi_running();
        let (saved, sites) = {
            let s = self.settings();
            (s.zapret.strategy, s.zapret.domains)
        };
        let all = self.dpi_strategies();
        // winws2 takes the whole system's traffic: one strategy at a time; userspace engines run side by side
        let at_once = if !userspace {
            1
        } else if cfg!(target_os = "android") {
            2
        } else {
            SIDE_BY_SIDE
        };
        let mut video = None;
        let mut out = Vec::new();
        let mut done = 0;
        for batch in all.chunks(at_once) {
            let started = Instant::now();
            let got = self.probe_batch(batch, done, all.len(), &mut video, &sites, userspace).await;
            let ms = started.elapsed().as_millis() as u64;
            done += batch.len();
            for (strat, got) in batch.iter().zip(got) {
                out.push(match got {
                    Some(p) => json!({
                        "strategy": strat.name,
                        "youtube": [p.youtube, p.youtube_of],
                        "discord": [p.discord, p.discord_of],
                        "sites": [p.sites, p.sites_of],
                        "all": p.all(),
                        "ms": ms,
                    }),
                    None => json!({ "strategy": strat.name, "error": "the engine did not start" }),
                });
            }
            if !userspace {
                self.stop_dpi();
            }
        }
        *self.zapret_find.lock().unwrap() = None;
        // winws2 was stopped for the measurements: the strategy that ran before comes back
        if was_running && !self.dpi_running() {
            if let Some(strat) = all.iter().find(|x| x.name == saved) {
                if let Err(e) = self.start_zapret_with(strat).await {
                    warn!("zapret2: could not bring {saved} back after the benchmark: {e}");
                }
            }
        }
        self.emit_state();
        Ok(out)
    }

    /// Silent first-run DPI strategy discovery on userspace backends (`byedpi` / `zapret2-rs`):
    /// probes isolated ephemeral loopback ports without touching system traffic or blocking `op_lock`,
    /// saving the first verified working strategy so 1-click Free Bypass works immediately.
    pub(super) async fn prewarm_dpi_strategy_bg(&self) {
        if self.strategy_chosen() || !self.use_userspace_dpi() || !self.dpi_installed() {
            return;
        }
        let s = self.settings();
        if s.connected || s.free_on || !self.remote.doc().settings.feature_enabled("zapret") {
            return;
        }
        let all = self.dpi_strategies();
        if all.is_empty() {
            return;
        }
        let sites = s.zapret.domains;
        let mut warm_hosts: Vec<String> = vec![
            "www.youtube.com".into(),
            "youtubei.googleapis.com".into(),
            "i.ytimg.com".into(),
            "redirector.googlevideo.com".into(),
            "discord.com".into(),
            "gateway.discord.gg".into(),
            "cdn.discordapp.com".into(),
        ];
        warm_hosts.extend(sites.iter().take(12).cloned());
        crate::zapret2_proxy::warm_dns(&warm_hosts).await;

        let mut video = None;
        let mut winner: Option<(crate::zapret::Probe, String)> = None;
        let at_once = if cfg!(target_os = "android") { 2 } else { SIDE_BY_SIDE };
        for batch in all.chunks(at_once) {
            // Yield immediately if user already started connecting or manually picked a strategy.
            if self.strategy_chosen() || self.settings().connected || self.settings().free_on || self.zapret_find.lock().unwrap().is_some() {
                return;
            }
            let got = self.probe_batch_inner(batch, None, &mut video, &sites, true).await;
            for (strat, probe) in batch.iter().zip(got) {
                let Some(probe) = probe else { continue };
                if probe.all() || probe.core_all() {
                    winner = Some((probe, strat.name.clone()));
                    break;
                }
                if probe.youtube > 0 && winner.as_ref().is_none_or(|(best, _)| probe.beats(best)) {
                    winner = Some((probe, strat.name.clone()));
                }
            }
            if winner.as_ref().is_some_and(|(p, _)| p.all() || p.core_all()) {
                break;
            }
        }
        if let Some((_, name)) = winner {
            if !self.strategy_chosen() {
                {
                    let mut g = self.settings.write().unwrap();
                    g.zapret.strategy = name.clone();
                }
                let _ = self.save_settings();
                info!("zapret2 prewarm: picked working strategy {name}");
                self.emit_state();
            }
        }
    }

    /// Probe a batch of strategies. WinDivert runs one at a time on the host; `byedpi` spawns
    /// isolated `byedpi` child processes on free loopback ports; `zapret2-rs` spawns ephemeral
    /// in-process SOCKS5 proxies side-by-side without disrupting the active connection.
    pub(super) async fn probe_batch(&self, batch: &[crate::zapret::Strategy], step: usize, total: usize, video: &mut Option<String>, sites: &[String], userspace: bool) -> Vec<Option<crate::zapret::Probe>> {
        self.probe_batch_inner(batch, Some((step, total)), video, sites, userspace).await
    }

    async fn probe_batch_inner(&self, batch: &[crate::zapret::Strategy], progress: Option<(usize, usize)>, video: &mut Option<String>, sites: &[String], userspace: bool) -> Vec<Option<crate::zapret::Probe>> {
        if let Some((step, total)) = progress {
            let names: Vec<&str> = batch.iter().map(|s| s.name.as_str()).collect();
            *self.zapret_find.lock().unwrap() = Some(ZapretProgress { done: step, total, name: names.join(", ") });
            self.emit_state();
        }
        let use_byedpi = self.use_byedpi();
        let got: Vec<Option<crate::zapret::Probe>> = if !userspace {
            let mut out = Vec::new();
            for strat in batch {
                out.push(match self.start_zapret_with(strat).await {
                    Ok(()) => {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        Some(crate::zapret::probe(video, None, sites).await)
                    }
                    Err(_) => None,
                });
            }
            out
        } else if use_byedpi {
            let Some(bin) = self.byedpi_binary() else {
                return vec![None; batch.len()];
            };
            let runs = batch.iter().map(|strat| {
                let (bin, mut node) = (bin.clone(), video.clone());
                let port = free_port();
                let args = crate::byedpi::command_args_on(strat, port);
                let sname = strat.name.clone();
                async move {
                    let mut child = tokio::process::Command::new(&bin)
                        .args(&args)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .kill_on_drop(true)
                        .spawn()
                        .ok()?;
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    if !matches!(child.try_wait(), Ok(None)) {
                        warn!("byedpi: engine for {sname} did not start on port {port}");
                        return None;
                    }
                    let got = crate::zapret::probe(&mut node, Some(&format!("socks5h://127.0.0.1:{port}")), sites).await;
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    Some((got, node))
                }
            });
            let mut out = Vec::new();
            for r in futures_util::future::join_all(runs).await {
                out.push(r.map(|(got, node)| {
                    if video.is_none() {
                        *video = node;
                    }
                    got
                }));
            }
            out
        } else {
            let game = self.settings().zapret.game_filter;
            let runs = batch.iter().map(|strat| {
                let mut node = video.clone();
                let preset = strat.name.clone();
                async move {
                    let proxy = crate::zapret2_proxy::Zapret2Proxy::start(0, &preset, game).await.ok()?;
                    let got = crate::zapret::probe(&mut node, Some(&format!("socks5h://127.0.0.1:{}", proxy.port)), sites).await;
                    proxy.stop().await;
                    Some((got, node))
                }
            });
            let mut out = Vec::new();
            for r in futures_util::future::join_all(runs).await {
                out.push(r.map(|(got, node)| {
                    if video.is_none() {
                        *video = node;
                    }
                    got
                }));
            }
            out
        };
        let tag = if use_byedpi { "byedpi" } else { "zapret2" };
        for (strat, got) in batch.iter().zip(&got) {
            if let Some(got) = got {
                info!("{tag}: {}: YouTube {}/{}, Discord {}/{}, own sites {}/{}", strat.name, got.youtube, got.youtube_of, got.discord, got.discord_of, got.sites, got.sites_of);
            }
        }
        got
    }

    /// Benchmark key services (YouTube, Discord, AI, Instagram, or custom domains) across
    /// Zapret2/Direct vs the active VPN proxy group, and optionally apply the optimal routing
    /// directly to `settings.smart` with hot-reload.
    pub async fn smart_benchmark(
        self: &Arc<Self>,
        domains: Vec<String>,
        apply: bool,
    ) -> Result<crate::smart_probe::SmartBenchmarkReport> {
        let targets = crate::smart_probe::targets_from_domains(&domains);
        let zapret_active = self.dpi_running();
        let socks_port = self.dpi_proxy_port();
        let vpn_ctl = if self.running() {
            let group = self.build_info.lock().unwrap().main_groups.first().cloned();
            group.map(|g| (self.controller(), g))
        } else {
            None
        };
        let mut report = crate::smart_probe::run(targets, zapret_active, socks_port, vpn_ctl).await;
        if apply {
            let mut smart = self.settings.read().unwrap().smart.clone();
            for entry in &report.entries {
                match entry.id.as_str() {
                    "youtube" => {
                        smart.zapret_youtube = entry.recommended == crate::settings::RoutePreference::Zapret;
                    }
                    "discord" => {
                        smart.zapret_discord = entry.recommended == crate::settings::RoutePreference::Zapret;
                    }
                    "chatgpt" | "claude" | "openai" | "gemini" => {
                        if entry.recommended == crate::settings::RoutePreference::Vpn {
                            smart.route_ai_via_vpn = true;
                        }
                    }
                    _ => {
                        if let Some(existing) = smart.domain_routes.iter_mut().find(|r| r.domain == entry.domain) {
                            existing.route = entry.recommended;
                        } else {
                            smart.domain_routes.push(crate::settings::DomainRoute {
                                domain: entry.domain.clone(),
                                route: entry.recommended,
                            });
                        }
                    }
                }
            }
            if zapret_active && (smart.zapret_youtube || smart.zapret_discord) {
                smart.combine_zapret = true;
            }
            self.update_settings(json!({ "smart": smart })).await?;
            report.applied = true;
        }
        Ok(report)
    }

    /// The strategy, user's own sites, game filter, and optional engine backend (`zapret2-rs` / `byedpi` / `winws2`).
    /// A running DPI engine restarts cleanly with the new settings.
    pub async fn zapret_configure(
        self: &Arc<Self>,
        strategy: Option<String>,
        domains: Option<Vec<String>>,
        game_filter: Option<bool>,
        engine: Option<crate::settings::ZapretEngine>,
    ) -> Result<()> {
        let _g = self.op_lock("zapret_configure").await;
        let domains_changed = domains.is_some();
        let engine_changed = engine.is_some_and(|e| e != self.settings().zapret.engine);
        let was_running = self.dpi_running();
        {
            let mut g = self.settings.write().unwrap();
            if let Some(eng) = engine {
                g.zapret.engine = eng;
            }
            if let Some(name) = strategy {
                g.zapret.strategy = name;
            }
            if let Some(list) = domains {
                let mut clean: Vec<String> = list.iter().filter_map(|d| crate::zapret::clean_domain(d)).collect();
                clean.sort();
                clean.dedup();
                clean.truncate(1000);
                g.zapret.domains = clean;
            }
            if let Some(on) = game_filter {
                g.zapret.game_filter = on;
            }
        }
        // When switching engines (e.g. zapret2-rs <-> byedpi), ensure the stored strategy belongs
        // to the newly chosen engine so restart is immediate and never triggers an unexpected full scan.
        if engine_changed && !self.strategy_chosen() {
            if let Some(first) = self.dpi_strategies().first() {
                self.settings.write().unwrap().zapret.strategy = first.name.clone();
            }
        }
        self.save_settings()?;
        let dir = self.paths.zapret2_dir();
        if cfg!(windows) && !self.use_userspace_dpi() && crate::zapret::version(&dir).is_some() {
            crate::zapret::write_user_lists(&dir, &self.settings().zapret.domains)?;
        }
        let r = if was_running {
            self.set_zapret_locked(true).await
        } else {
            Ok(())
        };
        if domains_changed || engine_changed {
            self.reroute_dpi_locked().await;
        }
        self.emit_state();
        r
    }
}

/// The code and the severity a bypass failure is reported with. A provider that blocks everything and a device
/// without a network are no faults of the engine: they must not look like one that did not start.
fn dpi_incident(e: &Error) -> (&'static str, &'static str) {
    let msg = e.to_string();
    if matches!(e, Error::ZapretNoStrategy(_)) {
        ("zapret.no_strategy", "warn")
    } else if msg == crate::zapret::OFFLINE {
        ("zapret.offline", "warn")
    } else if msg.to_ascii_lowercase().contains("windivert") {
        ("zapret.windivert", "error")
    } else {
        ("zapret.start", "error")
    }
}
