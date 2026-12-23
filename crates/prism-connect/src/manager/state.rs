//! AppState snapshot, diagnostic report, controller passthrough, IP info, and conflict checks.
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

impl Manager {
    pub fn state(&self) -> AppState {
        self.state_with_rev(self.config_rev.load(SeqCst))
    }

    fn state_with_rev(&self, config_rev: u64) -> AppState {
        let settings = self.settings();
        let pid = self.core.pid();
        let bin = self.resolve_core().ok();
        let missing = bin.is_none();
        #[cfg(target_os = "macos")]
        let sysproxy_on = crate::sysproxy_macos::is_active_for(&settings.proxy_addr());
        #[cfg(not(target_os = "macos"))]
        let sysproxy_on = sysproxy::is_active_for(&settings.proxy_addr());
        let tun = self.tun_on.load(SeqCst);
        #[cfg(target_os = "android")]
        let method = Method::Tun;
        #[cfg(not(target_os = "android"))]
        let method = settings.method;
        let connected = pid.is_some()
            && settings.connected
            && match method {
                Method::Tun => tun,
                Method::SystemProxy => sysproxy_on,
            };
        let profiles = self.profiles.lock().unwrap().items().to_vec();
        let profile = settings
            .active_profile
            .as_deref()
            .and_then(|id| profiles.iter().find(|p| p.id == id).cloned());
        let info = self.build_info.lock().unwrap().clone();
        let mut safe = settings.clone();
        safe.secret = String::new();
        // on Android the connection is always the tunnel of the VPN service
        #[cfg(target_os = "android")]
        {
            safe.method = Method::Tun;
        }
        let dpi = pick_dpi(&settings, profile.as_ref());
        let xray_bin = self.resolve_xray();
        let xray_version = xray_bin.as_ref().and_then(|b| self.cached_xray_version(b));
        let xray = XrayInfo {
            installed: xray_bin.is_some(),
            fragment_mask: xray_conf::core_has_fragment_mask(xray_version.as_deref()),
            outdated: xray::is_outdated(xray_version.as_deref()),
            version: xray_version,
            path: xray_bin.as_ref().map(|b| b.display().to_string()),
            running: self.xray.pid().is_some(),
            nodes: info.xray_kinds.len(),
            dpi_nodes: info.xray_dpi_nodes,
            dpi_source: dpi.as_ref().map(|(_, s)| s.to_string()).unwrap_or_default(),
            dpi: dpi.map(|(d, _)| d),
            // a leftover complaint means nothing once Xray is switched off
            issue: (settings.xray.mode != XrayMode::Off).then(|| self.xray_issue.lock().unwrap().clone()).flatten(),
            kinds: info.xray_kinds.clone(),
            skipped: info.xray_skipped.clone(),
            blocked: info.xray_blocked,
        };
        let tg_stale = self.tg.lock().unwrap().as_ref().map(|b| b.stale_link());
        AppState {
            config_rev,
            platform: std::env::consts::OS,
            recovery_required: {
                #[cfg(target_os = "macos")]
                { self.recovery_required.load(SeqCst) }
                #[cfg(not(target_os = "macos"))]
                { false }
            },
            core: CoreInfo {
                running: pid.is_some(),
                pid,
                version: bin.as_ref().and_then(|b| self.cached_version(b)),
                path: bin.as_ref().map(|b| b.display().to_string()),
                missing,
            },
            xray,
            lan: self.cached_lan(&settings.tun.device),
            // Android needs no administrator rights: the system asks for the VPN permission instead
            elevated: cfg!(target_os = "android") || elevate::is_elevated(),
            launch: LaunchInfo {
                task: launch::task_installed(),
                autostart: launch::autostart_enabled(),
                installable: std::env::current_exe().is_ok_and(|e| launch::is_protected_location(&e)),
            },
            settings: safe,
            connected,
            sysproxy: sysproxy_on,
            tun,
            profile,
            profiles,
            chains: self.chains.lock().unwrap().items().to_vec(),
            chain_exits: info.chain_exits,
            broken_chains: info.broken_chains,
            main_groups: info.main_groups,
            remote: self.remote.doc(),
            rules: self.rules.lock().unwrap().items().to_vec(),
            rule_issues: info.rule_issues,
            injected_rules: info.injected_rules,
            data_dir: self.paths.root.display().to_string(),
            candidates: if missing { self.cached_candidates() } else { vec![] },
            geodata_missing: self.geodata_missing.lock().unwrap().clone(),
            last_error: self.last_error.lock().unwrap().clone(),
            last_error_code: *self.last_error_code.lock().unwrap(),
            tg: TgState {
                // one lock: a guard taken twice in one statement deadlocks
                running: tg_stale.is_some(),
                stale_link: tg_stale == Some(true),
                port: settings.tg.port,
                link: (!settings.tg.secret.is_empty()).then(|| crate::tgbridge::link(settings.tg.port, &settings.tg.secret)),
                error: self.tg_error.lock().unwrap().clone(),
            },
            zapret: {
                let backend = self.dpi_backend();
                let byedpi_bin = self.byedpi_binary();
                let dir = self.paths.zapret2_dir();
                let running = self.dpi_running();
                let combined = running
                    && connected
                    && settings.app_mode == crate::settings::AppMode::SmartHybridVpn
                    && settings.mode == crate::settings::Mode::Rule
                    && settings.smart.combine_zapret;
                let installed = backend.is_installed(&dir, byedpi_bin.as_deref());
                let engine = if self.dpi_proxy_port().is_some() && backend.kind() == crate::dpi_backend::DpiBackendKind::WinWs2 {
                    "zapret2-rs"
                } else {
                    backend.id()
                };
                ZapretState {
                    supported: true,
                    installed,
                    strategies: if installed { backend.strategy_names(&dir) } else { Vec::new() },
                    version: backend.version(&dir),
                    running,
                    paused: settings.zapret.enabled && zapret_paused_by_vpn(&settings) && !running,
                    combined,
                    engine: engine.to_string(),
                    available_engines: self.available_dpi_engines(),
                    // None until one is chosen that this platform has; the first start picks it
                    strategy: if self.strategy_chosen() { settings.zapret.strategy.clone() } else { String::new() },
                    error: self.zapret_error.lock().unwrap().clone(),
                    error_code: *self.zapret_error_code.lock().unwrap(),
                    finding: self.zapret_find.lock().unwrap().clone(),
                }
            },
            warp_quota: self.warp_quota(),
        }
    }

    /// Fast O(1) snapshot of live telemetry (connection, core PID, DPI/TG status, traffic counters).
    pub fn live_status(&self) -> LiveStatus {
        let settings = self.settings();
        let pid = self.core.pid();
        #[cfg(target_os = "macos")]
        let sysproxy_on = crate::sysproxy_macos::is_active_for(&settings.proxy_addr());
        #[cfg(not(target_os = "macos"))]
        let sysproxy_on = sysproxy::is_active_for(&settings.proxy_addr());
        let tun = self.tun_on.load(SeqCst);
        #[cfg(target_os = "android")]
        let method = Method::Tun;
        #[cfg(not(target_os = "android"))]
        let method = settings.method;
        let connected = pid.is_some()
            && settings.connected
            && match method {
                Method::Tun => tun,
                Method::SystemProxy => sysproxy_on,
            };
        let (traffic_up, traffic_down) = *self.traffic_rates.lock().unwrap();
        LiveStatus {
            config_rev: self.config_rev.load(SeqCst),
            connected,
            core_running: pid.is_some(),
            core_pid: pid,
            sysproxy: sysproxy_on,
            tun,
            tg_running: self.tg.lock().unwrap().is_some(),
            zapret_running: self.dpi_running(),
            recovery_required: {
                #[cfg(target_os = "macos")]
                { self.recovery_required.load(SeqCst) }
                #[cfg(not(target_os = "macos"))]
                { false }
            },
            traffic_up,
            traffic_down,
            last_error: self.last_error.lock().unwrap().clone(),
            last_error_code: *self.last_error_code.lock().unwrap(),
        }
    }

    /// Revisioned full UI state snapshot.
    pub fn config_snapshot(&self) -> ConfigSnapshot {
        ConfigSnapshot {
            rev: self.config_rev.load(SeqCst),
            state: self.state(),
        }
    }

    /// Push a lightweight `live-status` update whenever any live field changed.
    pub fn emit_live(&self) {
        let status = self.live_status();
        let mut changed = false;
        self.live_tx.send_if_modified(|prev| {
            if *prev != status {
                *prev = status.clone();
                changed = true;
                true
            } else {
                false
            }
        });
        if changed {
            if let Ok(v) = serde_json::to_value(&status) {
                (self.emit)("live-status", v);
            }
        }
    }

    pub fn emit_state(&self) {
        let state_zero = self.state_with_rev(0);
        let bytes = serde_json::to_vec(&state_zero).unwrap_or_default();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(&bytes, &mut hasher);
        let hash = std::hash::Hasher::finish(&hasher);

        let changed = {
            let mut last_hash = self.last_state_hash.lock().unwrap();
            let changed = *last_hash != Some(hash);
            if changed {
                *last_hash = Some(hash);
            }
            changed
        };

        if changed {
            let rev = self.config_rev.fetch_add(1, SeqCst) + 1;
            let mut state = state_zero;
            state.config_rev = rev;
            let v = serde_json::to_value(&state).unwrap_or(Value::Null);
            (self.emit)("state", v);
        }
        self.emit_live();
    }

    /// Facts for a bug report: versions, settings without secrets, statistics and the tails of
    /// the logs, scrubbed of addresses and names. Saved to a file; the app sends it nowhere.
    pub fn diagnostic_report(&self) -> Result<diagnostics::Report> {
        self.diagnostic_report_for(diagnostics::EXPORTED)
    }

    /// The same report, with `notice` telling in its header where it goes.
    pub(super) fn diagnostic_report_for(&self, notice: &str) -> Result<diagnostics::Report> {
        let st = self.state();
        let s = &st.settings;
        let yn = |b: bool| if b { "yes" } else { "no" };
        let app = format!(
            "Kometfy {}\nSystem: {}\nAdministrator: {}\nLanguage: {}, theme: {}",
            env!("CARGO_PKG_VERSION"),
            os_line(),
            yn(st.elevated),
            s.lang,
            s.theme
        );
        let cores = format!(
            "mihomo: {} (running: {}, own path: {})\nXray: {} (running: {}, servers it runs: {}){}",
            st.core.version.as_deref().unwrap_or("not found"),
            yn(st.core.running),
            yn(s.core_path.is_some()),
            st.xray.version.as_deref().unwrap_or("not installed"),
            yn(st.xray.running),
            st.xray.nodes,
            st.xray.issue.as_deref().map(|i| format!("\nXray issue: {}", diagnostics::scrub(i))).unwrap_or_default()
        );
        let settings = format!(
            "Capture: {:?}, mode: {}\nPorts: mixed {}, controller {}\nOther devices may connect: {}, IPv6: {}\nTUN: stack {}, MTU {}, auto-route {}, strict route {}, DNS hijack {}\nDNS: {}, overrides the profile: {}\nXray: {:?}, DPI bypass: {} (follows the subscription: {}), TLS fingerprint: {:?}\nAuto-connect: {}, core starts with the app: {}, close to tray: {}\nIP check: {}, update check: {}, device id sent: {}, local statistics: {}\nOwn rules: {} ({} with problems), chains: {} ({} broken)",
            s.method,
            s.mode.as_str(),
            s.mixed_port,
            s.controller_port,
            yn(s.allow_lan),
            yn(s.ipv6),
            s.tun.stack,
            s.tun.mtu,
            yn(s.tun.auto_route),
            yn(s.tun.strict_route),
            yn(s.tun.dns_hijack),
            s.dns.enhanced_mode,
            yn(s.dns.override_profile),
            s.xray.mode,
            yn(s.dpi.enabled),
            yn(s.dpi.follow_subscription),
            s.tls_fingerprint,
            yn(s.auto_connect),
            yn(s.auto_start_core),
            yn(s.close_to_tray),
            yn(s.ip_check),
            yn(s.check_updates),
            yn(s.hwid),
            yn(s.metrics),
            st.rules.len(),
            st.rule_issues.len(),
            st.chains.len(),
            st.broken_chains.len()
        );
        let profile = match &st.profile {
            Some(p) => format!(
                "Active: source {:?}, servers {}, updated {}, refresh every {} h, provider counts devices: {}, has an announcement: {}, has a DPI instruction: {}\nProfiles in total: {}",
                p.source,
                p.nodes,
                p.updated_at.as_deref().unwrap_or("never"),
                p.interval_hours,
                yn(p.hwid_active),
                yn(p.announce.is_some()),
                yn(p.dpi.is_some()),
                st.profiles.len()
            ),
            None => format!("No active profile (profiles in total: {})", st.profiles.len()),
        };
        // the bypass line is read by the admin panel's report summary: keep its shape
        let state = format!(
            "Connected: {}, system proxy on: {}, TUN on: {}\nBypass: on {}, engine {:?}, strategy {}, running {}\nLast error: {}",
            yn(st.connected),
            yn(st.sysproxy),
            yn(st.tun),
            yn(s.zapret.enabled),
            s.zapret.engine,
            if s.zapret.strategy.is_empty() { "-" } else { s.zapret.strategy.as_str() },
            yn(self.dpi_running()),
            st.last_error.as_deref().map(diagnostics::scrub).unwrap_or_else(|| "none".into())
        );
        let core_lines: Vec<String> = self.log_ring.lock().unwrap().iter().rev().take(80).rev().cloned().collect();
        let app_log = logfile::tail(&self.paths.root.join("app.log"), 150).join("\n");
        let sections = [
            ("App", app),
            ("Cores", cores),
            ("Settings (no secrets)", settings),
            ("Profile", profile),
            ("State", state),
            ("Statistics (kept on this PC only)", diagnostics::metrics_text(&self.metrics.summary(30))),
            ("Core log (last 80 lines; lines that name sites are left out)", diagnostics::core_log(&core_lines)),
            ("Frequent errors and warnings (the error journal)", crate::journal::report(30)),
            ("App log (last 150 lines)", diagnostics::scrub(&app_log)),
        ];
        let text = diagnostics::assemble(&sections, notice);
        let path = diagnostics::save(&self.paths.root.join("diagnostics"), &text)?;
        Ok(diagnostics::Report { path: path.display().to_string(), text })
    }

    // ---------------------------------------------------------------- lifecycle


    // ---------------------------------------------------------------- misc

    /// Guarded pass-through to the controller for the UI (proxies, delay tests, connections...).
    pub async fn ctl(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        const ALLOWED: &[&str] = &[
            "/version", "/proxies", "/group", "/connections", "/rules", "/providers", "/dns", "/configs", "/memory",
        ];
        let method = method.to_uppercase();
        let route = path.split('?').next().unwrap_or(path);
        #[cfg(target_os = "macos")]
        if route == "/configs" && method != "GET" {
            return Err(Error::msg("controller configuration changes are unavailable in the macOS preview"));
        }
        let allowed = ALLOWED.iter().any(|p| route == *p || route.starts_with(&format!("{p}/")));
        if !allowed || path.contains("..") || (route == "/configs" && method != "GET" && method != "PATCH") {
            return Err(Error::msg("controller path is not allowed"));
        }
        if !self.running() {
            return Err(Error::msg("core is not running"));
        }
        // the slowed-down WARP is left when the quota says so, not by picking a server
        if method == "PUT" && route == "/proxies/PROXY" && self.active_warp_running() && self.warp_quota().throttled {
            return Err(Error::msg("WARP замедлен до обновления дневного лимита"));
        }
        let ctl = self.controller();
        let slot = if method == "GET" && route.ends_with("/delay") { self.warp_slot_delay(path).await } else { None };
        let mut res = ctl.request(&method, slot.as_deref().unwrap_or(path), body).await?;
        if method == "GET" && route == "/proxies" {
            self.show_warp_slots(&mut res).await;
        }
        // Switching a proxy node in a selector group closes stale active connections immediately
        // (FlClash / Clash Verge Rev auto-close behavior) so open streams move to the new server.
        if method == "PUT" && route.starts_with("/proxies/") {
            ctl.close_all_connections().await;
        }
        Ok(res)
    }

    pub async fn ip_info(&self) -> Result<Value> {
        let s = self.settings();
        let mut b = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("Kometfy");
        b = if self.running() && s.connected {
            b.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", s.mixed_port))?)
        } else {
            b.no_proxy()
        };
        let http = b.build()?;
        let v: Value = match http.get("https://ipwho.is/").send().await {
            Ok(r) => r.json().await.unwrap_or_default(),
            Err(_) => Value::Null,
        };
        if v.get("ip").is_none() {
            // it turns away addresses many people share, and those of WARP are such
            let trace = http.get("https://www.cloudflare.com/cdn-cgi/trace").send().await?.text().await?;
            return super::helpers::trace_ip(&trace).ok_or_else(|| Error::msg("IP lookup service refused the request"));
        }
        let g = |p: &str| v.pointer(p).cloned().unwrap_or(Value::Null);
        Ok(json!({
            "ip": g("/ip"), "country": g("/country"), "country_code": g("/country_code"),
            "city": g("/city"), "isp": g("/connection/isp"), "flag": g("/flag/emoji"),
        }))
    }

    /// Other proxy/VPN clients that may fight over the system proxy or routes.
    pub async fn detect_conflicts(&self) -> Vec<String> {
        #[cfg(not(windows))]
        return Vec::new();
        #[cfg(windows)]
        {
        let own = [self.core.pid(), self.xray.pid()];
        let out = tokio::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .await;
        let Ok(out) = out else { return vec![] };
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let mut found: Vec<String> = Vec::new();
        for line in text.lines() {
            let mut cols = line.split("\",\"").map(|c| c.trim_matches('"'));
            let (Some(name), Some(pid)) = (cols.next(), cols.next()) else { continue };
            let lname = name.to_lowercase();
            if let Some((_, label)) = CONFLICT_PROCESSES.iter().find(|(n, _)| *n == lname) {
                if own.iter().flatten().any(|p| pid.trim() == p.to_string()) {
                    continue;
                }
                // our own cores (in the data folder or beside the app), even when the pid moved on since `own` was read
                if pid.trim().parse().ok().and_then(process_path).is_some_and(|p| self.is_own_program(&p)) {
                    continue;
                }
                if !found.iter().any(|f| f == label) {
                    found.push((*label).to_string());
                }
            }
        }
        found
        }
    }

    #[cfg(windows)]
    pub(super) fn is_own_program(&self, path: &std::path::Path) -> bool {
        let lower = |p: &std::path::Path| p.to_string_lossy().to_lowercase();
        let path = lower(path);
        let beside_app = std::env::current_exe().ok().and_then(|e| e.parent().map(lower));
        path.starts_with(&lower(&self.paths.root)) || beside_app.is_some_and(|d| path.starts_with(&d))
    }

    pub fn open_data_dir(&self) {
        #[cfg(windows)]
        let _ = std::process::Command::new("explorer").arg(&self.paths.root).spawn();
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open").arg(&self.paths.root).spawn();
    }

    pub fn clear_error(&self) {
        #[cfg(target_os = "macos")]
        if self.recovery_required.load(SeqCst) { return; }
        self.clear_last_error();
        self.emit_state();
    }

    pub fn log_history(&self) -> Vec<Value> {
        self.log_ring.lock().unwrap().iter().map(|l| parse_log(l)).collect()
    }
}
