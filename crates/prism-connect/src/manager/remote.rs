//! Remote backend sync, telemetry probes, ads counters, and extra ad ruleset download.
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
    // ---------------------------------------------------------------- Kometfy's backend

    /// Every ten minutes (the first time shortly after start): see `remote_tick`.
    pub(super) fn spawn_remote(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            // the gifts kept on disk from the last settings: a PRO gift works offline too
            me.sync_gifts();
            tokio::time::sleep(Duration::from_secs(15)).await;
            loop {
                me.remote_tick().await;
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
        });
    }

    /// Kometfy's backend (docs/BACKEND.md). For everyone: the remote settings and ads, every 20 minutes (a new or changed test in the admin panel changes them too, so its test is asked for at once). Only with
    /// the consents of the welcome screen: the day's statistics and the ads' counts, and the remote tests of the
    /// backend and of the VPN provider (the addresses its subscription sent).
    pub async fn remote_tick(self: &Arc<Self>) {
        use crate::remote::{CONFIG_EVERY, STATS_EVERY, TASKS_EVERY};
        let s = self.settings();
        let Some(base) = crate::remote::base_url(&s.backend_url) else { return };
        let platform = if device::is_openwrt() { "openwrt" } else { std::env::consts::OS };
        self.remote.set_seed(&s.install_id);
        if self.remote.due("config", CONFIG_EVERY) {
            let before = self.remote.doc().settings;
            match self.remote.refresh(&base, platform).await {
                Ok(true) => {
                    self.sync_gifts();
                    let after = self.remote.doc().settings;
                    // new lists reach a running core and a running Telegram bridge at once
                    let free = s.app_mode == crate::settings::AppMode::FreeAntiDpi;
                    let lists = (s.games_dns && before.game_sites != after.game_sites) || (free && s.ai_access && before.ai_sites != after.ai_sites);
                    if lists && self.running() {
                        let _g = self.op_lock("remote_tick").await;
                        if let Err(e) = self.reload_locked().await {
                            warn!("remote lists: {e}");
                        }
                    }
                    if before.tg_domains != after.tg_domains && self.tg.lock().unwrap().is_some() {
                        if let Err(e) = self.start_tg().await {
                            warn!("telegram bridge: {e}");
                        }
                    }
                    self.emit_state();
                }
                Ok(false) => {}
                // visible in the log: a silent failure here once hid a DNS that answered nothing for the backend
                Err(e) => warn!("remote settings: {e}"),
            }
        }
        // Flush any anonymous crash/failure reports queued from an earlier panic or offline failure
        // regardless of usage-telemetry consent (strictly scrubbed, zero personal identifiers).
        self.flush_pending_incidents(&base).await;
        // the ads' counts carry no id of the device: their own consent, no install id needed
        if s.consent_ads {
            if let Err(e) = self.remote.send_ads(&base, platform).await {
                debug!("ad counts: {e}");
            }
        }
        // Zero-PII pulse runs for all devices (no install_id, no IP stored, no SIM carrier).
        self.send_anon_pulse(&base, platform, &s).await;
        // Sync daily WARP usage & server-side promo entitlements (anti-storage-reset).
        let _ = self.sync_warp_quota().await;
        if s.install_id.is_empty() {
            return;
        }
        let stats_due = s.consent_stats && self.remote.due("stats", STATS_EVERY);
        let tasks_due = s.consent_tests && self.remote.due("tasks", TASKS_EVERY);
        // the link and the SIM's operator only with the consent to share the network
        let net = if (stats_due || tasks_due) && s.consent_network { self.net_info(&s).await } else { Value::Null };
        if stats_due {
            match self.remote.send_stats(&base, &self.stats_bodies(&s, &net)).await {
                Ok(()) => info!("statistics: sent"),
                // visible in the log, as the settings are: one failed send was invisible before
                Err(e) => warn!("statistics: {e}"),
            }
        }
        if tasks_due {
            self.remote.tasks_done();
            let mode = mode_name(&s);
            let query = [
                ("n", net["type"].as_str().unwrap_or("").to_string()),
                ("c", net["carrier"].as_str().unwrap_or("").to_string()),
                ("r", net["routed"].as_str().unwrap_or("direct").to_string()),
                ("m", mode.to_string()),
            ];
            let mut channels = vec![crate::remote::Channel { tasks: format!("{base}/v1/tasks"), reports: format!("{base}/v1/reports"), provider: false }];
            if let Some(p) = &self.state().profile {
                if let (Some(t), Some(r)) = (&p.tasks_url, &p.reports_url) {
                    channels.push(crate::remote::Channel { tasks: t.clone(), reports: r.clone(), provider: true });
                }
            }
            let version = env!("CARGO_PKG_VERSION");
            for ch in channels {
                let install = if ch.provider { crate::remote::provider_install_id(&s.install_id, &ch.tasks) } else { s.install_id.clone() };
                let tasks = match self.remote.tasks(&ch, &install, platform, version, &query).await {
                    Ok(t) => t,
                    Err(e) => {
                        warn!("remote tests: {e}");
                        continue;
                    }
                };
                info!("remote tests: {} from {}", tasks.len(), if ch.provider { "the provider" } else { "Kometfy" });
                for t in tasks {
                    info!("remote test {} ({})", t.id, t.kind);
                    let result = self.run_task(&t, ch.provider).await;
                    let body = json!({ "task": t.id, "install": install, "platform": platform, "version": version, "mode": mode, "net": net, "result": result });
                    if let Err(e) = self.remote.report(&ch, &body).await {
                        warn!("remote test report: {e}");
                    }
                }
            }
        }
    }

    pub(super) async fn flush_pending_incidents(&self, base: &str) {
        let pending = crate::incidents::take_pending(&self.paths.root);
        for report in pending {
            if let Err(e) = self.remote.send_incident(base, &report).await {
                debug!("incident flush deferred: {e}");
                crate::incidents::queue_pending(&self.paths.root, report);
                break;
            }
        }
    }

    /// Build and asynchronously send an anonymous, scrubbed failure report to `/v1/incidents`
    /// even if usage telemetry is disabled. Rate-limited per fingerprint; falls back to disk queue
    /// if offline so startup/crash failures are delivered on the next run.
    pub fn report_incident(self: &Arc<Self>, stage: &str, code: &str, severity: &str, raw_message: &str) {
        let s = self.settings();
        let Some(base) = crate::remote::base_url(&s.backend_url) else {
            return;
        };
        let core_version = self
            .version_cache
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|(_, v)| v.clone())
            .unwrap_or_default();
        let ctx = crate::incidents::IncidentContext {
            core_version,
            mode: mode_name(&s).to_string(),
            method: match s.method {
                Method::Tun => "tun".into(),
                Method::SystemProxy => "proxy".into(),
            },
            platform: None,
        };
        let report = crate::incidents::build_incident(stage, code, severity, raw_message, &ctx);
        if !crate::incidents::allow_send(&report.fingerprint) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            if let Err(e) = me.remote.send_incident(&base, &report).await {
                debug!("incident report queued for retry: {e}");
                crate::incidents::queue_pending(&me.paths.root, report);
            }
        });
    }

    /// The network this device is on, for the statistics and the remote tests: the link (wifi, cellular, ethernet,
    /// other; "" when it cannot tell), the SIM's operator on a phone's mobile link, and whether the backend calls go
    /// through the VPN (on a desktop with the tunnel on; the Android app is outside its own tunnel), since then the
    /// backend sees the VPN server's network and not the person's.
    async fn send_anon_pulse(&self, base: &str, platform: &str, s: &Settings) {
        use crate::remote::{PULSE_EVERY, PULSE_RETRY_EVERY};
        let today = crate::remote::today();
        let iso_week = chrono::Utc::now().format("%G-W%V").to_string();
        let current = crate::pulse::PulseTotals::from_counts(&self.metrics.today_counts(&today));
        if !self.pulse.has_pending(&today, &iso_week, current) {
            return;
        }
        {
            let attempt = self.pulse_attempt_at.lock().unwrap();
            if attempt.is_some_and(|t| t.elapsed() < PULSE_RETRY_EVERY) {
                return;
            }
        }
        let dpi_engine = self.dpi_backend().kind().as_id();
        let net = self.net_info(s).await;
        // the subscription in use (WARP and local files have no provider): its provider's name, cleaned on the device
        let sub = {
            let active = s.active_profile.clone();
            let store = self.profiles.lock().unwrap();
            store
                .items()
                .iter()
                .find(|p| Some(&p.id) == active.as_ref() && p.url.is_some() && !p.is_warp)
                .and_then(|p| p.remote_title.clone().or_else(|| (!p.name_custom).then(|| p.name.clone())))
                .and_then(|n| provider_name(&n))
                .unwrap_or_default()
        };
        let meta = crate::pulse::PulseMeta {
            platform,
            version: env!("CARGO_PKG_VERSION"),
            mode: mode_name(s),
            dpi_engine,
            net_type: net["type"].as_str().unwrap_or(""),
            routed: net["routed"].as_str().unwrap_or("direct"),
            sub: &sub,
        };
        let Some(prepared) = self.pulse.prepare(&today, &iso_week, current, meta) else {
            return;
        };
        {
            let ok_at = self.pulse_ok_at.lock().unwrap();
            if ok_at.is_some_and(|t| t.elapsed() < PULSE_EVERY) {
                let min_retry = ok_at.is_some_and(|t| t.elapsed() >= PULSE_RETRY_EVERY);
                if !(prepared.has_deltas && min_retry) {
                    return;
                }
            }
        }
        *self.pulse_attempt_at.lock().unwrap() = Some(Instant::now());
        match self.remote.send_pulse(base, &prepared.body).await {
            Ok(()) => {
                self.pulse.commit(&prepared);
                *self.pulse_ok_at.lock().unwrap() = Some(Instant::now());
            }
            Err(e) => debug!("anon pulse: {e}"),
        }
    }

    pub(super) async fn net_info(&self, s: &Settings) -> Value {
        #[cfg(target_os = "android")]
        let (kind, carrier) = {
            let android = self.android.lock().unwrap().clone();
            match android {
                Some(a) => a.network().await.unwrap_or_default(),
                None => Default::default(),
            }
        };
        #[cfg(not(target_os = "android"))]
        let (kind, carrier) = (tokio::task::spawn_blocking(crate::probes::net_type).await.unwrap_or("").to_string(), String::new());
        let routed = if android_less() && self.tun_on.load(SeqCst) && self.running() && vpn_on(s) { "vpn" } else { "direct" };
        json!({ "type": kind, "carrier": carrier, "routed": routed })
    }

    /// The statistics the user agreed to send: yesterday's final totals and today's so far, the network, and the
    /// subscriptions by their providers' names (never a name the user gave one).
    pub(super) fn stats_bodies(&self, s: &Settings, net: &Value) -> Vec<Value> {
        let mode = mode_name(s);
        let (count, names) = {
            let store = self.profiles.lock().unwrap();
            let subs: Vec<&ProfileMeta> = store.items().iter().filter(|p| p.url.is_some()).collect();
            let names: Vec<String> = subs
                .iter()
                .filter_map(|p| p.remote_title.clone().or_else(|| (!p.name_custom).then(|| p.name.clone())))
                .filter_map(|n| provider_name(&n))
                .take(10)
                .collect();
            (subs.len(), names)
        };
        // the system, the memory and the load beyond the old P95s were added to the statistics' description in the
        // consent's revision 3: an install that agreed to an older text sends them only once it has seen the new one
        let described = s.consent_rev >= 3;
        let device = json!({
            "os_version": crate::device::info().os_version,
            "ram_gb": crate::device::ram_gb(),
            "cores": std::thread::available_parallelism().map_or(1, |n| n.get()),
        });
        [crate::remote::yesterday(), crate::remote::today()]
            .into_iter()
            .filter_map(|day| {
                let d = self.metrics.day_totals(&day)?;
                let c = |k: &str| d.counts.get(k).copied().unwrap_or(0);
                let failed = |kind: &str| c(&format!("{}.{kind}", crate::metrics::name::CONNECT_FAILED));
                // failed connections by their codes (`core.not_ready`: 2), a fixed list and never an error's text
                let errors = crate::metrics::errors_for_stats(&d.counts);
                Some(json!({
                    "install": s.install_id,
                    "platform": std::env::consts::OS,
                    "version": env!("CARGO_PKG_VERSION"),
                    "day": day,
                    "mode": mode,
                    "counts": {
                        "connects": c(crate::metrics::name::CONNECT_ATTEMPTS),
                        "connect_ok": c(crate::metrics::name::CONNECT_OK),
                        "fail_app": failed("app"),
                        "fail_core": failed("core"),
                        "fail_network": failed("network"),
                        "fail_subscription": failed("subscription"),
                        "crashes": c(crate::metrics::name::APP_CRASH),
                    },
                    "errors": errors,
                    "cpu_p95": d.cpu_p95,
                    "mem_p95": d.mem_p95,
                    "cpu_p50": if described { json!(d.cpu_p50) } else { Value::Null },
                    "mem_p50": if described { json!(d.mem_p50) } else { Value::Null },
                    "core_mem_p95": if described { json!(d.core_mem_p95) } else { Value::Null },
                    "start_ms": if described { json!(d.start_ms) } else { Value::Null },
                    // what the app runs on, to see how heavy it is there: the system's version, memory as a size
                    // class and processor cores; never the model or anything that names the device
                    "device": if described { device.clone() } else { Value::Null },
                    "net": if s.consent_network { net.clone() } else { Value::Null },
                    "subs": if s.consent_subs { json!({ "count": count, "names": names }) } else { Value::Null },
                }))
            })
            .collect()
    }

    /// The VPN provider catalog from Kometfy's server, in the order it ranks them for this network; empty when the
    /// admin switched the catalog off.
    pub async fn catalog(&self) -> Result<Value> {
        if !self.remote.doc().settings.feature_enabled("catalog") {
            return Ok(json!({ "providers": [], "disabled": true }));
        }
        let s = self.settings();
        let base = crate::remote::base_url(&s.backend_url).ok_or_else(|| Error::msg("the server address is not set"))?;
        let routed = if android_less() && self.tun_on.load(SeqCst) && self.running() && vpn_on(&s) { "vpn" } else { "direct" };
        self.remote.catalog(&base, routed).await
    }

    /// Is the free bypass alive, and how quick is it: a handshake with YouTube the way a browser goes (the core's port
    /// while it runs, else the engine's own; winws2 works on every connection). Without the engine, with a site nobody
    /// blocks. Milliseconds, 0 for no answer.
    pub async fn bypass_ping(&self) -> u64 {
        let port = if self.running() { Some(self.settings().mixed_port) } else { self.dpi_proxy_port() };
        let via = port.map(|p| format!("socks5h://127.0.0.1:{p}"));
        let host = if self.dpi_running() { "www.youtube.com" } else { "www.gstatic.com" };
        let r = crate::probes::opens(host, None, via.as_deref()).await;
        if r["ok"] == true { r["ms"].as_u64().unwrap_or(0).max(1) } else { 0 }
    }

    /// The bypass check of the Tools page: which sites open without Kometfy and with it, Telegram's data centers,
    /// DNS, the core's servers and WARP from this network, and every bypass strategy's score if asked. Each site is
    /// told to the interface as it answers (`check-site`). Shown to the person; nothing leaves the device until they
    /// press "send" (`send_diagnosis`).
    pub async fn diagnose(&self, benchmark: bool) -> Result<Value> {
        let s = self.settings();
        let net = self.net_info(&s).await;
        let core_on = self.running();
        // winws2 works on every connection of the system: there is no trying without it while it runs
        let whole_system = cfg!(windows) && self.zapret.pid().is_some();
        // the system's own route goes into the core: without Kometfy means past it, by the core's DIRECT
        let tun = android_less() && core_on && self.tun_on.load(SeqCst);
        // Android's core does not tell our own connections apart, so a page read through WARP would cost quota there
        let pages = !(cfg!(target_os = "android") && self.active_warp_running());

        let direct = if whole_system {
            None
        } else {
            let runs = crate::probes::CHECK_SITES.iter().filter(|(_, path)| !tun || *path != Some(crate::probes::TRACE)).map(|(host, path)| async move {
                let row = if tun { self.opens_past_core(host).await } else { crate::probes::opens(host, *path, None).await };
                self.check_site("direct", row)
            });
            Some(futures_util::future::join_all(runs).await)
        };
        // through the app's own proxy port: what a browser gets with the app on
        let via = if core_on { Some(s.mixed_port) } else { self.dpi_proxy_port() }.map(|p| format!("socks5h://127.0.0.1:{p}"));
        let through_app = if via.is_some() || whole_system {
            let runs = crate::probes::CHECK_SITES.iter().map(|(host, path)| {
                let via = via.as_deref();
                async move { self.check_site("app", crate::probes::opens(host, path.filter(|_| pages), via).await) }
            });
            Some(futures_util::future::join_all(runs).await)
        } else {
            None
        };
        // through TUN the core answers for every address and every name: neither would tell a thing about the provider
        let telegram = async {
            let dcs = ["149.154.175.50:443", "149.154.167.51:443", "149.154.175.100:443", "149.154.167.91:443", "149.154.171.5:443"].map(String::from);
            let mut r = if tun { json!({}) } else { crate::probes::tcp(&dcs).await };
            if self.tg.lock().unwrap().is_some() {
                let took = self.tg_check().await;
                r["bridge"] = json!({ "ok": took.is_ok(), "ms": took.ok() });
            }
            r
        };
        let dns = async {
            if tun {
                return json!({});
            }
            let names = ["www.youtube.com", "discord.com", "t.me", "ya.ru"].map(String::from);
            crate::probes::dns(self.remote.http(), &names).await
        };
        let (telegram, dns, core, warp) = tokio::join!(telegram, dns, self.servers_check(core_on), self.warp_check());
        let bench = if benchmark {
            match self.dpi_benchmark().await {
                Ok(rows) => json!(rows),
                Err(e) => json!({ "error": e.to_string() }),
            }
        } else {
            Value::Null
        };
        let checks = json!({
            "net": net,
            "context": { "running": core_on, "tun": tun, "dpi_running": self.dpi_running(), "whole_system": whole_system, "mode": mode_name(&s) },
            "direct": direct,
            "through_app": through_app,
            "telegram_dc": telegram,
            "dns": dns,
            "core": core,
            "warp": warp,
            "benchmark": bench,
        });
        let summary = diagnose_summary(&checks);
        Ok(json!({ "checks": checks, "summary": summary }))
    }

    fn check_site(&self, way: &str, row: Value) -> Value {
        (self.emit)("check-site", json!({ "way": way, "site": row }));
        row
    }

    /// Does a site answer the core's own DIRECT, which goes out past TUN? The core tells the time, not the step that broke.
    async fn opens_past_core(&self, host: &str) -> Value {
        let path = format!("/proxies/DIRECT/delay?timeout=5000&url={}", utf8_percent_encode(&format!("https://{host}/"), NON_ALPHANUMERIC));
        match self.controller().request("GET", &path, None).await.ok().and_then(|v| v["delay"].as_u64()).filter(|ms| *ms > 0) {
            Some(ms) => json!({ "host": host, "ok": true, "ms": ms }),
            None => json!({ "host": host, "ok": false, "ms": 5000, "stage": "timeout" }),
        }
    }

    /// How many servers of the core's main group answer, and the fastest one's delay.
    async fn servers_check(&self, core_on: bool) -> Value {
        if !core_on {
            return Value::Null;
        }
        let Some(group) = self.build_info.lock().unwrap().main_groups.first().cloned() else {
            return json!({ "error": "no main group" });
        };
        let path = format!("/group/{}/delay?timeout=3000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204", utf8_percent_encode(&group, NON_ALPHANUMERIC));
        match self.controller().request("GET", &path, None).await {
            Ok(v) => {
                let alive: Vec<u64> = v.as_object().into_iter().flatten().filter_map(|(_, d)| d.as_u64()).filter(|d| *d > 0).collect();
                json!({ "alive": alive.len(), "best_ms": alive.iter().min() })
            }
            Err(e) => json!({ "error": crate::diagnostics::scrub(&e.to_string()) }),
        }
    }

    /// Sends a bypass check the person looked at, with the diagnostic report (scrubbed of addresses, sites and keys
    /// on the device), to Kometfy's server. The answer is a short code they give to support; the admin panel finds
    /// the report by it.
    pub async fn send_diagnosis(&self, checks: Value) -> Result<String> {
        let s = self.settings();
        let base = crate::remote::base_url(&s.backend_url).ok_or_else(|| Error::msg("the server address is not set"))?;
        let summary = diagnose_summary(&checks);
        let report = self.diagnostic_report_for(crate::diagnostics::SENT_ON_REQUEST).map(|r| r.text).unwrap_or_else(|e| format!("(no report: {e})"));
        let text: String = format!("{summary}\n\n{report}").chars().take(200_000).collect();
        let body = json!({
            "platform": std::env::consts::OS,
            "version": env!("CARGO_PKG_VERSION"),
            "os_version": crate::device::info().os_version,
            "net": checks["net"]["type"],
            "routed": checks["net"]["routed"],
            "checks": checks,
            "text": text,
        });
        self.remote.upload_diagnostics(&base, &body).await
    }

    /// A new consent need not wait for the next ten-minute tick. This only sends the agreed statistics, and
    /// checks the current choices again after network detection so a changed consent is not taken from a stale copy.
    pub(super) fn spawn_initial_stats(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            let initial = me.settings();
            if !initial.consent_stats || initial.install_id.is_empty() {
                return;
            }
            let Some(base) = crate::remote::base_url(&initial.backend_url) else { return };
            let net = if initial.consent_network { me.net_info(&initial).await } else { Value::Null };
            let current = me.settings();
            if !current.consent_stats || current.install_id != initial.install_id || current.backend_url != initial.backend_url {
                return;
            }
            let net = if initial.consent_network && current.consent_network { net } else { Value::Null };
            if let Err(e) = me.remote.send_stats(&base, &me.stats_bodies(&current, &net)).await {
                debug!("statistics: {e}");
            }
        });
    }

    /// One remote test, run on this device's own network. What comes back never names a server's address, a
    /// site the user opened, a link or a key.
    pub(super) async fn run_task(self: &Arc<Self>, t: &crate::remote::Task, provider: bool) -> Value {
        let list = |k: &str, max: usize, ok: &dyn Fn(&str) -> Option<String>| -> Vec<String> {
            t.params[k].as_array().into_iter().flatten().filter_map(Value::as_str).filter_map(ok).take(max).collect()
        };
        // through the desktop's tunnel a check measures the VPN, not the person's network
        let tunnelled = android_less() && self.tun_on.load(SeqCst) && self.running();
        match t.kind.as_str() {
            "probe" => self.task_probe(&t.params).await,
            "dns" if tunnelled => json!({ "skipped": "tunnel" }),
            "dns" => crate::probes::dns(self.remote.http(), &list("domains", 30, &crate::zapret::clean_domain)).await,
            "tcp" => {
                let target = |x: &str| {
                    let (host, port) = x.rsplit_once(':')?;
                    (port.parse::<u16>().ok()? > 0 && (crate::zapret::clean_domain(host).is_some() || host.parse::<std::net::Ipv4Addr>().is_ok())).then(|| x.to_lowercase())
                };
                let mut r = crate::probes::tcp(&list("targets", 30, &target)).await;
                r["context"] = json!({ "tunnel": tunnelled });
                r
            }
            "speed" => self.task_speed(&t.params).await,
            "subscription" => {
                let url = t.params["url"].as_str().filter(|u| (u.starts_with("https://") || u.starts_with("http://")) && u.len() <= 2000);
                let Some(url) = url else { return json!({ "error": "bad url" }) };
                let max = t.params["max"].as_u64().unwrap_or(30).clamp(1, 50) as usize;
                let test_url = t.params["test_url"].as_str().filter(|u| u.starts_with("https://")).unwrap_or("https://www.gstatic.com/generate_204");
                // the core of its own runs only where its connections go out directly, not into the desktop's tunnel
                let core = if tunnelled { None } else { self.resolve_core().ok() };
                let work = self.paths.runtime_dir().join(format!("probe-{}", uuid::Uuid::new_v4()));
                // real data through the fastest servers, not only a ping; on a mobile link only when the task allows
                // it, as the speed test: it costs the person's traffic
                let servers = t.params["download"].as_u64().unwrap_or(3).min(10) as usize;
                let mb = t.params["mb"].as_u64().unwrap_or(5).clamp(1, 20);
                let cellular = servers > 0 && self.net_info(&self.settings()).await["type"] == "cellular" && !t.params["cellular"].as_bool().unwrap_or(false);
                let dl = (servers > 0 && !cellular).then(|| crate::probes::SubDownload {
                    url: t.params["download_url"].as_str().filter(|u| u.starts_with("https://") && u.len() <= 500).map(str::to_string).unwrap_or_else(|| format!("https://speed.cloudflare.com/__down?bytes={}", mb * 1_000_000)),
                    bytes: mb * 1_000_000,
                    servers,
                });
                let mut r = crate::probes::subscription(url, max, test_url, core, work, dl).await;
                r["context"] = json!({ "tunnel": tunnelled });
                if cellular {
                    r["download_skipped"] = json!("cellular");
                }
                r
            }
            // picks the strategy that works here, and keeps it: the same as "Pick automatically"
            "dpi" => match self.zapret_find().await {
                Ok(best) => json!({ "best": best }),
                Err(e) => json!({ "error": e.to_string() }),
            },
            "report" => match self.diagnostic_report_for(crate::diagnostics::SENT_REMOTELY) {
                Ok(r) => json!({ "text": r.text.chars().take(60_000).collect::<String>() }),
                Err(e) => json!({ "error": e.to_string() }),
            },
            "warp" => self.warp_check().await,
            "benchmark" => match self.dpi_benchmark().await {
                Ok(rows) => json!({ "strategies": rows }),
                Err(e) => json!({ "error": e.to_string() }),
            },
            // the provider's own servers only, and only on its own channel
            "delay" if provider => self.task_delay(&t.params).await,
            _ => json!({ "error": "unsupported task" }),
        }
    }

    /// Sites opened directly, through the bypass and through the VPN: answered or not, in how many ms.
    pub(super) async fn task_probe(&self, p: &Value) -> Value {
        let s = self.settings();
        let sites: Vec<String> = p["sites"].as_array().into_iter().flatten().filter_map(Value::as_str).filter_map(crate::zapret::clean_domain).take(30).collect();
        let via = p["via"].as_str().unwrap_or("all");
        let want = |r: &str| via == "all" || via == r;
        let vpn = vpn_on(&s) && self.running();
        let dpi = self.dpi_running();
        // on Windows with winws2, the bypass works on direct connections themselves: with it on,
        // a direct try is a try through the bypass, and a plain direct one cannot be made
        let windows_dpi = cfg!(windows) && self.zapret.pid().is_some();
        let group = self.build_info.lock().unwrap().main_groups.first().cloned();
        let mut out = Vec::new();
        for site in &sites {
            let mut r = json!({ "site": site });
            if want("direct") && !windows_dpi && !vpn {
                r["direct"] = crate::probes::site(site, None).await;
            }
            if want("dpi") && dpi {
                let via = self.dpi_proxy_port().map(|p| format!("socks5://127.0.0.1:{p}"));
                r["dpi"] = crate::probes::site(site, via.as_deref()).await;
            }
            if want("vpn") && vpn {
                if let Some(g) = &group {
                    let path = format!(
                        "/proxies/{}/delay?url={}&timeout=6000",
                        utf8_percent_encode(g, NON_ALPHANUMERIC),
                        utf8_percent_encode(&format!("https://{site}/"), NON_ALPHANUMERIC)
                    );
                    let ms = self.ctl("GET", &path, None).await.ok().and_then(|v| v["delay"].as_u64());
                    let ok = ms.is_some_and(|m| m > 0);
                    r["vpn"] = if ok { json!({ "ok": true, "ms": ms }) } else { json!({ "ok": false, "ms": 6000, "stage": "timeout" }) };
                }
            }
            out.push(r);
        }
        json!({ "context": { "vpn": vpn, "dpi": dpi, "mode": s.app_mode }, "sites": out })
    }

    /// A download's speed directly, through the bypass and through the VPN. Not on a mobile link unless the task
    /// allows it: it costs the person's traffic.
    pub(super) async fn task_speed(&self, p: &Value) -> Value {
        let s = self.settings();
        let net = self.net_info(&s).await;
        if net["type"] == "cellular" && !p["cellular"].as_bool().unwrap_or(false) {
            return json!({ "skipped": "cellular" });
        }
        let mb = p["mb"].as_u64().unwrap_or(10).clamp(1, 50);
        let url = p["url"].as_str().filter(|u| u.starts_with("https://") && u.len() <= 500).map(str::to_string).unwrap_or_else(|| format!("https://speed.cloudflare.com/__down?bytes={}", mb * 1_000_000));
        let via = p["via"].as_str().unwrap_or("all");
        let want = |r: &str| via == "all" || via == r;
        let vpn = vpn_on(&s) && self.running();
        let dpi = self.dpi_running();
        let windows_dpi = cfg!(windows) && self.zapret.pid().is_some();
        let max = mb * 1_000_000;
        let mut routes = serde_json::Map::new();
        // a direct download is one that leaves past the tunnel: on Android always (the app is outside its own
        // tunnel), on a desktop only without the tunnel and with the bypass off on Windows (it works on direct
        // connections there)
        if want("direct") && !windows_dpi && !(android_less() && self.tun_on.load(SeqCst) && vpn) {
            routes.insert("direct".into(), crate::probes::download(&url, None, max).await);
        }
        if want("dpi") && dpi {
            let proxy = self.dpi_proxy_port().map(|p| format!("socks5h://127.0.0.1:{p}"));
            routes.insert("dpi".into(), crate::probes::download(&url, proxy.as_deref(), max).await);
        }
        if want("vpn") && vpn {
            let proxy = format!("http://127.0.0.1:{}", s.mixed_port);
            routes.insert("vpn".into(), crate::probes::download(&url, Some(&proxy), max).await);
        }
        json!({ "routes": routes, "context": { "vpn": vpn, "dpi": dpi } })
    }

    /// The provider's servers (by their names in its own subscription), each tested through the core.
    pub(super) async fn task_delay(&self, p: &Value) -> Value {
        if !self.running() {
            return json!({ "error": "the core is not running" });
        }
        let s = self.settings();
        let mut names: Vec<String> = p["servers"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
        // the guard must not live across the request below
        let group = self.build_info.lock().unwrap().main_groups.first().cloned();
        if names.is_empty() {
            if let Some(g) = group {
                let path = format!("/proxies/{}", utf8_percent_encode(&g, NON_ALPHANUMERIC));
                if let Ok(v) = self.ctl("GET", &path, None).await {
                    names = v["all"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
                }
            }
        }
        let mut out = Vec::new();
        for n in names.into_iter().take(50) {
            let path = format!(
                "/proxies/{}/delay?url={}&timeout={}",
                utf8_percent_encode(&n, NON_ALPHANUMERIC),
                utf8_percent_encode(&s.delay_url, NON_ALPHANUMERIC),
                s.delay_timeout_ms
            );
            let ms = self.ctl("GET", &path, None).await.ok().and_then(|v| v["delay"].as_u64()).unwrap_or(0);
            out.push(json!({ "name": n, "ms": ms }));
        }
        json!({ "servers": out })
    }

    /// A development build checks the backend now instead of in up to six hours (`POST /v1/remote`).
    pub async fn remote_now(self: &Arc<Self>) {
        self.remote.force();
        self.remote_tick().await;
    }

    /// The UI showed or a person pressed an ad: counted only with the consent to the ads' counts.
    pub fn ad_event(&self, id: &str, click: bool) {
        if self.settings().consent_ads {
            self.remote.count_ad(id, click);
        }
    }

    /// The bigger ad list, packed by the core (see [`config::ADS_MORE`]).
    pub(super) fn ads_more_file(&self) -> PathBuf {
        self.paths.runtime_dir().join("ruleset").join(format!("{}.mrs", config::ADS_MORE))
    }

    /// Download the bigger ad list when it is missing or older than half a day, have the core pack it, and
    /// let the running core read it: a new rule set needs a reload, a refreshed one only a provider update.
    pub(super) fn spawn_ads_more(self: &Arc<Self>) {
        let file = self.ads_more_file();
        let fresh = file.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().unwrap_or_default() < Duration::from_secs(12 * 3600));
        if fresh || self.ads_more_busy.swap(true, SeqCst) {
            return;
        }
        let m = self.clone();
        tokio::spawn(async move {
            let had = file.is_file();
            let got = m.fetch_ads_more(&file).await;
            m.ads_more_busy.store(false, SeqCst);
            let n = match got {
                Ok(n) => n,
                Err(e) => return warn!("adblock: the bigger list did not download: {e}"),
            };
            info!("adblock: {n} more domains from HaGeZi's list");
            if !m.running() || !m.settings().adblock {
                return;
            }
            let r = if had {
                m.controller().request("PUT", &format!("/providers/rules/{}", config::ADS_MORE), None).await.map(drop)
            } else {
                let _g = m.op.lock().await;
                m.reload_locked().await
            };
            if let Err(e) = r {
                warn!("adblock: {e}");
            }
        });
    }

    pub(super) async fn fetch_ads_more(&self, file: &std::path::Path) -> Result<usize> {
        let text = self.http.get(config::ADS_MORE_URL).timeout(Duration::from_secs(90)).send().await?.error_for_status()?.text().await?;
        let mut list = String::with_capacity(text.len() + text.len() / 8);
        let mut n = 0;
        // one plain name per line, its subdomains included
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            if crate::zapret::clean_domain(line).as_deref() == Some(line) {
                list.push_str("+.");
                list.push_str(line);
                list.push('\n');
                n += 1;
            }
        }
        if n < 1000 {
            return Err(Error::msg("the list came back nearly empty"));
        }
        let dir = file.parent().ok_or_else(|| Error::msg("no folder for the list"))?;
        std::fs::create_dir_all(dir)?;
        let txt = dir.join(format!("{}.txt", config::ADS_MORE));
        let part = dir.join(format!("{}.part", config::ADS_MORE));
        crate::util::write_atomic(&txt, list.as_bytes())?;
        let mut cmd = tokio::process::Command::new(self.resolve_core()?);
        cmd.args(["convert-ruleset", "domain", "text"]).arg(&txt).arg(&part);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let out = cmd.output().await;
        let _ = std::fs::remove_file(&txt);
        let out = out?;
        if !out.status.success() || !part.is_file() {
            return Err(Error::msg(format!("the core did not pack the list: {}", String::from_utf8_lossy(&out.stderr).trim())));
        }
        std::fs::rename(&part, file)?;
        Ok(n)
    }
}

/// A provider's name as the statistics send it: the title cleaned of what belongs to the user. Panels often put the
/// user's name, number or traffic into the title ("ivan_42 / Provider VPN", "#4412 — TAB", "Provider | 12.5 GB left"):
/// those parts are dropped, so one provider is one name and no user is named. `None` when nothing is left.
pub(crate) fn provider_name(title: &str) -> Option<String> {
    let clean: String = title.chars().filter(|c| !c.is_control()).collect();
    let personal = |seg: &str| {
        let s = seg.trim();
        let digits = s.chars().filter(char::is_ascii_digit).count();
        let letters = s.chars().filter(|c| c.is_alphabetic()).count();
        s.is_empty()
            || s.contains('@')
            || s.starts_with('#')
            || s.contains("{{")
            // a user name or id: one word with digits or an underscore (ivan_42, user123, id 5512)
            || (!s.contains(' ') && (digits > 0 || s.contains('_')) && s.chars().count() >= 3)
            || digits >= 3
            || letters == 0
    };
    let kept: Vec<&str> = clean
        .split(['|', '/', '\\', '—', '–', '·', '•', ':'])
        .flat_map(|seg| seg.split(" - "))
        .map(str::trim)
        .filter(|seg| !personal(seg))
        .collect();
    let name = kept.join(" / ").chars().take(40).collect::<String>().trim().to_string();
    (name.chars().count() >= 2).then_some(name)
}

#[cfg(test)]
mod provider_name_tests {
    use super::provider_name;

    #[test]
    fn a_title_loses_the_users_name_and_numbers() {
        assert_eq!(provider_name("ivan_42 / Example VPN").as_deref(), Some("Example VPN"));
        assert_eq!(provider_name("#4412 — TAB").as_deref(), Some("TAB"));
        assert_eq!(provider_name("Example VPN | 12.5 GB").as_deref(), Some("Example VPN"));
        assert_eq!(provider_name("@ivan_42 - OtherVPN").as_deref(), Some("OtherVPN"));
        assert_eq!(provider_name("{{username}} / SomePanel").as_deref(), Some("SomePanel"));
        assert_eq!(provider_name("Example VPN").as_deref(), Some("Example VPN"));
        assert_eq!(provider_name("Kometfy WARP").as_deref(), Some("Kometfy WARP"));
        assert_eq!(provider_name("12345"), None);
    }
}

/// The auto-diagnostics as text a person reads in a minute: each site ok or not, directly and through the app, the
/// core's servers, WARP, and every bypass strategy's score.
pub(crate) fn diagnose_summary(c: &Value) -> String {
    let mut out = String::from("== Auto-diagnostics ==\n");
    let ctx = &c["context"];
    out.push_str(&format!(
        "Network: {} ({}), mode {}, app running: {}, TUN: {}, bypass engine running: {}\n",
        c["net"]["type"].as_str().unwrap_or("?"),
        c["net"]["routed"].as_str().unwrap_or("?"),
        ctx["mode"].as_str().unwrap_or("?"),
        ctx["running"],
        ctx["tun"],
        ctx["dpi_running"],
    ));
    let sites = |title: &str, rows: &Value, out: &mut String| {
        let Some(rows) = rows.as_array() else { return };
        out.push_str(&format!("{title}:\n"));
        for r in rows {
            let ok = r["ok"].as_bool().unwrap_or(false);
            let detail = if ok { format!("{} ms", r["ms"]) } else { format!("({}{})", r["stage"].as_str().unwrap_or("?"), r["country"].as_str().map(|c| format!(" {c}")).unwrap_or_default()) };
            out.push_str(&format!("  {} {} {detail}\n", if ok { "ok  " } else { "FAIL" }, r["host"].as_str().unwrap_or("")));
        }
    };
    if ctx["whole_system"] == true {
        out.push_str("Without Kometfy: not measured, the bypass works on the whole system\n");
    }
    sites("Without Kometfy", &c["direct"], &mut out);
    sites("With Kometfy", &c["through_app"], &mut out);
    out.push_str(&format!("Telegram data centers (TCP 443): {}\n", c["telegram_dc"]));
    out.push_str(&format!("DNS: {}\n", c["dns"]));
    if !c["core"].is_null() {
        out.push_str(&format!("Core servers: {}\n", c["core"]));
    }
    out.push_str(&format!("WARP: {}\n", c["warp"]));
    if let Some(rows) = c["benchmark"].as_array() {
        out.push_str("Bypass strategies (works fully first):\n");
        let mut rows: Vec<&Value> = rows.iter().collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r["youtube"][0].as_u64().unwrap_or(0) + r["discord"][0].as_u64().unwrap_or(0) + r["sites"][0].as_u64().unwrap_or(0)));
        for r in rows {
            if let Some(e) = r["error"].as_str() {
                out.push_str(&format!("  {}: {e}\n", r["strategy"].as_str().unwrap_or("?")));
                continue;
            }
            let pair = |k: &str| format!("{}/{}", r[k][0], r[k][1]);
            out.push_str(&format!(
                "  {}{}: YouTube {}, Discord {}, own sites {}, {:.1} s\n",
                r["strategy"].as_str().unwrap_or("?"),
                if r["all"].as_bool().unwrap_or(false) { " (all)" } else { "" },
                pair("youtube"),
                pair("discord"),
                pair("sites"),
                r["ms"].as_u64().unwrap_or(0) as f64 / 1000.0
            ));
        }
    } else if !c["benchmark"].is_null() {
        out.push_str(&format!("Bypass strategies: {}\n", c["benchmark"]));
    }
    out
}

#[cfg(test)]
mod diagnose_summary_tests {
    use serde_json::json;

    #[test]
    fn the_summary_reads_sites_and_strategies_best_first() {
        let c = json!({
            "net": { "type": "cellular", "routed": "direct" },
            "context": { "running": true, "tun": false, "dpi_running": false, "mode": "free" },
            "direct": [{ "host": "ya.ru", "ok": true, "ms": 40 }, { "host": "www.youtube.com", "ok": false, "ms": 4000, "stage": "reset" }, { "host": "chatgpt.com", "ok": false, "ms": 90, "stage": "country", "country": "RU" }],
            "through_app": null,
            "telegram_dc": {}, "dns": {}, "core": null, "warp": { "active": false },
            "benchmark": [
                { "strategy": "weak", "youtube": [1, 5], "discord": [0, 4], "sites": [0, 0], "all": false, "ms": 3000 },
                { "strategy": "best", "youtube": [5, 5], "discord": [4, 4], "sites": [0, 0], "all": true, "ms": 2500 },
            ],
        });
        let s = super::diagnose_summary(&c);
        assert!(s.contains("ok   ya.ru 40 ms"));
        assert!(s.contains("FAIL www.youtube.com (reset)") && s.contains("FAIL chatgpt.com (country RU)"), "{s}");
        assert!(!s.contains("With Kometfy"));
        assert!(s.find("best (all): YouTube 5/5").unwrap() < s.find("weak: YouTube 1/5").unwrap());
    }
}
