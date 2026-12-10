//! Local statistics: how fast and how reliably PrismRoute works on this PC.
//!
//! Nothing here leaves the computer. Operations are not logged one by one: each one only bumps a
//! counter or a histogram bucket of the current day, and days older than `KEEP_DAYS` are dropped,
//! so the file stays a few tens of kilobytes however long the app runs.

mod classify;
mod proc_sample;
#[cfg(test)]
mod tests;

pub use classify::{classify, code, errors_for_stats, Fail, Stage, Step};
#[cfg(windows)]
pub use proc_sample::descendants;
pub use proc_sample::{sample_process, ProcSample, Sampler};
#[cfg(test)]
use proc_sample::children_of;

use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Mutex, OnceLock,
    },
    time::Duration,
};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::util::write_atomic;

/// Days of daily aggregates that are kept.
pub const KEEP_DAYS: usize = 90;
/// Notable events (a failure, a core exit) kept for the diagnostic report: a kind and a short code, never free text.
const RECENT_MAX: usize = 40;

/// Names of the counters and histograms. A histogram name may carry a `.label` (`working_set_mb.core`).
pub mod name {
    pub const APP_START: &str = "app_start";
    pub const APP_CRASH: &str = "app_crash_count";
    pub const UNCLEAN_EXIT: &str = "unclean_exit_count";
    pub const CORE_EXIT: &str = "core_unexpected_exit";
    pub const CONNECT_ATTEMPTS: &str = "connect_attempts";
    pub const CONNECT_OK: &str = "connect_ok";
    pub const CONNECT_FAILED: &str = "connect_failed";
    /// A failed connection by its code (see [`super::code`]): `connect_error.core.not_ready`.
    pub const CONNECT_ERROR: &str = "connect_error";
    pub const TUN_FAILED: &str = "tun_start_failed";
    pub const RELOAD_OK: &str = "config_reload_ok";
    pub const RELOAD_FAILED: &str = "config_reload_failed";
    pub const SUB_OK: &str = "subscription_update_ok";
    pub const SUB_FAILED: &str = "subscription_update_failed";
    pub const APP_START_MS: &str = "app_start_duration_ms";
    pub const CONNECT_MS: &str = "connect_duration_ms";
    pub const TUN_MS: &str = "tun_start_duration_ms";
    pub const RELOAD_MS: &str = "config_reload_duration_ms";
    pub const MEMORY_MB: &str = "working_set_mb";
    /// Processor load as `top` shows it: one core fully busy is 100. (The old `cpu_percent` was a share of the
    /// whole machine, so an app burning a whole core of eight read as 12%.)
    pub const CPU_PCT: &str = "cpu_core_percent";
    /// A hang, by what hung (watchdog.rs): `hang.connect`, `hang.main` (the main thread), `hang.ui` (the interface).
    pub const HANG: &str = "hang";
    /// How long the main thread or the interface did not answer.
    pub const MAIN_STALL_MS: &str = "main_stall_ms";
    pub const UI_STALL_MS: &str = "ui_stall_ms";
    /// Errors the log saw, per module (journal.rs): `log_error.manager`.
    pub const LOG_ERROR: &str = "log_error";
    pub const DPI_OK: &str = "dpi_ok";
    pub const DPI_FAIL: &str = "dpi_fail";
    /// Seconds a day the app spent connected (any mode), with the DPI bypass running, and with WARP carrying traffic.
    pub const USE_VPN_S: &str = "use_vpn_s";
    pub const USE_ZAPRET_S: &str = "use_zapret_s";
    pub const USE_WARP_S: &str = "use_warp_s";
    /// Bytes through WARP counted against the daily quota.
    pub const WARP_BYTES: &str = "warp_bytes";
}

// Upper bounds of the histogram buckets (a last bucket takes everything above).
const MS: &[f64] = &[50.0, 100.0, 250.0, 500.0, 1_000.0, 2_000.0, 3_000.0, 5_000.0, 8_000.0, 15_000.0, 30_000.0];
const MB: &[f64] = &[50.0, 100.0, 150.0, 200.0, 300.0, 400.0, 600.0, 800.0, 1_200.0, 2_000.0];
const PCT: &[f64] = &[1.0, 2.0, 5.0, 10.0, 20.0, 40.0, 60.0, 80.0, 100.0, 150.0, 200.0, 300.0, 400.0];


fn bounds(key: &str) -> &'static [f64] {
    if key.starts_with(name::MEMORY_MB) {
        MB
    } else if key.starts_with(name::CPU_PCT) {
        PCT
    } else {
        MS
    }
}

/// Counts of samples per bucket, plus what is needed for the average and the maximum.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hist {
    pub n: u64,
    pub sum: f64,
    pub max: f64,
    /// `bounds.len() + 1` counts; the last one is "above the last bound".
    pub b: Vec<u64>,
}

impl Hist {
    fn add(&mut self, bounds: &[f64], v: f64) {
        if !v.is_finite() || v < 0.0 {
            return;
        }
        self.b.resize(bounds.len() + 1, 0);
        let i = bounds.iter().position(|&u| v <= u).unwrap_or(bounds.len());
        self.b[i] += 1;
        self.n += 1;
        self.sum += v;
        self.max = self.max.max(v);
    }

    fn merge(&mut self, o: &Hist) {
        if self.b.len() < o.b.len() {
            self.b.resize(o.b.len(), 0);
        }
        for (a, b) in self.b.iter_mut().zip(&o.b) {
            *a += b;
        }
        self.n += o.n;
        self.sum += o.sum;
        self.max = self.max.max(o.max);
    }

    /// The value below which the share `q` (0..1) of the samples lie, estimated inside the bucket.
    fn quantile(&self, bounds: &[f64], q: f64) -> f64 {
        if self.n == 0 {
            return 0.0;
        }
        let want = q * self.n as f64;
        let mut seen = 0.0;
        for (i, &c) in self.b.iter().enumerate() {
            let c = c as f64;
            if c > 0.0 && seen + c >= want {
                let lo = if i == 0 { 0.0 } else { bounds.get(i - 1).copied().unwrap_or(self.max) };
                let hi = bounds.get(i).copied().unwrap_or(self.max).max(lo);
                return (lo + (hi - lo) * ((want - seen) / c).clamp(0.0, 1.0)).min(self.max);
            }
            seen += c;
        }
        self.max
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Day {
    #[serde(default)]
    counts: BTreeMap<String, u64>,
    #[serde(default)]
    hists: BTreeMap<String, Hist>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Unix seconds.
    pub t: i64,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    #[serde(default)]
    days: BTreeMap<String, Day>,
    #[serde(default)]
    recent: VecDeque<Event>,
}

fn prune(s: &mut Store) {
    while s.days.len() > KEEP_DAYS {
        s.days.pop_first();
    }
}

#[derive(Debug, Serialize)]
pub struct Stat {
    pub n: u64,
    pub avg: f64,
    pub p50: f64,
    pub p95: f64,
    pub max: f64,
}

#[derive(Debug, Default, Serialize)]
pub struct Reliability {
    pub attempts: u64,
    pub ok: u64,
    pub app: u64,
    pub core: u64,
    pub subscription: u64,
    pub network: u64,
    pub user: u64,
    /// Failures PrismRoute answers for (app + core), as a share of the attempts that nobody else
    /// decided: successes plus those failures. `None` until there is one.
    pub own_failure_pct: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    /// Days asked for, and the first day that actually has data.
    pub days: usize,
    pub from: Option<String>,
    pub counts: BTreeMap<String, u64>,
    pub stats: BTreeMap<String, Stat>,
    pub reliability: Reliability,
    pub recent: Vec<Event>,
    /// The latest reading of every histogram since the app started (memory, processor): what is happening now,
    /// which the percentiles over days, mostly spent in the background, hide.
    pub now: BTreeMap<String, f64>,
}

pub struct Metrics {
    path: PathBuf,
    store: Mutex<Store>,
    dirty: AtomicBool,
    on: AtomicBool,
    latest: Mutex<BTreeMap<String, f64>>,
}

/// Where the panic hook leaves its note; it must not touch the store, whose lock the panic may hold.
static PANIC_MARK: OnceLock<PathBuf> = OnceLock::new();

impl Metrics {
    pub fn open(path: PathBuf, on: bool) -> Self {
        let mut store: Store = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        prune(&mut store);
        Self { path, store: Mutex::new(store), dirty: AtomicBool::new(false), on: AtomicBool::new(on), latest: Mutex::default() }
    }

    pub fn set_on(&self, on: bool) {
        self.on.store(on, SeqCst);
    }

    /// Ensure there is an aggregate for today without inventing an event or connection.
    pub fn ensure_today(&self) {
        self.with_day(|_| {});
    }

    /// Snapshot of raw counter totals for one UTC calendar day (`YYYY-MM-DD`).
    pub fn today_counts(&self, date: &str) -> BTreeMap<String, u64> {
        let s = self.store.lock().unwrap();
        s.days.get(date).map(|d| d.counts.clone()).unwrap_or_default()
    }

    fn with_day(&self, f: impl FnOnce(&mut Day)) {
        if !self.on.load(SeqCst) {
            return;
        }
        let mut s = self.store.lock().unwrap();
        f(s.days.entry(Utc::now().format("%Y-%m-%d").to_string()).or_default());
        prune(&mut s);
        self.dirty.store(true, SeqCst);
    }

    pub fn count(&self, name: &str) {
        self.add(name, 1);
    }

    pub fn add(&self, name: &str, n: u64) {
        self.with_day(|d| *d.counts.entry(name.into()).or_default() += n);
    }

    pub fn observe(&self, name: &str, v: f64) {
        if v.is_finite() && v >= 0.0 {
            self.latest.lock().unwrap().insert(name.into(), v);
        }
        self.with_day(|d| d.hists.entry(name.into()).or_default().add(bounds(name), v));
    }

    pub fn millis(&self, name: &str, d: Duration) {
        self.observe(name, d.as_secs_f64() * 1000.0);
    }

    /// A failure of kind `kind` for the operation counted as `base` (`connect_failed.core`); the
    /// kind also goes to the recent events unless it was the user's own doing.
    pub fn failed(&self, base: &str, kind: Fail) {
        self.count(&format!("{base}.{}", kind.as_str()));
        if kind != Fail::User {
            self.event(base, kind.as_str());
        }
    }

    /// A failed connection: counted by its kind and by its code (see [`code`]); the recent events keep the code.
    pub fn connect_failed(&self, kind: Fail, code: &str) {
        self.count(&format!("{}.{}", name::CONNECT_FAILED, kind.as_str()));
        self.count(&format!("{}.{code}", name::CONNECT_ERROR));
        if kind != Fail::User {
            self.event(name::CONNECT_FAILED, code);
        }
    }

    /// Something hung (watchdog.rs): counted by what, and kept in the recent events.
    pub fn hang(&self, what: &str) {
        self.count(&format!("{}.{what}", name::HANG));
        self.event(name::HANG, what);
    }

    pub fn event(&self, kind: &str, detail: &str) {
        if !self.on.load(SeqCst) {
            return;
        }
        let mut s = self.store.lock().unwrap();
        s.recent.push_back(Event { t: Utc::now().timestamp(), kind: kind.into(), detail: detail.into() });
        while s.recent.len() > RECENT_MAX {
            s.recent.pop_front();
        }
        self.dirty.store(true, SeqCst);
    }

    /// Write the file if anything changed since the last time.
    pub fn flush(&self) {
        if !self.dirty.swap(false, SeqCst) {
            return;
        }
        let bytes = serde_json::to_vec(&*self.store.lock().unwrap());
        if let Ok(bytes) = bytes {
            let _ = write_atomic(&self.path, &bytes);
        }
    }

    pub fn clear(&self) {
        *self.store.lock().unwrap() = Store::default();
        self.dirty.store(false, SeqCst);
        let _ = std::fs::remove_file(&self.path);
    }

    fn marker(&self) -> PathBuf {
        self.path.with_file_name("session.lock")
    }

    /// A run leaves a marker while it lives. A marker found at start means the last run did not
    /// exit cleanly: with a panic noted in it that is a crash, otherwise the process was killed
    /// (power loss, Task Manager, a system shutdown), which is no proof of a bug.
    pub fn start_session(&self) {
        let marker = self.marker();
        if let Ok(old) = std::fs::read_to_string(&marker) {
            if old.contains("panic") {
                self.count(name::APP_CRASH);
                self.event("app_crash", "panic");
            } else {
                self.count(name::UNCLEAN_EXIT);
                self.event("unclean_exit", "");
            }
        }
        let _ = std::fs::write(&marker, "running");
        self.count(name::APP_START);
    }

    /// The app is leaving on purpose.
    pub fn end_session(&self) {
        let _ = std::fs::remove_file(self.marker());
        self.flush();
    }

    /// From now on a panic leaves a note in the session marker (and the usual message goes on).
    pub fn install_panic_hook(&self) {
        if PANIC_MARK.set(self.marker()).is_err() {
            return;
        }
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(path) = PANIC_MARK.get() {
                let _ = std::fs::write(path, "panic");
            }
            previous(info);
        }));
    }

    /// One day's counts and the app's 95th percentile of processor load and memory (`date` is YYYY-MM-DD in
    /// UTC), or None when nothing was counted that day.
    pub fn day_totals(&self, date: &str) -> Option<DayTotals> {
        let s = self.store.lock().unwrap();
        let d = s.days.get(date)?;
        let q = |name: &str, at: f64| d.hists.get(name).filter(|h| h.n > 0).map(|h| h.quantile(bounds(name), at));
        let (cpu, mem) = (format!("{}.app", name::CPU_PCT), format!("{}.app", name::MEMORY_MB));
        Some(DayTotals {
            counts: d.counts.clone(),
            cpu_p95: q(&cpu, 0.95),
            mem_p95: q(&mem, 0.95),
            cpu_p50: q(&cpu, 0.5),
            mem_p50: q(&mem, 0.5),
            core_mem_p95: q(&format!("{}.core", name::MEMORY_MB), 0.95),
            start_ms: q(name::APP_START_MS, 0.5),
        })
    }

    pub fn summary(&self, days: usize) -> Summary {
        let s = self.store.lock().unwrap();
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut hists: BTreeMap<String, Hist> = BTreeMap::new();
        let mut from = None;
        for (date, day) in s.days.iter().rev().take(days.max(1)) {
            from = Some(date.clone());
            for (k, v) in &day.counts {
                *counts.entry(k.clone()).or_default() += v;
            }
            for (k, h) in &day.hists {
                hists.entry(k.clone()).or_default().merge(h);
            }
        }
        let stats = hists
            .iter()
            .filter(|(_, h)| h.n > 0)
            .map(|(k, h)| {
                let b = bounds(k);
                (k.clone(), Stat { n: h.n, avg: h.sum / h.n as f64, p50: h.quantile(b, 0.5), p95: h.quantile(b, 0.95), max: h.max })
            })
            .collect();
        let get = |k: &str| counts.get(k).copied().unwrap_or(0);
        let kind = |k: &str| get(&format!("{}.{k}", name::CONNECT_FAILED));
        let mut r = Reliability {
            attempts: get(name::CONNECT_ATTEMPTS),
            ok: get(name::CONNECT_OK),
            app: kind("app"),
            core: kind("core"),
            subscription: kind("subscription"),
            network: kind("network"),
            user: kind("user"),
            own_failure_pct: None,
        };
        let own = r.app + r.core;
        if r.ok + own > 0 {
            r.own_failure_pct = Some(own as f64 * 100.0 / (r.ok + own) as f64);
        }
        let now = self.latest.lock().unwrap().clone();
        Summary { days, from, counts, stats, reliability: r, recent: s.recent.iter().cloned().collect(), now }
    }
}

/// What [`Metrics::day_totals`] gives back.
#[derive(Debug, Clone, PartialEq)]
pub struct DayTotals {
    pub counts: BTreeMap<String, u64>,
    pub cpu_p95: Option<f64>,
    pub mem_p95: Option<f64>,
    /// The app's usual load and memory (the median of the day's readings).
    pub cpu_p50: Option<f64>,
    pub mem_p50: Option<f64>,
    /// The network core's memory (mihomo), the high end of the day.
    pub core_mem_p95: Option<f64>,
    /// How long the app took from start to its first screen, the median of the day's starts.
    pub start_ms: Option<f64>,
}

/// `dir/metrics.json` next to the other files of the app.
pub fn file_in(dir: &Path) -> PathBuf {
    dir.join("metrics.json")
}
