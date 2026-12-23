//! Structured in-memory app log ring buffer, runtime debug level toggle, and privacy-safe
//! anonymous incident reporting (`POST /v1/incidents`).
//!
//! Unlike usage statistics (`POST /v1/stats`, which require explicit telemetry consent and carry a
//! per-install UUID), incident reports are sent **only** on real failures (startup crash, panic,
//! core/TUN failure, Zapret 2 or WarpScout fatal error) with **zero personal identifiers**:
//! - No `install_id`, no IP address, no domains, no server names, no subscription links, no keys.
//! - Every free-text field (`message`, `breadcrumbs`, `device_model`) passes through
//!   [`crate::diagnostics::scrub`] before leaving the device.
//! - A short ephemeral `dedup_hash` (salted with a random per-process seed + UTC day) prevents
//!   flooding without allowing cross-day device tracking.

use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{diagnostics, journal, util::write_atomic};

const MAX_APP_LOGS: usize = 600;
const MAX_BREADCRUMBS: usize = 25;
const MAX_PENDING_INCIDENTS: usize = 4;
const PENDING_FILE: &str = "pending-incidents.json";
/// Same fingerprint is not re-sent within 15 minutes inside one process.
const DEDUP_COOLDOWN: Duration = Duration::from_secs(15 * 60);
/// Hard cap on automatic incident reports per hour inside one process.
const MAX_PER_HOUR: usize = 12;

/// One structured log line emitted by the Rust app / Zapret 2 / WarpScout / sidecar layers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppLogEntry {
    pub time: String,
    /// `"debug"`, `"info"`, `"warning"`, `"error"`.
    pub level: String,
    /// High-level UI source bucket: `"app"`, `"zapret"`, `"warp"`, `"core"`.
    pub source: String,
    /// Short Rust module tag (`manager`, `dpi`, `warp`, `windivert`, `connect_app`, ...).
    pub module: String,
    pub msg: String,
}

/// Optional host callback invoked whenever a new [`AppLogEntry`] is recorded (e.g. Tauri emitter).
pub type LogListener = Arc<dyn Fn(&AppLogEntry) + Send + Sync>;

static DEBUG_ENABLED: AtomicBool = AtomicBool::new(false);

pub fn debug_logging_enabled() -> bool {
    DEBUG_ENABLED.load(SeqCst)
}

pub fn set_debug_logging(on: bool) -> bool {
    DEBUG_ENABLED.store(on, SeqCst);
    on
}

struct LogHub {
    ring: VecDeque<AppLogEntry>,
    listener: Option<LogListener>,
}

fn hub() -> &'static Mutex<LogHub> {
    static HUB: OnceLock<Mutex<LogHub>> = OnceLock::new();
    HUB.get_or_init(|| {
        Mutex::new(LogHub {
            ring: VecDeque::with_capacity(MAX_APP_LOGS),
            listener: None,
        })
    })
}

/// Register a live listener (called once by the host, e.g. Tauri `Manager` emitter).
pub fn set_log_listener(listener: LogListener) {
    if let Ok(mut h) = hub().lock() {
        h.listener = Some(listener);
    }
}

/// Map a Rust tracing target (`prism_connect::manager::dpi`) into a UI source bucket.
pub fn classify_source(target: &str) -> &'static str {
    let low = target.to_ascii_lowercase();
    if low.contains("zapret") || low.contains("windivert") || low.contains("::dpi") || low.ends_with("dpi") {
        "zapret"
    } else if low.contains("warp") {
        "warp"
    } else if low.contains("mihomo") || low.contains("xray") || low.contains("controller") {
        "core"
    } else {
        "app"
    }
}

/// Record a tracing event into the in-memory ring buffer and notify any live UI listener.
/// Must never log itself (called directly from the tracing subscriber layer).
pub fn record_app_log(level: &str, target: &str, msg: &str) {
    let norm_level = match level {
        "WARN" | "warn" | "warning" => "warning",
        "ERROR" | "error" | "FATAL" | "fatal" => "error",
        "DEBUG" | "debug" | "TRACE" | "trace" => "debug",
        _ => "info",
    };
    let clean_msg: String = msg
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(500)
        .collect();
    let trimmed = clean_msg.trim();
    if trimmed.is_empty() {
        return;
    }
    let entry = AppLogEntry {
        time: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        level: norm_level.to_string(),
        source: classify_source(target).to_string(),
        module: journal::module(target),
        msg: trimmed.to_string(),
    };
    let listener = {
        let Ok(mut h) = hub().lock() else { return };
        if h.ring.len() >= MAX_APP_LOGS {
            h.ring.pop_front();
        }
        h.ring.push_back(entry.clone());
        h.listener.clone()
    };
    if let Some(cb) = listener {
        cb(&entry);
    }
}

/// Return up to `limit` most recent app log lines (oldest first).
pub fn recent_app_logs(limit: usize) -> Vec<AppLogEntry> {
    let Ok(h) = hub().lock() else { return Vec::new() };
    let cap = limit.min(MAX_APP_LOGS);
    let skip = h.ring.len().saturating_sub(cap);
    h.ring.iter().skip(skip).cloned().collect()
}

/// Snapshot the last `n` breadcrumbs, strictly scrubbed for anonymous incident reporting.
/// Drops any core traffic lines (`a --> b`) so visited sites never appear. A line that repeats stands once, where it
/// was last seen, with its count: the Telegram bridge alone used to fill all the places and hide what came before.
pub fn scrubbed_breadcrumbs(n: usize) -> Vec<String> {
    let n = n.min(MAX_BREADCRUMBS);
    let mut out: Vec<(String, usize)> = Vec::new();
    for e in recent_app_logs(MAX_APP_LOGS).into_iter().rev() {
        if e.msg.contains(" --> ") {
            continue;
        }
        let scrubbed = diagnostics::scrub(&e.msg);
        let line = format!("[{}:{}] {}", e.level, e.module, scrubbed);
        let truncated: String = line.chars().take(220).collect();
        if let Some(seen) = out.iter_mut().find(|(l, _)| *l == truncated) {
            seen.1 += 1;
        } else if out.len() < n {
            out.push((truncated, 1));
        }
    }
    out.into_iter().rev().map(|(l, times)| if times > 1 { format!("{l} ×{times}") } else { l }).collect()
}

/// Extract an OS / Win32 / POSIX numeric error code from an error string (e.g. `os error 104`,
/// `win32 1072`, `errno=111`, `ECONNRESET` -> `104`).
pub fn extract_os_errno(text: &str) -> Option<i32> {
    let low = text.to_ascii_lowercase();
    for pat in ["os error ", "errno ", "errno=", "errno:", "win32 ", "error code ", "code "] {
        if let Some(idx) = low.find(pat) {
            let rest = &low[idx + pat.len()..];
            let num: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '-')
                .collect();
            if let Ok(n) = num.parse::<i32>() {
                if n != 0 {
                    return Some(n);
                }
            }
        }
    }
    // Common POSIX error mnemonics when numeric errno wasn't formatted inline.
    if low.contains("econnreset") {
        Some(104)
    } else if low.contains("econnrefused") {
        Some(111)
    } else if low.contains("etimedout") {
        Some(110)
    } else if low.contains("eaddrinuse") {
        Some(98)
    } else if low.contains("eacces") {
        Some(13)
    } else if low.contains("eperm") {
        Some(1)
    } else {
        None
    }
}

/// Anonymous, scrubbed failure/crash report sent to `POST /v1/incidents`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentReport {
    pub fingerprint: String,
    pub dedup_hash: String,
    pub code: String,
    pub stage: String,
    pub severity: String,
    pub os_errno: Option<i32>,
    pub message: String,
    pub platform: String,
    pub arch: String,
    pub app_version: String,
    pub os_version: String,
    pub device_model: String,
    pub core_version: String,
    pub mode: String,
    pub method: String,
    pub ram_gb: Option<u32>,
    pub cores: Option<u32>,
    pub breadcrumbs: Vec<String>,
}

/// Runtime context passed when constructing an [`IncidentReport`].
#[derive(Debug, Clone, Default)]
pub struct IncidentContext {
    pub core_version: String,
    pub mode: String,
    pub method: String,
    /// Optional platform override (e.g. `"openwrt"` for router builds).
    pub platform: Option<String>,
}

fn process_salt() -> &'static str {
    static SALT: OnceLock<String> = OnceLock::new();
    SALT.get_or_init(|| {
        let mut raw = [0u8; 8];
        let _ = getrandom::getrandom(&mut raw);
        raw.iter().map(|b| format!("{b:02x}")).collect()
    })
}

fn sha256_prefix16(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Sanitize a coarse device model (`SM-S911B`, `ASUS TUF`, etc.) into short plain ASCII.
fn scrub_model(raw: &str) -> String {
    let scrubbed = diagnostics::scrub(raw);
    scrubbed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '/'))
        .take(60)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Build an anonymous, scrubbed [`IncidentReport`] ready for `POST /v1/incidents`.
pub fn build_incident(
    stage: &str,
    code: &str,
    severity: &str,
    raw_message: &str,
    ctx: &IncidentContext,
) -> IncidentReport {
    // a line about a connection (`a --> b match X using Group[Server]`) names the site, the group and the server
    let raw_message = raw_message.split(" --> ").next().unwrap_or_default();
    let os_errno = extract_os_errno(raw_message);
    let message: String = diagnostics::scrub(raw_message)
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(300)
        .collect();
    let msg_shape = journal::shape(&message);
    let fp_src = format!(
        "{code}|{stage}|{}|{msg_shape}",
        os_errno.map(|n| n.to_string()).unwrap_or_default()
    );
    let fingerprint = sha256_prefix16(&fp_src);

    let dev = crate::device::info();
    let platform = ctx
        .platform
        .clone()
        .unwrap_or_else(|| {
            if crate::device::is_openwrt() {
                "openwrt".to_string()
            } else {
                std::env::consts::OS.to_string()
            }
        });
    let day = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let dedup_hash = sha256_prefix16(&format!(
        "{day}:{platform}:{}:{fingerprint}:{}",
        dev.os_version,
        process_salt()
    ));

    let norm_sev = match severity {
        "fatal" | "warn" => severity.to_string(),
        _ => "error".to_string(),
    };

    IncidentReport {
        fingerprint,
        dedup_hash,
        code: code.chars().take(48).collect(),
        stage: stage.chars().take(32).collect(),
        severity: norm_sev,
        os_errno,
        message,
        platform,
        arch: std::env::consts::ARCH.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os_version: dev.os_version.chars().take(32).collect(),
        device_model: scrub_model(&dev.model),
        core_version: ctx.core_version.chars().take(48).collect(),
        mode: ctx.mode.chars().take(16).collect(),
        method: ctx.method.chars().take(16).collect(),
        ram_gb: crate::device::ram_gb(),
        cores: std::thread::available_parallelism().ok().map(|n| n.get() as u32),
        breadcrumbs: scrubbed_breadcrumbs(MAX_BREADCRUMBS),
    }
}

struct RateGate {
    last_by_fp: HashMap<String, Instant>,
    sent_times: VecDeque<Instant>,
}

fn rate_gate() -> &'static Mutex<RateGate> {
    static GATE: OnceLock<Mutex<RateGate>> = OnceLock::new();
    GATE.get_or_init(|| {
        Mutex::new(RateGate {
            last_by_fp: HashMap::new(),
            sent_times: VecDeque::new(),
        })
    })
}

/// Returns `true` if this incident fingerprint is allowed to be sent right now (enforces
/// per-fingerprint 15-minute cooldown and 12/hour process cap).
pub fn allow_send(fingerprint: &str) -> bool {
    let now = Instant::now();
    let Ok(mut g) = rate_gate().lock() else { return false };
    while g
        .sent_times
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) > Duration::from_secs(3600))
    {
        g.sent_times.pop_front();
    }
    if g.sent_times.len() >= MAX_PER_HOUR {
        return false;
    }
    if g.last_by_fp
        .get(fingerprint)
        .is_some_and(|t| now.saturating_duration_since(*t) < DEDUP_COOLDOWN)
    {
        return false;
    }
    g.last_by_fp.insert(fingerprint.to_string(), now);
    g.sent_times.push_back(now);
    true
}

/// Queue an unsent incident on disk (`pending-incidents.json`) so panics or offline startup
/// failures are flushed on the next launch.
pub fn queue_pending(dir: &Path, report: IncidentReport) {
    let path = dir.join(PENDING_FILE);
    let mut list: Vec<IncidentReport> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if list.iter().any(|r| r.fingerprint == report.fingerprint) {
        return;
    }
    list.push(report);
    if list.len() > MAX_PENDING_INCIDENTS {
        let excess = list.len() - MAX_PENDING_INCIDENTS;
        list.drain(0..excess);
    }
    if let Ok(json) = serde_json::to_string(&list) {
        let _ = write_atomic(&path, json.as_bytes());
    }
}

/// Load and clear any pending crash/failure reports saved from an earlier run.
pub fn take_pending(dir: &Path) -> Vec<IncidentReport> {
    let path = dir.join(PENDING_FILE);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let _ = std::fs::remove_file(&path);
    serde_json::from_str(&raw).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_os_errno_from_numeric_and_symbolic_errors() {
        assert_eq!(extract_os_errno("failed to read controller: Connection reset by peer (os error 104)"), Some(104));
        assert_eq!(extract_os_errno("windivert: DeleteService returned win32 1072"), Some(1072));
        assert_eq!(extract_os_errno("socket error errno=111 on loopback"), Some(111));
        assert_eq!(extract_os_errno("peer returned ECONNRESET"), Some(104));
        assert_eq!(extract_os_errno("normal message without error code"), None);
    }

    #[test]
    fn classifies_tracing_targets_into_ui_sources() {
        assert_eq!(classify_source("prism_connect::zapret"), "zapret");
        assert_eq!(classify_source("prism_connect::manager::dpi"), "zapret");
        assert_eq!(classify_source("prism_connect::windivert"), "zapret");
        assert_eq!(classify_source("prism_connect::warp::scanner"), "warp");
        assert_eq!(classify_source("prism_connect::mihomo"), "core");
        assert_eq!(classify_source("prism_connect::manager::lifecycle"), "app");
    }

    #[test]
    fn incident_report_scrubs_sensitive_values_and_stabilizes_fingerprint() {
        record_app_log("INFO", "prism_connect::manager", "connecting to https://secret.example/sub/abc123456789012345678901234");
        record_app_log("INFO", "prism_connect::mihomo", "127.0.0.1:50000 --> secret.site.com:443 using PROXY");
        record_app_log("ERROR", "prism_connect::manager::lifecycle", "core failed on 192.168.1.10 (os error 104)");

        let ctx = IncidentContext {
            core_version: "Mihomo v1.19.34".into(),
            mode: "smart".into(),
            method: "tun".into(),
            platform: Some("android".into()),
        };
        let r1 = build_incident(
            "connect",
            "core.ipc_reset",
            "error",
            "controller read from 127.0.0.1:19097 failed: os error 104 for user C:\\Users\\Dmitry\\cfg",
            &ctx,
        );
        let r2 = build_incident(
            "connect",
            "core.ipc_reset",
            "error",
            "controller read from 127.0.0.1:28111 failed: os error 104 for user C:\\Users\\Anna\\cfg",
            &ctx,
        );

        assert_eq!(r1.os_errno, Some(104));
        assert_eq!(r1.fingerprint, r2.fingerprint, "same failure across ports/users must share fingerprint");
        assert!(!r1.message.contains("127.0.0.1"));
        assert!(!r1.message.contains("Dmitry"));
        assert!(r1.breadcrumbs.iter().all(|b| !b.contains("secret.site.com")));
        assert!(r1.breadcrumbs.iter().all(|b| !b.contains("abc123456789012345678901234")));
    }

    #[test]
    fn a_report_never_names_the_server_of_a_connection() {
        let r = build_incident(
            "core_exit",
            "core.exit",
            "fatal",
            "Core stopped unexpectedly. [TCP] mihomo --> a.example:443 match Match using Other[Somebody's VPN Netherlands]",
            &IncidentContext::default(),
        );
        assert_eq!(r.message, "Core stopped unexpectedly. [TCP] mihomo");
    }

    #[test]
    fn repeated_breadcrumbs_stand_once_with_their_count() {
        record_app_log("INFO", "prism_connect::manager", "breadcrumb before the flood");
        for _ in 0..60 {
            record_app_log("WARN", "prism_connect::tgbridge", "breadcrumb flood: the bridge lost its gateway");
        }
        let b = scrubbed_breadcrumbs(25);
        assert!(b.iter().any(|l| l.ends_with("breadcrumb before the flood")), "{b:?}");
        assert_eq!(b.iter().filter(|l| l.contains("breadcrumb flood")).count(), 1);
        assert!(b.iter().any(|l| l.ends_with("lost its gateway ×60")), "{b:?}");
    }

    #[test]
    fn pending_incidents_roundtrip_and_clear() {
        let dir = std::env::temp_dir().join(format!("prism-inc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let r = build_incident("panic", "startup.panic", "fatal", "panicked at core init", &IncidentContext::default());
        queue_pending(&dir, r.clone());
        queue_pending(&dir, r); // duplicate fingerprint ignored
        let taken = take_pending(&dir);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].code, "startup.panic");
        assert!(take_pending(&dir).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
