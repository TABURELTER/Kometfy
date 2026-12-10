//! Zero-PII daily/weekly anonymous pulse (`POST /v1/pulse`).
//!
//! Tracks only the last UTC date (`YYYY-MM-DD`), ISO week (`YYYY-Www`), and the cumulative
//! today totals already acknowledged by the server, so only positive deltas leave the device.
//! Never stores or sends `install_id`, hardware identifiers, IP addresses, SIM carrier names or
//! hostnames. Usage rides along: seconds connected, with Zapret and with WARP, WARP's quota traffic, a once-a-day flag
//! per engine used, and the provider name of the subscription in use (cleaned of user names and numbers on the device).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{metrics::name, util::write_atomic};

/// Aggregate daily counts included in each pulse payload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PulseTotals {
    pub connects: u64,
    pub ok: u64,
    pub fail_net: u64,
    pub fail_core: u64,
    pub fail_app: u64,
    pub dpi_ok: u64,
    pub dpi_fail: u64,
    pub vpn_s: u64,
    pub zapret_s: u64,
    pub warp_s: u64,
    pub warp_bytes: u64,
}

impl PulseTotals {
    /// Extract pulse counters from `Metrics::today_counts`.
    pub fn from_counts(counts: &BTreeMap<String, u64>) -> Self {
        let get = |k: &str| counts.get(k).copied().unwrap_or(0);
        Self {
            connects: get(name::CONNECT_ATTEMPTS),
            ok: get(name::CONNECT_OK),
            fail_net: get(&format!("{}.network", name::CONNECT_FAILED)),
            fail_core: get(&format!("{}.core", name::CONNECT_FAILED)),
            fail_app: get(&format!("{}.app", name::CONNECT_FAILED)),
            dpi_ok: get(name::DPI_OK),
            dpi_fail: get(name::DPI_FAIL),
            vpn_s: get(name::USE_VPN_S),
            zapret_s: get(name::USE_ZAPRET_S),
            warp_s: get(name::USE_WARP_S),
            warp_bytes: get(name::WARP_BYTES),
        }
    }

    pub fn saturating_sub(&self, prev: &Self) -> Self {
        Self {
            connects: self.connects.saturating_sub(prev.connects),
            ok: self.ok.saturating_sub(prev.ok),
            fail_net: self.fail_net.saturating_sub(prev.fail_net),
            fail_core: self.fail_core.saturating_sub(prev.fail_core),
            fail_app: self.fail_app.saturating_sub(prev.fail_app),
            dpi_ok: self.dpi_ok.saturating_sub(prev.dpi_ok),
            dpi_fail: self.dpi_fail.saturating_sub(prev.dpi_fail),
            vpn_s: self.vpn_s.saturating_sub(prev.vpn_s),
            zapret_s: self.zapret_s.saturating_sub(prev.zapret_s),
            warp_s: self.warp_s.saturating_sub(prev.warp_s),
            warp_bytes: self.warp_bytes.saturating_sub(prev.warp_bytes),
        }
    }

    /// shortcut: time of use alone never triggers a pulse (it would send one every half hour while connected); it rides
    /// along with the next one, so the last hours of a day can be lost. Upgrade if usage needs to be exact.
    pub fn has_any(&self) -> bool {
        self.connects > 0
            || self.ok > 0
            || self.fail_net > 0
            || self.fail_core > 0
            || self.fail_app > 0
            || self.dpi_ok > 0
            || self.dpi_fail > 0
    }
}

/// Non-identifying runtime context sent alongside the pulse counters.
pub struct PulseMeta<'a> {
    pub platform: &'a str,
    pub version: &'a str,
    pub mode: &'a str,
    pub dpi_engine: &'a str,
    pub net_type: &'a str,
    pub routed: &'a str,
    /// The provider name of the subscription in use (`provider_name`), or "".
    pub sub: &'a str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct PulseState {
    last_day: String,
    last_week: String,
    sent: PulseTotals,
    /// The last day the "used Zapret" / "used WARP" flag went out.
    zapret_day: String,
    warp_day: String,
}

impl PulseState {
    /// Zapret / WARP used today and the day's flag not sent yet: each counts a user of that engine once a day.
    fn engine_flags(&self, today: &str, current: PulseTotals) -> (bool, bool) {
        (current.zapret_s > 0 && self.zapret_day != today, current.warp_s > 0 && self.warp_day != today)
    }
}

/// Prepared pulse waiting for HTTP confirmation before advancing local watermarks.
#[derive(Debug, Clone)]
pub struct PreparedPulse {
    pub day: String,
    pub iso_week: String,
    pub current: PulseTotals,
    pub has_deltas: bool,
    pub body: Value,
    zapret_flag: bool,
    warp_flag: bool,
}

/// Persistent tracker ensuring `d=1`/`w=1` and each delta are counted at most once per period.
pub struct PulseTracker {
    path: PathBuf,
    state: Mutex<PulseState>,
}

impl PulseTracker {
    pub fn new(path: PathBuf) -> Self {
        let state = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self { path, state: Mutex::new(state) }
    }

    /// True if there is either an unsent daily/weekly flag or positive counter deltas for today.
    pub fn has_pending(&self, today: &str, iso_week: &str, current: PulseTotals) -> bool {
        let st = self.state.lock().unwrap();
        let new_day = st.last_day != today;
        let new_week = st.last_week != iso_week;
        let deltas = if new_day { current } else { current.saturating_sub(&st.sent) };
        new_day || new_week || deltas.has_any() || st.engine_flags(today, current) != (false, false)
    }

    /// Build the `/v1/pulse` JSON body if anything changed since the last committed pulse.
    pub fn prepare(
        &self,
        today: &str,
        iso_week: &str,
        current: PulseTotals,
        meta: PulseMeta<'_>,
    ) -> Option<PreparedPulse> {
        let st = self.state.lock().unwrap();
        let new_day = st.last_day != today;
        let new_week = st.last_week != iso_week;
        let d = u8::from(new_day);
        let w = u8::from(new_week);
        let deltas = if new_day { current } else { current.saturating_sub(&st.sent) };
        let (zapret_flag, warp_flag) = st.engine_flags(today, current);
        let has_deltas = deltas.has_any() || zapret_flag || warp_flag;
        if d == 0 && w == 0 && !has_deltas {
            return None;
        }
        let body = json!({
            "day": today,
            "platform": meta.platform,
            "version": meta.version,
            "mode": meta.mode,
            "dpi_engine": meta.dpi_engine,
            "d": d,
            "w": w,
            "dz": u8::from(zapret_flag),
            "dw": u8::from(warp_flag),
            "sub": meta.sub,
            "net": {
                "type": meta.net_type,
                "routed": meta.routed,
            },
            "c": {
                "connects": deltas.connects,
                "ok": deltas.ok,
                "fail_net": deltas.fail_net,
                "fail_core": deltas.fail_core,
                "fail_app": deltas.fail_app,
                "dpi_ok": deltas.dpi_ok,
                "dpi_fail": deltas.dpi_fail,
                "vpn_s": deltas.vpn_s,
                "zapret_s": deltas.zapret_s,
                "warp_s": deltas.warp_s,
                "warp_mb": deltas.warp_bytes / (1024 * 1024),
            }
        });
        Some(PreparedPulse {
            day: today.to_string(),
            iso_week: iso_week.to_string(),
            current,
            has_deltas,
            body,
            zapret_flag,
            warp_flag,
        })
    }

    /// Persist `today`, `iso_week`, and the committed cumulative baseline after a 2xx response.
    pub fn commit(&self, prepared: &PreparedPulse) {
        let mut st = self.state.lock().unwrap();
        if st.last_day != prepared.day {
            st.last_day = prepared.day.clone();
            st.sent = prepared.current;
            st.sent.warp_bytes -= prepared.current.warp_bytes % (1024 * 1024);
        } else {
            st.sent.connects = st.sent.connects.max(prepared.current.connects);
            st.sent.ok = st.sent.ok.max(prepared.current.ok);
            st.sent.fail_net = st.sent.fail_net.max(prepared.current.fail_net);
            st.sent.fail_core = st.sent.fail_core.max(prepared.current.fail_core);
            st.sent.fail_app = st.sent.fail_app.max(prepared.current.fail_app);
            st.sent.dpi_ok = st.sent.dpi_ok.max(prepared.current.dpi_ok);
            st.sent.dpi_fail = st.sent.dpi_fail.max(prepared.current.dpi_fail);
            st.sent.vpn_s = st.sent.vpn_s.max(prepared.current.vpn_s);
            st.sent.zapret_s = st.sent.zapret_s.max(prepared.current.zapret_s);
            st.sent.warp_s = st.sent.warp_s.max(prepared.current.warp_s);
            // whole megabytes go out: the rest waits for the next pulse instead of being lost
            let mb = 1024 * 1024;
            let sent_bytes = st.sent.warp_bytes + (prepared.current.warp_bytes.saturating_sub(st.sent.warp_bytes) / mb) * mb;
            st.sent.warp_bytes = sent_bytes;
        }
        if prepared.zapret_flag {
            st.zapret_day = prepared.day.clone();
        }
        if prepared.warp_flag {
            st.warp_day = prepared.day.clone();
        }
        st.last_week = prepared.iso_week.clone();
        if let Ok(bytes) = serde_json::to_vec(&*st) {
            let _ = write_atomic(Path::new(&self.path), &bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta<'a>() -> PulseMeta<'a> {
        PulseMeta {
            platform: "windows",
            version: "1.1.0",
            mode: "smart",
            dpi_engine: "winws2",
            net_type: "wifi",
            routed: "direct",
            sub: "",
        }
    }

    #[test]
    fn daily_weekly_flags_and_deltas_never_leak_pii() {
        let dir = std::env::temp_dir().join(format!("kometfy-pulse-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pulse.json");
        let tracker = PulseTracker::new(path.clone());

        let day1 = "2026-12-05";
        let wk1 = "2026-W49";
        let c1 = PulseTotals { connects: 3, ok: 2, fail_net: 1, ..Default::default() };

        // First pulse of day & week sets d=1, w=1 and full counts.
        let p1 = tracker.prepare(day1, wk1, c1, meta()).expect("first pulse");
        assert_eq!(p1.body["d"], 1);
        assert_eq!(p1.body["w"], 1);
        assert_eq!(p1.body["c"]["connects"], 3);
        assert_eq!(p1.body["c"]["ok"], 2);
        assert_eq!(p1.body["c"]["fail_net"], 1);

        // Zero-PII guarantee: no install_id, carrier, hwid, subs, or IP field anywhere.
        let raw = p1.body.to_string();
        for forbidden in ["install", "carrier", "hwid", "subs", "ip"] {
            assert!(!raw.contains(forbidden), "unexpected key {forbidden} in {raw}");
        }

        tracker.commit(&p1);

        // Re-running on same day with no new deltas is skipped.
        assert!(tracker.prepare(day1, wk1, c1, meta()).is_none());

        // Same day with new connections sends d=0, w=0 and exact positive delta.
        let c2 = PulseTotals { connects: 5, ok: 4, fail_net: 1, dpi_ok: 1, ..Default::default() };
        let p2 = tracker.prepare(day1, wk1, c2, meta()).expect("delta pulse");
        assert_eq!(p2.body["d"], 0);
        assert_eq!(p2.body["w"], 0);
        assert_eq!(p2.body["c"]["connects"], 2);
        assert_eq!(p2.body["c"]["ok"], 2);
        assert_eq!(p2.body["c"]["fail_net"], 0);
        assert_eq!(p2.body["c"]["dpi_ok"], 1);
        tracker.commit(&p2);

        // Reload from disk to verify persistence: next day in same ISO week sends d=1, w=0 and fresh baseline.
        let tracker2 = PulseTracker::new(path);
        let day2 = "2026-12-06";
        let c3 = PulseTotals { connects: 1, ok: 1, ..Default::default() };
        let p3 = tracker2.prepare(day2, wk1, c3, meta()).expect("next day");
        assert_eq!(p3.body["d"], 1);
        assert_eq!(p3.body["w"], 0);
        assert_eq!(p3.body["c"]["connects"], 1);
        tracker2.commit(&p3);

        // Next ISO week resets both flags.
        let p4 = tracker2.prepare("2026-12-07", "2026-W50", PulseTotals::default(), meta()).expect("next week");
        assert_eq!(p4.body["d"], 1);
        assert_eq!(p4.body["w"], 1);
        assert_eq!(p4.body["c"]["connects"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn usage_rides_along_and_each_engine_counts_a_user_once_a_day() {
        let dir = std::env::temp_dir().join(format!("kometfy-pulse-use-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let tracker = PulseTracker::new(dir.join("pulse.json"));
        let mb = 1024 * 1024;
        let c1 = PulseTotals { zapret_s: 600, vpn_s: 600, warp_bytes: 3 * mb + 10, ..Default::default() };
        let p1 = tracker.prepare("2026-12-10", "2026-W50", c1, meta()).unwrap();
        assert_eq!(p1.body["dz"], 1);
        assert_eq!(p1.body["dw"], 0);
        assert_eq!(p1.body["c"]["zapret_s"], 600);
        assert_eq!(p1.body["c"]["warp_mb"], 3);
        tracker.commit(&p1);
        // more time of use alone sends nothing; WARP used for the first time today does
        let c2 = PulseTotals { zapret_s: 900, vpn_s: 900, warp_bytes: 3 * mb + 10, ..Default::default() };
        assert!(tracker.prepare("2026-12-10", "2026-W50", c2, meta()).is_none());
        let c3 = PulseTotals { warp_s: 30, warp_bytes: 4 * mb + 20, ..c2 };
        let p3 = tracker.prepare("2026-12-10", "2026-W50", c3, meta()).unwrap();
        assert_eq!((p3.body["dz"].as_u64(), p3.body["dw"].as_u64()), (Some(0), Some(1)));
        assert_eq!(p3.body["c"]["zapret_s"], 300);
        // the 10 bytes left over from the first pulse were not lost
        assert_eq!(p3.body["c"]["warp_mb"], 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
