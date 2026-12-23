//! Kometfy's backend (docs/BACKEND.md). For everyone: the remote settings and the ads, read now and then and
//! kept on disk. Only with the user's consent from the welcome screen: the day's statistics, the ads' shown and
//! pressed counts, and remote tests, fetched from Kometfy's backend and from the VPN provider (the addresses its
//! subscription sends) and answered with what this device found.
//!
//! Whatever comes back is checked here before it is used: lists only add to the built-in ones and are capped,
//! links must be https, and an ad is shown only in the shapes the app draws.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Error, Result};


/// A line on Home for everyone, until a day or until closed (`id` changes for a new one).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Announcement {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
}

fn yes() -> bool {
    true
}

/// Active promo/key entitlement returned by `/v1/promo/redeem` and `/v1/warp/quota`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromoGrant {
    pub code: String,
    #[serde(default)]
    pub bonus_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bonus_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pro_until: Option<String>,
    #[serde(default)]
    pub stackable: bool,
    #[serde(default)]
    pub unlimited: bool,
}

/// Result of `POST /v1/promo/redeem`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoRedeemResult {
    pub ok: bool,
    pub code: String,
    pub kind: String,
    pub reward_kind: String,
    pub reward_value: u64,
    pub bonus_mb: u64,
    #[serde(default)]
    pub bonus_until: Option<String>,
    #[serde(default)]
    pub stackable: bool,
    pub unlimited: bool,
    pub pro_until: Option<String>,
    pub already_redeemed: bool,
    #[serde(default)]
    pub grants: Vec<PromoGrant>,
}

/// Result of `POST /v1/warp/quota` (cross-reinstall daily WARP usage & entitlements sync).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpQuotaSyncResult {
    pub ok: bool,
    pub day: String,
    #[serde(default)]
    pub server_unix: Option<i64>,
    pub used_bytes: u64,
    #[serde(default)]
    pub bonus_mb: u64,
    #[serde(default)]
    pub unlimited: bool,
    #[serde(default)]
    pub pro_until: Option<String>,
    #[serde(default)]
    pub grants: Vec<PromoGrant>,
}

/// Remote kill-switch and status notice for a built-in feature (`ai_access`, `games_dns`, etc.).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FeatureNotice {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl Default for FeatureNotice {
    fn default() -> Self {
        Self { enabled: true, level: None, title: None, text: None }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteSettings {
    /// Global switch controlled from the admin panel; `false` hides all ads and the placeholder slot.
    #[serde(default = "yes")]
    pub ads_enabled: bool,
    #[serde(default)]
    pub support_url: Option<String>,
    #[serde(default)]
    pub announcement: Option<Announcement>,
    /// Admin-controlled feature availability & status banners shown in Tools cards.
    #[serde(default)]
    pub features: BTreeMap<String, FeatureNotice>,
    /// Daily quota (MB) for built-in WARP (default 300 MB/day, `0` = unlimited).
    #[serde(default)]
    pub warp_daily_mb: Option<u64>,
    /// Throttled WARP speed (kbps) after daily quota is reached (default 256 kbps, `0` = disconnect).
    #[serde(default)]
    pub warp_throttle_kbps: Option<u32>,
    /// Seasonal UI theme override (`auto`, `off`, `new_year`, `halloween`, `spring`, `space`).
    #[serde(default)]
    pub holiday_theme: Option<String>,
    /// AI services sent through the AI proxy in the free mode, besides the built-in list.
    #[serde(default)]
    pub ai_sites: Vec<String>,
    /// Game domains for the gaming DNS, besides the built-in list.
    #[serde(default)]
    pub game_sites: Vec<String>,
    /// The project's Cloudflare domains for the Telegram bridge, after the user's own.
    #[serde(default)]
    pub tg_domains: Vec<String>,
    /// Extra WARP MB a day for those who send the statistics (None = the default, 400).
    #[serde(default)]
    pub warp_stats_bonus_mb: Option<u64>,
    /// Gifts for everyone between two moments: PRO, or extra WARP MB a day, with a notice in the app.
    #[serde(default)]
    pub gifts: Vec<Gift>,
}

/// A gift for every install, from the admin panel: active from `from` to `until` (Unix seconds).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Gift {
    pub id: String,
    /// `pro` (PRO for the whole time) or `mb` (extra WARP MB a day)
    pub kind: String,
    #[serde(default)]
    pub mb: u64,
    pub from: i64,
    pub until: i64,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
}

impl Gift {
    pub fn active_at(&self, unix: i64) -> bool {
        self.from <= unix && unix < self.until
    }
}

impl RemoteSettings {
    /// The PRO gifts' windows, for the quota.
    pub fn pro_gifts(&self) -> Vec<(i64, i64)> {
        self.gifts.iter().filter(|g| g.kind == "pro").map(|g| (g.from, g.until)).collect()
    }

    /// The extra WARP MB a day the gifts active at `unix` give.
    pub fn gift_mb_at(&self, unix: i64) -> u64 {
        self.gifts.iter().filter(|g| g.kind == "mb" && g.active_at(unix)).map(|g| g.mb).sum()
    }

    pub fn feature_enabled(&self, id: &str) -> bool {
        self.features.get(id).is_none_or(|f| f.enabled)
    }
}

impl Default for RemoteSettings {
    fn default() -> Self {
        Self {
            ads_enabled: true,
            support_url: None,
            announcement: None,
            features: BTreeMap::new(),
            warp_daily_mb: None,
            warp_throttle_kbps: None,
            holiday_theme: None,
            ai_sites: Vec::new(),
            game_sites: Vec::new(),
            tg_domains: Vec::new(),
            warp_stats_bonus_mb: None,
            gifts: Vec::new(),
        }
    }
}

/// An ad in the shapes the app draws (app/src/components/AdSlot.svelte). Picture fields hold full addresses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteAd {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cta: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    pub color: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<Banner>,
    pub url: String,
    #[serde(default = "one")]
    pub weight: u32,
    /// An A/B test's other variants (B, C, D), each a whole ad with its share of the shows in percent; this ad is
    /// variant A and takes the rest. The UI never sees them: `pick` keeps one variant per install.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<AdVariant>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdVariant {
    pub key: String,
    pub share: u32,
    /// Its id is "<ad>.<key>", so its shows and presses are counted apart.
    pub ad: Box<RemoteAd>,
}

/// A ready banner in a wide (computer) and a narrow (phone) size; at least one. The app shows the one that fits its
/// slot, and leaves the ad out where neither does (a desktop-only banner on a phone).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Banner {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wide: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub narrow: Option<String>,
}

fn one() -> u32 {
    1
}

/// What the backend sends at `GET /v1/config`, once checked.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RemoteDoc {
    #[serde(default)]
    pub settings: RemoteSettings,
    #[serde(default)]
    pub ads: Vec<RemoteAd>,
}

/// A remote test as the backend (or the provider) hands it out.
#[derive(Debug, Clone, Deserialize)]
pub struct Task {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub params: Value,
}

/// Where tasks come from and reports go: Kometfy's backend or the VPN provider.
#[derive(Debug, Clone, PartialEq)]
pub struct Channel {
    pub tasks: String,
    pub reports: String,
    /// The provider's channel: it may ask for its own servers' delays, and it gets an install id of its own.
    pub provider: bool,
}

#[derive(Default)]
struct State {
    doc: RemoteDoc,
    etag: Option<String>,
    /// When each piece last went out (or was fetched); None = not yet since start.
    config_at: Option<Instant>,
    stats_at: Option<Instant>,
    /// Last non-empty statistics attempt, including failures; limits retries separately from successful sends.
    stats_attempt_at: Option<Instant>,
    tasks_at: Option<Instant>,
    /// Shown and pressed per (day, ad), since the last report.
    ads: HashMap<(String, String), (u32, u32)>,
}

pub struct Remote {
    file: PathBuf,
    http: reqwest::Client,
    state: Mutex<State>,
    /// Periodic and manually requested ticks can overlap; only one may send statistics at a time.
    stats_lock: tokio::sync::Mutex<()>,
    /// What picks an A/B variant: the install id once there is one, else a random one for this run (nothing is
    /// counted without the consent anyway).
    seed: Mutex<String>,
}

/// How often each piece goes: settings and ads for everyone, statistics and tests for those who agreed.
/// The settings and ads are asked for often: the answer is a 304 from the edge unless something changed, and a change
/// (a new test, ad or setting) must reach a running app without a restart.
pub const CONFIG_EVERY: Duration = Duration::from_secs(20 * 60);
pub const STATS_EVERY: Duration = Duration::from_secs(6 * 3600);
pub const PULSE_EVERY: Duration = Duration::from_secs(4 * 3600);
pub const PULSE_RETRY_EVERY: Duration = Duration::from_secs(30 * 60);
const STATS_RETRY_EVERY: Duration = Duration::from_secs(10 * 60);
/// A new test arrives at the next config check that brings a new ETag (see `refresh`); this is for the repeated ones.
pub const TASKS_EVERY: Duration = Duration::from_secs(2 * 3600);

impl Remote {
    /// The copy kept on disk, so the ads and settings are there before the first answer (and offline).
    pub fn new(file: PathBuf) -> Self {
        let doc = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<RemoteDoc>(&b).ok()).unwrap_or_default();
        let http = reqwest::Client::builder()
            .no_proxy()
            // a DNS that answers nothing for the backend's name (AdGuard DNS, for one) no longer cuts the app off
            .dns_resolver(std::sync::Arc::new(crate::doh::Fallback))
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("Kometfy/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self { file, http, state: Mutex::new(State { doc, ..Default::default() }), stats_lock: tokio::sync::Mutex::new(()), seed: Mutex::new(uuid::Uuid::new_v4().to_string()) }
    }

    /// The settings and the ads as the UI shows them: one variant of each A/B test, the same every time.
    pub fn doc(&self) -> RemoteDoc {
        pick(&self.state.lock().unwrap().doc, &self.seed.lock().unwrap())
    }

    #[cfg(test)]
    pub fn set_doc_for_test(&self, doc: RemoteDoc) {
        self.state.lock().unwrap().doc = doc;
    }

    pub fn set_seed(&self, install: &str) {
        if !install.is_empty() {
            *self.seed.lock().unwrap() = install.to_string();
        }
    }

    /// The client the backend calls go through (direct, never through a proxy).
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn due(&self, what: &str, every: Duration) -> bool {
        let s = self.state.lock().unwrap();
        let at = match what {
            "config" => s.config_at,
            "stats" => s.stats_at,
            _ => s.tasks_at,
        };
        at.is_none_or(|t| t.elapsed() >= every)
    }

    fn mark(&self, what: &str) {
        let mut s = self.state.lock().unwrap();
        let now = Some(Instant::now());
        match what {
            "config" => s.config_at = now,
            "stats" => { s.stats_at = now; s.stats_attempt_at = None; }
            _ => s.tasks_at = now,
        }
    }

    /// `GET /v1/config?p=<platform>` with the last ETag. Returns whether anything changed.
    pub async fn refresh(&self, base: &str, platform: &str) -> Result<bool> {
        self.mark("config");
        let etag = self.state.lock().unwrap().etag.clone();
        let mut req = self.http.get(format!("{base}/v1/config")).query(&[("p", platform)]);
        if let Some(e) = &etag {
            req = req.header("if-none-match", e);
        }
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(false);
        }
        if !resp.status().is_success() {
            return Err(Error::msg(format!("backend answered {}", resp.status())));
        }
        let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
        let raw: Value = resp.json().await?;
        let doc = checked(&raw, base);
        let mut s = self.state.lock().unwrap();
        s.etag = etag;
        // a new ETag: the settings, the ads or the server's `rev` changed, and a test created or changed in the admin
        // panel bumps `rev`, so the tests are asked for at this tick, not hours later
        s.tasks_at = None;
        if s.doc == doc {
            return Ok(false);
        }
        s.doc = doc.clone();
        drop(s);
        let _ = crate::util::write_atomic(&self.file, serde_json::to_vec_pretty(&doc)?.as_slice());
        Ok(true)
    }

    /// An ad was shown or pressed (the UI tells); counted until the next report. An A/B variant is "<ad>.<b|c|d>".
    pub fn count_ad(&self, id: &str, click: bool) {
        let (ad, variant) = id.split_once('.').unwrap_or((id, "a"));
        if ad.is_empty() || ad.len() > 40 || !ad.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || !matches!(variant, "a" | "b" | "c" | "d") {
            return;
        }
        let day = today();
        let mut s = self.state.lock().unwrap();
        if s.ads.len() > 200 {
            return;
        }
        let e = s.ads.entry((day, id.to_string())).or_default();
        if click {
            e.1 += 1;
        } else {
            e.0 += 1;
        }
    }

    /// `POST /v1/ads`: the counts since the last report, one request per day. Counts that did not get through
    /// are kept for the next time.
    pub async fn send_ads(&self, base: &str, platform: &str) -> Result<()> {
        let taken = std::mem::take(&mut self.state.lock().unwrap().ads);
        let mut by_day: HashMap<String, Vec<Value>> = HashMap::new();
        for ((day, ad), (imp, clk)) in &taken {
            by_day.entry(day.clone()).or_default().push(json!({ "ad": ad, "imp": imp, "clk": clk }));
        }
        for (day, items) in by_day {
            let sent = self.post(&format!("{base}/v1/ads"), &json!({ "platform": platform, "day": day, "items": items })).await;
            if let Err(e) = sent {
                let mut s = self.state.lock().unwrap();
                for ((d, ad), v) in taken.iter().filter(|((d, _), _)| *d == day) {
                    let e2 = s.ads.entry((d.clone(), ad.clone())).or_default();
                    e2.0 += v.0;
                    e2.1 += v.1;
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// `POST /v1/stats`: one body per day (yesterday's final totals and today's so far).
    pub async fn send_stats(&self, base: &str, bodies: &[Value]) -> Result<()> {
        if bodies.is_empty() {
            return Ok(());
        }
        let Ok(_guard) = self.stats_lock.try_lock() else { return Ok(()) };
        {
            let mut s = self.state.lock().unwrap();
            if s.stats_at.is_some_and(|t| t.elapsed() < STATS_EVERY)
                || s.stats_attempt_at.is_some_and(|t| t.elapsed() < STATS_RETRY_EVERY)
            {
                return Ok(());
            }
            s.stats_attempt_at = Some(Instant::now());
        }
        for b in bodies {
            self.post(&format!("{base}/v1/stats"), b).await?;
        }
        self.mark("stats");
        Ok(())
    }

    /// The tasks a channel has for this install. `net`: the link, the mode, the SIM's operator and whether this
    /// request goes through the VPN, so a task aimed at an operator or a link finds its installs.
    pub async fn tasks(&self, ch: &Channel, install: &str, platform: &str, version: &str, net: &[(&str, String)]) -> Result<Vec<Task>> {
        let resp = self.http.get(&ch.tasks).query(&[("i", install), ("p", platform), ("v", version)]).query(net).send().await?;
        if !resp.status().is_success() {
            return Err(Error::msg(format!("tasks: {}", resp.status())));
        }
        let v: Value = resp.json().await?;
        let list: Vec<Task> = serde_json::from_value(v.get("tasks").cloned().unwrap_or(Value::Array(vec![]))).unwrap_or_default();
        // a handful per round: a test runs on the user's own network and time
        Ok(list.into_iter().filter(|t| !t.id.is_empty() && t.id.len() <= 80).take(5).collect())
    }

    /// `GET /v1/catalog`: the provider catalog in its order for this network. `routed` is "vpn" when the request goes
    /// through the person's VPN, so the server does not take the VPN server's network for theirs.
    pub async fn catalog(&self, base: &str, routed: &str) -> Result<Value> {
        let resp = self.http.get(format!("{base}/v1/catalog")).query(&[("routed", routed)]).send().await?;
        if !resp.status().is_success() {
            return Err(Error::msg(format!("catalog: {}", resp.status())));
        }
        Ok(resp.json().await?)
    }

    pub fn tasks_done(&self) {
        self.mark("tasks");
    }

    /// Everything is due again at the next tick (the local control API's `POST /v1/remote`).
    pub fn force(&self) {
        let mut s = self.state.lock().unwrap();
        s.config_at = None;
        s.stats_at = None;
        // Do not erase an in-flight attempt: if it fails, automatic ticks still respect retry backoff.
        if self.stats_lock.try_lock().is_ok() {
            s.stats_attempt_at = None;
        }
        s.tasks_at = None;
    }

    pub async fn report(&self, ch: &Channel, body: &Value) -> Result<()> {
        self.post(&ch.reports, body).await
    }

    /// `POST /v1/incidents`: send an anonymous, scrubbed failure/crash report.
    pub async fn send_incident(&self, base: &str, report: &crate::incidents::IncidentReport) -> Result<()> {
        let body = serde_json::to_value(report)?;
        self.post(&format!("{base}/v1/incidents"), &body).await
    }

    /// `POST /v1/pulse`: send zero-PII daily/weekly active counts and coarse connection/DPI counters.
    /// `POST /v1/diagnostics`: a diagnostics report the person chose to send; the answer is the code they quote to
    /// support, by which the report is found in the admin panel.
    pub async fn upload_diagnostics(&self, base: &str, body: &Value) -> Result<String> {
        let resp = self.http.post(format!("{base}/v1/diagnostics")).json(body).send().await?;
        if !resp.status().is_success() {
            return Err(Error::msg(format!("diagnostics upload: {}", resp.status())));
        }
        let v: Value = resp.json().await?;
        v["code"].as_str().map(str::to_string).ok_or_else(|| Error::msg("diagnostics upload: no code in the answer"))
    }

    pub async fn send_pulse(&self, base: &str, body: &Value) -> Result<()> {
        self.post(&format!("{base}/v1/pulse"), body).await
    }

    /// `POST /v1/promo/redeem`: validate a promo code or personal PRO key.
    pub async fn redeem_promo(
        &self,
        base: &str,
        code: &str,
        device_hash: &str,
        platform: &str,
    ) -> Result<PromoRedeemResult> {
        let resp = self
            .http
            .post(format!("{base}/v1/promo/redeem"))
            .json(&json!({
                "code": code.trim().to_uppercase(),
                "device_hash": device_hash,
                "platform": platform,
            }))
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if let Some(msg) = v["error"].as_str() {
                    return Err(Error::msg(msg.to_string()));
                }
            }
            return Err(Error::msg(format!("promo/redeem: {status}")));
        }
        serde_json::from_str(&text).map_err(|e| Error::msg(format!("bad promo response: {e}")))
    }

    /// `POST /v1/warp/quota`: sync daily WARP bytes (monotonically MAX) and active grants by salted HWID hash.
    pub async fn sync_warp_quota(
        &self,
        base: &str,
        device_hash: &str,
        day: &str,
        used_bytes: u64,
    ) -> Result<WarpQuotaSyncResult> {
        let resp = self
            .http
            .post(format!("{base}/v1/warp/quota"))
            .timeout(Duration::from_secs(4))
            // `day` (MSK) tells the server which day these bytes belong to: it drops them when that is not its today
            .json(&json!({
                "device_hash": device_hash,
                "day": day,
                "used_bytes": used_bytes,
            }))
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(Error::msg(format!("warp/quota: {status}")));
        }
        serde_json::from_str(&text).map_err(|e| Error::msg(format!("bad warp quota response: {e}")))
    }

    async fn post(&self, url: &str, body: &Value) -> Result<()> {
        let resp = self.http.post(url).json(body).send().await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(Error::msg(format!("{url}: {}", resp.status())))
        }
    }
}

pub fn today() -> String {
    chrono::Utc::now().format("%Y-%m-%d").to_string()
}

pub fn yesterday() -> String {
    (chrono::Utc::now() - chrono::Duration::days(1)).format("%Y-%m-%d").to_string()
}

/// The backend's address from the settings: empty for the one the app build supplies (`builtin`, none in the open
/// core), else https, or http to this device (a local `wrangler dev`).
pub fn base_url(setting: &str) -> Option<String> {
    let own = setting.trim().is_empty().then(crate::builtin::backend);
    let s = own.as_deref().unwrap_or(setting).trim().trim_end_matches('/');
    let local = ["http://127.0.0.1:", "http://localhost:"].iter().any(|p| s.starts_with(p));
    (s.starts_with("https://") || local).then(|| s.to_string()).filter(|s| s.len() <= 200 && !s.contains(char::is_whitespace))
}

/// A stable 0–99 for a seed and an ad: which A/B variant this install sees.
fn bucket(seed: &str, ad: &str) -> u32 {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("{seed}:{ad}").as_bytes());
    ((u32::from(h[0]) << 8) | u32::from(h[1])) % 100
}

/// The doc with one variant of each A/B test: B, C, D by their shares, A for the rest.
pub fn pick(doc: &RemoteDoc, seed: &str) -> RemoteDoc {
    let ads = doc
        .ads
        .iter()
        .map(|a| {
            let base = a.id.split_once('.').map_or(a.id.as_str(), |(id, _)| id);
            let b = bucket(seed, base);
            let mut acc = 0;
            for v in &a.variants {
                acc += v.share;
                if b < acc {
                    let mut x = (*v.ad).clone();
                    x.weight = a.weight;
                    return x;
                }
            }
            RemoteAd { variants: vec![], ..a.clone() }
        })
        .collect();
    RemoteDoc { settings: doc.settings.clone(), ads }
}

/// An install id for the VPN provider's channel: derived from the install's own, different for every provider,
/// so the two channels cannot be matched by it.
pub fn provider_install_id(install: &str, provider_url: &str) -> String {
    use sha2::{Digest, Sha256};
    let host = reqwest::Url::parse(provider_url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    let h = Sha256::digest(format!("kometfy-provider:{host}:{install}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(b).to_string()
}

/// The gifts of the backend's settings: `from` and `until` as RFC 3339 moments ("2026-12-31T10:00:00+03:00").
fn gifts(v: Option<&Value>) -> Vec<Gift> {
    let text = |v: &Value, max: usize| v.as_str().map(|t| t.chars().filter(|c| !c.is_control()).take(max).collect::<String>()).filter(|t| !t.trim().is_empty());
    let when = |v: &Value| v.as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).map(|d| d.timestamp());
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|g| {
            let id = g["id"].as_str().filter(|i| !i.is_empty() && i.len() <= 40 && i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))?.to_string();
            let kind = g["kind"].as_str().filter(|k| matches!(*k, "pro" | "mb"))?.to_string();
            let (from, until) = (when(&g["from"])?, when(&g["until"])?);
            let mb = g["mb"].as_u64().unwrap_or(0).min(100_000);
            (until > from && (kind == "pro" || mb > 0)).then(|| Gift { id, kind, mb, from, until, title: text(&g["title"], 60), text: text(&g["text"], 240) })
        })
        .take(10)
        .collect()
}

/// The backend's answer, as far as the app can trust it.
pub fn checked(raw: &Value, base: &str) -> RemoteDoc {
    let s = raw.get("settings").cloned().unwrap_or(Value::Null);
    let domains = |key: &str, max: usize| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for d in s.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(|v| v.as_str()).filter_map(crate::zapret::clean_domain) {
            if out.len() < max && !out.contains(&d) {
                out.push(d);
            }
        }
        out
    };
    let https = |v: Option<&Value>| v.and_then(Value::as_str).filter(|u| u.starts_with("https://") && u.len() <= 500 && !u.contains(char::is_whitespace)).map(str::to_string);
    let text = |v: Option<&Value>, max: usize| v.and_then(Value::as_str).map(|t| t.chars().filter(|c| !c.is_control()).take(max).collect::<String>()).filter(|t| !t.trim().is_empty());
    let announcement = s.get("announcement").and_then(|a| {
        Some(Announcement {
            id: text(a.get("id"), 40)?,
            text: text(a.get("text"), 140)?,
            url: https(a.get("url")),
            until: text(a.get("until"), 10).filter(|d| d.len() == 10),
        })
    });
    let ads_enabled = s.get("ads_enabled").and_then(Value::as_bool).unwrap_or(true);
    let mut features = BTreeMap::new();
    if let Some(obj) = s.get("features").and_then(Value::as_object) {
        const ALLOWED_FEATURES: &[&str] = &["ai_access", "games_dns", "adblock", "zapret", "tg_bridge", "warp", "catalog"];
        for (id, raw_f) in obj {
            if !ALLOWED_FEATURES.contains(&id.as_str()) {
                continue;
            }
            let Some(fobj) = raw_f.as_object() else { continue };
            let enabled = fobj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let level = fobj
                .get("level")
                .and_then(Value::as_str)
                .filter(|l| matches!(*l, "down" | "warn" | "info"))
                .map(str::to_string);
            let title = text(fobj.get("title"), 80).map(|t| t.trim().to_string());
            let notice_text = text(fobj.get("text"), 240).map(|t| t.trim().to_string());
            features.insert(
                id.clone(),
                FeatureNotice {
                    enabled,
                    level,
                    title,
                    text: notice_text,
                },
            );
        }
    }
    let warp_daily_mb = s.get("warp_daily_mb").and_then(Value::as_u64).map(|n| n.min(100_000));
    let warp_throttle_kbps = s
        .get("warp_throttle_kbps")
        .and_then(Value::as_u64)
        .map(|n| n.min(10_000) as u32);
    let holiday_theme = s
        .get("holiday_theme")
        .and_then(Value::as_str)
        .filter(|h| matches!(*h, "auto" | "off" | "new_year" | "halloween" | "spring" | "space"))
        .map(str::to_string);
    let settings = RemoteSettings {
        ads_enabled,
        support_url: https(s.get("support_url")),
        announcement,
        features,
        warp_daily_mb,
        warp_throttle_kbps,
        holiday_theme,
        ai_sites: domains("ai_sites", 200),
        game_sites: domains("game_sites", 100),
        tg_domains: domains("tg_domains", 5),
        warp_stats_bonus_mb: s.get("warp_stats_bonus_mb").and_then(Value::as_u64).map(|n| n.min(100_000)),
        gifts: gifts(s.get("gifts")),
    };
    let color = |v: Option<&Value>| v.and_then(Value::as_str).filter(|c| c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit())).map(str::to_string);
    let asset = |v: Option<&Value>| v.and_then(Value::as_str).filter(|k| k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit())).map(|k| format!("{base}/v1/assets/{k}"));
    let face = |a: &Value, id: String| -> Option<RemoteAd> {
        let banner = a
            .get("banner")
            .map(|b| Banner { wide: asset(b.get("wide")), narrow: asset(b.get("narrow")) })
            .filter(|b| b.wide.is_some() || b.narrow.is_some());
        let button = a.get("button").filter(|b| b.is_object()).map(|b| {
            json!({
                "bg": color(b.get("bg")),
                "fg": color(b.get("fg")),
                "outline": b.get("outline").and_then(Value::as_bool).unwrap_or(false),
            })
        });
        Some(RemoteAd {
            id,
            name: text(a.get("name"), 40)?,
            text: text(a.get("text"), 90),
            promo: text(a.get("promo"), 24),
            cta: text(a.get("cta"), 20),
            icon: text(a.get("icon"), 20).filter(|i| i.chars().all(|c| c.is_ascii_lowercase() || c == '-')),
            color: color(a.get("color"))?,
            bg: asset(a.get("bg")),
            button,
            banner,
            url: https(a.get("url"))?,
            weight: a.get("weight").and_then(Value::as_u64).map(|w| w.clamp(1, 100) as u32).unwrap_or(1),
            variants: vec![],
        })
    };
    let ads = if !ads_enabled {
        Vec::new()
    } else {
        raw
            .get("ads")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(20)
            .filter_map(|a| {
                let base_id = text(a.get("id"), 40).filter(|i| i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))?;
                // When variant A is filtered out for this platform, the backend serves the matching variant
                // as primary with `"variant": "b"|"c"|"d"` so counts still attribute to that variant.
                let primary_variant = a.get("variant").and_then(Value::as_str).filter(|k| matches!(*k, "b" | "c" | "d"));
                let primary_id = match primary_variant {
                    Some(k) => format!("{base_id}.{k}"),
                    None => base_id.clone(),
                };
                let mut ad = face(a, primary_id)?;
                // B, C, D with their shares; the primary keeps at least 1%
                let mut total = 0;
                for v in a.get("variants").and_then(Value::as_array).into_iter().flatten().take(3) {
                    let key = v.get("key").and_then(Value::as_str).filter(|k| matches!(*k, "b" | "c" | "d"));
                    let share = v.get("share").and_then(Value::as_u64).filter(|s| (1..=99).contains(s)).map(|s| s as u32);
                    let (Some(key), Some(share)) = (key, share) else { continue };
                    if primary_variant == Some(key) || total + share > 99 || ad.variants.iter().any(|x| x.key == key) {
                        continue;
                    }
                    if let Some(face) = face(v, format!("{base_id}.{key}")) {
                        total += share;
                        ad.variants.push(AdVariant { key: key.to_string(), share, ad: Box::new(face) });
                    }
                }
                Some(ad)
            })
            .collect()
    };
    RemoteDoc { settings, ads }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn statistics_retry_after_failure_but_not_empty_or_concurrently() {
        use std::sync::{atomic::{AtomicUsize, Ordering}, Arc};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::oneshot;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = requests.clone();
        let (started, wait_started) = oneshot::channel();
        let (release, wait_release) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut first = Some((started, wait_release));
            for code in [503, 204, 503, 204, 204, 204] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                assert!(socket.read(&mut buf).await.unwrap() > 0);
                server_requests.fetch_add(1, Ordering::SeqCst);
                if let Some((started, release)) = first.take() {
                    let _ = started.send(());
                    release.await.unwrap();
                }
                let status = if code == 204 { "204 No Content" } else { "503 Service Unavailable" };
                socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            }
        });
        let r = Arc::new(Remote::new(std::env::temp_dir().join("kometfy-stats-retry-test.json")));
        let bodies = vec![json!({"day": "first"}), json!({"day": "second"})];
        r.send_stats(&base, &[]).await.unwrap();
        assert!(r.due("stats", STATS_EVERY));
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        let first = { let r = r.clone(); let base = base.clone(); let body = bodies[0].clone();
            tokio::spawn(async move { r.send_stats(&base, &[body]).await }) };
        wait_started.await.unwrap();
        // An overlapping tick cannot start another HTTP request, even after a manual force.
        r.force();
        r.send_stats(&base, &bodies).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        release.send(()).unwrap();
        assert!(first.await.unwrap().is_err());

        // A failed send is still due, but automatic retries are bounded to one every ten minutes.
        assert!(r.due("stats", STATS_EVERY));
        r.send_stats(&base, &bodies).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        // Explicit force preserves the existing manual retry behavior. A partial failure stays due.
        r.force();
        assert!(r.send_stats(&base, &bodies).await.is_err());
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        assert!(r.due("stats", STATS_EVERY));
        r.state.lock().unwrap().stats_attempt_at = Instant::now().checked_sub(STATS_RETRY_EVERY);
        r.send_stats(&base, &bodies).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 5);
        assert!(!r.due("stats", STATS_EVERY));
        r.send_stats(&base, &bodies).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 5);
        r.force();
        r.send_stats(&base, &bodies[..1]).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 6);
        server.await.unwrap();
    }

    #[test]
    fn gifts_and_the_statistics_bonus_are_read_and_bad_ones_dropped() {
        let raw = json!({ "settings": {
            "warp_stats_bonus_mb": 400,
            "gifts": [
                { "id": "ny-2027", "kind": "pro", "from": "2026-12-31T10:00:00+03:00", "until": "2027-01-12T00:01:00+03:00", "title": "С Новым годом!" },
                { "id": "mb-1", "kind": "mb", "mb": 1024, "from": "2027-02-01T00:00:00+03:00", "until": "2027-02-02T00:00:00+03:00" },
                { "id": "bad", "kind": "pro", "from": "2027-01-02T00:00:00Z", "until": "2027-01-01T00:00:00Z" },
                { "id": "no-mb", "kind": "mb", "from": "2027-01-01T00:00:00Z", "until": "2027-01-02T00:00:00Z" },
                { "id": "odd kind", "kind": "pro", "from": "2027-01-01T00:00:00Z", "until": "2027-01-02T00:00:00Z" }
            ]
        }});
        let s = checked(&raw, "https://api.example.com").settings;
        assert_eq!(s.warp_stats_bonus_mb, Some(400));
        assert_eq!(s.gifts.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(), ["ny-2027", "mb-1"]);
        // 31.12.2026 10:00 MSK = 07:00 UTC
        let ny = &s.gifts[0];
        assert_eq!(ny.from, 1798700400);
        assert!(ny.active_at(1798700400) && !ny.active_at(1798700399) && !ny.active_at(ny.until));
        assert_eq!(s.pro_gifts(), vec![(ny.from, ny.until)]);
        assert_eq!(s.gift_mb_at(s.gifts[1].from), 1024);
        assert_eq!(s.gift_mb_at(ny.from), 0);
    }

    #[tokio::test]
    async fn a_new_config_rev_asks_for_the_tests_at_once() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            // the same settings twice, only the server's rev differs (a test was created); then nothing new
            for (status, etag, body) in [("200 OK", "a", r#"{"settings":{},"ads":[],"rev":1}"#), ("200 OK", "b", r#"{"settings":{},"ads":[],"rev":2}"#), ("304 Not Modified", "b", "")] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                assert!(socket.read(&mut buf).await.unwrap() > 0);
                let head = format!("HTTP/1.1 {status}\r\nETag: \"{etag}\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(head.as_bytes()).await.unwrap();
            }
        });
        let r = Remote::new(std::env::temp_dir().join("kometfy-rev-test.json"));
        r.refresh(&base, "android").await.unwrap();
        r.tasks_done();
        assert!(!r.due("tasks", TASKS_EVERY));
        // settings unchanged, but a new ETag: the tests are due now
        assert!(!r.refresh(&base, "android").await.unwrap());
        assert!(r.due("tasks", TASKS_EVERY));
        r.tasks_done();
        r.refresh(&base, "android").await.unwrap();
        assert!(!r.due("tasks", TASKS_EVERY));
        server.await.unwrap();
    }

    #[test]
    fn an_ab_test_shows_one_variant_per_install_by_its_share() {
        let ad = |text: &str| json!({ "name": "VPN", "text": text, "color": "#8f9bff", "url": "https://example.com/" });
        let mut a = ad("A");
        a["id"] = json!("vpn-1a2b3c");
        a["variants"] = json!([
            { "key": "b", "share": 30, "name": "VPN", "text": "B", "color": "#8f9bff", "url": "https://example.com/b" },
            { "key": "x", "share": 10, "name": "VPN", "text": "X", "color": "#8f9bff", "url": "https://example.com/x" },
            { "key": "c", "share": 90, "name": "VPN", "text": "C", "color": "#8f9bff", "url": "https://example.com/c" }
        ]);
        let doc = checked(&json!({ "ads": [a] }), "https://backend.example");
        // an unknown key and a share past 99% are left out
        assert_eq!(doc.ads[0].variants.iter().map(|v| v.key.as_str()).collect::<Vec<_>>(), ["b"]);
        let seen: Vec<String> = (0..1000).map(|i| pick(&doc, &format!("install-{i}")).ads[0].id.clone()).collect();
        let b = seen.iter().filter(|id| id.as_str() == "vpn-1a2b3c.b").count();
        assert!((240..360).contains(&b), "{b} of 1000 saw B");
        assert!(seen.iter().all(|id| id == "vpn-1a2b3c" || id == "vpn-1a2b3c.b"));
        // the same install, the same variant
        assert_eq!(pick(&doc, "one").ads[0].id, pick(&doc, "one").ads[0].id);
        assert!(pick(&doc, "one").ads[0].variants.is_empty());

        // When variant A is filtered out on a platform (e.g. A is Android-only, B is Windows-only),
        // the backend sends B as the primary with `"variant": "b"` so stats still attribute to B.
        let win_only = json!({
            "ads": [{
                "id": "vpn-1a2b3c",
                "variant": "b",
                "name": "VPN",
                "text": "Windows B",
                "color": "#8f9bff",
                "url": "https://example.com/b"
            }]
        });
        let doc_win = checked(&win_only, "https://backend.example");
        assert_eq!(doc_win.ads.len(), 1);
        assert_eq!(doc_win.ads[0].id, "vpn-1a2b3c.b");
        assert_eq!(pick(&doc_win, "win-install").ads[0].id, "vpn-1a2b3c.b");
    }

    #[test]
    fn only_what_the_app_can_trust_gets_through() {
        let key = "a".repeat(64);
        let raw = json!({
            "settings": {
                "support_url": "http://plain.example",
                "announcement": { "id": "a1", "text": "Новая версия", "url": "javascript:alert(1)" },
                "ai_sites": ["deepseek.com", "Not A Domain", "https://perplexity.ai/x", "deepseek.com"],
                "tg_domains": ["a.com", "b.com", "c.com", "d.com", "e.com", "f.com"],
                "unknown": 1
            },
            "ads": [
                { "id": "ok-1", "name": "Звёздный", "color": "#8f9bff", "url": "https://example.com", "bg": key, "weight": 500 },
                { "id": "bad url", "name": "X", "color": "#000000", "url": "https://example.com" },
                { "id": "no-https", "name": "X", "color": "#000000", "url": "http://example.com" },
                { "id": "bad-color", "name": "X", "color": "red", "url": "https://example.com" }
            ]
        });
        let d = checked(&raw, "https://backend.example");
        assert_eq!(d.settings.support_url, None);
        let a = d.settings.announcement.unwrap();
        assert_eq!((a.id.as_str(), a.url), ("a1", None));
        assert_eq!(d.settings.ai_sites, vec!["deepseek.com", "perplexity.ai"]);
        assert_eq!(d.settings.tg_domains.len(), 5);
        assert_eq!(d.ads.len(), 1);
        assert_eq!(d.ads[0].bg.as_deref(), Some(format!("https://backend.example/v1/assets/{key}").as_str()));
        assert_eq!(d.ads[0].weight, 100);
    }

    #[test]
    fn a_banner_may_come_in_one_size_and_a_bad_size_is_dropped() {
        let key = "b".repeat(64);
        let ad = |banner: Value| json!({ "ads": [{ "id": "x", "name": "X", "color": "#000000", "url": "https://example.com", "banner": banner }] });
        let d = checked(&ad(json!({ "wide": key })), "https://backend.example");
        let b = d.ads[0].banner.as_ref().unwrap();
        assert_eq!((b.wide.as_deref(), b.narrow.as_deref()), (Some(format!("https://backend.example/v1/assets/{key}").as_str()), None));
        // a size that is not a picture's key is dropped; no size at all is no banner
        let d = checked(&ad(json!({ "wide": "../etc", "narrow": key })), "https://backend.example");
        assert!(d.ads[0].banner.as_ref().unwrap().wide.is_none());
        let d = checked(&ad(json!({ "wide": "nope" })), "https://backend.example");
        assert!(d.ads[0].banner.is_none());
    }

    #[test]
    fn the_backend_address_is_https_or_this_device() {
        assert_eq!(base_url("https://backend.example/").as_deref(), Some("https://backend.example"));
        assert_eq!(base_url("http://127.0.0.1:8787").as_deref(), Some("http://127.0.0.1:8787"));
        assert_eq!(base_url("http://evil.example"), None);
        assert_eq!(base_url("ftp://x"), None);
        // the open core has no backend of its own: nothing to talk to until an app build supplies one
        assert_eq!(base_url(""), None);
    }

    #[test]
    fn each_provider_gets_its_own_install_id() {
        let me = "6f1c3a9e-2b4d-4e8f-9a1b-3c5d7e9f1a2b";
        let a = provider_install_id(me, "https://vpn-a.example/tasks");
        let b = provider_install_id(me, "https://vpn-b.example/tasks");
        assert_ne!(a, b);
        assert_ne!(a, me);
        assert_eq!(a, provider_install_id(me, "https://vpn-a.example/other"));
        assert!(uuid::Uuid::parse_str(&a).unwrap().get_version_num() == 4);
    }

    #[test]
    fn ad_counts_add_up_per_day_and_ad() {
        let r = Remote::new(std::env::temp_dir().join("kometfy-remote-test.json"));
        r.count_ad("ad-1", false);
        r.count_ad("ad-1", false);
        r.count_ad("ad-1", true);
        r.count_ad("bad id!", false);
        let s = r.state.lock().unwrap();
        assert_eq!(s.ads.len(), 1);
        assert_eq!(s.ads.values().next(), Some(&(2, 1)));
    }

    #[test]
    fn ads_enabled_false_hides_all_ads_and_defaults_to_true() {
        let d_default = checked(&json!({}), "https://backend.example");
        assert!(d_default.settings.ads_enabled);

        let d_off = checked(
            &json!({
                "settings": { "ads_enabled": false },
                "ads": [{ "id": "a1", "name": "Promo", "color": "#8f74ff", "url": "https://example.com" }]
            }),
            "https://backend.example",
        );
        assert!(!d_off.settings.ads_enabled);
        assert!(d_off.ads.is_empty());
    }

    #[test]
    fn remote_features_are_sanitized_and_checked() {
        let raw = json!({
            "settings": {
                "features": {
                    "ai_access": {
                        "enabled": false,
                        "level": "down",
                        "title": "Внимание!",
                        "text": "Comss.one DNS больше не работает."
                    },
                    "games_dns": {
                        "enabled": true,
                        "level": "warn",
                        "text": "Провайдер может ограничивать"
                    },
                    "bogus": { "enabled": false, "level": "down" },
                    "adblock": { "enabled": false, "level": "purple", "title": "  ", "text": "Test\x07" }
                }
            }
        });
        let doc = checked(&raw, "https://backend.example");
        assert!(!doc.settings.feature_enabled("ai_access"));
        assert!(doc.settings.feature_enabled("games_dns"));
        assert!(!doc.settings.feature_enabled("adblock"));
        assert!(doc.settings.feature_enabled("warp"));
        assert!(!doc.settings.features.contains_key("bogus"));

        let ai = &doc.settings.features["ai_access"];
        assert_eq!(ai.level.as_deref(), Some("down"));
        assert_eq!(ai.title.as_deref(), Some("Внимание!"));

        let ad = &doc.settings.features["adblock"];
        assert_eq!(ad.level, None);
        assert_eq!(ad.title, None);
        assert_eq!(ad.text.as_deref(), Some("Test"));

        let hol = checked(&json!({ "settings": { "holiday_theme": "halloween" } }), "https://backend.example");
        assert_eq!(hol.settings.holiday_theme.as_deref(), Some("halloween"));
        let hol_bad = checked(&json!({ "settings": { "holiday_theme": "bogus" } }), "https://backend.example");
        assert_eq!(hol_bad.settings.holiday_theme, None);
    }
}
