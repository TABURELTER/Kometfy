//! Smart Route Benchmark: measures reachability and latency of key services (YouTube, Discord,
//! Telegram, AI services, social media, or user domains) over **Zapret2/Direct** vs **VPN**
//! simultaneously, so Smart Hybrid mode can objectively pick the fastest working route per service.

use std::time::{Duration, Instant};

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};

use crate::controller::Controller;
use crate::settings::RoutePreference;

/// One target service or domain to benchmark across routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkTarget {
    /// Human-friendly service key: `"youtube"`, `"discord"`, `"telegram"`, `"chatgpt"`, `"claude"`, `"instagram"`, or custom domain.
    pub id: String,
    pub domain: String,
    pub probe_url: String,
    /// Require downloading a small payload (e.g., 20 KB YouTube thumbnail) to detect 16 KB TSPU freezes.
    pub check_body: bool,
}

/// Measured result for a single path (`direct`/`zapret` or `vpn`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathSample {
    pub ok: bool,
    pub ms: Option<u64>,
    pub detail: Option<String>,
}

/// Complete comparison result for one service/domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteBenchmarkEntry {
    pub id: String,
    pub domain: String,
    pub direct_or_zapret: PathSample,
    pub vpn: Option<PathSample>,
    pub recommended: RoutePreference,
    pub reason: String,
}

/// Full report returned by `Manager::smart_benchmark`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartBenchmarkReport {
    pub zapret_active: bool,
    pub vpn_active: bool,
    pub applied: bool,
    pub entries: Vec<RouteBenchmarkEntry>,
}

/// Default services evaluated when the caller passes an empty target list.
pub fn default_targets() -> Vec<BenchmarkTarget> {
    vec![
        BenchmarkTarget {
            id: "youtube".into(),
            domain: "youtube.com".into(),
            probe_url: "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg".into(),
            check_body: true,
        },
        BenchmarkTarget {
            id: "discord".into(),
            domain: "discord.com".into(),
            probe_url: "https://discord.com/api/v9/experiments".into(),
            check_body: false,
        },
        BenchmarkTarget {
            id: "chatgpt".into(),
            domain: "chatgpt.com".into(),
            probe_url: "https://chatgpt.com/cdn-cgi/trace".into(),
            check_body: false,
        },
        BenchmarkTarget {
            id: "claude".into(),
            domain: "claude.ai".into(),
            probe_url: "https://claude.ai/cdn-cgi/trace".into(),
            check_body: false,
        },
        BenchmarkTarget {
            id: "instagram".into(),
            domain: "instagram.com".into(),
            probe_url: "https://www.instagram.com/".into(),
            check_body: false,
        },
    ]
}

/// Build targets from optional custom domain list (or defaults when empty).
pub fn targets_from_domains(domains: &[String]) -> Vec<BenchmarkTarget> {
    if domains.is_empty() {
        return default_targets();
    }
    let mut out = Vec::new();
    for raw in domains.iter().take(20) {
        let Some(d) = crate::zapret::clean_domain(raw) else {
            continue;
        };
        if d == "youtube.com" || d == "youtu.be" || d == "googlevideo.com" {
            out.push(BenchmarkTarget {
                id: "youtube".into(),
                domain: d,
                probe_url: "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg".into(),
                check_body: true,
            });
        } else if d == "discord.com" || d == "discord.gg" {
            out.push(BenchmarkTarget {
                id: "discord".into(),
                domain: d,
                probe_url: "https://discord.com/api/v9/experiments".into(),
                check_body: false,
            });
        } else {
            out.push(BenchmarkTarget {
                id: d.clone(),
                probe_url: format!("https://{d}/"),
                domain: d,
                check_body: false,
            });
        }
    }
    out
}

/// Probe one URL directly (or via `zapret2-rs` SOCKS5 proxy).
async fn probe_http(url: &str, check_body: bool, socks_port: Option<u16>) -> PathSample {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36");
    b = match socks_port {
        Some(port) => match reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")) {
            Ok(p) => b.proxy(p),
            Err(e) => {
                return PathSample {
                    ok: false,
                    ms: None,
                    detail: Some(e.to_string()),
                }
            }
        },
        None => b.no_proxy(),
    };
    let Ok(client) = b.build() else {
        return PathSample {
            ok: false,
            ms: None,
            detail: Some("http client build failed".into()),
        };
    };
    let started = Instant::now();
    match client.get(url).send().await {
        Ok(resp) => {
            let status = resp.status();
            let want = resp.content_length();
            if check_body {
                match resp.bytes().await {
                    Ok(body) => {
                        let got = body.len() as u64;
                        if want.is_some_and(|w| got < w) {
                            return PathSample {
                                ok: false,
                                ms: None,
                                detail: Some(format!("truncated body ({got} bytes, DPI freeze)")),
                            };
                        }
                        PathSample {
                            ok: true,
                            ms: Some(started.elapsed().as_millis() as u64),
                            detail: Some(format!("HTTP {} ({got} B)", status.as_u16())),
                        }
                    }
                    Err(e) => PathSample {
                        ok: false,
                        ms: None,
                        detail: Some(e.to_string()),
                    },
                }
            } else {
                // Any HTTP status (except 403/451 geo-block on AI services? Wait: CF trace returns 200)
                // proves TLS handshake + HTTP response completed cleanly.
                let geo_blocked = status.as_u16() == 451;
                PathSample {
                    ok: !geo_blocked,
                    ms: (!geo_blocked).then(|| started.elapsed().as_millis() as u64),
                    detail: Some(format!("HTTP {}", status.as_u16())),
                }
            }
        }
        Err(e) => PathSample {
            ok: false,
            ms: None,
            detail: Some(e.to_string()),
        },
    }
}

/// Probe one URL specifically through mihomo's active VPN proxy group (bypassing local rules!),
/// so we get an exact apples-to-apples comparison even when Combined Mode already offloads the site.
async fn probe_via_vpn(ctl: &Controller, group: &str, url: &str) -> PathSample {
    let path = format!(
        "/proxies/{}/delay?url={}&timeout=5000",
        utf8_percent_encode(group, NON_ALPHANUMERIC),
        utf8_percent_encode(url, NON_ALPHANUMERIC),
    );
    match ctl.request("GET", &path, None).await {
        Ok(v) => match v.get("delay").and_then(|d| d.as_u64()).filter(|&m| m > 0) {
            Some(ms) => PathSample {
                ok: true,
                ms: Some(ms),
                detail: Some(format!("{ms} ms via {group}")),
            },
            None => PathSample {
                ok: false,
                ms: None,
                detail: Some("timeout via VPN".into()),
            },
        },
        Err(e) => PathSample {
            ok: false,
            ms: None,
            detail: Some(e.to_string()),
        },
    }
}

/// Decide the optimal route preference given measured Zapret/Direct vs VPN samples.
pub fn decide_route(
    id: &str,
    zapret_active: bool,
    direct_or_zapret: &PathSample,
    vpn: Option<&PathSample>,
) -> (RoutePreference, String) {
    // Geo-restricted AI services check IP country: even if Cloudflare edge responds locally,
    // they require a foreign VPN IP.
    let geo_locked_ai = matches!(id, "chatgpt" | "claude" | "openai" | "gemini");
    if geo_locked_ai && vpn.is_some_and(|v| v.ok) {
        return (
            RoutePreference::Vpn,
            "Geo-restricted AI service requires VPN IP".into(),
        );
    }

    let z_ok = direct_or_zapret.ok;
    let z_ms = direct_or_zapret.ms.unwrap_or(u64::MAX);
    let v_ok = vpn.is_some_and(|v| v.ok);
    let v_ms = vpn.and_then(|v| v.ms).unwrap_or(u64::MAX);

    let fast_pref = if zapret_active {
        RoutePreference::Zapret
    } else {
        RoutePreference::Direct
    };
    let fast_label = if zapret_active { "Zapret2" } else { "Direct" };

    match (z_ok, v_ok) {
        (true, false) => (
            fast_pref,
            format!("{fast_label} works ({z_ms} ms), VPN unavailable or timed out"),
        ),
        (false, true) => (
            RoutePreference::Vpn,
            format!("Blocked over {fast_label}, works via VPN ({v_ms} ms)"),
        ),
        (true, true) => {
            // Prefer Zapret2/Direct whenever it is faster or within a small 60ms margin (saves VPN
            // bandwidth and avoids VPN video throttling/stalling on heavy media like YouTube).
            if z_ms <= v_ms.saturating_add(60) {
                (
                    fast_pref,
                    format!("{fast_label} faster/lighter ({z_ms} ms vs {v_ms} ms VPN)"),
                )
            } else {
                (
                    RoutePreference::Vpn,
                    format!("VPN significantly faster ({v_ms} ms vs {z_ms} ms {fast_label})"),
                )
            }
        }
        (false, false) => (
            RoutePreference::Vpn,
            "Both paths failed; keeping VPN fallback".into(),
        ),
    }
}

/// Run the Smart Route Benchmark concurrently across all `targets`.
pub async fn run(
    targets: Vec<BenchmarkTarget>,
    zapret_active: bool,
    socks_port: Option<u16>,
    vpn_ctl: Option<(Controller, String)>,
) -> SmartBenchmarkReport {
    let vpn_active = vpn_ctl.is_some();
    let futs = targets.into_iter().map(|t| {
        let vpn_ctl = vpn_ctl.clone();
        async move {
            let dz_fut = probe_http(&t.probe_url, t.check_body, socks_port);
            let vpn_fut = async {
                if let Some((ctl, group)) = vpn_ctl {
                    Some(probe_via_vpn(&ctl, &group, &t.probe_url).await)
                } else {
                    None
                }
            };
            let (dz, vpn) = tokio::join!(dz_fut, vpn_fut);
            let (recommended, reason) = decide_route(&t.id, zapret_active, &dz, vpn.as_ref());
            RouteBenchmarkEntry {
                id: t.id,
                domain: t.domain,
                direct_or_zapret: dz,
                vpn,
                recommended,
                reason,
            }
        }
    });
    let entries = futures_util::future::join_all(futs).await;
    SmartBenchmarkReport {
        zapret_active,
        vpn_active,
        applied: false,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_zapret_when_youtube_is_faster_or_vpn_stalls() {
        let fast_z = PathSample { ok: true, ms: Some(65), detail: None };
        let slow_vpn = PathSample { ok: true, ms: Some(420), detail: None };
        let (pref, reason) = decide_route("youtube", true, &fast_z, Some(&slow_vpn));
        assert_eq!(pref, RoutePreference::Zapret, "{reason}");

        let dead_vpn = PathSample { ok: false, ms: None, detail: Some("timeout".into()) };
        let (pref2, _) = decide_route("youtube", true, &fast_z, Some(&dead_vpn));
        assert_eq!(pref2, RoutePreference::Zapret);
    }

    #[test]
    fn picks_vpn_for_ip_blocked_and_geo_locked_ai_services() {
        let blocked = PathSample { ok: false, ms: None, detail: Some("reset".into()) };
        let ok_vpn = PathSample { ok: true, ms: Some(110), detail: None };
        let (pref, _) = decide_route("instagram", true, &blocked, Some(&ok_vpn));
        assert_eq!(pref, RoutePreference::Vpn);

        let local_cf = PathSample { ok: true, ms: Some(30), detail: None };
        let (ai_pref, _) = decide_route("chatgpt", true, &local_cf, Some(&ok_vpn));
        assert_eq!(ai_pref, RoutePreference::Vpn);
    }
}
