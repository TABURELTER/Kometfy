#![allow(unused_imports, dead_code)]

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



/// The address and the country in Cloudflare's answer (`ip=...`, `loc=...` lines), in the form `ip_info` gives.
pub(super) fn trace_ip(trace: &str) -> Option<Value> {
    let field = |k: &str| trace.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(str::trim).filter(|v| !v.is_empty());
    let ip: std::net::IpAddr = field("ip")?.parse().ok()?;
    let country = field("loc").filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
    // two regional indicator letters make a flag
    let flag: Option<String> = country.and_then(|c| c.bytes().map(|b| char::from_u32(0x1F1E6 + u32::from(b - b'A'))).collect());
    Some(json!({ "ip": ip.to_string(), "country": null, "country_code": country, "city": null, "isp": null, "flag": flag.unwrap_or_default() }))
}

pub(super) fn enc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// A loopback port nobody listens on right now.
pub(super) fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(17_899)
}

/// Which DPI bypass is in force: the user's own order wins, otherwise the subscription's.
/// Xray `off` means none at all.
pub(super) fn pick_dpi(s: &Settings, profile: Option<&ProfileMeta>) -> Option<(Dpi, &'static str)> {
    if s.xray.mode == XrayMode::Off {
        return None;
    }
    if s.dpi.enabled {
        return Some((s.dpi.spec(), "manual"));
    }
    if s.dpi.follow_subscription {
        return profile.and_then(|p| p.dpi.clone()).map(|d| (d, "subscription"));
    }
    None
}

/// `Windows 11 10.0.26300 x86_64` for the diagnostic report.
pub(super) fn os_line() -> String {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let d = device::info();
        format!("{} {} {}", d.os, d.os_version, std::env::consts::ARCH)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Wait until something listens on the loopback `port`, or the process is gone.
pub(super) async fn wait_listening(port: u16, alive: impl Fn() -> bool, total: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < total && alive() {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

pub(super) fn parse_log(line: &str) -> Value {
    let get = |key: &str| -> Option<String> {
        let pat = format!("{key}=");
        let i = line.find(&pat)?;
        let rest = &line[i + pat.len()..];
        if let Some(r) = rest.strip_prefix('"') {
            let (mut out, mut esc) = (String::new(), false);
            for c in r.chars() {
                if esc {
                    out.push(c);
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    break;
                } else {
                    out.push(c);
                }
            }
            Some(out)
        } else {
            rest.split_whitespace().next().map(String::from)
        }
    };
    json!({
        "level": get("level").unwrap_or_else(|| "info".into()),
        "msg": get("msg").unwrap_or_else(|| line.to_string()),
        "time": get("time").unwrap_or_default(),
    })
}

/// Traffic goes through a VPN server now. In the free mode the core may capture traffic too, but only
/// to filter it: everything stays direct.
pub(super) fn vpn_on(s: &Settings) -> bool {
    s.connected && s.app_mode != crate::settings::AppMode::FreeAntiDpi
}

/// True when the active VPN mode requires Zapret2 to pause (`FullTunnelVPN`, `Global` mode,
/// or `SmartHybridVPN` with combined mode explicitly turned off), or the free mode runs on WARP: its two engines
/// exclude each other, and the choice of Zapret is only remembered.
pub(super) fn zapret_paused_by_vpn(s: &Settings) -> bool {
    if s.app_mode == crate::settings::AppMode::FreeAntiDpi {
        return s.free_on && s.free_engine == crate::settings::FreeEngine::Warp;
    }
    vpn_on(s)
        && (s.app_mode == crate::settings::AppMode::FullTunnelVpn
            || s.mode == crate::settings::Mode::Global
            || !s.smart.combine_zapret)
}

/// True when `SmartHybridVPN` wants Zapret2 running simultaneously alongside the VPN tunnel.
pub(super) fn combined_mode_wanted(s: &Settings) -> bool {
    s.app_mode == crate::settings::AppMode::SmartHybridVpn
        && s.mode == crate::settings::Mode::Rule
        && s.smart.combine_zapret
        && s.zapret.enabled
}

/// Does the app connect by itself when it starts? The free mode was chosen on purpose: the VPN does not come up behind
/// the user's back there. Its own WARP comes back like Zapret does: when it was on.
pub(super) fn connects_on_start(s: &Settings) -> bool {
    let free = s.app_mode == crate::settings::AppMode::FreeAntiDpi;
    if free && s.free_engine == crate::settings::FreeEngine::Warp {
        return s.free_on;
    }
    s.auto_connect && (!free || s.adblock || s.ai_access || s.games_dns)
}

/// May the free tools run now: always beside a VPN mode, and in the free mode while its main switch is on.
pub(super) fn tools_allowed(s: &Settings) -> bool {
    s.app_mode != crate::settings::AppMode::FreeAntiDpi || s.free_on
}

/// Not Android: there the app is outside its own tunnel, so its own connections always leave directly.
pub(super) fn android_less() -> bool {
    !cfg!(target_os = "android")
}

/// The app's mode as the backend names it.
pub(super) fn mode_name(s: &Settings) -> &'static str {
    match s.app_mode {
        crate::settings::AppMode::FreeAntiDpi => "free",
        crate::settings::AppMode::SmartHybridVpn => "smart",
        _ => "vpn",
    }
}

pub(super) fn config_fingerprint(s: &Settings) -> Value {
    json!([
        s.tun, s.dns, s.bypass, s.ipv6, s.log_level, s.unified_delay, s.tcp_concurrent,
        s.find_process_mode, s.mode, s.xray, s.dpi, s.adblock, s.app_mode, s.free_engine, s.ai_access, s.games_dns,
        s.smart, s.zapret.enabled, s.zapret.domains, s.zapret.engine, s.tls_fingerprint
    ])
}

#[cfg(target_os = "macos")]
pub(super) async fn verify_macos_proxy_listener(port: u16) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let check = async {
        let mut stream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut response = [0u8; 2];
        stream.read_exact(&mut response).await?;
        if response != [5, 0] { return Err(std::io::Error::other("unexpected SOCKS response")); }
        Ok::<(), std::io::Error>(())
    };
    match tokio::time::timeout(Duration::from_secs(2), check).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(Error::msg(format!("local proxy on port {port} is not ready"))),
    }
}

/// The full path of a running program; None when it is gone or cannot be asked.
#[cfg(windows)]
pub(super) fn process_path(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        ok.then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
    }
}

/// Is there a network adapter with this name? (`netsh` is locale-independent for the name column.)
pub(super) async fn adapter_exists(name: &str) -> bool {
    #[cfg(target_os = "macos")]
    { crate::tun_macos::interface_exists(name) }
    #[cfg(target_os = "linux")]
    {
        if name.is_empty() || name.contains('/') || name.contains("..") {
            return false;
        }
        std::path::Path::new("/sys/class/net").join(name).exists()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    { let _ = name; false }
    #[cfg(windows)]
    {
    let out = tokio::process::Command::new("netsh")
        .args(["interface", "ipv4", "show", "interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .await;
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.trim_end().ends_with(name)),
        Err(_) => false,
    }
    }
}

pub(super) async fn wait_adapter(name: &str, total: Duration) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < total {
        if adapter_exists(name).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    false
}
