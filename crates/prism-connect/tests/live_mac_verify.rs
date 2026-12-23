//! Live end-to-end verification suite for macOS (and Linux/Windows) against real networks:
//! 1. `zapret2-rs` per-strategy matrix (YouTube + Discord + real googlevideo.com) + 3× `zapret_find` determinism.
//! 2. Classical VPN subscription import + real `mihomo` proxy routing (VPN exit IP, Instagram, YouTube, Discord, ya.ru DIRECT).
//! 3. Combined Smart Mode (`mihomo` + `zapret2-rs` SOCKS5 offload).
//! 4. Telegram MTProxy bridge (`tgbridge`) live self-test.
//!
//! Marked `#[ignore]` so offline `cargo test --workspace` stays fast; run explicitly via:
//! `cargo test -p prism-connect --test live_mac_verify -- --ignored --nocapture`

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prism_connect::{
    settings::{AppMode, Method, Mode},
    tgbridge, zapret, zapret2_proxy, Manager,
};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kometfy-live-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn find_mihomo_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MIHOMO_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let candidates = [
        root.join("app/src-tauri/binaries/mihomo-aarch64-apple-darwin"),
        root.join("app/src-tauri/binaries/mihomo-x86_64-apple-darwin"),
        root.join("app/src-tauri/binaries/mihomo-x86_64-unknown-linux-gnu"),
        root.join("app/src-tauri/binaries/mihomo-x86_64-pc-windows-msvc.exe"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

#[tokio::test]
#[ignore]
async fn live_01_zapret2_rs_matrix_and_3x_determinism() {
    let warm: Vec<String> = [
        "www.youtube.com",
        "youtubei.googleapis.com",
        "i.ytimg.com",
        "redirector.googlevideo.com",
        "discord.com",
        "gateway.discord.gg",
        "cdn.discordapp.com",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    zapret2_proxy::warm_dns(&warm).await;

    let presets = [
        "z2-oob-tlsrec",
        "z2-oob",
        "z2-circular",
        "z2-disorder",
        "z2-ttl-disorder",
        "z2-multisplit",
        "z2-fake-ts",
        "z2-tlsrec",
        "z2-host-split",
    ];
    let mut video: Option<String> = None;
    let mut working = 0usize;
    println!("\n=== LIVE zapret2-rs STRATEGY MATRIX ===");
    for preset in presets {
        let t0 = Instant::now();
        let proxy = zapret2_proxy::Zapret2Proxy::start(0, preset, false)
            .await
            .expect("start ephemeral zapret2-rs");
        let via = format!("socks5h://127.0.0.1:{}", proxy.port);
        let p = zapret::probe(&mut video, Some(&via), &[]).await;
        proxy.stop().await;
        println!(
            "  {preset:<16} -> YouTube {:>2}/{:<2} | Discord {:>2}/{:<2} | core_all={} | {:>5} ms",
            p.youtube,
            p.youtube_of,
            p.discord,
            p.discord_of,
            p.core_all(),
            t0.elapsed().as_millis()
        );
        if p.youtube > 0 && p.discord > 0 {
            working += 1;
        }
    }
    println!("Resolved GGC video node: {:?}", video);
    assert!(
        working > 0,
        "expected at least one zapret2-rs strategy to pass YouTube & Discord"
    );

    // Test 3 consecutive Manager::find_dpi() calls back-to-back WITH IP-blocked custom sites
    // (facebook.com, instagram.com) configured — verifying determinism, speed, and zero EADDRINUSE!
    let dir = temp_dir("z2-det");
    let mgr = Manager::new(dir.clone(), Arc::new(|_, _| {})).expect("Manager::new");
    mgr.zapret_configure(
        None,
        Some(vec![
            "facebook.com".into(),
            "instagram.com".into(),
            "t.me".into(),
            "telegram.org".into(),
            "whatsapp.net".into(),
        ]),
        None,
        Some(prism_connect::settings::ZapretEngine::Userspace),
    )
    .await
    .expect("zapret_configure");

    println!("\n=== LIVE 3x CONSECUTIVE find_dpi() DETERMINISM ===");
    let mut winners = Vec::new();
    for i in 1..=3 {
        let t0 = Instant::now();
        let win = mgr
            .find_dpi()
            .await
            .unwrap_or_else(|e| panic!("find_dpi run #{i} failed: {e}"));
        let ms = t0.elapsed().as_millis();
        println!("  Run #{i}: winner={win} ({ms} ms)");
        winners.push(win);
    }
    mgr.shutdown();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        winners[0], winners[1],
        "run #1 and #2 should lock onto the exact same winning strategy: {winners:?}"
    );
    assert_eq!(
        winners[1], winners[2],
        "run #2 and #3 should lock onto the exact same winning strategy: {winners:?}"
    );
}

#[tokio::test]
#[ignore]
async fn live_02_classic_vpn_subscription_and_combined_smart_mode() {
    use prism_connect::config::{self, SmartDpiTarget};
    use prism_connect::settings::{Settings, SmartSettings};
    use std::process::{Command, Stdio};

    let sub_url = std::env::var("KOMETFY_TEST_SUB")
        .unwrap_or_else(|_| "https://info-mos-biz.xyz/sub/GgsMXbcjMBMZhppVQeijM8".into());
    let mihomo_bin = find_mihomo_bin().expect("mihomo binary must exist for live VPN test");
    println!("\n=== LIVE CLASSICAL VPN + COMBINED SMART MODE ===");
    println!("  mihomo binary: {}", mihomo_bin.display());

    let dir = temp_dir("vpn-smart");
    let mgr = Manager::new(dir.clone(), Arc::new(|_, _| {})).expect("Manager::new");
    let meta = mgr
        .import_profile(&sub_url, Some("Mac Live Test VPN".into()))
        .await
        .expect("import test VPN subscription");
    println!(
        "  Imported subscription '{}' with {} nodes",
        meta.name, meta.nodes
    );
    assert!(meta.nodes > 0, "subscription must contain proxy nodes");

    let profile_yaml = std::fs::read_to_string(dir.join("profiles").join(format!("{}.yaml", meta.id)))
        .expect("read imported profile yaml");
    mgr.shutdown();

    // Start real zapret2-rs engine on an ephemeral loopback port
    let z2 = zapret2_proxy::Zapret2Proxy::start(0, "z2-tlsrec", false)
        .await
        .expect("start zapret2-rs");
    println!("  zapret2-rs listening on 127.0.0.1:{} (z2-tlsrec)", z2.port);

    let s = Settings {
        mixed_port: 27897,
        controller_port: 29097,
        method: Method::SystemProxy,
        app_mode: AppMode::SmartHybridVpn,
        mode: Mode::Rule,
        ..Settings::default()
    };
    let smart = SmartSettings {
        combine_zapret: true,
        zapret_youtube: true,
        zapret_discord: true,
        zapret_user_domains: false,
        ..SmartSettings::default()
    };
    let built = config::build_with_rules(Some(&profile_yaml), None, &s, &[], &[], false)
        .expect("config::build_with_rules");
    let (final_yaml, _) = config::with_smart_routing(
        &built.yaml,
        &smart,
        Some(SmartDpiTarget::SocksProxy(z2.port)),
        &[],
        built.info.main_groups.first().map(String::as_str),
        &[],
    )
    .expect("config::with_smart_routing");

    let cfg_path = dir.join("config.yaml");
    std::fs::write(&cfg_path, &final_yaml).expect("write mihomo config.yaml");

    // 1. Validate generated config with real mihomo -t
    let check = Command::new(&mihomo_bin)
        .args(["-d", &dir.to_string_lossy(), "-f", &cfg_path.to_string_lossy(), "-t"])
        .output()
        .expect("run mihomo -t");
    assert!(
        check.status.success(),
        "mihomo -t failed:\n{}",
        String::from_utf8_lossy(&check.stdout)
    );
    println!("  mihomo -t config validation: OK");

    // 2. Spawn real mihomo process on isolated port 27897 (zero interference with macOS system proxy)
    let mut child = Command::new(&mihomo_bin)
        .args(["-d", &dir.to_string_lossy(), "-f", &cfg_path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mihomo");

    // Wait for mixed_port to come up
    let mut ready = false;
    for _ in 0..30 {
        if tokio::net::TcpStream::connect(("127.0.0.1", 27897)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(ready, "mihomo mixed_port 27897 did not open in time");
    // Give URLTest group 2 seconds to select a healthy VPN node
    tokio::time::sleep(Duration::from_secs(2)).await;

    let proxy = reqwest::Proxy::all("http://127.0.0.1:27897").unwrap();
    let http = reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    let ip_res = http.get("https://api.ipify.org").send().await;
    let ip = match ip_res {
        Ok(r) => r.text().await.unwrap_or_default(),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            z2.stop().await;
            let _ = std::fs::remove_dir_all(&dir);
            panic!("api.ipify.org via VPN failed: {e}");
        }
    };
    println!("  VPN exit IP (api.ipify.org): {}", ip.trim());

    let yt = http.get("https://www.youtube.com/generate_204").send().await;
    println!("  YouTube (via zapret2-rs):    {:?}", yt.as_ref().map(|r| r.status()));

    let dc = http.get("https://discord.com/api/v9/gateway").send().await;
    println!("  Discord (via zapret2-rs):    {:?}", dc.as_ref().map(|r| r.status()));

    let ru = http.get("https://ya.ru").send().await;
    println!("  ya.ru (DIRECT):              {:?}", ru.as_ref().map(|r| r.status()));

    let ig = http.get("https://www.instagram.com/").send().await;
    println!("  Instagram (via VPN):         {:?}", ig.as_ref().map(|r| r.status()));

    let _ = child.kill();
    let _ = child.wait();
    z2.stop().await;
    let _ = std::fs::remove_dir_all(&dir);

    assert!(!ip.trim().is_empty(), "expected non-empty VPN exit IP");
    assert!(yt.is_ok(), "YouTube must succeed in Combined Smart Mode: {yt:?}");
    assert!(dc.is_ok(), "Discord must succeed in Combined Smart Mode: {dc:?}");
    assert!(ru.is_ok(), "ya.ru must succeed DIRECT: {ru:?}");
    assert!(ig.is_ok(), "Instagram must succeed via VPN: {ig:?}");
}

#[tokio::test]
#[ignore]
async fn live_03_telegram_mtproxy_bridge_self_test() {
    println!("\n=== LIVE TELEGRAM MTPROXY BRIDGE ===");
    let secret = tgbridge::new_secret();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let _bridge = tgbridge::Bridge::start(port, &secret, &[])
        .await
        .expect("start tgbridge");
    let rtt = tgbridge::self_test(port, &secret)
        .await
        .expect("tgbridge self_test against live Telegram DC");
    println!("  Telegram MTProxy self_test OK in {} ms", rtt.as_millis());
}

fn find_byedpi_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PRISM_BYEDPI_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let candidates = [
        root.join("app/src-tauri/binaries/byedpi-aarch64-apple-darwin"),
        root.join("app/src-tauri/binaries/byedpi-x86_64-apple-darwin"),
        root.join("app/src-tauri/binaries/byedpi"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

#[tokio::test]
#[ignore]
async fn live_04_byedpi_matrix_find_dpi_and_dual_engine_hot_switch() {
    use prism_connect::{byedpi, settings::ZapretEngine};

    let bin = find_byedpi_bin().expect("byedpi binary must exist for live ByeDPI test");
    std::env::set_var("PRISM_BYEDPI_BIN", &bin);
    println!("\n=== LIVE ByeDPI STRATEGY MATRIX ({}) ===", bin.display());

    let mut video: Option<String> = None;
    let mut working = 0usize;
    for strat in byedpi::strategies() {
        let t0 = Instant::now();
        let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let mut child = tokio::process::Command::new(&bin)
            .args(byedpi::command_args_on(&strat, port))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn byedpi");
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            matches!(child.try_wait(), Ok(None)),
            "byedpi exited immediately for strategy '{}'",
            strat.name
        );
        let via = format!("socks5h://127.0.0.1:{port}");
        let p = zapret::probe(&mut video, Some(&via), &[]).await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        println!(
            "  {:<28} -> YouTube {:>2}/{:<2} | Discord {:>2}/{:<2} | core_all={} | {:>5} ms",
            strat.name,
            p.youtube,
            p.youtube_of,
            p.discord,
            p.discord_of,
            p.core_all(),
            t0.elapsed().as_millis()
        );
        if p.youtube > 0 && p.discord > 0 {
            working += 1;
        }
    }
    assert!(working > 0, "expected at least one ByeDPI strategy to pass YouTube & Discord");

    // Test 2x consecutive find_dpi() on ByeDPI + live hot-switch ByeDPI -> zapret2-rs -> ByeDPI on port 10880
    let dir = temp_dir("byedpi-dual");
    let mgr = Manager::new(dir.clone(), Arc::new(|_, _| {})).expect("Manager::new");
    mgr.update_settings(serde_json::json!({ "free_on": true }))
        .await
        .expect("free_on");
    mgr.zapret_configure(None, Some(vec![]), None, Some(ZapretEngine::ByeDpi))
        .await
        .expect("select ByeDPI");
    assert_eq!(mgr.state().zapret.engine, "byedpi");

    println!("\n=== LIVE 2x CONSECUTIVE ByeDPI find_dpi() ===");
    for i in 1..=2 {
        let t0 = Instant::now();
        let win = mgr
            .find_dpi()
            .await
            .unwrap_or_else(|e| panic!("ByeDPI find_dpi #{i} failed: {e}"));
        println!("  ByeDPI Run #{i}: winner='{win}' ({} ms)", t0.elapsed().as_millis());
        assert!(mgr.state().zapret.running);
        assert_eq!(mgr.state().zapret.engine, "byedpi");
    }

    println!("\n=== LIVE HOT-SWITCH ByeDPI <-> zapret2-rs ON PORT 10880 ===");
    let via_main = format!("socks5h://127.0.0.1:{}", byedpi::PORT);
    let mut ok_b1 = false;
    for attempt in 1..=3 {
        let (ok, ms) = zapret::reach("www.youtube.com", Some(&via_main)).await;
        println!("  [byedpi #1 try {attempt}] www.youtube.com -> ok={ok} ({ms} ms)");
        if ok {
            ok_b1 = true;
            break;
        }
    }
    assert!(ok_b1, "YouTube TLS handshake via live ByeDPI must succeed");

    mgr.zapret_configure(Some("z2-tlsrec".into()), None, None, Some(ZapretEngine::Userspace))
        .await
        .expect("hot-switch to zapret2-rs");
    assert_eq!(mgr.state().zapret.engine, "zapret2-rs");
    assert!(mgr.state().zapret.running);
    let mut ok_z = false;
    for attempt in 1..=3 {
        let (ok, ms) = zapret::reach("www.youtube.com", Some(&via_main)).await;
        println!("  [zapret2-rs try {attempt}] www.youtube.com -> ok={ok} ({ms} ms)");
        if ok {
            ok_z = true;
            break;
        }
    }
    assert!(ok_z, "YouTube TLS handshake via live zapret2-rs after hot-switch must succeed");

    mgr.zapret_configure(Some("Out-of-band and TLS record".into()), None, None, Some(ZapretEngine::ByeDpi))
        .await
        .expect("hot-switch back to ByeDPI");
    assert_eq!(mgr.state().zapret.engine, "byedpi");
    assert!(mgr.state().zapret.running);
    let mut ok_b2 = false;
    for attempt in 1..=3 {
        let (ok, ms) = zapret::reach("www.youtube.com", Some(&via_main)).await;
        println!("  [byedpi #2 try {attempt}] www.youtube.com -> ok={ok} ({ms} ms)");
        if ok {
            ok_b2 = true;
            break;
        }
    }
    assert!(ok_b2, "YouTube TLS handshake via live ByeDPI after round-trip hot-switch must succeed");

    mgr.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
