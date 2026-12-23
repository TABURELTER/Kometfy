use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    bind_macos_tun_outbound, build_with_rules, configure_android_tun, fake_ip_only_for_core,
    with_dpi, with_smart_routing, SmartDpiTarget,
};
use crate::settings::{AppMode, Method, Mode, Settings};

const SAMPLE_PROFILE: &str = r#"proxies:
  - name: EU-VLESS
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    network: tcp
  - name: US-SS
    type: ss
    server: 198.51.100.20
    port: 8388
    cipher: aes-128-gcm
    password: test-password
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - EU-VLESS
      - US-SS
rules:
  - MATCH,PROXY
"#;

fn base_settings(app_mode: AppMode, mode: Mode, stack: &str, device: &str) -> Settings {
    Settings {
        app_mode,
        mode,
        method: Method::Tun,
        mixed_port: 17897,
        controller_port: 19097,
        secret: "snapshot-test-secret".into(),
        adblock: true,
        games_dns: false,
        ai_access: false,
        tun: crate::settings::TunSettings {
            stack: stack.into(),
            device: device.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn normalize_for_snapshot(yaml: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        yaml.lines()
            .filter(|l| *l != "routing-mark: 6666")
            .collect::<Vec<_>>()
            .join("\n")
            + if yaml.ends_with('\n') { "\n" } else { "" }
    }
    #[cfg(not(target_os = "linux"))]
    {
        yaml.to_string()
    }
}

fn find_mihomo() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PRISM_MIHOMO_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        let pb = PathBuf::from(appdata)
            .join("dev.prismroute.console")
            .join("connect")
            .join("core")
            .join("mihomo.exe");
        if pb.is_file() {
            return Some(pb);
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        let pb = PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("dev.prismroute.console")
            .join("connect")
            .join("core")
            .join("mihomo");
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

fn validate_with_mihomo(bin: &Path, dir: &Path, name: &str, yaml: &str) {
    let file = dir.join(format!("{name}.yaml"));
    std::fs::write(&file, yaml).unwrap();
    let out = Command::new(bin)
        .arg("-d")
        .arg(dir)
        .arg("-t")
        .arg("-f")
        .arg(&file)
        .output()
        .expect("spawn mihomo -t");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "mihomo -t failed for `{name}` (status {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}\n--- YAML ---\n{yaml}",
        out.status.code()
    );
}

#[test]
fn config_matrix_snapshots_and_mihomo_validation() {
    let user_domains = vec!["custom.example".to_string()];
    let free_dpi_sites = vec!["youtube.com".to_string(), "discord.com".to_string()];
    let remote_ai = vec!["perplexity.ai".to_string()];

    // 1. Windows x (Free, Smart, Full)
    let win_free = build_with_rules(
        None,
        None,
        &base_settings(AppMode::FreeAntiDpi, Mode::Rule, "mixed", "PrismTun"),
        &[],
        &[],
        true,
    )
    .unwrap()
    .yaml;

    let win_smart_built = build_with_rules(
        Some(SAMPLE_PROFILE),
        Some("sample"),
        &base_settings(AppMode::SmartHybridVpn, Mode::Rule, "mixed", "PrismTun"),
        &[],
        &[],
        true,
    )
    .unwrap();
    let (win_smart, _) = with_smart_routing(
        &win_smart_built.yaml,
        &win_smart_settings(),
        Some(SmartDpiTarget::DirectWinDivert),
        &user_domains,
        win_smart_built.info.main_groups.first().map(String::as_str),
        &remote_ai,
    )
    .unwrap();

    let win_full = build_with_rules(
        Some(SAMPLE_PROFILE),
        Some("sample"),
        &base_settings(AppMode::FullTunnelVpn, Mode::Global, "mixed", "PrismTun"),
        &[],
        &[],
        true,
    )
    .unwrap()
    .yaml;

    // 2. macOS x (Free, Smart, Full)
    let mac_free_pre = with_dpi(
        &build_with_rules(
            None,
            None,
            &base_settings(AppMode::FreeAntiDpi, Mode::Rule, "mixed", "utun1024"),
            &[],
            &[],
            true,
        )
        .unwrap()
        .yaml,
        10880,
        &free_dpi_sites,
    )
    .unwrap();
    let mac_free = bind_macos_tun_outbound(&mac_free_pre, "en0").unwrap();

    let mac_smart_built = build_with_rules(
        Some(SAMPLE_PROFILE),
        Some("sample"),
        &base_settings(AppMode::SmartHybridVpn, Mode::Rule, "mixed", "utun1024"),
        &[],
        &[],
        true,
    )
    .unwrap();
    let (mac_smart_pre, _) = with_smart_routing(
        &mac_smart_built.yaml,
        &win_smart_settings(),
        Some(SmartDpiTarget::SocksProxy(10880)),
        &user_domains,
        mac_smart_built.info.main_groups.first().map(String::as_str),
        &remote_ai,
    )
    .unwrap();
    let mac_smart = bind_macos_tun_outbound(&mac_smart_pre, "en0").unwrap();

    let mac_full_pre = build_with_rules(
        Some(SAMPLE_PROFILE),
        Some("sample"),
        &base_settings(AppMode::FullTunnelVpn, Mode::Global, "mixed", "utun1024"),
        &[],
        &[],
        true,
    )
    .unwrap()
    .yaml;
    let mac_full = bind_macos_tun_outbound(&mac_full_pre, "en0").unwrap();

    // 3. Android x (Free, Smart, Full)
    let and_free_dpi = with_dpi(
        &build_with_rules(
            None,
            None,
            &base_settings(AppMode::FreeAntiDpi, Mode::Rule, "gvisor", "PrismTun"),
            &[],
            &[],
            true,
        )
        .unwrap()
        .yaml,
        10880,
        &free_dpi_sites,
    )
    .unwrap();
    let and_free_pre = fake_ip_only_for_core(&and_free_dpi).unwrap().unwrap_or(and_free_dpi);
    let and_free = configure_android_tun(&and_free_pre, 42).unwrap();

    let and_smart_built = build_with_rules(
        Some(SAMPLE_PROFILE),
        Some("sample"),
        &base_settings(AppMode::SmartHybridVpn, Mode::Rule, "gvisor", "PrismTun"),
        &[],
        &[],
        true,
    )
    .unwrap();
    let (and_smart_pre, _) = with_smart_routing(
        &and_smart_built.yaml,
        &win_smart_settings(),
        Some(SmartDpiTarget::SocksProxy(10880)),
        &user_domains,
        and_smart_built.info.main_groups.first().map(String::as_str),
        &remote_ai,
    )
    .unwrap();
    let and_smart = configure_android_tun(&and_smart_pre, 42).unwrap();

    let and_full_pre = build_with_rules(
        Some(SAMPLE_PROFILE),
        Some("sample"),
        &base_settings(AppMode::FullTunnelVpn, Mode::Global, "gvisor", "PrismTun"),
        &[],
        &[],
        true,
    )
    .unwrap()
    .yaml;
    let and_full = configure_android_tun(&and_full_pre, 42).unwrap();

    let cases: [(&str, &str, &str, bool); 9] = [
        ("windows_free", &win_free, &win_free, cfg!(windows)),
        ("windows_smart", &win_smart, &win_smart, cfg!(windows)),
        ("windows_full", &win_full, &win_full, cfg!(windows)),
        ("macos_free", &mac_free, &mac_free_pre, cfg!(target_os = "macos")),
        ("macos_smart", &mac_smart, &mac_smart_pre, cfg!(target_os = "macos")),
        ("macos_full", &mac_full, &mac_full_pre, cfg!(target_os = "macos")),
        ("android_free", &and_free, &and_free_pre, cfg!(target_os = "android")),
        ("android_smart", &and_smart, &and_smart_pre, cfg!(target_os = "android")),
        ("android_full", &and_full, &and_full_pre, cfg!(target_os = "android")),
    ];

    for (name, snap_yaml, _, _) in &cases {
        insta::assert_snapshot!(*name, normalize_for_snapshot(snap_yaml));
    }

    if let Some(bin) = find_mihomo() {
        let tmp = std::env::temp_dir().join(format!("prism-config-matrix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        for (name, snap_yaml, pre_os_yaml, native_os) in &cases {
            let yaml_to_test = if *native_os { *snap_yaml } else { *pre_os_yaml };
            validate_with_mihomo(&bin, &tmp, name, yaml_to_test);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

fn win_smart_settings() -> crate::settings::SmartSettings {
    crate::settings::SmartSettings::default()
}

/// The DNS section in the mihomo the app runs: plain DNS that forges "no such site" at once never beats the
/// encrypted resolvers' later answer, and still answers when every encrypted one is out of reach.
#[test]
fn a_forged_answer_from_plain_dns_never_wins() {
    use serde_yaml::{Mapping, Value};
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};
    let Some(bin) = find_mihomo() else { return };
    // forged: NXDOMAIN at once; honest: 192.0.2.7 a moment later
    fn resolver(forged: bool) -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let q = &b[12..n];
                let question = &q[..q.iter().position(|&x| x == 0).unwrap() + 5];
                let mut r = b[..2].to_vec();
                if forged {
                    r.extend([0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]);
                    r.extend(question);
                } else {
                    std::thread::sleep(Duration::from_millis(150));
                    r.extend([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    r.extend(question);
                    r.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                }
                let _ = s.send_to(&r, from);
            }
        });
        port
    }
    // (rcode, first address) mihomo gives for a name, once it listens
    fn ask(port: u16, name: &str) -> Option<(u8, Option<[u8; 4]>)> {
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        // short: the first tries come before mihomo listens; a slow answer is asked again and comes from its cache
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut q = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend(label.as_bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        c.send_to(&q, ("127.0.0.1", port)).ok()?;
        let mut r = [0u8; 512];
        let n = c.recv(&mut r).ok()?;
        let answers = u16::from_be_bytes([r[6], r[7]]);
        let ip = (answers > 0).then(|| [r[n - 4], r[n - 3], r[n - 2], r[n - 1]]);
        Some((r[3] & 15, ip))
    }
    let built = super::build(None, None, &Settings::default(), &[], false).unwrap();
    let root: Mapping = serde_yaml::from_str(&built.yaml).unwrap();
    let dns = root.get("dns").and_then(Value::as_mapping).unwrap().clone();
    let (honest, forged) = (resolver(false), resolver(true));
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    for (name, nameserver, fallback, want) in [
        ("forged", honest, forged, (0, Some([192, 0, 2, 7]))),
        ("dead", dead, honest, (0, Some([192, 0, 2, 7]))),
    ] {
        let listen = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut d = dns.clone();
        d.insert("listen".into(), format!("127.0.0.1:{listen}").into());
        d.insert("enhanced-mode".into(), "redir-host".into());
        d.insert("nameserver".into(), vec![format!("127.0.0.1:{nameserver}")].into());
        d.insert("fallback".into(), vec![format!("127.0.0.1:{fallback}")].into());
        let mut cfg = Mapping::new();
        cfg.insert("dns".into(), Value::Mapping(d));
        let dir = std::env::temp_dir().join(format!("kometfy-dns-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.yaml"), serde_yaml::to_string(&cfg).unwrap()).unwrap();
        let mut core = Command::new(&bin).arg("-d").arg(&dir).spawn().unwrap();
        let started = Instant::now();
        let mut got = None;
        while got.is_none() && started.elapsed() < Duration::from_secs(15) {
            got = ask(listen, &format!("{name}.kometfy.example"));
        }
        let _ = core.kill();
        let _ = core.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Some(want), "{name}");
    }
}
