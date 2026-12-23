    use super::*;

    #[tokio::test]
    async fn first_run_marker_cannot_be_reenabled_by_a_settings_patch() {
        let dir = std::env::temp_dir().join(format!("kometfy-consent-marker-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let manager = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        assert!(manager.settings().consent_fresh);
        manager.update_settings(json!({ "onboarded": true })).await.unwrap();
        assert!(!manager.settings().consent_fresh);
        manager.update_settings(json!({ "onboarded": false, "consent_fresh": true })).await.unwrap();
        assert!(!manager.settings().consent_fresh);
        drop(manager);
        assert!(!Settings::load(&dir.join("settings.json")).consent_fresh);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn newly_consented_install_is_reported_without_waiting_for_the_periodic_tick() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!("kometfy-first-stats-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let manager = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        manager.metrics.clear(); // A fresh install may have no daily samples yet.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        manager.update_settings(json!({ "backend_url": base })).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());

        manager.update_settings(json!({ "consent_stats": true })).await.unwrap();
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        let mut request = Vec::new();
        let (header_end, body_len) = loop {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf)).await.unwrap().unwrap();
            assert!(n > 0, "request closed before the body arrived");
            request.extend_from_slice(&buf[..n]);
            if let Some(end) = request.windows(4).position(|v| v == b"\r\n\r\n") {
                let head = std::str::from_utf8(&request[..end]).unwrap();
                let len = head.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
                }).unwrap();
                if request.len() >= end + 4 + len {
                    break (end + 4, len);
                }
            }
        };
        let head = std::str::from_utf8(&request[..header_end]).unwrap();
        assert!(head.starts_with("POST /v1/stats "), "{head}");
        let body: Value = serde_json::from_slice(&request[header_end..header_end + body_len]).unwrap();
        assert_eq!(body["day"], crate::remote::today());
        assert_eq!(body["counts"]["connects"], 0);
        assert_eq!(body["counts"]["connect_ok"], 0);
        assert_eq!(body["install"], manager.settings().install_id);
        assert!(body["net"].is_null() && body["subs"].is_null());
        socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_chain_finds_its_servers_in_any_subscription() {
        let dir = std::env::temp_dir().join(format!("kometfy-pool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let manager = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        let home = manager.import_profile("proxies:\n  - {name: A, type: socks5, server: 1.1.1.1, port: 1}\n  - {name: B, type: socks5, server: 2.2.2.2, port: 2}\n", None).await.unwrap();
        let other = manager.import_profile("proxies:\n  - {name: C, type: socks5, server: 3.3.3.3, port: 3}\n  - {name: B, type: socks5, server: 9.9.9.9, port: 9}\n", None).await.unwrap();
        let active_yaml = manager.profiles.lock().unwrap().read(&other.id).unwrap();
        let mut chains = [Chain { hops: vec!["A".into(), "B".into()], profile: Some(home.id.clone()), ..Default::default() },
            Chain { hops: vec!["C".into(), "A".into()], profile: Some(other.id.clone()), ..Default::default() }];
        manager.fill_chain_pools(&mut chains, Some(&other.id), Some(&active_yaml));
        // the chain's own subscription wins over a same-named server of the active one
        assert_eq!(chains[0].pool["B"].get("server").and_then(|v| v.as_str()), Some("2.2.2.2"));
        assert!(chains[0].pool.contains_key("A"));
        // a server the active subscription has is left to it; a missing one comes from any other
        assert!(!chains[1].pool.contains_key("C"));
        assert_eq!(chains[1].pool["A"].get("server").and_then(|v| v.as_str()), Some("1.1.1.1"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_telegram_bridge_is_remembered() {
        let dir = std::env::temp_dir().join(format!("kometfy-tg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let manager = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        manager.settings.write().unwrap().tg.port = port;
        // the free mode's main switch on, so the bridge starts as soon as it is chosen
        manager.settings.write().unwrap().free_on = true;
        manager.set_tg_bridge(true).await.unwrap();
        let saved = Settings::load(&dir.join("settings.json"));
        assert!(saved.tg.enabled && saved.tg.secret.len() == 32, "{:?}", saved.tg);
        assert!(manager.state().tg.running);
        manager.set_tg_bridge(false).await.unwrap();
        assert!(!Settings::load(&dir.join("settings.json")).tg.enabled);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The big button of the free mode runs what the Tools page chose and never changes those choices: switched off
    /// and on again it brings back exactly the same tools, and a tool chosen while it is off waits for it.
    #[tokio::test]
    async fn the_free_switch_keeps_the_users_choices() {
        let dir = std::env::temp_dir().join(format!("kometfy-free-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let m = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        {
            let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let mut s = m.settings.write().unwrap();
            s.tg.port = probe.local_addr().unwrap().port();
            // only the bridge: the filters would need a core, which tests do not have
            (s.adblock, s.ai_access, s.games_dns, s.zapret.enabled) = (false, false, false, false);
        }
        // a fresh install: the bridge is chosen, but nothing runs before the press
        assert!(!m.settings().free_on && m.settings().tg.enabled && m.settings().zapret.strategy.is_empty());
        m.set_tg_bridge(true).await.unwrap();
        assert!(!m.state().tg.running, "chosen while the switch is off: it waits");
        m.set_free(true).await.unwrap();
        assert!(m.state().tg.running);
        m.set_free(false).await.unwrap();
        assert!(!m.state().tg.running);
        assert!(m.settings().tg.enabled, "the button must not undo the choice");
        m.set_tg_bridge(false).await.unwrap();
        m.set_free(true).await.unwrap();
        assert!(!m.state().tg.running, "switched off on the Tools page: the button must not bring it back");
        m.set_free(false).await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn concurrent_mutating_ops_serialize_without_deadlock() {
        let dir = std::env::temp_dir().join(format!("kometfy-concurrent-ops-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let mgr = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        {
            let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let mut s = mgr.settings.write().unwrap();
            s.tg.port = probe.local_addr().unwrap().port();
            s.free_on = true;
            s.adblock = false;
            s.ai_access = false;
            s.games_dns = false;
            s.zapret.enabled = false;
        }

        let (r1, r2, r3, r4) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                mgr.update_settings(json!({ "adblock": true })),
                mgr.set_tg_bridge(true),
                mgr.set_tg_bridge(false),
                mgr.disconnect(),
            )
        })
        .await
        .expect("mutating operations must serialize cleanly within 5s");

        r1.unwrap();
        r2.unwrap();
        r3.unwrap();
        r4.unwrap();
        assert!(mgr.settings().adblock);
        assert!(!mgr.settings().tg.enabled);
        assert!(!mgr.state().connected);

        mgr.shutdown();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn live_status_watch_is_compact_and_tracks_config_rev() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!("kometfy-live-status-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let state_emits = Arc::new(AtomicUsize::new(0));
        let state_emits_cb = state_emits.clone();
        let mgr = Manager::new(
            dir.clone(),
            Arc::new(move |ev, _| {
                if ev == "state" {
                    state_emits_cb.fetch_add(1, Ordering::SeqCst);
                }
            }),
        )
        .unwrap();

        let mut rx = mgr.subscribe_live();
        let initial_bytes = serde_json::to_vec(&*rx.borrow()).unwrap();
        assert!(
            initial_bytes.len() < 512,
            "LiveStatus must stay compact (< 512 B), got {} B",
            initial_bytes.len()
        );

        let initial_rev = mgr.config_snapshot().rev;
        mgr.emit_state();
        let rev_after_first = mgr.config_snapshot().rev;
        assert_eq!(state_emits.load(Ordering::SeqCst), 1);
        assert!(rev_after_first > initial_rev);

        // Duplicate emit_state without state change must NOT bump config_rev or re-emit full snapshot
        mgr.emit_state();
        assert_eq!(state_emits.load(Ordering::SeqCst), 1);
        assert_eq!(mgr.config_snapshot().rev, rev_after_first);

        // Live-only update (traffic rates) triggers watch notification without touching config_rev
        *mgr.traffic_rates.lock().unwrap() = (128_000, 512_000);
        mgr.emit_live();
        rx.changed().await.unwrap();
        let live = rx.borrow().clone();
        assert_eq!(live.traffic_up, 128_000);
        assert_eq!(live.traffic_down, 512_000);
        assert_eq!(live.config_rev, rev_after_first);

        mgr.shutdown();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn test_manager() -> (Arc<Manager>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("prism-lifecycle-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let manager = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        (manager, dir)
    }

    /// Without a connection the core only keeps the servers visible. When the system kills it, it comes back by
    /// itself and no error is shown. Needs a real core: the one bundled with the app, else the test passes idle.
    #[cfg(windows)]
    #[tokio::test]
    async fn an_idle_core_that_dies_comes_back_quietly() {
        let bundled = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/src-tauri/binaries/mihomo-x86_64-pc-windows-msvc.exe");
        if !bundled.is_file() {
            return;
        }
        let (manager, dir) = test_manager();
        {
            let mut s = manager.settings.write().unwrap();
            s.core_path = Some(bundled.to_string_lossy().into_owned());
            s.mixed_port = free_port();
            s.controller_port = free_port();
        }
        manager.start_core().await.unwrap();
        let first = manager.core.pid().unwrap();
        let killed = std::process::Command::new("taskkill").args(["/F", "/PID", &first.to_string()]).output().unwrap();
        assert!(killed.status.success());
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.core.pid().is_some() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        manager.handle_core_exit().await;
        let second = manager.core.pid().expect("the core is back");
        assert_ne!(first, second);
        assert!(!manager.settings().connected);
        assert_eq!(manager.state().last_error, None);
        assert!(manager.core.last_exit().contains("exit code"), "{}", manager.core.last_exit());
        manager.stop_core().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A fresh install stores the smart mode, but with no key the free tools are all there is: the bypass must
    /// not wait "while the VPN is on". The first key brings the stored mode back.
    #[tokio::test]
    async fn no_key_means_the_free_mode() {
        use crate::settings::AppMode;
        let dir = std::env::temp_dir().join(format!("kometfy-mode-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let m = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        assert_eq!(m.settings.read().unwrap().app_mode, AppMode::SmartHybridVpn);
        assert_eq!(m.settings().app_mode, AppMode::FreeAntiDpi);
        m.import_profile("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=tcp#t", None).await.unwrap();
        assert_eq!(m.settings().app_mode, AppMode::SmartHybridVpn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn selecting_a_profile_leaves_free_mode_and_loads_servers() {
        use crate::settings::AppMode;
        let dir = std::env::temp_dir().join(format!("kometfy-select-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let m = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        let meta = m
            .import_profile("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=tcp#Node1", None)
            .await
            .unwrap();
        m.update_settings(serde_json::json!({ "app_mode": "FreeAntiDPI" })).await.unwrap();
        assert_eq!(m.settings().app_mode, AppMode::FreeAntiDpi);
        m.select_profile(&meta.id).await.unwrap();
        assert_eq!(m.settings().app_mode, AppMode::SmartHybridVpn);
        let built = m.build_config(false, &BTreeMap::new()).unwrap();
        assert_eq!(built.info.proxy_count, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn proxy_readiness_rejects_a_non_socks_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(b"no").await.unwrap();
        });
        assert!(verify_macos_proxy_listener(port).await.is_err());
        server.await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn changing_bypass_restores_proxy_before_reactivating_it() {
        use std::{io::BufReader, os::unix::net::UnixStream, sync::mpsc, thread};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use crate::{macos_proxy_guard::{self, Backend}, macos_proxy_session::GuardSession};
        struct Fake(mpsc::Sender<String>);
        impl Backend for Fake {
            fn recover_previous(&mut self) -> std::result::Result<(), String> { Ok(()) }
            fn enable(&mut self, _: u16, bypass: &str) -> std::result::Result<(), String> {
                self.0.send(format!("enable:{bypass}")).unwrap(); Ok(())
            }
            fn restore(&mut self, _: u16) -> std::result::Result<(), String> {
                self.0.send("restore".into()).unwrap(); Ok(())
            }
        }
        let (app, peer) = UnixStream::pair().unwrap();
        let (events, observed) = mpsc::channel();
        let task = thread::spawn(move || {
            macos_proxy_guard::serve(&mut BufReader::new(peer.try_clone().unwrap()), &mut &peer, &mut Fake(events)).unwrap();
        });
        let guard = Arc::new(GuardSession::from_authenticated_stream(app, Duration::from_secs(2)).unwrap());
        let (manager, dir) = test_manager();
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        manager.settings.write().unwrap().mixed_port = listener.local_addr().unwrap().port();
        let proxy = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
        });
        manager.attach_proxy_guard(guard.clone()).await.unwrap();
        let identity = manager.core.test_start_inert_child();
        *manager.proxy_guard_core.lock().unwrap() = Some(identity);
        guard.enable(manager.settings().mixed_port, "old.local").unwrap();
        { let mut settings = manager.settings.write().unwrap(); settings.connected = true; settings.sysproxy_bypass = "old.local".into(); }
        manager.update_settings(json!({"sysproxy_bypass":"new.local"})).await.unwrap();
        assert!(manager.settings().connected);
        assert_eq!(observed.try_iter().collect::<Vec<_>>(), ["enable:old.local", "restore", "enable:new.local"]);
        proxy.await.unwrap();
        guard.shutdown().unwrap();
        manager.core.stop();
        task.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn changing_to_unavailable_tun_preserves_live_proxy_selection() {
        let (manager, dir) = test_manager();
        { let mut settings = manager.settings.write().unwrap(); settings.connected = true; settings.method = Method::SystemProxy; }
        assert!(manager.update_settings(json!({"method":"tun"})).await.is_err());
        assert_eq!(manager.settings().method, Method::SystemProxy);
        assert!(manager.settings().connected);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn failed_recovery_blocks_stopping_and_handoff_until_retried() {
        let (manager, dir) = test_manager();
        let backup = manager.paths.sysproxy_backup();
        std::fs::write(&backup, b"existing backup").unwrap();
        assert!(manager.stop_core().await.is_err());
        assert!(manager.state().recovery_required);
        assert!(manager.release().await.is_err());
        assert!(!manager.handoff_prepared());
        assert!(manager.start_core().await.is_err());
        assert!(backup.is_file(), "failed recovery must preserve the backup");
        std::fs::remove_file(&backup).unwrap();
        assert!(manager.retry_proxy_recovery().await.is_err(), "deleting a backup is not recovery");
        assert!(manager.state().recovery_required);
        assert!(!manager.handoff_prepared());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn prepared_handoff_blocks_new_core_start_until_cancelled() {
        let (manager, dir) = test_manager();
        assert!(!manager.release().await.unwrap());
        assert!(manager.handoff_prepared());
        assert!(manager.start_core().await.is_err());
        assert!(manager.release().await.is_err());
        assert_eq!(manager.cancel_handoff().await, Some((false, false)));
        assert!(!manager.handoff_prepared());
        assert!(manager.release().await.is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn startup_with_backup_blocks_auto_start_and_keeps_error_visible() {
        let dir = std::env::temp_dir().join(format!("prism-lifecycle-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let backup = dir.join("sysproxy_backup.json");
        std::fs::write(&backup, b"unfinished recovery").unwrap();
        let manager = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        manager.startup(true).await;
        let state = manager.state();
        assert!(state.recovery_required);
        assert!(!state.core.running);
        assert!(state.last_error.as_deref().is_some_and(|e| e.contains("recovery")));
        manager.clear_error();
        assert!(manager.state().last_error.is_some());
        assert!(manager.connect().await.is_err());
        assert!(manager.update_settings(serde_json::json!({"mixed_port": 12345})).await.is_err());
        assert!(backup.is_file());
        manager.monitor.lock().unwrap().take().unwrap().abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn attached_guard_retries_failed_recovery_without_opening_preview_gate() {
        use std::{io::BufReader, os::unix::net::UnixStream, thread};
        use crate::{macos_proxy_guard::{self, Backend}, macos_proxy_session::GuardSession};
        struct Fake { failures: usize }
        impl Backend for Fake {
            fn recover_previous(&mut self) -> std::result::Result<(), String> { Ok(()) }
            fn enable(&mut self, _: u16, _: &str) -> std::result::Result<(), String> { Ok(()) }
            fn restore(&mut self, _: u16) -> std::result::Result<(), String> {
                if self.failures > 0 { self.failures -= 1; Err("injected failure".into()) } else { Ok(()) }
            }
        }
        let (app, peer) = UnixStream::pair().unwrap();
        let task = thread::spawn(move || {
            let mut fake = Fake { failures: 1 };
            macos_proxy_guard::serve(&mut BufReader::new(peer.try_clone().unwrap()), &mut &peer, &mut fake).unwrap();
        });
        let guard = Arc::new(GuardSession::from_authenticated_stream(app, Duration::from_secs(2)).unwrap());
        let (manager, dir) = test_manager();
        manager.attach_proxy_guard(guard.clone()).await.unwrap();
        assert!(manager.connect().await.is_err(), "unverified guard must not open the preview gate");
        guard.enable(7890, "localhost;<local>").unwrap();
        assert!(manager.stop_core().await.is_err());
        assert!(manager.state().recovery_required);
        manager.retry_proxy_recovery().await.unwrap();
        assert!(!manager.state().recovery_required);
        guard.shutdown().unwrap();
        task.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn monitor_restores_orphaned_proxy_even_without_expected_running_flag() {
        use std::{io::BufReader, os::unix::net::UnixStream, sync::mpsc, thread};
        use crate::{macos_proxy_guard::{self, Backend}, macos_proxy_session::GuardSession, macos_proxy_client::State};
        struct Fake(mpsc::Sender<&'static str>);
        impl Backend for Fake {
            fn recover_previous(&mut self) -> std::result::Result<(), String> { Ok(()) }
            fn enable(&mut self, _: u16, _: &str) -> std::result::Result<(), String> { Ok(()) }
            fn restore(&mut self, _: u16) -> std::result::Result<(), String> { self.0.send("restore").unwrap(); Ok(()) }
        }
        let (app, peer) = UnixStream::pair().unwrap();
        let (events, observed) = mpsc::channel();
        let task = thread::spawn(move || {
            let mut fake = Fake(events);
            macos_proxy_guard::serve(&mut BufReader::new(peer.try_clone().unwrap()), &mut &peer, &mut fake).unwrap();
        });
        let guard = Arc::new(GuardSession::from_authenticated_stream(app, Duration::from_secs(2)).unwrap());
        let (manager, dir) = test_manager();
        manager.attach_proxy_guard(guard.clone()).await.unwrap();
        guard.enable(7890, "").unwrap();
        manager.settings.write().unwrap().connected = true;
        assert!(!manager.expected_running.load(SeqCst));
        manager.spawn_monitor();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if guard.try_state().unwrap() == Some(State::Idle) && !manager.settings().connected { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await.unwrap();
        assert_eq!(observed.try_recv().unwrap(), "restore");
        assert!(!manager.settings().connected);
        assert!(!manager.recovery_required.load(SeqCst));
        assert!(manager.connect().await.is_err(), "preview gate remains closed");
        manager.monitor.lock().unwrap().take().unwrap().abort();
        guard.shutdown().unwrap();
        task.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn orphaned_proxy_recovery_failure_stays_visible_and_can_be_retried() {
        use std::{io::BufReader, os::unix::net::UnixStream, thread};
        use crate::{macos_proxy_guard::{self, Backend}, macos_proxy_session::GuardSession};
        struct Fake(bool);
        impl Backend for Fake {
            fn recover_previous(&mut self) -> std::result::Result<(), String> { Ok(()) }
            fn enable(&mut self, _: u16, _: &str) -> std::result::Result<(), String> { Ok(()) }
            fn restore(&mut self, _: u16) -> std::result::Result<(), String> {
                if self.0 { self.0 = false; Err("injected failure".into()) } else { Ok(()) }
            }
        }
        let (app, peer) = UnixStream::pair().unwrap();
        let task = thread::spawn(move || {
            let mut fake = Fake(true);
            macos_proxy_guard::serve(&mut BufReader::new(peer.try_clone().unwrap()), &mut &peer, &mut fake).unwrap();
        });
        let guard = Arc::new(GuardSession::from_authenticated_stream(app, Duration::from_secs(2)).unwrap());
        let (manager, dir) = test_manager();
        manager.attach_proxy_guard(guard.clone()).await.unwrap();
        guard.enable(7890, "").unwrap();
        manager.handle_core_exit().await;
        assert!(manager.state().recovery_required);
        assert!(manager.state().last_error.as_deref().is_some_and(|error| error.contains("recovery")));
        manager.retry_proxy_recovery().await.unwrap();
        assert!(!manager.state().recovery_required);
        guard.shutdown().unwrap();
        task.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn replaced_core_restores_old_proxy_without_stopping_replacement() {
        use std::{io::BufReader, os::unix::net::UnixStream, thread};
        use crate::{macos_proxy_guard::{self, Backend}, macos_proxy_session::GuardSession, macos_proxy_client::State};
        struct Fake;
        impl Backend for Fake {
            fn recover_previous(&mut self) -> std::result::Result<(), String> { Ok(()) }
            fn enable(&mut self, _: u16, _: &str) -> std::result::Result<(), String> { Ok(()) }
            fn restore(&mut self, _: u16) -> std::result::Result<(), String> { Ok(()) }
        }
        let (app, peer) = UnixStream::pair().unwrap();
        let task = thread::spawn(move || {
            let mut fake = Fake;
            macos_proxy_guard::serve(&mut BufReader::new(peer.try_clone().unwrap()), &mut &peer, &mut fake).unwrap();
        });
        let guard = Arc::new(GuardSession::from_authenticated_stream(app, Duration::from_secs(2)).unwrap());
        let (manager, dir) = test_manager();
        manager.attach_proxy_guard(guard.clone()).await.unwrap();
        let original = manager.core.test_start_inert_child();
        *manager.proxy_guard_core.lock().unwrap() = Some(original.clone());
        guard.enable(7890, "").unwrap();
        manager.settings.write().unwrap().connected = true;
        manager.expected_running.store(true, SeqCst);
        assert!(manager.core.stop_if_identity(&original));
        let replacement = manager.core.test_start_inert_child();
        manager.handle_core_exit().await;
        assert_eq!(guard.state().unwrap(), State::Idle);
        assert!(manager.core.identity_is_running(&replacement));
        assert!(!manager.settings().connected);
        assert!(manager.expected_running.load(SeqCst));
        guard.shutdown().unwrap();
        task.join().unwrap();
        assert!(manager.core.stop_if_identity(&replacement));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn guard_cannot_mask_a_late_legacy_backup() {
        use std::os::unix::net::UnixStream;
        let (manager, dir) = test_manager();
        std::fs::write(manager.paths.sysproxy_backup(), b"legacy backup").unwrap();
        let (app, _peer) = UnixStream::pair().unwrap();
        let guard = Arc::new(crate::macos_proxy_session::GuardSession::from_authenticated_stream(app, Duration::from_secs(2)).unwrap());
        assert!(manager.attach_proxy_guard(guard).await.is_err());
        assert!(manager.state().recovery_required);
        std::fs::remove_file(manager.paths.sysproxy_backup()).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn deleting_legacy_backup_after_attach_does_not_clear_recovery() {
        use std::os::unix::net::UnixStream;
        let (manager, dir) = test_manager();
        let (app, _peer) = UnixStream::pair().unwrap();
        let guard = Arc::new(crate::macos_proxy_session::GuardSession::from_authenticated_stream(app, Duration::from_secs(2)).unwrap());
        manager.attach_proxy_guard(guard).await.unwrap();
        std::fs::write(manager.paths.sysproxy_backup(), b"legacy backup").unwrap();
        assert!(manager.retry_proxy_recovery().await.is_err());
        std::fs::remove_file(manager.paths.sysproxy_backup()).unwrap();
        assert!(manager.retry_proxy_recovery().await.is_err());
        assert!(manager.state().recovery_required);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn log_line_parsed() {
        let v = parse_log(r#"time="2026-11-05T10:00:00+03:00" level=warning msg="dial \"x\" failed""#);
        assert_eq!(v["level"], "warning");
        assert_eq!(v["msg"], "dial \"x\" failed");
    }

    #[test]
    fn plain_line_falls_back() {
        let v = parse_log("hello");
        assert_eq!(v["msg"], "hello");
        assert_eq!(v["level"], "info");
    }

    #[tokio::test]
    async fn saving_settings_without_profiles_preserves_stored_smart_mode() {
        use crate::settings::AppMode;
        let dir = std::env::temp_dir().join(format!("kometfy-save-raw-mode-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let m = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        assert_eq!(m.settings().app_mode, AppMode::FreeAntiDpi, "effective mode without profile is free");
        m.set_free(false).await.unwrap();
        let on_disk = Settings::load(&dir.join("settings.json"));
        assert_eq!(
            on_disk.app_mode,
            AppMode::SmartHybridVpn,
            "save_settings must persist stored app_mode instead of derived FreeAntiDPI"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn swap_reserved_ports_rebinds_busy_controller_and_mixed_ports() {
        let dir = std::env::temp_dir().join(format!("kometfy-port-swap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let m = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        let busy_ctl = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy_mix = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ctl_port = busy_ctl.local_addr().unwrap().port();
        let mix_port = busy_mix.local_addr().unwrap().port();
        {
            let mut s = m.settings.write().unwrap();
            s.controller_port = ctl_port;
            s.mixed_port = mix_port;
        }
        m.swap_reserved_ports();
        let after = m.settings();
        assert_ne!(after.controller_port, ctl_port, "busy controller port must be swapped");
        assert_ne!(after.mixed_port, mix_port, "busy mixed port must be swapped");
        assert_ne!(after.controller_port, after.mixed_port, "swapped ports must be distinct");
        drop((busy_ctl, busy_mix));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn swap_reserved_ports_moves_a_proxy_port_taken_over_udp() {
        let dir = std::env::temp_dir().join(format!("kometfy-port-swap-udp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let m = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        // free over TCP, taken over UDP: mihomo would open no proxy port at all
        let udp = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = udp.local_addr().unwrap().port();
        m.settings.write().unwrap().mixed_port = port;
        m.swap_reserved_ports();
        let moved = m.settings().mixed_port;
        assert_ne!(moved, port, "a proxy port busy over UDP must be swapped");
        assert!(std::net::TcpListener::bind(("127.0.0.1", moved)).is_ok(), "{moved} is busy over TCP");
        assert!(std::net::UdpSocket::bind(("127.0.0.1", moved)).is_ok(), "{moved} is busy over UDP");
        drop(udp);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_ready_while_aborts_immediately_when_core_exits() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let unused_port = listener.local_addr().unwrap().port();
        drop(listener);
        let ctl = Controller::new(controller::http_client(), unused_port, "sec".into());
        let started = Instant::now();
        let ready = ctl.wait_ready_while(Duration::from_secs(30), || false).await;
        assert!(!ready);
        assert!(started.elapsed() < Duration::from_secs(2), "must abort immediately when core is dead");
    }

    #[test]
    fn disable_tun_sync_closes_connections_and_disables_tun_over_http() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).unwrap();
                seen.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
            }
            seen
        });
        Controller::disable_tun_sync(port, "test-secret");
        let reqs = srv.join().unwrap();
        assert!(reqs[0].starts_with("DELETE /connections "));
        assert!(reqs[0].contains("Authorization: Bearer test-secret"));
        assert!(reqs[1].starts_with("PATCH /configs "));
        assert!(reqs[1].contains(r#"{"tun":{"enable":false}}"#));
    }

    #[test]
    fn write_atomic_handles_concurrent_writers() {
        let dir = std::env::temp_dir().join(format!("kometfy-atomic-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("state.json");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let f = file.clone();
                std::thread::spawn(move || {
                    for j in 0..10 {
                        crate::util::write_atomic(&f, format!("{i}:{j}").as_bytes()).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(file.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn network_change_handler_invalidates_lan_cache_and_serializes_cleanly() {
        let dir = std::env::temp_dir().join(format!("kometfy-net-change-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let mgr = Manager::new(dir.clone(), Arc::new(|_, _| {})).unwrap();
        let stale = crate::lan::Lan {
            addresses: vec![crate::lan::LanAddress {
                name: "stale-wifi".into(),
                ip: "192.0.2.99".into(),
            }],
            local: vec!["192.0.2.99".into()],
        };
        *mgr.lan_cache.lock().unwrap() = Some((Instant::now(), stale));

        mgr.handle_network_change("test-wifi-roam").await;
        let current_lan = mgr.state().lan;
        assert!(
            !current_lan.addresses.iter().any(|a| a.ip == "192.0.2.99"),
            "handle_network_change must invalidate and refresh stale cached LAN adapters"
        );
        assert!(!mgr.state().connected);

        mgr.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_second_address_source_gives_the_address_and_the_country() {
        let v = helpers::trace_ip("fl=1\nip=203.0.113.7\nts=1\ncolo=ARN\nloc=RU\nwarp=on\n").unwrap();
        assert_eq!((v["ip"].as_str(), v["country_code"].as_str(), v["flag"].as_str()), (Some("203.0.113.7"), Some("RU"), Some("🇷🇺")));
        assert_eq!(helpers::trace_ip("ip=2001:db8::1\nloc=\n").unwrap()["flag"], "");
        assert!(helpers::trace_ip("<html>blocked</html>").is_none());
    }

    #[test]
    fn zapret_does_not_start_beside_the_free_warp() {
        use crate::settings::{AppMode, FreeEngine, Settings};
        let s = |app_mode, free_engine, free_on| Settings { app_mode, free_engine, free_on, ..Default::default() };
        assert!(helpers::zapret_paused_by_vpn(&s(AppMode::FreeAntiDpi, FreeEngine::Warp, true)));
        assert!(!helpers::zapret_paused_by_vpn(&s(AppMode::FreeAntiDpi, FreeEngine::Zapret, true)));
        assert!(!helpers::zapret_paused_by_vpn(&s(AppMode::SmartHybridVpn, FreeEngine::Warp, true)), "the engine belongs to the free mode");
    }
