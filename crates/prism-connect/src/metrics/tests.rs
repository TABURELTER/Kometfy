    use std::time::Instant;
    use crate::error::Error;
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("prism-metrics-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_failure_gets_a_code_from_the_list_and_never_its_text() {
        let m = |t: &str| Error::msg(t);
        let core = |step: Step, t: &str| code(classify(if step == Step::Capture { Stage::Capture } else { Stage::Start }, &m(t)), step, &m(t));
        assert_eq!(core(Step::Ready, "the core was still downloading its rule lists after 40 s"), "core.providers");
        assert_eq!(core(Step::Ready, "core did not become ready in 40 s"), "core.not_ready");
        assert_eq!(core(Step::Check, "proxy 'my-server.example': unsupported cipher"), "core.config");
        assert_eq!(core(Step::Ready, "listen tcp 127.0.0.1:7890: bind: Only one usage of each socket address"), "core.port");
        assert_eq!(core(Step::Capture, "failed to set the system proxy"), "app.capture");
        assert_eq!(core(Step::Ready, "dial tcp 1.2.3.4:443: i/o timeout"), "network.timeout");
        assert_eq!(code(Fail::User, Step::Prepare, &Error::NeedAdmin), "user.admin");
        assert_eq!(code(classify(Stage::Subscription, &m("HTTP 403 Forbidden")), Step::Prepare, &m("HTTP 403 Forbidden")), "subscription.refused");
    }

    #[test]
    fn children_are_found_at_every_depth_and_only_under_the_root() {
        // 10 is the app; 11 its WebView2 browser with 12 and 13 under it; 20 is someone else's
        let pairs = [(10, 1), (11, 10), (12, 11), (13, 11), (20, 1), (21, 20)];
        let mut got = children_of(10, &pairs);
        got.sort();
        assert_eq!(got, vec![11, 12, 13]);
        assert!(children_of(21, &pairs).is_empty());
    }

    #[test]
    #[cfg(any(windows, target_os = "linux", target_os = "android", target_os = "macos"))]
    fn a_busy_process_reads_as_a_share_of_one_core_and_shows_now() {
        let dir = temp("cpu");
        let m = Metrics::open(file_in(&dir), true);
        let s = Sampler::default();
        let me = std::process::id();
        s.take(&m, "app", &[me]);
        let start = Instant::now();
        let mut x = 0u64;
        while start.elapsed() < Duration::from_millis(1100) {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        }
        std::hint::black_box(x);
        s.take(&m, "app", &[me]);
        let now = m.summary(1).now;
        let cpu = now.get(&format!("{}.app", name::CPU_PCT)).copied().unwrap_or(0.0);
        // one thread spinning for a second is most of one core, whatever the number of cores
        assert!(cpu > 50.0, "{cpu}");
        assert!(now.contains_key(&format!("{}.app", name::MEMORY_MB)));
    }

    #[test]
    fn percentiles_stay_inside_what_was_seen() {
        let mut h = Hist::default();
        for v in [120.0, 130.0, 140.0, 900.0, 1200.0] {
            h.add(MS, v);
        }
        let (p50, p95) = (h.quantile(MS, 0.5), h.quantile(MS, 0.95));
        assert!((100.0..=250.0).contains(&p50), "{p50}");
        assert!(p95 > p50 && p95 <= 1200.0, "{p95}");
        assert_eq!(h.max, 1200.0);
        assert_eq!(h.n, 5);
        // one sample: every percentile is that sample or below it
        let mut one = Hist::default();
        one.add(MS, 1200.0);
        assert!(one.quantile(MS, 0.5) <= 1200.0);
    }

    #[test]
    fn one_bad_value_does_not_poison_the_histogram() {
        let mut h = Hist::default();
        h.add(MS, f64::NAN);
        h.add(MS, -1.0);
        assert_eq!(h.n, 0);
        assert_eq!(h.quantile(MS, 0.95), 0.0);
    }

    #[test]
    fn failures_by_other_parties_do_not_count_against_reliability() {
        let dir = temp("rel");
        let m = Metrics::open(file_in(&dir), true);
        for _ in 0..8 {
            m.count(name::CONNECT_ATTEMPTS);
            m.count(name::CONNECT_OK);
        }
        for kind in [Fail::Core, Fail::Network, Fail::Network, Fail::Subscription, Fail::User] {
            m.count(name::CONNECT_ATTEMPTS);
            m.failed(name::CONNECT_FAILED, kind);
        }
        let r = m.summary(30).reliability;
        assert_eq!((r.attempts, r.ok, r.core, r.network, r.subscription, r.user), (13, 8, 1, 2, 1, 1));
        // 1 own failure out of 8 successes + 1: the two timeouts, the provider and the user are not counted
        let pct = r.own_failure_pct.unwrap();
        assert!((pct - 100.0 / 9.0).abs() < 1e-9, "{pct}");
        let s = m.summary(30);
        assert!(s.recent.iter().all(|e| e.detail != "user"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nothing_is_kept_when_statistics_are_off() {
        let dir = temp("off");
        let m = Metrics::open(file_in(&dir), false);
        m.count(name::CONNECT_OK);
        m.observe(name::CONNECT_MS, 100.0);
        m.event("x", "y");
        let s = m.summary(30);
        assert!(s.counts.is_empty() && s.stats.is_empty() && s.recent.is_empty());
        m.flush();
        assert!(!file_in(&dir).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_file_keeps_aggregates_not_operations() {
        let dir = temp("size");
        let m = Metrics::open(file_in(&dir), true);
        for i in 0..5_000 {
            m.millis(name::CONNECT_MS, Duration::from_millis(100 + i % 700));
            m.event("connect_failed", "network");
        }
        m.flush();
        let size = std::fs::metadata(file_in(&dir)).unwrap().len();
        assert!(size < 16 * 1024, "{size} bytes");
        let again = Metrics::open(file_in(&dir), true).summary(30);
        assert_eq!(again.stats[name::CONNECT_MS].n, 5_000);
        assert_eq!(again.recent.len(), RECENT_MAX);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn old_days_fall_out() {
        let mut s = Store::default();
        for i in 0..(KEEP_DAYS + 5) {
            s.days.insert(format!("2026-01-{i:03}"), Day::default());
        }
        prune(&mut s);
        assert_eq!(s.days.len(), KEEP_DAYS);
        assert!(!s.days.contains_key("2026-01-000"));
    }

    #[test]
    fn a_leftover_marker_is_a_crash_only_with_a_panic_in_it() {
        let dir = temp("session");
        let m = Metrics::open(file_in(&dir), true);
        m.start_session();
        assert_eq!(m.summary(30).counts.get(name::UNCLEAN_EXIT), None);
        // killed without a word
        let m = Metrics::open(file_in(&dir), true);
        m.start_session();
        m.flush();
        assert_eq!(m.summary(30).counts.get(name::UNCLEAN_EXIT), Some(&1));
        // a panic wrote its note, then the process died
        std::fs::write(dir.join("session.lock"), "panic").unwrap();
        let m = Metrics::open(file_in(&dir), true);
        m.start_session();
        assert_eq!(m.summary(30).counts.get(name::APP_CRASH), Some(&1));
        // a clean exit leaves nothing behind
        m.end_session();
        let m = Metrics::open(file_in(&dir), true);
        m.start_session();
        assert_eq!(m.summary(30).counts.get(name::APP_CRASH), Some(&1));
        assert_eq!(m.summary(30).counts.get(name::UNCLEAN_EXIT), Some(&1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn failures_are_told_apart() {
        let msg = |s: &str| Error::msg(s);
        assert_eq!(classify(Stage::Start, &Error::NeedAdmin), Fail::User);
        assert_eq!(classify(Stage::Start, &Error::CoreMissing), Fail::User);
        assert_eq!(classify(Stage::Start, &msg("core rejected the config: proxy 'a' unsupported")), Fail::Core);
        assert_eq!(classify(Stage::Start, &msg("core did not become ready")), Fail::Core);
        assert_eq!(classify(Stage::Start, &msg("dial tcp 1.2.3.4:443: i/o timeout")), Fail::Network);
        assert_eq!(classify(Stage::Start, &msg("the profile has no servers")), Fail::Subscription);
        assert_eq!(classify(Stage::Capture, &msg("TUN adapter 'PrismRoute' did not start.")), Fail::Core);
        assert_eq!(classify(Stage::Capture, &msg(crate::manager::NO_NETWORK)), Fail::Network);
        assert_eq!(classify(Stage::Capture, &msg("could not write the registry")), Fail::App);
        assert_eq!(classify(Stage::Subscription, &msg("error sending request: dns error")), Fail::Network);
        assert_eq!(classify(Stage::Subscription, &msg("HTTP 403: device limit reached")), Fail::Subscription);
        assert_eq!(classify(Stage::Start, &Error::Io(std::io::Error::other("disk"))), Fail::App);
    }

    #[test]
    fn this_process_can_be_measured() {
        let me = sample_process(std::process::id());
        #[cfg(any(windows, target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            let me = me.expect("own process");
            assert!(me.working_set_mb > 1.0 && me.cpu_secs >= 0.0);
            let m = Metrics::open(std::env::temp_dir().join(format!("prism-sampler-{}.json", std::process::id())), true);
            let s = Sampler::default();
            s.take(&m, "app", &[std::process::id()]);
            assert!(m.summary(1).stats.contains_key("working_set_mb.app"));
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "android", target_os = "macos")))]
        assert!(me.is_none());
    }

#[cfg(test)]
mod stats_errors_tests {
    use super::*;

    #[test]
    fn the_statistics_get_codes_hangs_and_module_errors_and_nothing_else() {
        let counts: std::collections::BTreeMap<String, u64> = [
            ("connect_error.core.not_ready", 2),
            ("hang.connect", 1),
            ("hang.ui", 3),
            ("log_error.manager", 5),
            ("connect_attempts", 9),
            ("app_start", 4),
        ]
        .into_iter()
        .map(|(k, n)| (k.to_string(), n))
        .collect();
        let e = errors_for_stats(&counts);
        let keys: Vec<&str> = e.keys().map(String::as_str).collect();
        assert_eq!(keys, ["core.not_ready", "hang.connect", "hang.ui", "log.manager"]);
        assert_eq!(e["log.manager"], 5);
    }
}
