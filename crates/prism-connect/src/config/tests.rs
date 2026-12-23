    use super::*;
    use super::overlays::{ROBLOX_CDN, ROBLOX_DNS};

    #[test]
    fn the_dpi_route_sits_above_the_catch_all() {
        let yaml = "proxies: []\nrules:\n  - DOMAIN-SUFFIX,lan,DIRECT\n  - MATCH,DIRECT\n";
        let out = with_dpi(yaml, 10880, &["youtube.com".to_string(), "example.org".to_string()]).unwrap();
        let root: Mapping = serde_yaml::from_str(&out).unwrap();
        let rules: Vec<&str> = root.get("rules").and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(rules.first(), Some(&"DOMAIN-SUFFIX,lan,DIRECT"));
        assert_eq!(rules.last(), Some(&"MATCH,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,youtube.com,DPI") && rules.contains(&"DOMAIN-SUFFIX,example.org,DPI"));
        assert!(rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),DIRECT") && rules.contains(&"RULE-SET,kometfy-youtube,DPI"));
        assert!(root.get("rule-providers").and_then(Value::as_mapping).is_some_and(|m| m.contains_key("kometfy-discord")));
        assert!(out.contains("10880") && out.contains("socks5"));
    }

    #[test]
    fn ads_are_refused_below_the_users_rules() {
        let yaml = "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}\nrules:\n  - MATCH,a\n";
        let mut s = Settings { adblock: true, ..Settings::default() };
        let user = vec![user("DOMAIN-SUFFIX", "ads.example", "DIRECT")];
        let b = build_with_rules(Some(yaml), None, &s, &[], &user, false).unwrap();
        let r = b.yaml.lines().filter(|l| l.trim_start().starts_with("- ")).map(|l| l.trim_start()[2..].trim().to_string()).collect::<Vec<_>>();
        let at = |x: &str| r.iter().position(|l| l == x).unwrap_or_else(|| panic!("{x} missing"));
        assert!(at("DOMAIN-SUFFIX,ads.example,DIRECT") < at(ADS_RULE));
        assert!(at(ADS_RULE) < at(LAN_RULES[0]));
        assert!(b.yaml.contains("kometfy-ads-all.mrs"), "the ad list is a rule set the core downloads");
        // the bigger list sits right below it
        let more = with_more_ads(&b.yaml).unwrap();
        let r: Vec<&str> = more.lines().map(str::trim).collect();
        let i = r.iter().position(|l| *l == format!("- {ADS_RULE}")).unwrap();
        assert_eq!(r[i + 1], format!("- RULE-SET,{ADS_MORE},REJECT"));
        assert!(more.contains("./ruleset/kometfy-ads-more.mrs"));
        s.adblock = false;
        let b = build_with_rules(Some(yaml), None, &s, &[], &user, false).unwrap();
        assert!(!b.yaml.contains(ADS_RULE));
    }

    #[test]
    fn games_ask_nulls_dns_and_go_direct_above_the_profiles_rules() {
        let yaml = "proxies:\n  - {name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}\nrules:\n  - DOMAIN-SUFFIX,brawlstarsgame.com,a\n  - MATCH,a\n";
        let s = Settings { adblock: true, ..Settings::default() };
        let b = build_with_rules(Some(yaml), None, &s, &[], &[], false).unwrap();
        // no gaming DNS from the app: Roblox's pictures get their resolver, Supercell's names and rules are left alone
        let roblox: Mapping = serde_yaml::from_str(&with_games(&b.yaml, &[], &[]).unwrap()).unwrap();
        let policy = roblox.get("dns").and_then(|d| d.get("nameserver-policy")).and_then(Value::as_mapping).unwrap();
        assert_eq!(policy.get(ROBLOX_CDN).and_then(Value::as_sequence).and_then(|s| s[0].as_str()), Some(ROBLOX_DNS));
        assert!(policy.get("+.brawlstarsgame.com").is_none());
        assert!(!serde_yaml::to_string(&roblox).unwrap().contains("kometfy-games"));
        let out = with_games(&b.yaml, &["supercell.net".into(), "newgame.example".into()], &["https://dns.example/dns-query".into()]).unwrap();
        assert!(out.contains("+.newgame.example"));
        let root: Mapping = serde_yaml::from_str(&out).unwrap();
        let policy = root.get("dns").and_then(|d| d.get("nameserver-policy")).and_then(Value::as_mapping).unwrap();
        let servers = policy.get("+.brawlstarsgame.com").and_then(Value::as_sequence).unwrap();
        assert_eq!(servers[0].as_str(), Some("https://dns.example/dns-query"));
        let r: Vec<&str> = root.get("rules").and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_str).collect();
        let at = |x: &str| r.iter().position(|l| *l == x).unwrap_or_else(|| panic!("{x} missing"));
        // below ad blocking, above the LAN rules and the profile's own route for the game
        assert!(at(ADS_RULE) < at("RULE-SET,kometfy-games,DIRECT"));
        assert!(at("RULE-SET,kometfy-games,DIRECT") < at(LAN_RULES[0]));
        assert!(at(LAN_RULES[0]) < at("DOMAIN-SUFFIX,brawlstarsgame.com,a"));
    }

    #[test]
    fn ai_goes_through_the_proxy_above_the_quic_rule_and_the_catch_all() {
        let yaml = "rules:\n  - MATCH,DIRECT\n";
        assert_eq!(with_ai(yaml, &[], &[]).unwrap(), yaml, "no AI proxy from the app: nothing changes");
        let out = with_dpi(&with_ai(yaml, &[], &["proxy.example:8888".into(), "192.0.2.7:8080".into()]).unwrap(), 10880, &[]).unwrap();
        let r: Vec<&str> = out.lines().map(str::trim).filter(|l| l.starts_with("- ") && l.contains(',')).collect();
        let at = |x: &str| r.iter().position(|l| l.ends_with(x)).unwrap_or_else(|| panic!("{x} missing"));
        assert!(at("community.openai.com,DIRECT") < at("RULE-SET,kometfy-ai,Kometfy AI"));
        assert!(at("(RULE-SET,kometfy-ai)),REJECT") < at("RULE-SET,kometfy-ai,Kometfy AI"));
        assert!(at("RULE-SET,kometfy-ai,Kometfy AI") < at("(DST-PORT,443)),DIRECT"));
        assert_eq!(r.last().copied(), Some("- MATCH,DIRECT"));
        assert!(out.contains("+.chatgpt.com") && out.contains("proxy.example") && out.contains("Kometfy AI 2") && out.contains("8080"));
        // every name is a plain domain
        assert!(AI_SITES.iter().all(|d| crate::zapret::clean_domain(d).as_deref() == Some(*d)));
        // the closed services ride along, the names that stay off the shared proxy do not
        assert!(out.contains("+.notion.so") && out.contains("+.canva.com"));
        assert!(proxy_sites().count() > 100 && proxy_sites().all(|d| crate::zapret::clean_domain(d).as_deref() == Some(d)));
        for off in ["googleapis.com", "gstatic.com", "googleusercontent.com", "www.google.com", "windowsupdate.com", "githubusercontent.com"] {
            assert!(!proxy_sites().any(|d| d == off || d.ends_with(&format!(".{off}"))), "{off} stays off the proxy");
        }
        assert!(!out.contains("+.googleapis.com") && out.contains("+.generativelanguage.googleapis.com"));
    }

    #[test]
    fn macos_tun_binds_outbound_to_the_physical_default_interface() {
        let input = "tun: {enable: true, auto-detect-interface: true}\nproxies:\n  - {name: test, type: socks5, server: 192.0.2.4, port: 1080}\n";
        let output = bind_macos_tun_outbound(input, "en0").unwrap();
        let root = parse_root(Some(&output)).unwrap();
        assert_eq!(root.get("interface-name").and_then(Value::as_str), Some("en0"));
        assert_eq!(root.get("tun").and_then(Value::as_mapping).unwrap().get("auto-detect-interface").and_then(Value::as_bool), Some(false));
        assert!(bind_macos_tun_outbound(input, "utun6").is_err());
        let conflicting = "tun: {enable: true}\nproxies: [{name: test, interface-name: en1}]\n";
        assert!(bind_macos_tun_outbound(conflicting, "en0").is_err());
        let provider = "tun: {enable: true}\nproxy-providers: {test: {type: http, url: 'https://example.invalid/list'}}\n";
        assert!(bind_macos_tun_outbound(provider, "en0").is_err());
        let empty_provider = "tun: {enable: true}\nproxy-providers: {}\n";
        assert!(bind_macos_tun_outbound(empty_provider, "en0").is_ok());
        // the files the app itself writes for WARP, and nothing that only looks like them
        let own = |id: &str, kind: &str, path: &str| {
            bind_macos_tun_outbound(&format!("tun: {{enable: true}}\nproxy-providers: {{{id}: {{type: {kind}, path: {path}}}}}\n"), "en0").is_ok()
        };
        assert!(own("kometfy-warp-1", "file", "./kometfy-warp-1.yaml"));
        assert!(!own("kometfy-warp-1", "http", "./kometfy-warp-1.yaml"));
        assert!(!own("kometfy-warp-1", "file", "./other.yaml"));
        assert!(!own("kometfy-warp-x", "file", "./kometfy-warp-x.yaml"));
        assert!(!own("mine", "file", "./mine.yaml"));
    }

    #[test]
    fn preopened_tun_uses_external_routes_and_intercepts_dns() {
        let plan = crate::tun_macos_interface::TunInterfacePlan::experimental_ipv4();
        let input = "ipv6: true\ndns: {fake-ip-range: 198.18.0.1/18}\ntun:\n  enable: true\n  mtu: 9000\n  inet6-address: ['fd00::1/126']\n  auto-route: true\n  auto-detect-interface: true\n  strict-route: true\n  dns-hijack: ['any:53']\n";
        let result = configure_preopened_tun(input, 42, plan).unwrap();
        let root = parse_root(Some(&result)).unwrap();
        let tun = root.get("tun").unwrap().as_mapping().unwrap();
        assert_eq!(tun.get("file-descriptor").and_then(Value::as_i64), Some(42));
        assert_eq!(tun.get("mtu").and_then(Value::as_i64), Some(i64::from(plan.mtu())));
        assert!(tun.get("inet6-address").and_then(Value::as_sequence).unwrap().is_empty());
        assert_eq!(tun.get("dns-hijack").and_then(Value::as_sequence).unwrap().len(), 2);
        assert_eq!(root.get("dns").and_then(Value::as_mapping).unwrap().get("fake-ip-range").and_then(Value::as_str), Some("198.18.0.1/18"));
        for key in ["auto-route", "auto-redirect", "strict-route"] {
            assert_eq!(tun.get(key).and_then(Value::as_bool), Some(false));
        }
        assert_eq!(tun.get("auto-detect-interface").and_then(Value::as_bool), Some(true));
        assert_eq!(tun.get("dns-mode").and_then(Value::as_str), Some("disabled"));
        assert!(configure_preopened_tun(input, 2, plan).is_err());
        assert!(configure_preopened_tun("tun: {enable: false}", 42, plan).is_err());
        assert!(configure_preopened_tun("{}", 42, plan).is_err());
    }

    #[test]
    fn the_free_mode_hands_fake_addresses_only_to_what_the_core_works_on() {
        let free = "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, fake-ip-filter: ['*.lan']}\n\
            rule-providers:\n  kometfy-youtube: {type: http, behavior: domain, format: mrs, url: 'https://x', path: ./y.mrs}\n\
            rules:\n- PROCESS-NAME,bf6.exe,DIRECT\n- IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n- AND,((NETWORK,UDP),(DOMAIN-SUFFIX,googlevideo.com)),DPI\n\
            - AND,((NETWORK,UDP),(DST-PORT,443)),DIRECT\n- RULE-SET,kometfy-youtube,DPI\n- DOMAIN-SUFFIX,discord.com,DPI\n- DOMAIN,ads.example,REJECT\n- MATCH,DIRECT\n";
        let out = fake_ip_only_for_core(free).unwrap().expect("a free config splits");
        let root: Mapping = serde_yaml::from_str(&out).unwrap();
        let dns = root.get("dns").and_then(Value::as_mapping).unwrap();
        assert_eq!(dns.get("fake-ip-filter-mode").and_then(Value::as_str), Some("whitelist"));
        let names: Vec<&str> = dns.get("fake-ip-filter").and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(names, ["+.googlevideo.com", "rule-set:kometfy-youtube", "+.discord.com", "ads.example"]);
        // something told apart by address, or a catch-all through a proxy, needs the whole traffic
        assert!(fake_ip_only_for_core(&free.replace("MATCH,DIRECT", "MATCH,PROXY")).unwrap().is_none());
        assert!(fake_ip_only_for_core(&free.replace("IP-CIDR,10.0.0.0/8,DIRECT", "IP-CIDR,10.0.0.0/8,DPI")).unwrap().is_none());
        assert!(fake_ip_only_for_core(&free.replace("AND,((NETWORK,UDP),(DST-PORT,443)),DIRECT", "AND,((NETWORK,UDP),(DST-PORT,443)),DPI")).unwrap().is_none());
    }

    #[test]
    fn android_tun_is_a_descriptor_without_routes() {
        let profile = "proxies:\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1}\nrules:\n  - MATCH,a\n";
        let built = build(Some(profile), None, &settings(), &[], true).unwrap();
        let yaml = configure_android_tun(&built.yaml, 77).unwrap();
        let root = parse_root(Some(&yaml)).unwrap();
        let tun = root.get("tun").unwrap().as_mapping().unwrap();
        assert_eq!(tun.get("file-descriptor").and_then(Value::as_i64), Some(77));
        assert_eq!(tun.get("enable").and_then(Value::as_bool), Some(true));
        assert!(tun.get("device").is_none());
        for key in ["auto-route", "auto-redirect", "auto-detect-interface", "strict-route"] {
            assert_eq!(tun.get(key).and_then(Value::as_bool), Some(false), "{key}");
        }
        assert_eq!(tun.get("dns-hijack").and_then(Value::as_sequence).unwrap().len(), 2);
        assert_eq!(root.get("find-process-mode").and_then(Value::as_str), Some("off"));
        assert!(root.get("dns").and_then(Value::as_mapping).unwrap().contains_key("fake-ip-range"));
        assert!(configure_android_tun(&built.yaml, 2).is_err());
        assert!(configure_android_tun("{}", 77).is_err());
    }

    #[test]
    fn preopened_tun_requires_compatible_fake_ip_host() {
        let plan = crate::tun_macos_interface::TunInterfacePlan::experimental_ipv4();
        for range in ["10.9.0.1/16", "198.18.0.1/33", "198.18.0.1", "garbage/16"] {
            let input = format!("dns: {{fake-ip-range: {range}}}\ntun: {{enable: true}}");
            assert!(configure_preopened_tun(&input, 42, plan).is_err(), "{range}");
        }
        let result = configure_preopened_tun("tun: {enable: true}", 42, plan).unwrap();
        let root = parse_root(Some(&result)).unwrap();
        let dns = root.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(dns.get("fake-ip-range").and_then(Value::as_str), Some("198.18.0.1/16"));
        for explicit in ["[10.0.0.1/30]", "[198.18.0.1/30]", "[]"] {
            let input = format!("tun: {{enable: true, inet4-address: {explicit}}}");
            assert!(configure_preopened_tun(&input, 42, plan).is_err(), "{explicit}");
        }
    }

    const PROFILE: &str = r#"
proxies:
  - {name: A, type: socks5, server: 1.1.1.1, port: 1}
  - {name: B, type: socks5, server: 2.2.2.2, port: 2}
proxy-groups:
  - {name: PROXY, type: select, proxies: [A, B, DIRECT]}
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,PROXY
port: 1234
external-controller: 0.0.0.0:9090
tun: {enable: true, device: Evil}
"#;

    fn settings() -> Settings {
        Settings {
            secret: "sek".into(),
            ..Default::default()
        }
    }

    fn parse(b: &Built) -> Mapping {
        serde_yaml::from_str(&b.yaml).unwrap()
    }

    #[test]
    fn owned_keys_overridden() {
        let b = build(Some(PROFILE), None, &settings(), &[], false).unwrap();
        let m = parse(&b);
        assert!(m.get("port").is_none());
        assert_eq!(str_of(&m, "external-controller"), Some("127.0.0.1:19097"));
        assert_eq!(m.get("mixed-port").and_then(Value::as_u64), Some(17897));
        let tun = m.get("tun").and_then(Value::as_mapping).unwrap();
        assert_eq!(str_of(tun, "device"), Some(settings().tun.device.as_str()));
        assert_eq!(tun.get("enable").and_then(Value::as_bool), Some(false));
    }

    #[test]
    fn tun_state_baked_in_and_dns_forced_on() {
        let b = build(Some(PROFILE), None, &settings(), &[], true).unwrap();
        let m = parse(&b);
        let tun = m.get("tun").and_then(Value::as_mapping).unwrap();
        assert_eq!(tun.get("enable").and_then(Value::as_bool), Some(true));
        let dns = m.get("dns").and_then(Value::as_mapping).unwrap();
        assert_eq!(dns.get("enable").and_then(Value::as_bool), Some(true));
        assert_eq!(str_of(dns, "enhanced-mode"), Some("fake-ip"));
    }

    #[test]
    fn bypass_and_lan_rules_come_first() {
        let mut s = settings();
        s.bypass.processes = vec!["steam.exe".into(), "bad,rule".into()];
        s.bypass.domains = vec!["steamcontent.com".into()];
        let b = build(Some(PROFILE), None, &s, &[], false).unwrap();
        let m = parse(&b);
        let rules = m.get("rules").and_then(Value::as_sequence).unwrap();
        assert_eq!(rules[0].as_str(), Some("PROCESS-NAME,steam.exe,DIRECT"));
        assert_eq!(rules[1].as_str(), Some("DOMAIN-SUFFIX,steamcontent.com,DIRECT"));
        assert!(rules.iter().any(|r| r.as_str() == Some("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")));
        assert_eq!(rules.last().and_then(Value::as_str), Some("MATCH,PROXY"));
        assert!(!rules.iter().any(|r| r.as_str().is_some_and(|x| x.contains("bad,rule"))));
    }

    #[test]
    fn chains_are_injected_and_main_group_detected() {
        let c = Chain {
            id: "c".into(),
            name: "Duo".into(),
            hops: vec!["A".into(), "B".into()],
            profile: None,
            ..Default::default()
        };
        let b = build(Some(PROFILE), None, &settings(), &[c], false).unwrap();
        assert_eq!(b.info.main_groups, vec!["PROXY".to_string()]);
        assert_eq!(b.info.chain_exits, vec!["⛓ Duo".to_string()]);
        let m = parse(&b);
        let names = names_of(&m, "proxies");
        assert!(names.contains(&"⛓ Duo".to_string()));
    }

    fn user(kind: &str, value: &str, target: &str) -> UserRule {
        UserRule {
            id: format!("r-{value}"),
            enabled: true,
            kind: kind.into(),
            value: value.into(),
            target: target.into(),
            ..Default::default()
        }
    }

    #[test]
    fn user_rules_sit_between_bypass_and_lan() {
        let mut s = settings();
        s.bypass.processes = vec!["steam.exe".into()];
        let rules = vec![
            user("DOMAIN-SUFFIX", "claude.ai", "@proxy"),
            user("PROCESS-NAME", "game.exe", "DIRECT"),
            user("DOMAIN-SUFFIX", "ads.example", "REJECT"),
        ];
        let b = build_with_rules(Some(PROFILE), None, &s, &[], &rules, false).unwrap();
        let m = parse(&b);
        let r: Vec<&str> = m
            .get("rules")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(r[0], "PROCESS-NAME,steam.exe,DIRECT");
        assert_eq!(r[1], "DOMAIN-SUFFIX,claude.ai,PROXY"); // @proxy -> the profile's main selector
        assert_eq!(r[2], "PROCESS-NAME,game.exe,DIRECT");
        assert_eq!(r[3], "DOMAIN-SUFFIX,ads.example,REJECT");
        // the games under the user's rules, then the LAN
        assert_eq!(r[4], "PROCESS-NAME,bf6.exe,DIRECT");
        let lan = 4 + GAME_PROCESSES.len();
        assert!(r[lan].starts_with("IP-CIDR,127.0.0.0/8"));
        assert_eq!(b.info.injected_rules, lan + LAN_RULES.len());
        assert_eq!(r[b.info.injected_rules], "DOMAIN-SUFFIX,example.com,PROXY");
        assert!(b.info.rule_issues.is_empty());
    }

    #[test]
    fn unresolvable_and_disabled_user_rules_are_left_out() {
        let mut off = user("DOMAIN", "off.com", "DIRECT");
        off.enabled = false;
        let rules = vec![
            user("DOMAIN", "a.com", "No Such Group"),
            user("DOMAIN", "b.com", "@chain:missing"),
            user("RULE-SET", "nothing", "DIRECT"),
            off,
            user("DOMAIN", "ok.com", "B"),
        ];
        let b = build_with_rules(Some(PROFILE), None, &settings(), &[], &rules, false).unwrap();
        let ids: Vec<&str> = b.info.rule_issues.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["r-a.com", "r-b.com", "r-nothing"]);
        let text = parse(&b)
            .get("rules")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("DOMAIN,ok.com,B"));
        assert!(!text.contains("a.com") && !text.contains("off.com"));
    }

    #[test]
    fn chain_targets_resolve_to_the_exit_clone() {
        let c = Chain {
            id: "c1".into(),
            name: "Duo".into(),
            hops: vec!["A".into(), "B".into()],
            profile: None,
            ..Default::default()
        };
        let rules = vec![user("DOMAIN-SUFFIX", "claude.ai", "@chain:c1")];
        let b = build_with_rules(Some(PROFILE), None, &settings(), &[c], &rules, false).unwrap();
        let m = parse(&b);
        let first_custom = m.get("rules").and_then(Value::as_sequence).unwrap()[0].as_str().unwrap().to_string();
        assert_eq!(first_custom, "DOMAIN-SUFFIX,claude.ai,⛓ Duo");
        assert!(b.info.rule_issues.is_empty());
    }

    const XRAY_PROFILE: &str = "proxies:
  - {name: V, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, servername: v.example.com}
  - {name: A, type: socks5, server: 2.2.2.2, port: 2}
proxy-groups:
  - {name: PROXY, type: select, proxies: [V, A, DIRECT]}
rules:
  - MATCH,PROXY
";

    fn xray_run() -> XrayRun {
        XrayRun {
            mode: crate::settings::XrayMode::All,
            dpi: None,
            core: None,
            port: 41000,
            secret: "pw".into(),
            log_level: "info".into(),
            exe_name: "xray.exe".into(),
            refused: Default::default(),
            linux_mark: None,
        }
    }

    #[test]
    fn xray_takes_servers_and_its_own_traffic_stays_direct() {
        let b = build_all(Some(XRAY_PROFILE), None, &settings(), &[], &[], false, Some(&xray_run()), None).unwrap();
        let x = b.xray.as_ref().expect("one server goes to Xray");
        assert_eq!(x.nodes, 1);
        assert!(x.json.contains("\"vless\""));
        let m = parse(&b);
        let rules: Vec<&str> = m.get("rules").and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(rules[0], "PROCESS-NAME,xray.exe,DIRECT", "else TUN would feed Xray's traffic back into itself");
        assert_eq!(b.info.injected_rules, 1 + GAME_PROCESSES.len() + LAN_RULES.len());
        assert_eq!(b.info.xray_kinds["V"], "vless");
        let proxies = m.get("proxies").and_then(Value::as_sequence).unwrap();
        let v = proxies[0].as_mapping().unwrap();
        assert_eq!((str_of(v, "name"), str_of(v, "type")), (Some("V"), Some("socks5")));
        assert_eq!(v.get("port").and_then(Value::as_u64), Some(41000));
        assert_eq!(str_of(proxies[1].as_mapping().unwrap(), "server"), Some("2.2.2.2"));
        // without the helper nothing changes
        let plain = build_all(Some(XRAY_PROFILE), None, &settings(), &[], &[], false, None, None).unwrap();
        assert!(plain.xray.is_none());
        assert_eq!(plain.info.injected_rules, GAME_PROCESSES.len() + LAN_RULES.len());
    }

    #[test]
    fn a_chain_still_leads_through_a_server_that_xray_runs() {
        let c = Chain {
            id: "c".into(),
            name: "Duo".into(),
            hops: vec!["V".into(), "A".into()],
            profile: None,
            ..Default::default()
        };
        let b = build_all(Some(XRAY_PROFILE), None, &settings(), &[c], &[], false, Some(&xray_run()), None).unwrap();
        assert_eq!(b.xray.as_ref().map(|x| x.nodes), Some(1));
        let m = parse(&b);
        let exit = m
            .get("proxies")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_mapping)
            .find(|p| str_of(p, "name") == Some("⛓ Duo"))
            .unwrap();
        assert_eq!(str_of(exit, "dialer-proxy"), Some("V"), "mihomo reaches A through the Xray-backed V");
        assert_eq!(str_of(exit, "server"), Some("2.2.2.2"));
    }

    #[test]
    fn reality_servers_keep_the_post_quantum_key_share() {
        let link = "vless://11111111-2222-3333-4444-555555555555@r.example.com:443?encryption=none&security=reality&sni=www.example.com&fp=chrome&pbk=PUB&sid=ab&type=tcp#R";
        let yaml = subscription::normalize(link).unwrap().yaml;
        let opts = |yaml: &str, name: &str| {
            let m = parse(&build(Some(yaml), None, &settings(), &[], false).unwrap());
            let p = m.get("proxies").and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_mapping).find(|p| str_of(p, "name") == Some(name)).unwrap().clone();
            p.get("reality-opts").and_then(|r| r.get("support-x25519mlkem768")).and_then(Value::as_bool)
        };
        assert_eq!(opts(&yaml, "R"), Some(true));
        let own = yaml.replace("short-id: ab", "short-id: ab\n    support-x25519mlkem768: false");
        assert_eq!(opts(&own, "R"), Some(false), "the profile's own word wins");
        assert_eq!(opts(PROFILE, "A"), None);
    }

    #[test]
    fn tls_compatibility_mode_turns_browsers_into_firefox_in_both_cores() {
        let yaml = "proxies:
  - {name: R, type: vless, server: r.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, servername: www.example.com, client-fingerprint: chrome, reality-opts: {public-key: PUB, short-id: ab}}
  - {name: Bare, type: vless, server: b.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, servername: www.example.com, reality-opts: {public-key: PUB}}
  - {name: Ios, type: trojan, server: t.example.com, port: 443, password: pw, sni: t.example.com, client-fingerprint: iOS}
  - {name: Plain, type: trojan, server: p.example.com, port: 443, password: pw, sni: p.example.com}
  - {name: Rand, type: vmess, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, tls: true, client-fingerprint: random}
proxy-groups:
  - {name: PROXY, type: select, proxies: [R, Bare, Ios, Plain, Rand]}
";
        let mut s = settings();
        s.tls_fingerprint = crate::settings::TlsFingerprint::Firefox;
        let fps = |b: &Built| -> String {
            let m = parse(b);
            m.get("proxies").and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_mapping)
                .map(|p| format!("{}: {}", str_of(p, "name").unwrap(), str_of(p, "client-fingerprint").unwrap_or("-")))
                .collect::<Vec<_>>().join("\n")
        };
        let off = build(Some(yaml), None, &settings(), &[], false).unwrap();
        assert_eq!(fps(&off), "R: chrome\nBare: -\nIos: iOS\nPlain: -\nRand: random");
        let on = build(Some(yaml), None, &s, &[], false).unwrap();
        insta::assert_snapshot!("tls_firefox_mihomo", fps(&on));
        // Xray gets the same: its Reality and TLS settings carry the fingerprint mihomo had
        let x = build_all(Some(yaml), None, &s, &[], &[], false, Some(&xray_run()), None).unwrap().xray.unwrap();
        let c: serde_json::Value = serde_json::from_str(&x.json).unwrap();
        let shown: Vec<String> = c["outbounds"].as_array().unwrap().iter().filter(|o| o.get("streamSettings").is_some())
            .map(|o| { let st = &o["streamSettings"]; st["realitySettings"]["fingerprint"].as_str().or(st["tlsSettings"]["fingerprint"].as_str()).unwrap_or("-").to_string() })
            .collect();
        insta::assert_snapshot!("tls_firefox_xray", shown.join("\n"));
    }

    #[test]
    fn an_xray_only_server_is_switched_off_without_xray() {
        let yaml = XRAY_PROFILE.replace("servername: v.example.com}", "servername: v.example.com, xray-finalmask: {tcp: [{type: sudoku}]}}");
        let b = build(Some(&yaml), None, &settings(), &[], false).unwrap();
        assert_eq!((b.info.xray_blocked, b.info.xray_skipped.clone()), (1, vec!["V: works only through the Xray core".to_string()]));
        assert!(b.yaml.contains("type: reject") && !b.yaml.contains("v.example.com"));
        let b = build_all(Some(&yaml), None, &settings(), &[], &[], false, Some(&xray_run()), None).unwrap();
        assert_eq!((b.info.xray_blocked, b.xray.as_ref().map(|x| x.nodes)), (0, Some(1)));
    }

    #[test]
    fn empty_profile_is_direct_only() {
        let b = build(None, None, &settings(), &[], false).unwrap();
        let m = parse(&b);
        let rules = m.get("rules").and_then(Value::as_sequence).unwrap();
        assert_eq!(rules.last().and_then(Value::as_str), Some("MATCH,DIRECT"));
    }

    #[test]
    fn bare_proxies_get_default_groups() {
        let y = "proxies:\n  - {name: A, type: socks5, server: 1.1.1.1, port: 1}\n";
        let b = build(Some(y), None, &settings(), &[], false).unwrap();
        let m = parse(&b);
        assert_eq!(names_of(&m, "proxy-groups"), vec!["PROXY".to_string()]);
        let rules = m.get("rules").and_then(Value::as_sequence).unwrap();
        assert_eq!(rules.last().and_then(Value::as_str), Some("MATCH,PROXY"));
    }

    #[test]
    fn empty_proxy_providers_still_generates_default_groups() {
        let y = "proxies:\n  - {name: A, type: socks5, server: 1.1.1.1, port: 1}\nproxy-providers: {}\n";
        let b = build(Some(y), None, &settings(), &[], false).unwrap();
        let m = parse(&b);
        assert_eq!(names_of(&m, "proxy-groups"), vec!["PROXY".to_string()]);
    }

    #[test]
    fn nodes_listed() {
        let nodes = list_nodes(PROFILE);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[1].server, "2.2.2.2");
    }

    #[test]
    fn hardened_tun_dns_sniffer_and_keepalive_defaults() {
        let profile = "proxies:\n  - {name: A, type: socks5, server: 1.1.1.1, port: 1}\ndns:\n  fake-ip-filter:\n    - '*.lan'\n    - 'custom.internal'\n";
        let b = build(Some(profile), None, &settings(), &[], true).unwrap();
        let m = parse(&b);
        assert_eq!(m.get("keep-alive-idle").and_then(Value::as_u64), Some(15));
        assert_eq!(m.get("keep-alive-interval").and_then(Value::as_u64), Some(15));
        let tun = m.get("tun").and_then(Value::as_mapping).unwrap();
        assert_eq!(tun.get("endpoint-independent-nat").and_then(Value::as_bool), Some(true));
        let sniffer = m.get("sniffer").and_then(Value::as_mapping).unwrap();
        assert_eq!(sniffer.get("force-dns-mapping").and_then(Value::as_bool), Some(true));
        assert_eq!(sniffer.get("parse-pure-ip").and_then(Value::as_bool), Some(true));
        let dns = m.get("dns").and_then(Value::as_mapping).unwrap();
        let filter: Vec<&str> = dns
            .get("fake-ip-filter")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(filter.contains(&"connectivitycheck.gstatic.com"));
        assert!(filter.contains(&"custom.internal"));
        assert_eq!(filter.iter().filter(|x| **x == "*.lan").count(), 1, "fake-ip-filter must be deduplicated");
        // Partial profile DNS with override_profile=false still receives fallback nameservers
        let mut keep = settings();
        keep.dns.override_profile = false;
        let b2 = build(Some(profile), None, &keep, &[], true).unwrap();
        let m2 = parse(&b2);
        let dns2 = m2.get("dns").and_then(Value::as_mapping).unwrap();
        assert!(dns2.get("nameserver").and_then(Value::as_sequence).is_some_and(|s| !s.is_empty()));
        assert!(dns2.get("default-nameserver").and_then(Value::as_sequence).is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn plain_dns_answers_only_when_no_encrypted_resolver_found_an_address() {
        let m = parse(&build(None, None, &settings(), &[], false).unwrap());
        let dns = m.get("dns").and_then(Value::as_mapping).unwrap();
        let list = |key: &str| -> Vec<String> {
            dns.get(key).and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_str).map(String::from).collect()
        };
        // mihomo asks every nameserver at once and takes the first answer, a forged "no such site" too
        assert!(list("nameserver").iter().all(|s| s.starts_with("https://")), "{:?}", list("nameserver"));
        assert_eq!(list("fallback"), ["77.88.8.8", "8.8.8.8", "1.1.1.1"]);
        assert_eq!(dns.get("fallback-filter").and_then(|f| f.get("geoip")).and_then(Value::as_bool), Some(false));
        assert!(!dns.contains_key("fallback-lazy-query"));
        assert!(!dns.contains_key("proxy-server-nameserver"), "servers' names get the same fallback");
    }

    #[test]
    fn smart_combined_mode_offloads_youtube_and_discord_above_profile_rules_and_keeps_user_rules_on_top() {
        use crate::settings::{DomainRoute, RoutePreference, SmartSettings};
        let profile = "\
proxies:
  - {name: VPN1, type: socks5, server: 1.2.3.4, port: 1080}
proxy-groups:
  - {name: PROXY, type: select, proxies: [VPN1, DIRECT]}
rules:
  - DOMAIN-SUFFIX,youtube.com,PROXY
  - DOMAIN-SUFFIX,special.ru,PROXY
  - MATCH,PROXY
";
        let s = settings();
        let user_rules = vec![user("DOMAIN-SUFFIX", "studio.youtube.com", "@proxy")];
        let b = build_with_rules(Some(profile), None, &s, &[], &user_rules, false).unwrap();

        // 1. Windows WinDivert combined mode: YouTube/Discord -> DIRECT above profile's PROXY rule!
        let mut smart = SmartSettings::default();
        smart.domain_routes.push(DomainRoute {
            domain: "twitch.tv".into(),
            route: RoutePreference::Zapret,
        });
        let (yaml, added) = with_smart_routing(
            &b.yaml,
            &smart,
            Some(SmartDpiTarget::DirectWinDivert),
            &["instagram.com".into()],
            Some("PROXY"),
            &[],
        )
        .unwrap();
        assert!(added > 0);
        let root: Mapping = serde_yaml::from_str(&yaml).unwrap();
        let rules: Vec<&str> = root
            .get("rules")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let at = |x: &str| rules.iter().position(|r| *r == x).unwrap_or_else(|| panic!("{x} missing"));

        // User's explicit rule STILL beats combined mode!
        assert!(at("DOMAIN-SUFFIX,studio.youtube.com,PROXY") < at("RULE-SET,kometfy-youtube,DIRECT"));
        // Combined YouTube/Discord offload beats the profile's own `youtube.com,PROXY` rule!
        assert!(at("RULE-SET,kometfy-youtube,DIRECT") < at("DOMAIN-SUFFIX,youtube.com,PROXY"));
        assert!(at("DOMAIN-SUFFIX,googlevideo.com,DIRECT") < at("DOMAIN-SUFFIX,youtube.com,PROXY"));
        assert!(at("RULE-SET,kometfy-discord,DIRECT") < at("DOMAIN-SUFFIX,youtube.com,PROXY"));
        assert!(at("DOMAIN-SUFFIX,twitch.tv,DIRECT") < at("DOMAIN-SUFFIX,youtube.com,PROXY"));
        // `zapret_user_domains` is false by default so IP-blocked instagram.com is NOT sent DIRECT!
        assert!(!rules.contains(&"DOMAIN-SUFFIX,instagram.com,DIRECT"));
        // Profile's explicit `special.ru,PROXY` beats `direct_ru` (which sits right before MATCH)!
        assert!(at("DOMAIN-SUFFIX,special.ru,PROXY") < at("DOMAIN-SUFFIX,ru,DIRECT"));
        assert!(at("DOMAIN-SUFFIX,ru,DIRECT") < at("MATCH,PROXY"));
        // AI rule sits before MATCH pointing at PROXY.
        assert!(at("RULE-SET,kometfy-smart-ai,PROXY") < at("MATCH,PROXY"));

        // 2. Non-Windows / userspace zapret2-rs combined mode: YouTube/Discord -> `DPI` SOCKS5 proxy!
        let (yaml_socks, _) = with_smart_routing(
            &b.yaml,
            &smart,
            Some(SmartDpiTarget::SocksProxy(10880)),
            &[],
            Some("PROXY"),
            &[],
        )
        .unwrap();
        let root_s: Mapping = serde_yaml::from_str(&yaml_socks).unwrap();
        let rules_s: Vec<&str> = root_s
            .get("rules")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(rules_s.contains(&"RULE-SET,kometfy-youtube,DPI"));
        assert!(rules_s.contains(&"AND,((NETWORK,UDP),(DOMAIN-SUFFIX,googlevideo.com)),DPI"));
        assert!(root_s
            .get("proxies")
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .filter_map(Value::as_mapping)
            .any(|p| str_of(p, "name") == Some(DPI_PROXY) && p.get("port").and_then(Value::as_u64) == Some(10880)));
    }

    #[test]
    fn list_nodes_and_extract_server_hosts_handle_wireguard_peers_array() {
        let yaml = "\
proxies:
  - name: AWG WARP OUTER
    type: wireguard
    peers:
      - server: 188.114.97.1
        port: 2408
  - name: WG WARP-in-WARP
    type: wireguard
    peers:
      - server: 8.39.125.197
        port: 2408
    dialer-proxy: AWG WARP OUTER
";
        let nodes = list_nodes(yaml);
        assert_eq!(nodes.len(), 2);
        assert_eq!((nodes[0].server.as_str(), nodes[0].port), ("188.114.97.1", 2408));
        assert_eq!((nodes[1].server.as_str(), nodes[1].port), ("8.39.125.197", 2408));
        let hosts = extract_server_hosts(yaml);
        assert_eq!(hosts, vec!["188.114.97.1".to_string(), "8.39.125.197".to_string()]);
    }

    #[test]
    fn telegram_web_links_fall_back_to_direct_when_the_tunnel_cannot_reach_them() {
        let yaml = "proxies: []\nproxy-groups:\n- name: PROXY\n  type: select\n  proxies: [DIRECT]\nrules:\n- IP-CIDR6,fe80::/10,DIRECT,no-resolve\n- MATCH,PROXY\n";
        let out = with_telegram_web_fallback(&with_telegram_web_fallback(yaml, "PROXY").unwrap(), "PROXY").unwrap();
        let root: serde_yaml::Mapping = serde_yaml::from_str(&out).unwrap();
        let groups = root["proxy-groups"].as_sequence().unwrap();
        let tg: Vec<_> = groups.iter().filter(|g| g["name"].as_str() == Some(TG_WEB_GROUP)).collect();
        assert_eq!(tg.len(), 1, "applied twice, still one group");
        assert_eq!(tg[0]["type"].as_str(), Some("fallback"));
        let members: Vec<_> = tg[0]["proxies"].as_sequence().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(members, ["PROXY", "DIRECT"]);
        let rules: Vec<&str> = root["rules"].as_sequence().unwrap().iter().filter_map(|v| v.as_str()).collect();
        let at = |r: &str| rules.iter().position(|x| *x == r).unwrap_or_else(|| panic!("{r}"));
        let tme = format!("DOMAIN-SUFFIX,t.me,{TG_WEB_GROUP}");
        assert_eq!(rules.iter().filter(|r| **r == tme).count(), 1);
        assert!(at(LAN_RULES.last().copied().unwrap_or("IP-CIDR6,fe80::/10,DIRECT,no-resolve")) < at(&tme));
        assert!(at(&tme) < at("MATCH,PROXY"));
    }

    #[test]
    fn a_vpn_profile_with_no_server_left_pauses_instead_of_going_direct() {
        let s = Settings::default();
        let empty = "proxies: []\nproxy-groups: []\nrules: []\n";
        let built = build(Some(empty), Some("sub-1"), &s, &[], false).unwrap();
        assert!(built.info.paused);
        let root: Mapping = serde_yaml::from_str(&built.yaml).unwrap();
        let rules: Vec<&str> = root["rules"].as_sequence().unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(rules.last(), Some(&"MATCH,REJECT"));
        assert!(!rules.contains(&"MATCH,DIRECT"));
        // the app itself still reaches the subscription to update it
        assert!(rules.contains(&"PROCESS-NAME,Kometfy.exe,DIRECT"));
        // with no profile chosen (the free mode) nothing is held back
        let free = build(None, None, &s, &[], false).unwrap();
        assert!(!free.info.paused);
        assert!(free.yaml.contains("MATCH,DIRECT"));
    }

    #[test]
    fn a_vanished_server_falls_back_to_another_server_not_direct() {
        let s = Settings::default();
        let yaml = "proxies:\n  - {name: A, type: socks5, server: 198.51.100.1, port: 1080}\n  - {name: B, type: socks5, server: 198.51.100.2, port: 1080}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [DIRECT, A, B]}\n  - {name: Only, type: select, proxies: [DIRECT, REJECT]}\nrules:\n  - MATCH,PROXY\n";
        let built = build(Some(yaml), Some("sub-1"), &s, &[], false).unwrap();
        assert!(!built.info.paused);
        let root: Mapping = serde_yaml::from_str(&built.yaml).unwrap();
        let members = |name: &str| -> Vec<String> {
            root["proxy-groups"].as_sequence().unwrap().iter().find(|g| g["name"].as_str() == Some(name)).unwrap()["proxies"]
                .as_sequence().unwrap().iter().filter_map(|v| v.as_str().map(String::from)).collect()
        };
        assert_eq!(members("PROXY").first().map(String::as_str), Some("A"));
        assert_eq!(members("PROXY").last().map(String::as_str), Some("DIRECT"));
        // a selector of nothing but DIRECT and REJECT is the provider's own choice: left alone
        assert_eq!(members("Only"), ["DIRECT", "REJECT"]);
    }
