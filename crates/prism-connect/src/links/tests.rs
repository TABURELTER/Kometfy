    use super::*;
    use crate::util::str_of;

    fn s<'a>(m: &'a Mapping, key: &str) -> &'a str {
        str_of(m, key).unwrap_or("")
    }

    #[test]
    fn vless_reality() {
        let m = parse_link("vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab12&type=tcp&flow=xtls-rprx-vision#My%20Node").unwrap();
        assert_eq!(s(&m, "name"), "My Node");
        assert_eq!(s(&m, "type"), "vless");
        assert_eq!(s(&m, "flow"), "xtls-rprx-vision");
        assert_eq!(s(&m, "servername"), "www.microsoft.com");
        assert_eq!(s(&m, "client-fingerprint"), "chrome");
        let r = m.get("reality-opts").and_then(Value::as_mapping).unwrap();
        assert_eq!(s(r, "public-key"), "PUBKEY");
        assert_eq!(s(r, "short-id"), "ab12");
    }

    #[test]
    fn vless_ws_tls() {
        let m = parse_link("vless://uuid@cdn.example.com:443?security=tls&type=ws&host=h.example.com&path=%2Fws&sni=h.example.com&alpn=h2,http/1.1&allowInsecure=1#ws").unwrap();
        assert_eq!(s(&m, "network"), "ws");
        let ws = m.get("ws-opts").and_then(Value::as_mapping).unwrap();
        assert_eq!(s(ws, "path"), "/ws");
        assert_eq!(m.get("skip-cert-verify").and_then(Value::as_bool), Some(true));
        assert_eq!(m.get("alpn").and_then(Value::as_sequence).map(|a| a.len()), Some(2));
    }

    #[test]
    fn pinned_certificate_hash_is_kept() {
        let m = parse_link("vless://uuid@h.example.com:443?security=tls&sni=h.example.com&pcs=438a24fc9cd26eba&allowInsecure=1#p").unwrap();
        assert_eq!(s(&m, "fingerprint"), "438a24fc9cd26eba");
        assert_eq!(m.get("skip-cert-verify").and_then(Value::as_bool), Some(true));
        assert!(m.get("client-fingerprint").is_none(), "the pin is not the uTLS fingerprint");
    }

    #[test]
    fn vmess_json() {
        let json = r#"{"v":"2","ps":"vm","add":"1.2.3.4","port":"443","id":"uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"h.com","path":"/p","tls":"tls","sni":"h.com"}"#;
        let link = format!("vmess://{}", base64_std(json));
        let m = parse_link(&link).unwrap();
        assert_eq!(s(&m, "name"), "vm");
        assert_eq!(s(&m, "network"), "ws");
        assert_eq!(m.get("tls").and_then(Value::as_bool), Some(true));
        assert_eq!(s(&m, "servername"), "h.com");
    }

    fn base64_std(s: &str) -> String {
        use base64::engine::general_purpose::STANDARD;
        STANDARD.encode(s)
    }

    #[test]
    fn trojan_basic() {
        let m = parse_link("trojan://p%40ss@host.com:443?sni=a.com&type=grpc&serviceName=svc#T").unwrap();
        assert_eq!(s(&m, "password"), "p@ss");
        assert_eq!(s(&m, "sni"), "a.com");
        assert_eq!(s(&m, "network"), "grpc");
    }

    #[test]
    fn ss_both_forms() {
        let a = parse_link(&format!("ss://{}@1.2.3.4:8388#a", base64_std("aes-256-gcm:pw"))).unwrap();
        assert_eq!(s(&a, "cipher"), "aes-256-gcm");
        assert_eq!(s(&a, "password"), "pw");
        let b = parse_link(&format!("ss://{}#b", base64_std("chacha20-ietf-poly1305:pw2@host:1234"))).unwrap();
        assert_eq!(s(&b, "server"), "host");
        assert_eq!(s(&b, "name"), "b");
    }

    #[test]
    fn ss_obfs_plugin() {
        let l = format!(
            "ss://{}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.com#p",
            base64_std("aes-128-gcm:x")
        );
        let m = parse_link(&l).unwrap();
        assert_eq!(s(&m, "plugin"), "obfs");
        let o = m.get("plugin-opts").and_then(Value::as_mapping).unwrap();
        assert_eq!(s(o, "host"), "cdn.com");
    }

    #[test]
    fn hysteria2_multiport() {
        let m = parse_link("hysteria2://pw@h.com:443,20000-30000/?sni=h.com&insecure=1&obfs=salamander&obfs-password=op#hy").unwrap();
        assert_eq!(s(&m, "type"), "hysteria2");
        assert_eq!(s(&m, "ports"), "20000-30000");
        assert_eq!(s(&m, "obfs"), "salamander");
        assert_eq!(m.get("skip-cert-verify").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn tuic_basic() {
        let m = parse_link("tuic://uuid:pw@h.com:443?congestion_control=bbr&alpn=h3&sni=h.com#t").unwrap();
        assert_eq!(s(&m, "uuid"), "uuid");
        assert_eq!(s(&m, "password"), "pw");
    }

    #[test]
    fn list_dedupes_names() {
        let p = parse_links("socks5://1.1.1.1:1080#x\nsocks5://2.2.2.2:1080#x\nbogus://nope");
        assert_eq!(p.proxies.len(), 2);
        assert_eq!(p.errors.len(), 1);
        assert_eq!(s(&p.proxies[1], "name"), "x 2");
    }

    #[test]
    fn wireguard_conf_with_awg() {
        let conf = "# Berlin\n[Interface]\nPrivateKey = PRIV\nAddress = 10.0.0.2/32, fd00::2/128\nDNS = 1.1.1.1, example.com\nMTU = 1280\nJc = 5\nS1 = 30\nH1 = 123\n\n[Peer]\nPublicKey = PUB\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 203.0.113.5:51820\nPersistentKeepalive = 25\n";
        assert!(looks_like_wireguard(conf));
        let m = parse_wireguard(conf, "wg").unwrap();
        assert_eq!(s(&m, "name"), "Berlin");
        assert_eq!(s(&m, "ip"), "10.0.0.2");
        assert_eq!(s(&m, "ipv6"), "fd00::2");
        assert_eq!(m.get("port").and_then(Value::as_u64), Some(51820));
        let a = m.get("amnezia-wg-option").and_then(Value::as_mapping).unwrap();
        assert_eq!(a.get("jc").and_then(Value::as_u64), Some(5));
        let dns = m.get("dns").and_then(Value::as_sequence).unwrap();
        assert_eq!(dns.len(), 1);
    }

    #[test]
    fn wireguard_conf_supports_awg_1_5_and_2_0_cps_and_ranges() {
        let conf = "\
# WARP AWG
[Interface]
PrivateKey = PRIV
Address = 172.16.0.2/32
Reserved = AQID
Jc = 6
Jmin = 10
Jmax = 50
S1 = 0
S2 = 0
S3 = 12
S4 = 16
H1 = 100000-200000
H2 = 2
H3 = 3
H4 = 4
I1 = <r 2><b 0x858000010001>
I2 = <t><rc 4>

[Peer]
PublicKey = PUB
AllowedIPs = 0.0.0.0/0
Endpoint = 188.114.97.1:2408
";
        let m = parse_wireguard(conf, "warp").unwrap();
        let res = m.get("reserved").and_then(Value::as_sequence).unwrap();
        assert_eq!(res.iter().filter_map(Value::as_u64).collect::<Vec<_>>(), vec![1, 2, 3]);
        let a = m.get("amnezia-wg-option").and_then(Value::as_mapping).unwrap();
        assert_eq!(a.get("s3").and_then(Value::as_u64), Some(12));
        assert_eq!(a.get("s4").and_then(Value::as_u64), Some(16));
        assert_eq!(a.get("h1").and_then(Value::as_str), Some("100000-200000"));
        assert_eq!(a.get("h2").and_then(Value::as_u64), Some(2));
        assert_eq!(a.get("i1").and_then(Value::as_str), Some("<r 2><b 0x858000010001>"));
        assert_eq!(a.get("i2").and_then(Value::as_str), Some("<t><rc 4>"));
    }

    #[test]
    fn parses_awg_and_masque_share_links() {
        let awg = parse_link("awg://PRIVKEY@188.114.97.1:2408?publickey=PUBKEY&address=172.16.0.2/32&reserved=1,2,3&jc=6&jmin=10&jmax=50&i1=%3Cr%202%3E#WarpAWG").unwrap();
        assert_eq!(s(&awg, "type"), "wireguard");
        assert_eq!(s(&awg, "name"), "WarpAWG");
        let opts = awg.get("amnezia-wg-option").and_then(Value::as_mapping).unwrap();
        assert_eq!(opts.get("jc").and_then(Value::as_u64), Some(6));
        assert_eq!(opts.get("i1").and_then(Value::as_str), Some("<r 2>"));

        let (sec1, spki) = crate::warp::crypto::generate_masque_p256_keys().unwrap();
        let mq_link = format!(
            "masque://{}@162.159.198.1:443?publickey={}&ip=172.16.0.2/32#WarpMQ",
            percent_encoding::utf8_percent_encode(&sec1, percent_encoding::NON_ALPHANUMERIC),
            percent_encoding::utf8_percent_encode(&spki, percent_encoding::NON_ALPHANUMERIC),
        );
        let mq = parse_link(&mq_link).unwrap();
        assert_eq!(s(&mq, "type"), "masque");
        assert_eq!(s(&mq, "name"), "WarpMQ");
        assert_eq!(s(&mq, "private-key"), sec1);
        assert_eq!(s(&mq, "public-key"), spki);
    }

    #[test]
    fn finalmask_and_xdrive_from_3x_ui_links() {
        let fm = r#"{"tcp":[{"type":"sudoku","settings":{"password":"p"}}],"udp":[{"type":"noise","settings":{"reset":0}}]}"#;
        let enc = percent_encoding::utf8_percent_encode(fm, percent_encoding::NON_ALPHANUMERIC).to_string();
        let m = parse_link(&format!("vless://uuid@h.example.com:443?encryption=mlkem768x25519plus.native.0rtt.KEY&security=tls&sni=h.example.com&type=tcp&fm={enc}#v")).unwrap();
        assert_eq!(s(&m, "encryption"), "mlkem768x25519plus.native.0rtt.KEY");
        let mask = m.get("xray-finalmask").and_then(Value::as_mapping).unwrap();
        let tcp = mask.get("tcp").and_then(Value::as_sequence).unwrap();
        assert_eq!(tcp[0].get("type").and_then(Value::as_str), Some("sudoku"));
        assert_eq!(tcp[0].get("settings").and_then(|x| x.get("password")).and_then(Value::as_str), Some("p"));

        let t = parse_link(&format!("trojan://pw@h.example.com:443?sni=h.example.com&fm={enc}#t")).unwrap();
        assert!(t.contains_key("xray-finalmask"));
        let ss = parse_link(&format!("ss://{}@1.2.3.4:8388?fm={enc}#s", base64_std("aes-256-gcm:pw"))).unwrap();
        assert!(ss.contains_key("xray-finalmask"));
        let vm = format!(r#"{{"v":"2","ps":"vm","add":"1.2.3.4","port":"443","id":"uuid","net":"tcp","tls":"tls","fm":{}}}"#, serde_json::to_string(fm).unwrap());
        assert!(parse_link(&format!("vmess://{}", base64_std(&vm))).unwrap().contains_key("xray-finalmask"));

        let xd = r#"{"service":"s3","remoteFolder":"kx","secrets":["AK","SK"],"s3":{"endpoint":"https://s3.example.com","bucket":"b"}}"#;
        let enc = percent_encoding::utf8_percent_encode(xd, percent_encoding::NON_ALPHANUMERIC).to_string();
        let m = parse_link(&format!("vless://uuid@d.example.com:443?encryption=mlkem768x25519plus.native.0rtt.KEY&type=xdrive&xdriveSettings={enc}#d")).unwrap();
        assert_eq!(s(&m, "network"), "xdrive");
        let o = m.get("xdrive-opts").and_then(Value::as_mapping).unwrap();
        assert_eq!(o.get("service").and_then(Value::as_str), Some("s3"));

        assert!(parse_link("vless://uuid@d.example.com:443?type=xdrive#d").unwrap_err().contains("xdriveSettings"));
        assert!(parse_link("vless://uuid@h.example.com:443?fm=%5B1%5D#v").unwrap_err().contains("bad fm"));
        assert!(parse_link("vless://uuid@h.example.com:443?fm=%7Bnope#v").unwrap_err().contains("bad fm"));
    }

