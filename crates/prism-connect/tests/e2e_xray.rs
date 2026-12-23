//! End-to-end checks against real cores: the Xray helper must really carry the traffic.
//!
//! Needs `xray.exe` (set `PRISM_XRAY`, or install it from the app first) and, for the traffic
//! tests, a mihomo core on this PC. Everything stays on the loopback interface.
//!
//!   $env:PRISM_XRAY='C:\path\to\xray.exe'; cargo test -p prism-connect --test e2e_xray -- --ignored --nocapture --test-threads=1

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use prism_connect::{
    discover,
    dpi::Dpi,
    paths::Paths,
    rules::UserRule,
    settings::XrayMode,
    subscription,
    xray,
    xray_conf::{self, XrayRun},
    Manager,
};
use serde_json::json;

const UUID: &str = "11111111-2222-3333-4444-555555555555";

fn xray_exe() -> PathBuf {
    if let Some(p) = std::env::var_os("PRISM_XRAY") {
        return PathBuf::from(p);
    }
    let p = PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default())
        .join("dev.prismroute.console/connect/core/xray/xray.exe");
    assert!(p.is_file(), "no Xray core: set PRISM_XRAY to the path of xray.exe");
    p
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("prism-e2e-xray-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_port(port: u16) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("nothing listens on :{port}");
}

/// A VLESS server (the far end of the tunnel). Its access log shows what it was asked to open.
fn vless_server(dir: &Path, port: u16, tls: Option<&Path>) -> (Proc, PathBuf) {
    let log = dir.join(format!("access-{port}.log"));
    let mut inbound = json!({
        "listen": "127.0.0.1", "port": port, "protocol": "vless",
        "settings": { "clients": [{ "id": UUID }], "decryption": "none" },
    });
    if let Some(cert) = tls {
        inbound["streamSettings"] = json!({
            "network": "tcp", "security": "tls",
            "tlsSettings": { "certificates": [{
                "certificateFile": cert.join("srv.crt"), "keyFile": cert.join("srv.key") }] },
        });
    }
    let cfg = json!({
        "log": { "loglevel": "warning", "access": log },
        "inbounds": [inbound],
        // Xray's freedom refuses private addresses unless told otherwise
        "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow" }] } }],
    });
    let file = dir.join(format!("server-{port}.json"));
    fs::write(&file, cfg.to_string()).unwrap();
    let child = Command::new(xray_exe())
        .args(["run", "-c"])
        .arg(&file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the server Xray");
    wait_port(port);
    (Proc(child), log)
}

/// Answers every HTTP request with `pong-from-target`.
fn target(port: u16) {
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let body = "pong-from-target";
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            });
        }
    });
}

/// Forwards to `to` and remembers the size of the first reads of every client connection.
fn relay(from: u16, to: u16) -> Arc<Mutex<Vec<Vec<usize>>>> {
    let seen: Arc<Mutex<Vec<Vec<usize>>>> = Arc::default();
    let l = TcpListener::bind(("127.0.0.1", from)).unwrap();
    let log = seen.clone();
    std::thread::spawn(move || {
        for client in l.incoming().flatten() {
            let Ok(server) = TcpStream::connect(("127.0.0.1", to)) else { continue };
            let idx = {
                let mut g = log.lock().unwrap();
                g.push(Vec::new());
                g.len() - 1
            };
            let (mut c_rd, mut s_wr) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            let log = log.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = c_rd.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let mut g = log.lock().unwrap();
                    if g[idx].len() < 12 {
                        g[idx].push(n);
                    }
                    drop(g);
                    if s_wr.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
            let (mut s_rd, mut c_wr) = (server, client);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s_rd.read(&mut buf) {
                    if n == 0 || c_wr.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    seen
}

fn http_client(mixed: u16) -> reqwest::Client {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{mixed}")).unwrap())
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap()
}

async fn fetch(mixed: u16, url: &str) -> String {
    let r = http_client(mixed).get(url).header("Connection", "close").send().await.expect("request failed");
    assert_eq!(r.status(), 200);
    r.text().await.unwrap()
}

fn through_proxy_rule(host: &str) -> UserRule {
    UserRule {
        enabled: true,
        kind: "IP-CIDR".into(),
        value: format!("{host}/32"),
        target: "@proxy".into(),
        no_resolve: true,
        ..Default::default()
    }
    .normalize()
    .unwrap()
}

fn manager(dir: &Path) -> Arc<Manager> {
    Manager::new(dir.join("data"), Arc::new(|_, _| {})).unwrap()
}

/// Every protocol and transport the converter knows must be accepted by the real core; a config
/// that is nonsense must not be (else the check proves nothing).
#[test]
#[ignore = "needs an Xray core (PRISM_XRAY)"]
fn generated_configs_are_accepted_by_xray() {
    let key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    let ss = {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode("aes-256-gcm:secret")
    };
    let links = [
        format!("vless://{UUID}@198.51.100.1:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk={key}&sid=ab12cd34&type=tcp&flow=xtls-rprx-vision#reality"),
        format!("vless://{UUID}@198.51.100.2:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fws&alpn=h2,http/1.1&allowInsecure=1&pcs=438a24fc9cd26eba3079e0baaea8784de564f41eb2f861af81134c268ee2d249#ws"),
        format!("vless://{UUID}@198.51.100.3:443?encryption=none&security=tls&sni=g.example.com&type=grpc&serviceName=svc#grpc"),
        format!("vless://{UUID}@198.51.100.4:443?encryption=none&security=tls&sni=h.example.com&type=httpupgrade&path=%2Fu&host=h.example.com#httpupgrade"),
        format!("vless://{UUID}@198.51.100.5:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk={key}&sid=ab&type=xhttp&path=%2Fx&mode=auto#xhttp"),
        "trojan://pass@198.51.100.6:443?sni=t.example.com&type=ws&path=%2Ft&host=t.example.com#trojan-ws".to_string(),
        "trojan://pass@198.51.100.7:443?sni=t.example.com&type=grpc&serviceName=g#trojan-grpc".to_string(),
        format!("ss://{ss}@198.51.100.8:8388#ss"),
        format!("vless://{UUID}@192.168.50.7:80?encryption=none&type=tcp#plain"),
    ];
    let vmess = {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode(format!(r#"{{"v":"2","ps":"vmess-ws","add":"198.51.100.20","port":"443","id":"{UUID}","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/v","tls":"tls","sni":"cdn.example.com"}}"#))
    };
    let all = format!("{}\nvmess://{vmess}", links.join("\n"));
    let profile = subscription::normalize(&all).unwrap();
    let want = links.len() + 1;

    let dir = temp("accept");
    let exe = xray_exe();
    let version = xray::version(&exe).expect("not an Xray core");
    println!("core {version}");
    let core_tuple = xray::version_tuple(&version);
    let dpi = Dpi { packets: "tlshello".into(), length: "50-100".into(), interval: "5".into(), max_split: "100-200".into() };
    // (label, mode, dpi, core version to pretend)
    type Case = (&'static str, XrayMode, Option<Dpi>, Option<[u32; 3]>);
    let cases: Vec<Case> = vec![
        ("all, no dpi", XrayMode::All, None, core_tuple),
        ("all + dpi (fragment mask)", XrayMode::All, Some(dpi.clone()), core_tuple),
        ("all + dpi (legacy outbound)", XrayMode::All, Some(dpi.clone()), Some([25, 12, 8])),
        ("auto + dpi", XrayMode::Auto, Some(dpi), core_tuple),
    ];
    for (label, mode, dpi, core) in cases {
        let mut root: serde_yaml::Mapping = serde_yaml::from_str(&profile.yaml).unwrap();
        let run = XrayRun { mode, dpi, core, port: 41999, secret: "pw".into(), log_level: "warning".into(), exe_name: "xray.exe".into(), refused: Default::default(), linux_mark: None };
        let plan = xray_conf::plan(&mut root, &run);
        assert!(plan.skipped.is_empty(), "{label}: refused {:?}", plan.skipped);
        if mode == XrayMode::All {
            assert_eq!(plan.nodes, want, "{label}");
        } else {
            assert_eq!(plan.nodes, want - 2, "{label}: every server with a handshake, not the plain VLESS and Shadowsocks");
        }
        let file = dir.join("cfg.json");
        fs::write(&file, &plan.json).unwrap();
        xray::validate(&exe, &file).unwrap_or_else(|e| panic!("{label}: Xray rejected the config: {e}\n{}", plan.json));
        println!("{label}: {} servers accepted ({} cut up)", plan.nodes, plan.dpi_nodes);
    }

    fs::write(dir.join("bad.json"), r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"x","port":1,"users":[{"id":"not-a-uuid"}]}]}}]}"#).unwrap();
    assert!(xray::validate(&exe, &dir.join("bad.json")).is_err(), "validate() must fail on a broken config");
    let _ = fs::remove_dir_all(dir);
}

/// FinalMask (`fm=`) and XDRIVE links as 3x-ui and Xray write them reach a config the real core takes.
#[test]
#[ignore = "needs an Xray core (PRISM_XRAY)"]
fn links_with_masks_and_xdrive_are_accepted_by_xray() {
    let exe = xray_exe();
    let out = String::from_utf8_lossy(&Command::new(&exe).arg("vlessenc").output().unwrap().stdout).into_owned();
    let encryption = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("\"encryption\": \"")?.strip_suffix('"').map(String::from))
        .expect("xray vlessenc printed no encryption");
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let tcp = enc(r#"{"tcp":[{"type":"sudoku","settings":{"password":"p"}}],"udp":[{"type":"salamander","settings":{"password":"s"}}]}"#);
    let udp = enc(r#"{"udp":[{"type":"noise","settings":{"noise":[{"type":"str","packet":"hello","delay":"5"}]}},{"type":"header-custom","settings":{}}],"quicParams":{"congestion":"bbr"}}"#);
    let xdrive = enc(r#"{"service":"s3","remoteFolder":"kx","secrets":["AK","SK"],"s3":{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"b"}}"#);
    let links = [
        format!("vless://{UUID}@198.51.100.30:443?encryption=none&security=tls&sni=m.example.com&type=tcp&fm={tcp}#vless-mask"),
        format!("trojan://pw@198.51.100.31:443?sni=t.example.com&type=ws&path=%2Fw&fm={udp}#trojan-mask"),
        format!("vless://{UUID}@198.51.100.32:443?encryption={}&security=none&type=tcp#vless-encryption", enc(&encryption)),
        format!("vless://{UUID}@198.51.100.33:443?encryption={}&security=tls&sni=d.example.com&type=xdrive&xdriveSettings={xdrive}#xdrive", enc(&encryption)),
    ];
    let profile = subscription::normalize(&links.join("\n")).unwrap();
    let mut root: serde_yaml::Mapping = serde_yaml::from_str(&profile.yaml).unwrap();
    // the binary on this PC may be older: its config reader is what counts, the version only gates XDRIVE
    let run = XrayRun { mode: XrayMode::Auto, dpi: None, core: Some(xray::MINIMUM), port: 41998, secret: "pw".into(), log_level: "warning".into(), exe_name: "xray.exe".into(), refused: Default::default(), linux_mark: None };
    let plan = xray_conf::plan(&mut root, &run);
    assert!(plan.skipped.is_empty(), "refused {:?}", plan.skipped);
    assert_eq!(plan.nodes, links.len(), "Auto takes every one of them, without DPI bypass");
    let dir = temp("masks");
    let file = dir.join("cfg.json");
    fs::write(&file, &plan.json).unwrap();
    xray::validate(&exe, &file).unwrap_or_else(|e| panic!("Xray rejected the config: {e}\n{}", plan.json));
    // a mask Xray does not have is turned down by the core itself, and only that server leaves
    let mirage = enc(r#"{"tcp":[{"type":"mirage"}]}"#);
    let mut root: serde_yaml::Mapping = serde_yaml::from_str(&subscription::normalize(&format!("vless://{UUID}@198.51.100.34:443?encryption=none&security=tls&sni=x.example.com&fm={mirage}#mirage")).unwrap().yaml).unwrap();
    let plan = xray_conf::plan(&mut root, &run);
    fs::write(&file, &plan.json).unwrap();
    let err = xray::validate(&exe, &file).unwrap_err().to_string();
    assert_eq!(xray::failing_tag(&err).as_deref(), Some("o0"), "{err}");
    let _ = fs::remove_dir_all(dir);
}

/// XDRIVE over Yandex Disk's REST API, as Xray's `template` storage: every operation asks the API for a link first
/// and then sends the data there (`hrefPath`). The Disk makes no folders on upload, so the file names stay in one
/// folder (`flatten`). `base` is the API (`https://cloud-api.yandex.net/v1/disk`), the token is the first secret.
fn yandex_disk(base: &str, folder: &str, token: &str) -> serde_json::Value {
    json!({
        "service": "template", "remoteFolder": folder, "secrets": [token],
        "template": {
            "flatten": true,
            "auth": { "type": "static", "header": { "Authorization": "OAuth {secret0}" } },
            "put": { "url": format!("{base}/resources/upload?path=app:/{{folder}}/{{name}}&overwrite=true"), "hrefPath": "href", "hrefMethod": "PUT" },
            "get": { "url": format!("{base}/resources/download?path=app:/{{folder}}/{{name}}"), "hrefPath": "href" },
            "list": { "url": format!("{base}/resources?path=app:/{{folder}}&limit=1000&fields=_embedded.items.name"), "namesRegex": "\"name\":\"([^\"]+)\"" },
            "delete": { "method": "DELETE", "url": format!("{base}/resources?path=app:/{{folder}}/{{name}}&permanently=true") },
            "retry": { "status": [429, 500, 502, 503] }
        }
    })
}

fn vless_encryption(exe: &Path) -> (String, String) {
    let out = String::from_utf8_lossy(&Command::new(exe).arg("vlessenc").output().unwrap().stdout).into_owned();
    let pick = |key: &str| {
        out.lines()
            .find_map(|l| l.trim().strip_prefix(&format!("\"{key}\": \""))?.strip_suffix('"').map(String::from))
            .unwrap_or_else(|| panic!("xray vlessenc printed no {key}"))
    };
    (pick("decryption"), pick("encryption"))
}

/// A JSON subscription as 3x-ui gives it: a Google Drive tunnel through a Google address and a Yandex Disk tunnel,
/// beside an ordinary server. Each must come out as a config the real core takes.
#[test]
#[ignore = "needs an Xray core (PRISM_XRAY)"]
fn json_subscription_tunnels_through_drives_are_accepted_by_xray() {
    let exe = xray_exe();
    let (_, encryption) = vless_encryption(&exe);
    let key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    let drive = |name: &str, front: Option<&str>, tls: serde_json::Value, xdrive: serde_json::Value| {
        let mut stream = json!({ "network": "xdrive", "security": "tls", "tlsSettings": tls, "xdriveSettings": xdrive });
        if let Some(a) = front {
            stream["address"] = a.into();
            stream["port"] = 443.into();
        }
        json!({ "remarks": name, "outbounds": [
            { "tag": "proxy", "protocol": "vless", "mux": { "enabled": true },
              "settings": { "address": "d.example.com", "port": 443, "id": UUID, "encryption": encryption },
              "streamSettings": stream },
            { "tag": "direct", "protocol": "freedom" } ] })
    };
    let sub = json!([
        drive("Google Drive", Some("142.250.1.1"), json!({ "serverName": "www.google.com", "fingerprint": "chrome", "alpn": ["h2"] }),
            json!({ "service": "google-drive", "remoteFolder": "xray-tunnel", "secrets": ["id", "secret", "refresh"] })),
        // the upload and download links lead to other hosts of the Disk: TLS takes each one's own name
        drive("Yandex Disk", None, json!({ "fingerprint": "chrome" }),
            yandex_disk("https://cloud-api.yandex.net/v1/disk", "kometfy", "TOKEN")),
        { "remarks": "Reality", "outbounds": [{ "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "198.51.100.40", "port": 443, "users": [{ "id": UUID, "flow": "xtls-rprx-vision", "encryption": "none" }] }] },
            "streamSettings": { "network": "raw", "security": "reality",
              "realitySettings": { "serverName": "www.microsoft.com", "fingerprint": "chrome", "password": key, "shortId": "ab12" } } }] }
    ]);
    let profile = subscription::normalize(&sub.to_string()).unwrap();
    assert_eq!(profile.nodes, 3, "{:?}", profile.warnings);
    let mut root: serde_yaml::Mapping = serde_yaml::from_str(&profile.yaml).unwrap();
    let run = XrayRun { mode: XrayMode::All, dpi: None, core: Some(xray::MINIMUM), port: 41997, secret: "pw".into(), log_level: "warning".into(), exe_name: "xray.exe".into(), refused: Default::default(), linux_mark: None };
    let plan = xray_conf::plan(&mut root, &run);
    assert!(plan.skipped.is_empty(), "refused {:?}", plan.skipped);
    assert_eq!(plan.nodes, 3);
    let dir = temp("drives");
    let file = dir.join("cfg.json");
    fs::write(&file, &plan.json).unwrap();
    xray::validate(&exe, &file).unwrap_or_else(|e| panic!("Xray rejected the config: {e}\n{}", plan.json));
    let _ = fs::remove_dir_all(dir);
}

/// Yandex Disk's REST API as far as XDRIVE uses it: upload and download answer with a link (`href`) that takes the
/// data without the token, a folder lists its files by name, a file is deleted for good. Counts the calls to the
/// API and to the links.
fn yandex_disk_mock(port: u16, token: &'static str) -> Arc<Mutex<(usize, usize)>> {
    let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
    let calls: Arc<Mutex<(usize, usize)>> = Arc::default();
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let counted = calls.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (files, calls) = (files.clone(), counted.clone());
            std::thread::spawn(move || yandex_disk_conn(s, port, token, &files, &calls));
        }
    });
    calls
}

fn yandex_disk_conn(s: TcpStream, port: u16, token: &str, files: &Mutex<HashMap<String, Vec<u8>>>, calls: &Mutex<(usize, usize)>) {
    let mut out = s.try_clone().unwrap();
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, target) = (parts.next().unwrap_or_default().to_string(), parts.next().unwrap_or_default().to_string());
        let (mut len, mut auth) = (0usize, String::new());
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            let Some((k, v)) = h.trim_end().split_once(':') else { break };
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(0),
                "authorization" => auth = v.trim().to_string(),
                "transfer-encoding" => panic!("the mock reads only bodies of a known length"),
                _ => {}
            }
        }
        let mut body = vec![0; len];
        if r.read_exact(&mut body).is_err() {
            return;
        }
        let url = url::Url::parse(&format!("http://disk{target}")).unwrap();
        let path = url.query_pairs().find(|(k, _)| k == "path").map(|(_, v)| v.into_owned()).unwrap_or_default();
        let link = |p: &str| json!({ "href": format!("http://127.0.0.1:{port}/blob/{}", percent_encoding::utf8_percent_encode(p, percent_encoding::NON_ALPHANUMERIC)), "method": "PUT", "templated": false });
        let mut f = files.lock().unwrap();
        let (code, reply): (u16, Vec<u8>) = if let Some(blob) = url.path().strip_prefix("/blob/") {
            calls.lock().unwrap().1 += 1;
            assert!(auth.is_empty(), "the link must be called without the token");
            let key = percent_encoding::percent_decode_str(blob).decode_utf8_lossy().into_owned();
            match method.as_str() {
                "PUT" => {
                    f.insert(key, body);
                    (201, vec![])
                }
                "GET" => f.get(&key).map_or((404, vec![]), |d| (200, d.clone())),
                _ => (405, vec![]),
            }
        } else if auth != format!("OAuth {token}") {
            (401, br#"{"error":"UnauthorizedError"}"#.to_vec())
        } else {
            calls.lock().unwrap().0 += 1;
            let gone = || br#"{"error":"DiskNotFoundError"}"#.to_vec();
            match (method.as_str(), url.path()) {
                ("GET", "/v1/disk/resources/upload") => (200, link(&path).to_string().into_bytes()),
                ("GET", "/v1/disk/resources/download") if f.contains_key(&path) => (200, link(&path).to_string().into_bytes()),
                ("GET", "/v1/disk/resources/download") => (404, gone()),
                ("GET", "/v1/disk/resources") => {
                    let dir = format!("{path}/");
                    let items: Vec<_> = f.keys().filter_map(|k| k.strip_prefix(&dir)).map(|n| json!({ "name": n })).collect();
                    (200, json!({ "_embedded": { "items": items } }).to_string().into_bytes())
                }
                ("DELETE", "/v1/disk/resources") => f.remove(&path).map_or((404, gone()), |_| (204, vec![])),
                _ => (404, gone()),
            }
        };
        drop(f);
        let head = format!("HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", reply.len());
        if out.write_all(head.as_bytes()).and_then(|()| out.write_all(&reply)).is_err() {
            return;
        }
    }
}

/// XDRIVE over a Yandex Disk API at `api`, as a JSON subscription gives it: the Xray config Kometfy makes of it reaches
/// an Xray server that reads its clients from the same folder of the Disk, and the target answers through it.
/// `tls`: the client's own TLS to the Disk (a Chrome hello, each host under its own name). Ports from `port` on.
async fn through_a_disk(name: &str, api: &str, folder: &str, token: &str, tls: bool, port: u16) -> Duration {
    let exe = xray_exe();
    let (decryption, encryption) = vless_encryption(&exe);
    let dir = temp(name);
    target(port);
    let disk = yandex_disk(api, folder, token);

    // the far end listens to the folder, not to a port
    let server = json!({
        "log": { "loglevel": "info" },
        "inbounds": [{ "listen": "127.0.0.1", "port": port + 1, "protocol": "vless",
            "settings": { "clients": [{ "id": UUID }], "decryption": decryption },
            "streamSettings": { "network": "xdrive", "xdriveSettings": disk } }],
        "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow" }] } }],
    });
    let spawn = |file: &Path| {
        let log = fs::File::create(file.with_extension("log")).unwrap();
        Proc(Command::new(&exe).args(["run", "-c"]).arg(file).stdin(Stdio::null()).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap())
    };
    let logs = |dir: &Path| ["server.log", "client.log"].map(|f| format!("--- {f}\n{}", fs::read_to_string(dir.join(f)).unwrap_or_default())).join("\n");
    let server_file = dir.join("server.json");
    fs::write(&server_file, server.to_string()).unwrap();
    let _server = spawn(&server_file);

    let mut stream = json!({ "network": "xdrive", "xdriveSettings": disk });
    if tls {
        stream["security"] = "tls".into();
        stream["tlsSettings"] = json!({ "fingerprint": "chrome" });
    }
    let sub = json!([{ "remarks": "Yandex Disk", "outbounds": [{ "tag": "proxy", "protocol": "vless",
        "settings": { "address": "127.0.0.1", "port": 443, "id": UUID, "encryption": encryption }, "streamSettings": stream }] }]);
    let mut root: serde_yaml::Mapping = serde_yaml::from_str(&subscription::normalize(&sub.to_string()).unwrap().yaml).unwrap();
    let run = XrayRun { mode: XrayMode::Auto, dpi: None, core: Some(xray::MINIMUM), port: port + 2, secret: "pw".into(), log_level: "info".into(), exe_name: "xray.exe".into(), refused: Default::default(), linux_mark: None };
    let plan = xray_conf::plan(&mut root, &run);
    assert_eq!(plan.nodes, 1, "{:?}", plan.skipped);
    let client_file = dir.join("client.json");
    fs::write(&client_file, &plan.json).unwrap();
    let _client = spawn(&client_file);
    wait_port(port + 2);

    let http = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("socks5h://u0:pw@127.0.0.1:{}", port + 2)).unwrap())
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let started = Instant::now();
    let body = match http.get(format!("http://127.0.0.1:{port}/disk")).send().await {
        Ok(r) => r.text().await.unwrap(),
        Err(e) => panic!("no answer through the Disk ({e})\n{}", logs(&dir)),
    };
    assert_eq!(body, "pong-from-target", "{}", logs(&dir));
    let took = started.elapsed();
    let _ = fs::remove_dir_all(dir);
    took
}

#[tokio::test]
#[ignore = "needs an Xray core (PRISM_XRAY)"]
async fn traffic_goes_through_a_yandex_disk_folder() {
    let calls = yandex_disk_mock(29141, "TOKEN");
    let took = through_a_disk("yadisk", "http://127.0.0.1:29141/v1/disk", "kometfy", "TOKEN", false, 29142).await;
    let (api, links) = *calls.lock().unwrap();
    println!("through the Disk in {took:?}: {api} API calls, {links} uploads and downloads by link");
    assert!(api > 0 && links > 0);
}

/// The same through the real Yandex Disk. Set `PRISM_YANDEX_TOKEN` to an OAuth token of an app with access to its
/// own folder on the Disk (`cloud_api:disk.app_folder`); the test makes `kometfy-e2e` there and deletes it after.
#[tokio::test]
#[ignore = "needs an Xray core (PRISM_XRAY), PRISM_YANDEX_TOKEN and internet access"]
async fn traffic_goes_through_the_real_yandex_disk() {
    let token = std::env::var("PRISM_YANDEX_TOKEN").expect("set PRISM_YANDEX_TOKEN");
    let api = "https://cloud-api.yandex.net/v1/disk";
    let folder = "kometfy-e2e";
    let disk = reqwest::Client::new();
    let at = format!("{api}/resources?path=app:/{folder}");
    let made = disk.put(&at).header("Authorization", format!("OAuth {token}")).send().await.expect("the Disk did not answer");
    assert!(made.status().is_success() || made.status() == 409, "the folder was not made: {}", made.status());
    let took = through_a_disk("yadisk-live", api, folder, &token, true, 29152).await;
    println!("through the real Yandex Disk in {took:?}");
    let _ = disk.delete(format!("{at}&permanently=true")).header("Authorization", format!("OAuth {token}")).send().await;
}

/// mihomo -> SOCKS5 shim -> Xray -> VLESS -> a second Xray -> the target, with a reload and a
/// switch of the mode in between.
#[tokio::test]
#[ignore = "needs a mihomo core and an Xray core (PRISM_XRAY)"]
async fn traffic_flows_mihomo_to_xray_to_server() {
    let dir = temp("flow");
    let paths = Paths::new(dir.join("data"));
    let core = discover::candidates(&paths).into_iter().next().expect("no mihomo core found on this machine");
    println!("mihomo {:?} / xray {:?}", core.version, xray::version(&xray_exe()));

    target(29101);
    let (_server, access) = vless_server(&dir, 29102, None);

    let m = manager(&dir);
    m.update_settings(json!({ "mixed_port": 29197, "controller_port": 29198, "auto_start_core": false, "xray": { "mode": "all" } }))
        .await
        .unwrap();
    m.install_core(Some(core.path.clone())).await.unwrap();
    m.install_xray(xray_exe().display().to_string()).await.unwrap();
    m.import_profile(&format!("vless://{UUID}@127.0.0.1:29102?encryption=none&security=none&type=tcp#vless-local"), Some("fx".into()))
        .await
        .unwrap();
    m.set_rules(vec![through_proxy_rule("127.0.0.1")]).await.unwrap();
    m.start_core().await.unwrap();

    let st = m.state();
    assert!(st.xray.running, "the helper should be running: {:?}", st.xray);
    assert_eq!(st.xray.nodes, 1);
    assert_eq!(st.xray.kinds.get("vless-local").map(String::as_str), Some("vless"));
    assert_eq!(st.xray.issue, None);
    let px = m.ctl("GET", "/proxies", None).await.unwrap();
    assert_eq!(px["proxies"]["vless-local"]["type"], "Socks5", "mihomo sees the shim, not the real server");

    assert_eq!(fetch(29197, "http://127.0.0.1:29101/a").await, "pong-from-target");
    std::thread::sleep(Duration::from_millis(300));
    let log = fs::read_to_string(&access).unwrap_or_default();
    assert!(log.contains("127.0.0.1:29101"), "the far Xray never saw the request:\n{log}\n{:?}", m.log_history());

    let delay = m
        .ctl("GET", "/proxies/vless-local/delay?url=http%3A%2F%2F127.0.0.1%3A29101%2F&timeout=5000", None)
        .await
        .unwrap();
    assert!(delay["delay"].as_u64().unwrap_or(0) > 0, "latency test through Xray failed: {delay}");

    // Xray off: the same server is dialed by mihomo itself and the helper is gone
    m.update_settings(json!({ "xray": { "mode": "off" } })).await.unwrap();
    let st = m.state();
    assert!(!st.xray.running && st.xray.nodes == 0);
    let before = fs::read_to_string(&access).unwrap_or_default().matches("29101").count();
    assert_eq!(fetch(29197, "http://127.0.0.1:29101/b").await, "pong-from-target");
    std::thread::sleep(Duration::from_millis(300));
    assert!(fs::read_to_string(&access).unwrap_or_default().matches("29101").count() > before);
    let px = m.ctl("GET", "/proxies", None).await.unwrap();
    assert_eq!(px["proxies"]["vless-local"]["type"], "Vless");

    // and back
    m.update_settings(json!({ "xray": { "mode": "all" } })).await.unwrap();
    assert!(m.state().xray.running);
    assert_eq!(fetch(29197, "http://127.0.0.1:29101/c").await, "pong-from-target");

    m.shutdown();
    std::thread::sleep(Duration::from_millis(300));
    assert!(TcpStream::connect(("127.0.0.1", 29197)).is_err(), "the core outlived shutdown");
    let _ = fs::remove_dir_all(dir);
}

/// An Xray REALITY server (v26.9.8 and later) lets mihomo in only with the post-quantum key share the
/// config builder asks for; a server mihomo cannot run (an Xray mask) is switched off, not dialed bare.
/// The iOS fingerprint is refused by such a server; "Look like Firefox" gets through, in mihomo and in Xray.
#[tokio::test]
#[ignore = "needs a mihomo core and an Xray core (PRISM_XRAY)"]
async fn mihomo_reaches_a_current_reality_server() {
    let dir = temp("reality");
    let paths = Paths::new(dir.join("data"));
    // PRISM_MIHOMO_BIN picks the core (the one the app ships: app/src-tauri/binaries)
    let core = match std::env::var_os("PRISM_MIHOMO_BIN") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(discover::candidates(&paths).into_iter().next().expect("no mihomo core found on this machine").path),
    };
    let version = prism_connect::mihomo::version(&core).expect("not a mihomo core");
    println!("mihomo {version}");
    let exe = xray_exe();
    let run = |args: &[&str]| String::from_utf8_lossy(&Command::new(&exe).args(args).output().unwrap().stdout).into_owned();
    let keys = run(&["x25519"]);
    let key = |prefix: &str| keys.lines().find_map(|l| l.strip_prefix(prefix)).map(|v| v.trim().to_string()).expect("xray x25519 output");
    let (private, public) = (key("PrivateKey:"), key("Password (PublicKey):"));

    // the site Reality borrows its handshake from: a TLS 1.3 server of our own
    target(29121);
    let certs = dir.join("certs");
    fs::create_dir_all(&certs).unwrap();
    run(&["tls", "cert", "-domain=example.com", &format!("-file={}", certs.join("srv").display())]);
    let site = json!({
        "inbounds": [{ "listen": "127.0.0.1", "port": 29122, "protocol": "trojan",
            "settings": { "clients": [{ "password": "x" }], "fallbacks": [{ "dest": "127.0.0.1:29121" }] },
            "streamSettings": { "security": "tls", "tlsSettings": { "alpn": ["h2", "http/1.1"], "certificates": [{
                "certificateFile": certs.join("srv.crt"), "keyFile": certs.join("srv.key") }] } } }],
        "outbounds": [{ "protocol": "freedom" }],
    });
    let server = json!({
        "log": { "loglevel": "warning", "access": dir.join("access.log") },
        "inbounds": [{ "listen": "127.0.0.1", "port": 29123, "protocol": "vless",
            "settings": { "clients": [{ "id": UUID, "flow": "xtls-rprx-vision" }], "decryption": "none" },
            "streamSettings": { "security": "reality", "realitySettings": { "target": "127.0.0.1:29122",
                "serverNames": ["example.com"], "privateKey": private, "shortIds": ["0123456789abcdef"] } } }],
        "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow" }] } }],
    });
    let mut procs = Vec::new();
    for (name, cfg, port) in [("site", site, 29122), ("server", server, 29123)] {
        let file = dir.join(format!("{name}.json"));
        fs::write(&file, cfg.to_string()).unwrap();
        procs.push(Proc(Command::new(&exe).args(["run", "-c"]).arg(&file).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap()));
        wait_port(port);
    }

    let m = manager(&dir);
    m.update_settings(json!({ "mixed_port": 29197, "controller_port": 29198, "auto_start_core": false, "xray": { "mode": "off" } }))
        .await
        .unwrap();
    m.install_core(Some(core.display().to_string())).await.unwrap();
    let profile = format!(
        "proxies:\n  - {{name: R, type: vless, server: 127.0.0.1, port: 29123, uuid: {UUID}, flow: xtls-rprx-vision, tls: true, servername: example.com, client-fingerprint: ios, reality-opts: {{public-key: {public}, short-id: 0123456789abcdef}}}}\n  - {{name: Masked, type: vless, server: 127.0.0.1, port: 29123, uuid: {UUID}, tls: true, servername: example.com, xray-finalmask: {{tcp: [{{type: sudoku}}]}}}}\nproxy-groups:\n  - {{name: PROXY, type: select, proxies: [R, Masked]}}\nrules:\n  - MATCH,PROXY\n"
    );
    m.import_profile(&profile, Some("reality".into())).await.unwrap();
    m.set_rules(vec![through_proxy_rule("127.0.0.1")]).await.unwrap();
    m.start_core().await.unwrap();

    let delay = "/proxies/R/delay?url=http%3A%2F%2F127.0.0.1%3A29121%2F&timeout=3000";
    assert!(m.ctl("GET", delay, None).await.is_err(), "the iOS hello is turned down by a current Reality server");
    let px = m.ctl("GET", "/proxies", None).await.unwrap();
    assert_eq!(px["proxies"]["Masked"]["type"], "Reject", "mihomo would dial it without its mask");
    assert_eq!(m.state().xray.blocked, 1);

    m.update_settings(json!({ "tls_fingerprint": "firefox" })).await.unwrap();
    if prism_connect::coredl::is_newer(&version, prism_connect::config::FIREFOX_MIHOMO) {
        assert!(m.ctl("GET", delay, None).await.is_err(), "an older mihomo keeps the servers' own fingerprints");
        m.shutdown();
        println!("mihomo {version} is too old for Firefox through Reality: set PRISM_MIHOMO_BIN to check the rest");
        return;
    }
    assert_eq!(fetch(29197, "http://127.0.0.1:29121/r").await, "pong-from-target");

    // the same server run by Xray, as Firefox too
    m.install_xray(exe.display().to_string()).await.unwrap();
    m.update_settings(json!({ "xray": { "mode": "all" } })).await.unwrap();
    let px = m.ctl("GET", "/proxies", None).await.unwrap();
    assert_eq!(px["proxies"]["R"]["type"], "Socks5", "{:?}", m.state().xray);
    assert_eq!(fetch(29197, "http://127.0.0.1:29121/x").await, "pong-from-target");
    m.shutdown();
    drop(procs);
    let _ = fs::remove_dir_all(dir);
}

/// The TLS handshake of a server run by Xray reaches the wire in pieces; without DPI bypass mihomo
/// sends it in one piece.
#[tokio::test]
#[ignore = "needs a mihomo core and an Xray core (PRISM_XRAY)"]
async fn dpi_bypass_cuts_the_client_hello() {
    let dir = temp("dpi");
    let paths = Paths::new(dir.join("data"));
    let core = discover::candidates(&paths).into_iter().next().expect("no mihomo core found on this machine");
    let exe = xray_exe();

    // a self-signed certificate for the far end
    let certs = dir.join("certs");
    fs::create_dir_all(&certs).unwrap();
    let out = Command::new(&exe).args(["tls", "cert", "-domain=localhost"]).arg(format!("-file={}", certs.join("srv").display())).output().unwrap();
    assert!(out.status.success() && certs.join("srv.crt").is_file(), "xray tls cert failed");
    // Xray no longer skips certificate checks; a self-signed server is trusted by its hash instead
    let hash = Command::new(&exe).args(["tls", "hash", "-cert"]).arg(certs.join("srv.crt")).output().unwrap();
    let pin = String::from_utf8_lossy(&hash.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Leaf SHA256:").map(|h| h.trim().to_string()))
        .expect("xray tls hash printed no pin");

    target(29111);
    let (_server, _access) = vless_server(&dir, 29112, Some(&certs));
    let seen = relay(29113, 29112);

    let m = manager(&dir);
    m.update_settings(json!({
        "mixed_port": 29297, "controller_port": 29298, "auto_start_core": false,
        "xray": { "mode": "auto" },
        "dpi": { "enabled": true, "packets": "tlshello", "length": "40-60", "interval": "10-20" },
    }))
    .await
    .unwrap();
    m.install_core(Some(core.path.clone())).await.unwrap();
    m.install_xray(exe.display().to_string()).await.unwrap();
    m.import_profile(
        &format!("vless://{UUID}@127.0.0.1:29113?encryption=none&security=tls&sni=localhost&allowInsecure=1&pcs={pin}&type=tcp#tls-local"),
        Some("fx".into()),
    )
    .await
    .unwrap();
    m.set_rules(vec![through_proxy_rule("127.0.0.1")]).await.unwrap();
    m.start_core().await.unwrap();

    let st = m.state();
    assert!(st.xray.running, "{:?} / {:?}", st.xray, m.log_history());
    assert_eq!((st.xray.nodes, st.xray.dpi_nodes), (1, 1));
    assert_eq!(st.xray.dpi_source, "manual");

    assert_eq!(fetch(29297, "http://127.0.0.1:29111/x").await, "pong-from-target");
    let cut = seen.lock().unwrap().first().cloned().expect("the relay saw no connection");
    println!("with DPI bypass the first writes were {cut:?} bytes");
    assert!(cut[0] <= 80, "the first piece of the handshake is {} bytes: {cut:?}", cut[0]);
    assert!(cut.len() >= 4, "the handshake was not cut up: {cut:?}");

    // bypass off: in Auto mode nothing needs Xray any more and mihomo speaks TLS itself
    m.update_settings(json!({ "dpi": { "enabled": false } })).await.unwrap();
    assert!(!m.state().xray.running);
    // the core's own downloads (rule sets refreshed in the background) pass the relay too: look at what came after
    let before = seen.lock().unwrap().len();
    assert_eq!(fetch(29297, "http://127.0.0.1:29111/y").await, "pong-from-target");
    let fresh = seen.lock().unwrap()[before..].to_vec();
    println!("without it: {fresh:?}");
    assert!(!fresh.is_empty() && fresh.iter().all(|w| w[0] > 100), "the handshake should be one piece now: {fresh:?}");

    m.shutdown();
    let _ = fs::remove_dir_all(dir);
}
