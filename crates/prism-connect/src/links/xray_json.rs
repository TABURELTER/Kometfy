//! JSON subscriptions: Xray's own config, one per server, as 3x-ui ("JSON subscription") and Remnawave give it.
//! XDRIVE (Xray's tunnel through Google Drive, Yandex Disk or another storage API) comes only this way: both ends
//! share the storage's secrets, and panels give them no share-link form.
//!
//! Each server is written out as the share link it would be and read by the link parsers, so both ways in
//! understand a server alike.

use base64::Engine;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value as J};
use serde_yaml::{Mapping, Value};

use super::{dedupe_names, parse_link, Parsed};
use crate::util::put;

/// Where Xray dials in place of the server's (or the storage API's) own address: XDRIVE's front, a Google IP
/// that answers for the API, say. Only Xray knows it.
pub const FRONT: &str = "xray-front";

const PROTOCOLS: [&str; 4] = ["vless", "vmess", "trojan", "shadowsocks"];

/// The servers of a JSON subscription, or `None` when the text is not one.
pub fn parse_xray_json(text: &str) -> Option<Parsed> {
    let j: J = serde_json::from_str(text).ok()?;
    let configs: Vec<&J> = match &j {
        J::Array(a) => a.iter().collect(),
        o @ J::Object(_) => vec![o],
        _ => return None,
    };
    if !configs.iter().any(|c| c["outbounds"].is_array()) {
        return None;
    }
    let mut out = Parsed::default();
    for (i, c) in configs.iter().enumerate() {
        let remarks = c["remarks"].as_str().map(str::trim).filter(|r| !r.is_empty());
        let Some(ob) = server(c) else {
            out.errors.push(format!("{}: no server in it", remarks.unwrap_or("config")));
            continue;
        };
        let name = remarks
            .or_else(|| ob["tag"].as_str().filter(|t| !t.is_empty()))
            .map_or_else(|| format!("server {}", i + 1), str::to_string);
        match outbound(ob, &name) {
            Ok(m) => out.proxies.push(m),
            Err(e) => out.errors.push(format!("{name}: {e}")),
        }
    }
    dedupe_names(&mut out.proxies);
    Some(out)
}

/// The outbound a config sends its traffic to: the one tagged `proxy`, else the first that is a server.
fn server(config: &J) -> Option<&J> {
    let all = config["outbounds"].as_array()?;
    let is_server = |o: &&J| o["protocol"].as_str().is_some_and(|p| PROTOCOLS.contains(&p));
    all.iter().filter(is_server).find(|o| o["tag"] == "proxy").or_else(|| all.iter().find(is_server))
}

fn enc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

fn text<'a>(v: &'a J, key: &str) -> Option<&'a str> {
    v[key].as_str().filter(|s| !s.is_empty())
}

/// A list (`["h2", "http/1.1"]`) or a single string, comma-joined.
fn joined(v: &J) -> Option<String> {
    match v {
        J::String(s) if !s.is_empty() => Some(s.clone()),
        J::Array(a) => Some(a.iter().filter_map(J::as_str).collect::<Vec<_>>().join(",")).filter(|s| !s.is_empty()),
        _ => None,
    }
}

fn outbound(ob: &J, name: &str) -> Result<Mapping, String> {
    let proto = ob["protocol"].as_str().unwrap_or_default();
    let set = &ob["settings"];
    // the older form lists servers (`vnext`, `servers`) and their users; the newer one puts the fields in `settings`
    let srv = set["vnext"].get(0).or_else(|| set["servers"].get(0)).unwrap_or(set);
    let user = srv["users"].get(0).unwrap_or(srv);
    let address = text(srv, "address").ok_or("no server address")?;
    let port = srv["port"].as_u64().filter(|p| (1..=65535).contains(p)).ok_or("no server port")?;
    let host = if address.contains(':') && !address.starts_with('[') { format!("[{address}]") } else { address.to_string() };
    let s = &ob["streamSettings"];
    let mut q = stream_query(s)?;
    let qs = |q: &[(&str, String)]| url::form_urlencoded::Serializer::new(String::new()).extend_pairs(q).finish();

    let mut m = match proto {
        "vless" => {
            let id = text(user, "id").ok_or("no user id")?;
            q.push(("encryption", text(user, "encryption").unwrap_or("none").to_string()));
            if let Some(flow) = text(user, "flow") {
                q.push(("flow", flow.to_string()));
            }
            parse_link(&format!("vless://{}@{host}:{port}?{}#{}", enc(id), qs(&q), enc(name)))
        }
        "trojan" => {
            let password = text(srv, "password").ok_or("no password")?;
            parse_link(&format!("trojan://{}@{host}:{port}?{}#{}", enc(password), qs(&q), enc(name)))
        }
        "vmess" => {
            let id = text(user, "id").ok_or("no user id")?;
            let get = |k: &str| q.iter().find(|(key, _)| *key == k).map(|(_, v)| v.as_str());
            let net = get("type").unwrap_or("tcp");
            let mut v = json!({
                "v": "2", "ps": name, "add": address, "port": port, "id": id,
                "aid": user["alterId"].as_u64().unwrap_or(0), "scy": text(user, "security").unwrap_or("auto"),
                "net": net, "tls": if get("security") == Some("tls") { "tls" } else { "" },
            });
            let path = if net == "grpc" { get("serviceName") } else { get("path") };
            for (k, val) in [("host", get("host")), ("path", path), ("sni", get("sni")), ("alpn", get("alpn")), ("fp", get("fp")), ("fm", get("fm"))] {
                if let Some(val) = val {
                    v[k] = val.into();
                }
            }
            if get("headerType") == Some("http") {
                v["type"] = "http".into();
            }
            parse_link(&format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(v.to_string())))
        }
        "shadowsocks" => {
            if !matches!(s["network"].as_str(), None | Some("tcp" | "raw")) {
                return Err("Shadowsocks over another transport is not supported".into());
            }
            let method = text(srv, "method").ok_or("no cipher")?;
            let password = text(srv, "password").ok_or("no password")?;
            q.retain(|(k, _)| *k == "fm");
            parse_link(&format!("ss://{}:{}@{host}:{port}?{}#{}", enc(method), enc(password), qs(&q), enc(name)))
        }
        other => Err(format!("protocol “{other}” is not supported")),
    }?;
    if let Some(addr) = text(s, "address") {
        let mut front = Mapping::new();
        put(&mut front, "address", addr);
        if let Some(p) = s["port"].as_u64().filter(|p| (1..=65535).contains(p)) {
            put(&mut front, "port", p);
        }
        put(&mut m, FRONT, Value::Mapping(front));
    }
    Ok(m)
}

/// `streamSettings` as the query of a share link.
fn stream_query(s: &J) -> Result<Vec<(&'static str, String)>, String> {
    let mut q: Vec<(&'static str, String)> = Vec::new();
    let mut add = |k: &'static str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            q.push((k, v));
        }
    };
    let net = match s["network"].as_str().unwrap_or("tcp") {
        "raw" => "tcp",
        "splithttp" => "xhttp",
        n => n,
    };
    add("type", Some(net.to_string()));
    let security = s["security"].as_str().unwrap_or("none");
    add("security", Some(security.to_string()));
    let str_of = |v: &J, k: &str| text(v, k).map(str::to_string);
    match security {
        "tls" => {
            let t = &s["tlsSettings"];
            add("sni", str_of(t, "serverName"));
            add("fp", str_of(t, "fingerprint"));
            add("alpn", joined(&t["alpn"]));
            add("pcs", str_of(t, "pinnedPeerCertSha256"));
            if t["allowInsecure"] == true {
                add("allowInsecure", Some("1".into()));
            }
        }
        "reality" => {
            let r = &s["realitySettings"];
            add("sni", str_of(r, "serverName"));
            add("fp", str_of(r, "fingerprint"));
            add("pbk", str_of(r, "publicKey").or_else(|| str_of(r, "password")));
            add("sid", str_of(r, "shortId"));
            add("spx", str_of(r, "spiderX"));
        }
        _ => {}
    }
    match net {
        "tcp" => {
            let h = s["rawSettings"].get("header").or_else(|| s["tcpSettings"].get("header")).unwrap_or(&J::Null);
            if h["type"] == "http" {
                add("headerType", Some("http".into()));
                add("path", joined(&h["request"]["path"]));
                add("host", joined(&h["request"]["headers"]["Host"]));
            }
        }
        "ws" | "httpupgrade" => {
            let w = if net == "ws" { &s["wsSettings"] } else { &s["httpupgradeSettings"] };
            add("path", str_of(w, "path"));
            add("host", str_of(w, "host").or_else(|| joined(&w["headers"]["Host"])));
        }
        "grpc" => add("serviceName", str_of(&s["grpcSettings"], "serviceName")),
        "xhttp" => {
            let x = if s["xhttpSettings"].is_object() { &s["xhttpSettings"] } else { &s["splithttpSettings"] };
            add("path", str_of(x, "path"));
            add("host", str_of(x, "host"));
            add("mode", str_of(x, "mode"));
        }
        "xdrive" => {
            let x = &s["xdriveSettings"];
            if !x.is_object() {
                return Err("XDRIVE server without its settings".into());
            }
            add("xdriveSettings", Some(x.to_string()));
        }
        other => return Err(format!("transport “{other}” is not supported")),
    }
    if s["finalmask"].is_object() {
        add("fm", Some(s["finalmask"].to_string()));
    }
    Ok(q)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::strs;

    fn y(m: &Mapping, k: &str) -> Value {
        m.get(k).cloned().unwrap_or(Value::Null)
    }

    /// What 3x-ui hands out as its JSON subscription: one whole config per server.
    const SUB: &str = r#"[
      {"remarks": "Reality", "outbounds": [
        {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "r.example.com", "port": 443,
          "users": [{"id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
         "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {"serverName": "www.microsoft.com",
          "fingerprint": "chrome", "password": "PBK", "shortId": "ab12"}}},
        {"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]},
      {"remarks": "Google Drive", "outbounds": [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "proxy", "protocol": "vless", "settings": {"address": "d.example.com", "port": 443,
          "id": "11111111-2222-3333-4444-555555555555", "encryption": "mlkem768x25519plus.native.0rtt.KEY"},
         "mux": {"enabled": true},
         "streamSettings": {"network": "xdrive", "address": "142.250.1.1", "port": 443, "security": "tls",
          "tlsSettings": {"serverName": "www.google.com", "fingerprint": "chrome", "alpn": ["h2"]},
          "xdriveSettings": {"service": "google-drive", "remoteFolder": "xray-tunnel", "secrets": ["id", "secret", "token"]}}}]},
      {"remarks": "WS", "outbounds": [{"protocol": "vmess", "settings": {"vnext": [{"address": "w.example.com", "port": 8443,
          "users": [{"id": "11111111-2222-3333-4444-555555555555", "security": "auto"}]}]},
         "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "cdn.example.com"},
          "wsSettings": {"path": "/ws?ed=2048", "headers": {"Host": "cdn.example.com"}}}}]},
      {"remarks": "Trojan", "outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": "2001:db8::1", "port": 443,
          "password": "p@ss:w#rd"}]}, "streamSettings": {"network": "grpc", "security": "tls", "grpcSettings": {"serviceName": "svc"},
          "finalmask": {"tcp": [{"type": "sudoku", "settings": {"password": "x"}}]}}}]},
      {"remarks": "SS", "outbounds": [{"protocol": "shadowsocks", "settings": {"servers": [{"address": "s.example.com", "port": 8388,
          "method": "2022-blake3-aes-128-gcm", "password": "a2V5"}]}}]},
      {"remarks": "Only direct", "outbounds": [{"protocol": "freedom"}]},
      {"remarks": "KCP", "outbounds": [{"protocol": "vless", "settings": {"address": "k.example.com", "port": 1, "id": "x"},
          "streamSettings": {"network": "kcp"}}]}
    ]"#;

    #[test]
    fn every_server_of_a_json_subscription_and_its_xdrive_tunnel() {
        let p = parse_xray_json(SUB).expect("an Xray JSON subscription");
        let names: Vec<String> = p.proxies.iter().map(|m| y(m, "name").as_str().unwrap().to_string()).collect();
        assert_eq!(names, ["Reality", "Google Drive", "WS", "Trojan", "SS"]);
        assert_eq!(p.errors, ["Only direct: no server in it", "KCP: transport “kcp” is not supported"]);

        let r = &p.proxies[0];
        assert_eq!((y(r, "server"), y(r, "flow"), y(r, "servername")), ("r.example.com".into(), "xtls-rprx-vision".into(), "www.microsoft.com".into()));
        assert_eq!(y(r, "reality-opts")["public-key"], "PBK");
        assert_eq!(y(r, "reality-opts")["short-id"], "ab12");

        let d = &p.proxies[1];
        let mut bare = serde_json::from_str::<J>(SUB).unwrap()[1].clone();
        bare["outbounds"][1]["streamSettings"]["tlsSettings"] = json!({ "fingerprint": "chrome" });
        let b = &parse_xray_json(&bare.to_string()).unwrap().proxies[0];
        assert!(!b.contains_key("servername"), "XDRIVE's TLS takes each request's host, not the server's address");
        assert_eq!(y(b, "client-fingerprint"), "chrome");
        assert_eq!((y(d, "network"), y(d, "encryption")), ("xdrive".into(), "mlkem768x25519plus.native.0rtt.KEY".into()));
        assert_eq!(y(d, "xdrive-opts")["secrets"], strs(["id", "secret", "token"]));
        assert_eq!((y(d, "servername"), y(d, "client-fingerprint"), y(d, "alpn")), ("www.google.com".into(), "chrome".into(), strs(["h2"])));
        assert_eq!(y(d, FRONT)["address"], "142.250.1.1");
        assert_eq!(y(d, FRONT)["port"], 443);

        let w = &p.proxies[2];
        assert_eq!((y(w, "type"), y(w, "network"), y(w, "servername")), ("vmess".into(), "ws".into(), "cdn.example.com".into()));
        assert_eq!(y(w, "ws-opts")["path"], "/ws?ed=2048");
        assert_eq!(y(w, "ws-opts")["headers"]["Host"], "cdn.example.com");

        let t = &p.proxies[3];
        assert_eq!((y(t, "server"), y(t, "password")), ("2001:db8::1".into(), "p@ss:w#rd".into()));
        assert_eq!(y(t, "grpc-opts")["grpc-service-name"], "svc");
        assert_eq!(y(t, crate::xray_conf::FINALMASK)["tcp"][0]["type"], "sudoku");

        let s = &p.proxies[4];
        assert_eq!((y(s, "cipher"), y(s, "password"), y(s, "port")), ("2022-blake3-aes-128-gcm".into(), "a2V5".into(), 8388.into()));
        assert!(!s.contains_key(FRONT) && !r.contains_key(FRONT));
    }

    #[test]
    fn only_an_xray_config_is_taken_for_one() {
        for other in ["{}", "[]", "[1, 2]", r#"{"proxies": []}"#, r#"{"private_key": "x"}"#, "not json", "proxies:\n  - {}"] {
            assert!(parse_xray_json(other).is_none(), "{other}");
        }
        let one = r#"{"outbounds": [{"protocol": "trojan", "tag": "t1", "settings": {"servers": [{"address": "t.example.com", "port": 443, "password": "p"}]}}]}"#;
        let p = parse_xray_json(one).unwrap();
        assert_eq!(y(&p.proxies[0], "name"), "t1", "a single config, named by its tag");
    }
}
