//! Individual protocol share-link parsers (VLESS, VMess, Trojan, SS, Hysteria2, TUIC, AnyTLS, SOCKS/HTTP).
use std::collections::{HashMap, HashSet};

use serde_json::Value as J;
use serde_yaml::{Mapping, Value};
use url::Url;

use crate::util::{put, strs};
use super::{apply_finalmask, apply_tls, apply_transport, b64_decode_any, csv, dec, host_port, name_of, opt, query, truthy, Q};

pub(super) fn parse_vless(u: &Url) -> Result<Mapping, String> {
    let q = query(u);
    let (host, port) = host_port(u)?;
    let uuid = dec(u.username());
    if uuid.is_empty() {
        return Err("missing uuid".into());
    }
    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", "vless");
    put(&mut m, "server", host.clone());
    put(&mut m, "port", port);
    put(&mut m, "uuid", uuid);
    put(&mut m, "udp", true);
    if let Some(enc) = opt(&q, "encryption") {
        if enc != "none" {
            put(&mut m, "encryption", enc);
        }
    }
    match opt(&q, "flow") {
        Some(flow) => put(&mut m, "flow", flow),
        None => put(&mut m, "packet-encoding", "xudp"),
    }
    let sec = opt(&q, "security").unwrap_or("none").to_lowercase();
    if sec == "tls" || sec == "reality" || sec == "xtls" {
        // XDRIVE speaks TLS to the storage's API and to the links it hands out, each under its own name: Xray puts
        // the host of every request there unless told a name, and the server's address is never the right one
        let xdrive = opt(&q, "type").is_some_and(|t| t.eq_ignore_ascii_case("xdrive"));
        apply_tls(&mut m, &q, "servername", if xdrive { "" } else { &host }, true);
    }
    if sec == "reality" {
        let mut r = Mapping::new();
        put(&mut r, "public-key", opt(&q, "pbk").unwrap_or(""));
        put(&mut r, "short-id", opt(&q, "sid").unwrap_or(""));
        put(&mut m, "reality-opts", r);
        if !m.contains_key("client-fingerprint") {
            put(&mut m, "client-fingerprint", "chrome");
        }
    }
    apply_transport(&mut m, opt(&q, "type").unwrap_or("tcp"), &q)?;
    apply_finalmask(&mut m, &q)?;
    Ok(m)
}

pub(super) fn parse_vmess(body: &str) -> Result<Mapping, String> {
    let body = body.split('#').next().unwrap_or(body).trim();
    let bytes = b64_decode_any(body).ok_or("bad base64")?;
    let j: J = serde_json::from_slice(&bytes).map_err(|e| format!("bad json: {e}"))?;
    let s = |key: &str| -> Option<String> {
        match j.get(key) {
            Some(J::String(v)) if !v.is_empty() => Some(v.clone()),
            Some(J::Number(n)) => Some(n.to_string()),
            Some(J::Bool(b)) => Some(b.to_string()),
            _ => None,
        }
    };
    let host = s("add").ok_or("missing address")?;
    let port: u16 = s("port")
        .ok_or("missing port")?
        .parse()
        .map_err(|_| "bad port".to_string())?;
    let id = s("id").ok_or("missing id")?;
    let net = s("net").unwrap_or_else(|| "tcp".into());

    let mut q: Q = HashMap::new();
    for (src, dst) in [("host", "host"), ("sni", "sni"), ("alpn", "alpn"), ("fp", "fp")] {
        if let Some(v) = s(src) {
            q.insert(dst.into(), v);
        }
    }
    if let Some(p) = s("path") {
        q.insert(if net == "grpc" { "servicename" } else { "path" }.into(), p);
    }
    if s("type").as_deref() == Some("http") {
        q.insert("headertype".into(), "http".into());
    }
    if matches!(s("allowInsecure").as_deref(), Some("1") | Some("true")) {
        q.insert("allowinsecure".into(), "1".into());
    }
    match j.get("fm") {
        Some(J::String(fm)) => {
            q.insert("fm".into(), fm.clone());
        }
        Some(fm @ J::Object(_)) => {
            q.insert("fm".into(), fm.to_string());
        }
        _ => {}
    }

    let mut m = Mapping::new();
    put(&mut m, "name", s("ps").unwrap_or_else(|| format!("{host}:{port}")));
    put(&mut m, "type", "vmess");
    put(&mut m, "server", host.clone());
    put(&mut m, "port", port);
    put(&mut m, "uuid", id);
    put(&mut m, "alterId", s("aid").and_then(|a| a.parse::<u32>().ok()).unwrap_or(0));
    put(&mut m, "cipher", s("scy").unwrap_or_else(|| "auto".into()));
    put(&mut m, "udp", true);
    if matches!(s("tls").as_deref(), Some("tls") | Some("1") | Some("true")) {
        let default_sni = s("host").unwrap_or_else(|| host.clone());
        apply_tls(&mut m, &q, "servername", &default_sni, true);
    }
    apply_transport(&mut m, &net, &q)?;
    apply_finalmask(&mut m, &q)?;
    Ok(m)
}

pub(super) fn parse_trojan(u: &Url) -> Result<Mapping, String> {
    let q = query(u);
    let (host, port) = host_port(u)?;
    let password = match u.password() {
        Some(p) => format!("{}:{}", dec(u.username()), dec(p)),
        None => dec(u.username()),
    };
    if password.is_empty() {
        return Err("missing password".into());
    }
    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", "trojan");
    put(&mut m, "server", host.clone());
    put(&mut m, "port", port);
    put(&mut m, "password", password);
    put(&mut m, "udp", true);
    apply_tls(&mut m, &q, "sni", &host, false);
    apply_transport(&mut m, opt(&q, "type").unwrap_or("tcp"), &q)?;
    apply_finalmask(&mut m, &q)?;
    Ok(m)
}

pub(super) fn split_host_port(s: &str) -> Result<(String, u16), String> {
    let (h, p) = s.rsplit_once(':').ok_or("missing port")?;
    let port = p.trim().parse::<u16>().map_err(|_| "bad port".to_string())?;
    Ok((h.trim().trim_matches(|c| c == '[' || c == ']').to_string(), port))
}

pub(super) fn parse_ss(rest: &str) -> Result<Mapping, String> {
    let (main, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(dec(b).trim().to_string())),
        None => (rest, None),
    };
    let (main, query_str) = match main.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (main, None),
    };
    let main = main.trim_end_matches('/');

    let (userinfo, hostport) = match main.rsplit_once('@') {
        Some((u, h)) => {
            let d = dec(u);
            let info = if d.contains(':') {
                d
            } else {
                String::from_utf8(b64_decode_any(&d).ok_or("bad base64 userinfo")?)
                    .map_err(|_| "userinfo is not utf-8".to_string())?
            };
            (info, h.to_string())
        }
        None => {
            let all = String::from_utf8(b64_decode_any(main).ok_or("bad base64")?)
                .map_err(|_| "payload is not utf-8".to_string())?;
            let (u, h) = all.rsplit_once('@').ok_or("missing '@'")?;
            (u.to_string(), h.to_string())
        }
    };
    let (method, password) = userinfo.split_once(':').ok_or("missing method:password")?;
    let (host, port) = split_host_port(&hostport)?;

    let mut m = Mapping::new();
    put(&mut m, "name", frag.filter(|s| !s.is_empty()).unwrap_or_else(|| format!("{host}:{port}")));
    put(&mut m, "type", "ss");
    put(&mut m, "server", host);
    put(&mut m, "port", port);
    put(&mut m, "cipher", method);
    put(&mut m, "password", password);
    put(&mut m, "udp", true);

    if let Some(qs) = query_str {
        let pairs: Q = url::form_urlencoded::parse(qs.as_bytes())
            .map(|(a, b)| (a.to_lowercase(), b.into_owned()))
            .collect();
        if let Some(plugin) = pairs.get("plugin") {
            apply_ss_plugin(&mut m, plugin)?;
        }
        apply_finalmask(&mut m, &pairs)?;
    }
    Ok(m)
}

fn apply_ss_plugin(m: &mut Mapping, spec: &str) -> Result<(), String> {
    let mut parts = spec.split(';');
    let name = parts.next().unwrap_or("").trim();
    let mut kv: HashMap<String, String> = HashMap::new();
    let mut flags: HashSet<String> = HashSet::new();
    for p in parts {
        match p.split_once('=') {
            Some((a, b)) => {
                kv.insert(a.trim().to_lowercase(), b.trim().to_string());
            }
            None if !p.trim().is_empty() => {
                flags.insert(p.trim().to_lowercase());
            }
            None => {}
        }
    }
    let mut o = Mapping::new();
    match name {
        "obfs-local" | "simple-obfs" | "obfs" => {
            put(m, "plugin", "obfs");
            put(&mut o, "mode", kv.get("obfs").map(String::as_str).unwrap_or("http"));
            if let Some(h) = kv.get("obfs-host") {
                put(&mut o, "host", h.as_str());
            }
        }
        "v2ray-plugin" => {
            put(m, "plugin", "v2ray-plugin");
            put(&mut o, "mode", kv.get("mode").map(String::as_str).unwrap_or("websocket"));
            if flags.contains("tls") {
                put(&mut o, "tls", true);
            }
            if let Some(h) = kv.get("host") {
                put(&mut o, "host", h.as_str());
            }
            if let Some(p) = kv.get("path") {
                put(&mut o, "path", p.as_str());
            }
            if flags.contains("mux") {
                put(&mut o, "mux", true);
            }
        }
        "" => return Ok(()),
        other => return Err(format!("unsupported ss plugin '{other}'")),
    }
    put(m, "plugin-opts", o);
    Ok(())
}

/// `hysteria2://auth@host:443,5000-6000/?x` -> (url without the port list, Some("5000-6000"))
pub(super) fn split_multiport(raw: &str) -> (String, Option<String>) {
    let Some(sch) = raw.find("://") else {
        return (raw.to_string(), None);
    };
    let rest = &raw[sch + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    let host_start = auth.rfind('@').map(|i| i + 1).unwrap_or(0);
    if let Some(ci) = auth[host_start..].find(',') {
        let ci = host_start + ci;
        let ports = auth[ci + 1..].to_string();
        let rebuilt = format!("{}{}{}", &raw[..sch + 3], &auth[..ci], &rest[end..]);
        return (rebuilt, Some(ports));
    }
    (raw.to_string(), None)
}

pub(super) fn parse_hy2(u: &Url, mport: Option<String>) -> Result<Mapping, String> {
    let q = query(u);
    let host = u
        .host_str()
        .ok_or("missing host")?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = u.port().unwrap_or(443);
    let auth = match u.password() {
        Some(p) => format!("{}:{}", dec(u.username()), dec(p)),
        None => dec(u.username()),
    };
    if auth.is_empty() {
        return Err("missing password".into());
    }
    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", "hysteria2");
    put(&mut m, "server", host.clone());
    put(&mut m, "port", port);
    put(&mut m, "password", auth);
    if let Some(p) = mport {
        put(&mut m, "ports", p);
    }
    apply_tls(&mut m, &q, "sni", &host, false);
    if let Some(o) = opt(&q, "obfs") {
        put(&mut m, "obfs", o);
        if let Some(p) = opt(&q, "obfs-password") {
            put(&mut m, "obfs-password", p);
        }
    }
    for key in ["up", "down"] {
        if let Some(v) = opt(&q, key) {
            put(&mut m, key, v);
        }
    }
    Ok(m)
}

pub(super) fn parse_tuic(u: &Url) -> Result<Mapping, String> {
    let q = query(u);
    let (host, port) = host_port(u)?;
    let uuid = dec(u.username());
    let password = u.password().map(dec).unwrap_or_default();
    if uuid.is_empty() {
        return Err("missing uuid".into());
    }
    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", "tuic");
    put(&mut m, "server", host.clone());
    put(&mut m, "port", port);
    put(&mut m, "uuid", uuid);
    put(&mut m, "password", password);
    put(
        &mut m,
        "congestion-controller",
        opt(&q, "congestion_control").unwrap_or("bbr"),
    );
    put(
        &mut m,
        "udp-relay-mode",
        opt(&q, "udp_relay_mode").unwrap_or("native"),
    );
    if truthy(&q, &["disable_sni"]) {
        put(&mut m, "disable-sni", true);
    }
    if truthy(&q, &["reduce_rtt"]) {
        put(&mut m, "reduce-rtt", true);
    }
    apply_tls(&mut m, &q, "sni", &host, false);
    Ok(m)
}

pub(super) fn parse_anytls(u: &Url) -> Result<Mapping, String> {
    let q = query(u);
    let (host, port) = host_port(u)?;
    let password = dec(u.username());
    if password.is_empty() {
        return Err("missing password".into());
    }
    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", "anytls");
    put(&mut m, "server", host.clone());
    put(&mut m, "port", port);
    put(&mut m, "password", password);
    put(&mut m, "udp", true);
    apply_tls(&mut m, &q, "sni", &host, false);
    Ok(m)
}

pub(super) fn parse_socks_or_http(u: &Url, kind: &str) -> Result<Mapping, String> {
    let (host, port) = host_port(u)?;
    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", kind);
    put(&mut m, "server", host);
    put(&mut m, "port", port);
    if !u.username().is_empty() {
        put(&mut m, "username", dec(u.username()));
        put(&mut m, "password", u.password().map(dec).unwrap_or_default());
    }
    if kind == "socks5" {
        put(&mut m, "udp", true);
    }
    if u.scheme() == "https" {
        put(&mut m, "tls", true);
    }
    Ok(m)
}

/// `wireguard://` / `wg://` / `awg://` share link -> mihomo `wireguard` proxy (with AWG 1.5/2.0 params).
pub(super) fn parse_wg_uri(u: &Url) -> Result<Mapping, String> {
    let q = query(u);
    let (host, port) = host_port(u)?;
    let priv_key = dec(u.username());
    if priv_key.is_empty() {
        return Err("missing private key in wireguard link".into());
    }
    let pub_key = opt(&q, "publickey")
        .or_else(|| opt(&q, "public-key"))
        .or_else(|| opt(&q, "peer"))
        .ok_or("missing publickey in wireguard link")?;

    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", "wireguard");
    put(&mut m, "server", host);
    put(&mut m, "port", port);
    put(&mut m, "private-key", priv_key);
    put(&mut m, "public-key", pub_key);
    if let Some(psk) = opt(&q, "presharedkey").or_else(|| opt(&q, "psk")) {
        put(&mut m, "pre-shared-key", psk);
    }
    for addr in csv(opt(&q, "address").unwrap_or("172.16.0.2/32")) {
        let ip = addr.split('/').next().unwrap_or("").to_string();
        if ip.contains(':') {
            if !m.contains_key("ipv6") {
                put(&mut m, "ipv6", ip);
            }
        } else if !ip.is_empty() && !m.contains_key("ip") {
            put(&mut m, "ip", ip);
        }
    }
    put(&mut m, "udp", true);
    if let Some(mtu) = opt(&q, "mtu").and_then(|v| v.parse::<u32>().ok()) {
        put(&mut m, "mtu", mtu);
    }
    if let Some(r) = opt(&q, "reserved") {
        let nums: Vec<Value> = csv(r)
            .iter()
            .filter_map(|n| n.parse::<u8>().ok())
            .map(|n| Value::from(n as u64))
            .collect();
        if nums.len() == 3 {
            put(&mut m, "reserved", Value::Sequence(nums));
        } else if let Some(raw) = super::b64_decode_any(r) {
            if raw.len() == 3 {
                put(&mut m, "reserved", Value::Sequence(raw.into_iter().map(|n| Value::from(n as u64)).collect()));
            }
        }
    }
    let mut awg = Mapping::new();
    for k_name in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "j1", "j2", "j3", "itime"] {
        if let Some(v) = opt(&q, k_name).and_then(|v| v.parse::<u64>().ok()) {
            put(&mut awg, k_name, v);
        }
    }
    for k_name in ["h1", "h2", "h3", "h4"] {
        if let Some(v) = opt(&q, k_name) {
            if let Ok(n) = v.parse::<u64>() {
                put(&mut awg, k_name, n);
            } else {
                put(&mut awg, k_name, v);
            }
        }
    }
    for k_name in ["i1", "i2", "i3", "i4", "i5"] {
        if let Some(v) = opt(&q, k_name) {
            put(&mut awg, k_name, v);
        }
    }
    if !awg.is_empty() {
        put(&mut m, "amnezia-wg-option", awg);
    }
    Ok(m)
}

/// `masque://<private_key>@<host>:<port>?publickey=...&ip=172.16.0.2/32&ipv6=...#name`
/// Auto-normalizes PKCS#8 private keys into SEC 1 DER base64 expected by `mihomo`.
pub(super) fn parse_masque_uri(u: &Url) -> Result<Mapping, String> {
    let q = query(u);
    let host = u
        .host_str()
        .ok_or("missing host")?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = u.port().unwrap_or(443);
    let raw_priv = dec(u.username());
    let priv_src = if !raw_priv.is_empty() {
        raw_priv
    } else {
        opt(&q, "privatekey")
            .or_else(|| opt(&q, "private-key"))
            .ok_or("missing private key in masque link")?
            .to_string()
    };
    let priv_sec1 = crate::warp::crypto::normalize_masque_private_key(&priv_src)
        .map_err(|e| e.to_string())?;
    let pub_key = opt(&q, "publickey")
        .or_else(|| opt(&q, "public-key"))
        .ok_or("missing publickey in masque link")?;

    let mut m = Mapping::new();
    put(&mut m, "name", name_of(u, &host, port));
    put(&mut m, "type", "masque");
    put(&mut m, "server", host);
    put(&mut m, "port", port);
    put(&mut m, "private-key", priv_sec1);
    put(&mut m, "public-key", pub_key);
    put(&mut m, "ip", opt(&q, "ip").unwrap_or("172.16.0.2/32"));
    if let Some(v6) = opt(&q, "ipv6") {
        put(&mut m, "ipv6", v6);
    }
    put(&mut m, "mtu", opt(&q, "mtu").and_then(|v| v.parse::<u32>().ok()).unwrap_or(1280));
    put(&mut m, "udp", true);
    if let Some(net) = opt(&q, "network") {
        put(&mut m, "network", net);
    }
    if let Some(sni) = opt(&q, "sni") {
        put(&mut m, "sni", sni);
    }
    put(&mut m, "remote-dns-resolve", true);
    put(&mut m, "dns", strs(["1.1.1.1", "1.0.0.1"]));
    Ok(m)
}
