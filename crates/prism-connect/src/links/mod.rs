//! Share-link (`vless://`, `vmess://`, `ss://` ...) and WireGuard `.conf` parsers.
//! Output is a mihomo proxy mapping, ready to drop into a profile's `proxies:` list.

mod protocols;
mod wireguard;
mod xray_json;
#[cfg(test)]
mod tests;

pub use wireguard::{looks_like_wireguard, parse_wireguard};
pub use xray_json::{parse_xray_json, FRONT};

use std::collections::{HashMap, HashSet};

use base64::{
    alphabet,
    engine::{general_purpose::GeneralPurpose, general_purpose::GeneralPurposeConfig, DecodePaddingMode},
    Engine,
};
use percent_encoding::percent_decode_str;
use serde_yaml::{Mapping, Value};
use url::Url;

use crate::util::{put, strs};
use protocols::{
    parse_anytls, parse_hy2, parse_masque_uri, parse_socks_or_http, parse_ss, parse_trojan,
    parse_tuic, parse_vless, parse_vmess, parse_wg_uri, split_multiport,
};

pub(super) type Q = HashMap<String, String>;

fn engine() -> GeneralPurpose {
    GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
}

/// Base64 in either alphabet, padded or not, whitespace ignored.
pub fn b64_decode_any(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    engine().decode(cleaned.trim_end_matches('=')).ok()
}

pub(super) fn dec(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

pub(super) fn query(u: &Url) -> Q {
    u.query_pairs()
        .map(|(a, b)| (a.to_lowercase(), b.into_owned()))
        .collect()
}

pub(super) fn opt<'a>(q: &'a Q, key: &str) -> Option<&'a str> {
    q.get(key).map(String::as_str).filter(|s| !s.is_empty())
}

pub(super) fn truthy(q: &Q, keys: &[&str]) -> bool {
    keys.iter().any(|key| {
        matches!(
            q.get(*key).map(|s| s.to_lowercase()).as_deref(),
            Some("1") | Some("true") | Some("yes")
        )
    })
}

pub(super) fn host_port(u: &Url) -> Result<(String, u16), String> {
    let host = u
        .host_str()
        .ok_or("missing host")?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = u.port().ok_or("missing port")?;
    Ok((host, port))
}

pub(super) fn name_of(u: &Url, host: &str, port: u16) -> String {
    u.fragment()
        .map(|f| dec(f).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"))
}

pub(super) fn csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// TLS fields shared by vless / vmess / trojan / hysteria2 / tuic.
pub(super) fn apply_tls(m: &mut Mapping, q: &Q, sni_key: &str, default_sni: &str, set_flag: bool) {
    if set_flag {
        put(m, "tls", true);
    }
    let sni = opt(q, "sni")
        .or_else(|| opt(q, "peer"))
        .or_else(|| opt(q, "servername"))
        .unwrap_or(default_sni);
    if !sni.is_empty() {
        put(m, sni_key, sni);
    }
    if let Some(a) = opt(q, "alpn") {
        put(m, "alpn", strs(csv(a)));
    }
    if let Some(fp) = opt(q, "fp") {
        put(m, "client-fingerprint", fp);
    }
    // `pcs`: SHA-256 of the server certificate (the share-link form of Xray's pinnedPeerCertSha256)
    if let Some(pin) = opt(q, "pcs") {
        put(m, "fingerprint", pin);
    }
    if truthy(q, &["allowinsecure", "insecure", "allow_insecure"]) {
        put(m, "skip-cert-verify", true);
    }
}

/// A JSON object carried in a link (`fm`, `xdriveSettings` of Xray and 3x-ui), as a profile value.
fn json_param(raw: &str, what: &str) -> Result<Value, String> {
    let j: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("bad {what}: {e}"))?;
    if !j.is_object() {
        return Err(format!("bad {what}: not an object"));
    }
    serde_yaml::to_value(j).map_err(|e| format!("bad {what}: {e}"))
}

/// `fm`: the server's FinalMask (Xray's JSON); only Xray can dial such a server.
pub(super) fn apply_finalmask(m: &mut Mapping, q: &Q) -> Result<(), String> {
    if let Some(fm) = opt(q, "fm") {
        put(m, crate::xray_conf::FINALMASK, json_param(fm, "fm")?);
    }
    Ok(())
}

pub(super) fn apply_transport(m: &mut Mapping, net: &str, q: &Q) -> Result<(), String> {
    let net = net.to_lowercase();
    match net.as_str() {
        "" | "tcp" | "raw" => {
            if opt(q, "headertype") == Some("http") {
                put(m, "network", "http");
                let mut o = Mapping::new();
                put(&mut o, "method", "GET");
                put(&mut o, "path", strs(csv(opt(q, "path").unwrap_or("/"))));
                if let Some(h) = opt(q, "host") {
                    let mut hd = Mapping::new();
                    put(&mut hd, "Host", strs(csv(h)));
                    put(&mut o, "headers", hd);
                }
                put(m, "http-opts", o);
            } else {
                put(m, "network", "tcp");
            }
        }
        "ws" | "websocket" | "httpupgrade" => {
            put(m, "network", "ws");
            let mut o = Mapping::new();
            put(&mut o, "path", opt(q, "path").unwrap_or("/"));
            if let Some(h) = opt(q, "host") {
                let mut hd = Mapping::new();
                put(&mut hd, "Host", h);
                put(&mut o, "headers", hd);
            }
            if net == "httpupgrade" {
                put(&mut o, "v2ray-http-upgrade", true);
            }
            put(m, "ws-opts", o);
        }
        "grpc" => {
            put(m, "network", "grpc");
            let mut o = Mapping::new();
            put(&mut o, "grpc-service-name", opt(q, "servicename").unwrap_or(""));
            put(m, "grpc-opts", o);
        }
        "h2" | "http" => {
            put(m, "network", "h2");
            let mut o = Mapping::new();
            if let Some(h) = opt(q, "host") {
                put(&mut o, "host", strs(csv(h)));
            }
            put(&mut o, "path", opt(q, "path").unwrap_or("/"));
            put(m, "h2-opts", o);
        }
        "xhttp" | "splithttp" => {
            put(m, "network", "xhttp");
            let mut o = Mapping::new();
            put(&mut o, "path", opt(q, "path").unwrap_or("/"));
            if let Some(h) = opt(q, "host") {
                put(&mut o, "host", h);
            }
            if let Some(mode) = opt(q, "mode") {
                put(&mut o, "mode", mode);
            }
            put(m, "xhttp-opts", o);
        }
        // no panel writes XDRIVE into links yet: this takes Xray's own `xdriveSettings` JSON
        "xdrive" => {
            put(m, "network", "xdrive");
            let raw = opt(q, "xdrivesettings").ok_or("xdrive link without xdriveSettings")?;
            put(m, "xdrive-opts", json_param(raw, "xdriveSettings")?);
        }
        other => return Err(format!("unsupported transport '{other}'")),
    }
    Ok(())
}

fn strip_scheme<'a>(line: &'a str, scheme: &str) -> Option<&'a str> {
    let n = scheme.len();
    if line.len() >= n && line.is_char_boundary(n) && line[..n].eq_ignore_ascii_case(scheme) {
        Some(&line[n..])
    } else {
        None
    }
}

/// Parse one share link.
pub fn parse_link(line: &str) -> Result<Mapping, String> {
    let line = line.trim();
    if let Some(rest) = strip_scheme(line, "vmess://") {
        return parse_vmess(rest);
    }
    if let Some(rest) = strip_scheme(line, "ss://") {
        return parse_ss(rest);
    }
    let (norm, mport) = split_multiport(line);
    let u = Url::parse(&norm).map_err(|e| format!("bad url: {e}"))?;
    match u.scheme() {
        "vless" => parse_vless(&u),
        "trojan" => parse_trojan(&u),
        "hysteria2" | "hy2" => parse_hy2(&u, mport),
        "tuic" => parse_tuic(&u),
        "anytls" => parse_anytls(&u),
        "wireguard" | "wg" | "awg" => parse_wg_uri(&u),
        "masque" => parse_masque_uri(&u),
        "socks5" | "socks" | "socks5h" => parse_socks_or_http(&u, "socks5"),
        "http" | "https" => {
            let looks_like_proxy = !u.username().is_empty()
                || (u.port().is_some() && matches!(u.path(), "" | "/") && u.query().is_none());
            if looks_like_proxy {
                parse_socks_or_http(&u, "http")
            } else {
                Err("looks like a web page, not a proxy".into())
            }
        }
        s => Err(format!("unsupported scheme '{s}'")),
    }
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub proxies: Vec<Mapping>,
    pub errors: Vec<String>,
}

/// Parse a block of text: one link per line (or several per line, space separated).
pub fn parse_links(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = if line.matches("://").count() > 1 {
            line.split_whitespace().filter(|t| t.contains("://")).collect()
        } else {
            vec![line]
        };
        for t in tokens {
            match parse_link(t) {
                Ok(m) => out.proxies.push(m),
                Err(e) => {
                    let preview: String = t.chars().take(40).collect();
                    out.errors.push(format!("{preview}: {e}"));
                }
            }
        }
    }
    dedupe_names(&mut out.proxies);
    out
}

pub fn dedupe_names(list: &mut [Mapping]) {
    let mut seen: HashSet<String> = HashSet::new();
    for m in list.iter_mut() {
        let base = m
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("node")
            .to_string();
        let mut name = base.clone();
        let mut i = 2;
        while !seen.insert(name.clone()) {
            name = format!("{base} {i}");
            i += 1;
        }
        put(m, "name", name);
    }
}
