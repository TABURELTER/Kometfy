//! Thin client for mihomo's external-controller REST API.

use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::Value;

use crate::error::{Error, Result};

/// Never uses system/env proxies: the controller is local, and the system proxy may be us.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(4)
        .build()
        .expect("http client")
}

/// Same, without a total timeout, for long-lived streaming bodies.
pub fn stream_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .build()
        .expect("stream client")
}

#[derive(Clone)]
pub struct Controller {
    http: reqwest::Client,
    base: String,
    secret: String,
}

impl Controller {
    pub fn new(http: reqwest::Client, port: u16, secret: String) -> Self {
        Self {
            http,
            base: format!("http://127.0.0.1:{port}"),
            secret,
        }
    }

    fn builder(&self, method: &str, path: &str) -> Result<reqwest::RequestBuilder> {
        if !path.starts_with('/') {
            return Err(Error::msg("controller path must start with '/'"));
        }
        let m = reqwest::Method::from_bytes(method.to_uppercase().as_bytes())
            .map_err(|e| Error::msg(e.to_string()))?;
        Ok(self
            .http
            .request(m, format!("{}{}", self.base, path))
            .bearer_auth(&self.secret))
    }

    pub async fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let mut rb = self.builder(method, path)?;
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let resp = rb.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("message").and_then(Value::as_str).map(String::from))
                .unwrap_or(text);
            return Err(Error::msg(format!("{} {}", status.as_u16(), msg.trim())));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    pub async fn ready(&self) -> bool {
        self.request("GET", "/version", None).await.is_ok()
    }

    pub async fn wait_ready(&self, total: Duration) -> bool {
        self.wait_ready_while(total, || true).await
    }

    /// Wait until the controller answers `/version` or `alive()` becomes false (so a core that
    /// exits immediately on boot fails fast instead of waiting out the full timeout).
    pub async fn wait_ready_while(&self, total: Duration, alive: impl Fn() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < total && alive() {
            if self.ready().await {
                return true;
            }
            if !alive() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        false
    }

    /// Best-effort close all active tracked connections (used on proxy/mode/profile switches so
    /// long-lived TCP/UDP/QUIC sockets do not stay pinned to the previous route).
    pub async fn close_all_connections(&self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            self.request("DELETE", "/connections", None),
        )
        .await;
    }

    /// Best-effort flush mihomo's fake-IP cache (used on profile/network changes).
    pub async fn flush_fakeip(&self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.request("POST", "/cache/fakeip/flush", None),
        )
        .await;
    }

    /// Best-effort flush mihomo's DNS cache after Wi-Fi / upstream DNS server changes.
    pub async fn flush_dns(&self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.request("POST", "/cache/dns/flush", None),
        )
        .await;
    }

    /// Drop stale sockets and flush fake-IP + DNS caches after a network interface/AP change.
    pub async fn reset_network_state(&self) {
        self.close_all_connections().await;
        self.flush_fakeip().await;
        self.flush_dns().await;
    }

    /// Fast synchronous best-effort teardown of active connections and TUN on app shutdown
    /// (works outside any Tokio runtime, before killing the mihomo child process, preventing
    /// orphaned Wintun adapters and stale Windows routes).
    pub fn disable_tun_sync(port: u16, secret: &str) {
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpStream};

        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let send_once = |method: &str, path: &str, body: &str| {
            let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) else {
                return;
            };
            let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));
            let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut sink = [0u8; 256];
                let _ = stream.read(&mut sink);
            }
        };
        send_once("DELETE", "/connections", "");
        send_once("PATCH", "/configs", r#"{"tun":{"enable":false}}"#);
    }

    /// Follow a line-delimited streaming endpoint (`/traffic`, `/logs`).
    pub async fn stream(
        &self,
        client: &reqwest::Client,
        path: &str,
        mut on_line: impl FnMut(&str) + Send,
    ) -> Result<()> {
        let rb = client
            .get(format!("{}{}", self.base, path))
            .bearer_auth(&self.secret);
        let resp = rb.send().await?;
        if !resp.status().is_success() {
            return Err(Error::msg(format!("stream {path}: {}", resp.status())));
        }
        let mut stream = resp.bytes_stream();
        let mut buf: Vec<u8> = Vec::new();
        // `/traffic` emits every second; timing out a stalled half-open socket after sleep/resume
        // lets `spawn_streams` reconnect cleanly instead of freezing metrics forever.
        let idle = if path == "/traffic" {
            Some(Duration::from_secs(15))
        } else {
            None
        };
        loop {
            let next = match idle {
                Some(limit) => match tokio::time::timeout(limit, stream.next()).await {
                    Ok(item) => item,
                    Err(_) => return Err(Error::msg(format!("stream {path}: stalled"))),
                },
                None => stream.next().await,
            };
            let Some(chunk) = next else { break };
            buf.extend_from_slice(&chunk?);
            while let Some(i) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=i).collect();
                let s = String::from_utf8_lossy(&line);
                let s = s.trim();
                if !s.is_empty() {
                    on_line(s);
                }
            }
        }
        Ok(())
    }
}
