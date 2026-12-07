//! OPEN-CORE STUB of the Zapret 2 proxy.
//!
//! The in-process Zapret 2 DPI engine (its desync strategies and the SOCKS5 proxy that applies them) is part of the
//! closed Kometfy app. Here it has no strategies and never starts, so the core falls back to Zapret and byedpi,
//! which are open (`zapret.rs`, `byedpi.rs`, `third_party/byedpi`). The site lists below are what the app routes
//! into the local DPI engine.

use crate::{
    error::{Error, Result},
    zapret::Strategy,
};

/// The loopback port the engine listens on in the app (shared with `byedpi` and `config::with_dpi`).
pub const PORT: u16 = 10880;
pub const VERSION: &str = "zapret2-rs (not in the open core)";

pub fn probe_proxy() -> String {
    format!("socks5h://127.0.0.1:{PORT}")
}

/// YouTube domains routed into the local DPI engine in Free and combined Smart modes.
pub const YOUTUBE_SITES: [&str; 8] = [
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "youtube-nocookie.com",
    "youtubei.googleapis.com",
    "youtubekids.com",
];

/// Discord and media domains routed into the local DPI engine in Free and combined Smart modes.
pub const DISCORD_SITES: [&str; 12] = [
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordcdn.com",
    "discord-attachments-uploads-prd.storage.googleapis.com",
    "dis.gd",
    "tenor.com",
    "giphy.com",
    "roblox.com",
    "rbxcdn.com",
];

/// Both lists together.
pub const SITES: [&str; 20] = [
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "youtube-nocookie.com",
    "youtubei.googleapis.com",
    "youtubekids.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordcdn.com",
    "discord-attachments-uploads-prd.storage.googleapis.com",
    "dis.gd",
    "tenor.com",
    "giphy.com",
    "roblox.com",
    "rbxcdn.com",
];

pub fn names() -> Vec<String> {
    Vec::new()
}

pub fn strategies() -> Vec<Strategy> {
    Vec::new()
}

/// The engine handle; `start` always refuses here.
pub struct Zapret2Proxy {
    pub port: u16,
    pub preset: String,
}

impl Zapret2Proxy {
    pub async fn stop(self) {}

    pub async fn start(_port: u16, _preset: &str, _game_filter: bool) -> Result<Self> {
        Err(Error::msg("Zapret 2 is not part of the open core"))
    }
}

/// Resolves nothing ahead: without the engine there is no connection to warm up.
pub async fn warm_dns(_hosts: &[String]) {}
