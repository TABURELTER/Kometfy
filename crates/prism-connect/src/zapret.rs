//! Zapret2: modern DPI bypass engine powered by `bol-van/zapret2` (`winws2.exe` + Lua 5.4).
//!
//! Migrated from zapret v1 (`Flowseal/zapret-discord-youtube` `.bat` wrappers + `winws.exe`) to
//! official `bol-van/zapret2` releases (`winws2.exe`, `WinDivert`, `lua/*.lua`, `files/fake/*.bin`)
//! with curated Lua desync presets inspired by `bol-van/zapret2` docs and `mqclass/zapret2-gui`
//! (including `circular` automatic runtime strategy failover, `multisplit` + `seqovl`, `multidisorder`,
//! `fakedsplit`, `fakeddisorder`, `hostfakesplit`, `syndata`, `ip_autottl`, and `tls_client_hello_clone`).
//!
//! Nothing is bundled: the official `bol-van/zapret2` zip is downloaded on request and verified
//! against SHA-256 (either GitHub's asset digest or the release's `sha256sum.txt`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::util::write_atomic;

pub const API: &str = "https://api.github.com/repos/bol-van/zapret2/releases/latest";
pub const WEB_LATEST: &str = "https://github.com/bol-van/zapret2/releases/latest";
/// Official `zapret2-vX.Y.Z.zip` is ~10 MB; cap generously at 64 MB.
const MAX_ZIP: u64 = 64 * 1024 * 1024;
/// Ports added when the game filter is enabled.
const GAME_PORTS: &str = "1024-65535";

/// Base TCP/UDP ports intercepted by WinDivert for HTTPS, HTTP, Discord media & voice, and QUIC.
const BASE_TCP_PORTS: &str = "80,443,2053,2083,2087,2096,8443";
const BASE_UDP_PORTS: &str = "443,19294-19344,50000-65535";

/// A YouTube thumbnail of about 20 KB: past the 16 KB where some providers freeze a connection.
const THUMB: &str = "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg";
/// Each check is tried this many times in a row so auto-learning / circular strategies can adapt.
const TRIES: u32 = 3;
/// A YouTube page that has been up since 2005. It names the video server this viewer is sent to.
const WATCH: &str = "https://www.youtube.com/watch?v=jNQXAC9IVRw";
/// Used when the page names no video server.
const VIDEO_FALLBACK: &str = "redirector.googlevideo.com";

/// Required Windows runtime files extracted from `bol-van/zapret2`.
const NEEDED_BIN: [&str; 4] = ["winws2.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll"];
const NEEDED_LUA: [&str; 3] = ["zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"];
const NEEDED_FAKE: [&str; 5] = [
    "tls_clienthello_www_google_com.bin",
    "tls_clienthello_vk_com.bin",
    "tls_clienthello_sberbank_ru.bin",
    "quic_initial_www_google_com.bin",
    "discord-ip-discovery-with-port.bin",
];

/// Built-in YouTube & Google video domains (`lists/list-google.txt`).
const LIST_GOOGLE: &str = "\
youtube.com
youtu.be
googlevideo.com
ytimg.com
ytimg.l.google.com
yt3.ggpht.com
yt4.ggpht.com
yt3.googleusercontent.com
jnn-pa.googleapis.com
wide-youtube.l.google.com
youtube-nocookie.com
youtube-ui.l.google.com
youtubeembeddedplayer.googleapis.com
youtubekids.com
youtube.googleapis.com
youtubei.googleapis.com
yt-video-upload.l.google.com
play.google.com
";

/// Built-in general blocked / Discord / Cloudflare ECH list (`lists/list-general.txt`).
const LIST_GENERAL: &str = "\
cloudflare-ech.com
encryptedsni.com
cloudflareaccess.com
cloudflareclient.com
cloudflareinsights.com
cloudflareok.com
cloudflareportal.com
cloudflarepreview.com
cloudflareresolve.com
cloudflaressl.com
cloudflarestatus.com
cloudflarestorage.com
cloudflarestream.com
cloudfront.net
dis.gd
discord-attachments-uploads-prd.storage.googleapis.com
discord.app
discord.co
discord.com
discord.design
discord.dev
discord.gift
discord.gifts
discord.gg
discord.media
discord.new
discord.store
discord.status
discord-activities.com
discordactivities.com
discordapp.com
discordapp.net
media.discordapp.net
images-ext-1.discordapp.net
images-ext-2.discordapp.net
stable.dl2.discordapp.net
discordcdn.com
discordmerch.com
discordpartygames.com
discordsays.com
discordsez.com
discordstatus.com
frankerfacez.com
betterttv.net
7tv.app
7tv.io
tenor.com
giphy.com
roblox.com
rbxcdn.com
";

/// Built-in exclusions (`lists/list-exclude.txt`): Russian services, banks, Steam, local launchers.
const LIST_EXCLUDE: &str = "\
gosuslugi.ru
gov.ru
sberbank.ru
tbank.ru
tinkoff.ru
alfabank.ru
vtb.ru
yandex.ru
yandex.com
yandex.net
ya.ru
vk.com
mail.ru
ok.ru
ozon.ru
wildberries.ru
avito.ru
dns-shop.ru
citilink.ru
habr.com
boosty.to
steampowered.com
steamcommunity.com
steamusercontent.com
epicgames.com
riotgames.com
leagueoflegends.com
playvalorant.com
microsoft.com
microsoftonline.com
live.com
xboxlive.com
twitch.tv
nvidia.com
lesta.ru
tanki.su
";

/// Built-in private/local IPv4 & IPv6 exclusions (`lists/ipset-exclude.txt`), including
/// `198.18.0.0/15` (RFC 2544 / mihomo TUN fake-ip range) so WinDivert never double-processes
/// traffic entering `PrismTun` in combined SmartHybridVPN + Zapret2 mode.
const IPSET_EXCLUDE: &str = "\
0.0.0.0/8
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.168.0.0/16
198.18.0.0/15
224.0.0.0/4
::1/128
fc00::/7
fe80::/10
";

/// Cloudflare WARP UDP anycast pools excluded from `game_udp` / `discord_voice` WinDivert profiles
/// (`lists/ipset-exclude-warp-udp.txt`) so Zapret 2 never injects fake `discord_udp` packets into
/// WarpScout endpoint scans or active WARP WireGuard/AWG/MASQUE handshakes.
const IPSET_EXCLUDE_WARP_UDP: &str = "\
# Cloudflare WARP WireGuard/AWG/MASQUE UDP pools (excluded from game_udp/discord_voice only)
162.159.192.0/21
188.114.96.0/22
";

const DISCORD_MEDIA_DOMAINS: &str = "discord.media,discord.gg,discord.com,discordapp.com,discordapp.net";

#[derive(Debug, Clone)]
pub struct Release {
    pub tag: String,
    pub url: String,
    pub size: u64,
    /// Lowercase hex SHA-256 for the zip asset (when published by GitHub API).
    pub sha256: Option<String>,
    /// URL of `sha256sum.txt` published alongside the release (verifies extracted binaries even
    /// when GitHub API rate-limited and we fell back to web redirect).
    pub sha256sum_url: Option<String>,
}

/// Pick the main `zapret2-vX.Y.Z.zip` asset (excluding openwrt/embedded archives) from GitHub API JSON.
pub fn pick(release: &Value) -> Result<Release> {
    let tag = release
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::msg("the zapret2 release has no version"))?;
    let assets = release
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::msg("the zapret2 release has no assets"))?;
    let asset = assets
        .iter()
        .find(|x| {
            x.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.starts_with("zapret2-") && n.ends_with(".zip") && !n.contains("openwrt"))
        })
        .ok_or_else(|| Error::msg("the zapret2 release has no zip archive"))?;
    let sha256 = asset
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|d| d.strip_prefix("sha256:"))
        .map(str::to_lowercase);
    let sha256sum_url = assets
        .iter()
        .find(|x| x.get("name").and_then(Value::as_str) == Some("sha256sum.txt"))
        .and_then(|x| x.get("browser_download_url").and_then(Value::as_str))
        .map(String::from);
    if sha256.is_none() && sha256sum_url.is_none() {
        return Err(Error::msg(
            "the zapret2 release has no published SHA-256 checksum; nothing was installed",
        ));
    }
    Ok(Release {
        tag: tag.to_string(),
        url: asset
            .get("browser_download_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        size: asset.get("size").and_then(Value::as_u64).unwrap_or(0),
        sha256,
        sha256sum_url,
    })
}

fn tag_from_redirect_url(url: &str) -> Option<String> {
    let (_, tail) = url.split_once("/releases/tag/")?;
    let tag = tail.split(['?', '#', '/']).next()?.trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

async fn latest_via_redirect(proxy: Option<&str>) -> Result<Release> {
    let mut b = reqwest::Client::builder()
        .user_agent(concat!("Kometfy/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none());
    b = match proxy {
        Some(p) => b.proxy(reqwest::Proxy::all(p)?),
        None => b.no_proxy(),
    };
    let resp = b.build()?.head(WEB_LATEST).send().await?;
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Error::msg("GitHub latest redirect had no Location header"))?;
    let tag = tag_from_redirect_url(location)
        .ok_or_else(|| Error::msg(format!("unexpected GitHub release redirect: {location}")))?;
    Ok(Release {
        url: format!("https://github.com/bol-van/zapret2/releases/download/{tag}/zapret2-{tag}.zip"),
        sha256sum_url: Some(format!(
            "https://github.com/bol-van/zapret2/releases/download/{tag}/sha256sum.txt"
        )),
        tag,
        size: 0,
        sha256: None,
    })
}

pub async fn latest(proxy: Option<&str>) -> Result<Release> {
    let api_err = match crate::coredl::client(proxy)?
        .get(API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => return pick(&resp.json().await?),
        Ok(resp) => Error::msg(format!("GitHub answered {}", resp.status())),
        Err(e) => Error::from(e),
    };
    latest_via_redirect(proxy).await.or(Err(api_err))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse `bol-van/zapret2`'s `sha256sum.txt` (`<hex>  <path>` lines) into filename -> hex map
/// for `binaries/windows-x86_64/*`.
pub fn parse_win64_sha256sums(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(path)) = (parts.next(), parts.next()) else {
            continue;
        };
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Some((_, name)) = path.split_once("binaries/windows-x86_64/") {
            if !name.contains('/') && !name.is_empty() {
                map.insert(name.to_string(), hash.to_lowercase());
            }
        }
    }
    map
}

pub struct DownloadedRelease {
    pub zip: Vec<u8>,
    /// Optional per-binary SHA-256 map from `sha256sum.txt` (enforced when zip digest wasn't available).
    pub bin_sha256: HashMap<String, String>,
}

pub async fn download(rel: &Release, proxy: Option<&str>) -> Result<DownloadedRelease> {
    if rel.size > MAX_ZIP {
        return Err(Error::msg(
            "the zapret2 release is larger than expected, refusing to download it",
        ));
    }
    let client = crate::coredl::client(proxy)?;
    let bytes = client
        .get(&rel.url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    if bytes.len() as u64 > MAX_ZIP {
        return Err(Error::msg(
            "the zapret2 release is larger than expected, refusing to download it",
        ));
    }
    let mut verified_zip = false;
    if let Some(want) = &rel.sha256 {
        let got = sha256_hex(&bytes);
        if &got != want {
            return Err(Error::msg(
                "the downloaded zapret2 does not match its published checksum, nothing was installed",
            ));
        }
        verified_zip = true;
    }
    let mut bin_sha256 = HashMap::new();
    if let Some(sum_url) = &rel.sha256sum_url {
        if let Ok(resp) = client.get(sum_url).send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    bin_sha256 = parse_win64_sha256sums(&text);
                }
            }
        }
    }
    if !verified_zip && NEEDED_BIN.iter().any(|n| !bin_sha256.contains_key(*n)) {
        return Err(Error::msg(
            "could not verify zapret2 SHA-256 checksums; refusing to install",
        ));
    }
    Ok(DownloadedRelease {
        zip: bytes.to_vec(),
        bin_sha256,
    })
}

/// Unpack official `bol-van/zapret2` archive into `dir`:
/// - `binaries/windows-x86_64/{winws2.exe,WinDivert.dll,WinDivert64.sys,cygwin1.dll}` -> `bin/`
/// - `lua/*.lua` -> `lua/`
/// - `files/fake/*.bin` -> `fake/`
/// - Built-in `lists/*.txt` (preserving user lists if already present)
/// - `version.txt` (`zapret2 <tag>`)
pub fn unpack(
    zip_bytes: &[u8],
    bin_sha256: &HashMap<String, String>,
    dir: &Path,
    tag: &str,
) -> Result<()> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|e| Error::msg(format!("bad zapret2 archive: {e}")))?;
    let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).map_err(|e| Error::msg(e.to_string()))?;
        if file.is_dir() {
            continue;
        }
        let Some(path) = file.enclosed_name() else {
            continue;
        };
        // Official release wraps everything in `zapret2-vX.Y.Z/`; handle both wrapped and unwrapped.
        let s = path.to_string_lossy().replace('\\', "/");
        let rel_str = s.split_once('/').map(|(_, rest)| rest).unwrap_or(&s);
        let mapped: Option<PathBuf> = if let Some(name) = rel_str.strip_prefix("binaries/windows-x86_64/") {
            if NEEDED_BIN.contains(&name) {
                Some(PathBuf::from("bin").join(name))
            } else {
                None
            }
        } else if let Some(name) = rel_str.strip_prefix("lua/") {
            if !name.contains('/') && name.ends_with(".lua") {
                Some(PathBuf::from("lua").join(name))
            } else {
                None
            }
        } else if let Some(name) = rel_str.strip_prefix("files/fake/") {
            if !name.contains('/') && name.ends_with(".bin") {
                Some(PathBuf::from("fake").join(name))
            } else {
                None
            }
        } else {
            None
        };
        let Some(dst_rel) = mapped else { continue };
        let mut buf = Vec::with_capacity(file.size() as usize);
        std::io::Read::read_to_end(&mut file, &mut buf)?;
        files.push((dst_rel, buf));
    }

    for name in NEEDED_BIN {
        let expected_rel = Path::new("bin").join(name);
        let Some((_, data)) = files.iter().find(|(p, _)| p == &expected_rel) else {
            return Err(Error::msg(format!("the zapret2 archive has no {name}")));
        };
        if let Some(want) = bin_sha256.get(name) {
            let got = sha256_hex(data);
            if &got != want {
                return Err(Error::msg(format!(
                    "zapret2 binary {name} failed SHA-256 verification, nothing was installed"
                )));
            }
        }
    }
    for name in NEEDED_LUA {
        if !files.iter().any(|(p, _)| p == &Path::new("lua").join(name)) {
            return Err(Error::msg(format!("the zapret2 archive has no lua/{name}")));
        }
    }
    for name in NEEDED_FAKE {
        if !files.iter().any(|(p, _)| p == &Path::new("fake").join(name)) {
            return Err(Error::msg(format!("the zapret2 archive has no files/fake/{name}")));
        }
    }

    std::fs::create_dir_all(dir)?;
    for (rel, data) in &files {
        let out = dir.join(rel);
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        replace_file(&out, data)?;
    }

    // Write curated domain/IP lists (always refresh built-ins, preserve user files).
    let lists = dir.join("lists");
    std::fs::create_dir_all(&lists)?;
    for (name, body) in [
        ("list-google.txt", LIST_GOOGLE),
        ("list-general.txt", LIST_GENERAL),
        ("list-exclude.txt", LIST_EXCLUDE),
        ("ipset-exclude.txt", IPSET_EXCLUDE),
        ("ipset-exclude-warp-udp.txt", IPSET_EXCLUDE_WARP_UDP),
    ] {
        write_atomic(&lists.join(name), body.as_bytes())?;
    }
    for (name, placeholder) in [
        ("list-general-user.txt", "# Kometfy user domains\ndomain.example.abc\n"),
        ("list-exclude-user.txt", "domain.example.abc\n"),
        ("ipset-exclude-user.txt", "203.0.113.113/32\n"),
        ("ipset-exclude-vpn.txt", "# Active VPN/WARP server IPs excluded in combined mode\n203.0.113.114/32\n"),
        ("auto-hostlist.txt", ""),
    ] {
        let p = lists.join(name);
        if !p.exists() {
            write_atomic(&p, placeholder.as_bytes())?;
        }
    }

    let ver = if tag.starts_with("zapret2") {
        tag.to_string()
    } else {
        format!("zapret2 {tag}")
    };
    write_atomic(&dir.join("version.txt"), ver.as_bytes())?;
    Ok(())
}

/// Write a file through a temporary one. A file Windows keeps locked (like `WinDivert64.sys`)
/// is left alone when it already holds the exact same bytes.
fn replace_file(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("kometfy-new");
    std::fs::write(&tmp, data)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            if std::fs::read(path).is_ok_and(|old| old == data) {
                Ok(())
            } else {
                Err(Error::msg(format!(
                    "{} is in use and cannot be updated: {e}",
                    path.display()
                )))
            }
        }
    }
}

/// Installed zapret2 version, verified against every required binary, Lua library, and fake blob.
pub fn version(dir: &Path) -> Option<String> {
    let v = std::fs::read_to_string(dir.join("version.txt")).ok()?;
    let v = v.trim();
    let bin_ok = NEEDED_BIN.iter().all(|n| dir.join("bin").join(n).is_file());
    let lua_ok = NEEDED_LUA.iter().all(|n| dir.join("lua").join(n).is_file());
    let fake_ok = NEEDED_FAKE.iter().all(|n| dir.join("fake").join(n).is_file());
    (!v.is_empty() && bin_ok && lua_ok && fake_ok).then(|| v.to_string())
}

#[derive(Debug, Clone, PartialEq)]
pub struct Strategy {
    /// Strategy identifier: `"z2-ultimate"`, `"z2-circular"`, etc.
    pub name: String,
    pub args: Vec<String>,
}

/// Curated native `zapret2` (`winws2.exe` + Lua 5.4) presets in priority order.
/// `z2-fake-ts` is first because live ISP probing showed 15/15 YouTube + 12/12 Discord on try #1.
const PRESETS: [&str; 10] = [
    "z2-fake-ts",
    "z2-ultimate",
    "z2-circular",
    "z2-fakedsplit",
    "z2-multidisorder",
    "z2-hostfakesplit",
    "z2-syndata",
    "z2-autottl",
    "z2-tspu-max",
    "z2-light-split",
];

/// Strategy names shown in `AppState.zapret.strategies` when zapret2 is installed.
pub fn names(dir: &Path) -> Vec<String> {
    if version(dir).is_none() {
        return Vec::new();
    }
    PRESETS.iter().map(|s| (*s).to_string()).collect()
}

/// Build all runnable `winws2.exe` strategies for an installed zapret2 directory.
/// Paths in arguments are relative to `dir` (so `winws2.exe` runs with `.current_dir(dir)`,
/// completely avoiding Windows/Cygwin non-ASCII / Cyrillic user profile path issues).
pub fn strategies(dir: &Path, game: bool) -> Vec<Strategy> {
    if version(dir).is_none() {
        return Vec::new();
    }
    PRESETS
        .iter()
        .map(|id| Strategy {
            name: (*id).to_string(),
            args: build_winws2_args(id, game),
        })
        .collect()
}

/// Construct verified `winws2.exe` CLI arguments (checked against `bol-van/zapret2` v1.0.7 Lua API).
pub fn build_winws2_args(preset: &str, game: bool) -> Vec<String> {
    let needs_in = matches!(preset, "z2-circular" | "z2-autottl");
    let tcp_ports = if game {
        format!("{BASE_TCP_PORTS},{GAME_PORTS}")
    } else {
        BASE_TCP_PORTS.to_string()
    };
    let udp_ports = if game {
        format!("{BASE_UDP_PORTS},{GAME_PORTS}")
    } else {
        BASE_UDP_PORTS.to_string()
    };

    let mut args = vec![
        format!("--wf-tcp-out={tcp_ports}"),
        format!("--wf-udp-out={udp_ports}"),
    ];
    if needs_in {
        // Incoming packets are required for `circular` failure detection (RST/HTTP redirect)
        // and `ip_autottl` incoming SYN-ACK TTL measurement.
        args.push(format!("--wf-tcp-in={BASE_TCP_PORTS}"));
    }

    // Core Lua 5.4 libraries shipped in official bol-van/zapret2.
    args.push("--lua-init=@lua/zapret-lib.lua".into());
    args.push("--lua-init=@lua/zapret-antidpi.lua".into());
    if preset == "z2-circular" {
        args.push("--lua-init=@lua/zapret-auto.lua".into());
    }

    // Standard fake payloads from official bol-van/zapret2 `files/fake/`.
    args.push("--blob=tls_google:@fake/tls_clienthello_www_google_com.bin".into());
    args.push("--blob=tls_vk:@fake/tls_clienthello_vk_com.bin".into());
    args.push("--blob=tls_sber:@fake/tls_clienthello_sberbank_ru.bin".into());
    args.push("--blob=quic_google:@fake/quic_initial_www_google_com.bin".into());
    args.push("--blob=discord_udp:@fake/discord-ip-discovery-with-port.bin".into());

    let mut first_profile = true;
    let push_section = |args: &mut Vec<String>, first: &mut bool, name: &str| {
        // CRITICAL: In `winws2.exe` / `nfqws2`, Profile 1 starts implicitly BEFORE the first `--new`.
        // Emitting `--new=...` before Profile 1 creates an empty Profile 1 with no filter that matches
        // ALL traffic and makes every real profile unreachable (`WARNING ! Profile 1 has empty filter`).
        if *first {
            *first = false;
        } else {
            args.push(format!("--new={name}"));
        }
    };

    // 1. YouTube & blocked sites QUIC Initial (UDP 443)
    if preset != "z2-light-split" {
        push_section(&mut args, &mut first_profile, "quic_youtube");
        args.extend([
            "--filter-udp=443".into(),
            "--hostlist=lists/list-google.txt".into(),
            "--hostlist=lists/list-general.txt".into(),
            "--hostlist=lists/list-general-user.txt".into(),
            "--hostlist-exclude=lists/list-exclude.txt".into(),
            "--hostlist-exclude=lists/list-exclude-user.txt".into(),
            "--ipset-exclude=lists/ipset-exclude.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-user.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-vpn.txt".into(),
            "--payload=quic_initial".into(),
            "--lua-desync=fake:blob=quic_google:repeats=11".into(),
        ]);

        // 2. Discord Voice UDP & STUN discovery
        push_section(&mut args, &mut first_profile, "discord_voice");
        args.extend([
            "--filter-udp=19294-19344,50000-65535".into(),
            "--ipset-exclude=lists/ipset-exclude.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-user.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-vpn.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-warp-udp.txt".into(),
            "--payload=all".into(),
            "--out-range=n1-n4".into(),
            "--lua-desync=fake:blob=discord_udp:repeats=6".into(),
        ]);
    }

    // 3. YouTube & Discord TCP (443 + Discord gateway ports)
    let push_tcp_profile = |args: &mut Vec<String>,
                            first: &mut bool,
                            name: &str,
                            ports: &str,
                            lists: &[&str],
                            with_excludes: bool,
                            tls_desync: &[&str],
                            http_desync: Option<&[&str]>| {
        push_section(args, first, name);
        args.push(format!("--filter-tcp={ports}"));
        for l in lists {
            args.push((*l).to_string());
        }
        if with_excludes {
            args.push("--hostlist-exclude=lists/list-exclude.txt".into());
            args.push("--hostlist-exclude=lists/list-exclude-user.txt".into());
        }
        // Always exclude local/TUN fake-ip ranges and active VPN/WARP server IPs on every profile
        // so combined SmartHybridVPN + Zapret2 mode never interferes with VPN tunnels or PrismTun.
        args.push("--ipset-exclude=lists/ipset-exclude.txt".into());
        args.push("--ipset-exclude=lists/ipset-exclude-user.txt".into());
        args.push("--ipset-exclude=lists/ipset-exclude-vpn.txt".into());
        if needs_in {
            args.push("--in-range=-s34228".into());
        }
        args.push("--out-range=-d10".into());
        args.push("--payload=tls_client_hello".into());
        for d in tls_desync {
            args.push(format!("--lua-desync={d}"));
        }
        if let Some(http) = http_desync {
            args.push("--payload=http_req".into());
            for d in http {
                args.push(format!("--lua-desync={d}"));
            }
        }
    };

    match preset {
        "z2-ultimate" => {
            // Verified port of `FAKE TLS AUTO ALT2` (`badseq` + `seqovl=681` + `tls_mod=rnd,dupsid,sni=www.google.com`).
            // Fooling is applied ONLY to `fake`, never to `multisplit` real segments.
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "youtube_4k",
                "443",
                &["--hostlist=lists/list-google.txt"],
                false,
                &[
                    "fake:blob=tls_google:repeats=8:tcp_seq=10000000:tcp_ack=10000000:tls_mod=rnd,dupsid,sni=www.google.com:ip_id=zero",
                    "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
                ],
                None,
            );
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "discord_media",
                "443,2053,2083,2087,2096,8443",
                &[&format!("--hostlist-domains={DISCORD_MEDIA_DOMAINS}")],
                false,
                &[
                    "fake:blob=tls_google:repeats=8:tcp_seq=10000000:tcp_ack=10000000:tls_mod=rnd,dupsid,sni=www.google.com:ip_id=zero",
                    "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
                ],
                None,
            );
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "general_web",
                "80,443",
                &[
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &[
                    "fake:blob=tls_vk:repeats=6:tcp_seq=10000000:tcp_ack=10000000:tls_mod=rnd,dupsid:ip_id=zero",
                    "multisplit:pos=1:seqovl=517:seqovl_pattern=tls_vk:ip_id=zero",
                ],
                Some(&[
                    "fake:blob=fake_default_http:tcp_seq=10000000:tcp_ack=10000000",
                    "multisplit:pos=2",
                ]),
            );
        }
        "z2-circular" => {
            // Native zapret2 Lua orchestrator: automatically rotates across 4 desync strategies
            // per-host whenever TSPU resets/drops the handshake.
            let circ_tls = [
                "circular:fails=2:time=60",
                "fake:strategy=1:blob=tls_google:repeats=8:tcp_seq=10000000:tcp_ack=10000000:tls_mod=rnd,dupsid,sni=www.google.com:ip_id=zero",
                "multisplit:strategy=1:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
                "fake:strategy=2:blob=tls_google:tcp_md5:repeats=8:tls_mod=rnd,dupsid,sni=www.google.com",
                "multidisorder:strategy=2:pos=1,midsld:ip_id=zero",
                "hostfakesplit:strategy=3:host=www.google.com:midhost=midsld:tcp_md5:tcp_seq=-10000:ip_id=zero",
                "fake:strategy=4:blob=tls_vk:tcp_seq=-10000:tcp_ack=-66000:repeats=6",
                "fakedsplit:strategy=4:pos=midsld:tcp_seq=-10000:ip_id=zero",
            ];
            let circ_http = [
                "circular:fails=2:time=60",
                "fake:strategy=1:blob=fake_default_http:tcp_md5",
                "multisplit:strategy=1:pos=2",
                "fakedsplit:strategy=2:pos=method+2:tcp_md5:tcp_seq=-10000",
            ];
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "circular_all",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-google.txt",
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &circ_tls,
                Some(&circ_http),
            );
        }
        "z2-fake-ts" => {
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "youtube_ts",
                "443",
                &["--hostlist=lists/list-google.txt"],
                false,
                &[
                    "fake:blob=tls_google:repeats=6:tcp_ts=-600000:tcp_ack=-66000:ip_id=zero",
                    "multidisorder:pos=2,midsld:ip_id=zero",
                ],
                None,
            );
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "general_ts",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &[
                    "fake:blob=tls_google:repeats=6:tcp_ts=-600000:tcp_ack=-66000",
                    "multisplit:pos=2",
                ],
                Some(&[
                    "fake:blob=fake_default_http:repeats=4:tcp_ts=-600000:tcp_ack=-66000",
                    "multisplit:pos=2",
                ]),
            );
        }
        "z2-fakedsplit" => {
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "fakedsplit_all",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-google.txt",
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &[
                    "fake:blob=tls_google:tcp_md5:repeats=6:tls_mod=rnd,dupsid,sni=www.google.com",
                    "fakedsplit:pos=midsld:tcp_md5:ip_id=zero",
                ],
                Some(&[
                    "fake:blob=fake_default_http:tcp_md5",
                    "fakedsplit:pos=host:tcp_md5",
                ]),
            );
        }
        "z2-multidisorder" => {
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "multidisorder_all",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-google.txt",
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &[
                    "fake:blob=tls_vk:tcp_seq=-10000:tcp_md5:repeats=8:tls_mod=rnd,dupsid",
                    "multidisorder:pos=1,midsld:ip_id=zero",
                ],
                Some(&[
                    "fake:blob=fake_default_http:tcp_seq=-10000:tcp_md5",
                    "multidisorder:pos=method+2",
                ]),
            );
        }
        "z2-hostfakesplit" => {
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "hostfakesplit_all",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-google.txt",
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &["hostfakesplit:host=www.google.com:midhost=midsld:tcp_md5:tcp_seq=-10000:ip_id=zero"],
                Some(&["hostfakesplit:host=www.google.com:midhost=midsld:tcp_md5:tcp_seq=-10000"]),
            );
        }
        "z2-syndata" => {
            push_section(&mut args, &mut first_profile, "syndata_all");
            args.push(format!("--filter-tcp={BASE_TCP_PORTS}"));
            args.push("--hostlist=lists/list-google.txt".into());
            args.push("--hostlist=lists/list-general.txt".into());
            args.push("--hostlist=lists/list-general-user.txt".into());
            args.push("--hostlist-exclude=lists/list-exclude.txt".into());
            args.push("--hostlist-exclude=lists/list-exclude-user.txt".into());
            args.push("--ipset-exclude=lists/ipset-exclude.txt".into());
            args.push("--ipset-exclude=lists/ipset-exclude-user.txt".into());
            args.push("--ipset-exclude=lists/ipset-exclude-vpn.txt".into());
            args.push("--out-range=-d10".into());
            args.push("--lua-desync=syndata:blob=tls_sber:tls_mod=rnd".into());
            args.push("--payload=tls_client_hello".into());
            args.push("--lua-desync=fake:blob=tls_google:repeats=6:tcp_md5:tls_mod=rnd,dupsid".into());
            args.push("--lua-desync=multisplit:pos=2,midsld:ip_id=zero".into());
            args.push("--payload=http_req".into());
            args.push("--lua-desync=multisplit:pos=method+2".into());
        }
        "z2-autottl" => {
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "autottl_all",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-google.txt",
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &[
                    "fake:blob=tls_google:ip_autottl=-2,3-20:ip6_autottl=-2,3-20:repeats=8:tls_mod=rnd,dupsid,sni=www.google.com",
                    "fakeddisorder:pos=midsld:ip_autottl=-2,3-20:ip6_autottl=-2,3-20",
                ],
                Some(&[
                    "fake:blob=fake_default_http:ip_autottl=-2,3-20:ip6_autottl=-2,3-20",
                    "fakedsplit:pos=host:ip_autottl=-2,3-20:ip6_autottl=-2,3-20",
                ]),
            );
        }
        "z2-tspu-max" => {
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "tspu_max_all",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-google.txt",
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &[
                    "tls_client_hello_clone:blob=ch_clone:fallback=tls_vk",
                    "fake:blob=ch_clone:repeats=8:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero",
                    "multidisorder:pos=host,midsld+1,-10:seqovl=150:seqovl_pattern=0x1603030000:ip_id=zero",
                ],
                Some(&[
                    "fake:blob=fake_default_http:repeats=6:tcp_seq=-10000:tcp_ack=-66000",
                    "multidisorder:pos=method+2,host",
                ]),
            );
        }
        // "z2-light-split" or fallback: pure packet splitting without fake injection
        _ => {
            push_tcp_profile(
                &mut args,
                &mut first_profile,
                "light_split_all",
                BASE_TCP_PORTS,
                &[
                    "--hostlist=lists/list-google.txt",
                    "--hostlist=lists/list-general.txt",
                    "--hostlist=lists/list-general-user.txt",
                ],
                true,
                &["multidisorder:pos=1,midsld:ip_id=zero"],
                Some(&["multisplit:pos=method+2"]),
            );
        }
    }

    // Optional game-filter section for UDP/TCP gaming ports (1024-65535), excluding LAN/private & WARP UDP IPs.
    if game && preset != "z2-light-split" {
        push_section(&mut args, &mut first_profile, "game_udp");
        args.extend([
            format!("--filter-udp={GAME_PORTS}"),
            "--ipset-exclude=lists/ipset-exclude.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-user.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-vpn.txt".into(),
            "--ipset-exclude=lists/ipset-exclude-warp-udp.txt".into(),
            "--payload=all".into(),
            "--out-range=n1-n4".into(),
            "--lua-desync=fake:blob=discord_udp:repeats=4".into(),
        ]);
    }

    args
}

/// Official `bol-van/zapret2` directory name under `binaries/` for the given Android CPU architecture.
pub fn android_nfqws2_arch(arch: &str) -> Option<&'static str> {
    match arch {
        "aarch64" | "arm64-v8a" => Some("android-arm64"),
        "arm" | "armeabi-v7a" => Some("android-arm"),
        "x86_64" => Some("android-x86_64"),
        "x86" => Some("android-x86"),
        _ => None,
    }
}

/// Official `bol-van/zapret2` directory name under `binaries/` for Linux Desktop & OpenWrt CPUs.
pub fn linux_nfqws2_arch(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" | "amd64" => Some("linux-x86_64"),
        "aarch64" | "arm64" => Some("linux-arm64"),
        "arm" | "armv7" | "armv7l" => Some("linux-arm"),
        "mipsel" | "mipsle" => Some("linux-mipsel"),
        "mips" => Some("linux-mips"),
        _ => None,
    }
}

/// Generate a self-contained `nftables` (`fw4` / modern Linux) script routing initial TCP/UDP packets
/// to `nfqws2` on `qnum`, excluding mark `0x40000000`, LAN/RFC1918, and mihomo fake-ip `198.18.0.0/15`.
pub fn nfqws2_nftables_script(qnum: u16, game: bool) -> String {
    let tcp_ports = if game {
        format!("{BASE_TCP_PORTS}, {GAME_PORTS}")
    } else {
        BASE_TCP_PORTS.replace(',', ", ")
    };
    let udp_ports = if game {
        format!("{BASE_UDP_PORTS}, {GAME_PORTS}")
    } else {
        BASE_UDP_PORTS.replace(',', ", ")
    };
    format!(
        "table inet kometfy_zapret {{\n\
         \tchain postrouting {{\n\
         \t\ttype filter hook postrouting priority mangle; policy accept;\n\
         \t\tmeta mark & 0x40000000 == 0x40000000 return\n\
         \t\tip daddr {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15 }} return\n\
         \t\ttcp dport {{ {tcp_ports} }} ct original packets 1-12 queue num {qnum} bypass\n\
         \t\tudp dport {{ {udp_ports} }} ct original packets 1-12 queue num {qnum} bypass\n\
         \t}}\n\
         \tchain prerouting {{\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\tip saddr {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15 }} return\n\
         \t\ttcp sport {{ {BASE_TCP_PORTS} }} ct reply packets 1-6 queue num {qnum} bypass\n\
         \t}}\n\
         }}\n"
    )
}

/// Parse `bol-van/zapret2`'s `sha256sum.txt` for an arbitrary `binaries/<platform_dir>/` directory
/// (e.g. `android-arm64`, `android-arm`, `windows-x86_64`).
pub fn parse_platform_sha256sums(text: &str, platform_dir: &str) -> HashMap<String, String> {
    let marker = format!("binaries/{platform_dir}/");
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(path)) = (parts.next(), parts.next()) else {
            continue;
        };
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Some((_, name)) = path.split_once(&marker) {
            if !name.contains('/') && !name.is_empty() {
                map.insert(name.to_string(), hash.to_lowercase());
            }
        }
    }
    map
}

/// Unpack official `bol-van/zapret2` `nfqws2` for rooted Android / Android TV (`android-arm64`,
/// `android-arm`, `android-x86_64`, `android-x86`), verifying SHA-256 against `sha256sum.txt`.
pub fn unpack_android_nfqws2(
    zip_bytes: &[u8],
    platform_dir: &str,
    bin_sha256: &HashMap<String, String>,
    dir: &Path,
    tag: &str,
) -> Result<()> {
    let prefix = format!("binaries/{platform_dir}/");
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|e| Error::msg(format!("bad zapret2 archive: {e}")))?;
    let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).map_err(|e| Error::msg(e.to_string()))?;
        if file.is_dir() {
            continue;
        }
        let Some(path) = file.enclosed_name() else { continue };
        let s = path.to_string_lossy().replace('\\', "/");
        let rel_str = s.split_once('/').map(|(_, rest)| rest).unwrap_or(&s);
        let mapped = if let Some(name) = rel_str.strip_prefix(&prefix) {
            (name == "nfqws2").then(|| PathBuf::from("bin").join("nfqws2"))
        } else if let Some(name) = rel_str.strip_prefix("lua/") {
            (!name.contains('/') && name.ends_with(".lua")).then(|| PathBuf::from("lua").join(name))
        } else if let Some(name) = rel_str.strip_prefix("files/fake/") {
            (!name.contains('/') && name.ends_with(".bin")).then(|| PathBuf::from("fake").join(name))
        } else {
            None
        };
        let Some(dst_rel) = mapped else { continue };
        let mut buf = Vec::with_capacity(file.size() as usize);
        std::io::Read::read_to_end(&mut file, &mut buf)?;
        files.push((dst_rel, buf));
    }

    let nfq_rel = PathBuf::from("bin").join("nfqws2");
    let Some((_, nfq_bytes)) = files.iter().find(|(p, _)| p == &nfq_rel) else {
        return Err(Error::msg(format!("the zapret2 archive has no {prefix}nfqws2")));
    };
    if let Some(want) = bin_sha256.get("nfqws2") {
        let got = sha256_hex(nfq_bytes);
        if &got != want {
            return Err(Error::msg("nfqws2 failed SHA-256 verification, nothing was installed"));
        }
    }
    for name in NEEDED_LUA {
        if !files.iter().any(|(p, _)| p == &Path::new("lua").join(name)) {
            return Err(Error::msg(format!("the zapret2 archive has no lua/{name}")));
        }
    }
    for name in NEEDED_FAKE {
        if !files.iter().any(|(p, _)| p == &Path::new("fake").join(name)) {
            return Err(Error::msg(format!("the zapret2 archive has no files/fake/{name}")));
        }
    }

    std::fs::create_dir_all(dir)?;
    for (rel, data) in &files {
        let out = dir.join(rel);
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        replace_file(&out, data)?;
        #[cfg(unix)]
        if rel == &nfq_rel {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let lists = dir.join("lists");
    std::fs::create_dir_all(&lists)?;
    for (name, body) in [
        ("list-google.txt", LIST_GOOGLE),
        ("list-general.txt", LIST_GENERAL),
        ("list-exclude.txt", LIST_EXCLUDE),
        ("ipset-exclude.txt", IPSET_EXCLUDE),
        ("ipset-exclude-warp-udp.txt", IPSET_EXCLUDE_WARP_UDP),
    ] {
        write_atomic(&lists.join(name), body.as_bytes())?;
    }
    write_user_lists(dir, &[])?;
    let ver = if tag.starts_with("zapret2") {
        tag.to_string()
    } else {
        format!("zapret2 {tag}")
    };
    write_atomic(&dir.join("version.txt"), ver.as_bytes())?;
    Ok(())
}

/// Build native `nfqws2` CLI arguments (for rooted Android / Android TV / Linux with NFQUEUE),
/// reusing the exact same 10 Lua 5.4 strategies as `winws2.exe` with `--qnum=<qnum>` instead of `--wf-*`.
pub fn build_nfqws2_args(preset: &str, qnum: u16, game: bool) -> Vec<String> {
    let mut args = vec![format!("--qnum={qnum}")];
    for arg in build_winws2_args(preset, game) {
        if arg.starts_with("--wf-") {
            continue;
        }
        args.push(arg);
    }
    args
}

/// Generate `iptables` mangle setup/teardown rules for rooted Android / Android TV `nfqws2` NFQUEUE
/// (uses mark `0x40000000` to prevent re-intercepting desynced packets, matching bol-van/zapret2 docs).
pub fn nfqws2_iptables_rules(qnum: u16, game: bool) -> (Vec<String>, Vec<String>) {
    let tcp_ports = if game {
        format!("{BASE_TCP_PORTS},{GAME_PORTS}")
    } else {
        BASE_TCP_PORTS.to_string()
    };
    let udp_ports = if game {
        format!("{BASE_UDP_PORTS},{GAME_PORTS}")
    } else {
        BASE_UDP_PORTS.to_string()
    };
    let rules = vec![
        format!(
            "-t mangle -A POSTROUTING -p tcp -m multiport --dports {tcp_ports} -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:12 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num {qnum} --queue-bypass"
        ),
        format!(
            "-t mangle -A POSTROUTING -p udp -m multiport --dports {udp_ports} -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:12 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num {qnum} --queue-bypass"
        ),
        format!(
            "-t mangle -A PREROUTING -p tcp -m multiport --sports {BASE_TCP_PORTS} -m connbytes --connbytes-dir=reply --connbytes-mode=packets --connbytes 1:6 -j NFQUEUE --queue-num {qnum} --queue-bypass"
        ),
    ];
    let teardown = rules
        .iter()
        .map(|r| r.replacen(" -A ", " -D ", 1))
        .collect();
    (rules, teardown)
}

/// Write the user's custom domains into `lists/list-general-user.txt` (never empty) and ensure
/// exclusion placeholder files exist.
pub fn write_user_lists(dir: &Path, domains: &[String]) -> Result<()> {
    let lists = dir.join("lists");
    std::fs::create_dir_all(&lists)?;
    let mut general = String::from("# Kometfy: your own sites. Never leave this file empty.\n");
    if domains.is_empty() {
        general.push_str("domain.example.abc\n");
    }
    for d in domains {
        general.push_str(d);
        general.push('\n');
    }
    write_atomic(&lists.join("list-general-user.txt"), general.as_bytes())?;
    for (name, placeholder) in [
        ("list-exclude-user.txt", "domain.example.abc\n"),
        ("ipset-exclude-user.txt", "203.0.113.113/32\n"),
        ("ipset-exclude-vpn.txt", "# Active VPN/WARP server IPs excluded in combined mode\n203.0.113.114/32\n"),
    ] {
        let p = lists.join(name);
        if !p.exists() {
            write_atomic(&p, placeholder.as_bytes())?;
        }
    }
    // Always keep built-in ipset-exclude.txt refreshed so upgrades pick up 198.18.0.0/15.
    write_atomic(&lists.join("ipset-exclude.txt"), IPSET_EXCLUDE.as_bytes())?;
    Ok(())
}

/// Write active VPN/WARP server IP addresses into `lists/ipset-exclude-vpn.txt` so `winws2.exe`
/// never tampers with VPN handshakes or QUIC/WireGuard/Reality tunnels in combined Smart mode.
pub fn write_vpn_excludes(dir: &Path, ips: &[std::net::IpAddr]) -> Result<()> {
    let lists = dir.join("lists");
    std::fs::create_dir_all(&lists)?;
    let mut out = String::from("# Kometfy: active VPN/WARP server IPs excluded from WinDivert.\n");
    if ips.is_empty() {
        out.push_str("203.0.113.114/32\n");
    } else {
        let mut unique: Vec<String> = ips
            .iter()
            .map(|ip| match ip {
                std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                std::net::IpAddr::V6(v6) => format!("{v6}/128"),
            })
            .collect();
        unique.sort();
        unique.dedup();
        for cidr in unique {
            out.push_str(&cidr);
            out.push('\n');
        }
    }
    // Always ensure the built-in WARP UDP exclusion list exists even on pre-existing installs.
    let warp_udp_list = lists.join("ipset-exclude-warp-udp.txt");
    if !warp_udp_list.exists() {
        write_atomic(&warp_udp_list, IPSET_EXCLUDE_WARP_UDP.as_bytes())?;
    }
    write_atomic(&lists.join("ipset-exclude-vpn.txt"), out.as_bytes())
}

/// A site name as a user may type it: "https://Example.com/path" becomes "example.com".
pub fn clean_domain(input: &str) -> Option<String> {
    let s = input.trim().to_lowercase();
    let s = s
        .split("://")
        .last()?
        .split(['/', '?', '#'])
        .next()?
        .trim_start_matches("*.")
        .trim_end_matches('.');
    let ok = s.contains('.')
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    ok.then(|| s.to_string())
}

/// What a probe found, as scores: how many tries got through, out of how many, for YouTube (its site, the
/// app's API, a thumbnail read to the end, its video server), for Discord, and for the user's own sites.
/// A site whose address does not even take a TCP connection is left out: no strategy changes that.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Probe {
    pub youtube: u32,
    pub youtube_of: u32,
    pub discord: u32,
    pub discord_of: u32,
    pub sites: u32,
    pub sites_of: u32,
}

impl Probe {
    /// Everything got through every time: no need to look further.
    pub fn all(&self) -> bool {
        self.youtube_of > 0
            && self.youtube == self.youtube_of
            && self.discord == self.discord_of
            && self.sites == self.sites_of
    }

    /// YouTube and Discord both got through 100% of the time (independent of custom user sites
    /// like `instagram.com` / `facebook.com` which may be IP-blocked and can never pass DPI-only).
    pub fn core_all(&self) -> bool {
        self.youtube_of > 0
            && self.youtube == self.youtube_of
            && (self.discord_of == 0 || self.discord == self.discord_of)
    }

    /// Better than `other`: a strategy that opens BOTH YouTube and Discord always beats one where
    /// Discord is completely blocked (`0/N`); among peers, compare YouTube, then Discord, then own sites.
    pub fn beats(&self, other: &Probe) -> bool {
        let key = |p: &Probe| {
            let both_core = p.youtube > 0 && (p.discord_of == 0 || p.discord > 0);
            (both_core, p.youtube, p.discord, p.sites)
        };
        key(self) > key(other)
    }

    /// Two probes of the same strategy, added up.
    pub fn plus(self, o: Probe) -> Probe {
        Probe {
            youtube: self.youtube + o.youtube,
            youtube_of: self.youtube_of + o.youtube_of,
            discord: self.discord + o.discord,
            discord_of: self.discord_of + o.discord_of,
            sites: self.sites + o.sites,
            sites_of: self.sites_of + o.sites_of,
        }
    }
}

/// How well do YouTube (its video too), Discord and the user's own `sites` work right now? Directly, past
/// any proxy, or through a local engine.
pub async fn probe(node: &mut Option<String>, via: Option<&str>, sites: &[String]) -> Probe {
    let builder = match via.map(reqwest::Proxy::all) {
        Some(Ok(proxy)) => reqwest::Client::builder().proxy(proxy),
        Some(Err(_)) => return Probe::default(),
        None => reqwest::Client::builder().no_proxy(),
    };
    let Ok(http) = builder
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(6))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36")
        .build()
    else {
        return Probe::default();
    };
    let hello = |h: &str| Check::Hello(h.to_string());
    let youtube_of = |host: &str| {
        [
            hello("www.youtube.com"),
            hello("youtubei.googleapis.com"),
            Check::Whole(THUMB.into()),
            hello(host),
            Check::Upload(format!("https://{host}/videoplayback")),
        ]
    };
    let mut youtube = youtube_of(node.as_deref().unwrap_or(VIDEO_FALLBACK));
    let discord = [
        hello("discord.com"),
        hello("gateway.discord.gg"),
        hello("cdn.discordapp.com"),
        Check::Upload("https://discord.com/api/v9/gateway".into()),
    ];
    let own: Vec<Check> = sites.iter().take(MAX_SITES).map(|d| hello(d)).collect();
    let (mut yt_gone, mut dc_gone, mut own_gone) = (
        vec![false; youtube.len()],
        vec![false; discord.len()],
        vec![false; own.len()],
    );
    let mut got = Probe::default();
    let mut look = node.is_none();
    for n in 0..TRIES {
        let lookup = async {
            if !std::mem::take(&mut look) {
                return None;
            }
            let found = tokio::time::timeout(Duration::from_secs(7), video_server(&http))
                .await
                .ok()
                .flatten();
            if found.is_none() {
                tracing::info!("probe: the YouTube page did not load");
            }
            found
        };
        let (found, (yt, yt_of), (dc, dc_of), (st, st_of)) = tokio::join!(
            lookup,
            round(&http, via, &youtube, &mut yt_gone),
            round(&http, via, &discord, &mut dc_gone),
            round(&http, via, &own, &mut own_gone)
        );
        got = got.plus(Probe {
            youtube: yt,
            youtube_of: yt_of,
            discord: dc,
            discord_of: dc_of,
            sites: st,
            sites_of: st_of,
        });
        if let Some(host) = found.as_ref() {
            youtube = youtube_of(host);
            *node = Some(host.clone());
        }
        if n == 0 && got.youtube == 0 && got.discord == 0 && found.is_none() {
            break;
        }
    }
    got
}

const MAX_SITES: usize = 12;

enum Check {
    Hello(String),
    Whole(String),
    Upload(String),
}

enum Try {
    Ok,
    Failed(String),
    Unreachable,
}

impl Check {
    async fn once(&self, http: &reqwest::Client, via: Option<&str>) -> Try {
        let done = |r: std::result::Result<(), String>| r.map_or_else(Try::Failed, |()| Try::Ok);
        let err = |e: reqwest::Error| e.to_string();
        match self {
            Check::Hello(host) => hello(host, via).await,
            Check::Whole(url) => done(
                async {
                    let resp = http.get(url).send().await.map_err(err)?;
                    let want = resp.content_length();
                    let got = resp.bytes().await.map_err(err)?.len() as u64;
                    match want {
                        Some(n) if got < n => Err(format!("{got} of {n} bytes, then silence")),
                        _ => Ok(()),
                    }
                }
                .await,
            ),
            Check::Upload(url) => done(
                http.post(url)
                    .body(vec![0u8; 64 * 1024])
                    .timeout(Duration::from_secs(6))
                    .send()
                    .await
                    .map(drop)
                    .map_err(err),
            ),
        }
    }

    fn what(&self) -> &str {
        match self {
            Check::Hello(u) | Check::Whole(u) | Check::Upload(u) => u,
        }
    }
}

async fn round(
    http: &reqwest::Client,
    via: Option<&str>,
    checks: &[Check],
    gone: &mut [bool],
) -> (u32, u32) {
    let runs = checks
        .iter()
        .zip(gone.iter())
        .map(|(c, &out)| async move { (!out).then_some(c.once(http, via).await) });
    let (mut ok, mut of) = (0, 0);
    for (i, t) in futures_util::future::join_all(runs).await.into_iter().enumerate() {
        match t {
            None => {}
            Some(Try::Ok) => (ok, of) = (ok + 1, of + 1),
            Some(Try::Failed(e)) => {
                tracing::debug!("probe: {}: {e}", checks[i].what());
                of += 1;
            }
            Some(Try::Unreachable) => {
                tracing::debug!("probe: {}: no TCP connection", checks[i].what());
                gone[i] = true;
            }
        }
    }
    (ok, of)
}

/// The search's error when nothing at all opens, not even sites no provider blocks.
pub const OFFLINE: &str = "the network does not answer: not even ya.ru or vk.com opened";

/// Is there a network at all? A direct TLS handshake with sites no Russian provider blocks.
pub async fn online() -> bool {
    let tries = ["ya.ru", "vk.com", "www.cloudflare.com"].map(|h| reach(h, None));
    futures_util::future::join_all(tries).await.iter().any(|(ok, _)| *ok)
}

/// A remote test's site check: one TLS handshake with `host` (directly, or through a SOCKS5 proxy).
pub async fn reach(host: &str, via: Option<&str>) -> (bool, u64) {
    let t = std::time::Instant::now();
    let ok = matches!(hello(host, via).await, Try::Ok);
    (ok, t.elapsed().as_millis() as u64)
}

async fn hello(host: &str, via: Option<&str>) -> Try {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let connect = async {
        match via.and_then(|v| v.split("://").nth(1)) {
            Some(proxy) => socks_connect(proxy, host).await,
            None => tokio::net::TcpStream::connect((host, 443)).await,
        }
    };
    let mut stream = match tokio::time::timeout(Duration::from_secs(4), connect).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) if via.is_some() => return Try::Failed(format!("proxy connect: {e}")),
        Err(_) if via.is_some() => return Try::Failed("proxy connect timeout".into()),
        _ => return Try::Unreachable,
    };
    let answer = async {
        stream.write_all(&client_hello(host)).await?;
        let mut head = [0u8; 6];
        stream.read_exact(&mut head).await?;
        Ok::<_, std::io::Error>(head[0] == 0x16 && head[1] == 3 && head[5] == 2)
    };
    match tokio::time::timeout(Duration::from_secs(4), answer).await {
        Ok(Ok(true)) => Try::Ok,
        Ok(Ok(false)) => Try::Failed("not a server hello".into()),
        Ok(Err(e)) => Try::Failed(e.to_string()),
        Err(_) => Try::Failed("no answer".into()),
    }
}

/// A SOCKS5 CONNECT to `host`:443 through `proxy` ("127.0.0.1:10880").
pub(crate) async fn socks_connect(proxy: &str, host: &str) -> std::io::Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let refused = || std::io::Error::other("refused by the proxy");
    let mut s = tokio::net::TcpStream::connect(proxy).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut two = [0u8; 2];
    s.read_exact(&mut two).await?;
    if two != [5, 0] || host.len() > 255 {
        return Err(refused());
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&443u16.to_be_bytes());
    s.write_all(&req).await?;
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0 {
        return Err(refused());
    }
    let rest = match rep[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => s.read_u8().await? as usize + 2,
        _ => return Err(refused()),
    };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).await?;
    Ok(s)
}

/// A TLS 1.3 ClientHello for `sni` the way Chrome and the YouTube app make one (X25519MLKEM768, ~1.8 KB).
pub(crate) fn client_hello(sni: &str) -> Vec<u8> {
    let mut rnd = vec![0u8; 128 + 768 * 2];
    let _ = getrandom::getrandom(&mut rnd);
    let ext = |kind: u16, body: &[u8]| -> Vec<u8> {
        let mut e = kind.to_be_bytes().to_vec();
        e.extend_from_slice(&(body.len() as u16).to_be_bytes());
        e.extend_from_slice(body);
        e
    };
    let list16 = |items: &[u16]| -> Vec<u8> {
        let mut v = ((items.len() * 2) as u16).to_be_bytes().to_vec();
        items.iter().for_each(|i| v.extend_from_slice(&i.to_be_bytes()));
        v
    };
    let name = sni.as_bytes();
    let mut server_name = ((name.len() + 3) as u16).to_be_bytes().to_vec();
    server_name.push(0);
    server_name.extend_from_slice(&(name.len() as u16).to_be_bytes());
    server_name.extend_from_slice(name);
    let coefs: Vec<u16> = rnd[128..]
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]) % 3329)
        .collect();
    let mut hybrid = Vec::with_capacity(1216);
    for pair in coefs.chunks(2) {
        let (a, b) = (pair[0], pair[1]);
        hybrid.extend_from_slice(&[a as u8, ((a >> 8) | ((b & 0xf) << 4)) as u8, (b >> 4) as u8]);
    }
    hybrid.extend_from_slice(&rnd[64..96]);
    let x25519 = &rnd[96..128];
    hybrid.extend_from_slice(x25519);
    let mut shares = Vec::new();
    for (group, key) in [(0x11ecu16, &hybrid[..]), (0x001d, x25519)] {
        shares.extend_from_slice(&group.to_be_bytes());
        shares.extend_from_slice(&(key.len() as u16).to_be_bytes());
        shares.extend_from_slice(key);
    }
    let mut key_share = (shares.len() as u16).to_be_bytes().to_vec();
    key_share.extend_from_slice(&shares);
    let mut exts = vec![
        ext(0x0000, &server_name),
        ext(0x0017, &[]),
        ext(0xff01, &[0]),
        ext(0x000a, &list16(&[0x11ec, 0x001d, 0x0017, 0x0018])),
        ext(0x000b, &[1, 0]),
        ext(0x0023, &[]),
        ext(0x0010, b"\x00\x0c\x02h2\x08http/1.1"),
        ext(0x0005, &[1, 0, 0, 0, 0]),
        ext(0x000d, &list16(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])),
        ext(0x0012, &[]),
        ext(0x0033, &key_share),
        ext(0x002d, &[1, 1]),
        ext(0x002b, &[4, 3, 4, 3, 3]),
        ext(0x001b, &[2, 0, 2]),
    ];
    for i in (1..exts.len()).rev() {
        exts.swap(i, rnd[i] as usize % (i + 1));
    }
    let exts = exts.concat();
    let mut body = vec![3, 3];
    body.extend_from_slice(&rnd[..32]);
    body.push(32);
    body.extend_from_slice(&rnd[32..64]);
    body.extend_from_slice(&list16(&[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ]));
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut handshake = vec![1];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

async fn video_server(http: &reqwest::Client) -> Option<String> {
    let mut resp = http
        .get(WATCH)
        .header("Accept-Language", "en")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .ok()?;
    let mut page = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        let from = page.len().saturating_sub(80);
        page.extend_from_slice(&chunk);
        if let Some(host) = video_node(&page[from..]) {
            return Some(host);
        }
        if page.len() > 3 * 1024 * 1024 {
            break;
        }
    }
    Some(VIDEO_FALLBACK.to_string())
}

fn video_node(page: &[u8]) -> Option<String> {
    const MARK: &[u8] = b"---sn-";
    let host_byte = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'.';
    let mut from = 0;
    while let Some(i) = page[from..].windows(MARK.len()).position(|w| w == MARK) {
        let at = from + i;
        let start = page[..at]
            .iter()
            .rposition(|b| !b.is_ascii_alphanumeric())
            .map_or(0, |p| p + 1);
        let end = page[at..]
            .iter()
            .position(|b| !host_byte(b))
            .map_or(page.len(), |p| at + p);
        let host = std::str::from_utf8(&page[start..end]).unwrap_or_default();
        if host.starts_with("rr") && host.ends_with(".googlevideo.com") {
            return Some(host.to_string());
        }
        from = at + MARK.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_video_server_is_read_from_the_page() {
        let page = br#"..."url":"https://rr1---sn-5opm-up5e.googlevideo.com/initplayback?source=youtube&oeis=1"..."#;
        assert_eq!(video_node(page).as_deref(), Some("rr1---sn-5opm-up5e.googlevideo.com"));
        let page = b"https%3A%2F%2Frr3---sn-abc.googlevideo.com x---sn-y.example.com \"https://rr12---sn-4g5e6nz7.googlevideo.com/videoplayback";
        assert_eq!(video_node(page).as_deref(), Some("rr12---sn-4g5e6nz7.googlevideo.com"));
        assert_eq!(video_node(b"no servers here ---sn-"), None);
    }

    #[test]
    fn all_zapret2_presets_have_valid_lua_and_blob_wiring() {
        for preset in PRESETS {
            let args = build_winws2_args(preset, false);
            assert!(args.iter().any(|a| a.starts_with("--wf-tcp-out=")), "{preset}");
            assert!(args.iter().any(|a| a == "--lua-init=@lua/zapret-lib.lua"), "{preset}");
            assert!(args.iter().any(|a| a == "--lua-init=@lua/zapret-antidpi.lua"), "{preset}");
            if preset == "z2-circular" {
                assert!(args.iter().any(|a| a == "--lua-init=@lua/zapret-auto.lua"));
                assert!(args.iter().any(|a| a.starts_with("--wf-tcp-in=")));
                assert!(args.iter().any(|a| a.starts_with("--lua-desync=circular:")));
            }
            if preset == "z2-autottl" {
                assert!(args.iter().any(|a| a.starts_with("--wf-tcp-in=")));
            }
            assert!(
                args.iter().all(|a| !a.contains('%') && !a.starts_with("--dpi-desync")),
                "{preset} must use native zapret2 Lua syntax, not v1 --dpi-desync"
            );
            // Every referenced file blob (except builtins & runtime ch_clone) must be declared with --blob=...
            for arg in &args {
                if let Some(rest) = arg.strip_prefix("--lua-desync=") {
                    for part in rest.split(':') {
                        for key in ["blob=", "seqovl_pattern=", "fallback="] {
                            if let Some(val) = part.strip_prefix(key) {
                                if val.starts_with("0x") || val.starts_with("fake_default_") || val == "ch_clone" {
                                    continue;
                                }
                                let decl = format!("--blob={val}:@");
                                assert!(
                                    args.iter().any(|a| a.starts_with(&decl)),
                                    "{preset}: missing blob declaration for '{val}'"
                                );
                            }
                        }
                    }
                }
            }
        }
        let game = build_winws2_args("z2-ultimate", true);
        assert!(game.iter().any(|a| a.contains("1024-65535")));
        assert!(game.iter().any(|a| a == "--new=game_udp"));
        // Every profile (including Profile 1 before the first `--new`) must:
        // 1. Have a filter BEFORE the first `--new` (so Profile 1 is never empty/catch-all).
        // 2. Exclude private/TUN fake-ip (`198.18.0.0/15`) and VPN server IPs.
        // 3. Never attach fooling options to `multisplit`/`multidisorder` (would corrupt real segments).
        assert!(IPSET_EXCLUDE.contains("198.18.0.0/15"));
        for preset in PRESETS {
            let args = build_winws2_args(preset, true);
            let first_filter = args
                .iter()
                .position(|a| a.starts_with("--filter-tcp=") || a.starts_with("--filter-udp="))
                .unwrap_or_else(|| panic!("{preset} has no --filter-*"));
            if let Some(first_new) = args.iter().position(|a| a == "--new" || a.starts_with("--new=")) {
                assert!(
                    first_filter < first_new,
                    "{preset}: `--new` at {first_new} appears before first filter at {first_filter}, creating an empty Profile 1!"
                );
            }
            for arg in &args {
                if let Some(rest) = arg.strip_prefix("--lua-desync=") {
                    if rest.starts_with("multisplit:") || rest.starts_with("multidisorder:") {
                        for bad in ["tcp_ts=", "tcp_seq=", "tcp_ack=", "tcp_md5", "badsum", "ip_ttl=", "ip_autottl="] {
                            assert!(
                                !rest.contains(bad),
                                "{preset}: `{rest}` must not apply fooling `{bad}` to real split segments"
                            );
                        }
                    }
                }
            }
            let mut section_start: Option<(usize, &str)> = Some((first_filter, "profile_1"));
            let mut has_base_excl = false;
            let mut has_vpn_excl = false;
            for (idx, a) in args.iter().enumerate().skip(first_filter) {
                if a.starts_with("--new=") {
                    if let Some(prev) = section_start {
                        assert!(has_base_excl, "{preset} section {prev:?} missing ipset-exclude.txt");
                        assert!(has_vpn_excl, "{preset} section {prev:?} missing ipset-exclude-vpn.txt");
                    }
                    section_start = Some((idx, a.as_str()));
                    has_base_excl = false;
                    has_vpn_excl = false;
                } else if a == "--ipset-exclude=lists/ipset-exclude.txt" {
                    has_base_excl = true;
                } else if a == "--ipset-exclude=lists/ipset-exclude-vpn.txt" {
                    has_vpn_excl = true;
                }
            }
            if let Some(prev) = section_start {
                assert!(has_base_excl, "{preset} last section {prev:?} missing ipset-exclude.txt");
                assert!(has_vpn_excl, "{preset} last section {prev:?} missing ipset-exclude-vpn.txt");
            }
        }
    }

    #[test]
    fn write_vpn_excludes_deduplicates_ipv4_and_ipv6() {
        let dir = std::env::temp_dir().join(format!("kometfy-z2-vpn-excl-{}", uuid::Uuid::new_v4()));
        let ips: Vec<std::net::IpAddr> = vec![
            "188.114.97.1".parse().unwrap(),
            "188.114.97.1".parse().unwrap(),
            "2606:4700:110::2".parse().unwrap(),
        ];
        write_vpn_excludes(&dir, &ips).unwrap();
        let text = std::fs::read_to_string(dir.join("lists").join("ipset-exclude-vpn.txt")).unwrap();
        assert!(text.contains("188.114.97.1/32"));
        assert!(text.contains("2606:4700:110::2/128"));
        assert_eq!(text.matches("188.114.97.1/32").count(), 1);
        write_vpn_excludes(&dir, &[]).unwrap();
        let empty = std::fs::read_to_string(dir.join("lists").join("ipset-exclude-vpn.txt")).unwrap();
        assert!(empty.contains("203.0.113.114/32"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zapret2_release_unpacks_verifies_sha_and_preserves_user_lists() {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        let mut expected_sums = HashMap::new();
        for name in NEEDED_BIN {
            let body = format!("bin-{name}");
            expected_sums.insert(name.to_string(), sha256_hex(body.as_bytes()));
            zip.start_file(format!("zapret2-v1.0.7/binaries/windows-x86_64/{name}"), opts)
                .unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        for name in NEEDED_LUA {
            zip.start_file(format!("zapret2-v1.0.7/lua/{name}"), opts).unwrap();
            zip.write_all(b"-- lua").unwrap();
        }
        for name in NEEDED_FAKE {
            zip.start_file(format!("zapret2-v1.0.7/files/fake/{name}"), opts).unwrap();
            zip.write_all(b"\x16\x03\x01").unwrap();
        }
        // Unrelated platform binaries must be ignored.
        zip.start_file("zapret2-v1.0.7/binaries/linux-x86_64/nfqws2", opts)
            .unwrap();
        zip.write_all(b"elf").unwrap();
        let bytes = zip.finish().unwrap().into_inner();

        let dir = std::env::temp_dir().join(format!("kometfy-z2-unpack-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        std::fs::write(dir.join("lists").join("list-general-user.txt"), "mine.example\n").unwrap();

        // Tampered SHA must fail before writing.
        let mut bad_sums = expected_sums.clone();
        bad_sums.insert("winws2.exe".into(), "0".repeat(64));
        assert!(unpack(&bytes, &bad_sums, &dir, "v1.0.7").is_err());

        // Valid unpack succeeds and exposes all zapret2 strategies.
        unpack(&bytes, &expected_sums, &dir, "v1.0.7").unwrap();
        assert_eq!(version(&dir).as_deref(), Some("zapret2 v1.0.7"));
        assert_eq!(
            std::fs::read_to_string(dir.join("lists").join("list-general-user.txt")).unwrap(),
            "mine.example\n"
        );
        assert!(dir.join("lists").join("list-google.txt").is_file());
        assert!(!dir.join("bin").join("nfqws2").exists());
        let all = strategies(&dir, false);
        assert_eq!(all.len(), PRESETS.len());
        assert_eq!(all[0].name, "z2-fake-ts");

        // Removing a required Lua script marks install incomplete.
        std::fs::remove_file(dir.join("lua").join("zapret-antidpi.lua")).unwrap();
        assert_eq!(version(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_official_sha256sum_txt_for_win64() {
        let txt = "\
d7b7c17965b63647d89974686696d073b6776196c79fc510568339197f62470c  zapret2-v1.0.7/binaries/freebsd-x86_64/dvtws2
9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa  zapret2-v1.0.7/binaries/windows-x86_64/winws2.exe
16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0  zapret2-v1.0.7/binaries/windows-x86_64/WinDivert.dll
";
        let m = parse_win64_sha256sums(txt);
        assert_eq!(m.len(), 2);
        assert_eq!(
            m.get("winws2.exe").map(String::as_str),
            Some("9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa")
        );
    }

    #[test]
    fn picks_main_zapret2_zip_and_refuses_unverified_release() {
        let no_sum = serde_json::json!({
            "tag_name": "v1.0.7",
            "assets": [{"name": "zapret2-v1.0.7.zip", "browser_download_url": "u", "size": 100}]
        });
        assert!(pick(&no_sum).is_err());

        let ok = serde_json::json!({
            "tag_name": "v1.0.7",
            "assets": [
                {"name": "zapret2-v1.0.7-openwrt-embedded.tar.gz", "browser_download_url": "owrt", "size": 10},
                {"name": "zapret2-v1.0.7.zip", "browser_download_url": "main", "size": 20, "digest": "sha256:ABCD"},
                {"name": "sha256sum.txt", "browser_download_url": "sums", "size": 5}
            ]
        });
        let r = pick(&ok).unwrap();
        assert_eq!(r.tag, "v1.0.7");
        assert_eq!(r.url, "main");
        assert_eq!(r.sha256.as_deref(), Some("abcd"));
        assert_eq!(r.sha256sum_url.as_deref(), Some("sums"));
    }

    #[test]
    fn domains_are_cleaned() {
        assert_eq!(clean_domain(" https://Example.COM/path?q=1 ").as_deref(), Some("example.com"));
        assert_eq!(clean_domain("*.discord.gg").as_deref(), Some("discord.gg"));
        assert_eq!(clean_domain("not a domain"), None);
        assert_eq!(clean_domain("localhost"), None);
        assert_eq!(clean_domain("bad_char.com"), None);
    }

    #[test]
    fn the_hello_is_as_big_as_chromes_and_well_formed() {
        for _ in 0..20 {
            let h = client_hello("www.youtube.com");
            assert!(h.len() > 1500 && h.len() < 2000, "{}", h.len());
            assert_eq!(&h[..3], &[0x16, 3, 1]);
            assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
            assert_eq!(h[5], 1);
            assert!(h.windows(15).any(|w| w == b"www.youtube.com"));
            let at = h
                .windows(4)
                .position(|w| w == [0x11, 0xec, 0x04, 0xc0])
                .expect("the hybrid share");
            let key = &h[at + 4..at + 4 + 1152];
            for t in key.chunks(3) {
                let a = t[0] as u16 | ((t[1] as u16 & 0xf) << 8);
                let b = (t[1] as u16 >> 4) | ((t[2] as u16) << 4);
                assert!(a < 3329 && b < 3329);
            }
        }
    }

    #[test]
    fn probes_add_up_and_compare_youtube_first() {
        let a = Probe {
            youtube: 15,
            youtube_of: 15,
            discord: 3,
            discord_of: 12,
            sites: 0,
            sites_of: 6,
        };
        let b = Probe {
            youtube: 14,
            youtube_of: 15,
            discord: 12,
            discord_of: 12,
            sites: 6,
            sites_of: 6,
        };
        assert!(a.beats(&b) && !b.beats(&a));
        // A strategy that opens both YouTube and Discord must beat one with Discord 0/12.
        let yt_only = Probe {
            youtube: 15,
            youtube_of: 15,
            discord: 0,
            discord_of: 12,
            sites: 6,
            sites_of: 6,
        };
        assert!(b.beats(&yt_only) && !yt_only.beats(&b));
        assert!(!a.all() && !b.all());
        assert_eq!(a.plus(b).youtube, 29);
        assert!(Probe {
            youtube: 3,
            youtube_of: 3,
            ..Probe::default()
        }
        .all());
    }

    #[test]
    fn android_nfqws2_unpack_args_and_iptables_rules_work() {
        use std::io::Write;
        assert_eq!(android_nfqws2_arch("aarch64"), Some("android-arm64"));
        assert_eq!(android_nfqws2_arch("arm"), Some("android-arm"));
        assert_eq!(android_nfqws2_arch("x86_64"), Some("android-x86_64"));

        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        let nfq_bin = b"\x7fELF-nfqws2-arm64";
        zip.start_file("zapret2-v1.0.7/binaries/android-arm64/nfqws2", opts)
            .unwrap();
        zip.write_all(nfq_bin).unwrap();
        for name in NEEDED_LUA {
            zip.start_file(format!("zapret2-v1.0.7/lua/{name}"), opts).unwrap();
            zip.write_all(b"-- lua").unwrap();
        }
        for name in NEEDED_FAKE {
            zip.start_file(format!("zapret2-v1.0.7/files/fake/{name}"), opts).unwrap();
            zip.write_all(b"\x16\x03\x01").unwrap();
        }
        let bytes = zip.finish().unwrap().into_inner();

        let sums = HashMap::from([("nfqws2".to_string(), sha256_hex(nfq_bin))]);
        let dir = std::env::temp_dir().join(format!("kometfy-nfqws2-{}", uuid::Uuid::new_v4()));
        unpack_android_nfqws2(&bytes, "android-arm64", &sums, &dir, "v1.0.7").unwrap();
        assert!(dir.join("bin").join("nfqws2").is_file());
        assert!(dir.join("lua").join("zapret-auto.lua").is_file());

        let args = build_nfqws2_args("z2-circular", 200, true);
        assert_eq!(args[0], "--qnum=200");
        assert!(args.iter().all(|a| !a.starts_with("--wf-")), "nfqws2 must not receive WinDivert --wf-* flags");
        assert!(args.iter().any(|a| a.starts_with("--lua-desync=circular:")));

        let (setup, teardown) = nfqws2_iptables_rules(200, true);
        assert_eq!(setup.len(), teardown.len());
        assert!(setup.iter().all(|r| r.contains("--queue-num 200")));
        assert!(teardown.iter().all(|r| r.contains(" -D ")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The real official bol-van/zapret2 release: download, verify, unpack, and build strategies.
    #[test]
    fn linux_nfqws2_arch_and_nftables_rules_respect_exclusions() {
        assert_eq!(linux_nfqws2_arch("x86_64"), Some("linux-x86_64"));
        assert_eq!(linux_nfqws2_arch("aarch64"), Some("linux-arm64"));
        assert_eq!(linux_nfqws2_arch("armv7"), Some("linux-arm"));
        assert_eq!(linux_nfqws2_arch("mipsel"), Some("linux-mipsel"));
        assert_eq!(linux_nfqws2_arch("riscv64"), None);

        let nft = nfqws2_nftables_script(200, true);
        assert!(nft.contains("table inet kometfy_zapret"));
        assert!(nft.contains("0x40000000"));
        assert!(nft.contains("198.18.0.0/15"));
        assert!(nft.contains("queue num 200 bypass"));
        assert!(nft.contains("1024-65535"));
    }

    /// Needs the Internet: cargo test -p prism-connect zapret -- --ignored
    #[tokio::test]
    #[ignore]
    async fn the_real_release_unpacks_into_strategies() {
        let rel = latest(None).await.unwrap();
        let dl = download(&rel, None).await.unwrap();
        let dir = std::env::temp_dir().join(format!("kometfy-zapret2-test-{}", std::process::id()));
        unpack(&dl.zip, &dl.bin_sha256, &dir, &rel.tag).unwrap();
        write_user_lists(&dir, &["example.org".into()]).unwrap();
        assert_eq!(version(&dir).as_deref(), Some(format!("zapret2 {}", rel.tag).as_str()));
        let all = strategies(&dir, false);
        assert_eq!(all.len(), PRESETS.len());
        assert_eq!(all[0].name, "z2-fake-ts");
        assert!(all.iter().all(|s| s.args.iter().any(|a| a.starts_with("--wf-tcp-out="))));
        let user = std::fs::read_to_string(dir.join("lists").join("list-general-user.txt")).unwrap();
        assert!(user.contains("example.org"));
        // When running elevated, verify EVERY preset (standard + game filter) with real `winws2.exe --dry-run`.
        // Note: `winws2.exe` embeds a `requireAdministrator` manifest (Win32 error 740 when non-elevated).
        #[cfg(windows)]
        if crate::elevate::is_elevated() {
            for game in [false, true] {
                for strat in strategies(&dir, game) {
                    let out = std::process::Command::new(dir.join("bin").join("winws2.exe"))
                        .arg("--dry-run")
                        .args(&strat.args)
                        .current_dir(&dir)
                        .output()
                        .unwrap();
                    assert!(
                        out.status.success(),
                        "winws2.exe --dry-run failed for {} (game={game}): stdout={} stderr={}",
                        strat.name,
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr),
                    );
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
