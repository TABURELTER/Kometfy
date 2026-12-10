//! Download the mihomo core from its official GitHub release, verify it and install it.
//! Only ever started by the user (a button in the app); nothing is fetched in the background.

use std::{io::Read, path::PathBuf, time::Duration};

use futures_util::StreamExt;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    error::{Error, Result},
    mihomo,
    paths::Paths,
    util::write_atomic,
    xray,
};

const API: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const XRAY_API: &str = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
const WEB_LATEST_MIHOMO: &str = "https://github.com/MetaCubeX/mihomo/releases/latest";
const WEB_LATEST_XRAY: &str = "https://github.com/XTLS/Xray-core/releases/latest";
/// The platform build the app installs for Xray.
#[cfg(windows)]
const XRAY_ASSET: &str = "Xray-windows-64.zip";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const XRAY_ASSET: &str = "Xray-macos-arm64-v8a.zip";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const XRAY_ASSET: &str = "Xray-macos-64.zip";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const XRAY_ASSET: &str = "Xray-linux-64.zip";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const XRAY_ASSET: &str = "Xray-linux-arm64-v8a.zip";
#[cfg(all(target_os = "linux", target_arch = "arm"))]
const XRAY_ASSET: &str = "Xray-linux-arm32-v7a.zip";
#[cfg(all(target_os = "linux", target_arch = "mips"))]
const XRAY_ASSET: &str = "Xray-linux-mips32le.zip";
#[cfg(not(any(
    windows,
    all(target_os = "macos", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "arm", target_arch = "mips"))
)))]
const XRAY_ASSET: &str = "unsupported";

/// The two cores the app can download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Mihomo,
    Xray,
}
const GEO_BASE: &str = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest";
const MAX_CORE_BYTES: u64 = 120 * 1024 * 1024;
const MAX_APP_BYTES: u64 = 300 * 1024 * 1024;
const MAX_GEO_BYTES: u64 = 80 * 1024 * 1024;
const UA: &str = concat!("Kometfy/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub url: String,
    pub size: u64,
    /// Lowercase hex SHA-256 as published by GitHub for the asset.
    pub sha256: Option<String>,
}

/// mihomo's plain `amd64` build targets x86-64-v3 (AVX2, BMI2, FMA) and dies before printing a word on older
/// processors (2-core Celerons and Pentiums, early Core i): those take the `amd64-v1` build.
pub fn amd64_build() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("bmi2")
        && std::arch::is_x86_feature_detected!("fma")
    {
        return "amd64";
    }
    "amd64-v1"
}

/// `mihomo-windows-amd64-v1.19.33.zip` for `amd64`, `mihomo-windows-amd64-v1-v1.19.33.zip` for `amd64-v1`; never the
/// `-compatible` or `-goNNN` builds.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_plain_windows(name: &str, arch: &str) -> bool {
    let prefix = format!("mihomo-windows-{arch}-v");
    let Some(ver) = name.strip_prefix(&prefix).and_then(|r| r.strip_suffix(".zip")) else {
        return false;
    };
    ver.chars().next().is_some_and(|c| c.is_ascii_digit()) && ver.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Pick the right platform asset out of the GitHub "latest release" JSON.
pub fn pick_asset(release: &Value) -> Option<Release> {
    #[cfg(windows)]
    return pick(release, |n| is_plain_windows(n, amd64_build()));
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return pick(release, |n| is_plain_macos(n, "arm64"));
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    return pick(release, |n| is_plain_macos(n, amd64_build()));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return pick(release, |n| is_plain_linux(n, amd64_build()));
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    return pick(release, |n| is_plain_linux(n, "arm64"));
    #[cfg(all(target_os = "linux", target_arch = "arm"))]
    return pick(release, |n| is_plain_linux(n, "armv7"));
    #[cfg(all(target_os = "linux", target_arch = "mips"))]
    return pick(release, |n| is_plain_linux(n, "mipsle-softfloat"));
    #[allow(unreachable_code)]
    {
        let _ = release;
        None
    }
}

#[cfg(any(test, target_os = "macos"))]
fn is_plain_macos(name: &str, arch: &str) -> bool {
    let prefix = format!("mihomo-darwin-{arch}-v");
    name.strip_prefix(&prefix).and_then(|s| s.strip_suffix(".gz"))
        .is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

#[cfg(any(test, target_os = "linux"))]
fn is_plain_linux(name: &str, arch: &str) -> bool {
    let prefix = format!("mihomo-linux-{arch}-v");
    name.strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(".gz"))
        .is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// Same for Xray: `Xray-windows-64.zip`, not the 32-bit, ARM or `.dgst` files.
pub fn pick_xray_asset(release: &Value) -> Option<Release> {
    pick(release, |n| n == XRAY_ASSET)
}

fn pick(release: &Value, wanted: impl Fn(&str) -> bool) -> Option<Release> {
    let tag = release.get("tag_name")?.as_str()?.to_string();
    let asset = release
        .get("assets")?
        .as_array()?
        .iter()
        .find(|a| a.get("name").and_then(Value::as_str).is_some_and(&wanted))?;
    Some(Release {
        tag,
        url: asset.get("browser_download_url")?.as_str()?.to_string(),
        size: asset.get("size").and_then(Value::as_u64).unwrap_or(0),
        sha256: asset
            .get("digest")
            .and_then(Value::as_str)
            .and_then(|d| d.strip_prefix("sha256:"))
            .map(str::to_lowercase),
    })
}

/// A client for GitHub: our user agent (GitHub refuses requests without one), direct or through `proxy`.
pub(crate) fn client(proxy: Option<&str>) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .user_agent(UA)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300));
    b = match proxy {
        Some(p) => b.proxy(reqwest::Proxy::all(p)?),
        None => b.no_proxy(),
    };
    Ok(b.build()?)
}

pub async fn latest(proxy: Option<&str>) -> Result<Release> {
    latest_of(Kind::Mihomo, proxy).await
}

pub async fn latest_of(kind: Kind, proxy: Option<&str>) -> Result<Release> {
    let (api, name) = match kind {
        Kind::Mihomo => (API, "mihomo"),
        Kind::Xray => (XRAY_API, "Xray"),
    };
    let api_err = match client(proxy)?
        .get(api)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let json: Value = resp.json().await?;
            let found = match kind {
                Kind::Mihomo => pick_asset(&json),
                Kind::Xray => pick_xray_asset(&json),
            };
            return found
                .ok_or_else(|| Error::msg(format!("the latest {name} release has no build for this platform")));
        }
        Ok(resp) => Error::msg(format!("GitHub answered {}", resp.status())),
        Err(e) => Error::from(e),
    };
    // Unauthenticated api.github.com is strictly rate-limited (60 req/hr per IP), so users on shared ISP
    // CGNAT / VPN IPs frequently hit 403 Forbidden. Fall back to the web /releases/latest redirect, which
    // has no API rate limit and deterministically names the exact release tag and asset URL.
    latest_via_redirect(kind, proxy).await.or(Err(api_err))
}

fn tag_from_redirect_url(url: &str) -> Option<String> {
    let (_, tail) = url.split_once("/releases/tag/")?;
    let tag = tail.split(['?', '#', '/']).next()?.trim();
    (!tag.is_empty()).then(|| tag.to_string())
}

fn release_from_tag(kind: Kind, tag: &str) -> Option<Release> {
    let (repo, asset) = match kind {
        Kind::Mihomo => {
            let file = if cfg!(windows) {
                format!("mihomo-windows-{}-{tag}.zip", amd64_build())
            } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                format!("mihomo-darwin-arm64-{tag}.gz")
            } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
                format!("mihomo-darwin-{}-{tag}.gz", amd64_build())
            } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                format!("mihomo-linux-{}-{tag}.gz", amd64_build())
            } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
                format!("mihomo-linux-arm64-{tag}.gz")
            } else if cfg!(all(target_os = "linux", target_arch = "arm")) {
                format!("mihomo-linux-armv7-{tag}.gz")
            } else if cfg!(all(target_os = "linux", target_arch = "mips")) {
                format!("mihomo-linux-mipsle-softfloat-{tag}.gz")
            } else {
                return None;
            };
            ("MetaCubeX/mihomo", file)
        }
        Kind::Xray => {
            if XRAY_ASSET == "unsupported" {
                return None;
            }
            ("XTLS/Xray-core", XRAY_ASSET.to_string())
        }
    };
    Some(Release {
        tag: tag.to_string(),
        url: format!("https://github.com/{repo}/releases/download/{tag}/{asset}"),
        size: 0,
        sha256: None,
    })
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_dgst_sha256(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("SHA2-256")
            .or_else(|| trimmed.strip_prefix("SHA256")) else { continue };
        // Handle both `SHA2-256= <hex>` and `SHA2-256(file)= <hex>` formats.
        let Some((_, rhs)) = rest.split_once('=') else { continue };
        let hex = rhs.trim().to_ascii_lowercase();
        if is_valid_sha256(&hex) {
            return Some(hex);
        }
    }
    None
}

fn parse_expanded_assets_sha256(html: &str, asset_name: &str) -> Option<String> {
    let needle = format!("/{asset_name}\"");
    let pos = html.find(&needle).or_else(|| html.find(&format!("/{asset_name}'")))?;
    let tail = &html[pos..];
    let block = tail.split_once("</li>").map_or(tail, |(before, _)| before);
    let (_, after_prefix) = block.split_once("sha256:")?;
    let hex: String = after_prefix
        .bytes()
        .take_while(|b| b.is_ascii_hexdigit())
        .map(|b| (b as char).to_ascii_lowercase())
        .collect();
    is_valid_sha256(&hex).then_some(hex)
}

async fn resolve_redirect_sha256(kind: Kind, tag: &str, asset_url: &str, proxy: Option<&str>) -> Result<String> {
    let parsed = match kind {
        Kind::Xray => {
            let bytes = fetch(&format!("{asset_url}.dgst"), proxy, 64 * 1024, &|_, _| {}).await?;
            parse_dgst_sha256(&String::from_utf8_lossy(&bytes))
        }
        Kind::Mihomo => {
            let asset_name = asset_url
                .rsplit('/')
                .next()
                .ok_or_else(|| Error::msg("invalid mihomo release URL"))?;
            let url = format!("https://github.com/MetaCubeX/mihomo/releases/expanded_assets/{tag}");
            let bytes = fetch(&url, proxy, 2 * 1024 * 1024, &|_, _| {}).await?;
            parse_expanded_assets_sha256(&String::from_utf8_lossy(&bytes), asset_name)
        }
    };
    parsed.ok_or_else(|| Error::msg("could not retrieve SHA-256 checksum for the release; refusing to install"))
}

async fn latest_via_redirect(kind: Kind, proxy: Option<&str>) -> Result<Release> {
    let latest_url = match kind {
        Kind::Mihomo => WEB_LATEST_MIHOMO,
        Kind::Xray => WEB_LATEST_XRAY,
    };
    let mut b = reqwest::Client::builder()
        .user_agent(UA)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none());
    b = match proxy {
        Some(p) => b.proxy(reqwest::Proxy::all(p)?),
        None => b.no_proxy(),
    };
    let resp = b.build()?.head(latest_url).send().await?;
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Error::msg("GitHub latest redirect had no Location header"))?;
    let tag = tag_from_redirect_url(location)
        .ok_or_else(|| Error::msg(format!("unexpected GitHub release redirect: {location}")))?;
    let mut rel = release_from_tag(kind, &tag)
        .ok_or_else(|| Error::msg("the latest release has no build for this platform"))?;
    rel.sha256 = Some(resolve_redirect_sha256(kind, &tag, &rel.url, proxy).await?);
    Ok(rel)
}

/// A release of the app itself, as the Tauri updater's `latest.json` announces it.
#[derive(Debug, Clone, Serialize)]
pub struct AppRelease {
    pub version: String,
    pub notes: String,
    /// The installers by platform key (`windows-x86_64`, `macos-dmg`, `android-apk`): the address and the minisign
    /// signature, which the app checks against its updater key before it opens the file.
    #[serde(skip)]
    pub files: std::collections::BTreeMap<String, (String, String)>,
}

/// Reads a `latest.json` (`{"version": "0.2.6", "notes": "…", "platforms": {…}}`).
pub async fn app_release(url: &str, proxy: Option<&str>) -> Result<AppRelease> {
    let resp = client(proxy)?.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(Error::msg(format!("{url} answered {}", resp.status())));
    }
    parse_app_release(&resp.json().await?)
}

fn parse_app_release(json: &Value) -> Result<AppRelease> {
    let version = json["version"].as_str().unwrap_or_default().trim().trim_start_matches('v').to_string();
    if version.is_empty() {
        return Err(Error::msg("latest.json has no version"));
    }
    let files = json["platforms"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), (v["url"].as_str()?.to_string(), v["signature"].as_str()?.to_string()))))
        .collect();
    Ok(AppRelease { version, notes: json["notes"].as_str().unwrap_or_default().trim().to_string(), files })
}

/// An installer of the app (a DMG, an APK); the caller checks its signature.
pub async fn download_app(url: &str, proxy: Option<&str>, progress: &(dyn Fn(u64, u64) + Send + Sync)) -> Result<Vec<u8>> {
    fetch(url, proxy, MAX_APP_BYTES, progress).await
}

/// `v1.19.34` is newer than `v1.19.33`. A version that is not a plain number list (an alpha
/// build) is never reported as outdated: whoever runs it chose it.
pub fn is_newer(installed: &str, latest: &str) -> bool {
    fn nums(v: &str) -> Option<Vec<u32>> {
        v.trim().trim_start_matches('v').split('.').map(|p| p.parse().ok()).collect()
    }
    match (nums(installed), nums(latest)) {
        (Some(a), Some(b)) => b > a,
        _ => false,
    }
}

async fn fetch(url: &str, proxy: Option<&str>, limit: u64, progress: &(dyn Fn(u64, u64) + Send + Sync)) -> Result<Vec<u8>> {
    let resp = client(proxy)?.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(Error::msg(format!("download failed: {}", resp.status())));
    }
    let total = resp.content_length().unwrap_or(0);
    if total > limit {
        return Err(Error::msg("the file is larger than expected, refusing to download it"));
    }
    let mut out = Vec::with_capacity(total as usize);
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
        if out.len() as u64 > limit {
            return Err(Error::msg("the file is larger than expected, refusing to download it"));
        }
        progress(out.len() as u64, total);
    }
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Download the release archive and check it against the published SHA-256 digest on all platforms.
pub async fn download(rel: &Release, proxy: Option<&str>, progress: impl Fn(u64, u64) + Send + Sync) -> Result<Vec<u8>> {
    let Some(want) = rel.sha256.as_deref().filter(|s| is_valid_sha256(s)) else {
        return Err(Error::msg("the release has no valid SHA-256 checksum; refusing to install"));
    };
    let bytes = fetch(&rel.url, proxy, MAX_CORE_BYTES, &progress).await?;
    let got = sha256_hex(&bytes);
    if got != want {
        return Err(Error::msg("the downloaded core does not match its published checksum, nothing was installed"));
    }
    Ok(bytes)
}

/// Extract the platform executable from a `.gz` (macOS/Linux mihomo) or `.zip` (Windows / Xray).
pub fn extract_exe(zip_bytes: &[u8]) -> Result<Vec<u8>> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if zip_bytes.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = flate2::read::GzDecoder::new(zip_bytes).take(MAX_CORE_BYTES * 2 + 1);
        let mut buf = Vec::new();
        decoder.read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_CORE_BYTES * 2 { return Err(Error::msg("expanded core is too large")); }
        return Ok(buf);
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).map_err(|e| Error::msg(format!("bad zip: {e}")))?;
    for i in 0..archive.len() {
        let f = archive.by_index(i).map_err(|e| Error::msg(format!("bad zip: {e}")))?;
        let name = f.name().map_err(|e| Error::msg(format!("bad zip: {e}")))?.to_lowercase();
        let wanted = if cfg!(windows) {
            name.ends_with(".exe")
        } else {
            name == "xray" || name == "mihomo"
        };
        if wanted && f.size() < MAX_CORE_BYTES * 2 {
            let mut buf = Vec::with_capacity(f.size() as usize);
            f.take(MAX_CORE_BYTES * 2 + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > MAX_CORE_BYTES * 2 { return Err(Error::msg("expanded core is too large")); }
            return Ok(buf);
        }
    }
    Err(Error::msg("the archive does not contain the expected executable"))
}

fn valid_executable(exe: &[u8]) -> bool {
    if exe.len() < 1024 * 1024 { return false; }
    #[cfg(windows)]
    return exe.starts_with(b"MZ");
    #[cfg(target_os = "macos")]
    return exe.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]);
    #[cfg(target_os = "linux")]
    return exe.starts_with(b"\x7fELF");
    #[allow(unreachable_code)]
    false
}

fn make_executable(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Put the executable in the app's core folder, but only if it really is mihomo.
pub fn install(paths: &Paths, exe: &[u8]) -> Result<PathBuf> {
    if !valid_executable(exe) {
        return Err(Error::msg("the downloaded file is not a valid platform executable"));
    }
    std::fs::create_dir_all(paths.core_dir())?;
    let part = paths.core_dir().join("mihomo.exe.part");
    std::fs::write(&part, exe)?;
    make_executable(&part)?;
    let Some(version) = mihomo::version(&part) else {
        let _ = std::fs::remove_file(&part);
        return Err(Error::msg("the downloaded file does not look like mihomo, nothing was installed"));
    };
    let dst = paths.core_bin();
    std::fs::rename(&part, &dst)?;
    write_atomic(&paths.core_dir().join("core-version.txt"), version.as_bytes())?;
    Ok(dst)
}

/// Put `xray.exe` in the app's own folder, but only if it really is Xray.
pub fn install_xray(paths: &Paths, exe: &[u8]) -> Result<PathBuf> {
    if !valid_executable(exe) {
        return Err(Error::msg("the downloaded file is not a valid platform executable"));
    }
    std::fs::create_dir_all(paths.xray_dir())?;
    let dst = paths.xray_bin();
    let part = dst.with_extension("exe.part");
    std::fs::write(&part, exe)?;
    make_executable(&part)?;
    let Some(version) = xray::version(&part) else {
        let _ = std::fs::remove_file(&part);
        return Err(Error::msg("the downloaded file does not look like Xray, nothing was installed"));
    };
    std::fs::rename(&part, &dst)?;
    write_atomic(&paths.xray_dir().join("core-version.txt"), version.as_bytes())?;
    Ok(dst)
}

/// Best effort: the geo databases mihomo wants next to its config. Returns the names that failed.
pub async fn download_geodata(paths: &Paths, proxy: Option<&str>) -> Vec<String> {
    let mut failed = Vec::new();
    for (remote, local) in [("geoip.dat", "geoip.dat"), ("geosite.dat", "geosite.dat"), ("country.mmdb", "Country.mmdb")] {
        let dst = paths.runtime_dir().join(local);
        if dst.is_file() {
            continue;
        }
        let ok = match fetch(&format!("{GEO_BASE}/{remote}"), proxy, MAX_GEO_BYTES, &|_, _| {}).await {
            Ok(b) if b.len() > 1024 => write_atomic(&dst, &b).is_ok(),
            _ => false,
        };
        if !ok {
            failed.push(local.to_string());
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    #[test]
    fn latest_json_gives_the_version_and_the_signed_installers() {
        let j = serde_json::json!({
            "version": "v0.2.6", "notes": " New window ",
            "platforms": {
                "windows-x86_64": {"signature": "c2ln", "url": "https://x/setup.exe"},
                "android-apk": {"signature": "YXBr", "url": "https://x/app.apk"},
                "broken": {"url": "https://x/no-signature"}
            }
        });
        let r = super::parse_app_release(&j).unwrap();
        assert_eq!((r.version.as_str(), r.notes.as_str()), ("0.2.6", "New window"));
        assert_eq!(r.files["android-apk"], ("https://x/app.apk".to_string(), "YXBr".to_string()));
        assert!(r.files.contains_key("windows-x86_64") && !r.files.contains_key("broken"));
        assert!(super::parse_app_release(&serde_json::json!({"notes": "x"})).is_err());
    }

    use super::*;
    #[cfg(windows)]
    use serde_json::json;
    #[cfg(windows)]
    use std::io::Write;

    #[cfg(windows)]
    #[test]
    fn picks_the_plain_windows_build() {
        let rel = json!({
            "tag_name": "v1.19.33",
            "assets": [
                {"name": "mihomo-linux-amd64-v1.19.33.gz", "browser_download_url": "https://x/linux", "size": 1},
                {"name": "mihomo-windows-amd64-compatible-v1.19.33.zip", "browser_download_url": "https://x/compat", "size": 2},
                {"name": "mihomo-windows-amd64-v3-v1.19.33.zip", "browser_download_url": "https://x/v3", "size": 3},
                {"name": "mihomo-windows-amd64-go120-v1.19.33.zip", "browser_download_url": "https://x/go120", "size": 4},
                {"name": "mihomo-windows-amd64-v1.19.33.zip", "browser_download_url": "https://x/ok", "size": 13_000_000, "digest": "sha256:ABCDEF"},
                {"name": "mihomo-windows-amd64-v1-go120-v1.19.33.zip", "browser_download_url": "https://x/v1go", "size": 5},
                {"name": "mihomo-windows-amd64-v1-v1.19.33.zip", "browser_download_url": "https://x/v1", "size": 13_000_001, "digest": "sha256:FEDCBA"},
            ]
        });
        // this machine's processor decides between the v3 build and the v1 one
        let r = pick_asset(&rel).unwrap();
        assert_eq!(r.tag, "v1.19.33");
        let (url, sha) = if amd64_build() == "amd64" { ("https://x/ok", "abcdef") } else { ("https://x/v1", "fedcba") };
        assert_eq!(r.url, url);
        assert_eq!(r.sha256.as_deref(), Some(sha));
        assert!(pick_asset(&json!({"tag_name": "v1", "assets": []})).is_none());
    }

    #[test]
    fn an_old_processor_gets_the_v1_build() {
        assert!(is_plain_windows("mihomo-windows-amd64-v1.19.33.zip", "amd64"));
        assert!(!is_plain_windows("mihomo-windows-amd64-v1-v1.19.33.zip", "amd64"));
        assert!(is_plain_windows("mihomo-windows-amd64-v1-v1.19.33.zip", "amd64-v1"));
        assert!(!is_plain_windows("mihomo-windows-amd64-v1-go120-v1.19.33.zip", "amd64-v1"));
        assert!(!is_plain_windows("mihomo-windows-amd64-compatible-v1.19.33.zip", "amd64-v1"));
    }

    #[cfg(windows)]
    #[test]
    fn picks_the_xray_windows_x64_zip() {
        let rel = json!({
            "tag_name": "v26.10.31",
            "assets": [
                {"name": "Xray-windows-32.zip", "browser_download_url": "https://x/32", "size": 1},
                {"name": "Xray-windows-64.zip.dgst", "browser_download_url": "https://x/dgst", "size": 299},
                {"name": "Xray-windows-arm64-v8a.zip", "browser_download_url": "https://x/arm", "size": 2},
                {"name": "Xray-windows-64.zip", "browser_download_url": "https://x/64", "size": 16_623_726,
                 "digest": "sha256:2E04A9995A6F2AD1B28C0BB25C708ECB2695E43A1C9C7889C4B6AC2B48CF7A6A"},
            ]
        });
        let r = pick_xray_asset(&rel).unwrap();
        assert_eq!((r.tag.as_str(), r.url.as_str()), ("v26.10.31", "https://x/64"));
        assert_eq!(r.sha256.as_deref(), Some("2e04a9995a6f2ad1b28c0bb25c708ecb2695e43a1c9c7889c4b6ac2b48cf7a6a"));
        assert!(pick_asset(&rel).is_none(), "an Xray release has no mihomo build");
    }

    #[test]
    fn newer_means_a_bigger_number() {
        assert!(is_newer("v1.19.33", "v1.19.34"));
        assert!(is_newer("v26.9.30", "v26.10.31"));
        assert!(!is_newer("v26.10.31", "v26.10.31"));
        assert!(!is_newer("v1.20.0", "v1.19.99"));
        assert!(!is_newer("alpha-abc123", "v1.19.34"), "an alpha build is the user's choice");
    }

    #[test]
    fn a_program_that_is_not_xray_is_never_installed() {
        let dir = std::env::temp_dir().join(format!("prism-coredl-xray-{}", std::process::id()));
        let paths = Paths::new(dir.clone());
        paths.ensure().unwrap();
        assert!(install_xray(&paths, b"MZ tiny").is_err());
        let mut big = vec![0u8; 2 * 1024 * 1024];
        big[0] = b'M';
        big[1] = b'Z';
        assert!(install_xray(&paths, &big).is_err());
        assert!(!paths.xray_bin().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(windows)]
    #[test]
    fn extracts_the_exe_from_a_zip() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("README.txt", opts).unwrap();
            z.write_all(b"hi").unwrap();
            z.start_file("mihomo-windows-amd64.exe", opts).unwrap();
            z.write_all(b"MZ-fake-binary").unwrap();
            z.finish().unwrap();
        }
        assert_eq!(extract_exe(buf.get_ref()).unwrap(), b"MZ-fake-binary");
        assert!(extract_exe(b"not a zip").is_err());
    }

    #[test]
    fn junk_is_never_installed() {
        let dir = std::env::temp_dir().join(format!("prism-coredl-{}", std::process::id()));
        let paths = Paths::new(dir.clone());
        paths.ensure().unwrap();
        assert!(install(&paths, b"MZ tiny").is_err());
        let mut big = vec![0u8; 2 * 1024 * 1024];
        big[0] = b'M';
        big[1] = b'Z';
        assert!(install(&paths, &big).is_err(), "a program that is not mihomo must be rejected");
        assert!(!paths.core_bin().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn matches_only_plain_macos_assets() {
        assert!(is_plain_macos("mihomo-darwin-arm64-v1.19.33.gz", "arm64"));
        assert!(is_plain_macos("mihomo-darwin-amd64-v1.19.33.gz", "amd64"));
        assert!(!is_plain_macos("mihomo-darwin-arm64-go124-v1.19.33.gz", "arm64"));
        assert!(!is_plain_macos("mihomo-darwin-amd64-v3-v1.19.33.gz", "amd64"));
    }

    #[test]
    fn matches_only_plain_linux_assets() {
        assert!(is_plain_linux("mihomo-linux-amd64-v1.19.33.gz", "amd64"));
        assert!(is_plain_linux("mihomo-linux-arm64-v1.19.33.gz", "arm64"));
        assert!(is_plain_linux("mihomo-linux-armv7-v1.19.33.gz", "armv7"));
        assert!(is_plain_linux("mihomo-linux-mipsle-softfloat-v1.19.33.gz", "mipsle-softfloat"));
        assert!(!is_plain_linux("mihomo-linux-amd64-compatible-v1.19.33.gz", "amd64"));
        assert!(!is_plain_linux("mihomo-linux-amd64-v3-v1.19.33.gz", "amd64"));
        assert!(!is_plain_linux("mihomo-linux-amd64-go120-v1.19.33.gz", "amd64"));
    }

    #[test]
    fn redirect_fallback_extracts_tag_and_asset_url() {
        assert_eq!(
            tag_from_redirect_url("https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34").as_deref(),
            Some("v1.19.34")
        );
        assert_eq!(
            tag_from_redirect_url("https://github.com/XTLS/Xray-core/releases/tag/v26.11.9?foo=1").as_deref(),
            Some("v26.11.9")
        );
        #[cfg(any(windows, target_os = "macos"))]
        {
            let r = release_from_tag(Kind::Mihomo, "v1.19.34").expect("desktop release");
            assert_eq!(r.tag, "v1.19.34");
            assert!(r.url.starts_with("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-"));
        }
    }

    #[tokio::test]
    async fn download_refuses_missing_or_malformed_sha256() {
        let none_rel = Release {
            tag: "v1.19.34".into(),
            url: "https://127.0.0.1:1/never-fetched".into(),
            size: 100,
            sha256: None,
        };
        let err = download(&none_rel, None, |_, _| {}).await.unwrap_err().to_string();
        assert!(err.contains("SHA-256"), "unexpected error: {err}");

        let short_rel = Release { sha256: Some("abcdef".into()), ..none_rel };
        let err = download(&short_rel, None, |_, _| {}).await.unwrap_err().to_string();
        assert!(err.contains("SHA-256"), "unexpected error: {err}");
    }

    #[test]
    fn parses_xray_dgst_sha256() {
        let dgst = "MD5= d41d8cd98f00b204e9800998ecf8427e\nSHA2-256= 2E04A9995A6F2AD1B28C0BB25C708ECB2695E43A1C9C7889C4B6AC2B48CF7A6A\n";
        assert_eq!(
            parse_dgst_sha256(dgst).as_deref(),
            Some("2e04a9995a6f2ad1b28c0bb25c708ecb2695e43a1c9c7889c4b6ac2b48cf7a6a")
        );
        let openssl = "SHA2-256(Xray-windows-64.zip)= BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD\n";
        assert_eq!(
            parse_dgst_sha256(openssl).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(parse_dgst_sha256("SHA2-256= tooshort\n").is_none());
    }

    #[test]
    fn parses_github_expanded_assets_sha256() {
        let html = r#"
        <ul>
          <li>
            <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v1.19.34.gz">other</a>
            <span>sha256:1111111111111111111111111111111111111111111111111111111111111111</span>
          </li>
          <li>
            <a href="/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-v1.19.34.zip">win</a>
            <clipboard-copy value="sha256:AABBCCDD00112233445566778899AABBCCDDEEFF00112233445566778899AABB"></clipboard-copy>
          </li>
        </ul>"#;
        assert_eq!(
            parse_expanded_assets_sha256(html, "mihomo-windows-amd64-v1.19.34.zip").as_deref(),
            Some("aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb")
        );
        assert!(parse_expanded_assets_sha256(html, "missing.zip").is_none());
    }
}
