//! Identity of this PC for subscription providers (the HWID device limit of Remnawave, Happ, v2RayTun).
//!
//! The provider gets a stable id for this installation of Windows and nothing else about the
//! machine but the OS version and the model name. The id is a hash with an app-specific salt, so the
//! Windows `MachineGuid` itself is never sent and the id cannot be matched against other programs'.

use serde::Serialize;
use sha2::{Digest, Sha256};
#[cfg(windows)]
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

const SALT: &str = "prismroute-hwid-v1:";

#[derive(Debug, Clone, Serialize)]
pub struct Device {
    /// 32 hex characters (providers accept `[a-zA-Z0-9=-]{10,64}`).
    pub hwid: String,
    pub os: &'static str,
    /// `10.0.26300`
    pub os_version: String,
    /// Maker and product name from the BIOS, `ASUS TUF Gaming A15`. Empty when unknown.
    pub model: String,
}

/// The device's memory in whole gigabytes, rounded (a size class, not the exact amount), or None when unknown.
pub fn ram_gb() -> Option<u32> {
    total_ram().map(|bytes| ((bytes as f64) / 1_073_741_824.0).round().max(1.0) as u32)
}

#[cfg(windows)]
fn total_ram() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{K32GetPerformanceInfo, PERFORMANCE_INFORMATION};
    let mut p: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
    let cb = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    p.cb = cb;
    (unsafe { K32GetPerformanceInfo(&mut p, cb) } != 0).then(|| p.PhysicalTotal as u64 * p.PageSize as u64)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn total_ram() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = text.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
    Some(kb * 1024)
}

#[cfg(target_os = "macos")]
fn total_ram() -> Option<u64> {
    let mut bytes: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let ok = unsafe { libc::sysctlbyname(c"hw.memsize".as_ptr(), &mut bytes as *mut u64 as *mut libc::c_void, &mut len, std::ptr::null_mut(), 0) } == 0;
    ok.then_some(bytes)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android", target_os = "macos")))]
fn total_ram() -> Option<u64> {
    None
}

#[cfg(windows)]
fn reg_string(path: &str, name: &str) -> Option<String> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(path)
        .ok()?
        .get_value::<String, _>(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[cfg(windows)]
fn reg_dword(path: &str, name: &str) -> Option<u32> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path).ok()?.get_value::<u32, _>(name).ok()
}

/// Stable id for one seed string; the seed is the Windows machine GUID.
pub fn derive_hwid(seed: &str) -> String {
    let digest = Sha256::digest(format!("{SALT}{}", seed.trim().to_lowercase()).as_bytes());
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// Header values must be plain visible ASCII.
#[cfg_attr(not(any(windows, target_os = "macos", target_os = "android", test)), allow(dead_code))]
fn header_safe(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(windows)]
fn machine_seed() -> String {
    reg_string(r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")
        // a Windows without the value is very rare; the computer name is stable enough then
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "unknown-machine".into())
}

pub fn hwid() -> String {
    derive_hwid(&machine_seed())
}

#[cfg(windows)]
pub fn info() -> Device {
    let nt = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let major = reg_dword(nt, "CurrentMajorVersionNumber").unwrap_or(10);
    let minor = reg_dword(nt, "CurrentMinorVersionNumber").unwrap_or(0);
    let build = reg_string(nt, "CurrentBuildNumber").unwrap_or_else(|| "0".into());
    let bios = r"HARDWARE\DESCRIPTION\System\BIOS";
    let maker = reg_string(bios, "SystemManufacturer").unwrap_or_default();
    let product = reg_string(bios, "SystemProductName").unwrap_or_default();
    // "System manufacturer / System Product Name" is what boards without a vendor profile report
    let junk = |s: &str| s.is_empty() || s.eq_ignore_ascii_case("system manufacturer") || s.eq_ignore_ascii_case("system product name") || s.eq_ignore_ascii_case("to be filled by o.e.m.");
    let model = [maker, product]
        .into_iter()
        .filter(|p| !junk(p))
        .collect::<Vec<_>>()
        .join(" ");
    Device {
        hwid: hwid(),
        os: "Windows",
        os_version: format!("{major}.{minor}.{build}"),
        model: header_safe(&model, 64),
    }
}

#[cfg(target_os = "macos")]
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program).args(args).output().ok()?;
    if !output.status.success() { return None; }
    let value = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if value.is_empty() { None } else { Some(value) }
}

#[cfg(target_os = "macos")]
fn machine_seed() -> String {
    use std::sync::OnceLock;
    static SEED: OnceLock<String> = OnceLock::new();
    SEED.get_or_init(|| {
        command_output("/usr/sbin/ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])
            .and_then(|s| s.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                if key.trim() != "\"IOPlatformUUID\"" { return None; }
                let value = value.trim().trim_matches('"');
                (!value.is_empty()).then(|| value.to_owned())
            }))
            .or_else(|| command_output("/usr/sbin/scutil", &["--get", "LocalHostName"]))
            .unwrap_or_else(|| "unknown-machine".into())
    }).clone()
}

#[cfg(target_os = "macos")]
pub fn info() -> Device {
    Device {
        hwid: hwid(),
        os: "macOS",
        os_version: command_output("/usr/bin/sw_vers", &["-productVersion"]).unwrap_or_default(),
        model: header_safe(&command_output("/usr/sbin/sysctl", &["-n", "hw.model"]).unwrap_or_default(), 64),
    }
}

/// What the Android app knows and this crate cannot read: the system's id for this app on this device
/// (`Settings.Secure.ANDROID_ID`), the Android version and the maker and model.
#[cfg(target_os = "android")]
static ANDROID: std::sync::OnceLock<(String, String, String)> = std::sync::OnceLock::new();

/// Called once by the Android app at start, before any subscription is fetched. Without it every
/// Android device would send the same id.
#[cfg(target_os = "android")]
pub fn set_android(id: &str, os_version: &str, model: &str) {
    let _ = ANDROID.set((id.trim().to_string(), header_safe(os_version, 32), header_safe(model, 64)));
}

#[cfg(target_os = "android")]
fn machine_seed() -> String {
    ANDROID
        .get()
        .map(|(id, _, _)| id.clone())
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| "unknown-machine".into())
}

#[cfg(target_os = "android")]
pub fn info() -> Device {
    let (_, os_version, model) = ANDROID.get().cloned().unwrap_or_default();
    Device { hwid: hwid(), os: "Android", os_version, model }
}

/// Linux & OpenWrt: read `/etc/machine-id` (or fall back to router LAN MAC / hostname on OpenWrt).
#[cfg(not(any(windows, target_os = "macos", target_os = "android")))]
fn machine_seed() -> String {
    ["/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/net/br-lan/address", "/sys/class/net/eth0/address", "/etc/hostname"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-machine".into())
}

/// Parse `/etc/os-release` into `(is_openwrt, version_string)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_os_release(text: &str) -> (bool, String) {
    let mut id = String::new();
    let mut name = String::new();
    let mut version_id = String::new();
    let mut pretty = String::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match k.trim() {
            "ID" => id = val,
            "NAME" => name = val,
            "VERSION_ID" => version_id = val,
            "PRETTY_NAME" => pretty = val,
            _ => {}
        }
    }
    let is_openwrt = id.eq_ignore_ascii_case("openwrt") || name.to_ascii_lowercase().contains("openwrt");
    let ver = if !pretty.is_empty() {
        pretty
    } else if !name.is_empty() && !version_id.is_empty() {
        format!("{name} {version_id}")
    } else {
        version_id
    };
    (is_openwrt, header_safe(&ver, 48))
}

/// Clean a raw Linux DMI / device-tree model string.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn clean_linux_model(raw: &str) -> String {
    let cleaned = raw.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    let low = cleaned.to_ascii_lowercase();
    if cleaned.is_empty()
        || low.contains("to be filled by o.e.m.")
        || low == "default string"
        || low == "system product name"
    {
        return String::new();
    }
    header_safe(cleaned, 64)
}

/// True when running on an OpenWrt router (`/etc/openwrt_release` or `ID=openwrt` in `/etc/os-release`).
pub fn is_openwrt() -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::path::Path::new("/etc/openwrt_release").is_file() {
            return true;
        }
        if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
            return parse_linux_os_release(&text).0;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "android")))]
pub fn info() -> Device {
    let (is_wrt, os_version) = std::fs::read_to_string("/etc/os-release")
        .ok()
        .map(|s| parse_linux_os_release(&s))
        .unwrap_or_else(|| (std::path::Path::new("/etc/openwrt_release").is_file(), String::new()));
    let model = std::fs::read_to_string("/proc/device-tree/model")
        .ok()
        .map(|s| clean_linux_model(&s))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let vendor = std::fs::read_to_string("/sys/devices/virtual/dmi/id/sys_vendor")
                .ok()
                .map(|s| clean_linux_model(&s))
                .unwrap_or_default();
            let prod = std::fs::read_to_string("/sys/devices/virtual/dmi/id/product_name")
                .ok()
                .map(|s| clean_linux_model(&s))
                .unwrap_or_default();
            let combined = [vendor, prod]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            (!combined.is_empty()).then(|| header_safe(&combined, 64))
        })
        .unwrap_or_default();
    Device {
        hwid: hwid(),
        os: if is_wrt { "OpenWrt" } else { "Linux" },
        os_version,
        model,
    }
}

/// The languages and the region of the person at this PC, as Windows keeps them for the user: the
/// interface languages, the regional format, the home location (`region:XX`) and the keyboard
/// layouts. The UI reads it to tell who it talks to; nothing of it leaves the computer.
#[cfg(windows)]
pub fn system_langs() -> Vec<String> {
    use winreg::{enums::HKEY_CURRENT_USER, types::FromRegValue};
    let cu = RegKey::predef(HKEY_CURRENT_USER);
    let mut out: Vec<String> = Vec::new();
    if let Ok(v) = cu.open_subkey(r"Control Panel\International\User Profile").and_then(|k| k.get_value::<Vec<String>, _>("Languages")) {
        out.extend(v);
    }
    if let Ok(v) = cu.open_subkey(r"Control Panel\International").and_then(|k| k.get_value::<String, _>("LocaleName")) {
        out.push(v);
    }
    if let Ok(v) = cu.open_subkey(r"Control Panel\International\Geo").and_then(|k| k.get_value::<String, _>("Name")) {
        out.push(format!("region:{v}"));
    }
    // keyboard layouts are ids like 00000419: the last four digits name the language
    if let Ok(k) = cu.open_subkey(r"Keyboard Layout\Preload") {
        for (_, v) in k.enum_values().flatten() {
            let id = String::from_reg_value(&v).unwrap_or_default().to_ascii_lowercase();
            let lang = match id.get(id.len().saturating_sub(4)..) {
                Some("0419") => "ru",
                Some("0422") => "uk",
                Some("0423") => "be",
                Some("043f") => "kk",
                _ => continue,
            };
            out.push(lang.to_string());
        }
    }
    out
}

#[cfg(not(windows))]
pub fn system_langs() -> Vec<String> {
    let mut out = Vec::new();
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(key) {
            let code = v.split('.').next().unwrap_or("").trim().replace('_', "-");
            if !code.is_empty() && !code.eq_ignore_ascii_case("c") && !code.eq_ignore_ascii_case("posix") {
                out.push(code);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    /// The memory size class is read on the platforms the app ships for, and it is a plausible number of gigabytes.
    #[test]
    #[cfg(any(windows, target_os = "linux", target_os = "android", target_os = "macos"))]
    fn memory_is_a_size_class() {
        let gb = super::ram_gb().expect("the system tells its memory");
        assert!((1..=1024).contains(&gb), "{gb} GB");
    }

    use super::*;

    #[test]
    fn id_is_stable_and_provider_safe() {
        let a = derive_hwid("AAAA-BBBB");
        assert_eq!(a, derive_hwid(" aaaa-bbbb "));
        assert_ne!(a, derive_hwid("aaaa-cccc"));
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!a.contains("aaaa"));
    }

    #[test]
    fn model_is_header_safe() {
        assert_eq!(header_safe("ASUS TUF™ A15\r\n", 64), "ASUS TUF? A15??");
        assert_eq!(header_safe("abcdef", 3), "abc");
    }

    #[test]
    fn this_pc_has_an_id() {
        let d = info();
        assert_eq!(d.hwid.len(), 32);
        #[cfg(windows)]
        assert!(d.os_version.starts_with("10."));
    }

    #[test]
    fn parses_linux_and_openwrt_os_release_and_model() {
        let ubuntu = "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n";
        let (wrt, ver) = parse_linux_os_release(ubuntu);
        assert!(!wrt);
        assert_eq!(ver, "Ubuntu 24.04.1 LTS");

        let openwrt = "NAME=\"OpenWrt\"\nID=\"openwrt\"\nVERSION_ID=\"23.05.5\"\nPRETTY_NAME=\"OpenWrt 23.05.5\"\n";
        let (wrt2, ver2) = parse_linux_os_release(openwrt);
        assert!(wrt2);
        assert_eq!(ver2, "OpenWrt 23.05.5");

        assert_eq!(clean_linux_model("GL.iNet GL-MT6000\0"), "GL.iNet GL-MT6000");
        assert_eq!(clean_linux_model("To be filled by O.E.M."), "");
    }
}

