//! Linux desktop autostart via XDG Desktop Entry (`~/.config/autostart/kometfy.desktop`).
//!
//! Scheduled elevation tasks are Windows-only; on Linux, TUN privileges are handled cleanly via
//! `CAP_NET_ADMIN` file capabilities (`setcap cap_net_admin,cap_net_bind_service=+ep`) or `pkexec`.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::util::write_atomic;

pub const VIA_TASK: &str = "--via-task";

pub fn is_protected_location(_: &Path) -> bool {
    false
}
pub fn task_installed() -> bool {
    false
}
pub fn task_installed_fresh() -> bool {
    false
}
pub fn install_task() -> Result<()> {
    Err(Error::msg("Administrator-once setup is only available on Windows"))
}
pub fn remove_task() -> Result<()> {
    Err(Error::msg("Administrator-once setup is only available on Windows"))
}
pub fn run_task() -> Result<()> {
    Err(Error::msg("Administrator-once setup is only available on Windows"))
}
pub fn stash_args(_: &Path, _: &[String]) {}
pub fn take_args(_: &Path) -> Vec<String> {
    Vec::new()
}

/// XDG autostart `.desktop` path (`$XDG_CONFIG_HOME/autostart/kometfy.desktop` or
/// `$HOME/.config/autostart/kometfy.desktop`).
pub fn autostart_desktop_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    let name = if cfg!(feature = "dev-channel") {
        "kometfy-dev.desktop"
    } else {
        "kometfy.desktop"
    };
    Some(base.join("autostart").join(name))
}

/// Build the XDG `.desktop` entry contents for Kometfy autostart.
pub fn desktop_entry_content(exe: &Path) -> String {
    let escaped = exe
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let title = if cfg!(feature = "dev-channel") {
        "Kometfy Dev"
    } else {
        "Kometfy"
    };
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name={title}\n\
         Comment=Kometfy VPN and anti-DPI network core\n\
         Exec=\"{escaped}\" --minimized\n\
         Icon=kometfy\n\
         Terminal=false\n\
         Categories=Network;Utility;\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

pub fn autostart_enabled() -> bool {
    autostart_desktop_path().is_some_and(|p| p.is_file())
}

pub fn set_autostart(on: bool) -> Result<()> {
    let path = autostart_desktop_path()
        .ok_or_else(|| Error::msg("Could not locate XDG autostart directory ($HOME is unset)"))?;
    if !on {
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let exe = std::env::current_exe()?;
    let body = desktop_entry_content(&exe);
    write_atomic(&path, body.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_xdg_desktop_entry() {
        let entry = desktop_entry_content(Path::new("/usr/bin/kometfy"));
        assert!(entry.contains("[Desktop Entry]"));
        assert!(entry.contains("Exec=\"/usr/bin/kometfy\" --minimized"));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true"));
    }
}
