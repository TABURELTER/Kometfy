//! UAC elevation helpers (TUN needs administrator rights).

#[cfg(windows)]
mod platform {
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
    UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
};

use crate::error::{Error, Result};

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Start this executable again with the `runas` verb. Ok means the UAC prompt was accepted and
/// the new process started; the caller should then exit.
pub fn relaunch_elevated(args: &str) -> Result<()> {
    let exe = std::env::current_exe()?;
    let (verb, file, params) = (wide("runas"), wide(exe.as_os_str()), wide(args));
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            if args.is_empty() { std::ptr::null() } else { params.as_ptr() },
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (r as isize) > 32 {
        Ok(())
    } else {
        Err(Error::msg("administrator permission was not granted"))
    }
}
}

#[cfg(target_os = "macos")]
mod platform {
    use crate::error::{Error, Result};

    pub fn is_elevated() -> bool { unsafe { libc::geteuid() == 0 } }

    pub fn relaunch_elevated(_: &str) -> Result<()> {
        Err(Error::msg("Administrator relaunch is not available on macOS"))
    }
}

/// Linux: elevated when running as root (`geteuid() == 0`) OR holding `CAP_NET_ADMIN`
/// (effective capability bit 12 in `/proc/self/status`, e.g. via `setcap cap_net_admin=+ep`).
#[cfg(target_os = "linux")]
mod platform {
    use crate::error::{Error, Result};

    pub fn is_elevated() -> bool {
        if unsafe { libc::geteuid() == 0 } {
            return true;
        }
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .is_some_and(|s| super::has_cap_net_admin(&s))
    }

    pub fn relaunch_elevated(args: &str) -> Result<()> {
        let exe = std::env::current_exe()?;
        let mut cmd = std::process::Command::new("pkexec");
        cmd.arg("env");
        for var in [
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
        ] {
            if let Ok(val) = std::env::var(var) {
                if !val.is_empty() {
                    cmd.arg(format!("{var}={val}"));
                }
            }
        }
        cmd.arg(&exe);
        for tok in args.split_whitespace() {
            cmd.arg(tok);
        }
        cmd.spawn()
            .map_err(|e| Error::msg(format!("pkexec failed ({e}); run with sudo or setcap cap_net_admin=+ep")))?;
        Ok(())
    }
}

/// Android and other targets have no administrator prompt (on Android the system asks for the VPN permission).
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod platform {
    use crate::error::{Error, Result};

    pub fn is_elevated() -> bool {
        false
    }

    pub fn relaunch_elevated(_: &str) -> Result<()> {
        Err(Error::msg("Administrator relaunch is not available on this platform"))
    }
}

/// Parse `/proc/self/status` and check whether `CapEff` includes `CAP_NET_ADMIN` (bit 12 = 0x1000).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn has_cap_net_admin(proc_status: &str) -> bool {
    const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
    for line in proc_status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            if let Ok(mask) = u64::from_str_radix(rest.trim(), 16) {
                return (mask & CAP_NET_ADMIN_BIT) != 0;
            }
        }
    }
    false
}

pub use platform::*;

#[cfg(test)]
mod tests {
    use super::has_cap_net_admin;

    #[test]
    fn detects_cap_net_admin_in_proc_status() {
        let with_cap = "Name:\tkometfy\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n";
        let full_root = "Name:\tkometfy\nCapEff:\t000001ffffffffff\n";
        let unpriv = "Name:\tkometfy\nCapEff:\t0000000000000000\n";
        assert!(has_cap_net_admin(with_cap));
        assert!(has_cap_net_admin(full_root));
        assert!(!has_cap_net_admin(unpriv));
    }
}
