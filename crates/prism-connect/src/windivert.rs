//! Windows WinDivert kernel-driver health check and stale-service auto-repair.
//!
//! Why this exists (learned from `mqclass/zapret2-gui` and real-world upgrades from zapret1 -> zapret2):
//! The `WinDivert` Windows kernel service is registered once with an absolute `BinaryPathName`
//! pointing at `WinDivert64.sys`. When a user upgrades from `zapret/` to `zapret2/`, moves the
//! app folder, or a third-party optimizer disables the `WinDivert` service, `winws2.exe` fails
//! immediately with `windivert: error opening filter` (exit code 177).
//!
//! All queries and repairs go directly through the native Win32 Service Control Manager API
//! (never parsing localized `sc.exe` text output).

use std::path::Path;

/// Win32 `SERVICE_DISABLED` start type constant.
pub const SERVICE_DISABLED: u32 = 4;

/// What a driver health check decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverAction {
    /// Service is absent or already points at `expected_sys` and is enabled.
    Healthy,
    /// Service is disabled, points at a missing file, or points at a different driver path
    /// (e.g. legacy `zapret/bin/WinDivert64.sys`): stop & delete registration so `winws2.exe`
    /// registers the fresh driver cleanly.
    ResetService { reason: String },
}

/// Strip NT object-manager prefixes (`\??\`, `\\?\`) that Windows SCM stores in `lpBinaryPathName`.
pub fn normalize_nt_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let stripped = trimmed
        .strip_prefix(r"\??\")
        .or_else(|| trimmed.strip_prefix(r"\\?\"))
        .unwrap_or(trimmed);
    stripped.replace('/', r"\").to_lowercase()
}

/// Pure decision function: given the currently registered SCM `(start_type, binary_path)` (if the
/// service exists) and the expected `WinDivert64.sys` path, decide whether we should reset the
/// service registration before starting `winws2.exe`.
pub fn decide_driver_action(
    registered: Option<(u32, &str)>,
    registered_exists: bool,
    expected_sys: &Path,
) -> DriverAction {
    let Some((start_type, raw_path)) = registered else {
        return DriverAction::Healthy;
    };
    if start_type == SERVICE_DISABLED {
        return DriverAction::ResetService {
            reason: "WinDivert service is disabled".into(),
        };
    }
    let reg_norm = normalize_nt_path(raw_path);
    let exp_norm = normalize_nt_path(&expected_sys.to_string_lossy());
    if !registered_exists {
        return DriverAction::ResetService {
            reason: format!("WinDivert service points to missing driver '{raw_path}'"),
        };
    }
    if !reg_norm.is_empty() && !exp_norm.is_empty() && reg_norm != exp_norm {
        return DriverAction::ResetService {
            reason: format!(
                "WinDivert service points to different path '{raw_path}' (expected '{}')",
                expected_sys.display()
            ),
        };
    }
    DriverAction::Healthy
}

/// The error when the service cannot be reset: Windows keeps it "marked for deletion" (win32 1072) while another
/// program still holds the driver open, and no new one loads until then. `winws2` would start and filter nothing.
pub const STUCK: &str = "windivert: the WinDivert driver is waiting for removal: close other DPI tools (zapret, GoodbyeDPI) or restart the computer";

/// Check the `WinDivert` kernel service on Windows and reset it if disabled or pointing at a stale
/// / legacy `WinDivert64.sys` path. Best-effort: logs warnings and never panics; `Err(STUCK)` only when the old
/// service is stuck waiting for removal, so nothing that needs WinDivert can work until it is gone.
#[cfg(windows)]
pub fn ensure_healthy(expected_sys: &Path) -> Result<(), &'static str> {
    use std::time::{Duration, Instant};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE},
        System::Services::{
            CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
            QueryServiceConfigW, QueryServiceStatus, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT,
            SERVICE_CONTROL_STOP, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_STATUS,
            SERVICE_STOP, SERVICE_STOPPED,
        },
    };

    const DELETE_RIGHT: u32 = 0x0001_0000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let svc_name = wide("WinDivert");
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Ok(());
        }
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_CONFIG);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err != ERROR_SERVICE_DOES_NOT_EXIST {
                tracing::debug!("windivert: OpenServiceW(QUERY_CONFIG) failed with win32 {err}");
            }
            return Ok(());
        }
        let mut needed: u32 = 0;
        QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut needed);
        let registered = if needed > 0 {
            let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
            let cfg = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
            if QueryServiceConfigW(svc, cfg, needed, &mut needed) != 0 {
                let start_type = (*cfg).dwStartType;
                let path = if (*cfg).lpBinaryPathName.is_null() {
                    String::new()
                } else {
                    let mut len = 0usize;
                    let ptr = (*cfg).lpBinaryPathName;
                    while len < 1024 && *ptr.add(len) != 0 {
                        len += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
                };
                Some((start_type, path))
            } else {
                None
            }
        } else {
            None
        };
        CloseServiceHandle(svc);

        let action = match &registered {
            Some((st, path)) => {
                let exists = Path::new(&normalize_nt_path(path)).is_file();
                decide_driver_action(Some((*st, path.as_str())), exists, expected_sys)
            }
            None => DriverAction::Healthy,
        };

        if let DriverAction::ResetService { reason } = action {
            tracing::info!("windivert: resetting service registration ({reason})");
            let svc = OpenServiceW(
                scm,
                svc_name.as_ptr(),
                SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_RIGHT,
            );
            if !svc.is_null() {
                let mut status: SERVICE_STATUS = std::mem::zeroed();
                if QueryServiceStatus(svc, &mut status) != 0 && status.dwCurrentState != SERVICE_STOPPED {
                    let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while Instant::now() < deadline {
                        if QueryServiceStatus(svc, &mut status) != 0
                            && status.dwCurrentState == SERVICE_STOPPED
                        {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                if DeleteService(svc) == 0 {
                    let err = GetLastError();
                    tracing::warn!("windivert: DeleteService returned win32 {err}");
                    if err == ERROR_SERVICE_MARKED_FOR_DELETE {
                        CloseServiceHandle(svc);
                        CloseServiceHandle(scm);
                        return Err(STUCK);
                    }
                } else {
                    tracing::info!("windivert: stale service deleted; winws2 will register the new driver");
                }
                CloseServiceHandle(svc);
            }
        }
        let _ = CloseHandle;
        CloseServiceHandle(scm);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn ensure_healthy(_expected_sys: &Path) -> Result<(), &'static str> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn nt_prefixes_and_slashes_are_normalized() {
        assert_eq!(
            normalize_nt_path(r"\??\C:\Users\Test\zapret2\bin\WinDivert64.sys"),
            r"c:\users\test\zapret2\bin\windivert64.sys"
        );
        assert_eq!(
            normalize_nt_path(r#""\\?\A:/PrismRoute/WinDivert64.sys""#),
            r"a:\prismroute\windivert64.sys"
        );
    }

    #[test]
    fn diagnoses_disabled_missing_and_legacy_windivert_paths() {
        let expected = PathBuf::from(r"C:\AppData\Kometfy\zapret2\bin\WinDivert64.sys");
        assert_eq!(decide_driver_action(None, false, &expected), DriverAction::Healthy);
        assert_eq!(
            decide_driver_action(
                Some((3, r"\??\C:\AppData\Kometfy\zapret2\bin\WinDivert64.sys")),
                true,
                &expected
            ),
            DriverAction::Healthy
        );
        assert!(matches!(
            decide_driver_action(
                Some((SERVICE_DISABLED, r"\??\C:\AppData\Kometfy\zapret2\bin\WinDivert64.sys")),
                true,
                &expected
            ),
            DriverAction::ResetService { .. }
        ));
        assert!(matches!(
            decide_driver_action(
                Some((3, r"\??\C:\AppData\Kometfy\zapret\bin\WinDivert64.sys")),
                true,
                &expected
            ),
            DriverAction::ResetService { .. }
        ));
        assert!(matches!(
            decide_driver_action(
                Some((3, r"\??\C:\Deleted\WinDivert64.sys")),
                false,
                &expected
            ),
            DriverAction::ResetService { .. }
        ));
    }
}
