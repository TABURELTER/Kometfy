//! Unified DPI engine abstraction and platform selection policy.
//!
//! - **Windows:** defaults to kernel `winws2` (WinDivert), with optional `zapret2-rs` or `byedpi`
//!   when explicitly configured and present.
//! - **Android & macOS:** always run `byedpi` (`libbyedpi.so` / `byedpi`); `zapret2-rs` is disabled
//!   on those platforms due to unstable raw-socket/VpnService/syscall behavior (`vmsplice`/`TCP_INFO`).
//! - **Linux desktop:** defaults to `zapret2-rs`, with optional `byedpi` when bundled.

use std::path::Path;

use crate::{byedpi, settings::ZapretEngine, zapret, zapret2_proxy};

/// Host/target platform classification used for pure, testable DPI backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPlatform {
    Windows,
    MacOs,
    Android,
    Linux,
}

impl TargetPlatform {
    pub const fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "android")))]
        {
            Self::Linux
        }
    }
}

/// Active concrete DPI engine implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpiBackendKind {
    WinWs2,
    ByeDpi,
    Zapret2Rs,
}

impl DpiBackendKind {
    pub const fn as_id(self) -> &'static str {
        match self {
            Self::WinWs2 => "winws2",
            Self::ByeDpi => "byedpi",
            Self::Zapret2Rs => "zapret2-rs",
        }
    }
}

/// Engine IDs exposed to the UI/settings switcher on `platform`.
///
/// Android & macOS strictly expose only `"byedpi"` (disabling `"zapret2-rs"`).
pub fn available_engines_for(platform: TargetPlatform, byedpi_installed: bool) -> Vec<&'static str> {
    match platform {
        TargetPlatform::MacOs | TargetPlatform::Android => vec!["byedpi"],
        TargetPlatform::Windows => {
            let mut list = vec!["winws2", "zapret2-rs"];
            if byedpi_installed {
                list.push("byedpi");
            }
            list
        }
        TargetPlatform::Linux => {
            let mut list = vec!["zapret2-rs"];
            if byedpi_installed {
                list.push("byedpi");
            }
            list
        }
    }
}

/// Resolve the active backend kind for a platform and requested user setting.
pub fn resolve_backend_kind(
    platform: TargetPlatform,
    requested: ZapretEngine,
    byedpi_installed: bool,
) -> DpiBackendKind {
    match platform {
        // Android & macOS always use byedpi; zapret2-rs is disabled there.
        TargetPlatform::MacOs | TargetPlatform::Android => DpiBackendKind::ByeDpi,
        TargetPlatform::Windows => match requested {
            ZapretEngine::ByeDpi if byedpi_installed => DpiBackendKind::ByeDpi,
            ZapretEngine::Userspace => DpiBackendKind::Zapret2Rs,
            ZapretEngine::Auto | ZapretEngine::WinDivert | ZapretEngine::ByeDpi => {
                DpiBackendKind::WinWs2
            }
        },
        TargetPlatform::Linux => match requested {
            ZapretEngine::ByeDpi if byedpi_installed => DpiBackendKind::ByeDpi,
            ZapretEngine::Auto
            | ZapretEngine::Userspace
            | ZapretEngine::WinDivert
            | ZapretEngine::ByeDpi => DpiBackendKind::Zapret2Rs,
        },
    }
}

/// Common interface implemented by each DPI bypass engine (`winws2`, `byedpi`, `zapret2-rs`).
pub trait DpiBackend: Send + Sync {
    fn kind(&self) -> DpiBackendKind;

    fn id(&self) -> &'static str {
        self.kind().as_id()
    }

    fn version(&self, data_dir: &Path) -> Option<String>;

    /// True when traffic reaches the engine through a local loopback SOCKS5 proxy (`127.0.0.1:10880`).
    fn uses_local_socks(&self) -> bool;

    fn strategies(&self, data_dir: &Path, game_filter: bool) -> Vec<zapret::Strategy>;

    fn strategy_names(&self, data_dir: &Path) -> Vec<String>;

    fn is_installed(&self, data_dir: &Path, byedpi_bin: Option<&Path>) -> bool;
}

/// Windows kernel WinDivert engine (`winws2.exe`).
#[derive(Debug, Default, Clone, Copy)]
pub struct WinWs2Backend;

impl DpiBackend for WinWs2Backend {
    fn kind(&self) -> DpiBackendKind {
        DpiBackendKind::WinWs2
    }

    fn version(&self, data_dir: &Path) -> Option<String> {
        zapret::version(data_dir)
    }

    fn uses_local_socks(&self) -> bool {
        false
    }

    fn strategies(&self, data_dir: &Path, game_filter: bool) -> Vec<zapret::Strategy> {
        zapret::strategies(data_dir, game_filter)
    }

    fn strategy_names(&self, data_dir: &Path) -> Vec<String> {
        if self.version(data_dir).is_some() {
            zapret::names(data_dir)
        } else {
            Vec::new()
        }
    }

    fn is_installed(&self, data_dir: &Path, _byedpi_bin: Option<&Path>) -> bool {
        self.version(data_dir).is_some()
    }
}

/// Bundled native `byedpi` local SOCKS5 engine (`libbyedpi.so` on Android, `byedpi` on macOS).
#[derive(Debug, Default, Clone, Copy)]
pub struct ByeDpiBackend;

impl DpiBackend for ByeDpiBackend {
    fn kind(&self) -> DpiBackendKind {
        DpiBackendKind::ByeDpi
    }

    fn version(&self, _data_dir: &Path) -> Option<String> {
        Some(byedpi::VERSION.to_string())
    }

    fn uses_local_socks(&self) -> bool {
        true
    }

    fn strategies(&self, _data_dir: &Path, _game_filter: bool) -> Vec<zapret::Strategy> {
        byedpi::strategies()
    }

    fn strategy_names(&self, _data_dir: &Path) -> Vec<String> {
        byedpi::names()
    }

    fn is_installed(&self, _data_dir: &Path, byedpi_bin: Option<&Path>) -> bool {
        byedpi_bin.is_some_and(Path::is_file)
    }
}

/// Built-in Rust userspace `zapret2-rs` local SOCKS5 engine.
#[derive(Debug, Default, Clone, Copy)]
pub struct Zapret2RsBackend;

impl DpiBackend for Zapret2RsBackend {
    fn kind(&self) -> DpiBackendKind {
        DpiBackendKind::Zapret2Rs
    }

    fn version(&self, _data_dir: &Path) -> Option<String> {
        Some(zapret2_proxy::VERSION.to_string())
    }

    fn uses_local_socks(&self) -> bool {
        true
    }

    fn strategies(&self, _data_dir: &Path, _game_filter: bool) -> Vec<zapret::Strategy> {
        zapret2_proxy::strategies()
    }

    fn strategy_names(&self, _data_dir: &Path) -> Vec<String> {
        zapret2_proxy::names()
    }

    fn is_installed(&self, _data_dir: &Path, _byedpi_bin: Option<&Path>) -> bool {
        true
    }
}

/// Construct the concrete `DpiBackend` selected by platform + settings.
pub fn select_backend(
    platform: TargetPlatform,
    requested: ZapretEngine,
    byedpi_installed: bool,
) -> Box<dyn DpiBackend> {
    match resolve_backend_kind(platform, requested, byedpi_installed) {
        DpiBackendKind::WinWs2 => Box::new(WinWs2Backend),
        DpiBackendKind::ByeDpi => Box::new(ByeDpiBackend),
        DpiBackendKind::Zapret2Rs => Box::new(Zapret2RsBackend),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_and_macos_always_default_to_byedpi_and_disable_zapret2_rs() {
        for platform in [TargetPlatform::Android, TargetPlatform::MacOs] {
            assert_eq!(available_engines_for(platform, false), vec!["byedpi"]);
            assert_eq!(available_engines_for(platform, true), vec!["byedpi"]);
            for req in [
                ZapretEngine::Auto,
                ZapretEngine::WinDivert,
                ZapretEngine::Userspace,
                ZapretEngine::ByeDpi,
            ] {
                assert_eq!(resolve_backend_kind(platform, req, true), DpiBackendKind::ByeDpi);
                assert_eq!(resolve_backend_kind(platform, req, false), DpiBackendKind::ByeDpi);
                let backend = select_backend(platform, req, true);
                assert_eq!(backend.id(), "byedpi");
                assert!(backend.uses_local_socks());
            }
        }
    }

    #[test]
    fn windows_defaults_to_winws2_and_allows_explicit_userspace_or_byedpi() {
        assert_eq!(available_engines_for(TargetPlatform::Windows, false), vec!["winws2", "zapret2-rs"]);
        assert_eq!(
            available_engines_for(TargetPlatform::Windows, true),
            vec!["winws2", "zapret2-rs", "byedpi"]
        );
        assert_eq!(resolve_backend_kind(TargetPlatform::Windows, ZapretEngine::Auto, false), DpiBackendKind::WinWs2);
        assert_eq!(resolve_backend_kind(TargetPlatform::Windows, ZapretEngine::WinDivert, true), DpiBackendKind::WinWs2);
        assert_eq!(resolve_backend_kind(TargetPlatform::Windows, ZapretEngine::Userspace, false), DpiBackendKind::Zapret2Rs);
        assert_eq!(resolve_backend_kind(TargetPlatform::Windows, ZapretEngine::ByeDpi, true), DpiBackendKind::ByeDpi);
        assert_eq!(resolve_backend_kind(TargetPlatform::Windows, ZapretEngine::ByeDpi, false), DpiBackendKind::WinWs2);
    }

    #[test]
    fn linux_defaults_to_zapret2_rs_and_allows_byedpi_when_installed() {
        assert_eq!(available_engines_for(TargetPlatform::Linux, false), vec!["zapret2-rs"]);
        assert_eq!(available_engines_for(TargetPlatform::Linux, true), vec!["zapret2-rs", "byedpi"]);
        assert_eq!(resolve_backend_kind(TargetPlatform::Linux, ZapretEngine::Auto, true), DpiBackendKind::Zapret2Rs);
        assert_eq!(resolve_backend_kind(TargetPlatform::Linux, ZapretEngine::ByeDpi, true), DpiBackendKind::ByeDpi);
    }
}
