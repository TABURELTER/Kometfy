//! macOS privileged proxy-guard lifecycle, recovery, handoff, and TUN integration.
#![allow(unused_imports)]

use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering::SeqCst},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::{
    chain::{self, Chain, ChainStore, CHAINS_GROUP},
    config::{self, BuildInfo, NodeInfo, RuleIssue},
    controller::{self, Controller},
    coredl::{self, Kind},
    device, diagnostics,
    discover::{self, CoreCandidate},
    dpi::Dpi,
    elevate,
    error::{Error, Result},
    happ,
    lan::{self, Lan},
    launch, logfile,
    metrics::{self, Metrics, Sampler, Stage, Step},
    mihomo::{self, Core, LineSink},
    opener,
    paths::Paths,
    profiles::{new_id, ProfileMeta, ProfileStore},
    rules::{RuleStore, UserRule},
    settings::{Bypass, Method, Settings, XrayMode},
    subscription, sysproxy,
    xray,
    xray_conf::{self, XrayRun},
};
#[cfg(windows)]
use crate::util::CREATE_NO_WINDOW;


use super::{helpers::*, types::*, Manager};

impl Manager {
    /// Stop the core and give up the ports before another process (elevated relaunch) takes over.
    /// Returns whether the user was connected, so a cancelled relaunch can restore that.
    pub async fn release(self: &Arc<Self>) -> Result<bool> {
        let _g = self.op_lock("release").await;
        #[cfg(target_os = "macos")]
        if self.handoff_prepared() { return Err(Error::msg("an exit or update is already in progress")); }
        let was_connected = self.settings().connected;
        #[cfg(target_os = "macos")]
        let was_running = self.running();
        self.stop_core_locked().await?;
        #[cfg(target_os = "macos")]
        { *self.handoff.lock().unwrap() = Some((was_connected, was_running)); }
        self.emit_state();
        Ok(was_connected)
    }

    /// Cancel a prepared update or relaunch and return the state to restore.
    #[cfg(target_os = "macos")]
    pub async fn cancel_handoff(&self) -> Option<(bool, bool)> {
        let _g = self.op_lock("cancel_handoff").await;
        self.handoff.lock().unwrap().take()
    }

    #[cfg(target_os = "macos")]
    pub fn handoff_prepared(&self) -> bool { self.handoff.lock().unwrap().is_some() }

    /// Attach only after the launcher authenticates the privileged endpoint.
    /// This does not enable capture while the preview gate is in place.
    #[cfg(target_os = "macos")]
    #[cfg_attr(not(feature = "macos-native-bridge"), allow(dead_code))]
    pub(crate) async fn attach_proxy_guard(&self, guard: Arc<crate::macos_proxy_session::GuardSession>) -> Result<()> {
        let _operation = self.op_lock("attach_proxy_guard").await;
        if self.handoff_prepared() || self.recovery_required.load(SeqCst) {
            return Err(Error::msg("proxy recovery or app exit is in progress"));
        }
        if !matches!(std::fs::symlink_metadata(self.paths.sysproxy_backup()), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            self.legacy_recovery_required.store(true, SeqCst);
            self.recovery_required.store(true, SeqCst);
            return Err(Error::msg("legacy proxy recovery is required"));
        }
        let mut slot = self.proxy_guard.lock().map_err(|_| Error::msg("proxy guard state unavailable"))?;
        if slot.is_some() { return Err(Error::msg("proxy guard is already attached")); }
        *slot = Some(guard);
        Ok(())
    }

    /// Prepare an authenticated guard session. This is deliberately separate
    /// from the preview connect gate and cannot by itself change the proxy.
    #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
    pub async fn prepare_macos_proxy_guard(&self) -> Result<()> {
        let _prepare = self.proxy_guard_prepare.lock().await;
        if self.handoff_prepared() || self.recovery_required.load(SeqCst) {
            return Err(Error::msg("proxy recovery or app exit is in progress"));
        }
        if self.proxy_guard.lock().map_err(|_| Error::msg("proxy guard state unavailable"))?.is_some() {
            return Ok(());
        }
        let guard = tokio::task::spawn_blocking(|| {
            crate::macos_helper_payload::preflight_current_bundle()?;
            // First use installs only the app's fixed, build-pinned helper.
            // An interrupted or partial installation must be repaired rather
            // than overwritten or silently accepted.
            let installed = |path: &str| -> std::result::Result<bool, String> {
                match std::fs::symlink_metadata(path) {
                    Ok(meta) if meta.file_type().is_file() => Ok(true),
                    Ok(_) => Err("invalid installed macOS helper".into()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                    Err(_) => Err("cannot inspect installed macOS helper".into()),
                }
            };
            let guard_installed = installed("/Library/PrivilegedHelperTools/dev.prismroute.proxy-guard")?;
            let bridge_installed = installed("/Library/PrivilegedHelperTools/dev.prismroute.proxy-bridge")?;
            match (guard_installed, bridge_installed) {
                (false, false) | (true, false) | (false, true) => crate::macos_installer_client::install_from_bundle()?,
                (true, true) => {
                    let guard_pin = option_env!("PRISM_GUARD_SHA256").ok_or("guard build pin is not configured")?;
                    let bridge_pin = option_env!("PRISM_BRIDGE_SHA256").ok_or("bridge build pin is not configured")?;
                    let guard_matches = crate::macos_helper_payload::read_verified(
                        std::path::Path::new("/Library/PrivilegedHelperTools/dev.prismroute.proxy-guard"), guard_pin,
                    ).is_ok();
                    let bridge_matches = crate::macos_helper_payload::read_verified(
                        std::path::Path::new("/Library/PrivilegedHelperTools/dev.prismroute.proxy-bridge"), bridge_pin,
                    ).is_ok();
                    if !guard_matches || !bridge_matches || !crate::macos_proxy_session::GuardSession::native_peer_ready()? {
                        crate::macos_installer_client::install_from_bundle()?;
                    }
                },
            }
            crate::macos_proxy_session::GuardSession::open_native(Duration::from_secs(10))
        })
            .await.map_err(|e| Error::msg(format!("proxy guard launch failed: {e}")))?
            .map_err(Error::msg)?;
        self.attach_proxy_guard(Arc::new(guard)).await
    }

    #[cfg(target_os = "macos")]
    pub(super) fn ensure_macos_preview_can_connect(&self) -> Result<()> {
        // Actual capture is permitted only in an explicitly opted-in local
        // integration build. Ordinary macOS builds retain the preview gate.
        if self.recovery_required.load(SeqCst) { return Err(Error::msg("system proxy recovery is required")); }
        if self.handoff_prepared() { return Err(Error::msg("an exit or update is in progress")); }
        #[cfg(feature = "macos-proxy-integration-preview")]
        if self.settings().method == Method::SystemProxy { return Ok(()); }
        #[cfg(feature = "macos-tun-integration")]
        if self.settings().method == Method::Tun { return Ok(()); }
        Err(Error::msg("connection is not available in the macOS preview"))
    }

    /// Restore the system proxy before anything stops the listener. macOS failures keep
    /// the core alive and leave the recovery error visible; Windows retains its prior behavior.
    pub(super) async fn restore_proxy_for_stop(&self) -> Result<()> {
        let backup = self.paths.sysproxy_backup();
        let addr = self.settings().proxy_addr();
        #[cfg(target_os = "macos")]
        {
            let guard = self.proxy_guard.lock().map_err(|_| Error::msg("proxy guard state unavailable"))?.clone();
            if let Some(guard) = guard {
                if self.legacy_recovery_required.load(SeqCst)
                    || !matches!(std::fs::symlink_metadata(&backup), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
                    let e = Error::msg("legacy proxy recovery is required; the backup was retained");
                    self.legacy_recovery_required.store(true, SeqCst);
                    self.recovery_required.store(true, SeqCst);
                    self.set_error(format!("System proxy recovery required: {e}"));
                    self.emit_state();
                    return Err(e);
                }
                let result = tokio::task::spawn_blocking(move || guard.restore()).await
                    .map_err(|e| Error::msg(format!("proxy recovery failed: {e}")))
                    .and_then(|result| result.map_err(Error::msg));
                return match result {
                    Ok(()) => {
                        if let Ok(mut owner) = self.proxy_guard_core.lock() { *owner = None; }
                        if let Ok(mut location) = self.proxy_location.lock() { *location = None; }
                        if self.recovery_required.swap(false, SeqCst) { *self.last_error.lock().unwrap() = None; }
                        Ok(())
                    }
                    Err(e) => {
                        self.recovery_required.store(true, SeqCst);
                        self.set_error(format!("System proxy recovery required: {e}"));
                        self.emit_state();
                        Err(e)
                    }
                };
            }
            // This preview has no platform recovery implementation. Once an incomplete
            // recovery has been observed, deleting its backup is not proof that the system
            // settings are safe. Keep the failure visible until a verified recovery exists.
            if self.recovery_required.load(SeqCst) {
                let e = Error::msg("System proxy recovery is unavailable in this preview; verify the macOS network settings");
                self.set_error(format!("System proxy recovery required: {e}"));
                self.emit_state();
                return Err(e);
            }
            let result = tokio::task::spawn_blocking(move || sysproxy::disable(&backup, &addr))
                .await.map_err(|e| Error::msg(format!("proxy recovery failed: {e}")))
                .and_then(|r| r);
            match result {
                Ok(()) => {
                    if self.recovery_required.swap(false, SeqCst) { *self.last_error.lock().unwrap() = None; }
                    Ok(())
                }
                Err(e) => {
                    self.recovery_required.store(true, SeqCst);
                    self.set_error(format!("System proxy recovery required: {e}"));
                    self.emit_state();
                    Err(e)
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        { let _ = sysproxy::disable(&backup, &addr); Ok(()) }
    }

    /// Retry recovery without stopping a still-running core.
    pub async fn retry_proxy_recovery(&self) -> Result<()> {
        let _g = self.op_lock("retry_proxy_recovery").await;
        #[allow(unused_mut)]
        let mut result = self.restore_proxy_for_stop().await;
        #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
        if result.is_err() && !self.legacy_recovery_required.load(SeqCst) {
            // If the existing guard channel died, desynchronized, or was never attached,
            // drop it so the old helper sees EOF, runs its exit restore, and releases guard.lock,
            // then open a fresh native guard session (which runs recover_previous() on startup).
            let had_guard = self.proxy_guard.lock().ok().and_then(|mut slot| slot.take()).is_some();
            if had_guard {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
            let reopened = tokio::task::spawn_blocking(|| {
                let mut last_err = String::new();
                for attempt in 0..3 {
                    if attempt > 0 { std::thread::sleep(Duration::from_millis(400)); }
                    match crate::macos_proxy_session::GuardSession::open_native(Duration::from_secs(10)) {
                        Ok(session) => return Ok(session),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }).await;
            match reopened {
                Ok(Ok(fresh)) => {
                    if let Ok(mut slot) = self.proxy_guard.lock() { *slot = Some(Arc::new(fresh)); }
                    result = self.restore_proxy_for_stop().await;
                }
                Ok(Err(e)) => {
                    let err = Error::msg(e);
                    self.set_error(format!("System proxy recovery required: {err}"));
                    result = Err(err);
                }
                Err(e) => {
                    let err = Error::msg(format!("proxy guard relaunch failed: {e}"));
                    self.set_error(format!("System proxy recovery required: {err}"));
                    result = Err(err);
                }
            }
        }
        self.emit_state();
        result
    }

    /// A user or macOS can change network locations, services, bypass rules or
    /// effective proxy settings while the core remains alive. Never continue
    /// reporting an active capture after those settings stop matching ours.
    #[cfg(target_os = "macos")]
    pub(super) async fn poll_macos_proxy_integrity(&self, failures: u8) -> u8 {
        // Never inspect during a deliberate connect, disconnect or settings
        // update. Recheck under the operation lock before taking action.
        let Ok(_operation) = self.op.try_lock() else { return 0 };
        let settings = self.settings();
        if !settings.connected || settings.method != Method::SystemProxy || self.recovery_required.load(SeqCst) {
            return 0;
        }
        let expected = self.proxy_location.lock().ok().and_then(|location| location.clone());
        let server = settings.proxy_addr();
        let bypass = settings.sysproxy_bypass;
        let check = tokio::task::spawn_blocking(move || {
            expected.is_some_and(|expected| {
                crate::sysproxy_macos_read::current_location_id().is_ok_and(|current| current == expected)
                    && crate::sysproxy_macos::active_configuration_matches(&server, &bypass)
            })
        });
        let healthy = matches!(tokio::time::timeout(Duration::from_secs(5), check).await, Ok(Ok(true)));
        if healthy { return 0; }
        // Require two independent observations to tolerate transient reads
        // while macOS propagates a network settings change.
        if failures == 0 { return 1; }
        let restore = self.restore_proxy_for_stop().await;
        if let Err(error) = restore {
            self.settings.write().unwrap().connected = false;
            let _ = self.save_settings();
            self.set_error(format!("System proxy recovery required after network settings changed: {error}"));
            self.emit_state();
            return 0;
        }
        drop(_operation);

        let mut recovered = false;
        for delay_ms in [1500u64, 3000, 5000] {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let s = self.settings();
            if !s.connected
                || s.method != Method::SystemProxy
                || self.handoff_prepared()
                || self.recovery_required.load(SeqCst)
                || self.core.pid().is_none()
            {
                return 0;
            }
            let _op = self.op.lock().await;
            let s = self.settings();
            if !s.connected
                || s.method != Method::SystemProxy
                || self.handoff_prepared()
                || self.recovery_required.load(SeqCst)
                || self.core.pid().is_none()
            {
                return 0;
            }
            if self.apply_method_locked().await.is_ok() {
                self.controller().reset_network_state().await;
                self.mark_net_mutation();
                self.clear_last_error();
                info!("macOS system proxy seamlessly re-bound after network settings change");
                self.emit_state();
                recovered = true;
                break;
            }
        }
        if !recovered {
            let _op = self.op.lock().await;
            self.settings.write().unwrap().connected = false;
            let _ = self.save_settings();
            self.set_error("System proxy stopped because network settings changed; reconnect to continue");
            self.emit_state();
        }
        0
    }

    /// A live replacement is not the owner of an older proxy capture. Busy
    /// guard requests are rechecked after completion instead of blocking here.
    #[cfg(target_os = "macos")]
    pub(super) fn proxy_guard_orphaned(&self) -> bool {
        use crate::macos_proxy_client::State;
        let guard = match self.proxy_guard.lock() { Ok(slot) => slot.clone(), Err(_) => return true };
        let Some(guard) = guard else { return false };
        match guard.try_state() {
            Ok(Some(State::Active(_) | State::Uncertain)) | Err(_) => {},
            Ok(_) => return false,
        }
        match self.proxy_guard_core.lock() {
            Ok(owner) => owner.as_ref().is_none_or(|identity| !self.core.identity_is_running(identity)),
            Err(_) => true,
        }
    }

    /// Start a fresh core with an authenticated, preconfigured utun. Routing
    /// is activated only after the controller is ready. The public connect
    /// gate remains closed until the complete path is validated on macOS.
    #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
    pub(super) async fn start_macos_tun_locked(self: &Arc<Self>) -> Result<()> {
        use std::os::fd::AsFd;
        if self.running() { self.stop_core_locked().await?; }
        self.restore_proxy_for_stop().await?;
        // Proxy and TUN sessions both hold the guard's exclusive lock.
        let old = self.proxy_guard.lock().map_err(|_| Error::msg("proxy guard state unavailable"))?.clone();
        if let Some(guard) = old {
            tokio::task::spawn_blocking(move || guard.shutdown()).await
                .map_err(|e| Error::msg(format!("cannot close proxy guard: {e}")))?.map_err(Error::msg)?;
            *self.proxy_guard.lock().map_err(|_| Error::msg("proxy guard state unavailable"))? = None;
        }
        let bin = self.resolve_core()?;
        *self.geodata_missing.lock().unwrap() = discover::ensure_geodata(&bin, &self.paths);
        self.log_ring.lock().unwrap().clear();
        self.stop_xray();
        self.tun_on.store(true, SeqCst);
        self.swap_reserved_ports();
        let result = async {
            let built = self.build_and_sync_xray().await?;
            // Xray is a separate process and cannot use mihomo's physical
            // interface binding. Its outbound traffic could loop into TUN.
            if built.xray.is_some() { return Err(Error::msg("TUN cannot use the Xray sidecar on macOS yet")); }
            let outbound = tokio::task::spawn_blocking(crate::tun_macos::default_outbound_interface)
                .await.map_err(|_| Error::msg("cannot inspect the default outbound interface"))??;
            // Remember network properties before installing any capture
            // routes, so changes during startup are detected as well.
            let network = tokio::task::spawn_blocking(crate::tun_macos::tun_network_snapshot)
                .await.map_err(|_| Error::msg("cannot inspect network settings"))??;
            let yaml = config::configure_preopened_tun(&built.yaml, mihomo::MACOS_TUN_CORE_FD,
                crate::tun_macos_interface::TunInterfacePlan::experimental_ipv4())?;
            let yaml = config::bind_macos_tun_outbound(&yaml, &outbound)?;
            let cfg = self.paths.runtime_config();
            crate::util::write_atomic(&cfg, yaml.as_bytes())?;
            self.validate(&bin, &cfg).await?;
            let (core_channel, helper_channel) = std::os::unix::net::UnixStream::pair()?;
            let guard = tokio::task::spawn_blocking(move || {
                crate::macos_helper_payload::preflight_current_bundle()?;
                crate::macos_proxy_session::GuardSession::open_native_tun(Duration::from_secs(10), helper_channel.as_fd())
            }).await.map_err(|e| Error::msg(format!("TUN authorization failed: {e}")))?.map_err(Error::msg)?;
            let guard = Arc::new(guard);
            *self.tun_guard.lock().map_err(|_| Error::msg("TUN guard state unavailable"))? = Some(guard.clone());
            let manager = self.clone();
            let sink = self.sink();
            let mut command = std::process::Command::new(&bin);
            command.arg("-d").arg(self.paths.runtime_dir()).arg("-f").arg(&cfg);
            let (pid, name) = tokio::task::spawn_blocking(move || {
                crate::tun_macos_handoff::start(&manager.core, &guard, command, sink, core_channel)
            }).await.map_err(|e| Error::msg(format!("TUN startup failed: {e}")))?.map_err(Error::msg)?;
            *self.tun_device.lock().map_err(|_| Error::msg("TUN device state unavailable"))? = Some(name.clone());
            info!("mihomo started with {name}, pid {pid}");
            if !self.controller().wait_ready(Duration::from_secs(40)).await {
                return Err(Error::msg(format!("core did not become ready: {}", mihomo::summarize_error(&self.log_tail(8)))));
            }
            let guard = self.tun_guard.lock().map_err(|_| Error::msg("TUN guard state unavailable"))?.clone()
                .ok_or_else(|| Error::msg("TUN guard disappeared"))?;
            let watch_guard = guard.clone();
            let activation = tokio::task::spawn_blocking(move || guard.activate_tun()).await
                .map_err(|e| Error::msg(format!("TUN route activation failed: {e}")))?;
            if let Err(error) = &activation {
                // Only fixed categories are logged: the guard never needs to
                // expose DNS addresses, profile contents or credentials here.
                let stage = match error.as_str() {
                    "IPv6 is active; IPv4-only TUN cannot be enabled safely" => "ipv6_unsupported",
                    "System DNS includes an unsupported or unavailable resolver" => "dns_unsupported",
                    "Could not add TUN routes; another VPN or route may be active" => "route_failed",
                    _ => "guard_channel_failed",
                };
                warn!(stage, "macOS TUN activation failed");
            }
            activation.map_err(Error::msg)?;
            *self.build_info.lock().unwrap() = built.info;
            self.expected_running.store(true, SeqCst);
            self.spawn_streams();
            self.spawn_macos_tun_watch(watch_guard, outbound, network);
            *self.last_error.lock().unwrap() = None;
            Ok(())
        }.await;
        if result.is_err() {
            self.expected_running.store(false, SeqCst);
            self.core.stop();
            self.stop_xray();
            self.tun_on.store(false, SeqCst);
            if let Err(cleanup) = self.close_macos_tun_guard().await {
                return Err(Error::msg(format!("{}; TUN cleanup failed: {cleanup}", result.unwrap_err())));
            }
        }
        result
    }

    /// The core must be stopped first. The guard holds another descriptor so
    /// the utun name cannot be reused; its shutdown closes the last copy.
    #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
    pub(super) async fn close_macos_tun_guard(&self) -> Result<()> {
        let guard = self.tun_guard.lock().map_err(|_| Error::msg("TUN guard state unavailable"))?.clone();
        let device = self.tun_device.lock().map_err(|_| Error::msg("TUN device state unavailable"))?.clone();
        let mut shutdown_error = None;
        if let Some(guard) = guard {
            shutdown_error = match tokio::task::spawn_blocking(move || guard.shutdown()).await {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error),
                Err(error) => Some(format!("cannot close TUN guard: {error}")),
            };
            // Closing the channel also makes the guard exit on EOF if a
            // shutdown acknowledgement was lost.
            *self.tun_guard.lock().map_err(|_| Error::msg("TUN guard state unavailable"))? = None;
        }
        if let Some(device) = device {
            let deadline = Instant::now() + Duration::from_secs(5);
            while crate::tun_macos::interface_exists(&device) {
                if Instant::now() >= deadline {
                    return Err(Error::msg(format!("TUN interface {device} is still present; routes may need recovery")));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            *self.tun_device.lock().map_err(|_| Error::msg("TUN device state unavailable"))? = None;
            // Once the interface is gone, a lost shutdown acknowledgement
            // cannot leave this interface's routes active.
            return Ok(());
        }
        if let Some(error) = shutdown_error { return Err(Error::msg(error)); }
        Ok(())
    }

    /// If the authenticated helper disappears while the GUI and core live,
    /// tear down the core and interface instead of claiming TUN is connected.
    #[cfg(all(target_os = "macos", feature = "macos-native-bridge"))]
    pub(super) fn spawn_macos_tun_watch(self: &Arc<Self>, guard: Arc<crate::macos_proxy_session::GuardSession>, outbound: String, network: crate::tun_macos::TunNetworkSnapshot) {
        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if !manager.tun_on.load(SeqCst) { return; }
                let current = manager.tun_guard.lock().ok().and_then(|slot| slot.clone());
                if !current.as_ref().is_some_and(|value| Arc::ptr_eq(value, &guard)) { return; }
                let ping = guard.clone();
                let helper_ok = matches!(tokio::task::spawn_blocking(move || ping.check_tun_session()).await, Ok(Ok(())));
                let route_ok = if helper_ok {
                    matches!(tokio::task::spawn_blocking(crate::tun_macos::default_outbound_interface).await,
                        Ok(Ok(current)) if current == outbound)
                } else { false };
                let network_ok = if route_ok {
                    matches!(tokio::task::spawn_blocking(crate::tun_macos::tun_network_snapshot).await,
                        Ok(Ok(current)) if current == network)
                } else { false };
                if helper_ok && route_ok && network_ok { continue; }
                let mut _operation = manager.op.lock().await;
                let current = manager.tun_guard.lock().ok().and_then(|slot| slot.clone());
                if !manager.tun_on.load(SeqCst) || !current.as_ref().is_some_and(|value| Arc::ptr_eq(value, &guard)) { return; }
                manager.expected_running.store(false, SeqCst);
                manager.abort_streams();
                manager.core.stop();
                manager.stop_xray();
                manager.tun_on.store(false, SeqCst);
                let cleanup = manager.close_macos_tun_guard().await;
                let can_reconnect = helper_ok
                    && cleanup.is_ok()
                    && manager.settings().connected
                    && manager.settings().method == Method::Tun
                    && !manager.handoff_prepared();
                if !can_reconnect {
                    manager.settings.write().unwrap().connected = false;
                    let _ = manager.save_settings();
                    match cleanup {
                        Ok(()) if !helper_ok => manager.set_error("TUN stopped because its system helper disconnected"),
                        Ok(()) => manager.set_error("TUN stopped because network settings changed; reconnect to continue"),
                        Err(error) => manager.set_error(format!("TUN helper disconnected and cleanup failed: {error}")),
                    }
                    manager.emit_state();
                    return;
                }
                drop(_operation);

                for delay_ms in [1000u64, 2000, 3000, 4000, 5000] {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let s = manager.settings();
                    if !s.connected || s.method != Method::Tun || manager.handoff_prepared() {
                        return;
                    }
                    let ready = tokio::task::spawn_blocking(|| {
                        crate::tun_macos::default_outbound_interface().is_ok()
                            && crate::tun_macos::tun_network_snapshot().is_ok()
                    })
                    .await
                    .ok()
                    .unwrap_or(false);
                    if !ready {
                        continue;
                    }
                    let _op = manager.op.lock().await;
                    let s = manager.settings();
                    if !s.connected || s.method != Method::Tun || manager.handoff_prepared() {
                        return;
                    }
                    if manager.start_macos_tun_locked().await.is_ok() {
                        manager.mark_net_mutation();
                        manager.clear_last_error();
                        info!("macOS TUN seamlessly re-established after network settings change");
                        manager.emit_state();
                        return;
                    }
                }

                let _op = manager.op.lock().await;
                manager.settings.write().unwrap().connected = false;
                let _ = manager.save_settings();
                manager.set_error("TUN stopped because network settings changed; reconnect to continue");
                manager.emit_state();
                return;
            }
        });
    }
}
