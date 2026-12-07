//! OPEN-CORE STUB of the Manager's WARP half.
//!
//! In the closed Kometfy app this file registers WARP, scans and picks endpoints, builds the built-in WARP profile,
//! keeps the daily quota and redeems promo codes. The open core has no WARP (see `crate::warp`): WARP is never
//! running here, so the rest of the Manager takes its ordinary paths.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::{error::Result, remote::PromoRedeemResult, warp};

use super::Manager;

/// The WARP summary the app shows (empty here).
#[derive(Debug, Clone, Default, Serialize)]
pub struct WarpStatus {}

/// A request to build a WARP profile (refused here).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WarpGenerateRequest {}

impl Manager {
    pub(super) fn warp_base_limit_mb(&self) -> u64 {
        0
    }

    pub(super) fn sync_gifts(&self) {}

    pub(super) fn warp_throttle_kbps(&self) -> u32 {
        0
    }

    pub(super) fn ensure_warp_throttle_relay(&self) -> Option<(u16, u16)> {
        None
    }

    pub(super) fn stop_warp_throttle_relay(&self) {
        *self.warp_throttle.lock().unwrap() = None;
    }

    pub(super) async fn apply_warp_throttle_route(&self, _throttled: bool) {}

    pub(super) async fn enforce_warp_quota(self: &Arc<Self>, _q: &warp::WarpQuota) -> bool {
        false
    }

    pub async fn sync_warp_quota(&self) -> Result<warp::WarpQuota> {
        Err(warp::not_built_in())
    }

    pub(super) fn maybe_sync_warp_quota_bg(self: &Arc<Self>, _used_bytes: u64) {}

    pub(super) fn warp_profile_id(&self) -> Option<String> {
        None
    }

    pub(super) fn active_warp_running(&self) -> bool {
        // the Manager's WARP state stays in place for the closed app; nothing reads it here
        let _ = (
            &self.warp_op,
            &self.warp_last_scan,
            &self.warp_active_mode,
            &self.warp_pinned_endpoint,
            &self.warp_optimizing,
            &self.warp_last_sync_bytes,
        );
        false
    }

    pub(super) async fn ensure_free_warp_profile(self: &Arc<Self>) -> Result<String> {
        Err(warp::not_built_in())
    }

    /// The app warms WARP and the DPI strategy after launch; the open core only the DPI strategy.
    pub(super) fn spawn_first_run_prewarm(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            me.prewarm_dpi_strategy_bg().await;
        });
    }

    pub(super) fn spawn_warp_post_switch_check(self: &Arc<Self>) {}

    pub(super) fn spawn_warp_optimizer(self: &Arc<Self>) {}

    pub fn warp_quota(&self) -> warp::WarpQuota {
        warp::WarpQuota::default()
    }

    pub async fn redeem_promo(&self, _code: &str) -> Result<PromoRedeemResult> {
        Err(warp::not_built_in())
    }
}
