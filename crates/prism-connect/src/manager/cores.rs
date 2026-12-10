//! Core binary resolution, download, installation, and app release queries.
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
    pub(super) fn bundled_core() -> Option<PathBuf> {
        let name = if cfg!(windows) { "mihomo.exe" } else { "mihomo" };
        let candidate = std::env::current_exe().ok()?.parent()?.join(name);
        candidate.is_file().then_some(candidate)
    }

    pub(super) fn resolve_core(&self) -> Result<PathBuf> {
        if let Some(p) = self.settings.read().unwrap().core_path.clone() {
            let p = PathBuf::from(p);
            if p.is_file() {
                return Ok(p);
            }
        }
        // A processor without AVX2 cannot run mihomo's v3 build (an older download or installer): it dies without a
        // word. There a core that does not answer `-v` is passed over, so the app offers to download one that runs.
        let runs = |p: &PathBuf| {
            !cfg!(target_arch = "x86_64") || crate::coredl::amd64_build() == "amd64" || self.cached_version(p).is_some()
        };
        let own = self.paths.core_bin();
        if own.is_file() && runs(&own) {
            return Ok(own);
        }
        if let Some(bundled) = Self::bundled_core().filter(|b| runs(b)) {
            return Ok(bundled);
        }
        Err(Error::CoreMissing)
    }

    pub(super) fn cached_version(&self, bin: &PathBuf) -> Option<String> {
        let mut g = self.version_cache.lock().unwrap();
        if let Some((p, v)) = g.as_ref() {
            if p == bin {
                return v.clone();
            }
        }
        let v = mihomo::version(bin);
        *g = Some((bin.clone(), v.clone()));
        v
    }

    pub(super) fn cached_candidates(&self) -> Vec<CoreCandidate> {
        let mut g = self.candidates_cache.lock().unwrap();
        if let Some((at, list)) = g.as_ref() {
            if at.elapsed() < Duration::from_secs(30) {
                return list.clone();
            }
        }
        let list = discover::candidates(&self.paths);
        *g = Some((std::time::Instant::now(), list.clone()));
        list
    }

    // ---------------------------------------------------------------- core install

    pub async fn install_core(self: &Arc<Self>, from: Option<String>) -> Result<()> {
        let _g = self.op_lock("install_core").await;
        let src = match from {
            Some(p) => PathBuf::from(p),
            None => self
                .cached_candidates()
                .into_iter()
                .find(|c| c.label != "Kometfy")
                .map(|c| PathBuf::from(c.path))
                .ok_or_else(|| Error::msg("no mihomo core found on this PC"))?,
        };
        let dst = self.paths.core_bin();
        if src != dst {
            self.stop_core_locked().await?;
            discover::install_core(&self.paths, &src)?;
        }
        self.settings.write().unwrap().core_path = None;
        self.save_settings()?;
        *self.version_cache.lock().unwrap() = None;
        let auto = self.settings().auto_start_core;
        if auto {
            if let Err(e) = self.start_core_locked().await {
                self.set_error(&e);
            }
        }
        self.emit_state();
        Ok(())
    }

    /// Download the official mihomo release, verify it and install it. Emits `core-download` progress.
    pub async fn download_core(self: &Arc<Self>) -> Result<String> {
        let _g = self.op_lock("download_core").await;
        // while connected, GitHub may only be reachable through our own proxy
        let via = self
            .running()
            .then(|| format!("http://127.0.0.1:{}", self.settings().mixed_port));
        let rel = match coredl::latest(None).await {
            Ok(r) => r,
            Err(direct) => match &via {
                Some(p) => coredl::latest(Some(p)).await.map_err(|_| direct)?,
                None => return Err(direct),
            },
        };
        let emit = self.emit.clone();
        let tag = rel.tag.clone();
        let progress = move |done: u64, total: u64| {
            emit("core-download", serde_json::json!({ "done": done, "total": total, "tag": tag }));
        };
        let zip = match coredl::download(&rel, None, &progress).await {
            Ok(z) => z,
            Err(direct) => match &via {
                Some(p) => coredl::download(&rel, Some(p), &progress).await.map_err(|_| direct)?,
                None => return Err(direct),
            },
        };
        let exe = coredl::extract_exe(&zip)?;
        self.stop_core_locked().await?;
        coredl::install(&self.paths, &exe)?;
        let failed = coredl::download_geodata(&self.paths, via.as_deref()).await;
        if !failed.is_empty() {
            tracing::warn!("geodata not downloaded: {failed:?} (mihomo fetches them itself on first start)");
        }
        self.settings.write().unwrap().core_path = None;
        self.save_settings()?;
        *self.version_cache.lock().unwrap() = None;
        if self.settings().auto_start_core {
            if let Err(e) = self.start_core_locked().await {
                self.set_error(&e);
            }
        }
        self.emit_state();
        Ok(rel.tag)
    }

    // ---------------------------------------------------------------- Xray install

    /// Where GitHub can be reached while connected: through our own proxy.
    pub(super) fn download_proxy(&self) -> Option<String> {
        self.running().then(|| format!("http://127.0.0.1:{}", self.settings().mixed_port))
    }

    /// The newest release of the app from the first of `feeds` that answers (a Tauri `latest.json`): directly, then
    /// through our own core when the site or GitHub is blocked.
    pub async fn app_latest(self: &Arc<Self>, feeds: &[&str]) -> Result<coredl::AppRelease> {
        let via = self.download_proxy();
        let mut last = Error::msg("no address to check");
        for url in feeds {
            for proxy in std::iter::once(None).chain(via.as_deref().map(Some)) {
                match coredl::app_release(url, proxy).await {
                    Ok(r) => return Ok(r),
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }

    /// Downloads an installer of the app, directly and then through our own core when that is blocked.
    pub async fn app_download(self: &Arc<Self>, url: &str, progress: impl Fn(u64, u64) + Send + Sync) -> Result<Vec<u8>> {
        match coredl::download_app(url, None, &progress).await {
            Ok(b) => Ok(b),
            Err(direct) => match self.download_proxy() {
                Some(p) => coredl::download_app(url, Some(&p), &progress).await.map_err(|_| direct),
                None => Err(direct),
            },
        }
    }

    /// Newest version of a core on GitHub next to the installed one.
    pub async fn core_latest(self: &Arc<Self>, kind: Kind) -> Result<CoreUpdate> {
        let via = self.download_proxy();
        let rel = match coredl::latest_of(kind, None).await {
            Ok(r) => r,
            Err(direct) => match &via {
                Some(p) => coredl::latest_of(kind, Some(p)).await.map_err(|_| direct)?,
                None => return Err(direct),
            },
        };
        let installed = match kind {
            Kind::Mihomo => self.resolve_core().ok().and_then(|b| self.cached_version(&b)),
            Kind::Xray => self.resolve_xray().and_then(|b| self.cached_xray_version(&b)),
        };
        let newer = installed.as_deref().is_none_or(|i| coredl::is_newer(i, &rel.tag));
        Ok(CoreUpdate {
            kind: if kind == Kind::Mihomo { "mihomo" } else { "xray" },
            installed,
            latest: rel.tag,
            newer,
        })
    }
}
