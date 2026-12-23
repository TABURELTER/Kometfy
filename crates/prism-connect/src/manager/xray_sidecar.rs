//! Xray sidecar resolution, config sync, supervision, and installation.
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
    // ---------------------------------------------------------------- Xray helper core

    pub(super) fn resolve_xray(&self) -> Option<PathBuf> {
        if let Some(p) = self.settings.read().unwrap().xray.path.clone() {
            let p = PathBuf::from(p);
            if p.is_file() {
                return Some(p);
            }
        }
        let own = self.paths.xray_bin();
        own.is_file().then_some(own)
    }

    pub(super) fn cached_xray_version(&self, bin: &PathBuf) -> Option<String> {
        let mut g = self.xray_version_cache.lock().unwrap();
        if let Some((p, v)) = g.as_ref() {
            if p == bin {
                return v.clone();
            }
        }
        let v = xray::version(bin);
        *g = Some((bin.clone(), v.clone()));
        v
    }

    pub(super) fn set_xray_issue(&self, issue: Option<String>) {
        *self.xray_issue.lock().unwrap() = issue;
    }

    /// Xray's output goes to the same log as the core's, in the same shape.
    pub(super) fn xray_sink(&self) -> LineSink {
        let inner = self.sink();
        Arc::new(move |line: String| inner(xray::log_line(&line)))
    }

    /// DPI bypass in force for the active profile, and who asked for it.
    pub(super) fn effective_dpi(&self, s: &Settings) -> Option<(Dpi, &'static str)> {
        let store = self.profiles.lock().unwrap();
        pick_dpi(s, s.active_profile.as_deref().and_then(|id| store.get(id)))
    }

    /// Port and password of the private listener. A running helper keeps its own, so a reload
    /// that changes nothing for Xray produces the very same config.
    pub(super) fn xray_endpoint(&self) -> (u16, String) {
        if self.xray.pid().is_some() {
            if let Some(r) = self.xray_run.lock().unwrap().as_ref() {
                return (r.port, r.secret.clone());
            }
        }
        (free_port(), uuid::Uuid::new_v4().simple().to_string())
    }

    /// What the config builder needs to hand servers to Xray, or None when Xray has nothing to
    /// do (or is not installed, which is then reported as the issue).
    pub(super) fn xray_plan_input(&self, s: &Settings, refused: &BTreeMap<String, String>) -> Option<XrayRun> {
        let dpi = self.effective_dpi(s).map(|(d, _)| d);
        self.set_xray_issue(None);
        if s.xray.mode == XrayMode::Off {
            return None;
        }
        let Some(bin) = self.resolve_xray() else {
            // in `Auto` without DPI bypass only the profile can need it: `build_config` asks it
            if s.xray.mode == XrayMode::All || dpi.is_some() {
                self.set_xray_issue(Some("missing".into()));
            }
            return None;
        };
        let (port, secret) = self.xray_endpoint();
        Some(XrayRun {
            mode: s.xray.mode,
            dpi,
            core: self.cached_xray_version(&bin).as_deref().and_then(xray::version_tuple),
            port,
            secret,
            log_level: s.log_level.clone(),
            exe_name: bin.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "xray.exe".into()),
            refused: refused.clone(),
            linux_mark: (cfg!(target_os = "linux") && elevate::is_elevated()).then_some(config::LINUX_ROUTING_MARK),
        })
    }

    pub(super) fn stop_xray(&self) {
        self.xray.stop();
        *self.xray_run.lock().unwrap() = None;
    }

    pub(super) async fn spawn_xray(&self, bin: &Path, port: u16) -> Result<()> {
        self.xray.spawn(xray::command(bin, &self.paths.xray_config()), self.xray_sink())?;
        if !wait_listening(port, || self.xray.pid().is_some(), Duration::from_secs(8)).await {
            let tail = self.log_tail(6);
            self.xray.stop();
            return Err(Error::msg(if tail.is_empty() {
                "Xray did not start listening".to_string()
            } else {
                mihomo::summarize_error(&tail)
            }));
        }
        Ok(())
    }

    /// Make the helper match the config just built: start it, replace it, or stop it when no
    /// server needs it any more. The config is checked by Xray itself before anything is touched.
    pub(super) async fn sync_xray_locked(&self, built: &config::Built) -> Result<()> {
        let Some(x) = built.xray.as_ref() else {
            self.stop_xray();
            return Ok(());
        };
        let bin = self.resolve_xray().ok_or_else(|| Error::msg("the Xray core is not installed"))?;
        if let Some(r) = self.xray_run.lock().unwrap().as_ref() {
            if r.bin == bin && r.json == x.json && self.xray.pid().is_some() {
                return Ok(());
            }
        }
        let cfg = self.paths.xray_config();
        crate::util::write_atomic(&cfg, x.json.as_bytes())?;
        let (b, c) = (bin.clone(), cfg.clone());
        tokio::task::spawn_blocking(move || xray::validate(&b, &c))
            .await
            .map_err(|e| Error::msg(e.to_string()))??;
        self.stop_xray();
        self.spawn_xray(&bin, x.port).await?;
        info!("xray started: {} servers", x.nodes);
        *self.xray_run.lock().unwrap() = Some(XrayRunning {
            bin,
            port: x.port,
            secret: x.secret.clone(),
            json: x.json.clone(),
        });
        self.set_xray_issue(None);
        Ok(())
    }

    /// The helper died while it was wanted: start it again with the same config, but not in a
    /// loop. Servers behind it do not work in the meantime, the others do.
    pub(super) async fn revive_xray(self: &Arc<Self>) {
        let _g = self.op_lock("revive_xray").await;
        if self.xray.pid().is_some() || !self.expected_running.load(SeqCst) {
            return;
        }
        let Some((bin, port)) = self.xray_run.lock().unwrap().as_ref().map(|r| (r.bin.clone(), r.port)) else {
            return;
        };
        let tail = self.log_tail(4);
        warn!("xray exited unexpectedly\n{tail}");
        self.metrics.count(&format!("{}.xray", metrics::name::CORE_EXIT));
        self.metrics.event("core_exit", "xray");
        let recent = {
            let mut q = self.xray_revivals.lock().unwrap();
            q.retain(|t| t.elapsed() < Duration::from_secs(60));
            q.push_back(Instant::now());
            q.len()
        };
        let result = if recent > 3 {
            Err(Error::msg("it keeps stopping"))
        } else {
            self.spawn_xray(&bin, port).await
        };
        if let Err(e) = result {
            self.stop_xray();
            self.set_xray_issue(Some(format!("failed: {e}")));
            self.set_error(format!("Xray stopped unexpectedly. {e}"));
        }
        self.emit_state();
    }

    /// The helper may have been waiting for its program: bring it up now.
    pub(super) async fn after_xray_install(self: &Arc<Self>) {
        *self.xray_version_cache.lock().unwrap() = None;
        self.set_xray_issue(None);
        if self.running() {
            if let Err(e) = self.reload_locked().await {
                self.set_error(&e);
            }
        }
        self.emit_state();
    }

    /// Download the official Xray release, verify it and install it. Emits `core-download` progress.
    pub async fn download_xray(self: &Arc<Self>) -> Result<String> {
        let _g = self.op_lock("download_xray").await;
        let via = self.download_proxy();
        let rel = match coredl::latest_of(Kind::Xray, None).await {
            Ok(r) => r,
            Err(direct) => match &via {
                Some(p) => coredl::latest_of(Kind::Xray, Some(p)).await.map_err(|_| direct)?,
                None => return Err(direct),
            },
        };
        let emit = self.emit.clone();
        let tag = rel.tag.clone();
        let progress = move |done: u64, total: u64| {
            emit("core-download", json!({ "done": done, "total": total, "tag": tag, "kind": "xray" }));
        };
        let zip = match coredl::download(&rel, None, &progress).await {
            Ok(z) => z,
            Err(direct) => match &via {
                Some(p) => coredl::download(&rel, Some(p), &progress).await.map_err(|_| direct)?,
                None => return Err(direct),
            },
        };
        let exe = coredl::extract_exe(&zip)?;
        // the running helper holds xray.exe open: stop it, the reload below starts it again
        self.stop_xray();
        if let Err(e) = coredl::install_xray(&self.paths, &exe) {
            self.after_xray_install().await;
            return Err(e);
        }
        self.settings.write().unwrap().xray.path = None;
        self.save_settings()?;
        self.after_xray_install().await;
        Ok(rel.tag)
    }

    /// Use an `xray.exe` the user points to: it is copied into the app folder.
    pub async fn install_xray(self: &Arc<Self>, from: String) -> Result<()> {
        let _g = self.op_lock("install_xray").await;
        let src = PathBuf::from(from);
        if !src.is_file() {
            return Err(Error::msg("core file not found"));
        }
        if src != self.paths.xray_bin() {
            let exe = std::fs::read(&src)?;
            self.stop_xray();
            if let Err(e) = coredl::install_xray(&self.paths, &exe) {
                self.after_xray_install().await;
                return Err(e);
            }
        }
        self.settings.write().unwrap().xray.path = None;
        self.save_settings()?;
        self.after_xray_install().await;
        Ok(())
    }
}
