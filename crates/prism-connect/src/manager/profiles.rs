//! Subscription fetching, profile CRUD, user rules, and multi-hop chains.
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
    // ---------------------------------------------------------------- profiles

    /// Download a subscription. The device id goes along unless the user switched that off.
    pub(super) async fn fetch_subscription(&self, url: &str) -> Result<subscription::Fetched> {
        let r = self.fetch_subscription_inner(url).await;
        match &r {
            Ok(_) => self.metrics.count(metrics::name::SUB_OK),
            Err(e) => self.metrics.failed(metrics::name::SUB_FAILED, metrics::classify(Stage::Subscription, e)),
        }
        r
    }

    pub(super) async fn fetch_subscription_inner(&self, url: &str) -> Result<subscription::Fetched> {
        let s = self.settings();
        let device = s.hwid.then(device::info);
        match subscription::fetch(url, None, device.as_ref()).await {
            Ok(f) => Ok(f),
            // the provider answered (device limit, id required): asking again through a proxy changes nothing
            Err(direct) if self.running() && !direct.to_string().starts_with("HWID_") => {
                let via = format!("http://127.0.0.1:{}", s.mixed_port);
                subscription::fetch(url, Some(&via), device.as_ref()).await.map_err(|_| direct)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn import_profile(self: &Arc<Self>, input: &str, name: Option<String>) -> Result<ProfileMeta> {
        let unwrapped = happ::unwrap(input.trim())?;
        let text = unwrapped.as_deref().unwrap_or(input).trim();
        if text.is_empty() {
            return Err(Error::msg("nothing to import"));
        }
        let name = name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
        let is_url = !text.contains('\n') && (text.starts_with("http://") || text.starts_with("https://"));
        let now = chrono::Utc::now().to_rfc3339();
        let (meta, yaml) = if is_url {
            let f = self.fetch_subscription(text).await?;
            let norm = subscription::normalize(&f.body)?;
            let fallback = url::Url::parse(text)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
                .unwrap_or_else(|| "Subscription".into());
            let remote_title = f.title.clone().or_else(|| f.filename.clone());
            let mut meta = ProfileMeta {
                id: new_id(),
                name: name.clone().or_else(|| remote_title.clone()).unwrap_or(fallback),
                url: Some(text.to_string()),
                source: norm.source,
                nodes: norm.nodes,
                updated_at: Some(now),
                interval_hours: f.interval_hours.unwrap_or(24),
                usage: f.usage,
                announce: None,
                support_url: None,
                web_url: None,
                dpi: None,
                hwid_active: false,
                tasks_url: None,
                reports_url: None,
                remote_title: None,
                name_custom: name.is_some(),
                is_warp: false,
            };
            meta.apply_meta(f.meta, remote_title);
            (meta, norm.yaml)
        } else {
            let norm = subscription::normalize(text)?;
            let count = self.profiles.lock().unwrap().items().len() + 1;
            let meta = ProfileMeta {
                id: new_id(),
                name: name.clone().unwrap_or_else(|| format!("Profile {count}")),
                url: None,
                source: norm.source,
                nodes: norm.nodes,
                updated_at: Some(now),
                interval_hours: 0,
                usage: None,
                announce: None,
                support_url: None,
                web_url: None,
                dpi: None,
                hwid_active: false,
                tasks_url: None,
                reports_url: None,
                remote_title: None,
                name_custom: name.is_some(),
                is_warp: false,
            };
            (meta, norm.yaml)
        };
        // make sure the result can become a runtime config
        config::build(Some(&yaml), None, &self.settings(), &[], false)?;
        let first = {
            let mut store = self.profiles.lock().unwrap();
            store.add(meta.clone(), &yaml)?;
            self.settings.read().unwrap().active_profile.is_none()
        };
        if first {
            self.select_profile(&meta.id).await?;
        } else {
            self.emit_state();
        }
        Ok(meta)
    }

    pub async fn select_profile(self: &Arc<Self>, id: &str) -> Result<()> {
        let _g = self.op_lock("select_profile").await;
        if self.profiles.lock().unwrap().get(id).is_none() {
            return Err(Error::msg("profile not found"));
        }
        let (previous, prev_app_mode) = {
            let mut g = self.settings.write().unwrap();
            let prev_mode = g.app_mode;
            // Explicitly picking a subscription while in Free mode leaves Free mode so the core actually loads
            // the subscription's servers instead of reloading with an empty proxy list.
            if g.app_mode == crate::settings::AppMode::FreeAntiDpi {
                g.app_mode = crate::settings::AppMode::SmartHybridVpn;
            }
            (g.active_profile.replace(id.to_string()), prev_mode)
        };
        let r = self.reload_locked().await;
        if let Err(e) = &r {
            let mut g = self.settings.write().unwrap();
            g.active_profile = previous;
            g.app_mode = prev_app_mode;
            self.set_error(e);
        }
        self.save_settings()?;
        if r.is_ok() && cfg!(windows) && self.zapret.pid().is_some() {
            // Refresh ipset-exclude-vpn.txt for the newly selected profile's servers, then ensure
            // Smart Combo rules (`kometfy-youtube` / `kometfy-discord`) are reloaded in mihomo.
            let _ = self.set_zapret_locked(true).await;
            self.reroute_dpi_locked().await;
        }
        self.emit_state();
        r
    }

    pub async fn update_profile(self: &Arc<Self>, id: &str) -> Result<ProfileMeta> {
        let (url, existing_nodes) = {
            let store = self.profiles.lock().unwrap();
            let p = store.get(id).ok_or_else(|| Error::msg("profile not found"))?;
            (
                p.url.clone().ok_or_else(|| Error::msg("local profiles have nothing to update"))?,
                p.nodes,
            )
        };
        let f = self.fetch_subscription(&url).await?;
        let norm = subscription::normalize(&f.body)?;
        let built = config::build(Some(&norm.yaml), None, &self.settings(), &[], false)?;
        if existing_nodes > 0 && norm.nodes == 0 && built.info.proxy_count == 0 {
            let has_providers = serde_yaml::from_str::<serde_yaml::Value>(&norm.yaml)
                .ok()
                .and_then(|v| v.get("proxy-providers").and_then(|p| p.as_mapping()).map(|m| !m.is_empty()))
                .unwrap_or(false);
            if !has_providers {
                return Err(Error::msg("subscription returned no servers; kept the existing list"));
            }
        }
        let remote_title = f.title.clone().or_else(|| f.filename.clone());
        let (meta, changed) = {
            let mut store = self.profiles.lock().unwrap();
            // many panels answer with identical content; skip the disk write and the core reload then
            let changed = store.read(id).map(|old| old != norm.yaml).unwrap_or(true);
            if changed {
                store.write(id, &norm.yaml)?;
            }
            let p = store.get_mut(id).ok_or_else(|| Error::msg("profile not found"))?;
            p.nodes = norm.nodes;
            p.source = norm.source;
            p.usage = f.usage.or(p.usage.take());
            p.updated_at = Some(chrono::Utc::now().to_rfc3339());
            // a new DPI instruction changes how the servers are run, so it needs a reload as well
            let old_dpi = p.dpi.clone();
            p.apply_meta(f.meta, remote_title);
            let changed = changed || old_dpi != p.dpi;
            let out = p.clone();
            store.save_index()?;
            (out, changed)
        };
        if changed && self.settings().active_profile.as_deref() == Some(id) {
            let _g = self.op_lock("update_profile").await;
            if let Err(e) = self.reload_locked().await {
                self.set_error(&e);
            }
        }
        self.emit_state();
        Ok(meta)
    }

    /// Refresh every remote profile that is due (or all of them when `force`).
    pub async fn update_all_profiles(self: &Arc<Self>, force: bool) -> Vec<String> {
        let due: Vec<(String, String)> = {
            let store = self.profiles.lock().unwrap();
            store
                .items()
                .iter()
                .filter(|p| p.url.is_some())
                .filter(|p| {
                    force
                        || p.interval_hours > 0
                            && p.updated_at
                                .as_deref()
                                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                                .is_none_or(|t| {
                                    chrono::Utc::now().signed_duration_since(t).num_hours()
                                        >= p.interval_hours as i64
                                })
                })
                .map(|p| (p.id.clone(), p.name.clone()))
                .collect()
        };
        let mut failed = Vec::new();
        for (id, name) in due {
            match self.update_profile(&id).await {
                Ok(_) => info!("subscription updated"),
                Err(e) => {
                    // scrubbed: an error can carry the subscription link
                    warn!("subscription update failed: {}", crate::diagnostics::scrub(&e.to_string()));
                    failed.push(format!("{name}: {e}"));
                }
            }
        }
        failed
    }

    pub async fn remove_profile(self: &Arc<Self>, id: &str) -> Result<()> {
        let _g = self.op_lock("remove_profile").await;
        self.profiles.lock().unwrap().remove(id)?;
        let was_active = self.settings().active_profile.as_deref() == Some(id);
        if was_active {
            let next = self.profiles.lock().unwrap().items().first().map(|p| p.id.clone());
            self.settings.write().unwrap().active_profile = next;
            self.save_settings()?;
            if let Err(e) = self.reload_locked().await {
                self.set_error(&e);
            }
        }
        self.emit_state();
        Ok(())
    }

    /// A name the user types is theirs: a rename on the provider's side no longer replaces it.
    /// Typing the provider's own name hands the profile back to the provider.
    pub fn rename_profile(&self, id: &str, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::msg("name cannot be empty"));
        }
        {
            let mut store = self.profiles.lock().unwrap();
            let p = store.get_mut(id).ok_or_else(|| Error::msg("profile not found"))?;
            p.name = name.to_string();
            p.name_custom = p.remote_title.as_deref() != Some(name);
            store.save_index()?;
        }
        self.emit_state();
        Ok(())
    }

    /// Back to the name the provider gave the subscription (and follow its renames again).
    pub fn reset_profile_name(&self, id: &str) -> Result<()> {
        {
            let mut store = self.profiles.lock().unwrap();
            let p = store.get_mut(id).ok_or_else(|| Error::msg("profile not found"))?;
            let title = p
                .remote_title
                .clone()
                .ok_or_else(|| Error::msg("the provider has not named this subscription"))?;
            p.name = title;
            p.name_custom = false;
            store.save_index()?;
        }
        self.emit_state();
        Ok(())
    }

    /// `happ://crypt4/...` for a subscription: the address is hidden inside the link.
    pub fn profile_happ_link(&self, id: &str) -> Result<String> {
        let url = {
            let store = self.profiles.lock().unwrap();
            let p = store.get(id).ok_or_else(|| Error::msg("profile not found"))?;
            p.url.clone().ok_or_else(|| Error::msg("only a subscription link can be encrypted"))?
        };
        happ::crypt4(&url)
    }

    /// Open a link from the UI (support page, Happ) in the program Windows picks for it.
    pub fn open_link(&self, url: &str) -> Result<()> {
        opener::open_url(url)
    }

    /// This PC as the provider of a subscription sees it.
    pub fn device(&self) -> device::Device {
        device::info()
    }

    pub fn read_profile(&self, id: &str) -> Result<String> {
        self.profiles.lock().unwrap().read(id)
    }

    pub async fn write_profile(self: &Arc<Self>, id: &str, text: &str) -> Result<()> {
        config::build(Some(text), None, &self.settings(), &[], false)?;
        let old = self.profiles.lock().unwrap().read(id)?;
        let (nodes, old_nodes) = (config::list_nodes(text).len(), config::list_nodes(&old).len());
        {
            let mut store = self.profiles.lock().unwrap();
            store.write(id, text)?;
            if let Some(p) = store.get_mut(id) {
                p.nodes = nodes;
            }
            store.save_index()?;
        }
        if self.settings().active_profile.as_deref() == Some(id) {
            let _g = self.op_lock("write_profile").await;
            if let Err(e) = self.reload_locked().await {
                // the old text with its own count, in the index on disk too
                let mut store = self.profiles.lock().unwrap();
                let _ = store.write(id, &old);
                if let Some(p) = store.get_mut(id) {
                    p.nodes = old_nodes;
                }
                let _ = store.save_index();
                drop(store);
                self.emit_state();
                return Err(e);
            }
        }
        self.emit_state();
        Ok(())
    }

    pub fn profile_nodes(&self, id: &str) -> Result<Vec<NodeInfo>> {
        Ok(config::list_nodes(&self.profiles.lock().unwrap().read(id)?))
    }

    /// Replace the user's rule list. A list the core refuses is rolled back, so a typo in a regex
    /// can never leave the app without a working config.
    pub async fn set_rules(self: &Arc<Self>, list: Vec<UserRule>) -> Result<Vec<UserRule>> {
        let _g = self.op_lock("set_rules").await;
        let previous = self.rules.lock().unwrap().items().to_vec();
        let saved = self.rules.lock().unwrap().replace(list)?;
        if let Err(e) = self.apply_config_locked().await {
            let _ = self.rules.lock().unwrap().replace(previous);
            let _ = self.apply_config_locked().await;
            self.emit_state();
            return Err(e);
        }
        self.emit_state();
        Ok(saved)
    }

    // ---------------------------------------------------------------- chains

    pub async fn save_chain(self: &Arc<Self>, mut c: Chain) -> Result<Chain> {
        if c.hops.iter().any(|h| h == chain::WARP_HOP) {
            self.prepare_warp_hop(&c).await?;
        }
        let _g = self.op_lock("save_chain").await;
        if c.profile.is_none() {
            c.profile = self.settings().active_profile;
        }
        let saved = self.chains.lock().unwrap().save(c)?;
        if let Err(e) = self.reload_locked().await {
            self.set_error(&e);
        }
        self.emit_state();
        Ok(saved)
    }

    /// Gives each chain the servers its hops name that the active subscription lacks: from the chain's own
    /// subscription first, then from any other, so choosing another subscription never breaks a saved chain.
    /// The built-in WARP profile stays out (its hop is `@warp`). shortcut: a hop is a server's name only, so a
    /// name found in two subscriptions resolves to the chain's own one, else the first found; keep each hop's
    /// subscription in the chain if that ever picks the wrong server.
    pub(super) fn fill_chain_pools(&self, chains: &mut [Chain], active: Option<&str>, active_yaml: Option<&str>) {
        if chains.is_empty() {
            return;
        }
        let hidden = self.warp_profile_id();
        let own = active_yaml.map(config::proxies_by_name).unwrap_or_default();
        let subs: Vec<(String, std::collections::HashMap<String, serde_yaml::Mapping>)> = {
            let store = self.profiles.lock().unwrap();
            store
                .items()
                .iter()
                .filter(|p| Some(p.id.as_str()) != active && Some(&p.id) != hidden.as_ref())
                .filter_map(|p| store.read(&p.id).ok().map(|y| (p.id.clone(), config::proxies_by_name(&y))))
                .collect()
        };
        for c in chains.iter_mut() {
            let home = c.profile.as_deref().filter(|h| Some(*h) != active);
            let home = home.and_then(|id| subs.iter().find(|(sid, _)| sid == id)).map(|(_, m)| m);
            for h in c.hops.iter().filter(|h| *h != chain::WARP_HOP) {
                let found = home.and_then(|m| m.get(h)).or_else(|| {
                    if own.contains_key(h) {
                        None
                    } else {
                        subs.iter().find_map(|(_, m)| m.get(h))
                    }
                });
                if let Some(m) = found {
                    c.pool.insert(h.clone(), m.clone());
                }
            }
        }
    }

    pub async fn remove_chain(self: &Arc<Self>, id: &str) -> Result<()> {
        let _g = self.op_lock("remove_chain").await;
        self.chains.lock().unwrap().remove(id)?;
        if let Err(e) = self.reload_locked().await {
            self.set_error(&e);
        }
        self.emit_state();
        Ok(())
    }

    /// Route default traffic through the chain: pick it in the chains group and point the main
    /// selector groups (and GLOBAL) at that group.
    pub async fn activate_chain(self: &Arc<Self>, id: &str) -> Result<()> {
        let _operation = self.op_lock("activate_chain").await;
        let chain = self
            .chains
            .lock()
            .unwrap()
            .items()
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .ok_or_else(|| Error::msg("chain not found"))?;
        let exit = chain::exit_name(&chain);
        if !self.running() {
            return Err(Error::msg("start the core first"));
        }
        // a chain from another subscription needs no rebinding: each build brings its servers along
        // (fill_chain_pools), whichever subscription is active
        let mut info = self.build_info.lock().unwrap().clone();
        // A prior save may have left the running core on an older config.
        // Surface its real reload error instead of misreporting a missing server.
        if !info.chain_exits.contains(&exit) {
            self.reload_locked().await.map_err(|error| Error::msg(format!("could not apply chain configuration: {error}")))?;
            info = self.build_info.lock().unwrap().clone();
        }
        if !info.chain_exits.contains(&exit) {
            return Err(Error::msg(
                "this chain is not active in the current profile (a node is missing or it needs at least two hops)",
            ));
        }
        let ctl = self.controller();
        ctl.request("PUT", &format!("/proxies/{}", enc(CHAINS_GROUP)), Some(json!({ "name": exit })))
            .await?;
        for g in &info.main_groups {
            ctl.request("PUT", &format!("/proxies/{}", enc(g)), Some(json!({ "name": CHAINS_GROUP })))
                .await?;
        }
        let _ = ctl
            .request("PUT", "/proxies/GLOBAL", Some(json!({ "name": CHAINS_GROUP })))
            .await;
        ctl.close_all_connections().await;
        Ok(())
    }
}
