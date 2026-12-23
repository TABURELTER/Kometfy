//! Chain proxies.
//!
//! A chain `[A, B, C]` sends traffic client -> A -> B -> C -> target. mihomo expresses this with
//! `dialer-proxy`: "reach my server through that proxy". The original nodes stay untouched; for
//! every chain we add *clones* of hops 2..n whose `dialer-proxy` points at the previous hop, plus
//! a selectable group, so a node used standalone and inside a chain never interfere.
//!
//! The built-in WARP is not a server of the profile: a chain names it [`WARP_HOP`] and the closed
//! app hands its nodes over in [`WarpHop`].

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

use crate::{
    error::{Error, Result},
    paths::Paths,
    profiles::new_id,
    subscription,
    util::{k, put, str_of, strs, write_atomic},
};

pub const CHAIN_PREFIX: &str = "⛓ ";
pub const CHAINS_GROUP: &str = "⛓ Chains";
pub const MAX_HOPS: usize = 8;
/// The built-in WARP as a hop of a chain.
pub const WARP_HOP: &str = "@warp";
/// WARP as the first hop: one group for all chains, it moves between its endpoints by itself.
pub const WARP_ENTRY: &str = "⛓ ‹hop WARP›";

/// WARP's nodes for a chain: `entry` reaches Cloudflare from this network, `inner` through the hop before it.
#[derive(Debug, Clone, Default)]
pub struct WarpHop {
    pub entry: Vec<Mapping>,
    pub inner: Mapping,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Chain {
    pub id: String,
    pub name: String,
    /// Node names in traffic order: entry first, exit last.
    pub hops: Vec<String>,
    /// Profile the node names belong to. None = applies to any profile.
    pub profile: Option<String>,
    /// Servers named by the hops that the active subscription lacks, by name, taken from the chain's own
    /// subscription or any other one: the manager fills it before each build, so a saved chain keeps working
    /// whichever subscription is active. Never saved, never sent.
    #[serde(skip)]
    pub pool: HashMap<String, Mapping>,
}

/// Name of the selectable exit node (a clone of the last hop).
pub fn exit_name(c: &Chain) -> String {
    format!("{CHAIN_PREFIX}{}", c.name)
}

/// Name of the clone for hop `i` (0-based; the first one only when it needs a setting the original lacks).
pub fn hop_name(c: &Chain, i: usize) -> String {
    format!("{CHAIN_PREFIX}{} ‹hop {}›", c.name, i + 1)
}

/// True for the internal intermediate clones the UI should hide.
pub fn is_internal_hop(name: &str) -> bool {
    name.starts_with(CHAIN_PREFIX) && name.ends_with('›') && name.contains(" ‹hop ")
}

fn clean_name(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && *c != '‹' && *c != '›')
        .collect::<String>()
        .trim()
        .chars()
        .take(40)
        .collect()
}

pub struct ChainStore {
    path: PathBuf,
    items: Vec<Chain>,
}

impl ChainStore {
    pub fn load(paths: &Paths) -> Self {
        let items = fs::read_to_string(paths.chains_file())
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            path: paths.chains_file(),
            items,
        }
    }

    pub fn items(&self) -> &[Chain] {
        &self.items
    }

    /// Insert or update (by id). Returns the stored, sanitized chain.
    pub fn save(&mut self, mut c: Chain) -> Result<Chain> {
        c.name = clean_name(&c.name);
        c.hops = c
            .hops
            .iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .take(MAX_HOPS)
            .collect();
        if c.hops.is_empty() {
            return Err(Error::msg("a chain needs at least one hop"));
        }
        if c.id.is_empty() {
            c.id = new_id();
        } else if !c.id.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
            return Err(Error::msg("invalid chain id"));
        }
        if c.name.is_empty() {
            c.name = format!("Chain {}", self.items.len() + 1);
        }
        let base = c.name.clone();
        let mut n = 2;
        while exit_name(&c) == CHAINS_GROUP
            || self.items.iter().any(|o| o.id != c.id && o.name == c.name)
        {
            c.name = format!("{base} {n}");
            n += 1;
        }
        match self.items.iter_mut().find(|o| o.id == c.id) {
            Some(slot) => *slot = c.clone(),
            None => self.items.push(c.clone()),
        }
        self.persist()?;
        Ok(c)
    }

    pub fn remove(&mut self, id: &str) -> Result<()> {
        self.items.retain(|c| c.id != id);
        self.persist()
    }

    fn persist(&self) -> Result<()> {
        write_atomic(&self.path, serde_json::to_string_pretty(&self.items)?.as_bytes())
    }
}

#[derive(Debug, Default, Clone)]
pub struct InjectReport {
    pub exits: Vec<String>,
    pub broken: Vec<String>,
    /// A chain enters through WARP: [`WARP_ENTRY`] is in the config.
    pub warp_entry: bool,
}

/// The [`WARP_ENTRY`] group and its nodes.
fn warp_entry(warp: &WarpHop) -> (Vec<Value>, Mapping) {
    let mut names = Vec::new();
    let nodes = warp
        .entry
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let mut node = node.clone();
            let name = format!("{CHAIN_PREFIX}‹hop WARP {}›", i + 1);
            put(&mut node, "name", name.clone());
            names.push(name);
            Value::Mapping(node)
        })
        .collect();
    let mut g = Mapping::new();
    put(&mut g, "name", WARP_ENTRY);
    put(&mut g, "type", "url-test");
    put(&mut g, "url", subscription::TEST_URL);
    put(&mut g, "interval", 120u64);
    put(&mut g, "tolerance", 40u64);
    put(&mut g, "lazy", true);
    put(&mut g, "proxies", strs(names));
    (nodes, g)
}

/// Add chain clones + the `⛓ Chains` group to a runtime config.
pub fn inject(
    root: &mut Mapping,
    chains: &[Chain],
    main_groups: &[String],
    warp: Option<&WarpHop>,
) -> InjectReport {
    let mut report = InjectReport::default();

    let mut by_name: HashMap<String, Mapping> = HashMap::new();
    if let Some(seq) = root.get("proxies").and_then(Value::as_sequence) {
        for p in seq {
            if let Some(m) = p.as_mapping() {
                if let Some(n) = str_of(m, "name") {
                    by_name.insert(n.to_string(), m.clone());
                }
            }
        }
    }
    let group_names: HashSet<String> = root
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .map(|s| {
            s.iter()
                .filter_map(|g| g.as_mapping().and_then(|m| str_of(m, "name")).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut added: Vec<Value> = Vec::new();
    for c in chains {
        if c.hops.len() < 2 {
            continue;
        }
        // the chain's own pool (another subscription's server) wins over a same-named server of the active one
        let node = |name: &str| c.pool.get(name).or_else(|| by_name.get(name));
        let is_warp = |i: usize| c.hops.get(i).is_some_and(|h| h == WARP_HOP);
        // one WARP account holds one tunnel: a second WARP hop would fight the first
        let warp_ok = match c.hops.iter().filter(|h| *h == WARP_HOP).count() {
            0 => true,
            1 => warp.is_some(),
            _ => false,
        };
        let first_ok = is_warp(0) || node(&c.hops[0]).is_some() || group_names.contains(&c.hops[0]);
        let rest_ok = (1..c.hops.len()).all(|i| is_warp(i) || node(&c.hops[i]).is_some());
        if !(warp_ok && first_ok && rest_ok) {
            report.broken.push(c.name.clone());
            continue;
        }
        let last = c.hops.len() - 1;
        let mut prev = c.hops[0].clone();
        if is_warp(0) {
            report.warp_entry = true;
            prev = WARP_ENTRY.to_string();
        } else if let Some(first) = c.pool.get(&prev) {
            // a server the active config does not have: the chain brings its own copy
            let mut clone = first.clone();
            prev = hop_name(c, 0);
            put(&mut clone, "name", prev.clone());
            if is_warp(1) {
                put(&mut clone, "udp", true);
            }
            added.push(Value::Mapping(clone));
        } else if is_warp(1) {
            // WARP speaks UDP, and mihomo carries it only through a server that says `udp: true`
            if let Some(first) = by_name.get(&prev).filter(|m| m.get("udp").and_then(Value::as_bool) != Some(true)) {
                let mut clone = first.clone();
                prev = hop_name(c, 0);
                put(&mut clone, "name", prev.clone());
                put(&mut clone, "udp", true);
                added.push(Value::Mapping(clone));
            }
        }
        for i in 1..=last {
            let mut clone = match warp {
                Some(w) if is_warp(i) => w.inner.clone(),
                _ => node(&c.hops[i]).cloned().unwrap_or_default(),
            };
            let name = if i == last { exit_name(c) } else { hop_name(c, i) };
            put(&mut clone, "name", name.clone());
            put(&mut clone, "dialer-proxy", prev);
            if is_warp(i + 1) {
                put(&mut clone, "udp", true);
            }
            added.push(Value::Mapping(clone));
            prev = name;
        }
        report.exits.push(exit_name(c));
    }
    if report.exits.is_empty() {
        return report;
    }
    let entry_group = warp.filter(|_| report.warp_entry).map(|w| {
        let (nodes, group) = warp_entry(w);
        added.extend(nodes);
        group
    });

    match root.get_mut("proxies") {
        Some(Value::Sequence(seq)) => seq.extend(added),
        _ => {
            root.insert(k("proxies"), Value::Sequence(added));
        }
    }

    if !matches!(root.get("proxy-groups"), Some(Value::Sequence(_))) {
        root.insert(k("proxy-groups"), Value::Sequence(vec![]));
    }
    let Some(groups) = root.get_mut("proxy-groups").and_then(Value::as_sequence_mut) else {
        return report;
    };
    let mut g = Mapping::new();
    put(&mut g, "name", CHAINS_GROUP);
    put(&mut g, "type", "select");
    put(
        &mut g,
        "proxies",
        Value::Sequence(report.exits.iter().map(|e| Value::String(e.clone())).collect()),
    );
    groups.push(Value::Mapping(g));
    groups.extend(entry_group.map(Value::Mapping));

    for gv in groups.iter_mut() {
        let Value::Mapping(gm) = gv else { continue };
        let is_main = str_of(gm, "name").is_some_and(|n| main_groups.iter().any(|m| m == n));
        if !is_main {
            continue;
        }
        if let Some(Value::Sequence(list)) = gm.get_mut("proxies") {
            if !list.iter().any(|v| v.as_str() == Some(CHAINS_GROUP)) {
                list.push(Value::String(CHAINS_GROUP.to_string()));
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Mapping {
        let y = r#"
proxies:
  - {name: A, type: socks5, server: 1.1.1.1, port: 1}
  - {name: B, type: socks5, server: 2.2.2.2, port: 2}
  - {name: C, type: socks5, server: 3.3.3.3, port: 3}
proxy-groups:
  - {name: PROXY, type: select, proxies: [A, B, C, DIRECT]}
"#;
        serde_yaml::from_str::<Mapping>(y).unwrap()
    }

    fn chain(hops: &[&str]) -> Chain {
        Chain {
            id: "c1".into(),
            name: "Euro".into(),
            hops: hops.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn three_hops_link_through_dialer_proxy() {
        let mut root = sample();
        let r = inject(&mut root, &[chain(&["A", "B", "C"])], &["PROXY".into()], None);
        assert_eq!(r.exits, vec!["⛓ Euro".to_string()]);
        let proxies = root.get("proxies").and_then(Value::as_sequence).unwrap();
        assert_eq!(proxies.len(), 5);
        let hop2 = proxies[3].as_mapping().unwrap();
        assert_eq!(str_of(hop2, "name"), Some("⛓ Euro ‹hop 2›"));
        assert_eq!(str_of(hop2, "dialer-proxy"), Some("A"));
        assert_eq!(str_of(hop2, "server"), Some("2.2.2.2"));
        let exit = proxies[4].as_mapping().unwrap();
        assert_eq!(str_of(exit, "name"), Some("⛓ Euro"));
        assert_eq!(str_of(exit, "dialer-proxy"), Some("⛓ Euro ‹hop 2›"));
        assert_eq!(str_of(exit, "server"), Some("3.3.3.3"));
        // originals untouched
        assert!(proxies[1].as_mapping().unwrap().get("dialer-proxy").is_none());
        // group + reference from the main selector
        let groups = root.get("proxy-groups").and_then(Value::as_sequence).unwrap();
        assert_eq!(groups.len(), 2);
        let main = groups[0].as_mapping().unwrap();
        let list = main.get("proxies").and_then(Value::as_sequence).unwrap();
        assert!(list.iter().any(|v| v.as_str() == Some(CHAINS_GROUP)));
    }

    #[test]
    fn missing_node_marks_chain_broken() {
        let mut root = sample();
        let r = inject(&mut root, &[chain(&["A", "ZZZ"])], &[], None);
        assert!(r.exits.is_empty());
        assert_eq!(r.broken, vec!["Euro".to_string()]);
        assert_eq!(root.get("proxies").and_then(Value::as_sequence).unwrap().len(), 3);
    }

    #[test]
    fn a_chain_from_another_subscription_brings_its_servers() {
        let mut root = sample();
        let mut c = chain(&["X", "B"]);
        c.profile = Some("other".into());
        let x: Mapping = serde_yaml::from_str("{name: X, type: socks5, server: 9.9.9.9, port: 9}").unwrap();
        c.pool.insert("X".into(), x);
        let r = inject(&mut root, &[c], &[], None);
        assert_eq!(r.exits, vec!["⛓ Euro".to_string()]);
        // X is not in this config: its copy enters, and the exit (B, from the active one) goes through it
        assert_eq!(str_of(node(&root, "proxies", "⛓ Euro ‹hop 1›"), "server"), Some("9.9.9.9"));
        assert_eq!(str_of(node(&root, "proxies", "⛓ Euro"), "dialer-proxy"), Some("⛓ Euro ‹hop 1›"));
        assert_eq!(str_of(node(&root, "proxies", "⛓ Euro"), "server"), Some("2.2.2.2"));
    }

    fn warp() -> WarpHop {
        let node = |server: &str| serde_yaml::from_str(&format!("{{name: W, type: wireguard, server: {server}, udp: true}}")).unwrap();
        WarpHop { entry: vec![node("188.114.97.1"), node("188.114.96.2")], inner: node("162.159.192.1") }
    }

    fn node<'a>(root: &'a Mapping, list: &str, name: &str) -> &'a Mapping {
        let found = root.get(list).and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_mapping);
        found.into_iter().find(|m| str_of(m, "name") == Some(name)).unwrap_or_else(|| panic!("no {name}"))
    }

    #[test]
    fn warp_as_the_first_hop_is_a_group_of_its_endpoints() {
        let mut root = sample();
        let r = inject(&mut root, &[chain(&[WARP_HOP, "B"]), Chain { id: "c2".into(), name: "Two".into(), ..chain(&[WARP_HOP, "C"]) }], &["PROXY".into()], Some(&warp()));
        assert!(r.warp_entry && r.broken.is_empty());
        assert_eq!(str_of(node(&root, "proxies", "⛓ Euro"), "dialer-proxy"), Some(WARP_ENTRY));
        assert_eq!(str_of(node(&root, "proxies", "⛓ Two"), "dialer-proxy"), Some(WARP_ENTRY));
        let group = node(&root, "proxy-groups", WARP_ENTRY);
        let members: Vec<&str> = group.get("proxies").and_then(Value::as_sequence).unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(members.len(), 2, "one group for both chains");
        assert_eq!(str_of(node(&root, "proxies", members[1]), "server"), Some("188.114.96.2"));
        assert!(is_internal_hop(WARP_ENTRY) && members.iter().all(|m| is_internal_hop(m)));
    }

    #[test]
    fn warp_after_a_server_goes_through_it_over_udp() {
        let mut root = sample();
        let r = inject(&mut root, &[chain(&["A", WARP_HOP])], &[], Some(&warp()));
        assert!(!r.warp_entry);
        let exit = node(&root, "proxies", "⛓ Euro");
        assert_eq!(str_of(exit, "server"), Some("162.159.192.1"));
        // A does not say `udp: true`: a clone does, the original stays as it was
        assert_eq!(str_of(exit, "dialer-proxy"), Some("⛓ Euro ‹hop 1›"));
        assert_eq!(node(&root, "proxies", "⛓ Euro ‹hop 1›").get("udp").and_then(Value::as_bool), Some(true));
        assert!(node(&root, "proxies", "A").get("udp").is_none());

        let mut root = sample();
        inject(&mut root, &[chain(&["A", "B", WARP_HOP, "C"])], &[], Some(&warp()));
        assert_eq!(node(&root, "proxies", "⛓ Euro ‹hop 2›").get("udp").and_then(Value::as_bool), Some(true));
        assert_eq!(str_of(node(&root, "proxies", "⛓ Euro"), "dialer-proxy"), Some("⛓ Euro ‹hop 3›"));
    }

    #[test]
    fn without_warp_or_with_two_of_it_the_chain_is_broken() {
        for (hops, w) in [(vec![WARP_HOP, "B"], None), (vec![WARP_HOP, "A", WARP_HOP], Some(warp()))] {
            let mut root = sample();
            let r = inject(&mut root, &[chain(&hops)], &[], w.as_ref());
            assert_eq!(r.broken, vec!["Euro".to_string()]);
            assert!(r.exits.is_empty() && !r.warp_entry);
        }
    }

    #[test]
    fn hop_names_are_recognised_as_internal() {
        let c = chain(&["A", "B", "C"]);
        assert!(is_internal_hop(&hop_name(&c, 1)));
        assert!(!is_internal_hop(&exit_name(&c)));
    }
}
