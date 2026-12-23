//! Failure classification, connect step codes, and privacy-safe daily error summary.
use crate::error::Error;
use super::name;

/// The day's failures as the statistics send them (`errors`): codes and counts from fixed lists, never a message.
/// `core.not_ready` (a failed connection by its code), `hang.connect` (what hung), `log.manager` (errors the log saw
/// in a module).
pub fn errors_for_stats(counts: &std::collections::BTreeMap<String, u64>) -> serde_json::Map<String, serde_json::Value> {
    let connect = format!("{}.", name::CONNECT_ERROR);
    let hang = format!("{}.", name::HANG);
    let log = format!("{}.", name::LOG_ERROR);
    counts
        .iter()
        .filter_map(|(k, n)| {
            let key = if let Some(code) = k.strip_prefix(&connect) {
                code.to_string()
            } else if k.starts_with(&hang) {
                k.clone()
            } else {
                format!("log.{}", k.strip_prefix(&log)?)
            };
            Some((key, serde_json::json!(n)))
        })
        .collect()
}

/// Why something failed. Only the first two count against PrismRoute's own reliability: somebody
/// else's server being down, a provider's refusal or the user's own choice are not its fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// A bug or a broken file/registry operation on this PC.
    App,
    /// mihomo or Xray: would not start, refused the config, died, or the TUN adapter did not come up.
    Core,
    /// The subscription: provider refused it, device limit, the file is not a profile.
    Subscription,
    /// Timeouts, DNS, refused or reset connections: the network between here and a remote server.
    Network,
    /// The user decided: administrator rights were not given, no core installed, input was invalid.
    User,
}

impl Fail {
    pub fn as_str(self) -> &'static str {
        match self {
            Fail::App => "app",
            Fail::Core => "core",
            Fail::Subscription => "subscription",
            Fail::Network => "network",
            Fail::User => "user",
        }
    }
}

/// Where an operation stopped; the same message means different things at different steps.
#[derive(Debug, Clone, Copy)]
pub enum Stage {
    /// Building the config, starting the core, waiting for its controller.
    Start,
    /// Turning on the system proxy or TUN.
    Capture,
    /// Downloading or reading a subscription.
    Subscription,
}

pub fn classify(stage: Stage, e: &Error) -> Fail {
    match e {
        Error::NeedAdmin | Error::CoreMissing | Error::WarpQuotaExceeded(_) => Fail::User,
        Error::ZapretNoStrategy(_) => Fail::Network,
        Error::ZapretStartFailed(_) => Fail::Core,
        Error::Yaml(_) => Fail::Subscription,
        Error::Io(_) | Error::Json(_) => Fail::App,
        Error::Msg(m) => classify_text(stage, m),
    }
}

fn classify_text(stage: Stage, text: &str) -> Fail {
    let m = text.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| m.contains(w));
    if has(&[
        "timed out",
        "timeout",
        "dns error",
        "connection refused",
        "connection reset",
        "unreachable",
        "error sending request",
        "tls handshake",
        "certificate",
        "connection closed",
        "no network connection",
    ]) {
        return Fail::Network;
    }
    match stage {
        Stage::Subscription => Fail::Subscription,
        Stage::Start if has(&["subscription", "profile", "no servers"]) => Fail::Subscription,
        Stage::Start => Fail::Core,
        Stage::Capture if has(&["tun", "adapter"]) => Fail::Core,
        Stage::Capture => Fail::App,
    }
}

/// How far a connection got before it failed. With the error's text it gives the failure's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Step {
    /// The core, its config and the Xray helper: before the core is checked.
    Prepare = 0,
    /// The core checks the config (`mihomo -t`).
    Check = 1,
    /// The core process is started.
    Launch = 2,
    /// Waiting for the core's controller.
    Ready = 3,
    /// The core runs: turning on the system proxy or TUN.
    Capture = 4,
}

impl Step {
    pub fn from_u8(v: u8) -> Step {
        match v {
            1 => Step::Check,
            2 => Step::Launch,
            3 => Step::Ready,
            4 => Step::Capture,
            _ => Step::Prepare,
        }
    }
}

/// A failure's code for the statistics: its kind and a reason from this fixed list, never the error's text, which
/// can name a server, a file of the user's or an address. `core.not_ready`, `network.timeout`, `app.capture`...
pub fn code(fail: Fail, step: Step, e: &Error) -> &'static str {
    let text = e.to_string().to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
    match fail {
        Fail::Network if has(&["timed out", "timeout"]) => "network.timeout",
        Fail::Network if has(&["dns"]) => "network.dns",
        Fail::Network if has(&["refused"]) => "network.refused",
        Fail::Network if has(&["reset", "connection closed"]) => "network.reset",
        Fail::Network if has(&["tls", "certificate"]) => "network.tls",
        Fail::Network => "network.other",
        Fail::Subscription if matches!(e, Error::Yaml(_)) || has(&["not a profile", "yaml"]) => "subscription.format",
        Fail::Subscription if has(&["no servers"]) => "subscription.empty",
        Fail::Subscription if has(&["401", "403", "404", "forbidden", "device", "limit"]) => "subscription.refused",
        Fail::Subscription => "subscription.other",
        Fail::Core if has(&["address already in use", "only one usage of each socket address", "os error 10048"]) => "core.port",
        Fail::Core if has(&["os error 104", "connection reset", "broken pipe", "unexpected eof"]) => "core.ipc_reset",
        Fail::Core if has(&["invalid mtu", "bad mtu", "mipstack"]) => "core.tun_mtu",
        Fail::Core if has(&["vpnservice", "vpn permission", "prepare vpn", "tun fd", "android"]) => "android.vpn_prepare",
        Fail::Core if has(&["wintun", "tun device", "tun adapter", "tun interface"]) => "core.tun",
        Fail::Core if has(&["geoip", "geosite", "mmdb", "geodata"]) => "core.geodata",
        Fail::Core if has(&["rule lists", "initial provider"]) => "core.providers",
        Fail::Core if has(&["xray"]) => "core.xray",
        Fail::Core => match step {
            Step::Check => "core.config",
            Step::Launch => "core.launch",
            Step::Ready => "core.not_ready",
            _ => "core.other",
        },
        Fail::App if has(&["windivert"]) => "zapret.windivert",
        Fail::App if has(&["winws", "nfqws", "zapret"]) => "zapret.start",
        Fail::App if has(&["masque"]) => "warp.masque_enroll",
        Fail::App if has(&["warp"]) => "warp.register",
        Fail::App if has(&["os error 104", "econnreset"]) => "core.ipc_reset",
        Fail::App if step == Step::Capture => "app.capture",
        Fail::App if matches!(e, Error::Io(_) | Error::Json(_)) => "app.files",
        Fail::App => "app.other",
        Fail::User if matches!(e, Error::NeedAdmin) => "user.admin",
        Fail::User if matches!(e, Error::CoreMissing) => "user.no_core",
        Fail::User => "user.other",
    }
}
