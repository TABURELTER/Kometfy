//! Physical network interface change detection and seamless transition state machine.
//!
//! Used by `Manager` to distinguish transient handoffs (`WentOffline` -> `RecoveredOnline`)
//! from silent subnet/AP switches (`InterfaceChanged`), and on Windows to receive immediate
//! OS-level IP/route change notifications from `iphlpapi.dll`.

use std::net::IpAddr;

/// Sorted, deduplicated snapshot of active non-virtual local network `(interface, ip)` pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkFingerprint {
    addrs: Vec<(String, IpAddr)>,
}

impl NetworkFingerprint {
    /// Capture live operating-system interfaces, excluding `skip_tun` and virtual/local-only ranges.
    pub fn capture(skip_tun: &str) -> Self {
        let Ok(list) = if_addrs::get_if_addrs() else {
            return Self::default();
        };
        Self::from_interfaces(
            skip_tun,
            list.iter()
                .map(|iface| (iface.name.as_str(), iface.ip(), iface.is_oper_up() && !iface.is_loopback())),
        )
    }

    /// Pure builder used by both `capture` and deterministic unit tests.
    pub fn from_interfaces<'a>(
        skip_tun: &str,
        items: impl IntoIterator<Item = (&'a str, IpAddr, bool)>,
    ) -> Self {
        let mut addrs = Vec::new();
        for (name, ip, usable) in items {
            if !usable || is_virtual_interface(name, skip_tun) || is_ignored_ip(ip) {
                continue;
            }
            addrs.push((name.to_string(), ip));
        }
        addrs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.to_string().cmp(&b.1.to_string())));
        addrs.dedup();
        Self { addrs }
    }

    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }

    pub fn len(&self) -> usize {
        self.addrs.len()
    }
}

fn is_virtual_interface(name: &str, skip_tun: &str) -> bool {
    if !skip_tun.is_empty() && name.eq_ignore_ascii_case(skip_tun) {
        return true;
    }
    if name.eq_ignore_ascii_case("PrismTun") {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utun") || lower.starts_with("wintun")
}

fn is_ignored_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // Link-local (169.254.0.0/16) and RFC 2544 / mihomo fake-ip range (198.18.0.0/15).
            (a == 169 && b == 254) || (a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // IPv6 link-local (fe80::/10).
            (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Network transition observed between two samples/events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkTransition {
    Unchanged,
    WentOffline,
    RecoveredOnline,
    InterfaceChanged,
}

/// Stateful transition detector tolerating brief handoffs and catching same-IP Wi-Fi roams.
#[derive(Debug, Default)]
pub struct NetworkTracker {
    last_online: Option<NetworkFingerprint>,
    offline: bool,
}

impl NetworkTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe `current` adapters and whether an OS network change event fired (`os_event`).
    pub fn observe(&mut self, current: NetworkFingerprint, os_event: bool) -> NetworkTransition {
        if current.is_empty() {
            if self.offline {
                return NetworkTransition::Unchanged;
            }
            self.offline = true;
            return NetworkTransition::WentOffline;
        }
        if self.offline {
            self.offline = false;
            self.last_online = Some(current);
            return NetworkTransition::RecoveredOnline;
        }
        let Some(prev) = &self.last_online else {
            self.last_online = Some(current);
            return NetworkTransition::Unchanged;
        };
        if prev != &current {
            self.last_online = Some(current);
            return NetworkTransition::InterfaceChanged;
        }
        if os_event {
            return NetworkTransition::InterfaceChanged;
        }
        NetworkTransition::Unchanged
    }
}

#[cfg(windows)]
mod win {
    use std::{ffi::c_void, sync::Arc};

    use tokio::sync::Notify;
    use windows_sys::Win32::{
        Foundation::{HANDLE, NO_ERROR},
        NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2,
            MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        },
        Networking::WinSock::AF_UNSPEC,
    };

    /// RAII wrapper around Windows `NotifyIpInterfaceChange` and `NotifyRouteChange2`.
    pub struct WindowsNetworkNotifier {
        iface_handle: HANDLE,
        route_handle: HANDLE,
        iface_ctx: *mut Arc<Notify>,
        route_ctx: *mut Arc<Notify>,
    }

    // Windows IP Helper notification handles can safely be cancelled from any thread on Drop.
    unsafe impl Send for WindowsNetworkNotifier {}
    unsafe impl Sync for WindowsNetworkNotifier {}

    unsafe extern "system" fn on_iface_change(
        ctx: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        if let Some(notify) = ctx.cast::<Arc<Notify>>().as_ref() {
            notify.notify_one();
        }
    }

    unsafe extern "system" fn on_route_change(
        ctx: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        if let Some(notify) = ctx.cast::<Arc<Notify>>().as_ref() {
            notify.notify_one();
        }
    }

    impl WindowsNetworkNotifier {
        /// Subscribe to Windows IP interface and routing table updates.
        pub fn start(notify: Arc<Notify>) -> std::io::Result<Self> {
            let iface_ctx = Box::into_raw(Box::new(notify.clone()));
            let mut iface_handle: HANDLE = std::ptr::null_mut();
            let err1 = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(on_iface_change),
                    iface_ctx.cast(),
                    0,
                    &mut iface_handle,
                )
            };
            if err1 != NO_ERROR {
                unsafe {
                    drop(Box::from_raw(iface_ctx));
                }
                return Err(std::io::Error::from_raw_os_error(err1 as i32));
            }

            let route_ctx = Box::into_raw(Box::new(notify));
            let mut route_handle: HANDLE = std::ptr::null_mut();
            let err2 = unsafe {
                NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(on_route_change),
                    route_ctx.cast(),
                    0,
                    &mut route_handle,
                )
            };
            if err2 != NO_ERROR {
                unsafe {
                    if !iface_handle.is_null() {
                        CancelMibChangeNotify2(iface_handle);
                    }
                    drop(Box::from_raw(iface_ctx));
                    drop(Box::from_raw(route_ctx));
                }
                return Err(std::io::Error::from_raw_os_error(err2 as i32));
            }

            Ok(Self {
                iface_handle,
                route_handle,
                iface_ctx,
                route_ctx,
            })
        }
    }

    impl Drop for WindowsNetworkNotifier {
        fn drop(&mut self) {
            // Cancel both notifications FIRST so any in-flight OS callbacks complete before
            // the context pointers are freed.
            unsafe {
                if !self.iface_handle.is_null() {
                    CancelMibChangeNotify2(self.iface_handle);
                }
                if !self.route_handle.is_null() {
                    CancelMibChangeNotify2(self.route_handle);
                }
                if !self.iface_ctx.is_null() {
                    drop(Box::from_raw(self.iface_ctx));
                }
                if !self.route_ctx.is_null() {
                    drop(Box::from_raw(self.route_ctx));
                }
            }
        }
    }
}

#[cfg(windows)]
pub use win::WindowsNetworkNotifier;

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(items: &[(&str, &str)]) -> NetworkFingerprint {
        NetworkFingerprint::from_interfaces(
            "PrismTun",
            items.iter().map(|(n, ip)| (*n, ip.parse().unwrap(), true)),
        )
    }

    #[test]
    fn fingerprint_filters_loopback_link_local_fake_ip_and_tun() {
        let items = [
            ("Loopback", "127.0.0.1".parse().unwrap(), true),
            ("Loopback6", "::1".parse().unwrap(), true),
            ("Wi-Fi", "169.254.10.2".parse().unwrap(), true),
            ("Wi-Fi", "fe80::1".parse().unwrap(), true),
            ("PrismTun", "198.18.0.1".parse().unwrap(), true),
            ("PrismTun", "10.0.0.2".parse().unwrap(), true),
            ("utun6", "10.8.0.2".parse().unwrap(), true),
            ("wintun0", "172.16.0.2".parse().unwrap(), true),
            ("DownEth", "192.168.1.50".parse().unwrap(), false),
            ("Wi-Fi", "198.19.255.1".parse().unwrap(), true),
            ("Wi-Fi", "192.168.1.42".parse().unwrap(), true),
            ("Wi-Fi", "192.168.1.42".parse().unwrap(), true),
            ("Cellular", "100.64.5.9".parse().unwrap(), true),
        ];
        let parsed = NetworkFingerprint::from_interfaces("PrismTun", items);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed,
            fp(&[("Cellular", "100.64.5.9"), ("Wi-Fi", "192.168.1.42")])
        );
    }

    #[test]
    fn tracker_detects_offline_same_ip_recovery_and_subnet_switch() {
        let mut tracker = NetworkTracker::new();
        let wifi_a = fp(&[("Wi-Fi", "192.168.1.20")]);
        let wifi_b = fp(&[("Wi-Fi", "192.168.50.14")]);
        let empty = fp(&[]);

        // Initial online snapshot establishes baseline.
        assert_eq!(tracker.observe(wifi_a.clone(), false), NetworkTransition::Unchanged);
        assert_eq!(tracker.observe(wifi_a.clone(), false), NetworkTransition::Unchanged);

        // Switching to a new AP: brief offline -> same IP recovers as RecoveredOnline.
        assert_eq!(tracker.observe(empty.clone(), false), NetworkTransition::WentOffline);
        assert_eq!(tracker.observe(empty, false), NetworkTransition::Unchanged);
        assert_eq!(tracker.observe(wifi_a.clone(), false), NetworkTransition::RecoveredOnline);

        // Moving to a different subnet reports InterfaceChanged.
        assert_eq!(tracker.observe(wifi_b, false), NetworkTransition::InterfaceChanged);
    }

    #[test]
    fn tracker_respects_os_event_hint_for_same_ip_roam() {
        let mut tracker = NetworkTracker::new();
        let wifi_a = fp(&[("Wi-Fi", "192.168.1.20")]);
        assert_eq!(tracker.observe(wifi_a.clone(), false), NetworkTransition::Unchanged);
        // Fast AP roam with identical local IP still triggers recovery when OS notifies.
        assert_eq!(tracker.observe(wifi_a, true), NetworkTransition::InterfaceChanged);
    }
}
