//! What this machine's network is, and being told when it changes (F-26).
//!
//! # The routes
//!
//! `netdev` lists interfaces and their addresses, not the routing table. A
//! company VPN's `10.0.0.0/8`, or a route the router sends to another site, is
//! somewhere this machine already reaches, and a network of a third party that
//! claims those addresses would take them: [`RoutedInterfaces`] gives every
//! interface the IPv4 routes that leave through it, and `daemon::conflicts`
//! decides which of them make holes.
//!
//! # Being told
//!
//! Windows tells a process of every change to its interfaces, its unicast
//! addresses and its routes. [`subscribe`] registers for the three, and each
//! wakes the daemon, which reads them then and not on a timer. The callbacks run
//! on a thread of the system's; they call the waker and nothing else, take no
//! lock of the daemon's, and return.

#![allow(
    unsafe_code,
    reason = "registering for and cancelling the IP Helper's change notifications has no safe \
              wrapper; confined to this module"
)]

use std::sync::Arc;

use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC};

use daemon::connectivity::{
    Interfaces, LocalInterface, RoutedDomain, SystemInterfaces, with_routes,
};

/// The machine's interfaces, each with the IPv4 routes that leave through it.
#[derive(Debug, Default, Clone, Copy)]
pub struct RoutedInterfaces;

impl Interfaces for RoutedInterfaces {
    fn list(&self) -> Vec<LocalInterface> {
        let interfaces = SystemInterfaces.list();
        match super::route_table::ipv4_destinations() {
            Ok(routes) => with_routes(interfaces, routes),
            // The table unread: no route holes this time, and said. The
            // interfaces' own subnets are still holes.
            Err(cause) => {
                tracing::warn!(%cause, "the routing table could not be read for its holes");
                interfaces
            }
        }
    }

    fn routed_domains(&self) -> Vec<RoutedDomain> {
        routed_domains()
    }
}

/// Where Windows keeps resolution policy written locally, as
/// `Add-DnsClientNrptRule` writes it.
const LOCAL_POLICY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// Where resolution policy from Group Policy is kept.
const GROUP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// Where the TCP/IP stack keeps the search list, the machine's own suffix and
/// each adapter's.
const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";

/// Every DNS domain Windows sends somewhere other than this daemon (F-26): the
/// namespaces of NRPT rules not of this daemon's, written locally or by Group
/// Policy; each adapter's connection suffix; the machine's own suffix and its
/// search list.
#[must_use]
pub fn routed_domains() -> Vec<RoutedDomain> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut found = Vec::new();
    for (path, said) in
        [(LOCAL_POLICY, "an NRPT rule"), (GROUP_POLICY, "an NRPT rule of Group Policy")]
    {
        let Ok(policy) = machine.open_subkey_with_flags(path, KEY_READ) else { continue };
        for name in policy.enum_keys().filter_map(Result::ok) {
            // This daemon's own rules are where its names go, not elsewhere.
            if name.contains(daemon::limits::RULE_TAG) {
                continue;
            }
            let Ok(rule) = policy.open_subkey_with_flags(&name, KEY_READ) else { continue };
            let namespaces: Vec<String> = rule.get_value("Name").unwrap_or_default();
            for namespace in namespaces {
                found.push(RoutedDomain::new(&namespace, format!("{said} ({name})"), None));
            }
        }
    }
    if let Ok(tcpip) = machine.open_subkey_with_flags(TCPIP, KEY_READ) {
        for value in ["Domain", "NV Domain", "DhcpDomain"] {
            let domain: String = tcpip.get_value(value).unwrap_or_default();
            if !domain.trim().is_empty() {
                found.push(RoutedDomain::new(&domain, "this machine's own DNS suffix", None));
            }
        }
        let search: String = tcpip.get_value("SearchList").unwrap_or_default();
        for domain in search.split([',', ' ']).filter(|domain| !domain.trim().is_empty()) {
            found.push(RoutedDomain::new(domain, "the DNS search list", None));
        }
        if let Ok(adapters) = tcpip.open_subkey_with_flags("Interfaces", KEY_READ) {
            for guid in adapters.enum_keys().filter_map(Result::ok) {
                let Ok(adapter) = adapters.open_subkey_with_flags(&guid, KEY_READ) else {
                    continue;
                };
                for value in ["Domain", "DhcpDomain"] {
                    let domain: String = adapter.get_value(value).unwrap_or_default();
                    if !domain.trim().is_empty() {
                        found.push(RoutedDomain::new(
                            &domain,
                            format!("the connection suffix of adapter {guid}"),
                            None,
                        ));
                    }
                }
            }
        }
    }
    found.retain(|domain| !domain.domain.is_empty());
    found
}

/// What is called when anything changes.
type Waker = dyn Fn() + Send + Sync;

/// The registrations, cancelled when this goes.
pub struct Subscription {
    handles: Vec<HANDLE>,
    /// What the callbacks are given, kept alive at a fixed address for as long
    /// as any of them can be called.
    _waker: Box<Arc<Waker>>,
}

// SAFETY: the handles are opaque registrations, only ever passed back to
// `CancelMibChangeNotify2`, which may be called from any thread.
unsafe impl Send for Subscription {}
// SAFETY: as above; nothing reads through them.
unsafe impl Sync for Subscription {}

impl Drop for Subscription {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            // SAFETY: each handle came from a successful registration and is
            // cancelled exactly once. Cancelling waits for a callback under way
            // to return, so the waker outlives every call into it.
            unsafe { CancelMibChangeNotify2(handle) };
        }
    }
}

/// Registers for changes to interfaces, unicast addresses and IPv4 routes,
/// each calling `wake`.
///
/// # Errors
///
/// When Windows refuses any of the three; what was registered is cancelled.
pub fn subscribe(wake: Arc<Waker>) -> Result<Subscription, String> {
    let waker: Box<Arc<Waker>> = Box::new(wake);
    let context = (&raw const *waker).cast::<core::ffi::c_void>();
    let mut subscription = Subscription { handles: Vec::new(), _waker: waker };

    let mut handle: HANDLE = core::ptr::null_mut();
    // SAFETY: the callback matches the type the call expects; the context is a
    // pointer to the boxed waker, which `subscription` keeps alive until every
    // registration is cancelled; the handle is ours to cancel.
    let status = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(interface_changed),
            context,
            false.into(),
            &raw mut handle,
        )
    };
    registered(&mut subscription, status, handle, "interfaces")?;

    let mut handle: HANDLE = core::ptr::null_mut();
    // SAFETY: as above.
    let status = unsafe {
        NotifyUnicastIpAddressChange(
            AF_UNSPEC,
            Some(address_changed),
            context,
            false.into(),
            &raw mut handle,
        )
    };
    registered(&mut subscription, status, handle, "addresses")?;

    let mut handle: HANDLE = core::ptr::null_mut();
    // SAFETY: as above.
    let status = unsafe {
        NotifyRouteChange2(AF_INET, Some(route_changed), context, false.into(), &raw mut handle)
    };
    registered(&mut subscription, status, handle, "routes")?;

    Ok(subscription)
}

/// Keeps a registration that worked, or says which did not. The subscription
/// is dropped on the error path by the caller's `?`, cancelling the others.
fn registered(
    subscription: &mut Subscription,
    status: u32,
    handle: HANDLE,
    what: &str,
) -> Result<(), String> {
    if status != NO_ERROR || handle.is_null() {
        return Err(format!("Windows would not report changes to the {what}: error {status}"));
    }
    subscription.handles.push(handle);
    Ok(())
}

/// Calls the waker the context points at.
///
/// # Safety
///
/// `context` is the pointer [`subscribe`] registered, alive until cancelled.
unsafe fn wake(context: *const core::ffi::c_void) {
    if context.is_null() {
        return;
    }
    // SAFETY: the context is the boxed waker the subscription keeps alive.
    let waker = unsafe { &*context.cast::<Arc<Waker>>() };
    waker();
}

unsafe extern "system" fn interface_changed(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: called by Windows with the context registered.
    unsafe { wake(context) };
}

unsafe extern "system" fn address_changed(
    context: *const core::ffi::c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: called by Windows with the context registered.
    unsafe { wake(context) };
}

unsafe extern "system" fn route_changed(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: called by Windows with the context registered.
    unsafe { wake(context) };
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use super::*;

    /// **Registering works without privilege, and cancels cleanly.** Reading
    /// the routes too: every machine has at least a loopback route.
    #[test]
    fn it_subscribes_reads_and_cancels() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let subscription = subscribe(Arc::new(move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }))
        .expect("subscribes");
        assert_eq!(3, subscription.handles.len(), "interfaces, addresses and routes");
        drop(subscription);

        let routes = super::super::route_table::ipv4_destinations().expect("the table reads");
        // Reading the domains needs no privilege and finds nothing of this
        // daemon's own.
        assert!(
            routed_domains()
                .iter()
                .all(|domain| !domain.through.contains(daemon::limits::RULE_TAG))
        );
        assert!(
            routes.iter().any(|(_, address, _)| address.is_loopback()),
            "a loopback route is in every table: {routes:?}"
        );
    }
}
