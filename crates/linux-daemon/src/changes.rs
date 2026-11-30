//! What this machine's network is, and being told when it changes (F-26).
//!
//! # The routes
//!
//! `netdev` lists interfaces and their addresses, not the routing tables. A
//! company VPN's `10.0.0.0/8`, a route the router sends to another site, or a
//! table another VPN keeps for its own policy rules is somewhere this machine
//! already reaches, and a network of a third party claiming those addresses
//! would take them. [`RoutedInterfaces`] gives every interface the IPv4 unicast
//! routes that leave through it, **from every table**, the main one and those
//! that only a rule reaches; `daemon::conflicts` decides which make holes.
//!
//! # Being told
//!
//! [`subscribe`] binds a netlink socket to the groups the kernel announces
//! links, addresses, IPv4 routes and rules on, and a thread of its own reads it:
//! every announcement wakes the daemon, which reads the interfaces then and not
//! on a timer. The thread does nothing else, and lives as long as the process.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;

use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::protocols::NETLINK_ROUTE;
use netlink_sys::{Socket, SocketAddr};

use daemon::connectivity::{
    Interfaces, LocalInterface, RoutedDomain, SystemInterfaces, with_routes,
};

/// The table the kernel keeps this machine's own and broadcast addresses in:
/// not routes to anywhere, and already holes as the interfaces' addresses.
const RT_TABLE_LOCAL: u32 = 255;

/// The groups announced on, as bits of a netlink socket's address
/// (`linux/rtnetlink.h`): links, IPv4 and IPv6 addresses, IPv4 routes and IPv4
/// rules.
const RTMGRP_LINK: u32 = 0x1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV4_RULE: u32 = 0x80;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;

/// The machine's interfaces, each with the IPv4 routes that leave through it.
#[derive(Debug, Default, Clone, Copy)]
pub struct RoutedInterfaces;

impl Interfaces for RoutedInterfaces {
    fn list(&self) -> Vec<LocalInterface> {
        let interfaces = SystemInterfaces.list();
        match ipv4_routes() {
            Ok(routes) => with_routes(interfaces, routes),
            // The tables unread: no route holes this time, and said. The
            // interfaces' own subnets are still holes.
            Err(cause) => {
                tracing::warn!(%cause, "the routing tables could not be read for their holes");
                interfaces
            }
        }
    }

    fn routed_domains(&self) -> Vec<RoutedDomain> {
        routed_domains(std::path::Path::new(crate::resolved::RUNTIME))
    }
}

/// Every DNS domain systemd-resolved sends somewhere (F-26): each link's
/// search and routing domains, as it keeps them under `runtime/netif/<index>`,
/// and the search list it hands glibc. This daemon's own links are among them,
/// by their index, and are left out by the daemon. Nothing where resolved is
/// not in use: then this daemon installs no names either.
#[must_use]
pub fn routed_domains(runtime: &std::path::Path) -> Vec<RoutedDomain> {
    let mut found = Vec::new();
    if let Ok(links) = std::fs::read_dir(runtime.join("netif")) {
        for link in links.filter_map(Result::ok) {
            let Some(index) = link.file_name().to_str().and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(link.path()) else { continue };
            for line in text.lines() {
                let Some((key, value)) = line.split_once('=') else { continue };
                if key != "DOMAINS" && key != "ROUTE_DOMAINS" {
                    continue;
                }
                for domain in value.split_whitespace() {
                    // `~.` routes everything, as a default route does: no
                    // domain in particular.
                    let domain = domain.trim_start_matches('~');
                    if domain.trim_matches('.').is_empty() {
                        continue;
                    }
                    found.push(RoutedDomain::new(
                        domain,
                        format!("link {index} of systemd-resolved"),
                        Some(index),
                    ));
                }
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string(runtime.join("resolv.conf")) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("search") {
                for domain in rest.split_whitespace().filter(|domain| *domain != ".") {
                    found.push(RoutedDomain::new(domain, "the DNS search list", None));
                }
            }
        }
    }
    found.retain(|domain| !domain.domain.is_empty());
    found
}

/// Every IPv4 unicast route in every table but the local one, as the interface
/// it leaves through, its destination and its prefix length. A route over
/// several paths counts once for each interface it uses.
///
/// # Errors
///
/// When the kernel cannot be asked.
pub fn ipv4_routes() -> io::Result<Vec<(u32, Ipv4Addr, u8)>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;

    let mut asked = RouteMessage::default();
    asked.header.address_family = AddressFamily::Inet;
    // Unspecified: every table, not only the main one.
    asked.header.table = RouteHeader::RT_TABLE_UNSPEC;
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    header.sequence_number = 1;
    let mut message = NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(asked)),
    );
    message.finalize();
    let mut buffer = vec![0_u8; message.buffer_len()];
    message.serialize(&mut buffer);
    socket.send(&buffer, 0)?;

    let mut found = Vec::new();
    loop {
        let (received, _) = socket.recv_from_full()?;
        let mut rest = received.as_slice();
        while !rest.is_empty() {
            let answer = NetlinkMessage::<RouteNetlinkMessage>::deserialize(rest)
                .map_err(|cause| io::Error::new(io::ErrorKind::InvalidData, cause.to_string()))?;
            match answer.payload {
                NetlinkPayload::Done(_) => return Ok(found),
                NetlinkPayload::Error(error) if error.code.is_some() => return Err(error.to_io()),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                    found.extend(destinations_of(&route));
                }
                _ => {}
            }
            let length = usize::try_from(answer.header.length).unwrap_or(usize::MAX);
            if length == 0 {
                break;
            }
            rest = rest.get(length..).unwrap_or_default();
        }
    }
}

/// What one route of the dump contributes: its destination through each
/// interface it leaves by, where it is a unicast route outside the local table.
fn destinations_of(route: &RouteMessage) -> Vec<(u32, Ipv4Addr, u8)> {
    if route.header.address_family != AddressFamily::Inet || route.header.kind != RouteType::Unicast
    {
        return Vec::new();
    }
    let table = route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(route.header.table));
    if table == RT_TABLE_LOCAL {
        return Vec::new();
    }
    // No destination is the default route, `0.0.0.0/0`.
    let destination = route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Destination(RouteAddress::Inet(address)) => Some(*address),
            _ => None,
        })
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let prefix_len = route.header.destination_prefix_length.min(32);
    let mut through: Vec<u32> = route
        .attributes
        .iter()
        .flat_map(|attribute| match attribute {
            RouteAttribute::Oif(index) => vec![*index],
            RouteAttribute::MultiPath(hops) => hops.iter().map(|hop| hop.interface_index).collect(),
            _ => Vec::new(),
        })
        .collect();
    through.sort_unstable();
    through.dedup();
    through.into_iter().map(|index| (index, destination, prefix_len)).collect()
}

/// Reads the kernel's announcements of links, addresses, IPv4 routes and
/// rules on a thread of its own, calling `wake` for each batch of them.
///
/// The thread lives as long as the process: the socket it reads is its own,
/// and there is nothing to hand back.
///
/// # Errors
///
/// When the socket cannot be opened or bound to the groups.
pub fn subscribe(wake: Arc<dyn Fn() + Send + Sync>) -> io::Result<()> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    let groups = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV4_RULE;
    socket.bind(&SocketAddr::new(0, groups))?;
    std::thread::Builder::new().name("peerfectly-netlink".to_owned()).spawn(move || {
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            match socket.recv(&mut &mut buffer[..], 0) {
                Ok(_) => wake(),
                // An overrun is still a change: something was announced that
                // was not read, so everything is read again.
                Err(cause) if cause.raw_os_error() == Some(105) => wake(),
                Err(cause) => {
                    tracing::warn!(%cause, "the kernel's announcements stopped being read");
                    return;
                }
            }
        }
    })?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use super::*;

    fn route(
        table: u32,
        kind: RouteType,
        destination: Option<Ipv4Addr>,
        prefix_len: u8,
        oif: &[u32],
    ) -> RouteMessage {
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet;
        route.header.kind = kind;
        route.header.destination_prefix_length = prefix_len;
        route.attributes.push(RouteAttribute::Table(table));
        if let Some(destination) = destination {
            route.attributes.push(RouteAttribute::Destination(RouteAddress::Inet(destination)));
        }
        for index in oif {
            route.attributes.push(RouteAttribute::Oif(*index));
        }
        route
    }

    /// A unicast route in a policy table counts as one in the main table does;
    /// the local table and routes that go nowhere do not.
    #[test]
    fn every_table_but_the_local_one_counts() {
        let vpn = Ipv4Addr::new(10, 0, 0, 0);
        assert_eq!(
            destinations_of(&route(254, RouteType::Unicast, Some(vpn), 8, &[12])),
            [(12, vpn, 8)]
        );
        assert_eq!(
            destinations_of(&route(52, RouteType::Unicast, Some(vpn), 8, &[13])),
            [(13, vpn, 8)]
        );
        assert!(destinations_of(&route(255, RouteType::Local, Some(vpn), 32, &[12])).is_empty());
        assert!(destinations_of(&route(254, RouteType::Unreachable, Some(vpn), 8, &[])).is_empty());
        assert_eq!(
            destinations_of(&route(254, RouteType::Unicast, None, 0, &[2])),
            [(2, Ipv4Addr::UNSPECIFIED, 0)],
            "the default route, for the rule to leave alone"
        );
    }

    /// **A link's search and routing domains are read, with its index**, and
    /// a routing domain of everything is not a domain.
    #[test]
    fn resolved_links_are_read() {
        let runtime = tempfile::tempdir().unwrap();
        std::fs::create_dir(runtime.path().join("netif")).unwrap();
        std::fs::write(
            runtime.path().join("netif").join("12"),
            "# This is private data. Do not parse.\nDOMAINS=lan\nROUTE_DOMAINS=corp.internal ~.\n",
        )
        .unwrap();
        std::fs::write(
            runtime.path().join("resolv.conf"),
            "nameserver 127.0.0.53\nsearch home.arpa\n",
        )
        .unwrap();
        let found = routed_domains(runtime.path());
        let named: Vec<(&str, Option<u32>)> =
            found.iter().map(|domain| (domain.domain.as_str(), domain.interface)).collect();
        assert_eq!(named, [("lan", Some(12)), ("corp.internal", Some(12)), ("home.arpa", None)]);
        assert!(routed_domains(std::path::Path::new("/nowhere")).is_empty());
    }

    /// **The tables read, and the kernel can be listened to**, without
    /// privilege: every namespace has a route of some kind, and a socket bound
    /// to the groups needs none.
    #[test]
    fn the_tables_read_and_announcements_can_be_heard() {
        let routes = ipv4_routes().expect("the tables read");
        assert!(!routes.is_empty() || std::fs::read_to_string("/proc/net/route").is_ok());
        subscribe(Arc::new(|| {})).expect("subscribes");
    }
}
