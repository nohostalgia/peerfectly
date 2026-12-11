#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests"
)]

use alloc::vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use roster::policy::Allowance;

use super::packet::checksums_hold;
use super::*;

const ME4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const PEER4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

fn me6() -> Ipv6Addr {
    "fd00::1".parse().unwrap()
}

fn peer6() -> Ipv6Addr {
    "fd00::2".parse().unwrap()
}

fn peer() -> DeviceId {
    DeviceId::from_bytes([2; 32])
}

/// An IPv4 packet carrying `protocol` and `payload`.
fn v4(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + payload.len()).unwrap();
    let mut out = vec![0x45, 0];
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
    out.extend_from_slice(&source.octets());
    out.extend_from_slice(&destination.octets());
    out.extend_from_slice(payload);
    out
}

/// An IPv6 packet carrying `next` and `payload`.
fn v6(source: Ipv6Addr, destination: Ipv6Addr, next: u8, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(payload.len()).unwrap();
    let mut out = vec![0x60, 0, 0, 0];
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&[next, 64]);
    out.extend_from_slice(&source.octets());
    out.extend_from_slice(&destination.octets());
    out.extend_from_slice(payload);
    out
}

/// A TCP header with `data` bytes of payload.
fn tcp(source: u16, destination: u16, seq: u32, ack: u32, flags: u8, data: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&source.to_be_bytes());
    out.extend_from_slice(&destination.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    out.extend_from_slice(&[5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
    out.extend(core::iter::repeat_n(0xab, data));
    out
}

fn udp(source: u16, destination: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&source.to_be_bytes());
    out.extend_from_slice(&destination.to_be_bytes());
    out.extend_from_slice(&[0, 12, 0, 0, 1, 2, 3, 4]);
    out
}

fn echo(kind: u8) -> Vec<u8> {
    vec![kind, 0, 0, 0, 0, 1, 0, 1]
}

/// Inbound TCP from the peer to this device, IPv4.
fn tcp_in(source: u16, destination: u16, seq: u32, ack: u32, flags: u8, data: usize) -> Vec<u8> {
    v4(PEER4, ME4, 6, &tcp(source, destination, seq, ack, flags, data))
}

/// Outbound TCP from this device to the peer, IPv4.
fn tcp_out(source: u16, destination: u16, seq: u32, ack: u32, flags: u8, data: usize) -> Vec<u8> {
    v4(ME4, PEER4, 6, &tcp(source, destination, seq, ack, flags, data))
}

/// An allowance of TCP `ports` alone, sorted as `Allowance::compile` leaves
/// its ranges.
fn tcp_ports(ports: &[u16]) -> Allowance {
    let mut tcp: Vec<(u16, u16)> = ports.iter().map(|port| (*port, *port)).collect();
    tcp.sort_unstable();
    Allowance { all: false, any: true, tcp, udp: Vec::new() }
}

fn udp_ports(ports: &[u16]) -> Allowance {
    Allowance {
        all: false,
        any: true,
        tcp: Vec::new(),
        udp: ports.iter().map(|port| (*port, *port)).collect(),
    }
}

fn refusal(verdict: Verdict) -> Vec<u8> {
    match verdict {
        Verdict::Refuse(answer) => answer,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn without_a_policy_everything_passes() {
    let mut gate = Gate::new(Mode::Host);
    assert!(!gate.has_policy());
    for packet in [
        tcp_in(40_000, 22, 1, 0, SYN, 0),
        v4(PEER4, ME4, 17, &udp(5_000, 53)),
        v4(PEER4, ME4, 1, &echo(8)),
        v4(PEER4, ME4, 47, &[0; 8]),
    ] {
        assert_eq!(gate.inbound(peer(), &packet, 0), Verdict::Pass);
    }
}

#[test]
fn a_tcp_opening_passes_only_on_an_allowed_port() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[1883]));
    assert_eq!(gate.inbound(peer(), &tcp_in(40_000, 1883, 7, 0, SYN, 0), 0), Verdict::Pass);
    let reset = refusal(gate.inbound(peer(), &tcp_in(40_001, 22, 1_000, 0, SYN, 0), 0));
    // From the port it was sent to, back to its sender, acknowledging the SYN.
    let parsed = packet::parse(&reset).unwrap();
    assert_eq!((parsed.source, parsed.destination), (IpAddr::V4(ME4), IpAddr::V4(PEER4)));
    match parsed.l4 {
        L4::Tcp { source, destination, ack, flags, .. } => {
            assert_eq!((source, destination), (22, 40_001));
            assert_eq!(ack, 1_001, "the SYN's sequence number plus one");
            assert_eq!(flags, RST | ACK);
        }
        other => panic!("{other:?}"),
    }
    assert!(checksums_hold(&reset));
}

#[test]
fn segments_that_open_nothing_go_to_the_stack() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[]));
    // A SYN-ACK answers an opening of this device's; a bare ACK, a FIN, a RST
    // belong to some connection, which the stack knows or refuses.
    for flags in [SYN | ACK, ACK, FIN | ACK, RST] {
        assert_eq!(gate.inbound(peer(), &tcp_in(80, 50_000, 1, 1, flags, 10), 0), Verdict::Pass);
    }
}

#[test]
fn a_udp_reply_passes_and_an_unasked_datagram_does_not() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), udp_ports(&[]));
    gate.outbound(peer(), &v4(ME4, PEER4, 17, &udp(51_000, 53)), 0);
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 17, &udp(53, 51_000)), 10), Verdict::Pass);
    // Another port this device listens on, asked by nobody.
    let answer = refusal(gate.inbound(peer(), &v4(PEER4, ME4, 17, &udp(53, 5_353)), 20));
    assert_eq!(&answer[20..22], &[3, 13], "ICMP administratively prohibited");
    assert!(checksums_hold(&answer));
    // A reply after the flow went quiet too long is no reply.
    assert!(matches!(
        gate.inbound(peer(), &v4(PEER4, ME4, 17, &udp(53, 51_000)), 10 + UDP_IDLE_MS + 1_000),
        Verdict::Refuse(_)
    ));
}

#[test]
fn a_udp_flow_the_peer_opened_stops_when_its_port_is_refused() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), udp_ports(&[5_000]));
    let datagram = v4(PEER4, ME4, 17, &udp(40_000, 5_000));
    assert_eq!(gate.inbound(peer(), &datagram, 0), Verdict::Pass);
    gate.outbound(peer(), &v4(ME4, PEER4, 17, &udp(5_000, 40_000)), 1);
    let _ = gate.set_allowance(peer(), udp_ports(&[]));
    assert!(matches!(gate.inbound(peer(), &datagram, 2), Verdict::Refuse(_)));
}

#[test]
fn a_ping_passes_with_any_entry_and_other_icmp_always() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[1883]));
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 1, &echo(8)), 0), Verdict::Pass);
    let _ = gate.set_allowance(peer(), Allowance::default());
    assert!(matches!(gate.inbound(peer(), &v4(PEER4, ME4, 1, &echo(8)), 0), Verdict::Refuse(_)));
    // An echo reply, an unreachable: the stack's to judge.
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 1, &echo(0)), 0), Verdict::Pass);
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 1, &echo(3)), 0), Verdict::Pass);
}

#[test]
fn another_protocol_needs_an_entry_for_every_port() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[1883]));
    let gre = v4(PEER4, ME4, 47, &[0; 8]);
    assert!(matches!(gate.inbound(peer(), &gre, 0), Verdict::Refuse(_)));
    let _ = gate.set_allowance(peer(), Allowance::everything());
    assert_eq!(gate.inbound(peer(), &gre, 0), Verdict::Pass);
}

#[test]
fn ipv6_is_judged_alike() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[443]));
    let allowed = v6(peer6(), me6(), 6, &tcp(40_000, 443, 5, 0, SYN, 0));
    assert_eq!(gate.inbound(peer(), &allowed, 0), Verdict::Pass);
    let refused = v6(peer6(), me6(), 6, &tcp(40_000, 22, 5, 0, SYN, 0));
    let reset = refusal(gate.inbound(peer(), &refused, 0));
    assert!(checksums_hold(&reset));
    let datagram = v6(peer6(), me6(), 17, &udp(40_000, 53));
    let answer = refusal(gate.inbound(peer(), &datagram, 0));
    assert_eq!(&answer[40..42], &[1, 1], "ICMPv6 administratively prohibited");
    assert!(checksums_hold(&answer));
    assert_eq!(gate.inbound(peer(), &v6(peer6(), me6(), 58, &echo(128)), 0), Verdict::Pass);
    assert_eq!(gate.inbound(peer(), &v6(peer6(), me6(), 58, &echo(135)), 0), Verdict::Pass);
}

#[test]
fn a_truncated_transport_header_is_dropped() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), Allowance::everything());
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 6, &[0; 10]), 0), Verdict::Drop);
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 17, &[0; 4]), 0), Verdict::Drop);
}

#[test]
fn refusals_are_answered_at_a_bounded_rate() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), Allowance::default());
    let opening = tcp_in(40_000, 22, 1, 0, SYN, 0);
    let answered =
        (0..20).filter(|_| matches!(gate.inbound(peer(), &opening, 0), Verdict::Refuse(_))).count();
    assert_eq!(answered, usize::try_from(REFUSALS_PER_SECOND).unwrap());
    assert_eq!(gate.inbound(peer(), &opening, 0), Verdict::Drop, "past the rate, silent");
    assert!(matches!(gate.inbound(peer(), &opening, 1_000), Verdict::Refuse(_)), "a second on");
}

#[test]
fn a_restriction_cuts_a_connection_at_both_ends() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[1883]));
    // The peer opens, both sides talk.
    assert_eq!(gate.inbound(peer(), &tcp_in(40_000, 1883, 100, 0, SYN, 0), 0), Verdict::Pass);
    gate.outbound(peer(), &tcp_out(1883, 40_000, 900, 101, SYN | ACK, 0), 1);
    assert_eq!(gate.inbound(peer(), &tcp_in(40_000, 1883, 101, 901, ACK, 30), 2), Verdict::Pass);
    gate.outbound(peer(), &tcp_out(1883, 40_000, 901, 131, ACK, 5), 3);

    let cuts = gate.set_allowance(peer(), tcp_ports(&[]));
    assert_eq!(cuts.len(), 1);
    let cut = &cuts[0];
    assert_eq!(cut.peer, peer());
    let to_peer = packet::parse(&cut.to_peer).unwrap();
    let to_host = packet::parse(&cut.to_host).unwrap();
    assert_eq!((to_peer.source, to_peer.destination), (IpAddr::V4(ME4), IpAddr::V4(PEER4)));
    assert_eq!((to_host.source, to_host.destination), (IpAddr::V4(PEER4), IpAddr::V4(ME4)));
    match (to_peer.l4, to_host.l4) {
        (
            L4::Tcp { source: a, destination: b, seq: ours, flags: f1, .. },
            L4::Tcp { source: c, destination: d, seq: theirs, flags: f2, .. },
        ) => {
            assert_eq!((a, b, c, d), (1883, 40_000, 40_000, 1883));
            assert_eq!(ours, 906, "where this device's sequence stands");
            assert_eq!(theirs, 131, "where the peer's stands");
            assert_eq!((f1 & RST, f2 & RST), (RST, RST));
        }
        other => panic!("{other:?}"),
    }
    assert!(checksums_hold(&cut.to_peer) && checksums_hold(&cut.to_host));
    assert!(gate.set_allowance(peer(), tcp_ports(&[])).is_empty(), "forgotten once cut");
}

#[test]
fn a_widening_keeps_what_is_open_and_this_devices_own_connections_are_never_cut() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[1883]));
    assert_eq!(gate.inbound(peer(), &tcp_in(40_000, 1883, 100, 0, SYN, 0), 0), Verdict::Pass);
    // This device opens towards the peer's web page.
    gate.outbound(peer(), &tcp_out(50_000, 80, 7, 0, SYN, 0), 1);
    assert_eq!(gate.inbound(peer(), &tcp_in(80, 50_000, 300, 8, SYN | ACK, 0), 2), Verdict::Pass);
    assert!(gate.set_allowance(peer(), tcp_ports(&[1883, 22])).is_empty(), "a widening");
    let cuts = gate.set_allowance(peer(), tcp_ports(&[]));
    assert_eq!(cuts.len(), 1, "the peer's connection, not this device's");
}

#[test]
fn a_connection_the_gate_did_not_see_open_is_taken_on_by_its_port() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[1883]));
    // Mid-connection, as after a restart: to an allowed port it is the peer's.
    assert_eq!(gate.inbound(peer(), &tcp_in(40_000, 1883, 500, 70, ACK, 10), 0), Verdict::Pass);
    assert_eq!(gate.set_allowance(peer(), tcp_ports(&[])).len(), 1);
}

#[test]
fn a_full_table_refuses_a_new_opening_rather_than_follow_it_blind() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), Allowance::everything());
    for port in 0..MAX_TCP_FLOWS_PER_PEER {
        let source = u16::try_from(1_000 + port).unwrap();
        assert_eq!(gate.inbound(peer(), &tcp_in(source, 22, 1, 0, SYN, 0), 0), Verdict::Pass);
    }
    assert!(matches!(gate.inbound(peer(), &tcp_in(9, 22, 1, 0, SYN, 0), 0), Verdict::Refuse(_)));
    // Connections silent past the bound make room.
    assert_eq!(gate.inbound(peer(), &tcp_in(9, 22, 1, 0, SYN, 0), TCP_IDLE_MS + 1), Verdict::Pass);
}

#[test]
fn a_full_udp_table_gives_way_to_the_newest() {
    let mut gate = Gate::new(Mode::Host);
    for port in 0..=MAX_UDP_FLOWS_PER_PEER {
        let source = u16::try_from(10_000 + port).unwrap();
        gate.outbound(peer(), &v4(ME4, PEER4, 17, &udp(source, 53)), u64::try_from(port).unwrap());
    }
    let _ = gate.set_allowance(peer(), udp_ports(&[]));
    let newest = u16::try_from(10_000 + MAX_UDP_FLOWS_PER_PEER).unwrap();
    let now = u64::try_from(MAX_UDP_FLOWS_PER_PEER).unwrap();
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 17, &udp(53, newest)), now), Verdict::Pass);
    assert!(
        matches!(
            gate.inbound(peer(), &v4(PEER4, ME4, 17, &udp(53, 10_000)), now),
            Verdict::Refuse(_)
        ),
        "the oldest gave way"
    );
}

#[test]
fn a_board_follows_few_flows_and_cuts_like_a_host() {
    let mut gate = Gate::new(Mode::Board);
    let _ = gate.set_allowance(peer(), tcp_ports(&[80]));
    assert_eq!(gate.inbound(peer(), &tcp_in(40_000, 80, 1, 0, SYN, 0), 0), Verdict::Pass);
    assert!(matches!(
        gate.inbound(peer(), &tcp_in(40_000, 23, 1, 0, SYN, 0), 0),
        Verdict::Refuse(_)
    ));
    // Its own UDP flow is answered; an unasked datagram is not.
    gate.outbound(peer(), &v4(ME4, PEER4, 17, &udp(49_200, 1883)), 0);
    assert_eq!(gate.inbound(peer(), &v4(PEER4, ME4, 17, &udp(1883, 49_200)), 1), Verdict::Pass);
    assert!(matches!(
        gate.inbound(peer(), &v4(PEER4, ME4, 17, &udp(1883, 49_201)), 1),
        Verdict::Refuse(_)
    ));
    // A restriction cuts the page's connection, as on a host.
    assert_eq!(gate.set_allowance(peer(), tcp_ports(&[])).len(), 1);
    // Few flows: past them a new opening is refused, not followed blind.
    let _ = gate.set_allowance(peer(), Allowance::everything());
    for port in 0..BOARD_TCP_FLOWS_PER_PEER {
        let source = u16::try_from(1_000 + port).unwrap();
        assert_eq!(gate.inbound(peer(), &tcp_in(source, 80, 1, 0, SYN, 0), 2), Verdict::Pass);
    }
    assert!(matches!(gate.inbound(peer(), &tcp_in(9, 80, 1, 0, SYN, 0), 2), Verdict::Refuse(_)));
}

#[test]
fn a_later_fragment_passes_only_where_something_matched() {
    let mut gate = Gate::new(Mode::Host);
    let mut fragment = v4(PEER4, ME4, 17, &[0; 16]);
    fragment[6] = 0x00;
    fragment[7] = 0x10;
    let _ = gate.set_allowance(peer(), Allowance::default());
    assert_eq!(gate.inbound(peer(), &fragment, 0), Verdict::Drop);
    let _ = gate.set_allowance(peer(), udp_ports(&[53]));
    assert_eq!(gate.inbound(peer(), &fragment, 0), Verdict::Pass);
}

#[test]
fn forgetting_a_peer_drops_what_was_followed() {
    let mut gate = Gate::new(Mode::Host);
    let _ = gate.set_allowance(peer(), tcp_ports(&[1883]));
    assert_eq!(gate.inbound(peer(), &tcp_in(40_000, 1883, 1, 0, SYN, 0), 0), Verdict::Pass);
    gate.forget(&peer());
    assert!(gate.allowance(&peer()).is_nothing(), "a policy, and nothing computed for it");
    assert!(gate.set_allowance(peer(), tcp_ports(&[])).is_empty());
    gate.set_no_policy();
    assert!(gate.allowance(&peer()).all);
}

#[test]
fn connections_closed_in_full_leave_nothing_followed() {
    let mut gate = Gate::new(Mode::Board);
    let _ = gate.set_allowance(peer(), tcp_ports(&[80]));
    // Twice the board's bound of page loads, each closed as a browser and the
    // Led page close one: FIN both ways, then the peer's last ACK.
    for port in 0..2 * BOARD_TCP_FLOWS_PER_PEER {
        let source = u16::try_from(40_000 + port).unwrap();
        assert_eq!(gate.inbound(peer(), &tcp_in(source, 80, 1, 0, SYN, 0), 0), Verdict::Pass);
        gate.outbound(peer(), &tcp_out(80, source, 900, 2, SYN | ACK, 0), 0);
        assert_eq!(gate.inbound(peer(), &tcp_in(source, 80, 2, 901, ACK, 0), 0), Verdict::Pass);
        assert_eq!(
            gate.inbound(peer(), &tcp_in(source, 80, 2, 901, ACK | FIN, 0), 0),
            Verdict::Pass
        );
        gate.outbound(peer(), &tcp_out(80, source, 901, 3, ACK | FIN, 0), 0);
        assert_eq!(gate.inbound(peer(), &tcp_in(source, 80, 3, 902, ACK, 0), 0), Verdict::Pass);
    }
    assert!(gate.tcp.is_empty(), "followed: {:?}", gate.tcp.keys().collect::<Vec<_>>());
}
