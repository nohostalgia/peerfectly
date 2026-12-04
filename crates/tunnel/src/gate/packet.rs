//! Reading what a packet opens, and writing the packets the gate answers with.
//!
//! Only what the gate decides on is read: the protocol, the ports, the TCP
//! flags and sequence numbers, the ICMP type. Everything is bounds-checked; a
//! header that runs past the packet reads as [`L4::Malformed`], never as a
//! guess. The packets written — a TCP reset, an ICMP "administratively
//! prohibited" — carry correct checksums, so the stacks that receive them act
//! on them.

use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::limits;

/// IP protocol numbers the gate tells apart.
pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const IPV6_FRAGMENT: u8 = 44;

/// TCP flags.
pub(crate) const FIN: u8 = 0x01;
pub(crate) const SYN: u8 = 0x02;
pub(crate) const RST: u8 = 0x04;
pub(crate) const ACK: u8 = 0x10;

/// What a packet carries, as far as the gate cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum L4 {
    /// A TCP segment.
    Tcp {
        /// Its source port.
        source: u16,
        /// Its destination port.
        destination: u16,
        /// Its sequence number.
        seq: u32,
        /// Its acknowledgement number.
        ack: u32,
        /// Its flags.
        flags: u8,
        /// How much sequence space it takes: its payload, plus one for SYN
        /// and one for FIN.
        length: u32,
    },
    /// A UDP datagram.
    Udp {
        /// Its source port.
        source: u16,
        /// Its destination port.
        destination: u16,
    },
    /// An ICMP or ICMPv6 echo request: a ping.
    EchoRequest,
    /// Any other ICMP or ICMPv6 message: errors, replies, neighbour discovery.
    OtherIcmp,
    /// A fragment after the first, which carries no transport header.
    LaterFragment,
    /// Another protocol, by number.
    Other(u8),
    /// A transport header that does not fit the packet.
    Malformed,
}

/// A packet's addresses and what it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Parsed {
    /// Where it came from.
    pub(crate) source: IpAddr,
    /// Where it goes.
    pub(crate) destination: IpAddr,
    /// What it carries.
    pub(crate) l4: L4,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    bytes.get(at..end)?.try_into().ok().map(u16::from_be_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    bytes.get(at..end)?.try_into().ok().map(u32::from_be_bytes)
}

/// Reads a packet the tunnel already found well formed at the IP layer.
pub(crate) fn parse(packet: &[u8]) -> Option<Parsed> {
    match packet.first()? >> 4 {
        limits::IPV4_VERSION => parse_v4(packet),
        limits::IP_VERSION => parse_v6(packet),
        _ => None,
    }
}

fn parse_v4(packet: &[u8]) -> Option<Parsed> {
    let header = usize::from(packet.first()? & 0x0f).checked_mul(4)?;
    let source: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let destination: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
    let protocol = *packet.get(9)?;
    let fragment = u16_at(packet, 6)? & 0x1fff;
    let payload = packet.get(header..)?;
    let l4 = if fragment != 0 { L4::LaterFragment } else { transport(protocol, payload, false) };
    Some(Parsed {
        source: IpAddr::V4(Ipv4Addr::from(source)),
        destination: IpAddr::V4(Ipv4Addr::from(destination)),
        l4,
    })
}

fn parse_v6(packet: &[u8]) -> Option<Parsed> {
    let source: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
    let destination: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    let mut next = *packet.get(6)?;
    let mut payload = packet.get(limits::MIN_PACKET_LEN..)?;
    let mut later_fragment = false;
    if next == IPV6_FRAGMENT {
        // A fragment header: the next header, and the offset in eight-byte
        // units in the top thirteen bits.
        next = *payload.first()?;
        later_fragment = u16_at(payload, 2)? >> 3 != 0;
        payload = payload.get(8..)?;
    }
    let l4 = if later_fragment { L4::LaterFragment } else { transport(next, payload, true) };
    Some(Parsed {
        source: IpAddr::V6(Ipv6Addr::from(source)),
        destination: IpAddr::V6(Ipv6Addr::from(destination)),
        l4,
    })
}

fn transport(protocol: u8, payload: &[u8], v6: bool) -> L4 {
    match protocol {
        TCP => tcp(payload).unwrap_or(L4::Malformed),
        UDP => match (u16_at(payload, 0), u16_at(payload, 2), payload.len() >= 8) {
            (Some(source), Some(destination), true) => L4::Udp { source, destination },
            _ => L4::Malformed,
        },
        ICMP if !v6 => icmp(payload, 8),
        ICMPV6 if v6 => icmp(payload, 128),
        other => L4::Other(other),
    }
}

fn icmp(payload: &[u8], echo_request: u8) -> L4 {
    match payload.first() {
        _ if payload.len() < 8 => L4::Malformed,
        Some(kind) if *kind == echo_request => L4::EchoRequest,
        Some(_) => L4::OtherIcmp,
        None => L4::Malformed,
    }
}

fn tcp(payload: &[u8]) -> Option<L4> {
    let offset = usize::from(*payload.get(12)? >> 4).checked_mul(4)?;
    if offset < 20 || offset > payload.len() {
        return None;
    }
    let flags = *payload.get(13)?;
    let data = u32::try_from(payload.len().checked_sub(offset)?).ok()?;
    let length = data
        .saturating_add(u32::from(flags & SYN != 0))
        .saturating_add(u32::from(flags & FIN != 0));
    Some(L4::Tcp {
        source: u16_at(payload, 0)?,
        destination: u16_at(payload, 2)?,
        seq: u32_at(payload, 4)?,
        ack: u32_at(payload, 8)?,
        flags,
        length,
    })
}

/// The ones' complement sum the IP checksums use, unfolded.
fn sum(bytes: &[u8], mut total: u32) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        if let [high, low] = pair {
            total = total.wrapping_add(u32::from(u16::from_be_bytes([*high, *low])));
        }
    }
    if let [last] = chunks.remainder() {
        total = total.wrapping_add(u32::from(*last) << 8);
    }
    total
}

/// The checksum over `parts`.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut total = parts.iter().fold(0_u32, |total, part| sum(part, total));
    while total > 0xffff {
        total = (total & 0xffff).wrapping_add(total >> 16);
    }
    !u16::try_from(total).unwrap_or(u16::MAX)
}

/// An IP packet from `source` to `destination` carrying `protocol` and
/// `payload`, its transport checksum filled in at `checksum_at` (an offset in
/// `payload`) over the pseudo-header the family uses. `None` for mixed
/// families or a payload too large to describe.
fn ip_packet(
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    mut payload: Vec<u8>,
    checksum_at: usize,
) -> Option<Vec<u8>> {
    let length = u16::try_from(payload.len()).ok()?;
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            // ICMPv4's checksum covers the message alone; TCP's a pseudo-header too.
            let pseudo: Vec<u8> = if protocol == ICMP {
                Vec::new()
            } else {
                let mut pseudo = Vec::with_capacity(12);
                pseudo.extend_from_slice(&source.octets());
                pseudo.extend_from_slice(&destination.octets());
                pseudo.extend_from_slice(&[0, protocol]);
                pseudo.extend_from_slice(&length.to_be_bytes());
                pseudo
            };
            let check = checksum(&[&pseudo, &payload]);
            payload
                .get_mut(checksum_at..checksum_at.checked_add(2)?)?
                .copy_from_slice(&check.to_be_bytes());
            let total = u16::try_from(payload.len().checked_add(20)?).ok()?;
            let mut header = vec![0x45, 0];
            header.extend_from_slice(&total.to_be_bytes());
            header.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
            header.extend_from_slice(&source.octets());
            header.extend_from_slice(&destination.octets());
            let check = checksum(&[&header]);
            header.get_mut(10..12)?.copy_from_slice(&check.to_be_bytes());
            header.extend_from_slice(&payload);
            Some(header)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&source.octets());
            pseudo.extend_from_slice(&destination.octets());
            pseudo.extend_from_slice(&u32::from(length).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
            let check = checksum(&[&pseudo, &payload]);
            payload
                .get_mut(checksum_at..checksum_at.checked_add(2)?)?
                .copy_from_slice(&check.to_be_bytes());
            let mut header = vec![0x60, 0, 0, 0];
            header.extend_from_slice(&length.to_be_bytes());
            header.extend_from_slice(&[protocol, 64]);
            header.extend_from_slice(&source.octets());
            header.extend_from_slice(&destination.octets());
            header.extend_from_slice(&payload);
            Some(header)
        }
        _ => None,
    }
}

/// A TCP segment carrying `flags` and no data.
#[allow(clippy::too_many_arguments, reason = "the fields of one TCP header")]
pub(crate) fn tcp_segment(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) -> Option<Vec<u8>> {
    let mut segment = Vec::with_capacity(20);
    segment.extend_from_slice(&source_port.to_be_bytes());
    segment.extend_from_slice(&destination_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.extend_from_slice(&[5 << 4, flags, 0, 0, 0, 0, 0, 0]);
    ip_packet(source, destination, TCP, segment, 16)
}

/// The reset that refuses a TCP opening: from where it was sent to, back to
/// its sender, acknowledging the SYN so the sender's stack takes it.
pub(crate) fn refusing_reset(opening: &Parsed) -> Option<Vec<u8>> {
    let L4::Tcp { source, destination, seq, length, .. } = opening.l4 else { return None };
    tcp_segment(
        opening.destination,
        opening.source,
        destination,
        source,
        0,
        seq.wrapping_add(length),
        RST | ACK,
    )
}

/// The most of the refused packet an ICMPv6 error quotes: what keeps the
/// error within the minimum IPv6 MTU.
const ICMPV6_QUOTE: usize = 1280 - 40 - 8;

/// An ICMP "communication administratively prohibited" about `packet`, back
/// to its sender: type 3 code 13 for IPv4, quoting the header and eight bytes;
/// type 1 code 1 for IPv6, quoting as much as fits the minimum MTU.
pub(crate) fn prohibited(packet: &[u8], parsed: &Parsed) -> Option<Vec<u8>> {
    match parsed.source {
        IpAddr::V4(_) => {
            let header = usize::from(packet.first()? & 0x0f).checked_mul(4)?;
            let quoted = packet.get(..header.checked_add(8)?.min(packet.len()))?;
            let mut message = vec![3, 13, 0, 0, 0, 0, 0, 0];
            message.extend_from_slice(quoted);
            ip_packet(parsed.destination, parsed.source, ICMP, message, 2)
        }
        IpAddr::V6(_) => {
            let quoted = packet.get(..ICMPV6_QUOTE.min(packet.len()))?;
            let mut message = vec![1, 1, 0, 0, 0, 0, 0, 0];
            message.extend_from_slice(quoted);
            ip_packet(parsed.destination, parsed.source, ICMPV6, message, 2)
        }
    }
}

/// Whether `packet`'s checksums are right: its IPv4 header's, and its
/// transport's over the pseudo-header. For tests and for anyone checking what
/// the gate writes.
#[cfg(test)]
pub(crate) fn checksums_hold(packet: &[u8]) -> bool {
    let Some(parsed) = parse(packet) else { return false };
    match (parsed.source, parsed.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let Some(header) = packet.get(..20) else { return false };
            let Some(payload) = packet.get(20..) else { return false };
            let protocol = packet.get(9).copied().unwrap_or(0);
            let transport = if protocol == ICMP {
                checksum(&[payload])
            } else {
                let length = u16::try_from(payload.len()).unwrap_or(0);
                let mut pseudo = Vec::new();
                pseudo.extend_from_slice(&source.octets());
                pseudo.extend_from_slice(&destination.octets());
                pseudo.extend_from_slice(&[0, protocol]);
                pseudo.extend_from_slice(&length.to_be_bytes());
                checksum(&[&pseudo, payload])
            };
            checksum(&[header]) == 0 && transport == 0
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let Some(payload) = packet.get(40..) else { return false };
            let protocol = packet.get(6).copied().unwrap_or(0);
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&source.octets());
            pseudo.extend_from_slice(&destination.octets());
            pseudo.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(0).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
            checksum(&[&pseudo, payload]) == 0
        }
        _ => false,
    }
}
