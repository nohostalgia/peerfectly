//! Each device filters the openings towards itself (`access-control`).
//!
//! # What is judged
//!
//! The access policy says who may **open** connections towards whom. So a
//! device judges, for each packet arriving on a session that the address rule
//! ([`crate::Tunnel::inbound`]) already accepted, only whether it opens
//! something:
//!
//! - a TCP SYN without ACK passes when the peer's allowance holds its
//!   destination port;
//! - a UDP datagram passes when it answers a flow this device opened, or when
//!   the allowance holds its destination port;
//! - an ICMP echo request passes when any entry matched the peer;
//! - another protocol passes only with an entry naming no ports;
//! - everything else — TCP segments of a connection, ICMP errors and replies —
//!   goes to the device's own stack, which refuses what belongs to nothing.
//!
//! The peer's allowance is computed by the host once per peer, from this
//! device's own policy leaves and the peer's verified groups, and handed here
//! ([`Gate::set_allowance`]). Without a policy there is none to consult.
//!
//! # Answers
//!
//! A refused opening is answered — a TCP reset, or an ICMP "administratively
//! prohibited" — so the opener's application sees a refusal at once. The
//! answer goes back over the session the opening came on, and at most
//! [`REFUSALS_PER_SECOND`] a second per peer: past that, refusals are dropped
//! silently.
//!
//! # Flows, and cutting them
//!
//! The gate keeps a table of the TCP connections and UDP flows on each
//! session, and which side opened each, from every packet in both directions:
//! every packet a device exchanges with its peers passes through the overlay,
//! on a desktop as on a board, whatever stack sits behind it. It is kept
//! whether or not the network has a policy: a policy that arrives must be able
//! to cut a connection opened before it existed. When a peer's allowance
//! narrows, every connection that peer opened and the new allowance refuses is
//! reset at both ends ([`Cut`]) with the sequence numbers the table followed,
//! and a UDP flow it opened is refused at its next datagram.
//!
//! A host ([`Mode::Host`]) and a board ([`Mode::Board`]) differ only in how
//! many flows they follow: a board serves a handful of connections, and a full
//! table refuses a new opening rather than let through one it could not cut.
//!
//! # No timer
//!
//! Ages and rates are judged from the time the host passes in, when a packet
//! is judged. Nothing runs on its own.

mod packet;
#[cfg(test)]
mod tests;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::net::IpAddr;

use roster::id::DeviceId;
use roster::policy::Allowance;

use packet::{ACK, FIN, L4, Parsed, RST, SYN};

/// Refusals answered per peer per second, at most.
pub const REFUSALS_PER_SECOND: u64 = 10;

/// The TCP connections a host's gate follows at most, in all.
pub const MAX_TCP_FLOWS: usize = 16_384;

/// The TCP connections a host's gate follows at most on one session: one peer
/// cannot fill the table for everyone.
pub const MAX_TCP_FLOWS_PER_PEER: usize = 2_048;

/// The UDP flows a host's gate follows at most, in all.
pub const MAX_UDP_FLOWS: usize = 4_096;

/// The UDP flows a host's gate follows at most on one session.
pub const MAX_UDP_FLOWS_PER_PEER: usize = 512;

/// How long a UDP flow lives without a datagram, in milliseconds.
pub const UDP_IDLE_MS: u64 = 180_000;

/// How long a TCP connection may stay silent before its entry may be given to
/// another, in milliseconds: only when the table is full.
pub const TCP_IDLE_MS: u64 = 7_200_000;

/// The TCP connections a board's gate follows at most, in all.
pub const BOARD_TCP_FLOWS: usize = 32;

/// The TCP connections a board's gate follows at most on one session.
pub const BOARD_TCP_FLOWS_PER_PEER: usize = 16;

/// The UDP flows a board's gate follows at most, in all.
pub const BOARD_UDP_FLOWS: usize = 16;

/// The UDP flows a board's gate follows at most on one session.
pub const BOARD_UDP_FLOWS_PER_PEER: usize = 8;

/// Where the gate runs, which decides how many flows it follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A desktop, server or phone.
    Host,
    /// A microcontroller.
    Board,
}

impl Mode {
    /// The TCP flows followed at most: in all, and on one session.
    const fn tcp_bounds(self) -> (usize, usize) {
        match self {
            Self::Host => (MAX_TCP_FLOWS, MAX_TCP_FLOWS_PER_PEER),
            Self::Board => (BOARD_TCP_FLOWS, BOARD_TCP_FLOWS_PER_PEER),
        }
    }

    /// The UDP flows followed at most: in all, and on one session.
    const fn udp_bounds(self) -> (usize, usize) {
        match self {
            Self::Host => (MAX_UDP_FLOWS, MAX_UDP_FLOWS_PER_PEER),
            Self::Board => (BOARD_UDP_FLOWS, BOARD_UDP_FLOWS_PER_PEER),
        }
    }
}

/// What to do with a packet that arrived on a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Hand it to the device's stack.
    Pass,
    /// Drop it, answering nothing.
    Drop,
    /// Drop it, and send this answer back on the session.
    Refuse(Vec<u8>),
}

/// A connection a narrowed allowance cut: a reset for each end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    /// The peer at the far end.
    pub peer: DeviceId,
    /// The reset to send the peer, on its session.
    pub to_peer: Vec<u8>,
    /// The reset to hand this device's own stack, as if the peer had sent it.
    pub to_host: Vec<u8>,
}

/// A flow's key: the peer, the family, this device's port and the peer's.
type Key = (DeviceId, bool, u16, u16);

#[derive(Debug, Clone)]
struct TcpFlow {
    /// Whether the peer opened it.
    inbound: bool,
    /// This device's address and the peer's, for the resets.
    local: IpAddr,
    remote: IpAddr,
    /// The next sequence number each side is expected to send.
    peer_next: u32,
    our_next: u32,
    /// Whether each side has sent its FIN.
    peer_fin: bool,
    our_fin: bool,
    /// When a segment of it was last seen.
    seen: u64,
}

#[derive(Debug, Clone, Copy)]
struct UdpFlow {
    /// Whether the peer's datagram started it.
    inbound: bool,
    /// When a datagram of it was last seen.
    seen: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Refusals that may still be answered, in thousandths.
    tokens: u64,
    /// When it was last filled.
    at: u64,
}

/// The access filter of one network on one device.
#[derive(Debug, Clone)]
pub struct Gate {
    mode: Mode,
    /// Each peer's allowance; `None` with no policy, where everything is
    /// allowed and nothing is consulted.
    allowances: Option<BTreeMap<DeviceId, Allowance>>,
    tcp: BTreeMap<Key, TcpFlow>,
    udp: BTreeMap<Key, UdpFlow>,
    buckets: BTreeMap<DeviceId, Bucket>,
}

/// What a network with no policy allows: everything.
static EVERYTHING: Allowance = Allowance::everything();

/// What a network with a policy allows a peer it computed nothing for.
static NOTHING: Allowance = Allowance { all: false, any: false, tcp: Vec::new(), udp: Vec::new() };

impl Gate {
    /// A gate for a network with no policy.
    #[must_use]
    pub const fn new(mode: Mode) -> Self {
        Self {
            mode,
            allowances: None,
            tcp: BTreeMap::new(),
            udp: BTreeMap::new(),
            buckets: BTreeMap::new(),
        }
    }

    /// Whether the network has a policy.
    #[must_use]
    pub const fn has_policy(&self) -> bool {
        self.allowances.is_some()
    }

    /// The allowance the gate holds for `peer`.
    #[must_use]
    pub fn allowance(&self, peer: &DeviceId) -> &Allowance {
        match &self.allowances {
            None => &EVERYTHING,
            Some(allowances) => allowances.get(peer).unwrap_or(&NOTHING),
        }
    }

    /// The network no longer has a policy: everything is allowed again.
    pub fn set_no_policy(&mut self) {
        self.allowances = None;
    }

    /// The network has a policy, and `peer` is allowed `allowance`. Returns
    /// the connections it opened that the new allowance refuses, to reset.
    pub fn set_allowance(&mut self, peer: DeviceId, allowance: Allowance) -> Vec<Cut> {
        let allowances = self.allowances.get_or_insert_with(BTreeMap::new);
        allowances.insert(peer, allowance);
        let allowance = self.allowance(&peer).clone();
        self.udp.retain(|(owner, _, local, _), flow| {
            *owner != peer || !flow.inbound || allowance.udp(*local)
        });
        let mut cuts = Vec::new();
        let doomed: Vec<Key> = self
            .tcp
            .iter()
            .filter(|((owner, _, local, _), flow)| {
                *owner == peer && flow.inbound && !allowance.tcp(*local)
            })
            .map(|(key, _)| *key)
            .collect();
        for key in doomed {
            if let Some(flow) = self.tcp.remove(&key) {
                let (_, _, local, remote) = key;
                if let Some(cut) = cut(peer, local, remote, &flow) {
                    cuts.push(cut);
                }
            }
        }
        cuts
    }

    /// `peer`'s session ended: whatever was followed for it goes.
    pub fn forget(&mut self, peer: &DeviceId) {
        if let Some(allowances) = &mut self.allowances {
            allowances.remove(peer);
        }
        self.tcp.retain(|(owner, ..), _| owner != peer);
        self.udp.retain(|(owner, ..), _| owner != peer);
        self.buckets.remove(peer);
    }

    /// Takes note of a packet this device sends `peer`: the connections and
    /// flows it opens, and how far each has gone. `now` is in milliseconds.
    pub fn outbound(&mut self, peer: DeviceId, packet: &[u8], now: u64) {
        let Some(parsed) = packet::parse(packet) else { return };
        let v6 = parsed.source.is_ipv6();
        match parsed.l4 {
            L4::Tcp { source, destination, seq, ack, flags, length } => {
                let key = (peer, v6, source, destination);
                if let Some(flow) = self.tcp.get_mut(&key) {
                    flow.our_next = seq.wrapping_add(length);
                    if flags & ACK != 0 {
                        flow.peer_next = ack;
                    }
                    flow.our_fin |= flags & FIN != 0;
                    flow.seen = now;
                    if flags & RST != 0 || (flow.our_fin && flow.peer_fin) {
                        self.tcp.remove(&key);
                    }
                } else if flags & SYN != 0 && flags & ACK == 0 {
                    let flow = TcpFlow {
                        inbound: false,
                        local: parsed.source,
                        remote: parsed.destination,
                        peer_next: 0,
                        our_next: seq.wrapping_add(length),
                        peer_fin: false,
                        our_fin: false,
                        seen: now,
                    };
                    // Untracked when the table is full: its replies are then
                    // judged as a connection the gate did not see open.
                    let _ = self.insert_tcp(key, flow, now);
                }
            }
            L4::Udp { source, destination } => {
                let key = (peer, v6, source, destination);
                if let Some(flow) = self.udp.get_mut(&key) {
                    flow.seen = now;
                } else {
                    self.insert_udp(key, UdpFlow { inbound: false, seen: now }, now);
                }
            }
            _ => {}
        }
    }

    /// Judges a packet `peer` sent this device, which the address rule
    /// accepted. `now` is in milliseconds.
    pub fn inbound(&mut self, peer: DeviceId, packet: &[u8], now: u64) -> Verdict {
        let Some(parsed) = packet::parse(packet) else { return Verdict::Drop };
        let v6 = parsed.source.is_ipv6();
        match parsed.l4 {
            L4::Tcp { source, destination, seq, ack, flags, length } => {
                let key = (peer, v6, destination, source);
                if flags & SYN != 0 && flags & ACK == 0 {
                    if !self.allowance(&peer).tcp(destination) {
                        return self.refuse(peer, || packet::refusing_reset(&parsed), now);
                    }
                    let flow = TcpFlow {
                        inbound: true,
                        local: parsed.destination,
                        remote: parsed.source,
                        peer_next: seq.wrapping_add(length),
                        our_next: 0,
                        peer_fin: false,
                        our_fin: false,
                        seen: now,
                    };
                    // A full table refuses rather than lets through a
                    // connection it could not cut.
                    if !self.insert_tcp(key, flow, now) {
                        return self.refuse(peer, || packet::refusing_reset(&parsed), now);
                    }
                    return Verdict::Pass;
                }
                self.follow_tcp(peer, key, &parsed, seq, ack, flags, length, now);
                Verdict::Pass
            }
            L4::Udp { source, destination } => {
                let key = (peer, v6, destination, source);
                let allowed = self.allowance(&peer).udp(destination);
                let held = self.udp.get(&key).map(|flow| (flow.inbound, flow.seen));
                // A reply to a flow this device opened, while it lives; else
                // whatever the allowance holds, judged at every datagram so a
                // narrowed allowance stops a flow the peer opened.
                let replies = matches!(
                    held,
                    Some((false, seen)) if now.saturating_sub(seen) <= UDP_IDLE_MS
                );
                if !replies && !allowed {
                    return self.refuse(peer, || packet::prohibited(packet, &parsed), now);
                }
                match self.udp.get_mut(&key) {
                    Some(flow) => flow.seen = now,
                    None => self.insert_udp(key, UdpFlow { inbound: true, seen: now }, now),
                }
                Verdict::Pass
            }
            L4::EchoRequest => {
                if self.allowance(&peer).echo() {
                    Verdict::Pass
                } else {
                    self.refuse(peer, || packet::prohibited(packet, &parsed), now)
                }
            }
            L4::OtherIcmp => Verdict::Pass,
            // Never reassembled without its first fragment, which was judged.
            L4::LaterFragment => {
                if self.allowance(&peer).echo() {
                    Verdict::Pass
                } else {
                    Verdict::Drop
                }
            }
            L4::Other(_) => {
                if self.allowance(&peer).other() {
                    Verdict::Pass
                } else {
                    self.refuse(peer, || packet::prohibited(packet, &parsed), now)
                }
            }
            L4::Malformed => Verdict::Drop,
        }
    }

    /// Follows a TCP segment that opens nothing: a connection the gate saw
    /// open, or one it did not — opened before this device started, or past a
    /// full table — which it takes on by what the allowance says of its port.
    ///
    /// Only a segment carrying data takes a connection on. One without — the
    /// last ACK of a close the gate already let go, a retransmitted FIN, a
    /// keepalive — would leave a connection followed that no FIN or reset
    /// will ever end, and a board's few places would fill with them. A live
    /// connection it misses is taken on at its next data.
    #[allow(clippy::too_many_arguments, reason = "the fields of one TCP header")]
    fn follow_tcp(
        &mut self,
        peer: DeviceId,
        key: Key,
        parsed: &Parsed,
        seq: u32,
        ack: u32,
        flags: u8,
        length: u32,
        now: u64,
    ) {
        if let Some(flow) = self.tcp.get_mut(&key) {
            flow.peer_next = seq.wrapping_add(length);
            if flags & ACK != 0 {
                flow.our_next = ack;
            }
            flow.peer_fin |= flags & FIN != 0;
            flow.seen = now;
            if flags & RST != 0 || (flow.our_fin && flow.peer_fin) {
                self.tcp.remove(&key);
            }
            return;
        }
        let data = length
            .saturating_sub(u32::from(flags & SYN != 0))
            .saturating_sub(u32::from(flags & FIN != 0));
        if flags & RST != 0 || data == 0 {
            return;
        }
        let (_, _, local, _) = key;
        let flow = TcpFlow {
            inbound: self.allowance(&peer).tcp(local),
            local: parsed.destination,
            remote: parsed.source,
            peer_next: seq.wrapping_add(length),
            our_next: ack,
            peer_fin: flags & FIN != 0,
            our_fin: false,
            seen: now,
        };
        let _ = self.insert_tcp(key, flow, now);
    }

    /// The answer to a refused opening, unless the peer has been answered
    /// enough this second. The answer is made only when it is sent: a peer
    /// sending what is refused costs a board its reading, not a reset each
    /// time (144 us each on a C3, `access-control` 8.4).
    fn refuse(
        &mut self,
        peer: DeviceId,
        answer: impl FnOnce() -> Option<Vec<u8>>,
        now: u64,
    ) -> Verdict {
        let full = REFUSALS_PER_SECOND.saturating_mul(1_000);
        let bucket = self.buckets.entry(peer).or_insert(Bucket { tokens: full, at: now });
        let refill = now.saturating_sub(bucket.at).saturating_mul(REFUSALS_PER_SECOND);
        bucket.tokens = bucket.tokens.saturating_add(refill).min(full);
        bucket.at = now;
        if bucket.tokens < 1_000 {
            return Verdict::Drop;
        }
        let Some(answer) = answer() else { return Verdict::Drop };
        bucket.tokens = bucket.tokens.saturating_sub(1_000);
        Verdict::Refuse(answer)
    }

    /// Follows a TCP connection, making room past entries silent too long;
    /// whether it is followed.
    fn insert_tcp(&mut self, key: Key, flow: TcpFlow, now: u64) -> bool {
        let (peer, ..) = key;
        let (all, each) = self.mode.tcp_bounds();
        let room =
            |table: &BTreeMap<Key, TcpFlow>| table.len() < all && per_peer(table, &peer) < each;
        if !room(&self.tcp) {
            self.tcp.retain(|_, held| now.saturating_sub(held.seen) <= TCP_IDLE_MS);
        }
        if !room(&self.tcp) {
            return false;
        }
        self.tcp.insert(key, flow);
        true
    }

    /// Follows a UDP flow, making room past flows gone quiet, then past the
    /// peer's least recently seen.
    fn insert_udp(&mut self, key: Key, flow: UdpFlow, now: u64) {
        let (peer, ..) = key;
        let (all, each) = self.mode.udp_bounds();
        let room =
            |table: &BTreeMap<Key, UdpFlow>| table.len() < all && per_peer(table, &peer) < each;
        if !room(&self.udp) {
            self.udp.retain(|_, held| now.saturating_sub(held.seen) <= UDP_IDLE_MS);
        }
        while !room(&self.udp) {
            // The peer's own oldest when it is the peer that is full, else the
            // oldest of all.
            let peer_full = per_peer(&self.udp, &peer) >= each;
            let oldest = self
                .udp
                .iter()
                .filter(|((owner, ..), _)| !peer_full || *owner == peer)
                .min_by_key(|(_, held)| held.seen)
                .map(|(key, _)| *key);
            match oldest {
                Some(oldest) => {
                    self.udp.remove(&oldest);
                }
                None => return,
            }
        }
        self.udp.insert(key, flow);
    }
}

/// How many entries of `table` belong to `peer`.
fn per_peer<V>(table: &BTreeMap<Key, V>, peer: &DeviceId) -> usize {
    table.range((*peer, false, 0, 0)..=(*peer, true, u16::MAX, u16::MAX)).count()
}

/// The two resets that cut `flow`.
fn cut(peer: DeviceId, local: u16, remote: u16, flow: &TcpFlow) -> Option<Cut> {
    let to_peer = packet::tcp_segment(
        flow.local,
        flow.remote,
        local,
        remote,
        flow.our_next,
        flow.peer_next,
        RST | ACK,
    )?;
    let to_host = packet::tcp_segment(
        flow.remote,
        flow.local,
        remote,
        local,
        flow.peer_next,
        flow.our_next,
        RST | ACK,
    )?;
    Some(Cut { peer, to_peer, to_host })
}
