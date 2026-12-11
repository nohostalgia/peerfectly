//! A light member's sessions, as the binding over convesso opens and carries
//! them (`transport-wire`), with no input or output of its own.
//!
//! What `transport-convesso` does for a node holding no roster, written as a
//! machine a microcontroller drives from its convesso events:
//! - **a dial**: `OPEN` with what it shows; the `ACCEPT`'s evidence must name
//!   the key dialled and be believed, or the roots after the member's own are
//!   asked (`BEHIND`), named in answer (`ROOTS`), each read in pieces (`ASK`,
//!   `PIECE`: [`crate::catching`]) and the evidence judged again;
//! - **an open**: the evidence must name a transport key of the peer that
//!   sent it and be believed, or its roots are asked for and read so while the
//!   open is held; then `ACCEPT`, or `REFUSE`;
//!
//! It speaks version 5 alone (`transport_wire::frame::VERSION`): a root is
//! never sent it whole, and an `OPEN` of another version is refused.
//! - **a session**: payloads both ways, each frame cut to what the peer takes
//!   and put back together on the way in (`transport_wire::parts`); closed by
//!   either side, or when the member stops believing its peer.
//!
//! It holds no roster and serves no roots: a `BEHIND` asked of it is answered
//! with no names, an `ASK` with an empty piece, so the asker stops waiting at
//! once. Judging is the engine's (`crate::engine::Engine`), passed in.
//!
//! **No clock ends a wait** (`light-streaming` 11, 2026-12-06). Every frame
//! asked of a peer of version 5 is answered, with nothing where it has nothing,
//! and a peer gone silent is convesso's to tell of: a dial nobody answers
//! (`ReopenFailed`), data never acknowledged (`ChannelReset`), a session closed
//! ([`Sessions::lost`]). What only a peer that answers but never moves could
//! hold is given up when another needs it:
//! - one root is read at a time, and a catching up whose names come while
//!   another peer's reads puts that one aside, unless it reads from a full
//!   member this node knows and the newcomer from a peer it has yet to judge;
//!   the engine's own reading, from a member it holds a session with, puts
//!   aside any;
//! - a reading put aside lets go of its head and hasher, keeps the names it
//!   was given, and reads on once the slot is free, judged again first;
//! - an open held while its roots are read gives its place to a newer one, on
//!   the same terms, refused in the ordinary way.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use roster::id::DeviceId;
use roster::membership::Shown;
use roster::merkle::Hash;
use roster::types::{Algorithm, KeyPurpose};
use transport_wire::fragment::Reassembler;
use transport_wire::frame::{
    FRAGMENT_ROOM, Frame, Limits, PAYLOAD_HEADER, Reason, SessionId, VERSION,
};
use transport_wire::parts::{Joiner, MAX_OPENING, split};

use crate::catching::{Catching, Next};
use crate::engine::Engine;

/// How many opens are held at once while their roots are asked for: past it,
/// the oldest gives its place to the newest ([`Sessions`]).
pub const MAX_HELD: usize = 2;

/// How many sessions this node does not hold it remembers telling so.
const MAX_TOLD: usize = 64;

/// How long before the sender of a session this node does not hold is told so
/// again, while it goes on sending. Once only, the close could be lost as
/// convesso opened the session again, and the sender then sent into nothing
/// for good.
pub const TELL_AGAIN_MS: u64 = 2_000;

/// How a peer is told apart from the keys its leaf names: convesso's peer id
/// of an Ed25519 transport key, on whatever the platform runs.
pub trait Keys {
    /// A peer, as convesso authenticates it.
    type Peer: Copy + Ord + core::fmt::Debug;

    /// The peer holding Ed25519 transport key `key`, where it is one.
    fn peer_of(&self, key: &[u8; 32]) -> Option<Self::Peer>;
}

/// Where a message goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum To<P> {
    /// The peer holding this Ed25519 transport key, dialled if need be.
    Key([u8; 32]),
    /// A peer already speaking to this node.
    Peer(P),
}

/// Why a dial failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFailure {
    /// The far end refused for this reason.
    Refused(Reason),
    /// Its evidence did not hold, even after catching up.
    NotBelieved,
    /// The convesso session with it ended: nobody answered the dial, what was
    /// sent was never acknowledged, or the session closed.
    Lost,
}

/// What the host is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output<P> {
    /// Send `bytes` as one reliable message.
    Message {
        /// To whom.
        to: To<P>,
        /// A frame, or a part of one.
        bytes: Vec<u8>,
    },
    /// A session is open with `device`, either way.
    Opened {
        /// The session.
        id: SessionId,
        /// Who.
        device: DeviceId,
    },
    /// A session closed.
    Closed {
        /// The session.
        id: SessionId,
        /// With whom.
        device: DeviceId,
    },
    /// A dial to the holder of `key` failed.
    DialFailed {
        /// The key dialled.
        key: [u8; 32],
        /// Why.
        failure: DialFailure,
    },
    /// Send `bytes` as one datagram to a peer already speaking to this node.
    Datagram {
        /// To whom.
        to: P,
        /// Its Ed25519 transport key: the address to send to, which opens the
        /// convesso session again where it was forgotten, its keys expired.
        key: [u8; 32],
        /// A packet's fragment, framed.
        bytes: Vec<u8>,
    },
    /// A packet arrived on a session, put back together from its fragments.
    /// Not yet held to the tunnel's rule: that is the member's.
    Packet {
        /// The session.
        id: SessionId,
        /// From whom.
        device: DeviceId,
        /// The packet.
        bytes: Vec<u8>,
    },
    /// A payload arrived on a session.
    Payload {
        /// The session.
        id: SessionId,
        /// From whom.
        device: DeviceId,
        /// The payload.
        bytes: Vec<u8>,
    },
}

/// An open session.
#[derive(Debug)]
struct Open<P> {
    peer: P,
    device: DeviceId,
    /// What the peer showed, to judge it again by.
    evidence: Vec<u8>,
    /// The key it was believed for.
    key: [u8; 32],
    inbound: bool,
    /// The number of the next packet sent on it.
    packets: u32,
    /// Its packets' fragments, put back together.
    fragments: Reassembler,
}

impl<P> Open<P> {
    fn new(peer: P, device: DeviceId, evidence: Vec<u8>, key: [u8; 32], inbound: bool) -> Self {
        Self { peer, device, evidence, key, inbound, packets: 0, fragments: Reassembler::new() }
    }
}

/// A dial waiting: for its answer, then, where the evidence rests on a root
/// not held, for that root to be read. Until the peer answers, or convesso
/// tells the session ended.
#[derive(Debug)]
struct Dial<P> {
    peer: P,
    key: [u8; 32],
    /// The evidence of an `ACCEPT`, while its roots are asked for and read.
    catching_up: Option<CatchUp>,
}

/// An open held while its roots are asked for and read.
#[derive(Debug)]
struct Held<P> {
    peer: P,
    key: [u8; 32],
    catch_up: CatchUp,
}

/// Evidence resting on a root not held, and the roots being read for it.
#[derive(Debug)]
struct CatchUp {
    evidence: Vec<u8>,
    /// `None` until the roots after the member's own are named.
    catching: Option<Catching>,
    /// Whether its roots are being read: one catching up at a time reads,
    /// the others hold their names until it is through ([`Sessions::settle`]).
    started: bool,
    /// Whether its peer is a full member this node knows ([`trusted`]): its
    /// reading is not put aside for that of a peer yet to be judged.
    trusted: bool,
    /// When it came, in the order things came, not by a clock: as it was held
    /// or as its names came. The newest reads first, the oldest held gives
    /// its place.
    order: u64,
    /// Pieces still to come for asks made before it was put aside: dropped as
    /// they come, as a piece names no place in its stream.
    stale: u32,
}

impl CatchUp {
    const fn new(evidence: Vec<u8>, trusted: bool, order: u64) -> Self {
        Self { evidence, catching: None, started: false, trusted, order, stale: 0 }
    }

    /// Whether its roots are named and wait to be read.
    const fn waiting(&self) -> bool {
        self.catching.is_some() && !self.started
    }

    /// Puts its reading aside: its root's head and hasher let go, its names
    /// kept, the piece already asked for dropped as it comes.
    fn put_aside(&mut self) {
        if self.started {
            self.started = false;
            self.stale = self.stale.saturating_add(1);
            if let Some(catching) = &mut self.catching {
                catching.pause();
            }
        }
    }
}

/// Where a catching up stands once it moved.
enum Moved {
    /// A piece is asked.
    Asked,
    /// Every root named was read: judge the evidence again. Whether any root
    /// was taken.
    Through { taken: bool },
}

/// One peer's frames.
#[derive(Debug, Clone)]
struct Wire {
    limits: Option<Limits>,
    joiner: Joiner,
}

impl Wire {
    /// A peer's, putting back one frame at a time: what a microcontroller
    /// holds room for.
    const fn new() -> Self {
        Self { limits: None, joiner: Joiner::holding(1) }
    }
}

/// A light member's sessions.
#[derive(Debug)]
pub struct Sessions<K: Keys> {
    keys: K,
    /// What this node takes.
    own: Limits,
    /// What it shows as a session opens.
    evidence: Vec<u8>,
    open: BTreeMap<SessionId, Open<K::Peer>>,
    dials: BTreeMap<SessionId, Dial<K::Peer>>,
    held: BTreeMap<SessionId, Held<K::Peer>>,
    told: BTreeMap<SessionId, u64>,
    wires: BTreeMap<K::Peer, Wire>,
    sequence: u32,
    /// How many things came that wait their turn: the order they came in.
    arrivals: u64,
    out: VecDeque<Output<K::Peer>>,
}

impl<K: Keys> Sessions<K> {
    /// Sessions of a node taking `own`, showing `evidence`.
    #[must_use]
    pub const fn new(keys: K, own: Limits, evidence: Vec<u8>) -> Self {
        Self {
            keys,
            own,
            evidence,
            open: BTreeMap::new(),
            dials: BTreeMap::new(),
            held: BTreeMap::new(),
            told: BTreeMap::new(),
            wires: BTreeMap::new(),
            sequence: 0,
            arrivals: 0,
            out: VecDeque::new(),
        }
    }

    /// The next thing for the host to do, in order.
    pub fn poll_output(&mut self) -> Option<Output<K::Peer>> {
        self.out.pop_front()
    }

    /// What this node shows from now on, its proof renewed.
    pub fn set_evidence(&mut self, evidence: Vec<u8>) {
        self.evidence = evidence;
    }

    /// The devices it holds a session with.
    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.open.values().map(|open| open.device)
    }

    /// The groups the peer of a session with `device` carries, from the leaf
    /// it was believed by as the session opened.
    #[must_use]
    pub fn groups_of(&self, device: &DeviceId) -> Option<Vec<roster::leaf::Group>> {
        self.open.values().filter(|open| open.device == *device).find_map(|open| {
            roster::membership::Shown::from_bytes(&open.evidence)
                .ok()
                .map(|shown| shown.leaf.judged_groups())
        })
    }

    /// A session with `device`, if one is open.
    #[must_use]
    pub fn with(&self, device: &DeviceId) -> Option<SessionId> {
        self.open.iter().find(|(_, open)| open.device == *device).map(|(id, _)| *id)
    }

    /// Whether a dial to the holder of `key` is under way.
    #[must_use]
    pub fn dialling(&self, key: &[u8; 32]) -> bool {
        self.dials.values().any(|dial| dial.key == *key)
    }

    /// Dials the holder of `key`, as session `id`, which the host drew at
    /// random. Nothing where the key is not one a peer can hold.
    pub fn dial(&mut self, id: SessionId, key: [u8; 32]) {
        let Some(peer) = self.keys.peer_of(&key) else { return };
        self.dials.insert(id, Dial { peer, key, catching_up: None });
        let open =
            Frame::Open { version: VERSION, id, limits: self.own, evidence: self.evidence.clone() };
        self.send(To::Key(key), peer, open.encode());
    }

    /// Sends `payload` on session `id`. Whether it was: not where the session
    /// is not open, or the payload is larger than its peer puts back together.
    pub fn send_payload(&mut self, id: SessionId, payload: &[u8]) -> bool {
        let Some((peer, key)) = self.open.get(&id).map(|open| (open.peer, open.key)) else {
            return false;
        };
        let frame = Frame::Payload { id, bytes: payload.to_vec() }.encode();
        if frame.len() > self.limits(&peer).frame_len() {
            return false;
        }
        // By its key: convesso forgets a session whose keys expired, and only
        // a send to the address opens it again.
        self.send(To::Key(key), peer, frame);
        true
    }

    /// Sends `packet` on session `id`, in fragments that fit every path.
    /// Whether it was: not where the session is not open, or the packet needs
    /// more fragments than a packet may have.
    pub fn send_packet(&mut self, id: SessionId, packet: &[u8]) -> bool {
        let Some(open) = self.open.get_mut(&id) else { return false };
        let number = open.packets;
        open.packets = open.packets.wrapping_add(1);
        let (peer, key) = (open.peer, open.key);
        let Some(pieces) = transport_wire::fragment::split(number, packet, FRAGMENT_ROOM) else {
            return false;
        };
        for fragment in pieces {
            let bytes = Frame::Packet { id, fragment }.encode();
            self.out.push_back(Output::Datagram { to: peer, key, bytes });
        }
        true
    }

    /// A datagram from `peer`, at `now`: a packet's fragment for one of its
    /// sessions.
    pub fn on_datagram(&mut self, peer: K::Peer, datagram: &[u8], now: u64) {
        let Some(Frame::Packet { id, fragment }) = Frame::decode(datagram) else { return };
        let Some(open) = self.open.get_mut(&id).filter(|open| open.peer == peer) else {
            self.unknown(peer, id, now);
            return;
        };
        if let Some(bytes) = open.fragments.accept(&fragment, now) {
            let device = open.device;
            self.out.push_back(Output::Packet { id, device, bytes });
        }
    }

    /// Closes session `id`.
    pub fn close(&mut self, id: SessionId) {
        self.close_with(id, Reason::Ordinary);
    }

    /// The convesso session with `peer` ended, and with it every one of this
    /// binding's: what waited on it ends too, a reading among them, and the
    /// next ([`Self::settle`]) takes the slot.
    pub fn lost(&mut self, peer: &K::Peer) {
        self.wires.remove(peer);
        let closed: Vec<SessionId> =
            self.open.iter().filter(|(_, open)| open.peer == *peer).map(|(id, _)| *id).collect();
        for id in closed {
            if let Some(open) = self.open.remove(&id) {
                self.out.push_back(Output::Closed { id, device: open.device });
            }
        }
        let failed: Vec<SessionId> =
            self.dials.iter().filter(|(_, dial)| dial.peer == *peer).map(|(id, _)| *id).collect();
        for id in failed {
            if let Some(dial) = self.dials.remove(&id) {
                self.out
                    .push_back(Output::DialFailed { key: dial.key, failure: DialFailure::Lost });
            }
        }
        self.held.retain(|_, held| held.peer != *peer);
    }

    /// Judges every open session again, under what the member now believes:
    /// a peer it no longer believes is closed. Each closed so, with the root
    /// its proof rested on where that reads.
    pub fn reconsider(&mut self, engine: &Engine) -> Vec<(DeviceId, Option<Hash>)> {
        let lost: Vec<(SessionId, DeviceId, Option<Hash>)> = self
            .open
            .iter()
            .filter(|(_, open)| believed(engine, &open.evidence, &open.key).is_none())
            .map(|(id, open)| {
                let against = Shown::from_bytes(&open.evidence).ok().map(|shown| shown.against);
                (*id, open.device, against)
            })
            .collect();
        let mut closed = Vec::with_capacity(lost.len());
        for (id, device, against) in lost {
            self.close_with(id, Reason::MembershipLost);
            closed.push((device, against));
        }
        closed
    }

    /// A reliable message from `peer`.
    pub fn on_message(&mut self, engine: &mut Engine, peer: K::Peer, message: &[u8], now: u64) {
        // From a peer this node does not yet speak to, nothing larger than an
        // opening is put back together: a stranger would make it hold a
        // frame's worth of memory for nothing.
        let largest = if self.speaks_to(&peer) {
            self.own.frame_len()
        } else {
            self.own.frame_len().min(MAX_OPENING)
        };
        let wire = self.wires.entry(peer).or_insert_with(Wire::new);
        let Some(frame) = wire.joiner.take(message, largest) else {
            return;
        };
        match Frame::decode(&frame) {
            Some(Frame::Open { version, id, limits, evidence }) => {
                self.opened(engine, peer, version, id, limits, evidence);
            }
            Some(Frame::Accept { id, limits, evidence }) => {
                self.heard(peer, limits);
                self.accepted(engine, peer, id, evidence);
            }
            Some(Frame::Refuse { id, reason }) => {
                if let Some(dial) = self.dials.remove(&id).filter(|dial| dial.peer == peer) {
                    self.out.push_back(Output::DialFailed {
                        key: dial.key,
                        failure: DialFailure::Refused(reason),
                    });
                }
            }
            Some(Frame::Close { id, reason }) => {
                if self.open.get(&id).is_some_and(|open| open.peer == peer)
                    && let Some(open) = self.open.remove(&id)
                {
                    self.out.push_back(Output::Closed { id, device: open.device });
                } else if self.dials.get(&id).is_some_and(|dial| dial.peer == peer)
                    && let Some(dial) = self.dials.remove(&id)
                {
                    // Closed by the peer while it opened: never opened here
                    // either, or the two ends would hold different sessions.
                    self.out.push_back(Output::DialFailed {
                        key: dial.key,
                        failure: DialFailure::Refused(reason),
                    });
                } else if self.held.get(&id).is_some_and(|held| held.peer == peer) {
                    // Given up by the peer that opened it: its reading too.
                    self.held.remove(&id);
                }
            }
            Some(Frame::Payload { id, bytes }) => {
                match self.open.get(&id).filter(|open| open.peer == peer) {
                    Some(open) => {
                        let device = open.device;
                        self.out.push_back(Output::Payload { id, device, bytes });
                    }
                    None => self.unknown(peer, id, now),
                }
            }
            Some(Frame::Roots { id, roots }) => self.roots(engine, peer, id, &roots),
            Some(Frame::Piece { id, bytes }) => self.piece(engine, peer, id, &bytes, now),
            // It holds no roots to serve, and says so at once: no names, an
            // empty piece. Nobody waits on it for what it does not have.
            Some(Frame::Behind { id, .. }) => {
                let roots = crate::lookup::encode_named(&[], usize::MAX);
                self.answer(peer, id, Frame::Roots { id, roots }, now);
            }
            Some(Frame::Ask { id, .. }) => {
                self.answer(peer, id, Frame::Piece { id, bytes: Vec::new() }, now);
            }
            // A packet is not a message. A light member carries no
            // revocations, and is told of its own by the next root it follows
            // (offline-founder design §16).
            Some(Frame::Packet { .. } | Frame::Notice { .. } | Frame::Noticed) | None => {}
        }
        self.settle(engine, now);
    }

    /// A peer opens a session with this node.
    fn opened(
        &mut self,
        engine: &Engine,
        peer: K::Peer,
        version: u8,
        id: SessionId,
        limits: Limits,
        evidence: Vec<u8>,
    ) {
        if version != VERSION {
            self.send(To::Peer(peer), peer, Frame::Refuse { id, reason: Reason::Version }.encode());
            return;
        }
        self.heard(peer, limits);
        if self.open.contains_key(&id) || self.held.contains_key(&id) {
            return;
        }
        let Some(key) = self.key_of(&peer, &evidence) else {
            self.send(
                To::Peer(peer),
                peer,
                Frame::Refuse { id, reason: Reason::NotAMember }.encode(),
            );
            return;
        };
        if let Some(device) = believed(engine, &evidence, &key) {
            self.accept(peer, id, device, evidence, key);
            return;
        }
        let trusted = trusted(engine, &key);
        match engine.behind(&evidence) {
            Some(root) if self.make_room(peer, trusted) => {
                let order = self.arrival();
                let catch_up = CatchUp::new(evidence, trusted, order);
                self.held.insert(id, Held { peer, key, catch_up });
                self.send(To::Peer(peer), peer, Frame::Behind { id, root }.encode());
            }
            _ => {
                self.send(
                    To::Peer(peer),
                    peer,
                    Frame::Refuse { id, reason: Reason::NotAMember }.encode(),
                );
            }
        }
    }

    /// Room for one more open held, from `peer`: an older one of the same peer
    /// is let go, as it opened anew; past [`MAX_HELD`], the oldest held whose
    /// peer this node trusts no more than it does `peer`, refused in the
    /// ordinary way. Whether there is room.
    fn make_room(&mut self, peer: K::Peer, trusted: bool) -> bool {
        self.held.retain(|_, held| held.peer != peer);
        if self.held.len() < MAX_HELD {
            return true;
        }
        let oldest = self
            .held
            .iter()
            .filter(|(_, held)| trusted || !held.catch_up.trusted)
            .min_by_key(|(_, held)| held.catch_up.order)
            .map(|(id, _)| *id);
        let Some(id) = oldest else { return false };
        if let Some(held) = self.held.remove(&id) {
            self.send(
                To::Peer(held.peer),
                held.peer,
                Frame::Refuse { id, reason: Reason::Ordinary }.encode(),
            );
        }
        true
    }

    /// The next place in the order things came.
    const fn arrival(&mut self) -> u64 {
        self.arrivals = self.arrivals.wrapping_add(1);
        self.arrivals
    }

    /// Takes an open: any older one from the same peer closed, as it was
    /// replaced.
    fn accept(
        &mut self,
        peer: K::Peer,
        id: SessionId,
        device: DeviceId,
        evidence: Vec<u8>,
        key: [u8; 32],
    ) {
        let older: Vec<SessionId> = self
            .open
            .iter()
            .filter(|(_, open)| open.peer == peer && open.inbound)
            .map(|(older, _)| *older)
            .collect();
        for older in older {
            self.close_with(older, Reason::Ordinary);
        }
        self.open.insert(id, Open::new(peer, device, evidence, key, true));
        let accept = Frame::Accept { id, limits: self.own, evidence: self.evidence.clone() };
        self.send(To::Peer(peer), peer, accept.encode());
        self.out.push_back(Output::Opened { id, device });
    }

    /// A dial was answered.
    fn accepted(&mut self, engine: &Engine, peer: K::Peer, id: SessionId, evidence: Vec<u8>) {
        let Some(dial) =
            self.dials.get(&id).filter(|dial| dial.peer == peer && dial.catching_up.is_none())
        else {
            // An accept for a dial given up on, or nobody's: closed. Not one
            // still catching up: closed here, it was opened all the same once
            // its roots came, and the peer, told it was closed, dropped what
            // was then sent over it (testbed, 2026-11-09).
            if !self.open.contains_key(&id) && !self.dials.contains_key(&id) {
                self.send(
                    To::Peer(peer),
                    peer,
                    Frame::Close { id, reason: Reason::Ordinary }.encode(),
                );
            }
            return;
        };
        let key = dial.key;
        if let Some(device) = believed(engine, &evidence, &key) {
            self.dials.remove(&id);
            self.open.insert(id, Open::new(peer, device, evidence, key, false));
            self.out.push_back(Output::Opened { id, device });
            return;
        }
        match engine.behind(&evidence) {
            Some(root) => {
                let trusted = trusted(engine, &key);
                let order = self.arrival();
                if let Some(dial) = self.dials.get_mut(&id) {
                    dial.catching_up = Some(CatchUp::new(evidence, trusted, order));
                }
                self.send(To::Peer(peer), peer, Frame::Behind { id, root }.encode());
            }
            None => self.not_believed(peer, id),
        }
    }

    /// The roots asked for, named: read in pieces, one at a time, and the
    /// evidence judged again ([`Self::settle`]). Where another peer's catching
    /// up reads, it is put aside for this one, unless it reads from a full
    /// member this node knows and this one from a peer it has yet to judge: so
    /// a peer that answers but never moves holds the slot only until another
    /// needs it, with no clock.
    fn roots(&mut self, engine: &Engine, peer: K::Peer, id: SessionId, roots: &[u8]) {
        let names = crate::lookup::decode_named(roots).unwrap_or_default();
        let room = engine.head_room();
        let order = self.arrival();
        let Some(catch_up) = self.catch_up_of(peer, id) else { return };
        if catch_up.catching.is_some() {
            return;
        }
        catch_up.catching = Some(Catching::new(names, room));
        catch_up.order = order;
        // Not for a reading from the same peer: one that stopped answering
        // would not answer this one either, and two crossing sessions with it
        // read the same roots.
        let trusted = catch_up.trusted;
        for (from, reader) in self.catching_ups_mut() {
            if reader.started && from != peer && (trusted || !reader.trusted) {
                reader.put_aside();
            }
        }
    }

    /// A piece of a root asked for: read, then the next asked, or the
    /// evidence judged again once every root is read. One asked before its
    /// reading was put aside is dropped.
    fn piece(&mut self, engine: &mut Engine, peer: K::Peer, id: SessionId, piece: &[u8], now: u64) {
        let Some(catch_up) = self.catch_up_of(peer, id) else { return };
        if catch_up.stale > 0 {
            catch_up.stale = catch_up.stale.saturating_sub(1);
            return;
        }
        if catch_up.started {
            self.moved(engine, peer, id, Some(piece), now);
        }
    }

    /// Reads roots for one catching up at a time, and only while the engine
    /// reads none: on a board each reading holds a root's head and a hasher,
    /// and two sessions crossing with the same peer, each behind, once read
    /// the same chain at once and left a C3 468 bytes (`light-streaming` 7.1,
    /// 2026-12-06). The engine waiting to read puts the reading aside. Next
    /// reads the one waiting from a full member this node knows, else from any
    /// peer, the newest first; it is judged again first: mostly the root it
    /// waited for is held by then, and it opens reading nothing.
    pub fn settle(&mut self, engine: &mut Engine, now: u64) {
        loop {
            if engine.waits_to_read() {
                for (_, reader) in self.catching_ups_mut() {
                    reader.put_aside();
                }
            }
            if self.catching_ups().any(|(_, _, catch_up)| catch_up.started) {
                engine.set_sessions_reading(true, now);
                return;
            }
            engine.set_sessions_reading(false, now);
            // The engine reads, or will as soon as what it asked is answered:
            // nothing of a session's starts meanwhile, to be put aside again.
            if engine.reading_roots() || engine.waits_to_read() {
                return;
            }
            let Some((id, peer)) = self
                .catching_ups()
                .filter(|(_, _, catch_up)| catch_up.waiting())
                .max_by_key(|(_, _, catch_up)| (catch_up.trusted, catch_up.order))
                .map(|(id, peer, _)| (id, peer))
            else {
                return;
            };
            let key = match (self.dials.get(&id), self.held.get(&id)) {
                (Some(dial), _) => dial.key,
                (None, Some(held)) => held.key,
                (None, None) => return,
            };
            let Some(catch_up) = self.catch_up_of(peer, id) else { return };
            let evidence = &catch_up.evidence;
            if believed(engine, evidence, &key).is_some() || engine.behind(evidence).is_none() {
                // Judged again under what the member holds now: opened, or
                // refused, with nothing read.
                self.caught_up(engine, peer, id, false, now);
                continue;
            }
            catch_up.started = true;
            engine.set_sessions_reading(true, now);
            self.moved(engine, peer, id, None, now);
        }
    }

    /// Every catching up, a dial's or a held open's, with its session and
    /// peer.
    fn catching_ups(&self) -> impl Iterator<Item = (SessionId, K::Peer, &CatchUp)> + '_ {
        let dials = self.dials.iter().filter_map(|(id, dial)| {
            dial.catching_up.as_ref().map(|catch_up| (*id, dial.peer, catch_up))
        });
        let held = self.held.iter().map(|(id, held)| (*id, held.peer, &held.catch_up));
        dials.chain(held)
    }

    /// Every catching up, to change, with its peer.
    fn catching_ups_mut(&mut self) -> impl Iterator<Item = (K::Peer, &mut CatchUp)> + '_ {
        let dials = self
            .dials
            .values_mut()
            .filter_map(|dial| dial.catching_up.as_mut().map(|catch_up| (dial.peer, catch_up)));
        dials.chain(self.held.values_mut().map(|held| (held.peer, &mut held.catch_up)))
    }

    /// The catching up of session `id` with `peer`: a dial's, or a held
    /// open's.
    fn catch_up_of(&mut self, peer: K::Peer, id: SessionId) -> Option<&mut CatchUp> {
        if let Some(dial) = self.dials.get_mut(&id).filter(|dial| dial.peer == peer) {
            return dial.catching_up.as_mut();
        }
        self.held.get_mut(&id).filter(|held| held.peer == peer).map(|held| &mut held.catch_up)
    }

    /// Moves the catching up of session `id` on, by `piece` where one came:
    /// the next piece asked, or, every root read, the evidence judged again.
    fn moved(
        &mut self,
        engine: &mut Engine,
        peer: K::Peer,
        id: SessionId,
        piece: Option<&[u8]>,
        now: u64,
    ) {
        let moved = {
            let Some(catching) =
                self.catch_up_of(peer, id).and_then(|catch_up| catch_up.catching.as_mut())
            else {
                return;
            };
            let next = match piece {
                Some(piece) => catching.piece(engine.member_mut(), piece),
                None => catching.next(engine.member()),
            };
            match next {
                Next::Ask { stream, at } => {
                    self.send(To::Peer(peer), peer, Frame::Ask { id, stream, at }.encode());
                    Moved::Asked
                }
                Next::Done => Moved::Through { taken: catching.taken() },
            }
        };
        match moved {
            Moved::Asked => {}
            Moved::Through { taken } => self.caught_up(engine, peer, id, taken, now),
        }
    }

    /// Every root named was read for session `id`: what waited is judged
    /// again, under what the member now holds.
    fn caught_up(
        &mut self,
        engine: &mut Engine,
        peer: K::Peer,
        id: SessionId,
        taken: bool,
        now: u64,
    ) {
        if let Some(dial) = self.dials.remove(&id) {
            let Some(CatchUp { evidence, .. }) = dial.catching_up else { return };
            if let Some(device) = believed(engine, &evidence, &dial.key) {
                engine.caught_up(device, taken, now);
                self.open.insert(id, Open::new(peer, device, evidence, dial.key, false));
                self.out.push_back(Output::Opened { id, device });
            } else {
                self.dials.insert(id, Dial { peer, key: dial.key, catching_up: None });
                self.not_believed(peer, id);
            }
            return;
        }
        if let Some(held) = self.held.remove(&id) {
            let evidence = held.catch_up.evidence;
            match believed(engine, &evidence, &held.key) {
                Some(device) => {
                    engine.caught_up(device, taken, now);
                    self.accept(peer, id, device, evidence, held.key);
                }
                None => {
                    self.send(
                        To::Peer(peer),
                        peer,
                        Frame::Refuse { id, reason: Reason::NotAMember }.encode(),
                    );
                }
            }
        }
    }

    /// A dial whose peer is not believed: closed, and failed.
    fn not_believed(&mut self, peer: K::Peer, id: SessionId) {
        if let Some(dial) = self.dials.remove(&id) {
            self.send(
                To::Peer(peer),
                peer,
                Frame::Close { id, reason: Reason::NotAMember }.encode(),
            );
            self.out
                .push_back(Output::DialFailed { key: dial.key, failure: DialFailure::NotBelieved });
        }
    }

    /// Answers `frame` to `peer` on session `id`, where this node speaks to
    /// it on that session; otherwise tells it the session is not held.
    fn answer(&mut self, peer: K::Peer, id: SessionId, frame: Frame, now: u64) {
        let held = self.open.get(&id).is_some_and(|open| open.peer == peer)
            || self.dials.get(&id).is_some_and(|dial| dial.peer == peer)
            || self.held.get(&id).is_some_and(|held| held.peer == peer);
        if held {
            self.send(To::Peer(peer), peer, frame.encode());
        } else {
            self.unknown(peer, id, now);
        }
    }

    /// A frame for a session this node does not hold: its sender told, and
    /// told again every [`TELL_AGAIN_MS`] while it goes on sending.
    fn unknown(&mut self, peer: K::Peer, id: SessionId, now: u64) {
        if self.told.len() >= MAX_TOLD && !self.told.contains_key(&id) {
            self.told.clear();
        }
        let due = self.told.get(&id).is_none_or(|told| now >= told.saturating_add(TELL_AGAIN_MS));
        if due {
            self.told.insert(id, now);
            self.send(To::Peer(peer), peer, Frame::Close { id, reason: Reason::Ordinary }.encode());
        }
    }

    /// Closes session `id`, telling its peer why.
    fn close_with(&mut self, id: SessionId, reason: Reason) {
        if let Some(open) = self.open.remove(&id) {
            self.send(To::Peer(open.peer), open.peer, Frame::Close { id, reason }.encode());
            self.out.push_back(Output::Closed { id, device: open.device });
        }
    }

    /// Whether this node speaks to `peer`: a session open, a dial waiting on
    /// it, or its open held while roots are asked for.
    fn speaks_to(&self, peer: &K::Peer) -> bool {
        self.open.values().any(|open| open.peer == *peer)
            || self.dials.values().any(|dial| dial.peer == *peer)
            || self.held.values().any(|held| held.peer == *peer)
    }

    /// The peer holding Ed25519 transport key `key`, where it is one.
    pub fn peer_of(&self, key: &[u8; 32]) -> Option<K::Peer> {
        self.keys.peer_of(key)
    }

    /// The Ed25519 transport key `evidence`'s leaf names that `peer` holds.
    fn key_of(&self, peer: &K::Peer, evidence: &[u8]) -> Option<[u8; 32]> {
        let shown = Shown::from_bytes(evidence).ok()?;
        shown.leaf.record.keys.iter().find_map(|entry| {
            if entry.purpose != KeyPurpose::Transport || entry.alg != Algorithm::Ed25519 {
                return None;
            }
            let key = <[u8; 32]>::try_from(entry.value.as_slice()).ok()?;
            (self.keys.peer_of(&key).as_ref() == Some(peer)).then_some(key)
        })
    }

    /// What `peer` said it takes.
    fn heard(&mut self, peer: K::Peer, limits: Limits) {
        self.wires.entry(peer).or_insert_with(Wire::new).limits = Some(limits.at_least_the_least());
    }

    /// What `peer` takes: what it said, or the least every end takes.
    fn limits(&self, peer: &K::Peer) -> Limits {
        self.wires.get(peer).and_then(|wire| wire.limits).unwrap_or(Limits::LEAST)
    }

    /// Queues `frame` to `to`, in parts where `peer` takes less.
    fn send(&mut self, to: To<K::Peer>, peer: K::Peer, frame: Vec<u8>) {
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        for bytes in split(frame, sequence, self.limits(&peer).message_len()) {
            self.out.push_back(Output::Message { to: to.clone(), bytes });
        }
    }
}

/// Whether the holder of `key` is a full member the member knows: its contact,
/// or one it checked. A reading from it is not put aside for that of a peer the
/// member has yet to judge, nor its open held for one.
fn trusted(engine: &Engine, key: &[u8; 32]) -> bool {
    engine.member().knows_full_by_key(key)
}

/// The device `evidence` shows, where it names `key` for the transport and
/// the member believes it.
fn believed(engine: &Engine, evidence: &[u8], key: &[u8; 32]) -> Option<DeviceId> {
    let shown = Shown::from_bytes(evidence).ok()?;
    let names = shown.leaf.record.keys.iter().any(|entry| {
        entry.purpose == KeyPurpose::Transport
            && entry.alg == Algorithm::Ed25519
            && entry.value == key.as_slice()
    });
    (names && engine.judge(&shown)).then_some(shown.leaf.record.id)
}

/// The most bytes of a payload a peer taking `limits` is sent.
#[must_use]
pub fn largest_payload(limits: Limits) -> usize {
    limits.frame_len().saturating_sub(PAYLOAD_HEADER)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test reports failure by panicking"
)]
mod tests {
    use super::*;

    /// A peer is its transport key, as no platform's convesso needs here.
    struct Bare;

    impl Keys for Bare {
        type Peer = [u8; 32];

        fn peer_of(&self, key: &[u8; 32]) -> Option<[u8; 32]> {
            Some(*key)
        }
    }

    /// How many closes `sessions` asked to send since last asked.
    fn closes(sessions: &mut Sessions<Bare>) -> usize {
        core::iter::from_fn(|| sessions.poll_output())
            .filter(|output| matches!(output, Output::Message { .. }))
            .count()
    }

    /// **The sender of a session this node does not hold is told again while
    /// it goes on sending.** Told once, the close could be lost as convesso
    /// opened the session again, and the sender sent into nothing for good: a
    /// member a board had closed to make room never reached it again.
    #[test]
    fn a_sender_into_nothing_is_told_again_while_it_sends() {
        let mut sessions = Sessions::new(Bare, Limits::LEAST, Vec::new());
        let peer = [7; 32];
        let fragment = transport_wire::fragment::split(0, &[1, 2, 3], FRAGMENT_ROOM).unwrap();
        let packet = Frame::Packet { id: 42, fragment: fragment[0].clone() }.encode();

        sessions.on_datagram(peer, &packet, 0);
        assert_eq!(closes(&mut sessions), 1, "told at once");
        sessions.on_datagram(peer, &packet, TELL_AGAIN_MS / 2);
        assert_eq!(closes(&mut sessions), 0, "not at every packet");
        sessions.on_datagram(peer, &packet, TELL_AGAIN_MS + 1);
        assert_eq!(closes(&mut sessions), 1, "told again, while it goes on sending");
    }
}
