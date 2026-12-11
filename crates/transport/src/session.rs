//! The interface a connectivity layer must satisfy.
//!
//! DESIGN.md §2.1 requires the transport to sit behind an internal interface of
//! about four methods, so that replacing it does not touch the rest. This is
//! that interface: `connect`, `send`, `recv`, `close` — plus `accept`, because a
//! transport that can only dial is half a transport, and giving the in-memory
//! implementation a private back channel the real one lacks is how an interface
//! stops describing reality.
//!
//! # What this interface does not promise
//!
//! **Confidentiality.** Nothing here encrypts anything. `transport-convesso` gets
//! it from Noise (§2.1); the in-memory one has no wire to protect and
//! provides none. This is stated rather than left implicit, because *"it goes
//! through the transport"* is exactly the sort of phrase a later reader takes to
//! mean *"it is encrypted"*. Anything needing confidentiality independent of the
//! connectivity layer must arrange it above this interface.
//!
//! **Authority.** A session proves the peer holds a transport key the roster
//! names. It says nothing about what that device may *do* — roles, admin rights
//! and founder status are derived state, and asking the transport about them
//! would make it a second authority.
//!
//! # Async, and dyn-compatible
//!
//! Handshakes, hole punching and path changes are asynchronous; a synchronous
//! facade would hide a runtime behind blocking calls, and blocking a phone's UI
//! thread on a relay handshake is a failure mode worth designing out. The traits
//! use `async_trait` so they remain usable behind a trait object, which is what
//! §2.1's "replaceable without touching the rest" actually requires.

use async_trait::async_trait;
use roster::id::DeviceId;
use roster::sign::PublicKey;
use roster::state::RosterState;

use crate::error::Result;
use crate::range::Range;

/// A connectivity layer.
///
/// Held behind a trait object by everything above it, so swapping the layer
/// changes nothing else.
#[async_trait]
pub trait Transport: Send + Sync {
    /// Opens a session with the peer holding a transport key.
    ///
    /// Fails with [`crate::Error::PeerUnreachable`] when the peer cannot be
    /// reached at all, and with a membership refusal when it can be reached but
    /// the roster does not name it.
    async fn connect(&self, peer: &PublicKey) -> Result<Box<dyn Session>>;

    /// Waits for a peer to open a session with this node.
    async fn accept(&self) -> Result<Box<dyn Session>>;

    /// Where this node believes it can be reached, as opaque strings.
    ///
    /// Announced on the local network by the layer above, which does not read
    /// them: only the implementation that produced an
    /// address knows what it means, and one that parsed them would need changing
    /// whenever the addressing did.
    ///
    /// Empty by default and empty for the in-memory implementations, which have
    /// no addresses to speak of. An empty answer means "nothing to say", never
    /// "unreachable".
    fn addresses(&self) -> Vec<String> {
        Vec::new()
    }

    /// Offers addresses where a peer was seen.
    ///
    /// A hint, not an instruction: the implementation decides whether to try
    /// them, and reaching the peer any other way stays correct. Nothing here is
    /// authority — an address is not membership, and a peer is authorised by the
    /// roster after the session is established, exactly as before.
    ///
    /// The default ignores them, which is right for a transport that has no
    /// notion of an address.
    fn learned(&self, _peer: &PublicKey, _addresses: &[String]) {}

    /// Hands the transport newer roster state.
    ///
    /// Membership decisions are the transport's to make and the state they are
    /// made from is the caller's to hold, so there has to be a way to say that
    /// the network changed. Without one on *this* trait, a node holding a
    /// `dyn Transport` cannot say it, and the transport keeps deciding from
    /// whatever it was given when it was built — which is a cached membership
    /// decision no matter what it is called, and is exactly the state two
    /// machines were found in: each refusing the other as a non-member, minutes
    /// after a person had enrolled one into the other's network.
    ///
    /// Every session whose peer has stopped being a member MUST be closed here,
    /// reported as a loss of membership. That duty is why this is a call and not
    /// a shared reference the transport could read at its leisure: a transport
    /// that merely re-read state would notice a revocation at its next decision,
    /// and for a session already carrying traffic that may be never.
    ///
    /// The default does nothing, which is right for an implementation that holds
    /// no state of its own — a test double, or one reading state it shares with
    /// its caller. Every implementation that keeps its own copy must override it.
    async fn update_state(&self, _state: RosterState) {}

    /// Hands the transport what this device shows a peer as a session opens:
    /// its leaf, the proof of it and the hash of the root they rest on, as the
    /// bytes of a `roster::membership::Shown`. Empty when it holds no root.
    ///
    /// A peer holding no roster judges this device by it alone; a peer holding
    /// one judges by its state and may ignore it. Replaces what was said
    /// before. The default ignores it, which is right for a transport whose
    /// peers all hold a roster.
    fn update_evidence(&self, _evidence: Vec<u8>) {}

    /// Judges every open session again, for a transport whose peers were
    /// judged by their evidence: called when what the caller believes changed —
    /// a new root, or an invalidation naming a peer — so that a peer no longer
    /// shown a member is cut off then, not at its next session. Its session is
    /// closed as a loss of membership.
    ///
    /// The default does nothing, which is right for a transport that judges
    /// peers by state: [`Self::update_state`] is its reconsideration.
    fn reconsider(&self) {}

    /// Says which blocks of addresses are served by tunnels the caller runs.
    ///
    /// A transport that finds its own caller's tunnel among the machine's
    /// addresses will offer it as a candidate, reach it — through that tunnel,
    /// which works — and conclude it has found a path. It has found a loop: the
    /// session it would carry is the only thing that can serve it, so nothing
    /// crosses until a timeout takes it away. This was measured, not imagined:
    /// a path from this device's overlay address to the peer's was selected
    /// every sixty seconds and abandoned fifteen seconds later, each time.
    ///
    /// Told rather than worked out, because only the caller knows: the addresses
    /// of a tunnel adapter look exactly like any other address of the machine,
    /// and a transport guessing at ranges would be guessing at a signed network
    /// parameter it has no business reading.
    ///
    /// Replaces what was said before, so a tunnel going down takes its range
    /// with it. The default ignores them, which is right for an implementation
    /// with no notion of an address — and means a transport that is never told
    /// refuses nothing on this ground.
    fn avoid(&self, _ranges: &[Range]) {}

    /// The local UDP ports this transport sends from.
    ///
    /// So the tunnel can tell this transport's own traffic from the machine's.
    /// A connectivity layer probes every address a peer advertises, and a peer
    /// advertises its tunnel's addresses too: those probes enter this device's
    /// own tunnel, addressed to a member. Mistaken for the machine's traffic, each
    /// would open a session to that member — whose attempt probes the same
    /// address again. Measured in the testbed on 2026-10-07 as tens of gigabytes
    /// a month toward a peer that was switched off.
    ///
    /// Empty by default: a transport that sends nothing through the tunnel has
    /// nothing to tell apart.
    fn own_ports(&self) -> Vec<u16> {
        Vec::new()
    }

    /// Says that this machine's network changed: an interface came or went, or
    /// one of its addresses moved.
    ///
    /// Called by the daemon the moment it sees the change, not once it has
    /// settled: a phone that left Wi-Fi for mobile data is unreachable until its
    /// connectivity layer stops waiting on a network that is gone. Measured on
    /// the convesso branch on 2026-10-19: told nothing, the phone answered
    /// nothing for 92 seconds after its Wi-Fi went off, and a TCP connection
    /// across the change was given up by the far end (Android
    /// `VERIFICATION.md`, C3).
    ///
    /// A hint, as [`Self::learned`] is: the layer decides what to do with it,
    /// and one that watches the network itself may ignore it. The default does
    /// nothing, which is right for the in-memory implementations and for one that
    /// notices on its own.
    async fn network_changed(&self) {}

    /// Whether the session with `peer` is carried on a direct path or through a
    /// relay, as the connection stands now.
    ///
    /// `None` when there is no session with `peer`, or when the implementation
    /// has no notion of a path — which is the default, and right for the
    /// in-memory implementations. A caller shows nothing for `None` rather than
    /// guessing.
    async fn path_to(&self, _peer: &DeviceId) -> Option<Path> {
        None
    }

    /// Hands a node holding a roster what to answer a peer that cannot place
    /// the root this node rests on: the roots taken after the one the peer
    /// names, and the pieces of each, as `roots` gives them.
    ///
    /// The default ignores it, which is right for a transport whose peers all
    /// hold a roster.
    fn serve_roots(&self, _roots: RootsServed) {}

    /// Hands a node holding no roster how to catch up while a session opens,
    /// when the root a peer's evidence rests on is one it cannot place.
    ///
    /// Without it such a peer is refused, and a member that missed roots —
    /// off while two were published, or following another admin's branch —
    /// refuses every member that holds them, for good: found in the testbed
    /// (18.1). The default ignores it, which is right for a transport whose
    /// peers all hold a roster.
    fn catch_up_by(&self, _catching: CatchingUp) {}

    /// The devices this node holds as revoked, each by its transport key, with
    /// the revocation that names it (offline-founder design §16).
    ///
    /// Such a key is admitted where it would otherwise be refused, and only to
    /// be refused as revoked and sent its revocation, at most once an hour. A
    /// key no device ever held is refused as before. Given again at every
    /// change, and held as given: the last list replaces the one before.
    ///
    /// The default ignores it, which is right for a transport that cannot tell
    /// a refused peer anything.
    fn tell_revoked(&self, _revoked: Vec<Revoked>) {}

    /// Sends a device a revocation of itself, outside any session, and waits
    /// for it to say it read it.
    ///
    /// # Errors
    ///
    /// When the device cannot be reached or does not answer in time. The
    /// default cannot send one at all.
    async fn notify(&self, _peer: &PublicKey, _revocation: Vec<u8>) -> Result<()> {
        Err(crate::error::Error::PeerUnreachable {
            cause: Some("this transport cannot carry a notice".to_owned()),
        })
    }

    /// Where a notice this node receives goes: the bytes of a revocation, which
    /// nothing below has judged. The handler judges it before acting on
    /// anything it says.
    ///
    /// The default drops them.
    fn on_notice(&self, _handler: NoticeHandler) {}
}

/// A device held as revoked, as the transport is told it
/// ([`Transport::tell_revoked`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    /// Its transport key, the ed25519 public key's bytes.
    pub transport: Vec<u8>,
    /// The revocation that names it, as signed.
    pub revocation: Vec<u8>,
}

/// What receives a notice's bytes ([`Transport::on_notice`]).
pub type NoticeHandler = std::sync::Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// The roots a node holding a roster took after the one named, in no more than
/// the bytes given — what the asking peer takes in one answer — for a session
/// of the protocol version given: in version 5 by their names, which
/// [`CatchingUp::begin`] reads; in version 4 whole.
pub type RootsAfter = std::sync::Arc<
    dyn Fn(
            [u8; 32],
            usize,
            u8,
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Vec<u8>> + Send>>
        + Send
        + Sync,
>;

/// A piece of the stream of a root a node holding a roster holds
/// (`roster::stream`), by the stream's id, from the byte given, in no more
/// than the bytes given; empty where it does not hold that root.
pub type RootPiece = std::sync::Arc<
    dyn Fn(
            [u8; 32],
            u32,
            usize,
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Vec<u8>> + Send>>
        + Send
        + Sync,
>;

/// What a node holding a roster serves a peer catching up while a session
/// opens ([`Transport::serve_roots`]).
#[derive(Clone)]
pub struct RootsServed {
    /// The roots after the one named.
    pub after: RootsAfter,
    /// A piece of one of them.
    pub piece: RootPiece,
}

/// How a node holding no roster catches up while a session opens.
///
/// Nothing a peer sends is believed for being sent: every root is read in
/// pieces and its signature verified over every byte (`roster::stream`),
/// each taken as any root is, and the peer's evidence is judged again only
/// afterwards.
#[derive(Clone)]
pub struct CatchingUp {
    /// For evidence resting on a root this node cannot place, the root to
    /// ask after: its own current one. `None` where the root is placed, or
    /// the evidence is not worth asking about.
    pub behind: Behind,
    /// Starts reading the roots a peer named, for the evidence it showed.
    pub begin: BeginCatching,
}

/// [`CatchingUp::behind`].
pub type Behind = std::sync::Arc<dyn Fn(&[u8]) -> Option<[u8; 32]> + Send + Sync>;

/// [`CatchingUp::begin`]: the evidence, and the roots named.
pub type BeginCatching =
    std::sync::Arc<dyn Fn(&[u8], &[u8]) -> Box<dyn RootCatching> + Send + Sync>;

/// Roots being read in pieces, as a session opens.
pub trait RootCatching: Send {
    /// What to ask first.
    fn next(&mut self) -> CatchStep;
    /// A piece asked for, as the peer answered it: empty where it no longer
    /// holds the root. What to ask next.
    fn piece(&mut self, bytes: &[u8]) -> CatchStep;
}

/// What a [`RootCatching`] asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchStep {
    /// A piece of the stream `stream`, from `at` on.
    Ask {
        /// The stream's id.
        stream: [u8; 32],
        /// The first byte asked for.
        at: u32,
    },
    /// Every root named was read: judge the evidence again.
    Done,
}

/// How a session's bytes travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    /// Straight to the peer's address.
    Direct,
    /// Through the relay the network names.
    Relay,
}

/// An authenticated channel with exactly one device.
///
/// The peer is fixed when the session is established and never changes, so every
/// byte received is attributable to that device and no other.
#[async_trait]
pub trait Session: Send + Sync {
    /// The device this session belongs to.
    ///
    /// Synchronous and infallible: the identity was settled at establishment, so
    /// asking for it can neither fail nor wait.
    fn peer(&self) -> DeviceId;

    /// Sends a payload.
    ///
    /// Payload boundaries are preserved: what is sent as one payload arrives as
    /// one payload. A payload larger than [`crate::limits::MAX_PAYLOAD`] is
    /// refused here rather than truncated, because a truncated payload becomes a
    /// decoding failure at the far end, blamed on the sender, and diagnosed
    /// nowhere near where it went wrong.
    async fn send(&self, payload: &[u8]) -> Result<()>;

    /// Receives the next payload.
    ///
    /// Reports the close rather than waiting forever once the session has ended,
    /// distinguishing a peer that hung up from one the network expelled.
    async fn recv(&self) -> Result<Vec<u8>>;

    /// Sends a packet, best effort.
    ///
    /// Carried apart from payloads: a packet never waits for a payload or for
    /// another packet, and may be lost or arrive out of order. What arrives is a
    /// whole packet that was sent, never a part of one. For bytes that recover
    /// their own losses — tunnel traffic — and not for anything that needs order
    /// or delivery.
    ///
    /// A packet larger than [`crate::limits::MAX_PACKET`] is refused whole. A
    /// packet the path cannot take right now may be dropped with success, as a
    /// network would drop it.
    async fn send_packet(&self, packet: &[u8]) -> Result<()>;

    /// Receives the next packet.
    ///
    /// Reports the close rather than waiting forever once the session has ended.
    async fn recv_packet(&self) -> Result<Vec<u8>>;

    /// The version of the session protocol this session was opened in
    /// (`transport_wire::frame`): what a node holding a roster hands a peer
    /// holding none follows it. The default is the current one.
    fn version(&self) -> u8 {
        transport_wire::frame::VERSION
    }

    /// The largest payload the peer takes in one, as it declared: nothing
    /// larger is sent it. The default is the largest a payload may be.
    fn peer_payload(&self) -> usize {
        crate::limits::MAX_PAYLOAD
    }

    /// The largest payload the peer takes in one message, not put back
    /// together from parts: what a piece of a root is cut to, so that a board
    /// reads it where it lands (`light-streaming` D6). The default is
    /// [`Self::peer_payload`].
    fn peer_message_payload(&self) -> usize {
        self.peer_payload()
    }

    /// Closes the session.
    ///
    /// Closing an already-closed session is not an error: a caller tidying up
    /// should not have to track whether the far end got there first.
    async fn close(&self) -> Result<()>;
}
