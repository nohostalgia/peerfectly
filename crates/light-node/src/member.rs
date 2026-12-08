//! A light member whole: its engine and its sessions, with no input or output
//! of its own, for a microcontroller to run.
//!
//! It keeps in touch with two full members — its anchors it knows, else the
//! admin whose root it holds, else the full members it keeps — as the daemon's
//! light member does (`Node::chosen_neighbours`), dialling each one it holds no
//! session with, a peer that did not answer rested from a minute up to six
//! hours. What arrives on a session goes to the engine by channel; what the
//! engine asks is sent on a session with the member it names.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use roster::id::DeviceId;
use roster::leaf::Group;
use roster::member::LightMember;
use roster::policy::Allowance;
use roster::types::{Algorithm, KeyPurpose};
use transport_wire::frame::{Limits, Reason};

use crate::channel::{Channel, frame, unframe};
use crate::engine::{self, Engine};
use crate::lookup::Query;
use crate::sessions::{DialFailure, Keys, Sessions, To};

/// How many full members a light member keeps in touch with.
///
/// One: a microcontroller's convesso holds four sessions, the relay's among
/// them, and every session kept is one fewer for the members that come to it.
/// The others are reached when there is something to say to them.
pub const KEPT: usize = 1;

/// How long a full member it keeps in touch with, and did not reach, is first
/// left before it is called again, in milliseconds.
///
/// Only its own calls wait, which nobody asked for: a session the member opens
/// toward this one is taken whatever the wait, and ends it.
pub const FIRST_REST_MS: u64 = 10_000;

/// The longest it is left, in milliseconds: doubled from [`FIRST_REST_MS`] at
/// each call that fails, up to this, admitted or awaiting admission alike. A
/// member back after hours is called within a minute; one switched off costs a
/// call a minute through the relay. Was six hours (five minutes for a board
/// awaiting admission, after its first ten), and a board left a member that had
/// come back uncalled for as long.
pub const LONGEST_REST_MS: u64 = 60_000;

/// What the host is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action<P> {
    /// Send `bytes` as one reliable message.
    Message {
        /// To whom.
        to: To<P>,
        /// A frame, or a part of one.
        bytes: Vec<u8>,
    },
    /// What the member keeps changed: keep [`Member::member`] before what
    /// follows.
    Keep,
    /// The state the member knows changed.
    StateChanged,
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
    /// A packet for this device, from a member it holds a session with, its
    /// source that member's: hand it to the board's network stack.
    Packet(Vec<u8>),
    /// Call [`Member::tick`] at this time, or after.
    WakeAt(u64),
}

/// A peer not reached: until when it is left alone, and for how long next.
#[derive(Debug, Clone, Copy)]
struct Rest {
    /// None once the wait is over: the call that follows has its own deadline,
    /// and a wait left past would be a deadline always due, the board's loop
    /// woken at once round after round (C3, 2026-11-15: no other task ran, the
    /// relay link and the tunnel with them, for as long as the call waited).
    until: Option<u64>,
    next: u64,
}

impl Rest {
    /// A call failed at `now`: left for the next wait, and the one after that
    /// twice as long, up to [`LONGEST_REST_MS`]. When the wait ends.
    fn failed(&mut self, now: u64) -> u64 {
        let until = now.saturating_add(self.next);
        self.until = Some(until);
        self.next = self.next.saturating_mul(2).min(LONGEST_REST_MS);
        until
    }
}

/// A light member, its engine and its sessions.
#[derive(Debug)]
pub struct Member<K: Keys> {
    engine: Engine,
    sessions: Sessions<K>,
    /// The tunnel's rule, over the state the member knows.
    tunnel: Option<tunnel::Tunnel>,
    /// The access policy, applied to what peers open towards this board, and
    /// the few connections it follows to cut what a narrowed policy refuses
    /// (`access-control`).
    gate: tunnel::gate::Gate,
    resting: BTreeMap<DeviceId, Rest>,
    out: VecDeque<Action<K::Peer>>,
}

impl<K: Keys> Member<K> {
    /// A member running on `member`, telling peers apart by `keys`, taking
    /// `own`, keeping its policy leaves in memory.
    #[must_use]
    pub fn new(member: LightMember, keys: K, own: Limits) -> Self {
        Self::with_store(
            member,
            alloc::boxed::Box::new(roster::policy::MemoryStore::new(roster::policy::COMPUTER_ROOM)),
            keys,
            own,
        )
    }

    /// A member running on `member`, keeping its policy leaves in `store`
    /// (`access-control` D16): a board's flash partition.
    #[must_use]
    pub fn with_store(
        member: LightMember,
        store: alloc::boxed::Box<dyn roster::policy::PolicyStore + Send>,
        keys: K,
        own: Limits,
    ) -> Self {
        let shown = member.shown();
        let mut built = Self {
            engine: Engine::with_store(member, store),
            sessions: Sessions::new(keys, own, shown),
            tunnel: None,
            gate: tunnel::gate::Gate::new(tunnel::gate::Mode::Board),
            resting: BTreeMap::new(),
            out: VecDeque::new(),
        };
        built.follow_state();
        built
    }

    /// The same member, giving a root's head at most `room` bytes as it reads
    /// one: what a board holds of a head (`Engine::with_head_room`).
    #[must_use]
    pub fn with_head_room(mut self, room: usize) -> Self {
        self.engine = self.engine.with_head_room(room);
        self
    }

    /// The tunnel's rule, made again over the state the member now knows: its
    /// prefix, and who holds which IPv4 address.
    fn follow_state(&mut self) {
        let member = self.engine.member();
        let state = member.state();
        self.tunnel = tunnel::Prefix::from_parameter(&member.params().ula).ok().map(|prefix| {
            tunnel::Tunnel::new(prefix, member.device())
                .with_holdings(tunnel::Ipv4Holdings::of_state(&state))
        });
        self.follow_policy();
    }

    /// What each peer the member knows may open towards it, from the leaves
    /// of its own groups it holds; everything with no policy, nothing while it
    /// holds no leaves for the policy's root.
    ///
    /// Each allowance is a walk of the store, so one is computed for each set
    /// of groups, not for each peer: peers in the same groups are allowed the
    /// same (`access-control` 8.4).
    fn follow_policy(&mut self) {
        if self.engine.member().params().policy.is_none() {
            self.gate.set_no_policy();
            return;
        }
        let state = self.engine.member().state();
        let own = self.engine.member().device();
        let mut peers: Vec<(DeviceId, Vec<Group>)> = state
            .devices
            .iter()
            .filter(|(device, _)| *device != own)
            .map(|(device, leaf)| (device, leaf.judged_groups()))
            .collect();
        // A peer with a session the member does not otherwise know: its
        // groups from the leaf it was believed by as the session opened.
        let open: Vec<DeviceId> = self.sessions.devices().collect();
        for device in open {
            if !state.devices.contains_key(&device) {
                peers.push((device, self.sessions.groups_of(&device).unwrap_or_default()));
            }
        }
        let engine = &mut self.engine;
        let allowed = once_per_groups(peers, |groups| engine.allowance_for(groups));
        let mut cuts = Vec::new();
        for (device, allowance) in allowed {
            cuts.extend(self.gate.set_allowance(device, allowance));
        }
        self.cut(cuts);
    }

    /// What `device` may open towards the member, as its session opens: the
    /// others' allowances stand, and are not computed again.
    fn follow_policy_of(&mut self, device: DeviceId) {
        if self.engine.member().params().policy.is_none() {
            self.gate.set_no_policy();
            return;
        }
        let groups = match self.engine.member().state().devices.get(&device) {
            Some(leaf) => leaf.judged_groups(),
            None => self.sessions.groups_of(&device).unwrap_or_default(),
        };
        let allowance = self.engine.allowance_for(&groups);
        let cuts = self.gate.set_allowance(device, allowance);
        self.cut(cuts);
    }

    /// Resets at both ends what a narrowed policy refuses: this board's end
    /// handed to its stack as if the peer had sent it.
    fn cut(&mut self, cuts: Vec<tunnel::gate::Cut>) {
        for cut in cuts {
            if let Some(id) = self.sessions.with(&cut.peer) {
                let _sent = self.sessions.send_packet(id, &cut.to_peer);
            }
            self.out.push_back(Action::Packet(cut.to_host));
        }
    }

    /// The next line a board has to say, once (`engine::Engine::take_heard`).
    pub fn take_heard(&mut self) -> Option<alloc::string::String> {
        self.engine.take_heard()
    }

    /// What `device` may open towards this board now.
    #[must_use]
    pub fn allowance_of(&self, device: &DeviceId) -> roster::policy::Allowance {
        self.gate.allowance(device).clone()
    }

    /// This device's overlay addresses, where the member knows its network's.
    #[must_use]
    pub fn addresses(&self) -> Option<(core::net::Ipv6Addr, Option<core::net::Ipv4Addr>)> {
        self.tunnel.as_ref().map(|tunnel| (tunnel.own_address(), tunnel.own_ipv4()))
    }

    /// Sends `packet`, from the board's network stack, to the member its
    /// destination names. Whether it went: not where the tunnel's rule refuses
    /// it, or nobody holding a session is its destination. A member this one
    /// does not know is asked for, and one it knows and holds no session with
    /// is dialled, for the next packet.
    pub fn send_packet(&mut self, packet: &[u8], now: u64, ids: &mut dyn FnMut() -> u64) -> bool {
        let Some(tunnel) = &self.tunnel else { return false };
        if !tunnel.outbound(packet).is_carried() {
            return false;
        }
        let destination = tunnel::destination_of(packet);
        let device = match destination {
            Some(core::net::IpAddr::V6(address)) => {
                let prefix = *tunnel.prefix();
                self.engine
                    .member()
                    .state()
                    .devices
                    .iter()
                    .map(|(device, _)| device)
                    .find(|device| tunnel::address_of(device, &prefix) == address)
            }
            Some(core::net::IpAddr::V4(address)) => tunnel.holdings().holder(address),
            None => None,
        };
        let Some(device) = device else {
            if let Some(address) = destination {
                let query = match address {
                    core::net::IpAddr::V6(address) => Query::Ipv6(address),
                    core::net::IpAddr::V4(address) => Query::Ipv4(address),
                };
                self.engine.find(query, now);
                self.drive(now);
            }
            return false;
        };
        if let Some(id) = self.sessions.with(&device) {
            // Shown to the gate as it leaves: what this board opens, and how
            // far each connection has gone.
            self.gate.outbound(device, packet, now);
            let sent = self.sessions.send_packet(id, packet);
            self.drive(now);
            return sent;
        }
        if let Some(key) = self.transport_key(&device)
            && !self.sessions.dialling(&key)
        {
            self.sessions.dial(ids(), key);
            self.drive(now);
        }
        false
    }

    /// A datagram from `peer`: a packet's fragment.
    pub fn on_datagram(&mut self, peer: K::Peer, datagram: &[u8], now: u64) {
        self.sessions.on_datagram(peer, datagram, now);
        self.drive(now);
    }

    /// The light member, as it is to be kept.
    #[must_use]
    pub const fn member(&self) -> &LightMember {
        self.engine.member()
    }

    /// The devices it holds a session with.
    pub fn in_session(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.sessions.devices()
    }

    /// The next thing for the host to do, in order.
    pub fn poll_action(&mut self) -> Option<Action<K::Peer>> {
        self.out.pop_front()
    }

    /// The earliest time something waits for, if anything does.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        let rested = self.resting.values().filter_map(|rest| rest.until);
        self.engine.next_deadline().into_iter().chain(rested).min()
    }

    /// A start: the engine's, then whom to keep in touch with dialled.
    pub fn start(&mut self, now: u64, ids: &mut dyn FnMut() -> u64) {
        self.engine.start(now);
        self.drive(now);
        self.keep_in_touch(now, ids);
    }

    /// A reliable message from `peer`.
    pub fn on_message(
        &mut self,
        peer: K::Peer,
        message: &[u8],
        now: u64,
        ids: &mut dyn FnMut() -> u64,
    ) {
        self.sessions.on_message(&mut self.engine, peer, message, now);
        self.drive(now);
        self.keep_in_touch(now, ids);
    }

    /// The convesso session with `peer` ended.
    pub fn lost(&mut self, peer: &K::Peer, now: u64, ids: &mut dyn FnMut() -> u64) {
        self.sessions.lost(peer);
        self.drive(now);
        self.keep_in_touch(now, ids);
    }

    /// The time is `now`.
    pub fn tick(&mut self, now: u64, ids: &mut dyn FnMut() -> u64) {
        self.engine.tick(now);
        self.drive(now);
        self.keep_in_touch(now, ids);
    }

    /// Dials each full member it keeps in touch with and holds no session
    /// with, nor a dial, nor a rest.
    fn keep_in_touch(&mut self, now: u64, ids: &mut dyn FnMut() -> u64) {
        for device in self.chosen() {
            if self.sessions.with(&device).is_some()
                || self
                    .resting
                    .get(&device)
                    .is_some_and(|rest| rest.until.is_some_and(|until| until > now))
            {
                continue;
            }
            let Some(key) = self.transport_key(&device) else { continue };
            if self.sessions.dialling(&key) {
                continue;
            }
            self.sessions.dial(ids(), key);
        }
        // Waits over, of a member called again just now or of one no longer
        // chosen: nothing is woken for them any more. How long the next lasts
        // is kept.
        for rest in self.resting.values_mut() {
            if rest.until.is_some_and(|until| until <= now) {
                rest.until = None;
            }
        }
        self.drive(now);
    }

    /// Whether `peer` is one of the full members it keeps in touch with: its
    /// session is held, never closed to make room for another.
    pub fn keeps(&self, peer: &K::Peer) -> bool {
        self.chosen()
            .iter()
            .filter_map(|device| self.transport_key(device))
            .any(|key| self.sessions.peer_of(&key).as_ref() == Some(peer))
    }

    /// The full members it keeps in touch with, in order: its anchors it
    /// knows, the admin whose root it holds, the full members it keeps.
    fn chosen(&self) -> Vec<DeviceId> {
        let member = self.engine.member();
        let state = member.state();
        let anchors: Vec<DeviceId> =
            crate::seeking::anchors_for(&member.device(), &member.params().anchors)
                .into_iter()
                .filter(|anchor| state.devices.contains_key(anchor))
                .collect();
        let kept = member.known_fulls();
        crate::seeking::first_start_order(&anchors, Some(member.contact()), &kept, &[], &[])
            .into_iter()
            .filter(|device| *device != member.device())
            .take(KEPT)
            .collect()
    }

    /// The Ed25519 transport key of `device`, as its leaf the member holds
    /// names it.
    fn transport_key(&self, device: &DeviceId) -> Option<[u8; 32]> {
        let state = self.engine.member().state();
        let leaf = state.devices.get(device)?;
        leaf.record.keys.iter().find_map(|entry| {
            (entry.purpose == KeyPurpose::Transport && entry.alg == Algorithm::Ed25519)
                .then(|| <[u8; 32]>::try_from(entry.value.as_slice()).ok())
                .flatten()
        })
    }

    /// Carries what the sessions and the engine give each other, until
    /// neither has anything left, and queues what is the host's.
    fn drive(&mut self, now: u64) {
        loop {
            // One root read at a time: a reading ended by a deadline, a peer
            // lost or the engine lets the next one start.
            self.sessions.settle(&mut self.engine, now);
            let mut moved = false;
            while let Some(output) = self.sessions.poll_output() {
                moved = true;
                self.take_from_sessions(output, now);
            }
            while let Some(output) = self.engine.poll_output() {
                moved = true;
                self.take_from_engine(output, now);
            }
            if !moved {
                return;
            }
        }
    }

    fn take_from_sessions(&mut self, output: crate::sessions::Output<K::Peer>, now: u64) {
        use crate::sessions::Output;
        match output {
            Output::Message { to, bytes } => self.out.push_back(Action::Message { to, bytes }),
            Output::Datagram { to, key, bytes } => {
                self.out.push_back(Action::Datagram { to, key, bytes });
            }
            Output::Packet { device, bytes, .. } => {
                // Its source must be the session's, its destination this
                // device: anything else a peer lied about, or misdirected.
                if !self
                    .tunnel
                    .as_ref()
                    .is_some_and(|tunnel| tunnel.inbound(device, &bytes).is_accepted())
                {
                    return;
                }
                // Then the access policy: an opening it refuses is answered on
                // the session it came on, and reaches the stack by no path.
                match self.gate.inbound(device, &bytes, now) {
                    tunnel::gate::Verdict::Pass => self.out.push_back(Action::Packet(bytes)),
                    tunnel::gate::Verdict::Drop => {}
                    tunnel::gate::Verdict::Refuse(answer) => {
                        if let Some(id) = self.sessions.with(&device) {
                            let _sent = self.sessions.send_packet(id, &answer);
                        }
                    }
                }
            }
            Output::Opened { device, .. } => {
                self.resting.remove(&device);
                // What it may open, before any packet of it arrives.
                self.follow_policy_of(device);
                // What was asked of it over an earlier session is asked again
                // over this one, now: a peer opening a new session closes the
                // one before here, and what went over that one is not answered.
                // Left to its deadline, a board just admitted waited five
                // seconds for its proof (testbed, 2026-11-09). An answer to the
                // first asking, if one comes, is taken; the second is dropped.
                self.engine.not_asked(device, now);
                self.engine.session_opened(device, now);
            }
            Output::Closed { device, .. } => {
                if self.sessions.with(&device).is_some() {
                    // Another session with it is still open, as after two
                    // crossing dials: what was asked over the one that closed
                    // will not be answered, and is asked again over the other,
                    // now rather than after the question's five seconds.
                    self.engine.not_asked(device, now);
                    self.engine.session_opened(device, now);
                } else {
                    self.engine.session_closed(&device);
                    self.gate.forget(&device);
                }
            }
            Output::DialFailed { key, failure } => {
                if failure == DialFailure::Refused(Reason::NotAMember) {
                    // Refused as a stranger: its proof may rest on a root they
                    // no longer hold.
                    self.engine.refused_as_a_stranger(now);
                }
                if let Some(device) = self.device_of(&key) {
                    let until = self
                        .resting
                        .entry(device)
                        .or_insert(Rest { until: None, next: FIRST_REST_MS })
                        .failed(now);
                    self.out.push_back(Action::WakeAt(until));
                }
            }
            // A root comes by its name on the lookup channel, and is read in
            // pieces (`light-streaming`): nothing on the roster channel is for
            // a member holding no roster.
            Output::Payload { device, bytes, .. } => match unframe(&bytes) {
                Some((Channel::Lookup, body)) => self.engine.lookup(device, body, now),
                Some((Channel::Roster | Channel::Neighbour, _)) | None => {}
            },
        }
    }

    fn take_from_engine(&mut self, output: engine::Output, now: u64) {
        match output {
            engine::Output::Send { peer, channel, body } => {
                // Asked of a member a session is open with: the one that
                // pushed, or one met. With none, the question fails now and the
                // next member is asked, rather than waited on for nothing.
                if let Some(id) = self.sessions.with(&peer) {
                    let _sent = self.sessions.send_payload(id, &frame(channel, &body));
                } else {
                    self.engine.not_asked(peer, now);
                }
            }
            engine::Output::Keep => self.out.push_back(Action::Keep),
            engine::Output::Renewed => {
                self.sessions.set_evidence(self.engine.member().shown());
                // Its own leaf may hold what it did not before: an IPv4
                // address, given as a board awaiting admission was admitted.
                self.follow_state();
                self.out.push_back(Action::StateChanged);
            }
            engine::Output::Reconsider => {
                for (device, against) in self.sessions.reconsider(&self.engine) {
                    let line = alloc::format!(
                        "session with {}: closed, its proof on {} no longer believed",
                        engine::short(&device),
                        against.map_or_else(|| "nothing".into(), |root| engine::hash_short(&root))
                    );
                    self.engine.hear(line);
                }
            }
            engine::Output::StateChanged => {
                self.follow_state();
                self.out.push_back(Action::StateChanged);
            }
            engine::Output::WakeAt(at) => self.out.push_back(Action::WakeAt(at)),
            // A board asks for no root whole.
            engine::Output::Found { .. } | engine::Output::RootHeld(_) => {}
        }
    }

    /// The device whose leaf the member holds names `key` for the transport.
    fn device_of(&self, key: &[u8; 32]) -> Option<DeviceId> {
        let state = self.engine.member().state();
        state.devices.iter().find_map(|(device, leaf)| {
            leaf.record
                .keys
                .iter()
                .any(|entry| {
                    entry.purpose == KeyPurpose::Transport && entry.value == key.as_slice()
                })
                .then_some(device)
        })
    }
}

/// Each peer's allowance, `compute` called once for each set of groups among
/// them: peers in the same groups are allowed the same.
fn once_per_groups(
    peers: Vec<(DeviceId, Vec<Group>)>,
    mut compute: impl FnMut(&[Group]) -> Allowance,
) -> Vec<(DeviceId, Allowance)> {
    let mut computed: Vec<(Vec<Group>, Allowance)> = Vec::new();
    let mut allowed = Vec::with_capacity(peers.len());
    for (device, groups) in peers {
        let allowance = match computed.iter().find(|(known, _)| *known == groups) {
            Some((_, allowance)) => allowance.clone(),
            None => {
                let allowance = compute(&groups);
                computed.push((groups, allowance.clone()));
                allowance
            }
        };
        allowed.push((device, allowance));
    }
    allowed
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test reports failure by panicking"
)]
mod tests {
    use super::{FIRST_REST_MS, LONGEST_REST_MS, Rest, once_per_groups};
    use roster::id::DeviceId;
    use roster::leaf::Group;
    use roster::policy::Allowance;

    #[test]
    fn an_allowance_is_computed_once_for_each_set_of_groups() {
        let groups = |names: &[&str]| -> alloc::vec::Vec<Group> {
            names.iter().map(|name| Group::new(*name).unwrap()).collect()
        };
        let peers = alloc::vec![
            (DeviceId::from_bytes([1; 32]), groups(&["role:pc", "site:a"])),
            (DeviceId::from_bytes([2; 32]), groups(&["role:phone"])),
            (DeviceId::from_bytes([3; 32]), groups(&["role:pc", "site:a"])),
            (DeviceId::from_bytes([4; 32]), groups(&[])),
            (DeviceId::from_bytes([5; 32]), groups(&["role:pc", "site:a"])),
        ];
        let mut asked = alloc::vec::Vec::new();
        let allowed = once_per_groups(peers.clone(), |set| {
            asked.push(set.to_vec());
            // Each set its own port, to tell which a peer was given.
            let port = 1_000 + u16::try_from(asked.len()).unwrap();
            Allowance { all: false, any: true, tcp: alloc::vec![(port, port)], udp: alloc::vec![] }
        });
        assert_eq!(asked, alloc::vec![peers[0].1.clone(), peers[1].1.clone(), peers[3].1.clone()]);
        let ports: alloc::vec::Vec<(DeviceId, u16)> =
            allowed.iter().map(|(device, allowance)| (*device, allowance.tcp[0].0)).collect();
        let expected: alloc::vec::Vec<(DeviceId, u16)> = peers
            .iter()
            .map(|(device, _)| *device)
            .zip([1_001, 1_002, 1_001, 1_003, 1_001])
            .collect();
        assert_eq!(ports, expected);
    }

    #[test]
    fn a_member_not_reached_is_called_again_within_a_minute_however_long_it_was_away() {
        let mut rest = Rest { until: None, next: FIRST_REST_MS };
        let mut now = 0_u64;
        let mut waits = alloc::vec::Vec::new();
        for _ in 0..1_000 {
            let until = rest.failed(now);
            waits.push(until.saturating_sub(now));
            now = until;
        }
        assert_eq!(waits.get(..5), Some(&[10_000, 20_000, 40_000, 60_000, 60_000][..]));
        assert!(waits.iter().all(|wait| *wait <= LONGEST_REST_MS), "never longer than a minute");
    }
}
