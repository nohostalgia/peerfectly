//! A light member's upkeep and judging, as a machine with no input or output.
//!
//! What it does is what the daemon's light member did, written as the waits it
//! made:
//! - a root pushed is offered; one it cannot place has the chain asked of the
//!   peer that pushed it; one adopted is kept, and what the member stands on
//!   under it (its footing) asked of that peer;
//! - a footing that came back is taken where it holds; one that did not is
//!   asked of the next member a session opens with;
//! - the policy leaves governing the member, where its store does not hold
//!   them for its parameters, are asked of the member whose footing it took,
//!   piece by piece, verified as they come and kept in the store once every
//!   one proves (`access-control` D16);
//! - a proof that has aged is renewed, from the member's contact first, then
//!   from each member it holds a session with;
//! - a peer's evidence is judged against the roots the member remembers, and a
//!   root it does not know caught up to as the session opens.
//!
//! Never on a clock: a quiet network costs nothing. The only times are the
//! deadlines of questions asked, which the host is told of ([`Output::WakeAt`])
//! and reports back ([`Engine::tick`]).
//!
//! The host does the rest, in the order the outputs come: sends, keeps the
//! member ([`Output::Keep`]) before acting on what follows, judges its sessions
//! again, follows the state. One upkeep at a time, as the daemon's single
//! upkeep task did: a chain owed first, then a footing, then a renewal.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use roster::id::DeviceId;
use roster::leaf::Group;
use roster::member::LightMember;
use roster::membership::{Evidence, Shown};
use roster::merkle::Hash;
use roster::policy::{Allowance, COMPUTER_ROOM, MemoryStore, Piece, PolicyStore, Taken, Taking};

use crate::channel::Channel;
use crate::lookup::{self, Footing, Message, PolicyAnswer, Query};

/// How long an answer is waited for, in milliseconds, before the question is
/// taken as unanswered.
pub const LOOKUP_PATIENCE_MS: u64 = 5_000;

/// How long after a renewal nobody answered it is asked again, in
/// milliseconds, doubled each time up to [`RENEWAL_AGAIN_LONGEST_MS`].
///
/// Until it is renewed a member may hold no address but the one its key
/// derives: a board just admitted has no IPv4 address until its proof names
/// one. Asked once, a renewal that came too soon (the root admitting it not yet
/// published, the session it was asked over just closed) was given up, and the
/// board stayed without its IPv4 address for a minute or two, until something
/// else asked again (testbed, 2026-11-09).
pub const RENEWAL_AGAIN_MS: u64 = 2_000;

/// The longest wait between two renewals nobody answered, in milliseconds.
pub const RENEWAL_AGAIN_LONGEST_MS: u64 = 10_000;

/// What the host is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Send `body` to `peer` on `channel`.
    Send {
        /// To whom.
        peer: DeviceId,
        /// On which channel.
        channel: Channel,
        /// The payload, unframed.
        body: Vec<u8>,
    },
    /// What the member keeps changed: keep [`Engine::member`] before acting on
    /// what follows.
    Keep,
    /// The member's proof was renewed: show [`LightMember::shown`] from now on.
    /// Its leaf may now say it is full.
    Renewed,
    /// Judge every open session again, under the roots now held.
    Reconsider,
    /// The state the member knows changed: routes and names follow it.
    StateChanged,
    /// Call [`Engine::tick`] at this time, or after.
    WakeAt(u64),
    /// What [`Engine::find`] asked for: the member learned, or `None` where
    /// nobody asked knew.
    Found {
        /// The question.
        query: Query,
        /// Who it names.
        device: Option<DeviceId>,
    },
}

/// What a question asked is for.
#[derive(Debug, Clone)]
enum Asking {
    /// The roots after the current one, then `root`, which could not be placed,
    /// where one was pushed. `retry` where asked because a footing stood on
    /// another root: the footing asked after it is the last try of that member.
    Chain { root: Option<Vec<u8>>, retry: bool },
    /// What the member stands on. `adopted` where asked after a root adopted,
    /// so an answer missing is asked again of the next member met; `retry`
    /// where asked again after catching up with the roots (`access-control`
    /// D17).
    Footing { adopted: bool, retry: bool },
    /// The member's own evidence, by its address; `rest` asked next.
    Renewal { query: Query, rest: Vec<DeviceId> },
    /// A member, by `query`; `rest` asked next.
    Find { query: Query, rest: Vec<DeviceId> },
    /// A piece of a policy leaf, for the fetch numbered `fetch`.
    Policy { fetch: u32 },
}

/// The policy leaves being fetched, piece by piece (`access-control` D16).
#[derive(Debug)]
struct Fetch {
    /// Its number: an answer to an earlier fetch is not taken into it.
    id: u32,
    /// Who is asked.
    peer: DeviceId,
    /// What came of it so far.
    taking: Taking,
}

/// Why a fetch stopped before its end.
enum Stop {
    /// What became of the leaves.
    Failed(Taken),
    /// The member asked stands on another policy root.
    OtherRoot,
    /// Nothing came back in time.
    Unanswered,
}

impl Asking {
    /// Whether it is the upkeep's, of which one runs at a time.
    const fn is_upkeep(&self) -> bool {
        !matches!(self, Self::Find { .. })
    }
}

/// A question waiting for its answer.
#[derive(Debug, Clone)]
struct Pending {
    /// Who was asked.
    peer: DeviceId,
    /// When it is taken as unanswered.
    deadline: u64,
    /// What for.
    asking: Asking,
}

/// A light member, and what its upkeep owes.
#[derive(Debug)]
pub struct Engine {
    member: LightMember,
    /// The members it holds a session with.
    sessions: BTreeSet<DeviceId>,
    /// A root it could not place, and the peer that pushed it.
    chain_owed: Option<(DeviceId, Vec<u8>)>,
    /// The peer it last adopted a root from, whose footing is to be asked.
    adopted_from: Option<DeviceId>,
    /// Whether its proof is to be renewed.
    renewal_owed: bool,
    /// When a renewal nobody answered is asked again, and how long the wait
    /// after that one is.
    renewal_again: Option<u64>,
    renewal_wait: u64,
    /// Whether the next member met is to be asked for the footing.
    footing_due: bool,
    /// The digest of the footing it last took. In memory only: after a start
    /// the footing is taken whole once.
    footing_held: Option<[u8; 32]>,
    /// Questions asked, by id.
    pending: BTreeMap<u32, Pending>,
    /// The next question's id: how many were ever asked.
    next_id: u32,
    /// Where the member keeps its policy leaves.
    store: Box<dyn PolicyStore + Send>,
    /// The leaves being fetched.
    fetch: Option<Fetch>,
    /// How many fetches were ever started.
    fetches: u32,
    /// What became of the last root pushed, for a board to say on its cable.
    heard: Option<alloc::string::String>,
    out: VecDeque<Output>,
}

impl Engine {
    /// An engine over `member`, which owes the footing of the first member a
    /// session opens with, keeping its policy leaves in memory: a computer's
    /// room ([`COMPUTER_ROOM`]).
    #[must_use]
    pub fn new(member: LightMember) -> Self {
        Self::with_store(member, Box::new(MemoryStore::new(COMPUTER_ROOM)))
    }

    /// An engine over `member`, keeping its policy leaves in `store`: what it
    /// holds there for the member's parameters is used from the start.
    #[must_use]
    pub fn with_store(member: LightMember, store: Box<dyn PolicyStore + Send>) -> Self {
        let mut engine = Self {
            member,
            sessions: BTreeSet::new(),
            chain_owed: None,
            adopted_from: None,
            renewal_owed: false,
            renewal_again: None,
            renewal_wait: RENEWAL_AGAIN_MS,
            footing_due: true,
            footing_held: None,
            pending: BTreeMap::new(),
            next_id: 0,
            store,
            fetch: None,
            fetches: 0,
            heard: None,
            out: VecDeque::new(),
        };
        let taken = match engine.member.policy_key() {
            None => Taken::NoPolicy,
            Some(key) if engine.store.held() == Some(key) => {
                Taken::Held { size: engine.store.len(), room: engine.store.room() }
            }
            Some(_) => Taken::Fetching,
        };
        engine.member.set_policy_taken(taken);
        engine
    }

    /// What a peer carrying `opener` may open towards this member, from the
    /// leaves its store holds.
    pub fn allowance_for(&mut self, opener: &[Group]) -> Allowance {
        self.member.allowance_for(&mut *self.store, opener)
    }

    /// What became of the last root pushed, once: a board says it on its
    /// cable, so that one that stops following its network says why.
    pub fn take_heard(&mut self) -> Option<alloc::string::String> {
        self.heard.take()
    }

    /// The store the member keeps its policy leaves in.
    #[must_use]
    pub fn store(&self) -> &(dyn PolicyStore + Send) {
        &*self.store
    }

    /// The member.
    #[must_use]
    pub const fn member(&self) -> &LightMember {
        &self.member
    }

    /// The member, to change from outside: the host keeps it afterwards.
    pub const fn member_mut(&mut self) -> &mut LightMember {
        &mut self.member
    }

    /// The member, the engine done with.
    #[must_use]
    pub fn into_member(self) -> LightMember {
        self.member
    }

    /// How many questions it ever asked.
    #[must_use]
    pub const fn asked(&self) -> u32 {
        self.next_id
    }

    /// The members it holds a session with.
    #[must_use]
    pub const fn sessions(&self) -> &BTreeSet<DeviceId> {
        &self.sessions
    }

    /// The earliest deadline of a question waiting, if any.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.pending.values().map(|pending| pending.deadline).chain(self.renewal_again).min()
    }

    /// Whether the upkeep owes or waits for anything.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.chain_owed.is_some()
            || self.adopted_from.is_some()
            || self.renewal_owed
            || self.pending.values().any(|pending| pending.asking.is_upkeep())
    }

    /// The next thing for the host to do, in order.
    pub fn poll_output(&mut self) -> Option<Output> {
        self.out.pop_front()
    }

    /// A start: the proof may have aged while the device was off.
    pub fn start(&mut self, now: u64) {
        if self.member.needs_renewal() {
            self.renewal_owed = true;
        }
        self.work(now);
    }

    /// A session opened with `peer`, its evidence believed.
    pub fn session_opened(&mut self, peer: DeviceId, now: u64) {
        self.sessions.insert(peer);
        // A proof aged, or never given (a board awaiting admission): asked of
        // the members met.
        if self.member.needs_renewal() {
            self.renewal_owed = true;
        }
        if core::mem::take(&mut self.footing_due) {
            // A root adopted from someone already names whom to ask.
            self.adopted_from.get_or_insert(peer);
        }
        self.work(now);
    }

    /// The session with `peer` closed. What was asked of it waits out its
    /// deadline, as an answer may still be on its way.
    pub fn session_closed(&mut self, peer: &DeviceId) {
        self.sessions.remove(peer);
    }

    /// A dial was refused as by a member that does not know this one: its
    /// proof may rest on a root they no longer hold.
    pub fn refused_as_a_stranger(&mut self, now: u64) {
        self.renewal_owed = true;
        self.work(now);
    }

    /// A root `peer` pushed, as the bytes of a signed snapshot.
    ///
    /// Adopted, it is kept, every session judged again under it, and what the
    /// member stands on asked of `peer`: asked by the upkeep rather than here,
    /// so the answer does not wait behind this very message on the session.
    pub fn root_pushed(&mut self, peer: DeviceId, root: &[u8], now: u64) {
        let offered = self.member.offer_root(root);
        let from = peer.to_hex();
        let from = from.get(..8).unwrap_or(&from);
        self.heard = Some(match &offered {
            Ok(outcome) => alloc::format!("a root from {from}: {outcome:?}"),
            Err(cause) => alloc::format!("a root from {from} that does not read: {cause}"),
        });
        let Ok(outcome) = offered else { return };
        match outcome {
            roster::light::RootOutcome::NeedsChain => {
                // Roots were missed: the one who sent this has the chain.
                self.chain_owed = Some((peer, root.to_vec()));
            }
            roster::light::RootOutcome::Adopted
            | roster::light::RootOutcome::Switched
            | roster::light::RootOutcome::KeptAside => {
                self.out.push_back(Output::Keep);
                self.adopted_from = Some(peer);
                if self.member.needs_renewal() {
                    self.renewal_owed = true;
                }
                self.out.push_back(Output::Reconsider);
                self.out.push_back(Output::StateChanged);
            }
            _ => return,
        }
        self.work(now);
    }

    /// Lookup traffic from `peer`: a question, which a light member answers
    /// with nothing, holding no roster; or an answer it waits for.
    pub fn lookup(&mut self, peer: DeviceId, body: &[u8], now: u64) {
        match Message::decode(body) {
            Some(Message::Request { id, .. }) => {
                let answer = Message::Answer { id, evidence: Vec::new() };
                self.out.push_back(Output::Send {
                    peer,
                    channel: Channel::Lookup,
                    body: answer.encode(),
                });
            }
            Some(Message::Answer { id, evidence }) => {
                // An answer is taken from whoever was asked, and nobody else.
                if self.pending.get(&id).is_some_and(|pending| pending.peer == peer)
                    && let Some(pending) = self.pending.remove(&id)
                {
                    self.answered(pending, Some(&evidence), now);
                    self.work(now);
                }
            }
            None => {}
        }
    }

    /// The time is `now`: questions past their deadline are unanswered.
    pub fn tick(&mut self, now: u64) {
        let late: Vec<u32> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            if let Some(pending) = self.pending.remove(&id) {
                self.answered(pending, None, now);
            }
        }
        if self.renewal_again.is_some_and(|at| at <= now) {
            self.renewal_again = None;
            if self.member.needs_renewal() {
                self.renewal_owed = true;
            }
        }
        self.work(now);
    }

    /// The host could not ask `peer`: it holds no session with it. What was
    /// asked of it is taken as unanswered now, rather than waited for.
    pub fn not_asked(&mut self, peer: DeviceId, now: u64) {
        let unasked: Vec<u32> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.peer == peer)
            .map(|(id, _)| *id)
            .collect();
        for id in unasked {
            if let Some(pending) = self.pending.remove(&id) {
                self.answered(pending, None, now);
            }
        }
        self.work(now);
    }

    /// Whether the compact evidence a peer shows as a session opens holds,
    /// against a root this member remembers.
    #[must_use]
    pub fn judge(&self, shown: &Shown) -> bool {
        self.member.believes_shown(shown)
    }

    /// The root this member holds, where a peer's evidence rests on one it
    /// does not know: what it asks the roots after, as the session opens.
    #[must_use]
    pub fn behind(&self, shown: &[u8]) -> Option<Hash> {
        let shown = Shown::from_bytes(shown).ok()?;
        self.member.behind(&shown.against)
    }

    /// Takes the roots a peer showing `shown` answered as a session opened.
    /// Whether they were taken; if so, the member is kept and what it stands
    /// on asked of that peer by the upkeep.
    pub fn take_roots(&mut self, shown: &[u8], roots: &[u8], now: u64) -> bool {
        let Some(chain) = lookup::decode_roots(roots) else { return false };
        if !self.member.take_chain(&chain) {
            return false;
        }
        if let Ok(shown) = Shown::from_bytes(shown) {
            self.adopted_from = Some(shown.leaf.record.id);
        }
        self.work(now);
        true
    }

    /// Finds the member `query` names by asking: the members it holds a
    /// session with, then its anchors among them, in the order `seeking`
    /// gives. Answered by [`Output::Found`].
    pub fn find(&mut self, query: Query, now: u64) {
        let anchors =
            crate::seeking::anchors_for(&self.member.device(), &self.member.params().anchors);
        let in_session: Vec<DeviceId> = self.sessions.iter().copied().collect();
        let reachable: Vec<DeviceId> =
            anchors.iter().filter(|anchor| self.sessions.contains(anchor)).copied().collect();
        let asked: Vec<DeviceId> = crate::seeking::lookup_order(&[], &in_session, &reachable)
            .into_iter()
            .filter_map(|source| match source {
                crate::seeking::Source::Cache => None,
                crate::seeking::Source::Lan(peer)
                | crate::seeking::Source::Session(peer)
                | crate::seeking::Source::Anchor(peer) => Some(peer),
            })
            .collect();
        self.ask_in_turn(Asking::Find { query, rest: asked }, now);
    }

    /// Starts what the upkeep owes, where it waits for nothing: a chain first,
    /// then a footing, then a renewal.
    fn work(&mut self, now: u64) {
        if self.pending.values().any(|pending| pending.asking.is_upkeep()) {
            return;
        }
        // Taken either way: with no current root there is nothing to ask after.
        if let Some((peer, root)) = self.chain_owed.take()
            && let Some(current) = self.member.current()
        {
            self.ask(
                peer,
                Query::RootsAfter(current),
                Asking::Chain { root: Some(root), retry: false },
                now,
            );
            return;
        }
        if let Some(peer) = self.adopted_from.take() {
            self.out.push_back(Output::Keep);
            self.ask_footing(peer, true, false, now);
            return;
        }
        if core::mem::take(&mut self.renewal_owed) {
            let Ok(prefix) = tunnel::Prefix::from_parameter(&self.member.params().ula) else {
                return;
            };
            let query = Query::Ipv6(tunnel::address_of(&self.member.device(), &prefix));
            let contact = self.member.contact();
            let mut asked = Vec::from([contact]);
            asked.extend(self.sessions.iter().copied().filter(|peer| *peer != contact));
            self.ask_in_turn(Asking::Renewal { query, rest: asked }, now);
        }
    }

    /// Asks the footing of `peer`.
    fn ask_footing(&mut self, peer: DeviceId, adopted: bool, retry: bool, now: u64) {
        let query = Query::Footing(self.member.device(), self.footing_held);
        self.ask(peer, query, Asking::Footing { adopted, retry }, now);
    }

    /// Asks the first of the peers `asking` holds, the rest kept for after.
    fn ask_in_turn(&mut self, asking: Asking, now: u64) {
        match asking {
            Asking::Renewal { query, mut rest } => {
                if rest.is_empty() {
                    // Nobody answered: asked again shortly, while it is owed.
                    if self.member.needs_renewal() {
                        let at = now.saturating_add(self.renewal_wait);
                        self.renewal_again = Some(at);
                        self.renewal_wait =
                            self.renewal_wait.saturating_mul(2).min(RENEWAL_AGAIN_LONGEST_MS);
                        self.out.push_back(Output::WakeAt(at));
                    }
                    return;
                }
                let peer = rest.remove(0);
                self.ask(peer, query.clone(), Asking::Renewal { query, rest }, now);
            }
            Asking::Find { query, mut rest } => {
                if rest.is_empty() {
                    self.out.push_back(Output::Found { query, device: None });
                    return;
                }
                let peer = rest.remove(0);
                self.ask(peer, query.clone(), Asking::Find { query, rest }, now);
            }
            Asking::Chain { .. } | Asking::Footing { .. } | Asking::Policy { .. } => {}
        }
    }

    /// Sends a question to `peer` and waits for it.
    fn ask(&mut self, peer: DeviceId, query: Query, asking: Asking, now: u64) {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let deadline = now.saturating_add(LOOKUP_PATIENCE_MS);
        self.pending.insert(id, Pending { peer, deadline, asking });
        let request = Message::Request { id, query };
        self.out.push_back(Output::Send { peer, channel: Channel::Lookup, body: request.encode() });
        self.out.push_back(Output::WakeAt(deadline));
    }

    /// What came back for a question, or `None` where nothing did in time. The
    /// caller then starts what the upkeep owes next.
    fn answered(&mut self, pending: Pending, answer: Option<&[u8]>, now: u64) {
        let peer = pending.peer;
        match pending.asking {
            Asking::Chain { root, retry } => {
                let Some(chain) = answer.and_then(lookup::decode_roots) else { return };
                for missed in chain.iter().chain(root.iter()).map(Vec::as_slice) {
                    let _ = self.member.offer_root(missed);
                }
                self.out.push_back(Output::Keep);
                self.out.push_back(Output::Reconsider);
                self.out.push_back(Output::StateChanged);
                if self.member.needs_renewal() {
                    self.renewal_owed = true;
                }
                self.ask_footing(peer, false, retry, now);
            }
            Asking::Footing { adopted, retry } => {
                let footed = answer.map_or(Footed::Nothing, |answer| self.take_footing(answer));
                match (footed, self.member.current()) {
                    (Footed::Taken, _) => self.fetch_policy(peer, now),
                    // A root this member missed, while it restarted: the one
                    // that answered has the roots after its own, then the
                    // footing again. Once: a member behind this one has none.
                    (Footed::OtherRoot, Some(current)) if !retry => {
                        let asking = Asking::Chain { root: None, retry: true };
                        self.ask(peer, Query::RootsAfter(current), asking, now);
                    }
                    // Another member met may stand on the root this one holds.
                    (Footed::OtherRoot, _) => self.footing_due = true,
                    // Nothing came back: a light peer, or no answer in time.
                    (Footed::Nothing, _) => self.footing_due |= adopted,
                }
                self.out.push_back(Output::StateChanged);
            }
            Asking::Renewal { query, rest } => {
                let renewed = answer
                    .and_then(|evidence| Evidence::from_bytes(evidence).ok())
                    .is_some_and(|shown| self.member.renew(shown).is_ok());
                if renewed {
                    self.renewal_again = None;
                    self.renewal_wait = RENEWAL_AGAIN_MS;
                    self.out.push_back(Output::Keep);
                    self.out.push_back(Output::Renewed);
                    // Its groups may have changed with its leaf.
                    self.fetch_policy(peer, now);
                } else {
                    self.ask_in_turn(Asking::Renewal { query, rest }, now);
                }
            }
            Asking::Find { query, rest } => {
                let found = answer.and_then(|evidence| {
                    lookup::take_answer(&mut self.member, &query, evidence).ok()
                });
                match found {
                    Some(device) => {
                        self.out.push_back(Output::Keep);
                        self.out.push_back(Output::StateChanged);
                        self.out.push_back(Output::Found { query, device: Some(device) });
                    }
                    None => self.ask_in_turn(Asking::Find { query, rest }, now),
                }
            }
            Asking::Policy { fetch } => {
                if self.fetch.as_ref().is_none_or(|current| current.id != fetch) {
                    return;
                }
                let answer = answer.and_then(PolicyAnswer::decode);
                match self.take_piece(answer) {
                    Ok(()) => self.ask_piece(now),
                    Err(stop) => {
                        self.fetch = None;
                        match stop {
                            Stop::Failed(taken) => self.set_taken(taken),
                            // Its root moved on: what it stands on, again.
                            Stop::OtherRoot => self.ask_footing(peer, false, false, now),
                            // Asked again of the next member met.
                            Stop::Unanswered => self.footing_due = true,
                        }
                    }
                }
            }
        }
    }

    /// Records what became of the policy leaves; the state changed where it
    /// did.
    fn set_taken(&mut self, taken: Taken) {
        if self.member.policy_taken() != Some(taken) {
            self.member.set_policy_taken(taken);
            self.out.push_back(Output::StateChanged);
        }
    }

    /// Starts fetching the policy leaves of `peer`, where the store does not
    /// hold those of the member's parameters and no fetch for them runs.
    fn fetch_policy(&mut self, peer: DeviceId, now: u64) {
        let Some(key) = self.member.policy_key() else {
            self.fetch = None;
            self.set_taken(Taken::NoPolicy);
            return;
        };
        if self.store.held() == Some(key) {
            self.fetch = None;
            let held = Taken::Held { size: self.store.len(), room: self.store.room() };
            self.set_taken(held);
            return;
        }
        if self.fetch.as_ref().is_some_and(|fetch| fetch.taking.key() == key) {
            return;
        }
        let destinations = self.member.destinations();
        match Taking::new(&mut *self.store, key, destinations) {
            Ok(taking) => {
                self.fetches = self.fetches.wrapping_add(1);
                self.fetch = Some(Fetch { id: self.fetches, peer, taking });
                self.set_taken(Taken::Fetching);
                self.ask_piece(now);
            }
            Err(taken) => {
                self.fetch = None;
                self.set_taken(taken);
            }
        }
    }

    /// Asks the next piece of the fetch, or ends it where none is left.
    fn ask_piece(&mut self, now: u64) {
        let Some(fetch) = &self.fetch else { return };
        let Some((group, from)) = fetch.taking.next_ask() else {
            if let Some(fetch) = self.fetch.take() {
                let taken = fetch.taking.finish(&mut *self.store);
                self.set_taken(taken);
                // What peers may open follows the leaves now held.
                self.out.push_back(Output::StateChanged);
            }
            return;
        };
        let root = fetch.taking.key().root;
        let query = Query::Policy { root, group: group.as_str().to_owned(), from };
        let (peer, id) = (fetch.peer, fetch.id);
        self.ask(peer, query, Asking::Policy { fetch: id }, now);
    }

    /// Takes one answer into the fetch: a head, entries, or no leaf.
    fn take_piece(&mut self, answer: Option<PolicyAnswer>) -> Result<(), Stop> {
        let Some(fetch) = &mut self.fetch else { return Err(Stop::Unanswered) };
        let asked = fetch.taking.next_ask().map(|(group, _)| group);
        let piece = match (&answer, &asked) {
            (None, _) => return Err(Stop::Unanswered),
            (Some(PolicyAnswer::OtherRoot), _) => return Err(Stop::OtherRoot),
            (Some(PolicyAnswer::NoLeaf), Some(group)) => Piece::NoLeaf(group),
            (Some(PolicyAnswer::Head(head)), Some(group)) => Piece::Head(group, head),
            (Some(PolicyAnswer::Entries(bytes)), _) => Piece::Entries(bytes),
            (Some(_), None) => return Err(Stop::Failed(Taken::Unproved)),
        };
        fetch.taking.take(&mut *self.store, piece).map_err(Stop::Failed)
    }

    /// Takes a footing answer: its own digest back, nothing changed; else the
    /// footing, where it stands on the root this member holds. Only a footing
    /// taken is held, so one on another root is answered whole next time.
    fn take_footing(&mut self, answer: &[u8]) -> Footed {
        if self.footing_held.is_some_and(|held| answer == held.as_slice()) {
            return Footed::Taken;
        }
        let Some(footing) = Footing::decode(answer) else { return Footed::Nothing };
        match lookup::take_footing(&mut self.member, &footing) {
            Ok(changed) => {
                if changed {
                    self.out.push_back(Output::Keep);
                }
                self.footing_held = Some(footing.digest());
                Footed::Taken
            }
            Err(lookup::OtherRoot) => Footed::OtherRoot,
        }
    }
}

/// What became of a footing answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Footed {
    /// Taken, or its digest back: nothing changed.
    Taken,
    /// It stands on another root than the one this member holds.
    OtherRoot,
    /// No answer, or not a footing.
    Nothing,
}
