//! A light member's upkeep and judging, as a machine with no input or output.
//!
//! What it does is what the daemon's light member did, written as the waits it
//! made:
//! - a root pushed is named, not carried: one it does not hold is read in
//!   pieces from the peer that pushed it ([`crate::catching`]); one it cannot
//!   place has the chain asked of that peer, by name, and each root of it read
//!   so in turn; one taken is kept, and what the member stands on under it (its
//!   footing) asked of that peer (`light-streaming`);
//! - a footing that came back is taken where it holds; one that did not is
//!   asked of the next member a session opens with;
//! - the policy leaves governing the member, where its store does not hold
//!   them for its parameters, are asked of the member whose footing it took,
//!   piece by piece, verified as they come and kept in the store once every
//!   one proves (`access-control` D16);
//! - a proof that has aged is renewed, from the member's contact first, then
//!   from each member it holds a session with;
//! - a peer's evidence is judged against the roots the member remembers, and a
//!   root it does not know caught up to as the session opens; an answer resting
//!   on a root it does not hold has that root caught up to first, then asked
//!   again.
//!
//! Never on a clock: a quiet network costs nothing. The only times are the
//! deadlines of questions asked, which the host is told of ([`Output::WakeAt`])
//! and reports back ([`Engine::tick`]).
//!
//! The host does the rest, in the order the outputs come: sends, keeps the
//! member ([`Output::Keep`]) before acting on what follows, judges its sessions
//! again, follows the state. One upkeep at a time, as the daemon's single
//! upkeep task did: roots being read first, then a chain owed, then a footing,
//! then a renewal.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use roster::id::DeviceId;
use roster::leaf::Group;
use roster::member::LightMember;
use roster::membership::Shown;
use roster::merkle::Hash;
use roster::policy::{Allowance, COMPUTER_ROOM, MemoryStore, Piece, PolicyStore, Taken, Taking};

use crate::catching::{Catching, Next};
use crate::channel::Channel;
use crate::lookup::{self, Footing, Message, Named, PolicyAnswer, Query};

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

/// The most lines a board has to say and has not said yet: the oldest let go.
const MAX_HEARD: usize = 8;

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
    /// What [`Engine::fetch_root_held`] asked for: the root the member holds,
    /// signed, its stream read whole from the contact and its state root the
    /// member's current one; `None` where it could not be had. Its signature is
    /// for whoever takes it to check, as any root's.
    RootHeld(Option<Vec<u8>>),
}

/// What a question asked is for.
#[derive(Debug, Clone)]
enum Asking {
    /// The roots after the current one, by name; then `root`, pushed and not
    /// placed. `retry` where asked because a footing stood on another root:
    /// the footing asked after it is the last try of that member.
    Chain { root: Option<Named>, retry: bool },
    /// A piece of the root being read.
    Piece,
    /// What the member stands on. `adopted` where asked after a root adopted,
    /// so an answer missing is asked again of the next member met; `retry`
    /// where asked again after catching up with the roots (`access-control`
    /// D17).
    Footing { adopted: bool, retry: bool },
    /// The member's own leaf and proof, by its address; `rest` asked next.
    Renewal { query: Query, rest: Vec<DeviceId> },
    /// A member, by `query`; `rest` asked next.
    Find { query: Query, rest: Vec<DeviceId> },
    /// A piece of a policy leaf, for the fetch numbered `fetch`.
    Policy { fetch: u32 },
    /// The root the member holds, whole, for the host: its name among those
    /// the contact holds, then its stream piece by piece into `bytes`.
    Held { stream: Option<[u8; 32]>, bytes: Vec<u8> },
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
        !matches!(self, Self::Find { .. } | Self::Held { .. })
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

/// Why roots are being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A root pushed: its chain is asked where it cannot be placed.
    Pushed,
    /// The chain after the current root. `retry` as [`Asking::Chain`]'s.
    Chain { retry: bool },
}

/// Roots being read from a peer, one at a time.
#[derive(Debug)]
struct Reading {
    /// Of whom.
    peer: DeviceId,
    /// What for.
    purpose: Purpose,
    /// Where it stands.
    catching: Catching,
}

/// A light member, and what its upkeep owes.
#[derive(Debug)]
pub struct Engine {
    member: LightMember,
    /// The members it holds a session with.
    sessions: BTreeSet<DeviceId>,
    /// A root pushed and not held, and the peer that pushed it: read when the
    /// upkeep is free. The last pushed is the one read.
    pushed: Option<(DeviceId, Named)>,
    /// The member's own leaf and proof pushed with the last root, against
    /// it: taken as a renewal once that root is the current one
    /// (`light-streaming` D8).
    pushed_shown: Option<Shown>,
    /// Roots being read.
    reading: Option<Reading>,
    /// A chain owed: of whom, and the root pushed that needs it, if any.
    chain_owed: Option<(DeviceId, Option<Named>)>,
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
    /// Finds answered against a root not held, asked again once it is caught
    /// up to.
    finds_after: Vec<(Query, Vec<DeviceId>)>,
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
    /// The most bytes a root's head may take as it is read.
    head_room: usize,
    /// Whether a session is reading roots as it opens: this node reads one
    /// root at a time, so the engine's own reading waits for it.
    sessions_reading: bool,
    /// Roots the engine was to read while a session read: read once it is
    /// through.
    deferred: Option<(DeviceId, Purpose, Vec<Named>)>,
    /// What a board says on its cable and has not said yet, oldest first:
    /// each root it took or did not, by whatever path, and each session it
    /// closed for a proof it no longer believes.
    heard: VecDeque<alloc::string::String>,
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
            pushed: None,
            pushed_shown: None,
            reading: None,
            chain_owed: None,
            adopted_from: None,
            renewal_owed: false,
            renewal_again: None,
            renewal_wait: RENEWAL_AGAIN_MS,
            footing_due: true,
            footing_held: None,
            finds_after: Vec::new(),
            pending: BTreeMap::new(),
            next_id: 0,
            store,
            fetch: None,
            fetches: 0,
            head_room: roster::limits::MAX_ROOT_HEAD,
            sessions_reading: false,
            deferred: None,
            heard: VecDeque::new(),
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

    /// The same engine, giving a root's head at most `room` bytes as it reads
    /// one: what a board holds of a head. A head larger is refused, and the
    /// board stays on the root it has.
    #[must_use]
    pub const fn with_head_room(mut self, room: usize) -> Self {
        self.head_room = room;
        self
    }

    /// The most bytes a root's head may take as this engine reads one.
    #[must_use]
    pub const fn head_room(&self) -> usize {
        self.head_room
    }

    /// What a peer carrying `opener` may open towards this member, from the
    /// leaves its store holds.
    pub fn allowance_for(&mut self, opener: &[Group]) -> Allowance {
        self.member.allowance_for(&mut *self.store, opener)
    }

    /// The next line a board has to say, once, oldest first: what became of
    /// the roots it was given and the sessions it closed, said on its cable so
    /// that one that stops following its network says why.
    pub fn take_heard(&mut self) -> Option<alloc::string::String> {
        self.heard.pop_front()
    }

    /// Keeps a line for the board to say, within [`MAX_HEARD`].
    pub(crate) fn hear(&mut self, line: alloc::string::String) {
        if self.heard.len() >= MAX_HEARD {
            self.heard.pop_front();
        }
        self.heard.push_back(line);
    }

    /// The root this member holds, as a board says it: its first eight hex
    /// digits.
    fn current_short(&self) -> alloc::string::String {
        self.member.current().map_or_else(|| "none".to_owned(), |root| hash_short(&root))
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
        self.pushed.is_some()
            || self.reading.is_some()
            || self.deferred.is_some()
            || self.chain_owed.is_some()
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

    /// A root `peer` pushed, by its name. One the member holds is done with;
    /// another is read in pieces from `peer` when the upkeep is free, kept
    /// once taken, every session judged again under it, and what the member
    /// stands on asked of `peer`.
    pub fn root_pushed(&mut self, peer: DeviceId, named: Named, now: u64) {
        self.root_pushed_with(peer, named, &[], now);
    }

    /// [`Self::root_pushed`], with the member's own leaf and proof against
    /// that root as `shown` bytes, empty for none (`light-streaming` D8): taken
    /// as a renewal once the root is the member's current one, so that its
    /// proof follows the latest root and a peer that did not know it, holding
    /// that root, believes it without asking it to renew. Another device's,
    /// or one against another root, is ignored.
    pub fn root_pushed_with(&mut self, peer: DeviceId, named: Named, shown: &[u8], now: u64) {
        let shown = Shown::from_bytes(shown).ok().filter(|shown| {
            shown.against == named.root && shown.leaf.record.id == self.member.device()
        });
        if self.member.holds(&named.root) {
            self.hear(alloc::format!("a root from {}: held already", short(&peer)));
            if shown.is_some() {
                self.pushed_shown = shown;
                self.take_pushed_shown(peer, now);
            }
            return;
        }
        self.pushed = Some((peer, named));
        self.pushed_shown = shown;
        self.work(now);
    }

    /// Takes the leaf and proof pushed with a root, where that root is now the
    /// current one and they are not already what the member shows: checked
    /// and kept as a renewal's are. Left where the root is not current yet.
    fn take_pushed_shown(&mut self, peer: DeviceId, now: u64) {
        let Some(current) = self.member.current() else { return };
        if self.pushed_shown.as_ref().is_none_or(|shown| shown.against != current) {
            return;
        }
        let Some(shown) = self.pushed_shown.take() else { return };
        if shown.to_bytes() == self.member.shown() {
            return;
        }
        if self.member.renew_shown(shown).is_ok() {
            self.renewal_owed = false;
            self.renewal_again = None;
            self.renewal_wait = RENEWAL_AGAIN_MS;
            self.out.push_back(Output::Keep);
            self.out.push_back(Output::Renewed);
            // Its groups may have changed with its leaf.
            self.fetch_policy(peer, now);
        }
    }

    /// Lookup traffic from `peer`: a question, which a light member answers
    /// with nothing, holding no roster; a root pushed; or an answer it waits
    /// for.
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
            Some(Message::Root { named, shown }) => {
                self.root_pushed_with(peer, named, &shown, now);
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

    /// Roots were caught up with as a session opened with `peer`, by the
    /// session's own asking (`BEHIND`, `ROOTS`, `ASK`, `PIECE`): where any was
    /// taken, the member is kept, every session judged again, and what it
    /// stands on asked of that peer by the upkeep.
    pub fn caught_up(&mut self, peer: DeviceId, taken: bool, now: u64) {
        if taken {
            let line = alloc::format!(
                "roots from {} as the session opened: taken, now on {}",
                short(&peer),
                self.current_short()
            );
            self.hear(line);
            self.taken_roots(peer, now);
        }
        self.work(now);
    }

    /// Fetches the root the member holds, whole, from its contact: by its
    /// name, then its stream piece by piece, put back together as the root
    /// was signed. Answered by [`Output::RootHeld`]. For a computer's light
    /// member becoming full, which rests on the state behind that root; a
    /// board never asks it, holding no root whole.
    pub fn fetch_root_held(&mut self, now: u64) {
        let contact = self.member.contact();
        // Every root the contact holds, by name: the one this member holds is
        // among them where the contact still holds it.
        self.ask(
            contact,
            Query::RootsAfter([0; 32]),
            Asking::Held { stream: None, bytes: Vec::new() },
            now,
        );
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

    /// Starts what the upkeep owes, where it waits for nothing: roots being
    /// read first, then a root pushed, then a chain, then a footing, then a
    /// renewal.
    fn work(&mut self, now: u64) {
        if self.pending.values().any(|pending| pending.asking.is_upkeep()) {
            return;
        }
        if self.reading.is_some() {
            self.ask_next(now);
            return;
        }
        if !self.sessions_reading
            && let Some((peer, purpose, names)) = self.deferred.take()
        {
            self.begin_reading(peer, purpose, names, now);
            return;
        }
        if let Some((peer, named)) = self.pushed.take()
            && !self.member.holds(&named.root)
        {
            self.begin_reading(peer, Purpose::Pushed, alloc::vec![named], now);
            return;
        }
        // Taken either way: with no current root there is nothing to ask after.
        if let Some((peer, root)) = self.chain_owed.take()
            && let Some(current) = self.member.current()
        {
            self.ask(peer, Query::RootsAfter(current), Asking::Chain { root, retry: false }, now);
            return;
        }
        if !self.finds_after.is_empty() {
            for (query, rest) in core::mem::take(&mut self.finds_after) {
                self.ask_in_turn(Asking::Find { query, rest }, now);
            }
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

    /// Whether the engine is reading roots: the sessions start none of their
    /// own meanwhile.
    #[must_use]
    pub const fn reading_roots(&self) -> bool {
        self.reading.is_some()
    }

    /// Whether the engine has roots to read, put aside while a session reads:
    /// that session's reading is put aside in turn, as the engine reads from a
    /// member it holds a session with, never one it has yet to judge.
    #[must_use]
    pub const fn waits_to_read(&self) -> bool {
        self.deferred.is_some()
    }

    /// Whether a session is reading roots as it opens. One root is read at a
    /// time on this node: on a board, each reading holds a head and a hasher,
    /// and two at once once left a C3 468 bytes (`light-streaming`, 7.1). The
    /// engine's own reading, put aside meanwhile, starts once it is through.
    pub fn set_sessions_reading(&mut self, reading: bool, now: u64) {
        let through = self.sessions_reading && !reading;
        self.sessions_reading = reading;
        if through {
            self.work(now);
        }
    }

    /// Starts reading `names` of `peer`, one root at a time; put aside while
    /// a session reads.
    fn begin_reading(&mut self, peer: DeviceId, purpose: Purpose, names: Vec<Named>, now: u64) {
        if self.sessions_reading {
            self.deferred = Some((peer, purpose, names));
            return;
        }
        let catching = Catching::new(names, self.head_room);
        self.reading = Some(Reading { peer, purpose, catching });
        self.ask_next(now);
    }

    /// Asks the next piece of the roots being read, or ends the reading.
    fn ask_next(&mut self, now: u64) {
        let Some(reading) = &mut self.reading else { return };
        match reading.catching.next(&self.member) {
            Next::Ask { stream, at } => {
                let peer = reading.peer;
                self.ask(peer, Query::Root { stream, at }, Asking::Piece, now);
            }
            Next::Done => self.end_reading(now),
        }
    }

    /// The roots being read are through: what was taken is kept, and what
    /// is still owed asked.
    fn end_reading(&mut self, now: u64) {
        let Some(Reading { peer, purpose, catching }) = self.reading.take() else { return };
        let taken = catching.taken();
        let what = if purpose == Purpose::Pushed { "a root" } else { "the chain" };
        let line = if taken {
            alloc::format!("{what} from {}: taken, now on {}", short(&peer), self.current_short())
        } else if catching.waiting() {
            alloc::format!("{what} from {}: the chain is asked", short(&peer))
        } else {
            alloc::format!("{what} from {}: not taken", short(&peer))
        };
        self.hear(line);
        if taken {
            self.taken_roots(peer, now);
        }
        match purpose {
            // A root that follows one not held: the chain, of the one that
            // pushed it. One it no longer holds: the newest names, again.
            Purpose::Pushed if catching.waiting() || catching.missing() => {
                self.chain_owed = Some((peer, None));
            }
            Purpose::Pushed => {}
            Purpose::Chain { retry } => {
                // What the member stands on, as it did after a chain whole.
                self.ask_footing(peer, false, retry, now);
                return;
            }
        }
        self.work(now);
    }

    /// Roots were taken from `peer`: the member is kept, every session judged
    /// again, and what it stands on asked of `peer`. Its own proof pushed with
    /// the root now current is taken first: a member the root changed renews
    /// with it, asking nothing. One whose proof still rests on an earlier root
    /// — the root came by a chain after an absence, or with no proof — asks
    /// its renewal once, so that a member that did not know it believes it
    /// (`light-streaming` D8); not again where nobody answers, as its proof
    /// still holds.
    fn taken_roots(&mut self, peer: DeviceId, now: u64) {
        self.out.push_back(Output::Keep);
        self.out.push_back(Output::Reconsider);
        self.out.push_back(Output::StateChanged);
        self.adopted_from = Some(peer);
        self.take_pushed_shown(peer, now);
        if self.member.needs_renewal() || self.member.proof_behind() {
            self.renewal_owed = true;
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
            Asking::Chain { .. }
            | Asking::Piece
            | Asking::Footing { .. }
            | Asking::Policy { .. }
            | Asking::Held { .. } => {}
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
                let Some(names) = answer.and_then(lookup::decode_named) else { return };
                let names = names.into_iter().chain(root).collect();
                self.begin_reading(peer, Purpose::Chain { retry }, names, now);
            }
            Asking::Piece => match answer {
                Some(piece) => {
                    let Some(reading) = &mut self.reading else { return };
                    if reading.peer != peer {
                        return;
                    }
                    match reading.catching.piece(&mut self.member, piece) {
                        Next::Ask { stream, at } => {
                            self.ask(peer, Query::Root { stream, at }, Asking::Piece, now);
                        }
                        Next::Done => self.end_reading(now),
                    }
                }
                // Nothing came back: what was read so far is let go.
                None => {
                    if let Some(reading) = self.reading.take() {
                        let taken = reading.catching.taken();
                        let line = alloc::format!(
                            "{} from {}: a piece unanswered, let go{}",
                            if reading.purpose == Purpose::Pushed { "a root" } else { "the chain" },
                            short(&reading.peer),
                            if taken {
                                alloc::format!(", what came taken, now on {}", self.current_short())
                            } else {
                                alloc::string::String::new()
                            }
                        );
                        self.hear(line);
                        if taken {
                            self.taken_roots(reading.peer, now);
                        }
                        self.footing_due |= reading.purpose != Purpose::Pushed;
                    }
                }
            },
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
                let shown = answer.and_then(|answer| Shown::from_bytes(answer).ok());
                // Against a root this member does not hold: caught up to first,
                // from the one that answered, then asked again.
                if let Some(shown) = &shown
                    && shown.leaf.record.id == self.member.device()
                    && !self.member.knows(&shown.against)
                {
                    self.chain_owed = Some((peer, None));
                    self.renewal_owed = true;
                    return;
                }
                let renewed = shown.is_some_and(|shown| self.member.renew_shown(shown).is_ok());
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
            Asking::Find { query, mut rest } => {
                let found =
                    answer.map(|answer| lookup::take_answer(&mut self.member, &query, answer));
                match found {
                    Some(Ok(device)) => {
                        self.out.push_back(Output::Keep);
                        self.out.push_back(Output::StateChanged);
                        self.out.push_back(Output::Found { query, device: Some(device) });
                    }
                    // Against a root not held: caught up to, of the one that
                    // answered, then asked of it again.
                    Some(Err(lookup::Refusal::Behind(_))) => {
                        rest.insert(0, peer);
                        self.finds_after.push((query, rest));
                        self.chain_owed.get_or_insert((peer, None));
                    }
                    _ => self.ask_in_turn(Asking::Find { query, rest }, now),
                }
            }
            Asking::Held { stream, bytes } => self.held_answered(peer, stream, bytes, answer, now),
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

    /// An answer for [`Self::fetch_root_held`]: the names, where `stream` is
    /// not chosen yet; else a piece, appended to `bytes`, an empty one ending
    /// the stream.
    fn held_answered(
        &mut self,
        peer: DeviceId,
        stream: Option<[u8; 32]>,
        mut bytes: Vec<u8>,
        answer: Option<&[u8]>,
        now: u64,
    ) {
        let Some(answer) = answer else {
            self.out.push_back(Output::RootHeld(None));
            return;
        };
        let Some(stream) = stream else {
            let current = self.member.current();
            // The newest of those signing that state: two roots may sign one
            // state (an act that changed nothing it holds), and the contact
            // answers for the state behind the one it took last.
            let named = lookup::decode_named(answer).and_then(|names| {
                names.into_iter().rev().find(|named| Some(named.root) == current)
            });
            match named {
                Some(named) => {
                    let asking = Asking::Held { stream: Some(named.stream), bytes };
                    self.ask(peer, Query::Root { stream: named.stream, at: 0 }, asking, now);
                }
                None => self.out.push_back(Output::RootHeld(None)),
            }
            return;
        };
        if answer.is_empty() {
            // The stream's end: the root, as signed, where it is the one held.
            let signed = roster::stream::signed_of(&bytes).ok().filter(|signed| {
                roster::snapshot::RawSnapshot::decode(signed).is_ok_and(|raw| {
                    Some(raw.body().root) == self.member.current()
                        && roster::stream::stream_id(&raw.body().network, raw.body_bytes())
                            == stream
                })
            });
            self.out.push_back(Output::RootHeld(signed));
            return;
        }
        if bytes.len().saturating_add(answer.len()) > roster::limits::MAX_SNAPSHOT_SIZE {
            self.out.push_back(Output::RootHeld(None));
            return;
        }
        bytes.extend_from_slice(answer);
        let at = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.ask(
            peer,
            Query::Root { stream, at },
            Asking::Held { stream: Some(stream), bytes },
            now,
        );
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
            (Some(PolicyAnswer::NoLeaf(absence)), Some(group)) => Piece::NoLeaf(group, absence),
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

/// A peer, as a board says it on its cable: the first eight hex digits.
pub(crate) fn short(peer: &DeviceId) -> alloc::string::String {
    let hex = peer.to_hex();
    hex.get(..8).unwrap_or(&hex).to_owned()
}

/// A root, as a board says it on its cable: the first eight hex digits.
pub(crate) fn hash_short(root: &Hash) -> alloc::string::String {
    use core::fmt::Write as _;
    let mut hex = alloc::string::String::with_capacity(8);
    for byte in root.iter().take(4) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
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
