//! What the daemon does when asked.
//!
//! Holds the node and the lifecycle together and answers commands. In the core,
//! over the [`crate::machine::Machine`] interface, so the answers a person gets —
//! including the ones after a failed bring-up — are testable without a machine to
//! bring up.
//!
//! # Everything it says is marked known or remembered
//!
//! §2.6c means that with the tunnel down the daemon reaches no infrastructure, so
//! everything it knows about other devices is old and it has no way to refresh it
//! without breaking the property. Rather than hide that, every answer says which
//! it is.
//!
//! A status display that showed a peer as reachable because it was reachable last
//! night would not be a small inaccuracy. It is the failure §2.6c's own
//! consequences call the most dangerous in the system: a person believing a
//! revocation has taken effect while it sits in a queue.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use tokio::sync::Mutex;
use tunnel::Prefix;

use crate::connectivity::Connectivity;
use crate::control::{Command, Outcome, Peer, Report, Standing, Tunnel};
use crate::error::{Error, Result};
use crate::lifecycle::{Lifecycle, Up};
use crate::networks::{Home, Label, Record};
use crate::node::Node;
use crate::resolving::{Answering, Resolving};
use crate::state::{Choice, Paths};

/// Something waiting on a person, of whichever kind.
///
/// Named as one thing because there is only ever one: `Confirm` and `Abandon`
/// apply to whatever is waiting, and a person confirming has one screen in front
/// of them. Enrolment is not here: an invite's request and a join wait on disk,
/// for as long as they take, and are listed by `Command::Pending`.
enum Pending {
    /// A relay change, waiting for a person to confirm the key the new relay's
    /// host answered with before anything is signed.
    ChangingRelay {
        /// Which network.
        label: Label,
        /// Where it is moving, as it will be signed: `key@host:port`.
        relay: String,
        /// Whether everybody moves at once.
        immediately: bool,
        /// Whether it was asked with the founder's words: the confirmation that
        /// finishes it is answered as the act it confirms, and moving at once
        /// is the founder's alone (F-24).
        as_founder: bool,
        /// Who asked, carried for the reason `Founding` gives.
        for_whom: crate::control::Caller,
    },
    /// A network is being founded, and a relay key nobody has vouched for is
    /// waiting to be confirmed against the relay host.
    Founding {
        /// What this device will call the network, once it exists.
        label: Label,
        /// What the network will say, once it is signed.
        wanted: crate::founding::Founding,
        /// Who asked for it.
        ///
        /// **Carried, not read again at the end.** These acts finish later, and
        /// on a machine that holds networks for more than one person the person
        /// who confirms is not necessarily the person who began. Reading it at
        /// the end would hand the network to whoever was at the keyboard when it
        /// completed.
        for_whom: crate::control::Caller,
    },
}

/// What a prepared act finishes doing once its signatures arrive.
///
/// Only acts a person authorises are here. Attesting is not one: its key is held
/// by this device precisely so that dating a roster asks nobody, which is what
/// lets an admin machine keep a network fresh while nobody is present.
///
/// **One per act, not one per signature.** An act that needs several signatures
/// — an operation and the snapshot over it; a revocation and the admission that
/// replaces it — prepares all of them before any is made, and they are answered
/// together as one batch and applied together or not at all. What each variant
/// carries is what the act needs once the batch is back; the batch itself is in
/// the store, beside it. `prepared_against` is where the roster stood when the
/// batch was built, and a batch whose roster has moved since is not applied.
#[derive(Debug, Clone)]
enum Resume {
    /// The root the founder signs over a founder act just carried, so light
    /// members, which learn of acts only from roots, learn of this one.
    FounderRoot {
        /// Which network.
        label: Label,
    },
    /// This device made an admin of `label` with the founder's words: the
    /// revocations, and where this device was not an admin, the admission of its
    /// new identity, made under `temporary`.
    Recovering {
        /// Which network.
        label: Label,
        /// The label the new identity was made under, where one was.
        temporary: Option<Label>,
        /// Where its roster stood when the batch was built.
        prepared_against: crate::signing::Moment,
    },
    /// A device is being expelled from the network this device calls `label`:
    /// the revocation, and the snapshot the network is then owed, if it is.
    Revoking {
        /// Which network.
        label: Label,
        /// Where its roster stood when the batch was built.
        prepared_against: crate::signing::Moment,
    },
    /// A device of the network this device calls `label` is being renamed.
    Renaming {
        /// Which network.
        label: Label,
        /// Where its roster stood when the batch was built.
        prepared_against: crate::signing::Moment,
    },
    /// An admin of the network this device calls `label` is being demoted.
    Demoting {
        /// Which network.
        label: Label,
        /// Where its roster stood when the batch was built.
        prepared_against: crate::signing::Moment,
    },
    /// The network this device calls `label` is taking one act of an admin's:
    /// a change of its parameters, or of a device's settings.
    ChangingParameters {
        /// Which network.
        label: Label,
        /// Where its roster stood when the batch was built.
        prepared_against: crate::signing::Moment,
    },
    /// A network is being founded: its genesis, and its first snapshot.
    ///
    /// Carries the genesis rather than rebuilding it: the operation's id is the
    /// network's id, and an operation rebuilt a minute later would be a different
    /// one. It carries the identity for the same reason — `keys.identity` created
    /// it, and asking again once the network exists is asking a different
    /// question.
    ///
    /// Both are one batch. A person who declines declines the network, and
    /// nothing is left behind — where signing them one at a time left a network
    /// standing without the snapshot whenever the second prompt was refused.
    Founding {
        /// What this device will call the network.
        label: Label,
        /// The operation the first signature is over.
        genesis: Box<roster::types::OperationCore>,
        /// The identity that will hold it.
        identity: Arc<identity::NodeIdentity>,
        /// Who asked for it, carried across the wait for a signature for the
        /// reason `Pending::Founding` gives.
        for_whom: crate::control::Caller,
    },
    /// A joining device is proving it holds the signing key it presents, over
    /// the join's request: once, before the join starts waiting. A batch of
    /// one, and never anything else beside it.
    JoinProof {
        /// The join's directory.
        label: Label,
        /// The name it proposes.
        name: String,
        /// The invite, as text.
        invite: String,
    },
    /// A batch of devices is being admitted: its header, the entries it
    /// commits to, which travel as pieces once it is signed, and the snapshot
    /// the network is then owed.
    AdmittingBatch {
        /// Which network.
        label: Label,
        /// The entries the header commits to.
        entries: Vec<roster::batch::BatchEntry>,
        /// Where its roster stood when the batch was built.
        prepared_against: crate::signing::Moment,
    },
    /// A request is being approved: the admission, the revocation before it
    /// when it takes over a name another device holds, the settings its invite
    /// chose, and the snapshot the network is then owed.
    ///
    /// # A replacement is still revocation first
    ///
    /// Two operations signed against the same heads are concurrent, and one
    /// author holding two branches is what equivocation is. So the admission in a
    /// replacing batch names the revocation as its parent and is checked against
    /// the state the revocation leaves — previewed, since neither is signed yet —
    /// and the two are applied in that order.
    Admitting {
        /// Which network.
        label: Label,
        /// The secret of the invite whose request this approves.
        secret: [u8; enrollment::invite::SECRET_LEN],
        /// Whether the batch begins with the revocation of the device holding
        /// the name.
        replacing: bool,
        /// Whether the admission is followed by the settings its invite chose.
        settling: bool,
        /// The name it admits under, which is not always the one proposed.
        spec_name: String,
        /// Where its roster stood when the batch was built.
        prepared_against: crate::signing::Moment,
    },
}

impl Resume {
    /// The network the act is for, where it is one this device already holds.
    const fn label(&self) -> Option<&Label> {
        match self {
            Self::FounderRoot { label }
            | Self::Recovering { label, .. }
            | Self::Revoking { label, .. }
            | Self::Renaming { label, .. }
            | Self::Demoting { label, .. }
            | Self::ChangingParameters { label, .. }
            | Self::AdmittingBatch { label, .. }
            | Self::Admitting { label, .. } => Some(label),
            // A founding and a join are this device's own, never the founder's.
            Self::Founding { .. } | Self::JoinProof { .. } => None,
        }
    }
}

/// What a batch's admin asked for beside its devices.
pub(crate) struct BatchWanted {
    /// Its label.
    pub(crate) label: String,
    /// Whether its devices are admitted light.
    pub(crate) light: bool,
    /// The groups they join.
    pub(crate) groups: Vec<String>,
    /// Whether they are admitted IPv6 only, given no IPv4 offset.
    pub(crate) ipv6_only: bool,
}

/// What a person is told when the roster moved under a batch they were
/// deciding on.
const MOVED_WHILE_DECIDING: &str = "the network changed while you were deciding: another \
     change was signed here or arrived from another admin, so what you were shown is no longer \
     what it would do. Nothing was applied; run the command again to see it as it is now";

/// The revocation of the device holding a name another is being admitted under.
///
/// The reason is written into the operation, so a person shown the batch reads
/// who is taking the name over out of the bytes they sign.
fn expulsion_of(taken: &crate::admitting::Taken) -> crate::revoking::Expulsion {
    crate::revoking::Expulsion {
        device: taken.device,
        name: taken.name.clone(),
        reason: format!(
            "replaced by a device admitted under the name `{}`",
            crate::control::shown(&taken.name)
        ),
    }
}

// Whether the command being answered is signed with the founder's words
// (`Command::AsFounder`). Scoped to the answer's own task, so two commands
// answered at once never see each other's.
tokio::task_local! {
    static AS_FOUNDER: bool;
}

/// Where a verified revocation of this device is kept, beside its log, while
/// its parents are not held (offline-founder design §16).
const REVOCATION_NOTICE: &str = "revocation-notice";

/// What a founder act keeps for its end: the founder's transport seed, and the
/// revocations held before it, so that only what it signed is pushed.
struct FounderAct {
    seed: zeroize::Zeroizing<[u8; 32]>,
    held_before: BTreeSet<Vec<u8>>,
}

/// Whether the act being answered is the founder's to sign.
fn as_founder() -> bool {
    AS_FOUNDER.try_with(|founder| *founder).unwrap_or(false)
}

/// The refusal of an act on an admin that this device's own key would sign:
/// only the founder key governs admins (offline-founder design §14), and the
/// roster would hold the act without authority. Said before anything is signed,
/// with the command that does it.
fn founders_alone(
    state: &roster::state::RosterState,
    device: &roster::id::DeviceId,
    command: &str,
) -> Option<Outcome> {
    if as_founder() || !state.is_admin(device) {
        return None;
    }
    let name = state.devices.get(device).map(|record| record.name.clone());
    Some(Outcome::refused(format!(
        "{} is an admin, and only the founder governs admins: run it again with the founder's \
         words, `{command} --founder`. Nothing was signed.",
        crate::control::Named::new(device, name)
    )))
}

/// Whether `record` is approved and cannot be delivered yet: its invite is
/// anchored to a key other than this device's attestation key, the founder's,
/// and the founder's root over its admission is not kept. A delivery without
/// it is refused by the device (`enrollment`, *A delivery is anchored to its
/// invite*).
fn awaits_root(record: &crate::invites::Record, node: &Node) -> bool {
    record.root.is_none() && record.invite.anchor != node.identity().attestation_key().key_id()
}

/// The name a recovery admits this device's new identity under: `name`, where
/// no other live device answers to it or the one that does is revoked in the
/// same batch; a free one where the person said to take another; otherwise
/// the question for the person, with the device holding it.
fn recovery_name(
    state: &roster::state::RosterState,
    me: &roster::id::DeviceId,
    name: String,
    expulsions: &[crate::revoking::Expulsion],
    another_name: bool,
) -> core::result::Result<String, Box<crate::control::NameHeld>> {
    let Some(taken) = crate::admitting::holder_of(&name, state)
        .filter(|taken| taken.device != *me)
        .filter(|taken| !expulsions.iter().any(|expulsion| expulsion.device == taken.device))
    else {
        return Ok(name);
    };
    let instead = crate::admitting::unused_name(&name, state);
    if another_name {
        return Ok(instead);
    }
    Err(Box::new(crate::control::NameHeld {
        network: String::new(),
        name,
        holder: crate::control::TakenName {
            name: taken.name.clone(),
            id: crate::control::short_id(&taken.device),
        },
        admin: state.is_admin(&taken.device),
        instead,
    }))
}

/// Who the act being answered names as its author, in `state`.
fn author_in(
    identity: &identity::NodeIdentity,
    state: &roster::state::RosterState,
) -> crate::signing::Author {
    if as_founder() {
        crate::signing::Author::founder(&state.params.founder)
    } else {
        crate::signing::Author::of(identity)
    }
}

/// Whether this process signs the act being answered itself. Never for the
/// founder's: the words are in the person's process, not this one.
fn signs_here(identity: &identity::NodeIdentity) -> bool {
    !as_founder() && identity.signing_key().answers_here()
}

/// The founder's signing key as a public key, for verifying what it signed.
fn founder_public(keys: &roster::types::FounderKeys) -> Option<roster::sign::PublicKey> {
    let entry = keys.signing_entry();
    roster::sign::PublicKey::new(entry.alg, entry.value).ok()
}

/// What the key store knows a signing key by, when a custodian holds it.
fn reference_of(identity: &identity::NodeIdentity) -> String {
    identity.signing_key().custodian().map(|held| held.reference().to_owned()).unwrap_or_default()
}

/// The device already answering to a name, as the pending list says it.
fn taken_name(taken: &crate::admitting::Taken) -> crate::control::TakenName {
    crate::control::TakenName {
        name: taken.name.clone(),
        id: crate::control::short_id(&taken.device),
    }
}

/// The device a request was admitted as, found by the transport key it brought.
fn admitted_device(
    state: &roster::state::RosterState,
    applicant: &crate::admitting::Applicant,
) -> Option<roster::id::DeviceId> {
    state
        .devices
        .iter()
        .find(|(_, record)| {
            record.keys.iter().any(|entry| {
                entry.purpose == roster::types::KeyPurpose::Transport
                    && entry.value == applicant.transport.as_bytes()
            })
        })
        .map(|(device, _)| device)
}

/// A join this daemon runs.
struct Joining {
    /// Where it has got to, and how to end it.
    underway: crate::joining::Underway,
    /// The fingerprint of its signing key, as its person is shown it.
    fingerprint: String,
    /// When it began, in seconds since the epoch.
    since: u64,
    /// The join itself.
    task: tokio::task::JoinHandle<()>,
}

/// When a new member is dialled next, and how long after that.
struct Newcomer {
    next: std::time::Instant,
    delay: Duration,
}

impl Newcomer {
    /// The first wait after a dial, doubled after each one that brings nothing.
    const FIRST: Duration = Duration::from_secs(10);
    /// The longest wait between two dials: a device approved while it was off
    /// is given the network within a minute of coming back. A dial is a relay
    /// connection opened and closed, a few hundred bytes. Was half an hour.
    const LONGEST: Duration = Duration::from_secs(60);

    /// One to dial now.
    const fn due(now: std::time::Instant) -> Self {
        Self { next: now, delay: Self::FIRST }
    }

    /// Dialled at `now`: the next is later, and later again after that.
    fn tried(&mut self, now: std::time::Instant) {
        self.next = now.checked_add(self.delay).unwrap_or(now);
        self.delay = self.delay.saturating_mul(2).min(Self::LONGEST);
    }
}

/// One network this device holds, with everything that belongs to it.
///
/// This used to be a two-state enum — a network or none — because a device held
/// at most one. What it held has not changed; how many of them it may hold has,
/// so "which network" stops being a question with a yes-or-no answer and becomes
/// a lookup, and "none" stops being a state of the daemon and becomes an empty
/// map.
///
/// Each of the mutable parts keeps its own lock rather than living under the map's
/// lock. Bringing one network up creates an adapter and waits on a relay, and the
/// map's lock held across that would stop a person asking about a different
/// network for as long as it took.
pub struct Network {
    /// What this network's directory says it is.
    record: Record,
    /// Where its files are.
    paths: Paths,
    /// The node that carries it.
    node: Arc<Node>,
    /// What is installed while its tunnel is up.
    up: Mutex<Option<Up>>,
    /// Up in the revoked standing: the person has it up, its roster does not
    /// name this device, and its transport runs alone, with no tunnel, carrying
    /// the roster and nothing else (offline-founder design §22).
    revoked_up: Mutex<bool>,
    /// The resolver answering its names, while its tunnel is up.
    answering: Mutex<Option<Box<dyn Answering>>>,
    /// The loops driving its node, while its tunnel is up.
    driving: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// When this network last knew anything for certain.
    known_at: Mutex<SystemTime>,
    /// The relays its running transport was built for, while it is up.
    ///
    /// Compared against what the parameters ask for now, so that a relay that
    /// moved — or a move that ended — rebuilds the transport. Without it a node
    /// keeps the relay it started with until somebody takes it down.
    plan: Mutex<Option<RelayPlan>>,
    /// The domain this machine already sends elsewhere that the network's
    /// suffix would take, while there is one: its names are not answered here
    /// then (F-26).
    names_withheld: std::sync::Mutex<Option<crate::connectivity::RoutedDomain>>,
}

/// Which relays a transport is built for, at a moment.
///
/// The relay, and the relay being left while its transition lasts.
/// Two plans that differ need two different transports; two that are equal need
/// nothing done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayPlan {
    relay: Option<String>,
    leaving: Option<roster::types::Leaving>,
}

impl RelayPlan {
    /// What these parameters ask for at `now`.
    ///
    /// The time is part of it because a transition's end changes the answer with
    /// nothing signed to announce it: the same parameters give one plan the
    /// minute before and another the minute after.
    pub(crate) fn of(params: &roster::types::NetworkParams, now: u64) -> Self {
        Self { relay: params.relay.clone(), leaving: params.leaving_at(now).cloned() }
    }
}

impl Network {
    /// A network, as the daemon holds it.
    #[must_use]
    pub fn new(record: Record, paths: Paths, node: Arc<Node>) -> Self {
        let known_at = crate::state::read_known(&paths.known());
        Self {
            record,
            paths,
            node,
            up: Mutex::new(None),
            revoked_up: Mutex::new(false),
            answering: Mutex::new(None),
            driving: Mutex::new(Vec::new()),
            known_at: Mutex::new(known_at),
            plan: Mutex::new(None),
            names_withheld: std::sync::Mutex::new(None),
        }
    }

    /// The label this device keeps it under.
    #[must_use]
    pub const fn label(&self) -> &Label {
        &self.record.label
    }

    /// The node that carries it.
    #[must_use]
    pub const fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// Records the domain its suffix would take, or that there is none now,
    /// and says so in its events when that changes.
    async fn withhold_names(&self, taken: Option<crate::connectivity::RoutedDomain>, node: &Node) {
        let before = self
            .names_withheld
            .lock()
            .ok()
            .map(|mut held| core::mem::replace(&mut *held, taken.clone()));
        if before.as_ref() == Some(&taken) {
            return;
        }
        let said = match &taken {
            Some(domain) => format!(
                "this machine already sends {} through {}, which the suffix would take: the \
                 network's names are not answered here until it goes. Its addresses still work",
                domain.domain, domain.through
            ),
            None => "the network's names are answered here again".to_owned(),
        };
        node.record(crate::node::Severity::Event, "names", said).await;
    }

    /// The domain its suffix would take on this machine, while there is one.
    #[must_use]
    pub fn names_withheld(&self) -> Option<crate::connectivity::RoutedDomain> {
        self.names_withheld.lock().ok().and_then(|held| held.clone())
    }

    /// Whether its tunnel is up.
    pub async fn tunnel(&self) -> Tunnel {
        if self.up.lock().await.is_some() { Tunnel::Up } else { Tunnel::Down }
    }

    /// Whether it runs at all: its tunnel up, or, revoked, its transport alone.
    async fn running(&self) -> bool {
        self.up.lock().await.is_some() || *self.revoked_up.lock().await
    }

    /// Whether the loops that drive its node are running.
    ///
    /// Observable so that "this network is up" and "this network is being driven"
    /// can be told apart. They came apart once already: the daemon installed
    /// everything, answered names locally, and spoke to nobody, because the loops
    /// were never started. Per network there is one more way for that to happen —
    /// one network's loops running while another's do not.
    pub async fn is_driving(&self) -> bool {
        !self.driving.lock().await.is_empty()
    }

    /// Stops the loops that drive its node.
    ///
    /// Aborted rather than asked to finish: each is blocked on a socket that is
    /// about to be taken away, and waiting politely for a read that will never
    /// return is how a shutdown hangs.
    async fn stop_driving(&self) {
        for task in self.driving.lock().await.drain(..) {
            task.abort();
        }
    }
}

/// A network directory this device cannot carry, and why.
///
/// Reported rather than dropped. A network whose identity will not open, or whose
/// record cannot be read, is not a network this device never had — and a daemon
/// that silently held one fewer network than its owner believed would be the same
/// class of quiet as replacing an identity that would not unseal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    /// The directory it was found under.
    pub label: String,
    /// Why it could not be carried, as a value each surface says in its own
    /// words.
    ///
    /// **Never the daemon's own account of the failure.** That is a path inside
    /// the process's private storage and a system error number: a person cannot
    /// reach the file, cannot inspect it and cannot repair it, so as an
    /// explanation it is worse than none — it reads as a fault in the product and
    /// offers nothing to do about it. It arrived on a phone as
    /// `/data/user/0/org.nohostalgia.peerfectly/files/peerfectly/networks/studio/network.json: No such
    /// file or directory (os error 2)`.
    ///
    /// The daemon's own account of it stays in [`Self::detail`].
    pub cause: crate::control::Trouble,
    /// What the daemon itself hit, kept for whoever is debugging it.
    ///
    /// Not in the report, and not for a person reading a screen. It is here so
    /// that replacing the account above with something a person can act on does
    /// not throw away what somebody with the machine in front of them needs.
    pub detail: String,
}

/// The daemon, as a thing that answers.
pub struct Service {
    /// The networks this device holds, by the label it keeps each under.
    ///
    /// Empty is an ordinary state and not a failure: a daemon runs before a person
    /// has founded a network or joined one. Refusing to run without one is what
    /// used to force founding and joining into a separate process, writing a
    /// roster behind a daemon that could not see it.
    networks: Mutex<BTreeMap<Label, Arc<Network>>>,
    /// Network directories this device could not carry, and why.
    ///
    /// Decided once, while the networks are being assembled, and never changed
    /// after: a directory that would not load does not start loading later.
    broken: Mutex<Vec<Broken>>,
    /// Where the network directories live.
    home: Home,
    /// Bringing a tunnel up and down.
    lifecycle: Lifecycle,
    /// Where a transport comes from when the person turns a network on.
    connectivity: Arc<dyn Connectivity>,
    /// What answers names while a tunnel is up.
    resolving: Arc<dyn Resolving>,
    /// Where each network's keys come from.
    keys: Arc<dyn crate::keys::Keys>,
    /// Where discovery learns which interfaces this device is on.
    interfaces: Arc<dyn crate::connectivity::Interfaces>,
    /// Where a port opened to one network is written: the machine's firewall,
    /// or nowhere on a platform that has none.
    exposing: Arc<dyn crate::exposing::Exposing>,
    /// Whether this service brings a network up to carry an act signed while
    /// it is down. Not on a phone, where only the app, with the person's
    /// consent, can bring the VPN up: there the act is held, and goes out when
    /// the person turns the network on (2026-11-24).
    brings_up_to_carry: bool,
    /// Where the state is kept, when the platform was told somewhere other than
    /// its default; for the report.
    state_named: Option<String>,
    /// The networks whose signing key this daemon destroyed after a settled
    /// demotion. The identity in use still names the key until the network is
    /// opened again, so the report says what is on disk, not what is in memory.
    settled: Mutex<BTreeSet<roster::id::DeviceId>>,
    /// The transports a founder session runs on, by network, held until the
    /// founder's act ends.
    founder_carriers: Mutex<BTreeMap<Label, Arc<dyn transport::Transport>>>,
    /// What a founder act needs at its end, by network: the founder's transport
    /// seed, and the devices revoked before it, so the ones it revokes are
    /// pushed their revocation under the founder's key (offline-founder design
    /// §16). Overwritten when the act ends.
    founder_acts: Mutex<BTreeMap<Label, FounderAct>>,
    /// The one thing waiting for a person to look at something.
    ///
    /// Held here rather than passed back and forth because a person stands in the
    /// middle of it: an enrolment is a live connection that has to survive the gap
    /// between two commands, and a founding is a relay key nobody has vouched
    /// for yet. Nothing in either has been signed, so dropping one costs the
    /// attempt and nothing else.
    ///
    /// **One at a time, whatever kind, across every network.** Two would mean two
    /// things on one screen and a person with no way to tell which they were being
    /// asked about — which is as true of two networks as it was of one.
    pending: Mutex<Option<Pending>>,
    /// The batch being put together, part by part, and for which network as
    /// asked: one at a time, as everything a person decides on is.
    staged: Mutex<(Option<String>, Vec<crate::control::BatchDevice>)>,
    /// Acts prepared and waiting for a signature this process cannot make.
    ///
    /// Separate from `pending` because it is a different kind of waiting: that
    /// one is an act waiting for a person to compare two screens, this one is an
    /// act waiting for a key. A founding can be in both at once.
    unsigned: Mutex<crate::signing::Waiting<Resume>>,
    /// The joins this device is waiting in, by the name each is listed under.
    ///
    /// Not in `pending`: a join waits for as long as an admin takes, and while
    /// it does a person founds, invites and admits as they would otherwise.
    joins: Mutex<BTreeMap<Label, Joining>>,
    /// Woken when a join ends, so the network it brings is taken on at once.
    joined: Arc<tokio::sync::Notify>,
    /// Held while an invite file is read and written back, so two requests
    /// arriving at once do not each write the file without the other.
    invites_lock: Mutex<()>,
    /// The approved devices this device brings the network to, by their
    /// invite's secret, and when each is dialled next.
    delivering: Mutex<std::collections::HashMap<[u8; enrollment::invite::SECRET_LEN], Newcomer>>,
    /// The new members this device brings the network to, and when each is
    /// dialled next.
    newcomers:
        Mutex<std::collections::HashMap<(roster::id::NetworkId, roster::id::DeviceId), Newcomer>>,
    /// Who is asking, for the act being answered.
    ///
    /// Set by `handle_for` from what the platform read off the channel. It is
    /// **not** a session: it is whoever asked for the command in flight, and
    /// nothing outside answering a command may read it as authority.
    asking: Mutex<crate::control::Caller>,
    /// An act stopped because its signing key must be made where a person is.
    ///
    /// **One slot, which is not a limitation.** Founding and joining are already
    /// serialised by [`Self::pending`], and this can only ever hold one of those
    /// two — so a second slot would be a capacity for a state nothing produces.
    unkeyed: Mutex<Option<Unkeyed>>,
    /// Set when the person asks the daemon to stop.
    stopping: Mutex<bool>,
    /// Woken when IPv4 routes may need to change: a roster change on a network
    /// that is up. Networks coming up or down reconcile directly.
    reconciling: Arc<tokio::sync::Notify>,
    /// Held across a reconciliation's planning and applying: two at once — one
    /// after an act signed here, one after the change reached the node — each
    /// plan from what it read, and the one read earlier applied last took this
    /// device's IPv4 address off the adapter on a real machine (2026-11-02).
    reconciliation: tokio::sync::Mutex<()>,
    /// Woken when the platform says the device's network may have changed, so
    /// the interfaces are read at once rather than at the next check.
    interfaces_moved: Arc<tokio::sync::Notify>,
    /// Whether the platform tells of every change to the interfaces and routes
    /// (F-26). Then they are read when it does, and not on a timer.
    notified: std::sync::atomic::AtomicBool,
    /// The interfaces, with their routes, as last read while changes are
    /// notified: what reconciling decides on until the next notification.
    local: std::sync::Mutex<Option<Vec<crate::connectivity::LocalInterface>>>,
    /// Woken when an invite is issued, so the device it brings is dialled at
    /// once rather than at the next interval.
    inviting: Arc<tokio::sync::Notify>,
    /// This machine's key for checkpoints, where this service keeps them. A
    /// service over networks assembled elsewhere keeps none.
    machine: Option<Arc<dyn crate::checkpoint::MachineKey>>,
}

/// An act held while a signing key is made where a person can be asked.
///
/// It carries **who began it** for the reason `Pending::Founding` does: the act
/// finishes later, and on a machine holding networks for more than one person,
/// whoever answers is not necessarily whoever asked.
struct Unkeyed {
    /// What the answer must carry back.
    id: String,
    /// When it was asked for, so an act nobody answered does not wait for ever.
    issued: u64,
    /// Who asked.
    by: crate::control::Caller,
    /// Where the identity goes once the key exists.
    paths: crate::state::Paths,
    /// The name the person was asked to make the key under.
    ///
    /// **Kept, never asked for again.** A key's name is drawn fresh (F-22), so
    /// asking a second time draws a different one, and the identity would name a
    /// key nobody made — which is how founding broke once names became fresh.
    name: String,
    /// What to do next.
    then: Unfinished,
}

/// The act waiting on that key.
enum Unfinished {
    /// A network being recovered: this device's new admin identity was being
    /// made.
    Recovering {
        /// Which network.
        label: Label,
        /// The admins to revoke.
        revoke: Vec<crate::control::Target>,
        /// Whether the person said to take another name.
        another_name: bool,
    },
    /// A network being founded.
    Founding {
        /// What it will be called here.
        label: Label,
        /// What it will say.
        wanted: Box<crate::founding::Founding>,
    },
    /// A network being joined.
    Joining {
        /// What it will be called here.
        label: Label,
        /// The name this device proposes for itself.
        name: String,
        /// The invite it joins from, as text.
        invite: String,
    },
}

/// Whether taking a network down is the person's choice about that network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// A person turned this network off: it stays off on the next start.
    Chosen,
    /// Everything is stopping: what the person last chose is left as it was.
    Everything,
    /// This device's standing changed, member or revoked: brought up again
    /// as the other at once, and what the person chose is left as it was.
    Standing,
}

impl Service {
    /// A service over the networks a home already holds.
    ///
    /// Each network's identity is loaded and its node assembled here. One that
    /// cannot be — an identity that will not open, a roster that describes
    /// nothing — becomes a [`Broken`] entry and stops that network alone. The
    /// daemon goes on running and goes on carrying every other network, because
    /// the alternative is a machine where one unreadable folder takes the rest of
    /// a person's networks off the air.
    ///
    /// # Errors
    ///
    /// When the home exists and cannot be listed.
    pub fn over(
        home: Home,
        lifecycle: Lifecycle,
        connectivity: Arc<dyn Connectivity>,
        resolving: Arc<dyn Resolving>,
    ) -> Result<Self> {
        Self::over_with_keys(
            home,
            lifecycle,
            connectivity,
            resolving,
            Arc::new(crate::keys::PlatformKeys),
        )
    }

    /// A service over the networks a home holds, with keys from `keys`.
    ///
    /// # Errors
    ///
    /// As [`Self::over`].
    pub fn over_with_keys(
        home: Home,
        lifecycle: Lifecycle,
        connectivity: Arc<dyn Connectivity>,
        resolving: Arc<dyn Resolving>,
        keys: Arc<dyn crate::keys::Keys>,
    ) -> Result<Self> {
        // Before the survey, because a device upgrading from the single-network
        // layout keeps its files in the root and the survey would find nothing
        // there. One network becomes one network; nothing is re-enrolled and no
        // key changes.
        let _adopted = home.adopt_anything_in_the_old_shape()?;
        // An attempt the process did not live to finish holds a name and no network.
        let _discarded = home.discard_every_unfounded()?;
        // And one that got as far as a roster but not as far as the record: the
        // membership is proved and only the note of which network it is was lost.
        // Run before the survey, so what is recovered is surveyed as a network
        // rather than reported as one this device could not carry.
        // This machine's key, before anything in a directory is believed. One
        // that will not open carries nothing: every directory is reported, and
        // none is removed.
        let (integrity, lost) = match keys.machine_key(home.root()) {
            Ok((key, made)) => {
                if made {
                    tracing::info!("this machine's own key was made");
                }
                (Some(crate::checkpoint::Integrity { key }), None)
            }
            Err(cause) => (None, Some(cause.to_string())),
        };
        // A recovery stopped after its batch was decided is finished, where
        // this machine's signed note, the identity beside it and the log bear
        // it out; any other recovering directory is left for a person, and
        // said (`crate::recovering`).
        let interrupted = crate::recovering::finish_interrupted(
            &home,
            keys.as_ref(),
            integrity.as_ref().map(|integrity| integrity.key.as_ref()),
        )?;
        for finished in &interrupted.finished {
            tracing::info!("finished taking up the recovered identity of `{finished}`");
        }
        let recovered = match (&integrity, &lost) {
            (Some(integrity), _) => {
                home.recover_every_unrecorded(keys.as_ref(), Some(integrity))?
            }
            _ => Vec::new(),
        };

        let survey = home.survey()?;
        let mut broken: Vec<Broken> = survey
            .unreadable
            .into_iter()
            .map(|found| Broken {
                label: found.name,
                cause: crate::control::Trouble::NotOurs,
                detail: found.cause,
            })
            .collect();
        broken.extend(interrupted.refused.into_iter().map(|(label, why)| Broken {
            label,
            cause: crate::control::Trouble::ChangedOutside,
            detail: format!(
                "a recovery's directory that is not believed, {why}; nothing was removed, and a \
                 person may remove it"
            ),
        }));

        let mut carried = Vec::new();
        // A network that was just adopted has no record yet: its id is not known
        // until its roster is replayed, which assembling is what does.
        for held in survey.held {
            let label = held.record.label.clone();
            if let Some(lost) = &lost {
                broken.push(Broken {
                    label: label.to_string(),
                    cause: crate::control::Trouble::ChangedOutside,
                    detail: format!("this machine's key will not open: {lost}"),
                });
                continue;
            }
            match Self::assemble(held.record, held.paths, keys.as_ref(), integrity.as_ref()) {
                Ok(network) => carried.push(network),
                Err((cause, detail)) => {
                    // What failed, as the thing that failed says it — and the
                    // daemon's own words kept beside it for whoever is debugging.
                    broken.push(Broken { label: label.to_string(), cause, detail });
                }
            }
        }

        // A directory removed because it proved nothing is worth saying: it held
        // keys, and a person who expected a network there is owed the reason it
        // is not there rather than its silent absence.
        for outcome in recovered {
            match outcome {
                crate::networks::Recovered::Discarded(label) => broken.push(Broken {
                    label: label.to_string(),
                    cause: crate::control::Trouble::RosterProvesNothing,
                    detail: "recovery replayed its log and it named no device this machine holds keys for, so the directory was removed"
                        .to_owned(),
                }),
                crate::networks::Recovered::Untrusted(label, why) => broken.push(Broken {
                    label: label.to_string(),
                    cause: crate::control::Trouble::ChangedOutside,
                    detail: why,
                }),
                crate::networks::Recovered::Refused(label, why) => broken.push(Broken {
                    label: label.to_string(),
                    cause: crate::control::Trouble::RosterProvesNothing,
                    detail: why,
                }),
                crate::networks::Recovered::Carried(_) => {}
            }
        }

        tracing::info!(networks = carried.len(), "started");
        for one in &broken {
            tracing::warn!(
                network = %one.label,
                cause = %one.cause,
                detail = %crate::logging::scrubbed(&one.detail),
                "could not be carried"
            );
        }

        let mut service = Self::holding(home, carried, lifecycle, connectivity, resolving);
        service.broken = Mutex::new(broken);
        service.keys = keys;
        service.machine = integrity.map(|integrity| integrity.key);
        Ok(service)
    }

    /// A service over networks already assembled.
    #[must_use]
    pub fn holding(
        home: Home,
        networks: Vec<Network>,
        lifecycle: Lifecycle,
        connectivity: Arc<dyn Connectivity>,
        resolving: Arc<dyn Resolving>,
    ) -> Self {
        Self {
            networks: Mutex::new(
                networks
                    .into_iter()
                    .map(|network| (network.record.label.clone(), Arc::new(network)))
                    .collect(),
            ),
            broken: Mutex::new(Vec::new()),
            home,
            lifecycle,
            connectivity,
            resolving,
            keys: Arc::new(crate::keys::PlatformKeys),
            interfaces: Arc::new(crate::connectivity::SystemInterfaces),
            exposing: Arc::new(crate::exposing::Nowhere),
            brings_up_to_carry: true,
            state_named: None,
            settled: Mutex::new(BTreeSet::new()),
            founder_carriers: Mutex::new(BTreeMap::new()),
            founder_acts: Mutex::new(BTreeMap::new()),
            pending: Mutex::new(None),
            staged: Mutex::new((None, Vec::new())),
            unsigned: Mutex::new(crate::signing::Waiting::default()),
            joins: Mutex::new(BTreeMap::new()),
            joined: Arc::new(tokio::sync::Notify::new()),
            invites_lock: Mutex::new(()),
            delivering: Mutex::new(std::collections::HashMap::new()),
            newcomers: Mutex::new(std::collections::HashMap::new()),
            asking: Mutex::new(crate::control::Caller::Unattributed),
            unkeyed: Mutex::new(None),
            stopping: Mutex::new(false),
            reconciling: Arc::new(tokio::sync::Notify::new()),
            reconciliation: tokio::sync::Mutex::new(()),
            interfaces_moved: Arc::new(tokio::sync::Notify::new()),
            notified: std::sync::atomic::AtomicBool::new(false),
            local: std::sync::Mutex::new(None),
            inviting: Arc::new(tokio::sync::Notify::new()),
            machine: None,
        }
    }

    /// The same service, taking each network's keys from `keys`.
    ///
    /// For founding and joining, which create an identity. A service assembled
    /// over networks that already exist loads theirs through
    /// [`Self::over_with_keys`].
    #[must_use]
    pub fn with_keys(mut self, keys: Arc<dyn crate::keys::Keys>) -> Self {
        self.keys = keys;
        self
    }

    /// The same service, never bringing a network up to carry an act: for a
    /// platform where only the person brings a network up, as a phone's VPN.
    /// An act signed while the network is down is held, and goes out when the
    /// person turns it on.
    #[must_use]
    pub const fn carrying_only_when_up(mut self) -> Self {
        self.brings_up_to_carry = false;
        self
    }

    /// The same service, writing exposed ports into `exposing`.
    #[must_use]
    pub fn with_exposing(mut self, exposing: Arc<dyn crate::exposing::Exposing>) -> Self {
        self.exposing = exposing;
        self
    }

    /// The same service, saying in its report that its state is kept at `state`
    /// — for a platform told to keep it somewhere other than its default.
    #[must_use]
    pub fn with_state_named(mut self, state: String) -> Self {
        self.state_named = Some(state);
        self
    }

    /// The same service, with discovery reading interfaces from `interfaces`.
    ///
    /// For a platform that does not let this process enumerate them itself.
    #[must_use]
    pub fn with_interfaces(mut self, interfaces: Arc<dyn crate::connectivity::Interfaces>) -> Self {
        self.interfaces = interfaces;
        self
    }

    /// Loads one network's identity and builds the node that carries it.
    /// Builds the node that carries a network, or says **which part** would not.
    ///
    /// Each branch names the thing that actually failed. Working it out afterwards
    /// from which files are present cannot tell an identity that will not open
    /// from a roster that will not load — both leave every file exactly where it
    /// was — and it named the wrong one the first time a real device failed.
    fn assemble(
        record: Record,
        paths: Paths,
        keys: &dyn crate::keys::Keys,
        integrity: Option<&crate::checkpoint::Integrity>,
    ) -> core::result::Result<Network, (crate::control::Trouble, String)> {
        use crate::control::Trouble;

        // The checkpoint, before anything in the directory is believed; and what
        // it keeps put back where the rest of the daemon reads it.
        //
        // A directory without a good one is still assembled, to say the more
        // useful thing where there is one — an identity that will not open, a
        // roster this build refuses — and is never carried either way.
        let checked = integrity.map(|integrity| integrity.checked(&paths, &record.network));
        let written = match &checked {
            Some(Ok(written)) => Some(written.clone()),
            _ => None,
        };
        let mut dropped = false;
        if let Some(written) = &written {
            match crate::checkpoint::restore(&paths, written) {
                Ok(true) => {
                    dropped = true;
                    tracing::warn!(
                        network = %record.label,
                        "the invite records were not the ones its checkpoint names, and were dropped"
                    );
                }
                Ok(false) => {}
                Err(cause) => return Err((Trouble::ChangedOutside, cause.to_string())),
            }
        }
        let network = Self::assemble_node(record, paths, keys, written.as_ref())?;
        if let Some(Err(why)) = checked {
            return Err((Trouble::ChangedOutside, why));
        }
        if let Some(integrity) = integrity {
            let keeper = Arc::new(crate::checkpoint::Keeper::new(
                Arc::clone(&integrity.key),
                network.paths.clone(),
                written,
            ));
            // Dropped just now: no file is what this daemon stands by, and
            // reading none is not a second finding.
            if dropped {
                keeper.writing_invites(None);
            }
            // What a light member keeps was just checked against the
            // checkpoint: that, and what the daemon writes after it, is what
            // the next checkpoint vouches for.
            if network.node().is_light()
                && let Some(kept) = crate::checkpoint::file_hash(&network.paths.light())
            {
                keeper.holds_light(kept);
            }
            network.node().keep_with(keeper);
        }
        Ok(network)
    }

    /// Vouches for the network directory under `label` as it stands: writes its
    /// checkpoint, signed by this machine's key.
    ///
    /// **A person's deliberate act, never the daemon's on its own.** For
    /// carrying a directory this machine did not write — one restored on
    /// purpose, or made before checkpoints existed — and for tests. The daemon
    /// itself vouches only for what it founds or joins.
    ///
    /// # Errors
    ///
    /// When the directory does not hold a network this device is in, or the
    /// checkpoint cannot be written.
    pub fn vouch(home: &Home, label: &Label, keys: &dyn crate::keys::Keys) -> Result<()> {
        let paths = home.paths_for(label);
        let record = Record::read(&paths)?;
        let (key, _made) = keys.machine_key(home.root())?;
        let network =
            Self::assemble_node(record, paths, keys, None).map_err(|(trouble, why)| {
                Error::State {
                    path: home.paths_for(label).root().to_path_buf(),
                    cause: format!("{trouble} {why}"),
                }
            })?;
        let values = Self::values_now(&network).ok_or(Error::NoNetwork)?;
        crate::checkpoint::Keeper::new(key, network.paths.clone(), None).keep(values, true)?;
        Ok(())
    }

    /// What a network just assembled says for its checkpoint, read without
    /// waiting: nothing else holds its node yet.
    fn values_now(network: &Network) -> Option<crate::checkpoint::Values> {
        let node = network.node();
        let paths = &network.paths;
        let light = node.is_light();
        let (base, heads) = if light {
            (None, Vec::new())
        } else {
            node.with_roster_now(|roster| {
                (roster.dag().base_snapshot().map(|snapshot| snapshot.body().root), roster.heads())
            })?
        };
        let seconds = |path: std::path::PathBuf| {
            std::fs::read_to_string(path).ok().and_then(|text| text.trim().parse().ok())
        };
        Some(crate::checkpoint::Values {
            network: network.record.network,
            label: network.label().to_string(),
            base,
            heads,
            light: if light { crate::checkpoint::file_hash(&paths.light()) } else { None },
            invites: crate::checkpoint::file_hash(&paths.root().join(crate::invites::FILE_NAME)),
            snapshot_at: seconds(paths.snapshot_at()),
            attestation_at: seconds(paths.attestation_at()),
            dating_at: seconds(paths.attestation_dating_at()),
            up: Choice::read(&paths.choice()) == Choice::Up,
        })
    }

    /// The node a directory holds, checked against `written` where there is one.
    fn assemble_node(
        record: Record,
        paths: Paths,
        keys: &dyn crate::keys::Keys,
        written: Option<&crate::checkpoint::Checkpoint>,
    ) -> core::result::Result<Network, (crate::control::Trouble, String)> {
        use crate::control::Trouble;

        if !paths.identity().exists() {
            return Err((Trouble::NoIdentity, "no identity file in that directory".to_owned()));
        }
        let identity = match keys.identity(&paths) {
            Ok(identity) => Arc::new(identity),
            // Never answered by making a new one: an identity that exists and will
            // not open is a reason to stop, which `keys` owes and this respects.
            Err(cause) => return Err((Trouble::IdentityWillNotOpen, cause.to_string())),
        };
        if !paths.roster().exists() {
            // A light member holds no roster: what it holds is beside the
            // identity instead — believed only as the checkpoint names it.
            if let Some(written) = written {
                let kept = crate::checkpoint::file_hash(&paths.light());
                if !kept.is_some_and(|hash| written.allows_light(&hash)) {
                    return Err((
                        Trouble::ChangedOutside,
                        "what it keeps as a light member is not what its checkpoint names"
                            .to_owned(),
                    ));
                }
            }
            return match Node::from_light(identity, &paths) {
                Ok(Some(node)) => Ok(Network::new(record, paths, node)),
                Ok(None) => {
                    Err((Trouble::NoRoster, "no roster file beside that identity".to_owned()))
                }
                Err(cause) => Err((Trouble::RosterRefused, cause.to_string())),
            };
        }
        match Node::from_log(
            identity,
            crate::state::Log::at(paths.roster()),
            crate::state::read_snapshot(&paths),
            crate::state::read_attestation(&paths),
            crate::state::read_dating_attestation(&paths),
        ) {
            Ok(Some(node)) => {
                if let Some(written) = written {
                    // The roster is the checkpoint's: the same network, a base
                    // it names, and every head it names still held.
                    let agrees = node.with_roster_now(|roster| {
                        let network = roster.state().ok().map(|state| state.network);
                        let base =
                            roster.dag().base_snapshot().map(|snapshot| snapshot.body().root);
                        network.is_some_and(|network| written.names(&network))
                            && written.allows_base(base.as_ref())
                            && !node.base_tampered()
                            && written.heads_survive(|head| roster.dag().contains(head))
                    });
                    if agrees != Some(true) {
                        return Err((
                            Trouble::ChangedOutside,
                            "its roster is not the one its checkpoint names".to_owned(),
                        ));
                    }
                }
                Ok(Network::new(record, paths, node))
            }
            Ok(None) => Err((
                Trouble::RosterProvesNothing,
                "the log derives no network this device is named in".to_owned(),
            )),
            Err(crate::error::Error::State { path, cause }) if path == paths.base_store() => {
                Err((Trouble::ChangedOutside, cause))
            }
            Err(cause) => Err((Trouble::RosterRefused, cause.to_string())),
        }
    }

    /// Starts the transport a node runs on: a light member's judges its peers
    /// by their evidence; a full member's by its state.
    ///
    /// Either way it is told how a light member catches up as a session opens:
    /// a light one, how to ask; a full one, what to answer.
    async fn start_transport(
        &self,
        node: &Arc<Node>,
        state: roster::state::RosterState,
    ) -> crate::Result<Arc<dyn transport::Transport>> {
        // Where to be reached is decided by the move as this device follows it.
        let state = node.followed(state).await;
        let transport = match node.light_binding() {
            Some((evidence, judge)) => {
                self.connectivity.start_light(node.identity(), state, evidence, judge).await?
            }
            None => self.connectivity.start(node.identity(), state).await?,
        };
        match node.catching_up() {
            Some(catching) => transport.catch_up_by(catching),
            None => transport.serve_roots(node.roots_source()),
        }
        Ok(transport)
    }

    /// Builds a network's node again from what its directory keeps — after a
    /// change of mode — and brings it back up where it was up.
    async fn rebuild(&self, network: &Arc<Network>) {
        let was_up = network.running().await;
        if was_up {
            let _lowered = Box::pin(self.lower(network, Stop::Everything)).await;
        }
        // Checked like any start, and never trusted once: this machine's key
        // already vouched for what is here.
        let integrity =
            self.machine.as_ref().map(|key| crate::checkpoint::Integrity { key: Arc::clone(key) });
        let rebuilt = Self::assemble(
            network.record.clone(),
            network.paths.clone(),
            self.keys.as_ref(),
            integrity.as_ref(),
        );
        let Ok(rebuilt) = rebuilt else { return };
        let rebuilt = Arc::new(rebuilt);
        self.networks.lock().await.insert(network.label().clone(), Arc::clone(&rebuilt));
        if was_up {
            let _raised = Box::pin(self.raise(&rebuilt)).await;
        }
    }

    /// Where this device's networks live.
    #[must_use]
    pub const fn home(&self) -> &Home {
        &self.home
    }

    /// Every network this device holds, in label order.
    pub async fn all(&self) -> Vec<Arc<Network>> {
        self.networks.lock().await.values().map(Arc::clone).collect()
    }

    /// The networks this device could not carry.
    #[must_use]
    pub async fn broken(&self) -> Vec<Broken> {
        self.broken.lock().await.clone()
    }

    /// The network kept under a label.
    ///
    /// # Errors
    ///
    /// When this device holds no network by that name.
    pub async fn named(&self, label: &Label) -> Result<Arc<Network>> {
        self.networks
            .lock()
            .await
            .get(label)
            .map(Arc::clone)
            .ok_or_else(|| Error::NoSuchNetwork { label: label.to_string() })
    }

    /// The network a command with no name must have meant.
    ///
    /// One network needs no naming. Several do, and picking one would be the
    /// daemon deciding something only the person can: `down` against the wrong
    /// network cuts somebody off from their own house in order to switch off a
    /// client's.
    ///
    /// # Errors
    ///
    /// When this device holds no network, or holds more than one.
    pub async fn only(&self) -> Result<Arc<Network>> {
        let networks = self.networks.lock().await;
        let mut held = networks.values();
        match (held.next(), held.next()) {
            (None, _) => Err(Error::NoNetwork),
            (Some(one), None) => Ok(Arc::clone(one)),
            (Some(_), Some(_)) => {
                Err(Error::WhichNetwork { held: networks.keys().map(Label::to_string).collect() })
            }
        }
    }

    /// The network a command named, or the only one if it named none.
    ///
    /// # Errors
    ///
    /// When the name is not held, or none was given and more than one could have
    /// been meant.
    pub async fn which(&self, label: Option<&Label>) -> Result<Arc<Network>> {
        match label {
            Some(label) => self.named(label).await,
            None => self.only().await,
        }
    }

    /// The node underneath, when exactly one network could be meant.
    #[must_use]
    pub async fn node(&self) -> Option<Arc<Node>> {
        self.only().await.ok().map(|network| Arc::clone(network.node()))
    }

    /// Whether this device holds any network at all.
    pub async fn has_network(&self) -> bool {
        !self.networks.lock().await.is_empty()
    }

    /// The label a command carried, checked.
    ///
    /// A name that cannot be a label is refused here rather than looked up and
    /// reported as absent: "there is no network called `../../etc`" would be a
    /// true sentence and the wrong one.
    fn wanted(network: Option<String>) -> Result<Option<Label>> {
        network.map(|text| Label::new(&text)).transpose()
    }

    /// Refuses a suffix that overlaps one this device already holds.
    ///
    /// Not equality: a resolution rule captures everything beneath its suffix, so
    /// a network under another's suffix would have one resolver answering for
    /// names that belong to the other. The refusal names the network that holds
    /// the overlapping suffix, because the person has to decide between them and
    /// cannot without knowing which.
    async fn namespace_free(&self, suffix: &str) -> core::result::Result<(), Outcome> {
        for network in self.all().await {
            let Ok(state) = network.node().state().await else { continue };
            if crate::rule::overlapping(suffix, &state.params.suffix) {
                return Err(Outcome::Failed {
                    message: format!(
                        "`{suffix}` overlaps `{held}`, which the network called `{label}` on \
                         this device already answers for. Two networks whose names sit under \
                         one another would have one resolver answering for the other's \
                         devices.",
                        held = state.params.suffix,
                        label = network.label(),
                    ),
                    left_behind: Vec::new(),
                });
            }
        }
        Ok(())
    }

    /// Refuses a label this device already keeps a network under.
    async fn free(&self, label: &Label) -> core::result::Result<(), Outcome> {
        if self.networks.lock().await.contains_key(label) {
            return Err(Outcome::Failed {
                message: format!(
                    "this device already holds a network called `{label}`. Choose another name \
                     for this one — the name is how you tell them apart on this machine, and it \
                     is yours to pick."
                ),
                left_behind: Vec::new(),
            });
        }
        Ok(())
    }

    /// Whether the person has asked the daemon to stop.
    pub async fn is_stopping(&self) -> bool {
        *self.stopping.lock().await
    }

    /// Whether any network this device holds is up.
    ///
    /// What one icon can honestly say about several networks. Reading the only
    /// network instead would say "down" on a device holding two that are both
    /// carrying traffic — and the README is emphatic that an icon saying the
    /// network is off while it is on is worse than no icon at all.
    pub async fn anything_up(&self) -> Tunnel {
        for network in self.all().await {
            if network.tunnel().await == Tunnel::Up {
                return Tunnel::Up;
            }
        }
        Tunnel::Down
    }

    /// Whether the tunnel of the only network is up.
    ///
    /// A device holding several has no single answer, and a device holding none
    /// has nothing to be up. Both read as down, which is what a caller with no
    /// network in mind can act on; a caller that means one asks the network.
    pub async fn tunnel(&self) -> Tunnel {
        match self.only().await {
            Ok(network) => network.tunnel().await,
            Err(_) => Tunnel::Down,
        }
    }

    /// Removes anything an earlier run left behind.
    ///
    /// # Errors
    ///
    /// When a leftover was found and would not go.
    pub async fn sweep(&self) -> Result<bool> {
        self.lifecycle.sweep().await
    }

    /// Brings the tunnel up and records that the person chose it.
    ///
    /// # Errors
    ///
    /// When any step fails. The error names the step and what is still installed.
    pub async fn bring_up(&self, which: Option<&Label>) -> Result<()> {
        let network = self.which(which).await?;
        self.raise(&network).await
    }

    /// Brings one network's tunnel up.
    ///
    /// # Errors
    ///
    /// When any step fails. The error names the step and what is still installed.
    async fn raise(&self, network: &Arc<Network>) -> Result<()> {
        if network.running().await {
            return Ok(());
        }
        // Refused before anything is installed: there is no address, prefix or
        // suffix to install, because all three come from signed parameters that
        // do not exist yet.
        let node = Arc::clone(network.node());
        let state = node.state().await.map_err(|cause| Error::Parameters {
            cause: format!("the roster does not describe a network: {cause}"),
        })?;

        let Some(resolver) = Self::own_address(&node, &state) else {
            // Revoked: its transport alone, so that a voiding of the revocation
            // reaches it (offline-founder design §22).
            if Self::revoked_standing(network).await {
                return self.raise_revoked(network, state).await;
            }
            return Err(Error::Parameters {
                cause: "this device has no address on its own network".to_owned(),
            });
        };

        // Two networks up in one block would answer for the same addresses, and
        // services that pass addresses to each other would reach the wrong
        // device: the other network is named and asked down first, before
        // anything is installed (`scalable-membership` 19.6).
        let block = state.params.ipv4_range();
        for other in self.all().await {
            if Arc::ptr_eq(&other, network) || other.up.lock().await.is_none() {
                continue;
            }
            let Ok(theirs) = other.node().state().await else { continue };
            let theirs = theirs.params.ipv4_range();
            let taken = crate::conflicts::OtherNetwork {
                label: other.label().to_string(),
                own: None,
                block: Some(theirs),
            };
            if !crate::conflicts::overlapping(network.label().as_str(), block, &[taken]).is_empty()
            {
                return Err(Error::Parameters {
                    cause: format!(
                        "`{}` holds its IPv4 addresses in {block}, which overlaps {theirs}, the \
                         block of `{}`, up here. Take `{}` down first (peerfectly down {}), or \
                         move one of the two to another block (peerfectly ipv4 block)",
                        network.label(),
                        other.label(),
                        other.label(),
                        other.label()
                    ),
                });
            }
        }

        // Not over a domain this machine already sends elsewhere (F-26).
        let taken = self.names_taken_from(&state.params.suffix, &BTreeSet::new());
        let (installed, device) = self
            .lifecycle
            .up_with(network.label().as_str(), &state, resolver, taken.is_none())
            .await?;
        network.withhold_names(taken, network.node()).await;

        // The device makes the tunnel up, and the transport makes the node
        // reachable. Both start here and nowhere earlier: §2.6c means nothing
        // may reach infrastructure until the person asks for it.
        node.gateway().attach(device).await;

        let state = node.followed(state).await;
        let plan = RelayPlan::of(&state.params, crate::clock::now_ms());
        match self.start_transport(&node, state).await {
            Ok(transport) => {
                node.started(transport).await;
                *network.plan.lock().await = Some(plan);
            }
            Err(failure) => {
                // Undo the machine changes rather than leaving a tunnel that
                // carries nothing: a half-up network is worse than a down one,
                // because it looks up.
                node.gateway().detach().await;
                let _undone = self.lifecycle.down(&installed).await;
                return Err(failure);
            }
        }

        // Now drive it. A node with a transport and nobody reading from it is a
        // node that accepts connections and ignores them.
        let mut driving = vec![
            tokio::spawn(Arc::clone(&node).accept_forever()),
            tokio::spawn(Arc::clone(&node).carry_forever()),
        ];

        // Dialling repeats: a peer that is switched off now may be on later, and
        // there is no event that says so.
        //
        // The re-offer repeats with it. Full reconciliation happens only when a
        // session opens; after that an operation travels as a single push, and a
        // push whose send fails is recorded as a fault and abandoned. So two
        // devices that stay connected for hours, one of which lost a push, stayed
        // divergent until something dropped the session. `offer_to_everyone` was
        // written for exactly this and had no caller for as long as it existed —
        // it is `pub` in a library, so nothing warned.
        let schedule = node.schedule();
        //
        // Once on the way up, which is how a device that was off learns what it
        // missed, and then every hour as the safety net for a push that was lost.
        // Only neighbours and open sessions: a member is never dialled for being
        // in the roster.
        let dialling = Arc::clone(&node);
        driving.push(tokio::spawn(async move {
            loop {
                dialling.reconcile_with_neighbours().await;
                tokio::time::sleep(schedule.sync).await;
            }
        }));

        // Every admission reaches the neighbours with no open session, a short
        // pause after the first of a burst.
        driving.push(tokio::spawn(Arc::clone(&node).spread_forever()));
        driving.push(tokio::spawn(Arc::clone(&node).keep_up_forever()));

        // A session nothing uses is closed, but one with a light member
        // (`node::held_open`); the next packet that needs it opens it again.
        // Checked every minute: the idle period is ten, so a session lives at
        // most a minute past it.
        let sweeping = Arc::clone(&node);
        driving.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(core::time::Duration::from_secs(60)).await;
                sweeping.close_idle(schedule.idle).await;
            }
        }));

        // The paths a relay does not provide: the local network, and the
        // addresses cached from when it was. §2.9 puts both before the relay,
        // and both are sockets — so they start here, with the tunnel, and stop
        // with it. §2.6c is kept by there being nothing
        // left running rather than by a flag.
        let discovery = Arc::new(
            crate::discovery::Discovery::resume_with(
                Arc::clone(&node),
                crate::endpoints::Endpoints::at(network.paths.endpoints()),
                // The adapter just created, so discovery never announces into
                // the tunnel it is trying to find peers for.
                Some(installed.interface()),
                Arc::clone(&self.interfaces),
            )
            .await,
        );
        driving.push(tokio::spawn(Arc::clone(&discovery).announce_forever()));
        driving.push(tokio::spawn(Arc::clone(&discovery).listen_forever()));
        driving.push(tokio::spawn(discovery.hint_forever()));

        *network.driving.lock().await = driving;

        // Names last, because it binds to the address the adapter was just
        // given. A tunnel whose names do not resolve is a tunnel a person cannot
        // use, so this failing undoes the rest rather than being reported and
        // shrugged off.
        match self.resolving.start(resolver, Arc::clone(&node)).await {
            Ok(answering) => *network.answering.lock().await = Some(answering),
            Err(failure) => {
                network.stop_driving().await;
                node.stopped().await;
                node.gateway().detach().await;
                let _undone = self.lifecycle.down(&installed).await;
                return Err(failure);
            }
        }

        *network.up.lock().await = Some(installed);
        Self::knew(network).await;

        self.watch_standing(network).await;

        // A roster change while up can move IPv4 routes: a device admitted gains
        // one, a device revoked loses one. The node signals it; this passes it on.
        let mut holdings = node.ipv4_holdings();
        let wake = Arc::clone(&self.reconciling);
        network.driving.lock().await.push(tokio::spawn(async move {
            while holdings.changed().await.is_ok() {
                wake.notify_one();
            }
        }));
        // IPv4 routes and this device's IPv4 address, for this network and for
        // any other whose peers a new network's addresses now conflict with.
        self.reconcile().await;

        // Recorded after it worked, not before. A choice written first would
        // bring the tunnel up on the next start after a failure that had left
        // the person with it down.
        Choice::Up.write(&network.paths.choice())?;
        Self::keep_checkpoint(network, true).await;
        Ok(())
    }

    /// Whether this device is revoked in `network`: its roster does not name
    /// it, and holds its revocation or a notice of it.
    async fn revoked_standing(network: &Arc<Network>) -> bool {
        network.node().revoked_in_roster().await
            || network.paths.root().join(REVOCATION_NOTICE).exists()
    }

    /// Brings a network up in the revoked standing: its transport alone, with
    /// no tunnel and no address, carrying the roster and nothing else
    /// (offline-founder design §22).
    ///
    /// It dials the full members it knew once now and again when the machine
    /// changes network, and at no other time: a member holding its revocation
    /// answers with it, one that no longer does lets it in, and its roster
    /// naming it again brings it up as a member.
    async fn raise_revoked(
        &self,
        network: &Arc<Network>,
        state: roster::state::RosterState,
    ) -> Result<()> {
        let node = Arc::clone(network.node());
        let state = node.followed(state).await;
        let plan = RelayPlan::of(&state.params, crate::clock::now_ms());
        let transport = self.start_transport(&node, state).await?;
        node.started(transport).await;
        *network.plan.lock().await = Some(plan);
        let dialling = Arc::clone(&node);
        *network.driving.lock().await = vec![
            tokio::spawn(Arc::clone(&node).accept_forever()),
            tokio::spawn(async move { dialling.reconcile_with_neighbours().await }),
        ];
        *network.revoked_up.lock().await = true;
        self.watch_standing(network).await;
        node.record(
            crate::node::Severity::Event,
            "membership",
            "up as revoked: no tunnel, and only the roster is carried, so that the device comes \
             back by itself if its revocation is voided",
        )
        .await;
        Choice::Up.write(&network.paths.choice())?;
        Self::keep_checkpoint(network, true).await;
        Ok(())
    }

    /// Wakes the reconciliation whenever this device's standing in `network`
    /// may have changed, for as long as the network runs.
    async fn watch_standing(&self, network: &Arc<Network>) {
        let standing = network.node().standing();
        let wake = Arc::clone(&self.reconciling);
        network.driving.lock().await.push(tokio::spawn(async move {
            loop {
                standing.notified().await;
                wake.notify_one();
            }
        }));
    }

    /// Brings each network that runs in line with its standing: up as a
    /// member where its roster names this device, as revoked where it does
    /// not and holds its revocation (offline-founder design §22). A network
    /// the person has down stays down.
    async fn follow_standings(&self) {
        for network in self.all().await {
            let as_member = network.up.lock().await.is_some();
            let as_revoked = *network.revoked_up.lock().await;
            if !as_member && !as_revoked {
                continue;
            }
            let named = network.node().state().await.is_ok_and(|state| {
                state.devices.contains_key(&network.node().identity().device_id())
            });
            let changed =
                if as_member { !named && Self::revoked_standing(&network).await } else { named };
            if !changed {
                continue;
            }
            let _lowered = self.lower(&network, Stop::Standing).await;
            if let Err(cause) = self.raise(&network).await {
                network
                    .node()
                    .record(crate::node::Severity::Problem, "tunnel", cause.to_string())
                    .await;
            }
        }
    }

    /// Takes one network's tunnel down and records that the person chose it.
    ///
    /// Every other network this device holds is untouched: its address, its
    /// route, its resolution rule and its sessions are not consulted, let alone
    /// removed. A person switching off the network for one client has not asked
    /// to be cut off from their own house.
    ///
    /// # Errors
    ///
    /// When something could not be removed. The error names what is still there.
    pub async fn take_down(&self, which: Option<&Label>) -> Result<()> {
        // A device holding nothing has nothing to take down, and saying so as a
        // refusal would make a daemon that had never joined one that cannot be
        // stopped cleanly. Down is what a person asked for and down is what they
        // have. Naming a network that is not held is still a refusal: that is a
        // person expecting something to happen somewhere it cannot.
        if which.is_none() && !self.has_network().await {
            return Ok(());
        }
        self.lower(&self.which(which).await?, Stop::Chosen).await
    }

    /// Takes every network down, for a daemon that is stopping.
    ///
    /// Reports the first failure and still attempts the rest: stopping with one
    /// network's routes left behind is bad, and stopping with three networks'
    /// left behind because the first would not go is worse.
    ///
    /// What each network was last chosen to be is kept. Stopping is not a choice
    /// about any one network: a machine shutting down, or a phone's tile turning
    /// everything off, has not asked for the network the person left on to be off
    /// the next time it starts or is restored. Recording `Down` here made every
    /// orderly stop overwrite the choice the start is obliged to restore.
    ///
    /// # Errors
    ///
    /// When a network would not come down. The error names what is still there.
    pub async fn take_all_down(&self) -> Result<()> {
        tracing::info!("stopping");
        let mut refused = Ok(());
        for network in self.all().await {
            let outcome = self.lower(&network, Stop::Everything).await;
            if refused.is_ok() {
                refused = outcome;
            }
        }
        match &refused {
            Ok(()) => tracing::info!("stopped"),
            Err(cause) => {
                tracing::warn!(cause = %crate::logging::scrubbed(&cause.to_string()), "stopped, with something left behind")
            }
        }
        refused
    }

    /// Takes one network down, recording it as the person's choice when it was one.
    async fn lower(&self, network: &Arc<Network>, stop: Stop) -> Result<()> {
        let installed = network.up.lock().await.take();
        *network.revoked_up.lock().await = false;
        // Nothing running, so nothing for a relay change to rebuild.
        network.plan.lock().await.take();

        // The resolver first: it listens on an address the adapter is about to
        // lose, and a socket outliving its address is a socket nothing can reach
        // and nothing will close.
        network.answering.lock().await.take();
        network.stop_driving().await;

        // Then the transport. Everything after this is local, so from here on the
        // daemon reaches nothing for this network — which is what a packet
        // capture during shutdown should show.
        //
        // Taking down what is already down stays the success it has always been:
        // `take_down` is what shutdown runs, and a daemon that refused to stop
        // because a network was already off would be one that cannot be stopped
        // cleanly.
        network.node().stopped().await;
        network.node().gateway().detach().await;

        let outcome = match &installed {
            Some(up) => self.lifecycle.down(up).await,
            None => Ok(()),
        };
        // What it knew was current until now, and is last known from here on.
        if installed.is_some() {
            Self::knew(network).await;
            // Nothing is routed while down, so nothing is withheld from a route;
            // and a peer elsewhere that conflicted with this network no longer
            // does.
            network.node().set_withheld(Vec::new());
            self.reconcile().await;
        }

        if stop == Stop::Chosen {
            Choice::Down.write(&network.paths.choice())?;
        }
        // Vouched for at once: a person's choice, or the daemon stopping.
        Self::keep_checkpoint(network, true).await;
        outcome
    }

    /// Closes a network already lowered and out of the map, so that its files
    /// can be copied and moved: its checkpoint written once more, its node
    /// closed, and its stores let go of, whoever still holds them
    /// (`recovery-repairs` design §1). Windows will not copy or remove a file
    /// a process holds open, and elsewhere a database copied while it is open
    /// is torn.
    async fn close_network(network: &Arc<Network>) {
        Self::keep_checkpoint(network, true).await;
        network.node().close().await;
        let paths = network.paths.clone();
        let _closed = tokio::task::spawn_blocking(move || crate::state::close_stores(&paths)).await;
    }

    /// Notes that a network knew things for certain until this moment.
    ///
    /// Written to disk as well, best effort: failing to record a time is not a
    /// reason to refuse bringing a network up or down.
    async fn knew(network: &Network) {
        let now = SystemTime::now();
        *network.known_at.lock().await = now;
        let _recorded = crate::state::write_known(&network.paths.known(), now);
    }

    /// Brings every network that is up in line with what its IPv4 routes should
    /// be now.
    ///
    /// Decides, in label order, which peers each network withholds on this
    /// device — against this device's interfaces, the network's relay, and
    /// every other network that is up — then hands each network's
    /// plan to the lifecycle. Idempotent: a network whose plan has not changed
    /// has nothing added or removed.
    ///
    /// Failures are recorded on the network's node rather than returned. A host
    /// route that would not go in leaves that one peer unreachable over IPv4; it
    /// is not a reason to take a network down.
    pub async fn reconcile(&self) {
        // A node that changed mode is built again from what it now keeps, and
        // brought back up where it was up.
        for network in self.all().await {
            if network.node().mode_switched() {
                self.rebuild(&network).await;
            }
        }
        // After the rebuilds, which take networks down and reconcile in turn.
        let _one_at_a_time = self.reconciliation.lock().await;

        struct Gathered {
            network: Arc<Network>,
            state: roster::state::RosterState,
            interface: crate::routes::Interface,
            own: Ipv6Addr,
            /// This device's own IPv4 address there, if it holds one: read from
            /// its own leaf, never from a walk over the members.
            own_ipv4: Option<std::net::Ipv4Addr>,
        }

        // Before the rest: an admin attesting to what its networks say is how
        // every other device stays able to confirm its own roster, and it reaches
        // nothing to do it.
        for network in self.all().await {
            // The attestation first, because it is the one that decides
            // freshness and the one a phone can produce with nobody present.
            network.node().keep_fresh().await;
            network.node().attest_unattended().await;
        }

        let mut gathered = Vec::new();
        for network in self.all().await {
            let Some((interface, own)) =
                network.up.lock().await.as_ref().map(|up| (up.interface(), up.address()))
            else {
                continue;
            };
            let node = network.node();
            let Ok(state) = node.state().await else {
                continue;
            };
            // From the state the block is read from, never the node's holdings,
            // which follow the state a moment later: just after a move the two
            // would name different blocks.
            let own_ipv4 = tunnel::Ipv4Holdings::of_state(&state).of(&node.identity().device_id());
            gathered.push(Gathered {
                network: Arc::clone(&network),
                state,
                interface,
                own,
                own_ipv4,
            });
        }

        // This daemon's own adapters are not the machine's networks: this
        // device's own address on one of them is not a conflict with itself.
        let adapters: Vec<u32> = gathered.iter().map(|each| each.interface.index()).collect();
        let local: Vec<crate::connectivity::LocalInterface> = self
            .local_interfaces()
            .into_iter()
            .filter(|interface| !adapters.contains(&interface.index))
            .collect();

        let others: Vec<crate::conflicts::OtherNetwork> = gathered
            .iter()
            .map(|each| crate::conflicts::OtherNetwork {
                label: each.network.label().to_string(),
                own: each.own_ipv4,
                block: Some(each.state.params.ipv4_range()),
            })
            .collect();

        // Each network's block less its holes: two routes a network, its prefix
        // and its block, whatever its size, and a few more around a hole.
        let mut served: Vec<transport::Range> = Vec::new();
        for each in &gathered {
            let label = each.network.label().to_string();
            let block = each.state.params.ipv4_range();
            let infrastructure =
                crate::conflicts::Infrastructure::literal(each.state.params.relay.as_deref());
            let excluded = crate::conflicts::Excluded {
                here: crate::state::excluded_here(each.network.paths.root()),
                everywhere: each.state.params.excluded.clone(),
            };
            let holes = crate::conflicts::holes_excluding(
                &label,
                block,
                &local,
                &infrastructure,
                &others,
                &excluded,
            );
            let own_ipv4 =
                each.own_ipv4.filter(|at| crate::conflicts::withheld_by(&holes, *at).is_none());

            // What this network's tunnel actually carries, for the loop check
            // below: a part of the block that is a hole has no route into the
            // adapter, so a path to it is an ordinary path.
            served.extend(crate::routes::served(
                &each.state.params,
                own_ipv4,
                &crate::conflicts::routed(block, &holes),
            ));

            let node = each.network.node();
            let plan = match crate::routes::Plan::wanted(
                &each.state.params,
                each.interface,
                Some(each.own),
                own_ipv4,
                Some(&holes),
            ) {
                Ok(plan) => plan,
                Err(failure) => {
                    node.record(crate::node::Severity::Problem, "routes", failure.to_string())
                        .await;
                    continue;
                }
            };
            node.set_withheld(holes);
            // The suffix, against the domains this machine sends elsewhere now:
            // a VPN that came up after the network takes its names back.
            let own: BTreeSet<u32> = adapters.iter().copied().collect();
            let taken = self.names_taken_from(&each.state.params.suffix, &own);
            let mut up = each.network.up.lock().await;
            if let Some(up) = up.as_mut() {
                if let Err(failure) = self.lifecycle.reconcile(up, &plan).await {
                    node.record(crate::node::Severity::Problem, "routes", failure.to_string())
                        .await;
                }
                if let Err(failure) = self.lifecycle.keep_rule(up, taken.is_none()).await {
                    node.record(crate::node::Severity::Problem, "names", failure.to_string()).await;
                }
            }
            drop(up);
            each.network.withhold_names(taken, node).await;
        }

        // Every network's connectivity layer is told what every tunnel of this
        // device carries — not only its own. A path through *any* of them is this
        // machine's traffic asked to travel over a tunnel this machine carries,
        // and a device holding three networks must refuse a path through all
        // three. Told after the loop, because a later network's addresses are as
        // much a loop for an earlier one as its own are.
        for each in &gathered {
            if let Some(transport) = each.network.node().transport().await {
                transport.avoid(&served);
            }
        }
    }

    /// Reconciles whenever something may have moved, for as long as the daemon
    /// runs.
    ///
    /// Woken by a roster change on a network that is up, and every few seconds
    /// to look at this device's interfaces: a machine that moves to another
    /// Wi-Fi may have a peer that did not conflict before and does now.
    pub async fn reconcile_forever(self: Arc<Self>) {
        // The invites' dialling lives as long as this does, and so do the joins.
        tokio::spawn(Arc::clone(&self).dial_invites_forever());
        tokio::spawn(Arc::clone(&self).joins_forever());
        // In index order: the platform lists the same interfaces in a different
        // order from one call to the next, and compared as listed they read as a
        // change every few seconds — which, since a change of network makes a
        // device catch up with its neighbours, kept every session busy for ever.
        //
        // And without this daemon's own tunnels. They are not a network the
        // device is on: one appearing as a network comes up was told as a
        // change of network, and the layer stopped trusting the direct paths it
        // had just found, which with no relay to fall back on lost the LAN
        // (`convesso-reach` 9.2).
        //
        // And without their routes, which decide holes and not whether the
        // device is on another network: a VPN adding a route is a hole to
        // leave, not a reason for every session to look for new paths.
        let listed = |own: &BTreeSet<u32>| {
            let mut interfaces = self.local_interfaces();
            interfaces.retain(|interface| !own.contains(&interface.index));
            interfaces.sort_by_key(|interface| interface.index);
            interfaces
        };
        let without_routes = |mut interfaces: Vec<crate::connectivity::LocalInterface>| {
            for interface in &mut interfaces {
                interface.routes.clear();
            }
            interfaces
        };
        let mut seen_whole = listed(&self.own_adapters().await);
        let mut seen = without_routes(seen_whole.clone());
        let mut settling = crate::schedule::Settling::new(seen.clone());
        loop {
            let (woken, told) = tokio::select! {
                () = self.reconciling.notified() => (true, false),
                // A check, as the timer's: the interfaces are read now.
                () = self.interfaces_moved.notified() => (false, true),
                () = tokio::time::sleep(crate::limits::NETWORK_CHECK) => (false, false),
            };
            // Where the platform tells of every change, the timer's wake reads
            // nothing: the interfaces are read when it tells (F-26).
            let woken = woken || (!told && self.notified.load(std::sync::atomic::Ordering::SeqCst));
            // Every wake, notified or not: a roster change can move a relay, and
            // a move ends with nothing arriving to say so — this tick is what
            // notices, within one interval of the end.
            self.follow_relays().await;
            // A demoted device's signing key, once its demotion is settled.
            self.settle_demotions().await;
            // What this device heard of its own revocation (offline-founder
            // design §16), and the standing each network runs in (§22).
            self.be_told().await;
            self.follow_standings().await;
            // And what changed is vouched for, grouped.
            self.keep_checkpoints(false).await;
            if !woken {
                self.keep_ipv4_addresses().await;
                let whole = listed(&self.own_adapters().await);
                let now = without_routes(whole.clone());
                // Catching up waits for a change that holds; reconciling below
                // follows every change at once, since it contacts nobody.
                if settling.observe(now.clone()) {
                    self.catch_up_after_moving().await;
                }
                // A change of routes alone is reconciled, for its holes, and
                // told to nobody.
                let routes_moved = whole != seen_whole;
                seen_whole = whole;
                if now == seen {
                    if routes_moved {
                        self.reconcile().await;
                    }
                    continue;
                }
                // At once, not once it has settled: a device that changed
                // network is unreachable until its connectivity layer stops
                // waiting on the one it left. A change that undoes itself costs
                // a relay link replaced, a few hundred bytes.
                //
                // Not while there is no network at all. A phone leaving Wi-Fi
                // lists nothing for a moment before its mobile network appears,
                // 155 ms later on 2026-10-19 (Android `VERIFICATION.md`, C3); a
                // relay link tried then has nothing to carry it. The next
                // change, to a network that is there, is told instead.
                if carries_traffic(&now) {
                    self.network_changed().await;
                }
                seen = now;
            }
            self.reconcile().await;
        }
    }

    /// Gives each adapter that is up its IPv4 address back where the machine
    /// says it lost it, and says so in the log and the network's events.
    async fn keep_ipv4_addresses(&self) {
        for network in self.all().await {
            let up = network.up.lock().await;
            let Some(up) = up.as_ref() else { continue };
            match self.lifecycle.keep_ipv4(up).await {
                Ok(false) => {}
                Ok(true) => {
                    let said = format!(
                        "this device's IPv4 address {} was gone from the adapter, and was given back",
                        up.ipv4().map_or_else(String::new, |address| address.to_string())
                    );
                    network.node().record(crate::node::Severity::Event, "routes", said).await;
                }
                Err(failure) => {
                    network
                        .node()
                        .record(crate::node::Severity::Problem, "routes", failure.to_string())
                        .await;
                }
            }
        }
    }

    /// The interfaces this daemon's own tunnels are, by index.
    async fn own_adapters(&self) -> BTreeSet<u32> {
        let mut own = BTreeSet::new();
        for network in self.all().await {
            if let Some(up) = network.up.lock().await.as_ref() {
                own.insert(up.interface().index());
            }
        }
        own
    }

    /// Says the device's network may have changed: the interfaces are read at
    /// once, and a change is passed on to every network's connectivity layer.
    ///
    /// For a platform that is told by the system, as Android is, so that a phone
    /// leaving Wi-Fi is not left waiting for the next check. Nothing happens if
    /// the interfaces turn out the same.
    pub fn interfaces_may_have_changed(&self) {
        if let Ok(mut local) = self.local.lock() {
            *local = None;
        }
        self.interfaces_moved.notify_one();
    }

    /// Says the platform will tell of every change to this machine's
    /// interfaces, addresses and routes, by [`Self::interfaces_may_have_changed`]
    /// (F-26): from now on they are read when it does, and not every second.
    ///
    /// For a platform that subscribed to the system's own notifications. One
    /// that could not keeps the periodic read, which is the default.
    pub fn changes_are_notified(&self) {
        self.notified.store(true, std::sync::atomic::Ordering::SeqCst);
        self.interfaces_may_have_changed();
    }

    /// The domain this machine sends somewhere else that `suffix` would take,
    /// leaving out those of this daemon's own adapters (`own`).
    fn names_taken_from(
        &self,
        suffix: &str,
        own: &BTreeSet<u32>,
    ) -> Option<crate::connectivity::RoutedDomain> {
        let routed: Vec<crate::connectivity::RoutedDomain> = self
            .interfaces
            .routed_domains()
            .into_iter()
            .filter(|domain| domain.interface.is_none_or(|index| !own.contains(&index)))
            .collect();
        crate::connectivity::suffix_conflict(suffix, &routed).cloned()
    }

    /// This machine's interfaces and their routes: read now, or, while changes
    /// are notified, as last read since the last notification.
    fn local_interfaces(&self) -> Vec<crate::connectivity::LocalInterface> {
        if !self.notified.load(std::sync::atomic::Ordering::SeqCst) {
            return self.interfaces.list();
        }
        if let Ok(local) = self.local.lock()
            && let Some(held) = local.as_ref()
        {
            return held.clone();
        }
        let read = self.interfaces.list();
        if let Ok(mut local) = self.local.lock() {
            *local = Some(read.clone());
        }
        read
    }

    /// Tells the connectivity layer of every network that is up that this
    /// machine's network changed.
    async fn network_changed(&self) {
        for network in self.all().await {
            if let Some(transport) = network.node().transport().await {
                transport.network_changed().await;
            }
        }
    }

    /// Catches up with the neighbours of every network that is up, once a change
    /// in this device's interfaces has held.
    ///
    /// A device that moved network may have missed pushes while it moved: it
    /// catches up now, not at the next hour. Not on a change that undoes itself
    /// within seconds, which lost no push: catching up on those opened a session
    /// with every neighbour, kept for ten minutes each time ([`Settling`]).
    /// Only networks that are up: one that is down reaches nothing, by design.
    ///
    /// [`Settling`]: crate::schedule::Settling
    async fn catch_up_after_moving(&self) {
        tracing::info!("the machine's interfaces changed");
        for network in self.all().await {
            let node = Arc::clone(network.node());
            // A neighbour rested from the network this device left says
            // nothing about this one: it may have been this device that could
            // not reach anybody.
            node.moved();
            if node.transport().await.is_some() {
                tokio::spawn(async move { node.reconcile_with_neighbours().await });
            }
        }
    }

    /// Rebuilds the transport of every network that is up and whose relays are
    /// not what its parameters now ask for.
    ///
    /// A failure is recorded against that network and the old transport kept:
    /// a network on the relay it had is better than one on none.
    pub(crate) async fn follow_relays(&self) {
        let now = crate::clock::now_ms();
        for network in self.all().await {
            let Some(had) = network.plan.lock().await.clone() else { continue };
            let node = Arc::clone(network.node());
            let Ok(state) = node.state().await else { continue };
            let state = node.followed(state).await;
            let wanted = RelayPlan::of(&state.params, now);
            if wanted == had {
                continue;
            }
            if let Err(cause) = self.rebind(&network, state, wanted).await {
                node.record(crate::node::Severity::Problem, "relay", cause).await;
            }
        }
    }

    /// Replaces a network's transport with one built for `wanted`.
    ///
    /// **Only the transport.** The adapter, the routes and the resolution rule
    /// stay, so the tunnel is never down while a relay moves — a relay change is
    /// not a reason for a person's network to go dark. A network that is down is
    /// left alone: §2.6c gives it no licence to reach a relay, moving or not.
    async fn rebind(
        &self,
        network: &Arc<Network>,
        state: roster::state::RosterState,
        wanted: RelayPlan,
    ) -> Result<()> {
        if !network.running().await {
            return Ok(());
        }
        let node = Arc::clone(network.node());
        let transport = self.start_transport(&node, state).await?;
        node.replace_transport(transport).await;
        *network.plan.lock().await = Some(wanted);
        Ok(())
    }

    /// This device's address on its own network.
    fn own_address(node: &Node, state: &roster::state::RosterState) -> Option<Ipv6Addr> {
        let prefix = Prefix::from_parameter(&state.params.ula).ok()?;
        let me = node.identity().device_id();
        state.devices.contains_key(&me).then(|| tunnel::address_of(&me, &prefix))
    }

    /// Tries the members of the networks that are up and asked about, before a
    /// report on them is built. See [`Node::probe`].
    async fn probe(&self, label: Option<&Label>) {
        let asking = self.asking.lock().await.clone();
        for network in self.all().await {
            if label.is_some_and(|wanted| wanted != network.label())
                || !asking.is(crate::state::read_owner(&network.paths).as_deref())
            {
                continue;
            }
            let node = Arc::clone(network.node());
            if node.transport().await.is_some() {
                node.probe(crate::limits::PROBE_WITHIN, crate::limits::PROBE_AT_MOST).await;
            }
        }
    }

    /// How things stand, for every network this device holds.
    ///
    /// Each network is described on its own. Gathering peers, faults or
    /// outstanding operations across networks would attribute one network's
    /// trouble to another, and a person reading it would have no way to tell.
    pub async fn report(&self) -> Report {
        // **What is shown is bounded by whose it is.** Reading is allowed to
        // everybody precisely because of this: the authorisation table lets a
        // `Status` through from anyone, and what comes back is theirs.
        //
        // The ones that are not are counted rather than dropped. A machine that
        // showed nothing would read as a machine holding nothing, and the person
        // would go and found a second network beside one they cannot see.
        let asking = self.asking.lock().await.clone();
        let mut networks = Vec::new();
        let mut elsewhere = 0_usize;
        for network in self.all().await {
            if asking.is(crate::state::read_owner(&network.paths).as_deref()) {
                networks.push(self.describe(&network).await);
            } else {
                elsewhere = elsewhere.saturating_add(1);
            }
        }

        let unusable = self
            .broken()
            .await
            .iter()
            .map(|broken| crate::control::Unusable {
                label: broken.label.clone(),
                cause: broken.cause,
            })
            .collect();

        // No network at all is a state, not a failure. It looks identical to a
        // network that is down — no address, no peers, nothing installed — and
        // the remedies are opposites, so the report says which it is and what a
        // person does next.
        let note = networks.is_empty().then(|| match elsewhere {
            0 => Error::NoNetwork.to_string(),
            1 => "one network on this machine belongs to somebody else, and none to you".to_owned(),
            many => {
                format!("{many} networks on this machine belong to other people, and none to you")
            }
        });

        Report {
            networks,
            unusable,
            note,
            admin_refusal: self.keys.admin_refusal(),
            state_directory: self.state_named.clone(),
            // Only to whoever may cancel it: what somebody else began on this
            // machine is not this person's to read.
            waiting_on: if self.may_ask(&asking, &Command::Abandon).await.is_ok() {
                self.waiting_described().await
            } else {
                None
            },
            elsewhere,
            // The same question `may_ask` answers for `Command::Stop`, asked
            // once and handed back — rather than left for each surface to guess
            // at from its own token, which would be a second decision beside the
            // one that counts.
            may_stop_the_daemon: self.may_ask(&asking, &Command::Stop).await.is_ok(),
            // For offering only: whoever could, after confirming, is offered
            // the act, and the elevated process that asks for it is decided.
            could_stop_the_daemon: asking.could_act_on_the_machine(),
        }
    }

    /// Where this device keeps a network's signing key.
    ///
    /// Asked of the platform about this identity, never decided here: only the
    /// platform can tell a key store from a passphrase, and the default it gives
    /// reads the key rather than what the platform said it would do.
    fn custody_of(&self, node: &Node) -> crate::control::Custody {
        self.keys.custody_of(node.identity())
    }

    /// The name of a network's invite whose request waits for a person, if one
    /// does: what a phone notifies about.
    async fn arrived_in(&self, label: &Label) -> Option<String> {
        let network = self.named(label).await.ok()?;
        let invites = Self::invites_of(&network).await.ok()?;
        let now = crate::state::wall_seconds();
        invites
            .all()
            .iter()
            .find(|record| record.standing(now) == crate::invites::Standing::Requested)
            .map(|record| record.invited.name.clone())
    }

    /// What waits on a person, in words, or `None` when nothing does.
    async fn waiting_described(&self) -> Option<String> {
        let held = self.pending.lock().await;
        Some(match held.as_ref()? {
            Pending::Founding { label, .. } => {
                format!("the founding of `{label}`, waiting for its relay's key to be confirmed")
            }
            Pending::ChangingRelay { label, relay, .. } => format!(
                "the move of `{label}` to {}, waiting for that relay's key to be confirmed",
                crate::control::shown(relay)
            ),
        })
    }

    /// The refusal of an act begun while another waits on a person: what waits,
    /// and that it must be finished or cancelled first. `None` when nothing
    /// waits.
    async fn already_waiting(&self) -> Option<Outcome> {
        let what = self.waiting_described().await?;
        Some(Outcome::Failed {
            message: format!("{what} already; {}", crate::control::ALREADY_WAITING),
            left_behind: Vec::new(),
        })
    }

    /// One network, as the report describes it.
    async fn describe(&self, network: &Arc<Network>) -> crate::control::Network {
        let node = network.node();
        let tunnel = network.tunnel().await;
        let standing = match tunnel {
            Tunnel::Up => Standing::Current,
            Tunnel::Down => Standing::LastKnown { at: *network.known_at.lock().await },
        };
        let label = network.label().to_string();
        let me = node.identity().device_id();
        let id = crate::control::short_id(&me);
        let arrived = self.arrived_in(network.label()).await;

        let settled = self.settled.lock().await.contains(&node.identity().device_id());
        let custody = if settled { crate::control::Custody::None } else { self.custody_of(node) };
        let Ok(state) = node.state().await else {
            return crate::control::Network {
                label,
                tunnel,
                standing,
                address: None,
                ipv4: None,
                name: None,
                id,
                admin: false,
                custody,
                key_until_settled: false,
                revoked_by: None,
                shared_names: Vec::new(),
                owner_taken: crate::state::was_taken(&network.paths),
                // A roster that derives no state has no network to be unable to
                // confirm. The trouble here is a different one, and reported as
                // itself.
                confirmation: None,
                arrived: None,
                anchors: Vec::new(),
                relay: None,
                relay_leaving: None,
                relay_moved: None,
                names_withheld: None,
                windowless: false,
                policy: false,
                groups: Vec::new(),
                ipv4_block: None,
                accused: Vec::new(),
                peers: Vec::new(),
                peer_count: 0,
                reachable_count: 0,
                peers_after: None,
                full_members: Vec::new(),
                revoked_count: 0,
                problem: node.problem(std::time::SystemTime::now()).await,
            };
        };

        // Everything about membership comes from one pass, named one way: the
        // revoked, the accused, what is owed to whom, and when each device last
        // spoke. A device the roster no longer holds a name for is named by its
        // id, so that an accusation or a revocation never silently loses its
        // subject.
        let membership = node.membership(&state).await;
        let (peers, peers_after) =
            Self::peers_page(node, &state, &membership, standing, None).await;
        let peer_count =
            state.devices.len().saturating_sub(usize::from(state.devices.contains_key(&me)));
        let reachable_count = node
            .session_peers()
            .await
            .iter()
            .filter(|device| **device != me && state.devices.contains_key(device))
            .count();
        let full_members = state
            .devices
            .full_members()
            .iter()
            .filter(|device| **device != me)
            .map(|device| membership.directory.named(device))
            .collect();

        let key_until_settled = !settled
            && !node.identity().signing_key().is_public_only()
            && network.paths.was_admin().exists()
            && !state.is_admin(&me);
        let revoked_by = Self::revoked_by(network).await;
        let followed = node.followed(state.clone()).await;
        let shared_names = node
            .shared_names(&state)
            .into_iter()
            .map(|(name, holders)| crate::control::SharedName {
                name,
                holders: holders
                    .iter()
                    .map(|leaf| {
                        crate::control::Named::new(&leaf.record.id, Some(leaf.record.name.clone()))
                    })
                    .collect(),
            })
            .collect();
        crate::control::Network {
            label,
            tunnel,
            standing,
            custody,
            key_until_settled,
            revoked_by,
            shared_names,
            owner_taken: crate::state::was_taken(&network.paths),
            confirmation: node.unconfirmed().await,
            arrived,
            anchors: state
                .params
                .anchors
                .iter()
                .map(|device| membership.directory.named(device))
                .collect(),
            address: Self::own_address(node, &state),
            ipv4: Self::ipv4_state(node, &state, &me),
            name: state
                .devices
                .get(&me)
                .map(|record| format!("{}.{}", record.name, state.params.suffix)),
            id,
            admin: state
                .devices
                .get(&me)
                .is_some_and(|record| record.role == roster::types::Role::Admin),
            relay: state.params.relay.clone(),
            ipv4_block: Some(state.params.ipv4_range().to_string()),
            // As this device follows the move, which may hold the relay
            // being left longer than the signer said (`roster::moves`).
            relay_leaving: followed.params.leaving_at(crate::clock::now_ms()).map(|leaving| {
                crate::control::RelayLeaving {
                    relay: leaving.relay.clone(),
                    until: crate::clock::operation_time(leaving.until)
                        .unwrap_or(SystemTime::UNIX_EPOCH),
                }
            }),
            relay_moved: node.relay_moved(&state.params),
            windowless: state.params.snapshot_window == 0,
            policy: state.params.policy.is_some(),
            groups: state
                .settings_of(&node.identity().device_id())
                .groups
                .iter()
                .map(|group| group.as_str().to_owned())
                .collect(),
            names_withheld: network.names_withheld().map(|domain| {
                format!("{} is already sent through {}", domain.domain, domain.through)
            }),
            accused: membership.accused,
            peers,
            peer_count,
            reachable_count,
            peers_after,
            full_members,
            revoked_count: state.revoked.len(),
            problem: node.problem(std::time::SystemTime::now()).await,
        }
    }

    /// A device's IPv4 address in a network, or why it holds none here.
    fn ipv4_state(
        node: &Node,
        state: &roster::state::RosterState,
        device: &roster::id::DeviceId,
    ) -> Option<crate::control::Ipv4State> {
        let address = tunnel::Ipv4Holdings::of_state(state).of(device)?;
        Some(match crate::conflicts::withheld_by(&node.withheld(), address) {
            Some(conflict) => {
                crate::control::Ipv4State::Withheld { address, with: conflict.to_string() }
            }
            None => crate::control::Ipv4State::Held(address),
        })
    }

    /// A page of a network's other devices after `after` (`None`: the first),
    /// by id, and where the next begins while more remain. Only the page is
    /// read: a network of a million boards is not walked to show a hundred
    /// (`scalable-membership` 16.6).
    async fn peers_page(
        node: &Node,
        state: &roster::state::RosterState,
        membership: &crate::describing::Membership,
        standing: Standing,
        after: Option<roster::id::DeviceId>,
    ) -> (Vec<Peer>, Option<String>) {
        let me = node.identity().device_id();
        let holdings = tunnel::Ipv4Holdings::of_state(state);
        let withheld = node.withheld();
        let prefix = Prefix::from_parameter(&state.params.ula).ok();
        let mut listed = state.devices.iter_after(after).filter(|(device, _)| *device != me);
        let page: Vec<_> = listed.by_ref().take(crate::control::PEERS_PAGE).collect();
        let more = listed.next().is_some();
        let mut peers = Vec::with_capacity(page.len());
        for (device, leaf) in &page {
            let record = &leaf.record;
            peers.push(Peer {
                name: format!("{}.{}", record.name, state.params.suffix),
                name_resolves: crate::names::resolvable(&record.name),
                id: membership.directory.named(device).id,
                address: prefix
                    .map_or(Ipv6Addr::UNSPECIFIED, |prefix| tunnel::address_of(device, &prefix)),
                ipv4: holdings.of(device).map(|address| {
                    match crate::conflicts::withheld_by(&withheld, address) {
                        Some(conflict) => crate::control::Ipv4State::Withheld {
                            address,
                            with: conflict.to_string(),
                        },
                        None => crate::control::Ipv4State::Held(address),
                    }
                }),
                reachable: node.has_session(device).await,
                path: node.path_to(device).await.map(crate::control::Path::from),
                standing,
                last_contact: crate::describing::contact(&membership.contacts, device),
                admin: record.role == roster::types::Role::Admin,
                groups: leaf
                    .settings
                    .groups
                    .iter()
                    .map(|group| group.as_str().to_owned())
                    .collect(),
                policy_room: (leaf.settings.mode == roster::leaf::Mode::Light).then(|| {
                    u64::try_from(roster::policy::policy_room(&record.capabilities))
                        .unwrap_or(u64::MAX)
                }),
            });
        }
        let next = more.then(|| page.last().map(|(device, _)| device.to_hex())).flatten();
        (peers, next)
    }

    /// The page of a network's other devices after `after`, a cursor a report
    /// or the page before gave.
    async fn peers_after(&self, network: &Arc<Network>, after: &str) -> Outcome {
        let cursor = hex::decode(after)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(roster::id::DeviceId::from_bytes);
        let Some(cursor) = cursor else {
            return Outcome::Failed {
                message: "that is not where a page of devices begins".to_owned(),
                left_behind: Vec::new(),
            };
        };
        let node = network.node();
        let standing = match network.tunnel().await {
            Tunnel::Up => Standing::Current,
            Tunnel::Down => Standing::LastKnown { at: *network.known_at.lock().await },
        };
        let Ok(state) = node.state().await else {
            return Outcome::Peers(crate::control::PeersPage {
                network: network.label().to_string(),
                peers: Vec::new(),
                after: None,
            });
        };
        let membership = node.membership(&state).await;
        let (peers, after) =
            Self::peers_page(node, &state, &membership, standing, Some(cursor)).await;
        Outcome::Peers(crate::control::PeersPage {
            network: network.label().to_string(),
            peers,
            after,
        })
    }

    /// Opens a session with the member of `network` whose transport key is
    /// `transport`, within [`crate::limits::PROBE_WITHIN`], as `peers` does
    /// with each member it finds without one. Done whether it answered or not:
    /// the member may not be up yet, and its own attempts follow.
    async fn reach(network: &Arc<Network>, transport: &str) -> Outcome {
        let key = hex::decode(transport).ok().and_then(|bytes| {
            roster::sign::PublicKey::new(roster::types::Algorithm::Ed25519, bytes).ok()
        });
        let Some(key) = key else {
            return Outcome::Failed {
                message: "that is not a transport key".to_owned(),
                left_behind: Vec::new(),
            };
        };
        let node = Arc::clone(network.node());
        let member = node.state().await.is_ok_and(|state| {
            state
                .device_for_key_of_purpose(&key.key_id(), roster::types::KeyPurpose::Transport)
                .is_some_and(|record| !state.revoked.contains(&record.id))
        });
        if !member {
            return Outcome::Failed {
                message: "no member of that network holds that transport key".to_owned(),
                left_behind: Vec::new(),
            };
        }
        if node.transport().await.is_some() {
            let _answered =
                tokio::time::timeout(crate::limits::PROBE_WITHIN, node.connect(&key)).await;
        }
        Outcome::Done
    }

    /// A page of the devices a network holds as revoked, after `after` (`None`:
    /// the first), a cursor the page before gave.
    async fn revoked_after(&self, network: &Arc<Network>, after: Option<&str>) -> Outcome {
        let cursor = match after {
            None => None,
            Some(after) => {
                let cursor = hex::decode(after)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .map(roster::id::DeviceId::from_bytes);
                let Some(cursor) = cursor else {
                    return Outcome::Failed {
                        message: "that is not where a page of revoked devices begins".to_owned(),
                        left_behind: Vec::new(),
                    };
                };
                Some(cursor)
            }
        };
        let node = network.node();
        let (revoked, after) = match node.state().await {
            Ok(state) => node.revoked_page(&state, cursor).await,
            Err(_) => (Vec::new(), None),
        };
        Outcome::Revoked(crate::control::RevokedPage {
            network: network.label().to_string(),
            revoked,
            after,
        })
    }

    /// The networks the person last left on, which is what a restore brings back.
    ///
    /// Asked before restoring when the answer decides what happens instead: the
    /// phone's tile opens the app when there is nothing to bring back, rather than
    /// starting a VPN service to find that out.
    pub async fn left_on(&self) -> Vec<Label> {
        let mut left = Vec::new();
        for network in self.all().await {
            if crate::lifecycle::resume(Choice::read(&network.paths.choice())) {
                left.push(network.label().clone());
            }
        }
        left
    }

    /// Brings the tunnel back to whatever the person last chose.
    ///
    /// Returns whether it came up. Called on start, after the sweep.
    ///
    /// Restored rather than defaulted, in both directions. A daemon that always
    /// starts down has quietly overruled someone who left it up and will wonder
    /// why their machine is unreachable after a reboot; one that always starts up
    /// has done something worse, since §2.6b makes turning the network on the
    /// person's own deliberate act.
    ///
    /// # Errors
    ///
    /// When the tunnel was chosen and will not come up.
    pub async fn resume(&self) -> Result<bool> {
        let mut any = false;
        for network in self.all().await {
            if crate::lifecycle::resume(Choice::read(&network.paths.choice())) {
                self.raise(&network).await?;
                any = true;
            }
        }
        Ok(any)
    }

    /// Admits an operation authored on this device, bringing the network up.
    ///
    /// Returns whether the network had to be turned on.
    ///
    /// §2.6c's consequence, and the failure it calls the most dangerous in the
    /// system: an administrative act taken with the network down has nowhere to
    /// go, and a person who has revoked a device and been shown nothing believes
    /// the revocation has taken effect. So the act turns the network on — the
    /// gesture is already the consent — and the caller is told, so it can be
    /// said out loud rather than happening quietly.
    ///
    /// # Errors
    ///
    /// When the roster refuses the operation, or the network will not come up.
    pub async fn admit(&self, operation: &[u8]) -> Result<bool> {
        let network = self.only().await?;
        self.admit_to(&network, operation).await
    }

    /// Admits an operation into one named network, bringing that network up.
    ///
    /// # Errors
    ///
    /// When the roster refuses the operation, or the network will not come up.
    pub async fn admit_to(&self, network: &Arc<Network>, operation: &[u8]) -> Result<bool> {
        network.node().admit_without_activating(operation).await?;
        self.carried_by(network).await
    }

    /// What follows an act the roster took: attested, and the network brought
    /// up to carry it. Whether it had to be brought up.
    async fn carried_by(&self, network: &Arc<Network>) -> Result<bool> {
        // The roster just changed, and the person who changed it is here. On a
        // phone this is the one moment a signature may ask for the lock without
        // arriving out of nowhere: they have this second signed an admission or a
        // revocation, and attesting to the result is the same act finished.
        network.node().attest_now().await;

        if network.tunnel().await == Tunnel::Up || !self.brings_up_to_carry {
            return Ok(false);
        }
        self.raise(network).await?;
        Ok(true)
    }

    /// Completes an act with the signatures it was waiting for.
    ///
    /// Every signature in the batch is checked against the request that was
    /// prepared, by `identity::detached::finish_all`, before anything is
    /// assembled or applied: one that does not verify refuses the whole batch
    /// here rather than turning any of it into an artifact whose refusal would
    /// first be seen on somebody else's device.
    async fn signed(&self, id: &str, signatures: &[Vec<u8>]) -> Outcome {
        let (taken, lapsed) = {
            let mut unsigned = self.unsigned.lock().await;
            let taken = unsigned.answer(id, signatures.len(), crate::clock::now_ms());
            (taken, unsigned.lapsed())
        };
        self.tidy_after(lapsed).await;
        let (requests, resume) = match taken {
            Ok(held) => held,
            // A replayed answer, an invented id, one that waited too long and
            // one that came back short all arrive here, and the store's words
            // say which of those it was without saying whether the id was ever
            // real.
            Err(unmatched) => {
                return Outcome::Failed { message: unmatched.to_string(), left_behind: Vec::new() };
            }
        };

        // A batch the founder signed is followed by the founder's root over
        // what it did: the label, and whether it was the founder's, read before
        // the batch is handed on.
        // The root itself is the end of it.
        let after_the_act = !matches!(resume, Resume::FounderRoot { .. });
        let signed_by = requests.first().map(|request| request.key());
        let founder_act = match resume.label().filter(|_| after_the_act) {
            Some(label) => match self.named(label).await {
                Ok(network) => network
                    .node()
                    .state()
                    .await
                    .ok()
                    .is_some_and(|state| signed_by == Some(state.params.founder.signing_id())),
                Err(_) => false,
            },
            None => false,
        }
        .then(|| resume.label().cloned().zip(signed_by))
        .flatten();

        let outcome = self.resumed(resume, &requests, signatures).await;
        match (founder_act, &outcome) {
            (Some((label, by)), Outcome::Reported(_)) => {
                self.founder_root_wanted(&label, &by, outcome).await
            }
            _ => outcome,
        }
    }

    /// Opens a founder session where this device reaches no full member: a
    /// transport of its own under the founder's transport key, a session to a
    /// member the roster names — anchors first — and the roster synchronised
    /// over it, so the founder's act is built on what the network holds now.
    async fn founder_session(&self, which: Option<&Label>, seed: &str) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let node = Arc::clone(network.node());
        let Ok(state) = node.state().await else {
            return Outcome::refused("this device holds no roster for that network".to_owned());
        };
        // Kept for the act's end, whatever carries it: what it revokes is pushed
        // under the founder's key to the devices it names, which admit that key
        // whatever their roster says.
        if let Some(seed) =
            roster::hex::decode(seed).and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        {
            self.founder_acts.lock().await.insert(
                network.label().clone(),
                FounderAct {
                    seed: zeroize::Zeroizing::new(seed),
                    held_before: crate::notices::revoked_peers(&node)
                        .await
                        .into_values()
                        .map(|held| held.revocation)
                        .collect(),
                },
            );
        }
        // Reached already: the act travels on the sessions this device has.
        let reached = node.session_peers().await;
        if reached.iter().any(|peer| {
            state.devices.contains_key(peer)
                && state.settings_of(peer).mode == roster::leaf::Mode::Full
        }) {
            return Outcome::Done;
        }
        // A member signs on the copy of the roster it holds, at once: the roster
        // merges what is signed apart, and the member's own sessions carry the
        // act once a peer is up. Only a device the network revoked needs a
        // founder session, the one way it is heard, and only while the words
        // that open it are in front of the person (`recovery-repairs`).
        if state.devices.contains_key(&node.identity().device_id()) {
            return Outcome::Done;
        }
        let Some(seed) =
            roster::hex::decode(seed).and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        else {
            return Outcome::refused(
                "the founder's transport key is not 32 bytes of hex".to_owned(),
            );
        };
        let seed = zeroize::Zeroizing::new(seed);
        let founder = state.params.founder;
        let (Ok(transport), Ok(attestation)) = (
            identity::PrivateKey::from_material(roster::types::Algorithm::Ed25519, *seed),
            identity::PrivateKey::generate(roster::types::Algorithm::Ed25519),
        ) else {
            return Outcome::refused("the founder's transport key would not load".to_owned());
        };
        if transport.public_key().as_bytes() != founder.transport().as_slice() {
            return Outcome::refused(
                "that is not this network's founder's transport key. Nothing was opened."
                    .to_owned(),
            );
        }
        let signing = match roster::sign::PublicKey::new(
            roster::types::Algorithm::Ed25519,
            founder.signing().to_vec(),
        ) {
            Ok(key) => key,
            Err(cause) => return Outcome::refused(cause.to_string()),
        };
        let as_founder = match identity::NodeIdentity::public_only(signing, transport, attestation)
        {
            Ok(identity) => Arc::new(identity),
            Err(cause) => return Outcome::refused(cause.to_string()),
        };
        // Anchors first, then every full member the roster names, this device
        // aside. None: this device is the network's only full member, and what
        // it holds is what there is. Nothing is started to reach nobody — on a
        // phone with its network off, starting one failed, and the act with it
        // (2026-11-24).
        let me = node.identity().device_id();
        let mut candidates: Vec<roster::id::DeviceId> =
            state.params.anchors.iter().copied().filter(|anchor| *anchor != me).collect();
        for (device, leaf) in state.devices.iter() {
            if device != me
                && leaf.settings.mode == roster::leaf::Mode::Full
                && !candidates.contains(&device)
            {
                candidates.push(device);
            }
        }
        if candidates.is_empty() {
            return Outcome::refused(
                "this device knows no full member of the network to carry the act, and the \
                 network has revoked it. Nothing was signed."
                    .to_owned(),
            );
        }
        let carrier = match self.connectivity.start(&as_founder, state.clone()).await {
            Ok(transport) => transport,
            Err(cause) => return Outcome::refused(format!("no founder session: {cause}")),
        };
        // Every candidate at once, and the first that answers carries the act:
        // one after another, each offline member cost minutes on a phone whose
        // screen waited (2026-11-25). The whole is bounded, so a person is told
        // within it (`recovery-repairs`).
        let mut dials = tokio::task::JoinSet::new();
        let said = Arc::new(std::sync::Mutex::new(None::<String>));
        for device in candidates {
            let Some(key) = state.devices.get(&device).and_then(|leaf| {
                leaf.record
                    .keys
                    .iter()
                    .find(|entry| entry.purpose == roster::types::KeyPurpose::Transport)
                    .and_then(|entry| {
                        roster::sign::PublicKey::new(entry.alg, entry.value.clone()).ok()
                    })
            }) else {
                continue;
            };
            let carrier = Arc::clone(&carrier);
            let said = Arc::clone(&said);
            dials.spawn(async move {
                // The new transport registers at the relay as it starts: a dial
                // before then fails, so each is tried again until one answers
                // or the bound below ends them all.
                loop {
                    match carrier.connect(&key).await {
                        Ok(session) => return (device, session),
                        Err(cause) => {
                            if let Ok(mut said) = said.lock() {
                                *said = Some(cause.to_string());
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            });
        }
        let reached = tokio::time::timeout(crate::limits::FOUNDER_REACH, async {
            while let Some(joined) = dials.join_next().await {
                if let Ok(answered) = joined {
                    return Some(answered);
                }
            }
            None
        })
        .await
        .ok()
        .flatten();
        let last = said.lock().ok().and_then(|said| said.clone()).or_else(|| {
            reached.is_none().then(|| {
                format!("none answered within {}s", crate::limits::FOUNDER_REACH.as_secs())
            })
        });
        // The others, still dialling, are stopped.
        dials.abort_all();
        if let Some((device, session)) = reached {
            node.serve_founder_session(session).await;
            // The roster from the member first: up to a few seconds, until the
            // heads stop moving.
            let mut heads = node.heads().await;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let now = node.heads().await;
                if now == heads {
                    break;
                }
                heads = now;
            }
            self.founder_carriers.lock().await.insert(network.label().clone(), carrier);
            let name = state.devices.get(&device).map(|leaf| leaf.record.name.clone());
            return Outcome::Reported(self.report().await.with_note(&format!(
                "a founder session to {} carries what the founder signs next",
                crate::control::Named::new(&device, name)
            )));
        }
        Outcome::refused(format!(
            "no full member of the network could be reached with the founder's key{}. Nothing \
             was signed.",
            last.map(|cause| format!(" (the last: {cause})")).unwrap_or_default()
        ))
    }

    /// Ends a founder session once the founder's act is over.
    async fn end_founder_session(&self, label: &Label) {
        let carrier = self.founder_carriers.lock().await.remove(label);
        let act = self.founder_acts.lock().await.remove(label);
        if let Some(act) = act {
            self.push_founders_revocations(label, act, carrier.clone()).await;
        }
        if let Some(carrier) = carrier {
            if let Ok(network) = self.named(label).await {
                // Given a moment to carry what was just signed to the member.
                tokio::time::sleep(Duration::from_secs(2)).await;
                network.node().release_founder_session().await;
            }
            drop(carrier);
        }
    }

    /// Pushes the revocations a founder act signed to the devices they name,
    /// under the founder's transport key, which every device admits whatever its
    /// roster says (offline-founder design §16). In the background: the act is
    /// over, and a device not reached now is told when it next dials a member.
    async fn push_founders_revocations(
        &self,
        label: &Label,
        act: FounderAct,
        carrier: Option<Arc<dyn transport::Transport>>,
    ) {
        let Ok(network) = self.named(label).await else { return };
        let node = Arc::clone(network.node());
        let Ok(state) = node.state().await else { return };
        let founder = state.params.founder.signing_id();
        let fresh: Vec<transport::session::Revoked> = crate::notices::revoked_peers(&node)
            .await
            .into_values()
            .filter(|peer| {
                !act.held_before.contains(&peer.revocation)
                    && roster::sign::RawOperation::decode(&peer.revocation)
                        .is_ok_and(|raw| raw.core().author == founder)
            })
            .collect();
        if fresh.is_empty() {
            return;
        }
        let carrier = match carrier {
            Some(carrier) => carrier,
            None => match self.founder_carrier(&act.seed, &state).await {
                Some(carrier) => carrier,
                None => return,
            },
        };
        tokio::spawn(async move {
            for peer in fresh {
                let Ok(key) =
                    roster::sign::PublicKey::new(roster::types::Algorithm::Ed25519, peer.transport)
                else {
                    continue;
                };
                let _read = carrier.notify(&key, peer.revocation).await;
            }
            drop(carrier);
        });
    }

    /// A transport under the founder's transport key, from its seed: what a
    /// founder session runs on.
    async fn founder_carrier(
        &self,
        seed: &[u8; 32],
        state: &roster::state::RosterState,
    ) -> Option<Arc<dyn transport::Transport>> {
        let transport =
            identity::PrivateKey::from_material(roster::types::Algorithm::Ed25519, *seed).ok()?;
        let attestation = identity::PrivateKey::generate(roster::types::Algorithm::Ed25519).ok()?;
        if transport.public_key().as_bytes() != state.params.founder.transport().as_slice() {
            return None;
        }
        let signing = roster::sign::PublicKey::new(
            roster::types::Algorithm::Ed25519,
            state.params.founder.signing().to_vec(),
        )
        .ok()?;
        let as_founder =
            Arc::new(identity::NodeIdentity::public_only(signing, transport, attestation).ok()?);
        self.connectivity.start(&as_founder, state.clone()).await.ok()
    }

    /// Judges the notices each network's transport heard of this device's own
    /// revocation (offline-founder design §16).
    async fn be_told(&self) {
        for network in self.all().await {
            let node = Arc::clone(network.node());
            for notice in node.take_heard() {
                if let Some(by) = crate::notices::judged(&node, &notice).await {
                    self.revoked_here(&network, &notice, &by).await;
                }
            }
        }
    }

    /// This device holds a verified revocation of itself in `network`: kept,
    /// said, its invites withdrawn, and, where it was an admin, its signing key
    /// destroyed — only the founder revokes an admin, so that is final
    /// (offline-founder design §17). A member keeps its keys: a revocation by an
    /// admin can still be voided by the founder.
    async fn revoked_here(&self, network: &Arc<Network>, notice: &[u8], by: &str) {
        // The same notice again says nothing new. Another — the founder's,
        // after an admin's that was voided — is kept in its place and taken in.
        let path = network.paths.root().join(REVOCATION_NOTICE);
        if std::fs::read(&path).is_ok_and(|kept| kept == notice) {
            return;
        }
        let node = network.node();
        if let Err(cause) = crate::state::replace_file(&path, notice) {
            node.record(crate::node::Severity::Problem, "membership", cause.to_string()).await;
            return;
        }
        // Whether it was an admin, read before the revocation is taken in: after
        // it, the state no longer names this device at all.
        let was_admin = network.paths.was_admin().exists()
            || node.state().await.is_ok_and(|state| state.is_admin(&node.identity().device_id()));
        // Into the log too, where its parents are held; kept beside it where
        // they are not, and admitted when they arrive.
        let _taken = node.admit_without_activating(notice).await;
        node.record(
            crate::node::Severity::Event,
            "membership",
            format!(
                "this device was revoked by {by}: no device of the network accepts it any \
                 more. It comes back by itself if the founder voids that revocation, and \
                 otherwise by an invite"
            ),
        )
        .await;
        let now = crate::state::wall_seconds();
        if let Ok(mut invites) = Self::invites_of(network).await {
            let open: Vec<_> = invites.open(now).map(|record| record.invite.secret).collect();
            if !open.is_empty() {
                for secret in &open {
                    let _withdrawn = invites.withdraw(secret, now);
                }
                if Self::save_invites(network, &invites).is_ok() {
                    Self::keep_checkpoint(network, true).await;
                }
            }
        }
        if was_admin && !node.identity().signing_key().is_public_only() {
            match self.destroy_signing_key(network).await {
                Ok(()) => {
                    self.settled.lock().await.insert(node.identity().device_id());
                    node.record(
                        crate::node::Severity::Event,
                        "keys",
                        "this device was an admin, and is revoked: its signing key for this \
                         network was destroyed",
                    )
                    .await;
                }
                Err(cause) => {
                    node.record(
                        crate::node::Severity::Problem,
                        "keys",
                        format!("the signing key of a revoked admin would not go: {cause}"),
                    )
                    .await;
                }
            }
        }
    }

    /// Who revoked this device from `network`, where it holds its own
    /// revocation, as a notice kept or among the operations held.
    async fn revoked_by(network: &Arc<Network>) -> Option<String> {
        let node = network.node();
        let me = node.identity().device_id();
        let kept = network.paths.root().join(REVOCATION_NOTICE);
        if let Ok(notice) = std::fs::read(&kept) {
            // A notice whose revocation the log now holds, while the state still
            // names this device, is one that did not hold: voided by the
            // founder's revocation of its signer, or followed by an admission.
            // It is said no more.
            let held = node.held_with_verdicts().await.map(|(held, _)| held).unwrap_or_default();
            let named = node.state().await.is_ok_and(|state| state.devices.contains_key(&me));
            let stale = roster::sign::RawOperation::decode(&notice).map_or(true, |raw| {
                let id = raw.id();
                named && held.iter().any(|(operation, _)| operation.id() == id)
            });
            if stale {
                let _gone = std::fs::remove_file(&kept);
            } else if let Some(by) = crate::notices::judged(node, &notice).await {
                return Some(by);
            }
        }
        let state = node.state().await.ok()?;
        if !state.revoked.contains(&me) {
            return None;
        }
        let (held, _) = node.held_with_verdicts().await?;
        held.iter().find_map(|(operation, verdict)| {
            if verdict.is_some() {
                return None;
            }
            let roster::types::OperationBody::RevokeDevice { device, .. } = operation.body() else {
                return None;
            };
            (*device == me).then(|| {
                let author = operation.core().author;
                if author == state.params.founder.signing_id() {
                    "the founder".to_owned()
                } else {
                    state.device_for_key(&author).map_or_else(
                        || "an admin".to_owned(),
                        |leaf| {
                            format!(
                                "{} [{}]",
                                leaf.record.name,
                                crate::control::short_id(&leaf.record.id)
                            )
                        },
                    )
                }
            })
        })
    }

    /// Replaces the founder's keys, signed by the founder's current words.
    async fn replace_founder(
        &self,
        which: Option<&Label>,
        founder: &crate::control::FounderPublic,
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let label = network.label().clone();
        let Ok(state) = network.node().state().await else {
            return Outcome::refused(format!(
                "`{label}` holds no roster here. Nothing was signed."
            ));
        };
        let new = match founder.keys() {
            Ok(keys) => keys,
            Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was signed.")),
        };
        if new == state.params.founder {
            return Outcome::refused(
                "those are the founder's keys already. Nothing was signed.".to_owned(),
            );
        }
        if state.devices.keys().any(|device| {
            state
                .devices
                .get(&device)
                .is_some_and(|leaf| leaf.record.keys.iter().any(|entry| new.holds(&entry.value)))
        }) {
            return Outcome::refused(
                "a device holds one of those keys. Nothing was signed.".to_owned(),
            );
        }
        let mut params = state.params.clone();
        params.founder = new;
        let issued = crate::clock::signing_time();
        self.sign_parameters(&network, &label, &state, params, issued).await
    }

    /// The operations this device holds for a network, newest first, by who
    /// signed them and with what effect.
    async fn history(&self, which: Option<&Label>, by: Option<&str>) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let node = network.node();
        let depths = node.depths().await;
        let (Ok(state), Some((held, compacted))) =
            (node.state().await, node.held_with_verdicts().await)
        else {
            return Outcome::refused("this device holds no history for that network".to_owned());
        };
        let founders: Vec<roster::id::KeyId> = core::iter::once(state.params.founder.signing_id())
            .chain(held.iter().filter_map(|(operation, _)| match &operation.core().body {
                roster::types::OperationBody::CreateNetwork { params, .. }
                | roster::types::OperationBody::SetNetwork(params) => {
                    Some(params.founder.signing_id())
                }
                _ => None,
            }))
            .collect();
        let valid: Vec<&roster::sign::VerifiedOperation> = held
            .iter()
            .filter(|(_, reason)| reason.is_none())
            .map(|(operation, _)| operation)
            .collect();
        let directory = crate::describing::Directory::of(&state, &valid);
        let mut ordered: Vec<&(
            roster::sign::VerifiedOperation,
            Option<roster::state::Invalidity>,
        )> = held.iter().collect();
        // Newest first by causal depth: the signed time is a minute's, and two
        // acts in one minute would otherwise come in any order.
        ordered.sort_by_key(|(operation, _)| {
            core::cmp::Reverse((
                depths.get(&operation.id()).copied().unwrap_or(0),
                operation.core().ts,
            ))
        });
        let wanted_by = by.map(str::trim).filter(|by| !by.is_empty());
        let entries: Vec<crate::control::HistoryEntry> = ordered
            .into_iter()
            .filter_map(|(operation, reason)| {
                let author = operation.core().author;
                let by = if founders.contains(&author) {
                    None
                } else {
                    Some(directory.named(&directory.owner(&author)))
                };
                let keep = match (wanted_by, &by) {
                    (None, _) => true,
                    (Some("founder"), None) => true,
                    (Some(_), None) | (Some("founder"), Some(_)) => false,
                    (Some(wanted), Some(named)) => {
                        named.name.as_deref() == Some(wanted) || named.id == wanted
                    }
                };
                keep.then(|| crate::control::HistoryEntry {
                    at: operation.core().ts,
                    by,
                    does: directory.act(&operation.core().body),
                    no_effect: reason.map(|reason| reason.kind().replace('_', " ")),
                    id: operation.id().to_hex(),
                })
            })
            .collect();
        let complete_from =
            held.iter().map(|(operation, _)| operation.core().ts).min().unwrap_or(0);
        Outcome::History(crate::control::History {
            network: network.label().to_string(),
            entries,
            complete_from,
            compacted,
        })
    }

    /// Makes this device an admin of a network with the founder's words: the
    /// batch, prepared for the founder to sign (`crate::recovering`).
    async fn recover(
        &self,
        which: Option<&Label>,
        revoke: &[crate::control::Target],
        another_name: bool,
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let label = network.label().clone();
        let node = Arc::clone(network.node());
        let Ok(state) = node.state().await else {
            return Outcome::refused(format!(
                "`{label}` holds no roster here: a light member cannot recover a network. Nothing \
                 was signed."
            ));
        };
        let me = node.identity().device_id();
        if state.settings_of(&me).mode == roster::leaf::Mode::Light {
            return Outcome::refused(
                "a light member holds no roster to recover a network from. Nothing was signed."
                    .to_owned(),
            );
        }
        if revoke.len() > 2 {
            return Outcome::refused(
                "a recovery revokes at most two admins; revoke the others with `--founder` \
                 afterwards. Nothing was signed."
                    .to_owned(),
            );
        }
        let mut expulsions = Vec::new();
        for target in revoke {
            let found = match crate::revoking::find(&state, target, "name it by its id") {
                Ok(found) => found,
                Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was signed.")),
            };
            if found.role != roster::types::Role::Admin {
                return Outcome::refused(format!(
                    "{name} is not an admin, so it is not one recovery revokes: recover without \
                     naming it, and revoke it afterwards with `peerfectly revoke {name} <reason>`. \
                     Nothing was signed.",
                    name = crate::control::shown(&found.name)
                ));
            }
            expulsions.push(crate::revoking::Expulsion {
                device: found.id,
                name: found.name.clone(),
                reason: "revoked by the founder's recovery".to_owned(),
            });
        }

        let identity = node.identity();
        let author = author_in(identity, &state);
        let prepared_against = node.moment().await;
        let mut cores: Vec<roster::types::OperationCore> = Vec::new();
        let mut parents = prepared_against.heads.clone();
        let mut push = |body: roster::types::OperationBody,
                        cores: &mut Vec<roster::types::OperationCore>| {
            let core = roster::types::OperationCore::new(
                crate::clock::signing_time(),
                author.algorithm,
                body,
                parents.clone(),
                author.key_id,
                state.network,
            )
            .map_err(|cause| cause.to_string())?;
            parents = vec![core.id()];
            cores.push(core);
            Ok::<(), String>(())
        };
        for expulsion in &expulsions {
            let body = roster::types::OperationBody::RevokeDevice {
                device: expulsion.device,
                reason: expulsion.reason.clone(),
            };
            if let Err(refusal) = push(body, &mut cores) {
                return Outcome::refused(refusal);
            }
        }

        // An admin keeps its identity: only the revocations.
        let temporary = if state.is_admin(&me) {
            if cores.is_empty() {
                return Outcome::refused(
                    "this device is already an admin, and no admin was named to revoke. Nothing \
                     was signed."
                        .to_owned(),
                );
            }
            None
        } else {
            // The name this device answers to, or, revoked, the one it was
            // admitted under: its admission is among the operations held.
            let admitted_as = node.held_with_verdicts().await.and_then(|(held, _)| {
                held.iter().find_map(|(operation, _)| match &operation.core().body {
                    roster::types::OperationBody::AddDevice(spec)
                    | roster::types::OperationBody::CreateNetwork { device: spec, .. }
                        if spec.device_id().ok() == Some(me) =>
                    {
                        Some(spec.name.clone())
                    }
                    _ => None,
                })
            });
            let name = state
                .devices
                .get(&me)
                .map(|leaf| leaf.record.name.clone())
                .or(admitted_as)
                .unwrap_or_else(|| label.to_string());
            // Decided before any key is made: where another live device answers
            // to that name, the person says what to do (`recovery-repairs`
            // design §5). Revoked in this batch, it gives the name up.
            let name = match recovery_name(&state, &me, name, &expulsions, another_name) {
                Ok(name) => name,
                Err(held) => {
                    return Outcome::NameHeld(crate::control::NameHeld {
                        network: label.to_string(),
                        ..*held
                    });
                }
            };
            let temporary = match crate::recovering::temporary(&label) {
                Ok(temporary) => temporary,
                Err(cause) => return Outcome::refused(cause.to_string()),
            };
            let paths = self.home.paths_for(&temporary);
            if !paths.identity().exists() {
                if let Err(cause) = paths.create() {
                    return Outcome::refused(cause.to_string());
                }
                if let Some(asked) = self
                    .wants_a_key(
                        &paths,
                        Unfinished::Recovering {
                            label: label.clone(),
                            revoke: revoke.to_vec(),
                            another_name,
                        },
                    )
                    .await
                {
                    return asked;
                }
            }
            let new = match self.keys.identity(&paths) {
                Ok(new) => new,
                Err(cause) => {
                    let _discarded = self.home.discard_unfounded(&temporary);
                    return Outcome::refused(format!("the new admin key: {cause}"));
                }
            };
            let spec = match new.device_spec(name, roster::types::Role::Admin, Vec::new()) {
                Ok(spec) => spec,
                Err(cause) => return Outcome::refused(cause.to_string()),
            };
            let device = match spec.device_id() {
                Ok(device) => device,
                Err(cause) => return Outcome::refused(cause.to_string()),
            };
            if let Err(refusal) = push(roster::types::OperationBody::AddDevice(spec), &mut cores) {
                return Outcome::refused(refusal);
            }
            // The old identity is revoked last: each operation goes out on this
            // device's sessions as it is admitted, and a peer ends the session
            // with the old identity at its revocation, so by then the peer must
            // already know the new one, or it would refuse it too.
            let replaces_itself = !state.revoked.contains(&me) && state.devices.contains_key(&me);
            let room = crate::control::MOST_IN_A_BATCH.saturating_sub(usize::from(replaces_itself));
            // The address the old identity holds, where nothing else holds it:
            // given to the new one once the old is revoked, so the device keeps
            // its IPv4 address (offline-founder design §20). Given before, the
            // two identities would hold it at once.
            let kept_offset =
                replaces_itself.then(|| state.settings_of(&me).ipv4).flatten().filter(|offset| {
                    state.params.ipv4_range().address_at(*offset).is_some_and(|address| {
                        state.devices.holding_address(address).iter().all(|held| *held == me)
                    })
                });
            let given = |offset| roster::types::OperationBody::SetDevice {
                device,
                change: roster::leaf::SettingsChange {
                    ipv4: Some(Some(offset)),
                    ..roster::leaf::SettingsChange::default()
                },
            };
            // Otherwise the lowest free, where the batch has room: a device
            // admitted without one is reached by IPv6 only until an admin gives
            // it one.
            if kept_offset.is_none()
                && cores.len() < room
                && let Some(offset) = state.free_offsets(1)
                && let Err(refusal) = push(given(offset), &mut cores)
            {
                return Outcome::refused(refusal);
            }
            if replaces_itself {
                let body = roster::types::OperationBody::RevokeDevice {
                    device: me,
                    reason: "replaced by this device's admin identity".to_owned(),
                };
                if let Err(refusal) = push(body, &mut cores) {
                    return Outcome::refused(refusal);
                }
            }
            if let Some(offset) = kept_offset
                && cores.len() < crate::control::MOST_IN_A_BATCH
                && let Err(refusal) = push(given(offset), &mut cores)
            {
                return Outcome::refused(refusal);
            }
            Some(temporary)
        };

        let requests = Self::with_owed_snapshot(&node, &cores).await;
        let resume = Resume::Recovering { label: label.clone(), temporary, prepared_against };
        self.wants_signatures(requests, identity, &label, resume).await
    }

    /// Carries a signed recovery: the batch into the log, then, where a new
    /// identity was made, the swap (`crate::recovering::swap`) and the network
    /// taken up again under it.
    async fn recovery_signed(
        &self,
        label: &Label,
        temporary: Option<Label>,
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let artifacts =
            match self.verified_batch(&network, prepared_against, requests, signatures).await {
                Ok(artifacts) => artifacts,
                Err(refused) => return refused,
            };
        // As one act: the new identity is admitted before the old one is
        // revoked, and the name passes between them within it.
        {
            if let Err(cause) = network.node().admit_act(&artifacts).await {
                return Outcome::Failed {
                    message: format!("the recovery was not recorded: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        }
        let Some(temporary) = temporary else {
            return Outcome::Reported(self.report().await);
        };

        // Decided: the batch is in the log. The note says so, signed by this
        // machine, before anything is copied: the rest is repeatable, and a
        // stop is finished on the next start, where the note is believed.
        let decided = match (&self.machine, self.keys.identity(&self.home.paths_for(&temporary))) {
            (Some(machine), Ok(new)) => crate::recovering::write_note(
                &self.home.paths_for(&temporary),
                machine.as_ref(),
                &crate::recovering::Note::new(label, &network.record.network, &new.device_id()),
            )
            .map_err(|cause| cause.to_string()),
            (None, _) => Err("this machine's key is not open".to_owned()),
            (_, Err(cause)) => Err(cause.to_string()),
        };
        if let Err(cause) = decided {
            return Outcome::Failed {
                message: format!(
                    "the recovery is in the roster, and this device could not note that it is \
                     taking up its new identity: {cause}. Nothing on this device was changed; \
                     forget the network and be invited again."
                ),
                left_behind: Vec::new(),
            };
        }
        // Closed before anything is copied: nothing still holding it keeps a
        // file of it open, or writes to it while it moves.
        let was_up = network.running().await;
        let _lowered = Box::pin(self.lower(&network, Stop::Everything)).await;
        self.networks.lock().await.remove(label);
        Self::close_network(&network).await;
        drop(network);
        if let Err(cause) = crate::recovering::swap(&self.home, label, self.keys.as_ref()) {
            return Outcome::Failed {
                message: format!(
                    "the recovery is in the roster, and this device did not finish taking up its \
                     new identity: {cause}. It finishes on the next start."
                ),
                left_behind: Vec::new(),
            };
        }
        if let Err(cause) = self.acquire(label.clone(), self.home.paths_for(label)).await {
            return Outcome::Failed {
                message: format!(
                    "the recovery is done, and the network did not open again: {cause}"
                ),
                left_behind: Vec::new(),
            };
        }
        // Up again where it was up: the new identity carries it now.
        let taken_up = self.named(label).await.ok();
        if was_up && let Some(taken_up) = &taken_up {
            let _raised = Box::pin(self.raise(taken_up)).await;
        }
        // Said, so a name chosen because another device answers to the old one
        // is not found out later.
        let name = match &taken_up {
            Some(network) => {
                let node = network.node();
                node.state().await.ok().and_then(|state| {
                    state
                        .devices
                        .get(&node.identity().device_id())
                        .map(|leaf| leaf.record.name.clone())
                })
            }
            None => None,
        };
        let note = match name {
            Some(name) => format!(
                "this device is now the network's admin, under a new identity, as `{}`",
                crate::control::shown(&name)
            ),
            None => "this device is now the network's admin, under a new identity".to_owned(),
        };
        Outcome::Reported(self.report().await.with_note(&note))
    }

    /// Asks the founder for the root over a founder act just carried, or hands
    /// the act's outcome back where there is no root to sign.
    async fn founder_root_wanted(
        &self,
        label: &Label,
        signed_by: &roster::id::KeyId,
        carried: Outcome,
    ) -> Outcome {
        let Ok(network) = self.named(label).await else { return carried };
        let node = network.node();
        if node.state().await.is_err() {
            return carried;
        }
        let body = match node.founder_root_body().await {
            Ok(body) => body,
            // Said rather than skipped: light members learn of the act from an
            // admin's next root instead.
            Err(cause) => {
                return match carried {
                    Outcome::Reported(report) => Outcome::Reported(report.with_note(&format!(
                        "the founder's root over it was not made ({cause}); light members \
                         learn of it from an admin's next root"
                    ))),
                    other => other,
                };
            }
        };
        // The founder the root names: proved in the root it follows, so after a
        // replacement still the founder whose words signed it.
        let roster::snapshot::RootSigner::Founder { keys: signer, .. } = body.signer else {
            return carried;
        };
        // Only the words that signed the act are in front of the person. A
        // replacement on a network holding no root yet names the new founder
        // here, whose words are not: asking would refuse an act already taken
        // (found on a phone founding a network alone, 2026-11-24). The act
        // stands, and light members learn of it from an admin's next root.
        if signer.signing_id() != *signed_by {
            return match carried {
                Outcome::Reported(report) => Outcome::Reported(report.with_note(
                    "done; the founder's root over it waits for the next one an admin or the \
                     new words sign, and light members learn of it then",
                )),
                other => other,
            };
        }
        let Ok(key) = body.named_key() else { return carried };
        let request = identity::detached::prepare_snapshot(&body, &key);
        let items = vec![crate::control::ToSign::from_request(&request)];
        let asked = self.asking.lock().await.clone();
        let (id, lapsed) = {
            let mut unsigned = self.unsigned.lock().await;
            let id = unsigned.issue_for(
                vec![request],
                Resume::FounderRoot { label: label.clone() },
                crate::clock::now_ms(),
                asked,
            );
            (id, unsigned.lapsed())
        };
        self.tidy_after(lapsed).await;
        Outcome::NeedsSignatures(crate::control::SignaturesWanted {
            id,
            key: "founder".to_owned(),
            network: label.to_string(),
            items,
            keys: None,
            founder: Some(crate::control::FounderPublic::of(&signer)),
        })
    }

    /// Keeps and sends the root the founder signed.
    async fn founder_root_signed(
        &self,
        label: &Label,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let node = network.node();
        // Verified with the key the root names, which the roster then checks
        // against the root it follows.
        let named = requests
            .first()
            .and_then(|request| roster::snapshot::Snapshot::decode(request.payload()).ok())
            .and_then(|body| body.named_key().ok());
        let Some(key) = named else {
            return Outcome::refused("the root names no founder key".to_owned());
        };
        let root = match identity::detached::finish_all(requests, &key, signatures) {
            Ok(mut artifacts) => artifacts.pop(),
            Err(cause) => {
                return Outcome::refused(format!(
                    "that signature does not match what was prepared, so the root was not \
                     kept: {cause}"
                ));
            }
        };
        let Some(root) = root else { return Outcome::refused("no root came back".to_owned()) };
        let published = node.publish_root(&root).await;
        self.end_founder_session(label).await;
        if !published {
            return Outcome::Reported(self.report().await.with_note(
                "the act is in the roster; the founder's root over it was not one this \
                 device's roster would take, so light members learn of it from an admin's next",
            ));
        }
        self.keep_founder_root(&network, &root).await;
        Outcome::Reported(self.report().await.with_note("the founder signed the root over it"))
    }

    /// Keeps the founder's `root` with every approved invite anchored to the
    /// founder whose device it admits: the device takes the network only with a
    /// root its invite's anchor signed, and nothing here can sign as the founder
    /// once the words are gone.
    async fn keep_founder_root(&self, network: &Arc<Network>, root: &[u8]) {
        let Ok(raw) = roster::snapshot::RawSnapshot::decode(root) else { return };
        let author = raw.body().author;
        let node = network.node();
        let Ok(vouched) = node.state_at(&raw.body().heads).await else { return };
        let _held = self.invites_lock.lock().await;
        let Ok(mut invites) = Self::invites_of(network).await else { return };
        let kept = invites.keep_root(&author, root, crate::state::wall_seconds(), |request| {
            admitted_device(&vouched, &request.applicant).is_some()
        });
        if kept && Self::save_invites(network, &invites).is_ok() {
            Self::keep_checkpoint(network, true).await;
            // Delivered now, not at the next round: the device has waited for
            // this root and nothing else (`recovery-repairs` 4.2).
            {
                let mut delivering = self.delivering.lock().await;
                for record in invites.delivering(crate::state::wall_seconds()) {
                    if record.root.is_some() {
                        delivering.remove(&record.invite.secret);
                    }
                }
            }
            self.inviting.notify_one();
        }
    }

    /// Hands a batch's signatures to the act that was waiting for them.
    async fn resumed(
        &self,
        resume: Resume,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let requests = requests.to_vec();
        match resume {
            Resume::FounderRoot { label } => {
                self.founder_root_signed(&label, &requests, signatures).await
            }
            Resume::Recovering { label, temporary, prepared_against } => {
                self.recovery_signed(&label, temporary, &prepared_against, &requests, signatures)
                    .await
            }
            Resume::Revoking { label, prepared_against } => {
                self.revocation_signed(&label, &prepared_against, &requests, signatures).await
            }
            Resume::Renaming { label, prepared_against } => {
                self.rename_signed(&label, &prepared_against, &requests, signatures).await
            }
            Resume::Demoting { label, prepared_against } => {
                self.demotion_signed(&label, &prepared_against, &requests, signatures).await
            }
            Resume::ChangingParameters { label, prepared_against } => {
                self.relay_change_signed(&label, &prepared_against, &requests, signatures).await
            }
            Resume::AdmittingBatch { label, entries, prepared_against } => {
                self.batch_signed(&label, &entries, &prepared_against, &requests, signatures).await
            }
            Resume::Founding { label, genesis, identity, for_whom } => {
                self.founding_signed(label, &genesis, &identity, &for_whom, &requests, signatures)
                    .await
            }
            // Checked against the identity that prepared the challenge, which is
            // the only place the key it must match is known, before the join
            // starts on the strength of it.
            Resume::JoinProof { label, name, invite } => {
                let _ = &requests;
                self.join_proof_signed(label, &name, invite, signatures).await
            }
            Resume::Admitting {
                label,
                secret,
                replacing,
                settling,
                spec_name,
                prepared_against,
            } => {
                self.admission_signed(
                    (&label, &secret),
                    (replacing, settling),
                    &spec_name,
                    &prepared_against,
                    &requests,
                    signatures,
                )
                .await
            }
        }
    }

    /// Verifies a batch for a network that exists, and checks its roster has not
    /// moved since the batch was built.
    ///
    /// **Nothing is applied before this answers `Ok`.** Every signature is
    /// checked first, and then whether what was authorised is still what it
    /// would do: an operation from another admin, or their snapshot, arriving
    /// while a person was deciding makes the batch describe a roster that is no
    /// longer there.
    async fn verified_batch(
        &self,
        network: &Arc<Network>,
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> core::result::Result<Vec<Vec<u8>>, Outcome> {
        // The key the batch was prepared for: this device's, or the founder's,
        // as the network holds it now.
        let own = network.node().identity().signing_key().public_key();
        let founder = match network.node().state().await {
            Ok(state) => founder_public(&state.params.founder),
            Err(_) => None,
        };
        let key = match founder {
            Some(founder)
                if requests.first().is_some_and(|request| request.key() == founder.key_id()) =>
            {
                founder
            }
            _ => own,
        };
        let artifacts = identity::detached::finish_all(requests, &key, signatures).map_err(|cause| {
            Outcome::refused(format!(
                "that signature does not match what was prepared, so nothing was signed: {cause}"
            ))
        })?;
        if network.node().moment().await != *prepared_against {
            return Err(Outcome::refused(MOVED_WHILE_DECIDING.to_owned()));
        }
        Ok(artifacts)
    }

    /// Keeps the snapshot a batch ended with, once the acts before it are in.
    ///
    /// Offered to the live roster rather than written straight to disk, so what
    /// is kept is a snapshot this node can verify rather than one it merely
    /// received. **A refusal costs the snapshot and not the acts**: they are
    /// signed, valid and in a log that cannot be unsaid, and reporting otherwise
    /// would leave a person with acts this daemon disowns. It is recorded, and an
    /// admin signs another as a matter of course.
    ///
    /// Only kept where the acts were: an outcome that is not a report is handed
    /// back as it is.
    async fn with_the_snapshot(
        &self,
        network: &Arc<Network>,
        outcome: Outcome,
        snapshot: Option<Vec<u8>>,
    ) -> Outcome {
        let (Some(snapshot), Outcome::Reported(_)) = (snapshot, &outcome) else { return outcome };
        let node = network.node();
        if !node.restore_snapshot(&snapshot, crate::state::wall_seconds()).await {
            node.record(
                crate::node::Severity::Problem,
                "snapshot",
                "a snapshot signed with an act was not one this device's own roster would take",
            )
            .await;
            return Outcome::Reported(self.report().await.with_note(
                "the snapshot signed with it was not one this device's own roster would take; \
                 an admin will sign another. Everything else was applied",
            ));
        }
        let _kept =
            crate::state::write_snapshot(&network.paths, &snapshot, crate::state::wall_seconds());
        Outcome::Reported(self.report().await)
    }

    /// Finishes an approval whose batch came back signed.
    async fn admission_signed(
        &self,
        (label, secret): (&Label, &[u8; enrollment::invite::SECRET_LEN]),
        (replacing, settling): (bool, bool),
        spec_name: &str,
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let now = crate::state::wall_seconds();
        let record = Self::invites_of(&network)
            .await
            .ok()
            .and_then(|invites| {
                invites.all().iter().find(|record| record.invite.secret == *secret).cloned()
            })
            .filter(|record| record.standing(now) == crate::invites::Standing::Requested);
        let Some(record) = record else {
            return Outcome::refused(
                "the request this signature belongs to was withdrawn or answered meanwhile. \
                 Nothing was signed into the roster."
                    .to_owned(),
            );
        };

        let artifacts =
            match self.verified_batch(&network, prepared_against, requests, signatures).await {
                Ok(artifacts) => artifacts,
                Err(refused) => return refused,
            };
        let mut artifacts = artifacts.into_iter();

        // The revocation lands first, and the admission — built on top of it —
        // after. See `Resume::Admitting`.
        if replacing {
            let Some(revocation) = artifacts.next() else {
                return Outcome::refused("the batch held no revocation".to_owned());
            };
            if let Err(cause) = self.admit_to(&network, &revocation).await {
                return Outcome::Failed {
                    message: format!(
                        "the device holding that name could not be revoked, so nothing was \
                         admitted: {cause}"
                    ),
                    left_behind: Vec::new(),
                };
            }
        }
        let Some(admission) = artifacts.next() else {
            return Outcome::refused("the batch held no admission".to_owned());
        };
        let mut signed = vec![admission];
        if settling {
            let Some(settings) = artifacts.next() else {
                return Outcome::refused("the batch held no settings".to_owned());
            };
            signed.push(settings);
        }

        let approved = self.approved(&network, &record, signed, spec_name).await;
        let approved = match approved {
            // Said which acts took effect: the revocation is signed and in the
            // log, and cannot be unsaid, whatever happened to the admission.
            Outcome::Failed { message, left_behind } if replacing => Outcome::Failed {
                message: format!(
                    "the device holding that name was revoked, and the new device was not \
                     admitted: {message}"
                ),
                left_behind,
            },
            other => other,
        };
        self.with_the_snapshot(&network, approved, artifacts.next()).await
    }

    /// Puts a signed genesis in the log, takes the network on, and keeps its
    /// first snapshot.
    ///
    /// A batch that does not verify leaves no network and no directory, which
    /// is what the synchronous path does when a person declines: an attempt that
    /// produced nothing must not be reported later as a network this daemon
    /// cannot carry.
    async fn founding_signed(
        &self,
        label: Label,
        genesis: &roster::types::OperationCore,
        identity: &Arc<identity::NodeIdentity>,
        for_whom: &crate::control::Caller,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let paths = self.home.paths_for(&label);
        let key = identity.signing_key().public_key();
        let artifacts = match identity::detached::finish_all(requests, &key, signatures) {
            Ok(artifacts) => artifacts,
            Err(cause) => {
                let _discarded = self.home.discard_unfounded(&label);
                return Outcome::refused(format!(
                    "that signature does not match what was prepared, so no network was \
                     founded: {cause}"
                ));
            }
        };
        let mut artifacts = artifacts.into_iter();
        let Some(bytes) = artifacts.next() else {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused("the batch held no genesis".to_owned());
        };

        // What `adopt` would ask for is the snapshot already in this batch.
        if let Err(refusal) = crate::founding::adopt(&paths, genesis, &bytes, identity) {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused(refusal);
        }
        if let Err(refusal) = self.record_who_it_is_for(&paths, for_whom).await {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused(refusal);
        }
        let carried = self.carry_the_founded(label.clone(), paths).await;
        let Ok(network) = self.named(&label).await else { return carried };
        self.with_the_snapshot(&network, carried, artifacts.next()).await
    }

    /// Assembles a signed revocation, puts it into the roster, and keeps the
    /// snapshot signed with it.
    ///
    /// Every signature is checked against the request that was prepared, by
    /// `identity::detached::finish_all`, before anything is assembled: one that
    /// does not verify is refused here rather than turned into an operation whose
    /// refusal would first be seen on somebody else's device.
    async fn revocation_signed(
        &self,
        label: &Label,
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let artifacts =
            match self.verified_batch(&network, prepared_against, requests, signatures).await {
                Ok(artifacts) => artifacts,
                Err(refused) => return refused,
            };
        let mut artifacts = artifacts.into_iter().peekable();
        let Some(signed) = artifacts.next() else {
            return Outcome::refused("the batch held no revocation".to_owned());
        };
        let mut carried = self.carry_revocation(&network, signed).await;
        // The devices revoked again in the same act, after it.
        while let Some(again) =
            artifacts.next_if(|artifact| roster::sign::RawOperation::decode(artifact).is_ok())
        {
            if let Err(cause) = network.node().admit_without_activating(&again).await {
                carried = Outcome::Failed {
                    message: format!(
                        "the revocation is held, and a device it brought back was not revoked \
                         again: {cause}"
                    ),
                    left_behind: Vec::new(),
                };
                break;
            }
        }
        self.with_the_snapshot(&network, carried, artifacts.next()).await
    }

    /// Asks a relay container for the relay it serves, and makes the relay
    /// string with the host the person gave.
    ///
    /// Shared by founding, moving a relay and joining, so a host is asked the
    /// same way by all three. The refusal is an answer to give a person, not an
    /// error.
    async fn asked_relay(
        &self,
        host: String,
        written: String,
        port: u16,
    ) -> core::result::Result<String, Outcome> {
        // On the blocking pool: the exchange is a synchronous TLS connection, and
        // running it on the reactor would stall every other task in the daemon for
        // as long as the host takes to answer — including the sessions of a
        // network that is already up.
        let asking = tokio::task::spawn_blocking(move || crate::relay::ask(&host, &written, port));
        match asking.await {
            Ok(Ok(relay)) => Ok(relay),
            Ok(Err(refusal)) => Err(Outcome::Failed { message: refusal, left_behind: Vec::new() }),
            Err(cause) => Err(Outcome::Failed {
                message: format!("asking the relay's host did not finish: {cause}"),
                left_behind: Vec::new(),
            }),
        }
    }

    /// Starts moving a network to another relay.
    ///
    /// A relay written out, `key@host:port`, goes straight to signing. A relay
    /// given as its host is asked for its key, which is shown, and the act waits
    /// for a person — **nothing is signed before that confirmation**, and a
    /// declined one changes nothing. Refused where it would change nothing.
    async fn change_relay(
        &self,
        which: Option<&Label>,
        given: crate::relay::Given,
        immediately: bool,
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let label = network.label().clone();
        let state = match network.node().state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("the roster does not describe a network: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };
        if let Some(refusal) = self.already_waiting().await {
            return refusal;
        }
        let (relay, asked) = match given {
            crate::relay::Given::Written(relay) => (relay, false),
            crate::relay::Given::Asked { host, written, port } => {
                match self.asked_relay(host, written, port).await {
                    Ok(relay) => (relay, true),
                    Err(refused) => return refused,
                }
            }
        };
        // Compared the way admission compares relays, so a relay written
        // differently is not mistaken for a move.
        if let Some(current) = state.params.relay.as_deref()
            && crate::relay::same_relay(current, &relay)
        {
            return Outcome::refused(format!(
                "`{label}` already uses {}. Nothing was changed.",
                crate::control::shown(&relay)
            ));
        }
        if !asked {
            return self.finish_changing_relay(&label, &relay, immediately).await;
        }

        let key = crate::relay::grouped_key(&relay);
        let moving = Some(label.to_string());
        let for_whom = self.asking.lock().await.clone();
        *self.pending.lock().await = Some(Pending::ChangingRelay {
            label,
            relay: relay.clone(),
            immediately,
            as_founder: as_founder(),
            for_whom,
        });
        Outcome::ConfirmingRelay { relay, key, moving }
    }

    /// Builds the move and signs it, or asks for it to be signed elsewhere.
    ///
    /// The end of the transition is dated from **the same instant the operation
    /// carries**, so the two cannot disagree about when the move began.
    async fn finish_changing_relay(
        &self,
        label: &Label,
        relay: &str,
        immediately: bool,
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "this network makes this device an admin, and {refusal}. Nothing was signed."
            ));
        }
        // How the founder reaches the network is the founder's to change at
        // once; an admin moves with a transition, which the roster requires.
        if immediately && !as_founder() {
            return Outcome::refused(format!(
                "moving `{label}` at once, with no transition, is the founder's: run it again with \
                 the founder's words, `change-relay --now --founder`, or without `--now` to move \
                 with a transition. Nothing was signed."
            ));
        }
        let node = Arc::clone(network.node());
        let state = match node.state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("the roster does not describe a network: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };

        let issued = crate::clock::signing_time();
        let params = if immediately {
            state.params.switching_to(relay)
        } else {
            state.params.moving_to(relay, issued)
        };
        let params = match params {
            Ok(params) => params,
            Err(cause) => {
                return Outcome::refused(format!("that relay cannot be used: {cause}"));
            }
        };
        self.sign_parameters(&network, label, &state, params, issued).await
    }

    /// Reviews, or signs, the batch put together for a network.
    ///
    /// Everything is checked before anything is shown: the keys, the names,
    /// and a run of the network's block free and long enough, every offset
    /// given. Without `reviewed`, what it would do comes back and nothing is
    /// signed; with it, the entries the person was shown as skipped must still
    /// be the ones, or nothing is signed.
    async fn admit_batch(
        &self,
        asked_for: Option<String>,
        which: Option<&Label>,
        wanted: &BatchWanted,
        reviewed: Option<Vec<String>>,
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => return Self::said(Err(cause)),
        };
        let label = network.label().clone();
        let node = Arc::clone(network.node());
        let state = match node.state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("the roster does not describe a network: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };
        if !state.is_admin(&node.identity().device_id()) && !as_founder() {
            return Outcome::refused(
                "only an admin of the network, or its founder, admits a batch. Nothing was signed."
                    .to_owned(),
            );
        }
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "this network makes this device an admin, and {refusal}. Nothing was signed."
            ));
        }
        if let Some(refusal) = self.already_waiting().await {
            return refusal;
        }
        let devices = {
            let staged = self.staged.lock().await;
            if staged.0 != asked_for || staged.1.is_empty() {
                return Outcome::refused(
                    "no batch has been put together for that network. Nothing was signed."
                        .to_owned(),
                );
            }
            staged.1.clone()
        };
        let (header, entries) = match crate::batches::prepared(&state, &devices, wanted) {
            Ok(prepared) => prepared,
            Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was signed.")),
        };
        let skipped = crate::batches::skipped_lines(&state, &header, &entries);

        let Some(seen) = reviewed else {
            return Outcome::BatchReview {
                network: label.to_string(),
                count: header.count,
                label: header.label.clone(),
                mode: header.mode.as_str().to_owned(),
                groups: header.groups.iter().map(|group| group.as_str().to_owned()).collect(),
                block: header
                    .offsets
                    .map(|run| crate::batches::addresses_of(&state.params.ipv4_range(), &run)),
                skipped,
            };
        };
        let shown: Vec<String> = skipped.iter().map(|line| line.name.clone()).collect();
        if shown != seen {
            return Outcome::refused(MOVED_WHILE_DECIDING.to_owned());
        }
        *self.staged.lock().await = (None, Vec::new());

        let identity = node.identity();
        let prepared_against = node.moment().await;
        let author = author_in(identity, &state);
        let core = match roster::types::OperationCore::new(
            crate::clock::signing_time(),
            author.algorithm,
            roster::types::OperationBody::AdmitBatch(header),
            prepared_against.heads.clone(),
            author.key_id,
            state.network,
        ) {
            Ok(core) => core,
            Err(cause) => return Outcome::refused(format!("{cause}. Nothing was signed.")),
        };
        if !signs_here(identity) {
            let requests = Self::with_owed_snapshot(&node, core::slice::from_ref(&core)).await;
            let resume = Resume::AdmittingBatch { label: label.clone(), entries, prepared_against };
            return self.wants_signatures(requests, identity, &label, resume).await;
        }
        match identity.sign_operation(&core) {
            Ok(signed) => self.carry_batch(&network, signed, &entries).await,
            Err(cause) => Outcome::refused(crate::control::declined(&cause)),
        }
    }

    /// Completes a batch with the signature it waited for.
    async fn batch_signed(
        &self,
        label: &Label,
        entries: &[roster::batch::BatchEntry],
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let artifacts =
            match self.verified_batch(&network, prepared_against, requests, signatures).await {
                Ok(artifacts) => artifacts,
                Err(refused) => return refused,
            };
        let mut artifacts = artifacts.into_iter();
        let Some(signed) = artifacts.next() else {
            return Outcome::refused("the batch held no header".to_owned());
        };
        let carried = self.carry_batch(&network, signed, entries).await;
        self.with_the_snapshot(&network, carried, artifacts.next()).await
    }

    /// Puts a signed batch header and its pieces into the roster, bringing the
    /// network up for it: the pieces after the header, which they prove against.
    async fn carry_batch(
        &self,
        network: &Arc<Network>,
        signed: Vec<u8>,
        entries: &[roster::batch::BatchEntry],
    ) -> Outcome {
        let Ok(raw) = roster::sign::RawOperation::decode(&signed) else {
            return Outcome::refused("the signed batch does not read".to_owned());
        };
        let pieces = match roster::batch::pieces_of(&raw.id(), entries) {
            Ok(pieces) => pieces,
            Err(cause) => return Outcome::refused(cause.to_string()),
        };
        let raised = match self.admit_to(network, &signed).await {
            Ok(raised) => raised,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        if let Err(cause) = network.node().admit_pieces(&pieces).await {
            return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
        }
        let report = self.report().await;
        Outcome::Reported(if raised {
            report.with_note("the network was brought up to carry it")
        } else {
            report
        })
    }

    /// Sets a network's anchor list to the devices named, as its admin.
    ///
    /// Each must be a full member: an anchor is one that light members turn
    /// to, and a light member holds nothing to answer them with. Refused before
    /// anything is signed otherwise, and where the list would not change.
    async fn set_anchors(
        &self,
        which: Option<&Label>,
        named: &[crate::control::Target],
    ) -> Outcome {
        const CHOOSE: &str = "Rename one of them first, so that each answers to a name of its own.";
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let label = network.label().clone();
        let state = match network.node().state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("the roster does not describe a network: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };
        if !state.is_admin(&network.node().identity().device_id()) && !as_founder() {
            return Outcome::refused(
                "only an admin of the network sets its anchors. Nothing was signed.".to_owned(),
            );
        }
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "this network makes this device an admin, and {refusal}. Nothing was signed."
            ));
        }
        if let Some(refusal) = self.already_waiting().await {
            return refusal;
        }
        let mut anchors: Vec<roster::id::DeviceId> = Vec::new();
        for target in named {
            let found = match crate::revoking::find(&state, target, CHOOSE) {
                Ok(found) => found,
                Err(refusal) => {
                    return Outcome::Failed {
                        message: format!("{refusal}. Nothing was signed."),
                        left_behind: Vec::new(),
                    };
                }
            };
            if found.settings.mode == roster::leaf::Mode::Light {
                return Outcome::refused(format!(
                    "{} [{}] is a light member, and an anchor is a full member: light members \
                     turn to it for what they do not hold. Nothing was signed.",
                    crate::control::shown(&found.record.name),
                    crate::control::short_id(&found.record.id)
                ));
            }
            if !anchors.contains(&found.record.id) {
                anchors.push(found.record.id);
            }
        }
        if anchors.len() > roster::limits::MAX_ANCHORS {
            return Outcome::refused(format!(
                "a network has at most {} anchors. Nothing was signed.",
                roster::limits::MAX_ANCHORS
            ));
        }
        let params = match state.params.with_anchors(anchors) {
            Ok(params) => params,
            Err(cause) => return Outcome::refused(format!("{cause}. Nothing was signed.")),
        };
        if params.anchors == state.params.anchors {
            return Outcome::refused(
                "those are the network's anchors already. Nothing was signed.".to_owned(),
            );
        }
        let issued = crate::clock::signing_time();
        self.sign_parameters(&network, &label, &state, params, issued).await
    }

    /// A device's access groups, shown, or set as an admin with a preview
    /// first (`access-control`).
    async fn groups(
        &self,
        which: Option<&Label>,
        target: &crate::control::Target,
        set: Option<&[String]>,
        confirm: Option<&str>,
    ) -> Outcome {
        const CHOOSE: &str = "Rename one of them first, so that each answers to a name of its own.";
        let Some(set) = set else {
            let network = match self.which(which).await {
                Ok(network) => network,
                Err(cause) => {
                    return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
                }
            };
            let state = match network.node().state().await {
                Ok(state) => state,
                Err(cause) => return Outcome::refused(cause.to_string()),
            };
            return match crate::revoking::find(&state, target, CHOOSE) {
                Ok(found) => Outcome::GroupsShown {
                    device: crate::control::Named::new(
                        &found.record.id,
                        Some(found.record.name.clone()),
                    ),
                    groups: found.settings.groups.iter().map(|g| g.as_str().to_owned()).collect(),
                },
                Err(refusal) => Outcome::refused(refusal),
            };
        };
        let (network, state) = match self.for_an_admin_act(which, "sets groups").await {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        let found = match crate::revoking::find(&state, target, CHOOSE) {
            Ok(found) => found,
            Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was signed.")),
        };
        // An admin's groups are the founder's to change. The preview signs
        // nothing, so it is shown to any admin; the founder's words are asked
        // where the change is signed.
        if confirm.is_some()
            && let Some(refusal) =
                founders_alone(&state, &found.record.id, "peerfectly groups <device>")
        {
            return refusal;
        }
        let named = crate::control::Named::new(&found.record.id, Some(found.record.name.clone()));
        let mut groups = Vec::with_capacity(set.len());
        for name in set {
            if name == roster::leaf::ADMIN_GROUP {
                return Outcome::refused(format!("{ADMIN_FOLLOWS_THE_ROLE}. Nothing was signed."));
            }
            match roster::leaf::Group::new(name.as_str()) {
                Ok(group) => groups.push(group),
                Err(_) => {
                    return Outcome::refused(format!(
                        "{} is not a group: lowercase letters, digits, `-` and `_`, as a name or \
                         as `key:value`. Nothing was signed.",
                        crate::control::shown(name)
                    ));
                }
            }
        }
        let settings = match roster::leaf::DeviceSettings::new(
            found.settings.mode,
            groups,
            found.settings.ipv4,
            found.settings.relay,
        ) {
            Ok(settings) => settings,
            Err(cause) => {
                return Outcome::refused(format!("{named}: {cause}. Nothing was signed."));
            }
        };
        if settings.groups == found.settings.groups {
            return Outcome::refused(format!(
                "{named} carries those groups already. Nothing was signed."
            ));
        }
        let mut after = state.clone();
        after.set_settings(found.record.id, settings.clone());
        let shown: Vec<&str> = settings.groups.iter().map(roster::leaf::Group::as_str).collect();
        let change = if shown.is_empty() {
            format!("{named} carries no group")
        } else {
            format!("{named} carries {}", shown.join(", "))
        };
        let body = roster::types::OperationBody::SetDevice {
            device: found.record.id,
            change: roster::leaf::SettingsChange {
                groups: Some(settings.groups),
                ..roster::leaf::SettingsChange::default()
            },
        };
        self.policy_act(&network, &state, &after, change, Ok(vec![body]), confirm).await
    }

    /// The network's access policy: shown, changed or replaced, with a preview
    /// before anything is signed (`access-control`).
    async fn policy(
        &self,
        which: Option<&Label>,
        action: &crate::control::PolicyAction,
        confirm: Option<&str>,
    ) -> Outcome {
        use crate::control::PolicyAction;
        const CHOOSE: &str = "Rename one of them first, so that each answers to a name of its own.";
        if let PolicyAction::Show | PolicyAction::Allowed { .. } = action {
            let network = match self.which(which).await {
                Ok(network) => network,
                Err(cause) => {
                    return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
                }
            };
            let state = match network.node().state().await {
                Ok(state) => state,
                Err(cause) => return Outcome::refused(cause.to_string()),
            };
            if let PolicyAction::Allowed { device } = action {
                return match crate::revoking::find(&state, device, CHOOSE) {
                    Ok(found) => Outcome::AllowedShown {
                        device: crate::control::Named::new(
                            &found.record.id,
                            Some(found.record.name.clone()),
                        ),
                        allowed: crate::policing::describe(
                            &network.node().allowance_of(&found.record.id),
                        ),
                    },
                    Err(refusal) => Outcome::refused(refusal),
                };
            }
            let leaves = state
                .params
                .policy
                .as_ref()
                .and_then(roster::policy::Policy::leaves)
                .map(|leaves| {
                    leaves
                        .iter()
                        .map(|(group, leaf)| crate::control::PolicyLeafShown {
                            group: group.as_str().to_owned(),
                            entries: leaf
                                .entries()
                                .iter()
                                .map(crate::policing::EntryText::of)
                                .collect(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            return Outcome::PolicyShown(crate::control::PolicyShown {
                network: network.label().to_string(),
                leaves,
                file: crate::policing::export(state.params.policy.as_ref()),
            });
        }
        let (network, state) = match self.for_an_admin_act(which, "changes the access policy").await
        {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        let current = state.params.policy.as_ref();
        let held_leaf = |group: &roster::leaf::Group| {
            current.and_then(|policy| policy.leaf(group)).map(|leaf| leaf.entries().to_vec())
        };
        let (changes, change) = match action {
            PolicyAction::Show | PolicyAction::Allowed { .. } => return Outcome::Done,
            PolicyAction::Add { group, entry } | PolicyAction::Remove { group, entry } => {
                let Ok(destination) = roster::leaf::Group::destination(group.as_str()) else {
                    return Outcome::refused(format!(
                        "{} is not a group, nor `*` for every device. Nothing was signed.",
                        crate::control::shown(group)
                    ));
                };
                let entry_made = match entry.entry() {
                    Ok(made) => made,
                    Err(cause) => return Outcome::refused(format!("{cause}. Nothing was signed.")),
                };
                let mut entries = held_leaf(&destination).unwrap_or_default();
                let adding = matches!(action, PolicyAction::Add { .. });
                if adding {
                    if entries.contains(&entry_made) {
                        return Outcome::refused(format!(
                            "{} holds that entry already. Nothing was signed.",
                            crate::control::shown(group)
                        ));
                    }
                    entries.push(entry_made);
                } else {
                    let before = entries.len();
                    entries.retain(|held| *held != entry_made);
                    if entries.len() == before {
                        return Outcome::refused(format!(
                            "{} holds no such entry: `policy show` lists them as they are. \
                             Nothing was signed.",
                            crate::control::shown(group)
                        ));
                    }
                }
                let leaf = if entries.is_empty() {
                    None
                } else {
                    match roster::policy::PolicyLeaf::new(entries) {
                        Ok(leaf) => Some(leaf),
                        Err(cause) => {
                            return Outcome::refused(format!("{cause}. Nothing was signed."));
                        }
                    }
                };
                let words = format!(
                    "{} an entry {} {}",
                    if adding { "adds" } else { "removes" },
                    if adding { "towards" } else { "from" },
                    crate::control::shown(group)
                );
                (vec![(destination, leaf)], words)
            }
            PolicyAction::Apply { file } => {
                let wanted = match crate::policing::read(file) {
                    Ok(wanted) => wanted,
                    Err(cause) => return Outcome::refused(format!("{cause}. Nothing was signed.")),
                };
                let changes = crate::policing::changes(current, &wanted);
                if changes.is_empty() {
                    return Outcome::refused(
                        "the file is the network's policy already. Nothing was signed.".to_owned(),
                    );
                }
                let groups: Vec<&str> = changes.iter().map(|(group, _)| group.as_str()).collect();
                (changes.clone(), format!("replaces the policy of {}", groups.join(", ")))
            }
        };
        let after = match crate::policing::after_policy(&state, &changes) {
            Ok(after) => after,
            Err(cause) => return Outcome::refused(format!("{cause}. Nothing was signed.")),
        };
        let bodies = crate::policing::acts(changes);
        self.policy_act(&network, &state, &after, change, bodies, confirm).await
    }

    /// Refuses a change of groups or policy the boards cannot hold, shows what
    /// it would do until a person confirms it, then signs it: one act, or
    /// several where it is larger than one operation carries.
    async fn policy_act(
        &self,
        network: &Arc<Network>,
        state: &roster::state::RosterState,
        after: &roster::state::RosterState,
        change: String,
        bodies: core::result::Result<Vec<roster::types::OperationBody>, String>,
        confirm: Option<&str>,
    ) -> Outcome {
        // What the boards can hold is said first: a person acts on it by
        // changing groups, where a leaf too large for one act is a rarer case.
        if let Some(refusal) = crate::policing::budget_refusal(&crate::policing::over_budget(after))
        {
            return Outcome::refused(refusal);
        }
        let bodies = match bodies {
            Ok(bodies) => bodies,
            Err(cause) => return Outcome::refused(format!("{cause}. Nothing was signed.")),
        };
        let against = roster::hex::encode(&state.root());
        let Some(confirmed) = confirm else {
            return Outcome::PolicyPreview(crate::control::PolicyPreview {
                network: network.label().to_string(),
                change,
                lines: crate::policing::preview(state, after),
                acts: bodies.len(),
                first: state.params.policy.is_none() && after.params.policy.is_some(),
                against,
            });
        };
        // What is signed is what the person saw: a roster that moved since
        // could make the same words mean another change.
        if confirmed != against {
            return Outcome::refused(MOVED_WHILE_DECIDING.to_owned());
        }
        let label = network.label().clone();
        if bodies.len() > 1 && !signs_here(network.node().identity()) {
            return Outcome::refused(format!(
                "this change takes {} acts, and this device's key signs elsewhere one act at a \
                 time: apply the policy in parts of fewer groups. Nothing was signed.",
                bodies.len()
            ));
        }
        let mut outcome = Outcome::Done;
        for body in bodies {
            let issued = crate::clock::signing_time();
            let current = match network.node().state().await {
                Ok(current) => current,
                Err(cause) => return Outcome::refused(cause.to_string()),
            };
            outcome = self.sign_one(network, &label, &current, body, issued).await;
            if !matches!(outcome, Outcome::Reported(_)) {
                return outcome;
            }
        }
        outcome
    }

    /// The network an admin's act on its roster is for, with its state, where
    /// this device may sign one now; refused in words otherwise, with nothing
    /// signed.
    async fn for_an_admin_act(
        &self,
        which: Option<&Label>,
        act: &str,
    ) -> core::result::Result<(Arc<Network>, roster::state::RosterState), Outcome> {
        let network = self.which(which).await.map_err(|cause| Outcome::Failed {
            message: cause.to_string(),
            left_behind: Vec::new(),
        })?;
        let state = network.node().state().await.map_err(|cause| Outcome::Failed {
            message: format!("the roster does not describe a network: {cause}"),
            left_behind: Vec::new(),
        })?;
        if !state.is_admin(&network.node().identity().device_id()) && !as_founder() {
            return Err(Outcome::refused(format!(
                "only an admin of the network {act}. Nothing was signed."
            )));
        }
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Err(Outcome::refused(format!(
                "this network makes this device an admin, and {refusal}. Nothing was signed."
            )));
        }
        if let Some(refusal) = self.already_waiting().await {
            return Err(refusal);
        }
        Ok((network, state))
    }

    /// What a board provisioned for a network starts from: read by its admin's
    /// production station (`scalable-membership` 15.4).
    async fn provisioning(&self, which: Option<&Label>) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let state = match network.node().state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("the roster does not describe a network: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };
        if !state.is_admin(&network.node().identity().device_id()) && !as_founder() {
            return Outcome::refused(
                "only an admin of the network provisions boards for it: this device is not one."
                    .to_owned(),
            );
        }
        match network.node().read_roster(crate::snapshots::provisioning).await.flatten() {
            Some(provisioning) => Outcome::Provisioning(provisioning),
            None => Outcome::refused(
                "this device holds no root of the network naming a relay, so a board has nothing to start from."
                    .to_owned(),
            ),
        }
    }

    /// Moves or resizes a network's IPv4 block, as its admin: one change of
    /// its parameters, every offset kept (`scalable-membership` 19.4).
    async fn set_ipv4_block(&self, which: Option<&Label>, text: &str) -> Outcome {
        let (network, state) = match self.for_an_admin_act(which, "moves its IPv4 block").await {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        let block = match crate::founding::ipv4_range(Some(text)) {
            Ok(block) => block.unwrap_or(roster::types::Ipv4Range::DEFAULT),
            Err(refusal) => return Outcome::refused(refusal),
        };
        let current = state.params.ipv4_range();
        if block == current {
            return Outcome::refused(format!(
                "{block} is the network's block already. Nothing was signed."
            ));
        }
        // Each offset must name one of the new block's hosts, or its device
        // would lose its address.
        let hosts = block.hosts();
        let highest = state
            .devices
            .iter()
            .filter_map(|(device, leaf)| {
                leaf.settings.ipv4.map(|offset| (u32::from_be_bytes(offset), device))
            })
            .max_by_key(|(offset, _)| *offset);
        if let Some((offset, device)) = highest
            && u64::from(offset) > hosts
        {
            let name = state.devices.get(&device).map(|leaf| leaf.record.name.clone());
            let needed = crate::founding::prefix_for_hosts(u64::from(offset));
            return Outcome::refused(format!(
                "{block} holds {hosts} hosts, and {} holds offset {offset}, {}. A block of /{needed} \
                 or wider keeps every device's address. Nothing was signed.",
                crate::control::Named::new(&device, name),
                current
                    .address_at(offset.to_be_bytes())
                    .map_or_else(String::new, |address| std::net::Ipv4Addr::from(address)
                        .to_string()),
            ));
        }
        let params = state.params.clone().in_ipv4_range(block);
        let label = network.label().clone();
        let issued = crate::clock::signing_time();
        self.sign_parameters(&network, &label, &state, params, issued).await
    }

    /// Excludes a block from a network's IPv4 route, or includes it again: on
    /// this device, kept beside the network's log, or `everywhere`, as one
    /// signed change of the network's parameters (`scalable-membership` 19.7).
    async fn route_exclusion(
        &self,
        which: Option<&Label>,
        text: &str,
        include: bool,
        everywhere: bool,
    ) -> Outcome {
        let block = match text.parse::<roster::types::Excluded>() {
            Ok(block) => block,
            Err(cause) => {
                return Outcome::refused(format!(
                    "`{}` is not a block ({cause}): write a.b.c.d/len, from /10 to one address, \
                     or a.b.c.d. Nothing was changed.",
                    crate::control::shown(text)
                ));
            }
        };
        let (network, state) = if everywhere {
            match self.for_an_admin_act(which, "excludes from its route for everyone").await {
                Ok(held) => held,
                Err(refused) => return refused,
            }
        } else {
            let network = match self.which(which).await {
                Ok(network) => network,
                Err(cause) => {
                    return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
                }
            };
            let state = match network.node().state().await {
                Ok(state) => state,
                Err(cause) => {
                    return Outcome::Failed {
                        message: format!("the roster does not describe a network: {cause}"),
                        left_behind: Vec::new(),
                    };
                }
            };
            (network, state)
        };
        let range = state.params.ipv4_range();
        let inside = range.prefix_len() <= block.prefix_len() && range.contains(block.address());
        if !include && !inside {
            return Outcome::refused(format!(
                "{block} is not inside the network's block, {range}: nothing of it is routed to \
                 exclude. Nothing was changed."
            ));
        }
        let mut list = if everywhere {
            state.params.excluded.clone()
        } else {
            crate::state::excluded_here(network.paths.root())
        };
        let held = list.contains(&block);
        match (include, held) {
            (false, true) => {
                return Outcome::refused(format!(
                    "{block} is excluded already. Nothing was changed."
                ));
            }
            (true, false) => {
                return Outcome::refused(format!(
                    "{block} is not excluded {}. Nothing was changed.",
                    if everywhere { "for everyone" } else { "on this device" }
                ));
            }
            (false, false) => list.push(block),
            (true, true) => list.retain(|held| *held != block),
        }
        if everywhere {
            let params = match state.params.with_excluded(list) {
                Ok(params) => params,
                Err(cause) => return Outcome::refused(format!("{cause}. Nothing was signed.")),
            };
            let label = network.label().clone();
            let issued = crate::clock::signing_time();
            return self.sign_parameters(&network, &label, &state, params, issued).await;
        }
        list.sort();
        if let Err(cause) = crate::state::keep_excluded_here(network.paths.root(), &list) {
            return Outcome::Failed {
                message: format!("the exclusion could not be kept: {cause}"),
                left_behind: Vec::new(),
            };
        }
        self.reconcile().await;
        Outcome::Reported(self.report().await)
    }

    /// Gives a device the lowest IPv4 offset no member holds, as an admin.
    async fn give_ipv4(&self, which: Option<&Label>, target: &crate::control::Target) -> Outcome {
        const CHOOSE: &str = "Rename one of them first, so that each answers to a name of its own.";
        let (network, state) = match self.for_an_admin_act(which, "gives IPv4 addresses").await {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        let found = match crate::revoking::find(&state, target, CHOOSE) {
            Ok(found) => found,
            Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was signed.")),
        };
        if let Some(refusal) =
            founders_alone(&state, &found.record.id, "peerfectly ipv4 give <device>")
        {
            return refusal;
        }
        let named = crate::control::Named::new(&found.record.id, Some(found.record.name.clone()));
        let range = state.params.ipv4_range();
        if let Some(address) = found.settings.ipv4.and_then(|offset| range.address_at(offset)) {
            return Outcome::refused(format!(
                "{named} holds {} already. Nothing was signed.",
                std::net::Ipv4Addr::from(address)
            ));
        }
        let Some(offset) = state.free_offsets(1) else {
            return Outcome::refused(format!(
                "the network's block, {range}, has no address free. Grow it with `ipv4 block`. \
                 Nothing was signed."
            ));
        };
        let body = roster::types::OperationBody::SetDevice {
            device: found.record.id,
            change: roster::leaf::SettingsChange {
                ipv4: Some(Some(offset)),
                ..roster::leaf::SettingsChange::default()
            },
        };
        let label = network.label().clone();
        let issued = crate::clock::signing_time();
        self.sign_one(&network, &label, &state, body, issued).await
    }

    /// Signs new parameters for a network as its admin, and carries them.
    ///
    /// **One path for every parameter change**, so the admin check, the custody
    /// prompt, a signature made elsewhere and the refusals are the same for any
    /// change of parameters.
    async fn sign_parameters(
        &self,
        network: &Arc<Network>,
        label: &Label,
        state: &roster::state::RosterState,
        params: roster::types::NetworkParams,
        issued: u64,
    ) -> Outcome {
        let body = roster::types::OperationBody::SetNetwork(params);
        self.sign_one(network, label, state, body, issued).await
    }

    /// Signs one operation as the network's admin, and carries it: here where
    /// the key answers here, elsewhere where it does not, the snapshot owed
    /// beside it.
    async fn sign_one(
        &self,
        network: &Arc<Network>,
        label: &Label,
        state: &roster::state::RosterState,
        body: roster::types::OperationBody,
        issued: u64,
    ) -> Outcome {
        let node = network.node();
        let identity = node.identity();
        let prepared_against = node.moment().await;
        let author = author_in(identity, state);
        let core = match roster::types::OperationCore::new(
            issued,
            author.algorithm,
            body,
            prepared_against.heads.clone(),
            author.key_id,
            state.network,
        ) {
            Ok(core) => core,
            Err(cause) => return Outcome::refused(cause.to_string()),
        };

        if !signs_here(identity) {
            let requests = Self::with_owed_snapshot(node, core::slice::from_ref(&core)).await;
            let resume = Resume::ChangingParameters { label: label.clone(), prepared_against };
            return self.wants_signatures(requests, identity, label, resume).await;
        }
        match identity.sign_operation(&core) {
            Ok(signed) => self.carry_relay_change(network, signed).await,
            Err(cause) => Outcome::refused(crate::control::declined(&cause)),
        }
    }

    /// Keeps a parameter change that was signed elsewhere, and the snapshot
    /// signed with it.
    async fn relay_change_signed(
        &self,
        label: &Label,
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let artifacts =
            match self.verified_batch(&network, prepared_against, requests, signatures).await {
                Ok(artifacts) => artifacts,
                Err(refused) => return refused,
            };
        let mut artifacts = artifacts.into_iter();
        let Some(signed) = artifacts.next() else {
            return Outcome::refused("the batch held no change".to_owned());
        };
        let carried = self.carry_relay_change(&network, signed).await;
        self.with_the_snapshot(&network, carried, artifacts.next()).await
    }

    /// Puts a signed relay change into the roster, bringing the network up to
    /// carry it — as every administrative act does.
    async fn carry_relay_change(&self, network: &Arc<Network>, signed: Vec<u8>) -> Outcome {
        // Refused by the roster, nothing changed; held, it changed, whether or
        // not the network comes up now to carry it. Said apart: a phone, whose
        // network only the app can bring up, said only that it would not come
        // up, and a person who had replaced the founder's words did it again
        // with the old ones (2026-11-24).
        if let Err(cause) = network.node().admit_without_activating(&signed).await {
            return Outcome::Failed {
                message: format!("nothing was changed: {cause}"),
                left_behind: Vec::new(),
            };
        }
        match self.carried_by(network).await {
            Ok(false) => Outcome::Reported(self.report().await),
            Ok(true) => Outcome::Reported(
                self.report().await.with_note("the network was brought up to carry it"),
            ),
            Err(cause) => Outcome::Failed {
                message: format!(
                    "the change is signed and held, and takes effect here: the network would not \
                     come up to carry it ({cause}), so it goes out when the network is on"
                ),
                left_behind: Vec::new(),
            },
        }
    }

    /// Holds a prepared batch, and asks for its signatures.
    ///
    /// **Nothing is signed and nothing has changed** when this answers. What goes
    /// back carries, for each item, the bytes to sign and the artifact they commit
    /// to — the second so that whoever asks a person can read the act out of what
    /// will happen, rather than out of a description this process sent alongside
    /// it. The one word sent beside them is the network's label, which says whose
    /// key rather than what act; see `SignaturesWanted::network`.
    async fn wants_signatures(
        &self,
        requests: Vec<identity::detached::SigningRequest>,
        identity: &identity::NodeIdentity,
        label: &Label,
        resume: Resume,
    ) -> Outcome {
        let items = requests.iter().map(crate::control::ToSign::from_request).collect();
        let asked = self.asking.lock().await.clone();
        let (id, lapsed) = {
            let mut unsigned = self.unsigned.lock().await;
            let id = unsigned.issue_for(requests, resume, crate::clock::now_ms(), asked);
            (id, unsigned.lapsed())
        };
        self.tidy_after(lapsed).await;
        let founder = if as_founder() {
            match self.named(label).await {
                Ok(network) => network
                    .node()
                    .state()
                    .await
                    .ok()
                    .map(|state| crate::control::FounderPublic::of(&state.params.founder)),
                Err(_) => None,
            }
        } else {
            None
        };
        Outcome::NeedsSignatures(crate::control::SignaturesWanted {
            id,
            key: if founder.is_some() { "founder".to_owned() } else { reference_of(identity) },
            network: label.to_string(),
            items,
            keys: self.keys.keys_directory(),
            founder,
        })
    }

    /// Tidies after acts that ended without being applied — declined, or left to
    /// expire.
    ///
    /// A founding is the one that leaves something: it made a directory and an
    /// identity before it stopped at its signature. A batch nobody signed leaves
    /// no network, so it must not leave a directory either — or the next start
    /// reports a network the person never had.
    async fn tidy_after(&self, ended: Vec<Resume>) {
        for act in ended {
            // A founding or a join whose proof nobody signed leaves a
            // directory holding keys and nothing else.
            if let Resume::Founding { label, .. } | Resume::JoinProof { label, .. } = act {
                let _discarded = self.home.discard_unfounded(&label);
            }
        }
    }

    /// The requests for `cores`, followed by the snapshot the network will be
    /// owed once they are in, if it will be.
    ///
    /// The snapshot is prepared **with** the operations rather than after them,
    /// over a preview of the roster they make: a person is shown the whole act and
    /// asked once, where signing the snapshot afterwards asked twice and showed the
    /// second only once the first was authorised.
    async fn with_owed_snapshot(
        node: &Arc<crate::node::Node>,
        cores: &[roster::types::OperationCore],
    ) -> Vec<identity::detached::SigningRequest> {
        let founder = match node.state().await {
            Ok(state) if as_founder() => founder_public(&state.params.founder),
            _ => None,
        };
        let key = founder.unwrap_or_else(|| node.identity().signing_key().public_key());
        // The root that follows is signed by this daemon with the attestation
        // key once the operations are in: nothing about it is the person's to
        // authorise, so it is not part of what they are asked to sign.
        cores.iter().map(|core| identity::detached::prepare_operation(core, &key)).collect()
    }

    /// Answers a command from a platform that does not distinguish between
    /// people.
    ///
    /// A phone is one: the device is the person's, there is no second account,
    /// and there is nobody for a network to belong to. Kept as its own entry
    /// point rather than as a default argument, so that a platform which *can*
    /// tell has to say so rather than fall into this by omission.
    pub async fn handle(&self, command: Command) -> Outcome {
        self.handle_for(&crate::control::Caller::Unattributed, command).await
    }

    /// Answers a command from somebody the platform identified.
    ///
    /// The caller comes from the channel and never from the command: a client
    /// that could say who it is, is a client that can say it is somebody else.
    pub async fn handle_for(&self, caller: &crate::control::Caller, command: Command) -> Outcome {
        // Held for the act, so that what is recorded for a network founded or
        // joined here is who asked for it rather than who happened to be asking
        // when the writing got round to it.
        *self.asking.lock().await = caller.clone();

        let logged = command.logged().map(|(word, network)| (word, network.map(str::to_owned)));

        // **Before the command is answered, not inside it.** A check in each arm
        // is a check somebody can forget to write, and the arm that forgot would
        // be the one that let anybody through.
        let outcome = match self.may_ask(caller, &command).await {
            Err(refusal) => Outcome::not_allowed(refusal),
            Ok(()) => self.answer(command).await,
        };

        // The word, the network and the kind of answer: chosen fields, never the
        // command — see `Command::logged`.
        if let Some((act, network)) = logged {
            tracing::info!(
                who = caller.name().unwrap_or("this device's person"),
                act,
                network = network.as_deref().unwrap_or("-"),
                outcome = outcome.kind(),
                "asked"
            );
        }
        outcome
    }

    /// Whether this caller may ask this command, per `Command::needs`.
    ///
    /// **What it does not decide is whether the command makes sense.** A network
    /// that is not there, a label that will not parse, an act that is not in
    /// flight: all of those are the command's own to report, and answering them
    /// here would turn every mistake into *«you are not authorised»*, which sends
    /// a person to an administrator over a typing error.
    async fn may_ask(
        &self,
        caller: &crate::control::Caller,
        command: &Command,
    ) -> core::result::Result<(), String> {
        // An administrator first, for everything but reading and turning one's
        // own networks on and off: one rule, the one the usage shows. Then whose
        // network or act it is.
        if command.needs_an_administrator() {
            Self::on_the_machine(caller)?;
        }
        match command.needs() {
            crate::control::Needs::Nobody => Ok(()),

            crate::control::Needs::TheMachine => Self::on_the_machine(caller),

            // Both, the machine first: an owner without elevation is told what
            // is missing is the elevation, not that the network is someone else's.
            crate::control::Needs::TheOwnerOfAsAdministrator(which) => {
                Self::on_the_machine(caller)?;
                let Ok(label) = Self::wanted(which) else { return Ok(()) };
                let Ok(network) = self.which(label.as_ref()).await else { return Ok(()) };
                Self::belongs_to(caller, &network.paths, network.label())
            }

            crate::control::Needs::TheOwnerOf(which) => {
                let Ok(label) = Self::wanted(which) else { return Ok(()) };
                let Ok(network) = self.which(label.as_ref()).await else { return Ok(()) };
                Self::belongs_to(caller, &network.paths, network.label())
            }

            crate::control::Needs::WhoeverBeganTheAct => self.began_it(caller, command).await,
        }
    }

    /// Whether a network is this caller's.
    /// Whether this caller may act on the machine.
    fn on_the_machine(caller: &crate::control::Caller) -> core::result::Result<(), String> {
        // **Where the platform draws no distinction, there is nothing to
        // check.** A phone has one person, and refusing them the machine
        // would mean it could not stop its own daemon.
        //
        // Not a hole on a platform that *does* draw it: there, a caller
        // the channel could not identify never reaches this at all — the
        // connection is refused before a command is answered, which
        // `serving::a_caller_that_cannot_be_established_is_refused`
        // holds.
        let nobody_to_ask = matches!(caller, crate::control::Caller::Unattributed);
        if nobody_to_ask || caller.may_act_on_the_machine() {
            Ok(())
        } else {
            Err(format!(
                "that is an administrator's on this machine, and you are {}. Nothing was \
                 changed.",
                crate::control::AUTHORISATION
            ))
        }
    }

    fn belongs_to(
        caller: &crate::control::Caller,
        paths: &crate::state::Paths,
        label: &Label,
    ) -> core::result::Result<(), String> {
        if caller.is(crate::state::read_owner(paths).as_deref()) {
            return Ok(());
        }
        Err(format!(
            "`{label}` belongs to somebody else on this machine, and you are {}. Nothing \
             about it was changed.",
            crate::control::AUTHORISATION
        ))
    }

    /// Whether the act this command finishes was begun by this caller.
    ///
    /// Three things can be in flight and they are owned differently. A
    /// **founding** or a **relay move** carries the person who began it. A
    /// **join** has no network yet, and its directory records whose it is. A
    /// **signature** belongs to whoever the act waiting for it was issued to.
    ///
    /// Where nothing is in flight, this allows: the command will say so itself,
    /// and it says it better.
    async fn began_it(
        &self,
        caller: &crate::control::Caller,
        command: &Command,
    ) -> core::result::Result<(), String> {
        let mistaken = || {
            format!(
                "that was begun by somebody else on this machine, and you are {}. Nothing was \
                 changed.",
                crate::control::AUTHORISATION
            )
        };

        // A signature answers an act by its id, and the id is the issuing time
        // and a counter — not a secret. Which is why the act remembers who it
        // was issued to rather than treating knowing the id as evidence.
        if let Command::Signed { id, .. } | Command::NotSigned { id } = command {
            return match self.unsigned.lock().await.asked_by(id) {
                None => Ok(()),
                Some(began) if began == caller => Ok(()),
                Some(_) => Err(mistaken()),
            };
        }

        if let Command::CancelJoin { label } = command {
            let Ok(label) = Label::new(label) else { return Ok(()) };
            if !self.joins.lock().await.contains_key(&label) {
                return Ok(());
            }
            let paths = self.home().paths_for(&label);
            return Self::belongs_to(caller, &paths, &label);
        }

        let waiting = self.pending.lock().await;
        match &*waiting {
            None => Ok(()),
            Some(Pending::Founding { for_whom, .. } | Pending::ChangingRelay { for_whom, .. }) => {
                if for_whom == caller {
                    Ok(())
                } else {
                    Err(mistaken())
                }
            }
        }
    }

    /// Hands a network to whoever asked, where they may act on the machine.
    ///
    /// How a network survives the account that made it being deleted. It is also
    /// how one person takes another's, which is why it is privileged and why
    /// what it did is recorded rather than left to look as though it had always
    /// been so.
    async fn take_ownership(&self, which: Option<&Label>) -> Outcome {
        let asking = self.asking.lock().await.clone();
        if !asking.may_act_on_the_machine() {
            return Outcome::refused(
                "taking a network that belongs to somebody else on this machine is an \
                 administrator's act. Nothing was changed."
                    .to_owned(),
            );
        }
        let Some(name) = asking.name() else {
            return Outcome::refused(
                "this platform does not say who is asking, so there is nobody to give it to."
                    .to_owned(),
            );
        };

        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        if let Err(cause) = crate::state::take_ownership(&network.paths, name) {
            return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
        }
        Outcome::Reported(
            self.report().await.with_note("that network was taken; it belongs to you now"),
        )
    }

    /// Holds an act until a signing key is made where a person can be asked.
    ///
    /// Returns `None` when there is nothing to wait for — the key store here can
    /// make its own — and the caller carries on.
    async fn wants_a_key(&self, paths: &crate::state::Paths, then: Unfinished) -> Option<Outcome> {
        let asked = self.keys.must_be_made_elsewhere(paths)?;
        // A network being joined has no name here yet: its label is a
        // placeholder until it arrives, and a person shown `network` would be
        // shown a word that means nothing. Empty says *the one being joined*.
        // A network being joined has no name here yet, and one being recovered
        // keeps the one it has: the directory its new key is made in is a
        // passing one.
        let network = match &then {
            Unfinished::Joining { .. } => String::new(),
            Unfinished::Recovering { label, .. } => label.to_string(),
            Unfinished::Founding { .. } => asked.network,
        };

        let issued = crate::clock::now_ms();
        let id = format!("k{issued:x}");
        *self.unkeyed.lock().await = Some(Unkeyed {
            id: id.clone(),
            issued,
            by: self.asking.lock().await.clone(),
            paths: paths.clone(),
            name: asked.name.clone(),
            then,
        });
        Some(Outcome::NeedsKey(crate::control::KeyWanted {
            id,
            name: asked.name,
            network,
            keys: self.keys.keys_directory(),
        }))
    }

    /// Takes up an act that was waiting for its key.
    ///
    /// The identity is written from the key that was made — **not** from one this
    /// process makes — and then the act is re-entered from the top, where it
    /// finds the identity already there.
    async fn key_made(&self, id: &str, public: Vec<u8>) -> Outcome {
        let waiting = self.unkeyed.lock().await.take();
        let Some(held) = waiting else {
            return Outcome::refused(
                "no act is waiting for a key. It may have been completed already, or abandoned"
                    .to_owned(),
            );
        };
        if held.id != id {
            // Put back what was not asked about: answering the wrong act must not
            // end the right one.
            *self.unkeyed.lock().await = Some(held);
            return Outcome::refused(
                "no act is waiting for a key under that name. Nothing was changed".to_owned(),
            );
        }
        if crate::clock::now_ms().saturating_sub(held.issued) > crate::signing::WAITS_FOR {
            return Outcome::refused(
                "the act waited too long for a key and was dropped. Nothing was made; ask for it \
                 again"
                    .to_owned(),
            );
        }

        // Still wanted? An identity that appeared while this waited was made by
        // something else, and is not overwritten.
        if self.keys.must_be_made_elsewhere(&held.paths).is_some() {
            let made = crate::keys::Made { name: held.name.clone(), public };
            if let Err(cause) = self.keys.identity_from(&held.paths, &made) {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        }

        match held.then {
            Unfinished::Recovering { label, revoke, another_name } => {
                AS_FOUNDER.scope(true, self.recover(Some(&label), &revoke, another_name)).await
            }
            Unfinished::Founding { label, wanted } => {
                self.finish_founding(label, *wanted, &held.by).await
            }
            Unfinished::Joining { label, name, invite } => {
                self.join_under(label, &name, invite).await
            }
        }
    }

    /// Answers a command.
    async fn answer(&self, command: Command) -> Outcome {
        match command {
            // The act inside, with the founder's key as its author. A founding
            // and a join are not acts the founder signs, and nothing nests.
            Command::AsFounder(inner) => match *inner {
                Command::Found { .. } | Command::Join { .. } | Command::AsFounder(_) => {
                    Outcome::refused(
                        "that is not an act the founder's words sign. Nothing was signed."
                            .to_owned(),
                    )
                }
                inner => AS_FOUNDER.scope(true, Box::pin(self.answer(inner))).await,
            },
            Command::ReplaceFounder { network, founder } => match Self::wanted(network) {
                Ok(label) => {
                    AS_FOUNDER.scope(true, self.replace_founder(label.as_ref(), &founder)).await
                }
                Err(refusal) => Self::said(Err(refusal)),
            },
            Command::FounderSession { network, transport } => match Self::wanted(network) {
                Ok(label) => self.founder_session(label.as_ref(), &transport).await,
                Err(refusal) => Self::said(Err(refusal)),
            },
            Command::History { network, by } => match Self::wanted(network) {
                Ok(label) => self.history(label.as_ref(), by.as_deref()).await,
                Err(refusal) => Self::said(Err(refusal)),
            },
            Command::Recover { network, revoke, another_name } => match Self::wanted(network) {
                Ok(label) => {
                    AS_FOUNDER
                        .scope(true, self.recover(label.as_ref(), &revoke, another_name))
                        .await
                }
                Err(refusal) => Self::said(Err(refusal)),
            },
            Command::Status => Outcome::Reported(self.report().await),
            // A reading command that names a network is asking about that one,
            // so a name this device does not hold is a mistake to say rather
            // than a report about everything else. Naming none is not a mistake:
            // reading about them all shows more than was asked for and changes
            // nothing, which is why `up` and `down` refuse there and these do
            // not.
            // `peers` looks before it answers: without background dialling a
            // device does not know, unprompted, which members are up.
            Command::Peers { network, after: Some(after) } => match Self::wanted(network) {
                Ok(Some(label)) => match self.named(&label).await {
                    Ok(found) => self.peers_after(&found, &after).await,
                    Err(refusal) => Self::said(Err(refusal)),
                },
                Ok(None) => Outcome::Failed {
                    message: "a page of devices is asked of one network: name it".to_owned(),
                    left_behind: Vec::new(),
                },
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Peers { network, after: None } => match Self::wanted(network) {
                Ok(Some(label)) => match self.named(&label).await {
                    Ok(_) => {
                        self.probe(Some(&label)).await;
                        Outcome::Reported(self.report().await)
                    }
                    Err(refusal) => Self::said(Err(refusal)),
                },
                Ok(None) => {
                    self.probe(None).await;
                    Outcome::Reported(self.report().await)
                }
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Provisioning { network } => match Self::wanted(network) {
                Ok(label) => self.provisioning(label.as_ref()).await,
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Reach { network, transport } => match Self::wanted(Some(network)) {
                Ok(Some(label)) => match self.named(&label).await {
                    Ok(found) => Self::reach(&found, &transport).await,
                    Err(refusal) => Self::said(Err(refusal)),
                },
                Ok(None) => Outcome::Failed {
                    message: "a member is reached in a network: name it".to_owned(),
                    left_behind: Vec::new(),
                },
                Err(cause) => Self::said(Err(cause)),
            },
            // Asked of one network by name: which one a person meant is the
            // surface's to settle, from what the person may see.
            Command::Revoked { network, after } => match Self::wanted(network) {
                Ok(Some(label)) => match self.named(&label).await {
                    Ok(found) => self.revoked_after(&found, after.as_deref()).await,
                    Err(refusal) => Self::said(Err(refusal)),
                },
                Ok(None) => Outcome::Failed {
                    message: "the revoked devices are asked of one network: name it".to_owned(),
                    left_behind: Vec::new(),
                },
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Address { network } => match Self::wanted(network) {
                Ok(Some(label)) => match self.named(&label).await {
                    Ok(_) => Outcome::Reported(self.report().await),
                    Err(refusal) => Self::said(Err(refusal)),
                },
                Ok(None) => Outcome::Reported(self.report().await),
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Up { network } => match Self::wanted(network) {
                Ok(label) => Self::said(self.bring_up(label.as_ref()).await),
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Down { network } => match Self::wanted(network) {
                Ok(label) => Self::said(self.take_down(label.as_ref()).await),
                Err(cause) => Self::said(Err(cause)),
            },
            // Stopping is not an act on one network. Every one this device holds
            // goes down, because the daemon is going away and leaving a tunnel up
            // with nothing driving it would leave routes to nowhere.
            Command::Stop => {
                *self.stopping.lock().await = true;
                Self::said(self.take_all_down().await)
            }
            Command::Invite { network, name, admin, light, groups, ipv4, minutes } => {
                match Self::wanted(network) {
                    Ok(label) => {
                        let asked = Inviting { name, admin, light, groups, ipv4, minutes };
                        self.invite(label.as_ref(), asked).await
                    }
                    Err(cause) => Self::said(Err(cause)),
                }
            }
            Command::Withdraw { network, name } => match Self::wanted(network) {
                Ok(label) => self.withdraw(label.as_ref(), &name).await,
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Pending { network } => match Self::wanted(network) {
                Ok(label) => self.pending_list(label.as_ref()).await,
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Approve { network, name, replace } => match Self::wanted(network) {
                Ok(label) => self.approve(label.as_ref(), &name, replace).await,
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Reject { network, name } => match Self::wanted(network) {
                Ok(label) => self.reject(label.as_ref(), &name).await,
                Err(cause) => Self::said(Err(cause)),
            },
            Command::CancelJoin { label } => self.cancel_join(&label).await,
            // A name is checked where it enters: refused before anything is made
            // or sent when it is not one a resolver can answer, and lowered when
            // it is.
            Command::Join { invite, name, admin } => match crate::names::usable(&name) {
                Ok(name) => self.begin_joining(&invite, &name, admin).await,
                Err(unusable) => {
                    Outcome::Failed { message: unusable.to_string(), left_behind: Vec::new() }
                }
            },
            Command::Confirm => self.confirm().await,
            Command::Abandon => {
                // A batch being put together is let go with whatever else waits.
                // A founding or a move that is abandoned has signed nothing and
                // opened no socket: dropping it is the whole of it.
                *self.staged.lock().await = (None, Vec::new());
                let _dropped = self.pending.lock().await.take();
                Outcome::Done
            }
            Command::Revoke { network, target, reason } => match Self::wanted(network) {
                Ok(label) => self.revoke(label.as_ref(), &target, &reason, false).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::RevokeVoiding { network, target, reason } => match Self::wanted(network) {
                Ok(label) => self.revoke(label.as_ref(), &target, &reason, true).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::RevokeFrom { network, target, reason, from, again } => {
                let Some(from) = roster::id::OperationId::from_hex(from.trim()) else {
                    return Outcome::refused(format!(
                        "`{}` is not an act's id as `history` lists it. Nothing was signed.",
                        crate::control::shown(&from)
                    ));
                };
                if !as_founder() {
                    return Outcome::refused(
                        "voiding an admin's acts is the founder's to sign: revoke it with \
                         `--founder`. Nothing was signed."
                            .to_owned(),
                    );
                }
                match Self::wanted(network) {
                    Ok(label) => {
                        self.revoke_from(label.as_ref(), &target, &reason, Some(&from), &again)
                            .await
                    }
                    Err(cause) => {
                        Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                    }
                }
            }
            Command::StageBatch { network, devices } => {
                let mut staged = self.staged.lock().await;
                if staged.0 != network {
                    *staged = (network, Vec::new());
                }
                if staged.1.len().saturating_add(devices.len())
                    > usize::try_from(roster::limits::MAX_BATCH_ENTRIES).unwrap_or(usize::MAX)
                {
                    *staged = (None, Vec::new());
                    return Outcome::refused(format!(
                        "a batch holds at most {} devices. Nothing was kept.",
                        roster::limits::MAX_BATCH_ENTRIES
                    ));
                }
                staged.1.extend(devices);
                Outcome::Staged { count: u64::try_from(staged.1.len()).unwrap_or(u64::MAX) }
            }
            Command::AdmitBatch { network, label, light, groups, ipv6_only, reviewed } => {
                match Self::wanted(network.clone()) {
                    Ok(which) => {
                        let wanted = BatchWanted { label, light, groups, ipv6_only };
                        self.admit_batch(network, which.as_ref(), &wanted, reviewed).await
                    }
                    Err(cause) => Self::said(Err(cause)),
                }
            }
            Command::Groups { network, device, set, confirm } => match Self::wanted(network) {
                Ok(label) => {
                    self.groups(label.as_ref(), &device, set.as_deref(), confirm.as_deref()).await
                }
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::Policy { network, action, confirm } => match Self::wanted(network) {
                Ok(label) => self.policy(label.as_ref(), &action, confirm.as_deref()).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::SetAnchors { network, anchors } => match Self::wanted(network) {
                Ok(label) => self.set_anchors(label.as_ref(), &anchors).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::SetIpv4Block { network, block } => match Self::wanted(network) {
                Ok(label) => self.set_ipv4_block(label.as_ref(), &block).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::Route { network, block, include, everywhere } => match Self::wanted(network) {
                Ok(label) => {
                    self.route_exclusion(label.as_ref(), &block, include, everywhere).await
                }
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::GiveIpv4 { network, device } => match Self::wanted(network) {
                Ok(label) => self.give_ipv4(label.as_ref(), &device).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::Rename { network, target, name } => match Self::wanted(network) {
                Ok(label) => self.rename(label.as_ref(), &target, &name).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::Demote { network, target } => match Self::wanted(network) {
                Ok(label) => self.demote(label.as_ref(), &target).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::TakeOwnership { network } => match Self::wanted(network) {
                Ok(label) => self.take_ownership(label.as_ref()).await,
                Err(cause) => {
                    Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                }
            },
            Command::Signed { id, signatures } => self.signed(&id, &signatures).await,
            Command::KeyMade { id, public } => self.key_made(&id, public).await,
            Command::Expose { network, protocol, port } => match Self::wanted(network) {
                Ok(label) => self.expose(label.as_ref(), protocol, port).await,
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Unexpose { network, protocol, port } => match Self::wanted(network) {
                Ok(label) => self.unexpose(label.as_ref(), protocol, port).await,
                Err(cause) => Self::said(Err(cause)),
            },
            Command::Exposed { network } => match Self::wanted(network) {
                Ok(label) => self.exposed(label.as_ref()).await,
                Err(cause) => Self::said(Err(cause)),
            },
            // A relay is given written out, `key@host:port`, or as the host of
            // its relay container, which is asked for its key.
            Command::ChangeRelay { network, relay, immediately } => {
                let given = match crate::relay::Given::read(&relay) {
                    Ok(given) => given,
                    Err(refusal) => {
                        return Outcome::Failed { message: refusal, left_behind: Vec::new() };
                    }
                };
                match Self::wanted(network) {
                    Ok(label) => self.change_relay(label.as_ref(), given, immediately).await,
                    Err(cause) => Self::said(Err(cause)),
                }
            }
            // Said rather than left to expire: the act is over the moment a
            // person declines, and holding it for five more minutes would leave
            // something completable that nobody means to complete.
            Command::NotSigned { id } => {
                let ended = self.unsigned.lock().await.abandon(&id);
                self.tidy_after(ended.into_iter().collect()).await;
                Outcome::Done
            }
            Command::Forget { label, last_admin } => self.forget(&label, last_admin).await,
            Command::Waiting => self.waiting_on().await,
            Command::Found {
                founder,
                label,
                name,
                suffix,
                relay,
                ipv4_range,
                devices,
                window_days,
            } => {
                let founder = match founder.keys() {
                    Ok(keys) => keys,
                    Err(refusal) => {
                        return Outcome::Failed {
                            message: format!("{refusal}. Nothing was signed."),
                            left_behind: Vec::new(),
                        };
                    }
                };
                let name = match crate::names::usable(&name) {
                    Ok(name) => name,
                    Err(unusable) => {
                        return Outcome::Failed {
                            message: unusable.to_string(),
                            left_behind: Vec::new(),
                        };
                    }
                };
                // A relay is given written out, `key@host:port`, or as the host
                // of its relay container, which is asked for its key.
                let given = match relay.as_deref().map(crate::relay::Given::read).transpose() {
                    Ok(given) => given,
                    Err(refusal) => {
                        return Outcome::Failed { message: refusal, left_behind: Vec::new() };
                    }
                };
                // Before anything else, and before any host is asked: a range
                // that is not allowed is refused with nothing signed.
                let named = ipv4_range.as_deref().map(str::trim).filter(|text| !text.is_empty());
                let ipv4_range = match named {
                    Some(_) => crate::founding::ipv4_range(named),
                    // Proposed: at random, so two founders who never met do
                    // not both take the first free block.
                    None => crate::founding::propose_block(
                        devices.unwrap_or(crate::founding::DEFAULT_EXPECTED),
                        &self.taken_blocks().await,
                        &mut |count| {
                            let mut bytes = [0_u8; 8];
                            // Without randomness, the first free block after
                            // the first: still free, only less spread.
                            if getrandom::fill(&mut bytes).is_err() {
                                return 0;
                            }
                            u64::from_le_bytes(bytes).checked_rem(count).unwrap_or(0)
                        },
                    )
                    .map(|block| (block != roster::types::Ipv4Range::DEFAULT).then_some(block)),
                };
                let ipv4_range = match ipv4_range {
                    Ok(range) => range,
                    Err(refusal) => {
                        return Outcome::Failed { message: refusal, left_behind: Vec::new() };
                    }
                };
                let wanted = crate::founding::Founding {
                    founder,
                    ipv4_range,
                    name,
                    suffix,
                    relay: None,
                    window: window_days.map(|days| u64::from(days).saturating_mul(24 * 60 * 60)),
                };
                match Label::new(&label) {
                    Ok(label) => self.found(label, wanted, given).await,
                    Err(cause) => {
                        Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() }
                    }
                }
            }
        }
    }

    /// Expels a device from the network.
    ///
    /// Signs the revocation and hands it to the node by the same path an
    /// admission takes, so it reaches `enforce_roster` — which closes the
    /// session the revoked device holds and tells the transport, rather than
    /// leaving both until something is restarted.
    ///
    /// Whether this device may make the revocation is **the roster's** decision,
    /// not checked here. A refusal comes back in the roster's words.
    ///
    /// Where it would void acts this device cannot keep, it signs nothing and
    /// says so ([`Outcome::WouldVoid`]) unless `voiding_agreed`: the person is
    /// told before signing, not after.
    async fn revoke(
        &self,
        which: Option<&Label>,
        target: &crate::control::Target,
        reason: &str,
        voiding_agreed: bool,
    ) -> Outcome {
        self.revoke_anchored(which, target, reason, voiding_agreed, None, &[]).await
    }

    /// A founder revocation voiding the target's acts from `from` on: the
    /// person chose them, from `history`, before the words were asked.
    async fn revoke_from(
        &self,
        which: Option<&Label>,
        target: &crate::control::Target,
        reason: &str,
        from: Option<&roster::id::OperationId>,
        again: &[String],
    ) -> Outcome {
        self.revoke_anchored(which, target, reason, true, from, again).await
    }

    /// Revokes a device, anchored off recent batches or, with `from`, so as to
    /// void the target's acts from that one on, revoking `again` in the same
    /// act the devices named there that the voiding brings back.
    async fn revoke_anchored(
        &self,
        which: Option<&Label>,
        target: &crate::control::Target,
        reason: &str,
        voiding_agreed: bool,
        from: Option<&roster::id::OperationId>,
        again: &[String],
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let node = Arc::clone(network.node());
        let state = match node.state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("there is no network on this device: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };

        let identity = node.identity();
        let expulsion = match crate::revoking::resolve(&state, identity, target, reason) {
            Ok(expulsion) => expulsion,
            Err(refusal) => return Outcome::Failed { message: refusal, left_behind: Vec::new() },
        };
        if let Some(refusal) =
            founders_alone(&state, &expulsion.device, "peerfectly revoke <device> <reason>")
        {
            return refusal;
        }

        let prepared_against = node.moment().await;
        // Anchored off recent batches, so no node still fetching one is held
        // back from the revocation; see `Node::urgent_anchor`. Or, where the
        // founder voids the target's acts from one chosen, beneath them.
        let anchor = match from {
            None => node.urgent_anchor(&expulsion.device).await,
            Some(from) => match node.voiding_anchor(&expulsion.device, from).await {
                Ok(anchor) => anchor,
                Err(roster::roster::VoidingRefused::NotItsAct) => {
                    return Outcome::refused(format!(
                        "that act is not one of {}'s held here. Nothing was signed.",
                        crate::control::shown(&expulsion.name)
                    ));
                }
                Err(roster::roster::VoidingRefused::FounderRestsOn(act)) => {
                    let directory = crate::describing::Directory::of(&state, &[]);
                    let rests = node
                        .held_with_verdicts()
                        .await
                        .map(|(held, _)| held)
                        .unwrap_or_default()
                        .into_iter()
                        .find(|(operation, _)| operation.id() == act)
                        .map(|(operation, _)| directory.act(operation.body()).to_string())
                        .unwrap_or_else(|| act.to_hex());
                    return Outcome::refused(format!(
                        "the founder's own act ({rests}) rests on those acts, and voiding them \
                         would void it too: choose an act after it. Nothing was signed."
                    ));
                }
            },
        };
        let voids = voided_note(&state, &expulsion, &anchor);
        let again = match revoked_again(&anchor, again, reason) {
            Ok(again) => again,
            Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was signed.")),
        };
        let heads = anchor.heads;
        if let (Some(voids), false) = (&voids, voiding_agreed) {
            return Outcome::WouldVoid {
                network: network.label().to_string(),
                voids: voids.clone(),
            };
        }

        // An admin role the roster gives a machine that cannot hold an admin's
        // key is declared, not exercised. Signing anyway would put this
        // network's authority behind a key the platform cannot protect, which is
        // the finding this change exists to close — a role is not a capability.
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "this network makes this device an admin, and {refusal}. Nothing was signed."
            ));
        }

        // Where the signing key is somewhere this process cannot reach, the act
        // stops here and somebody else signs these exact bytes. Asked before
        // signing rather than found out by signing; see `answers_here`.
        if !signs_here(identity) {
            let author = author_in(identity, &state);
            let core = match crate::revoking::core(&expulsion, &author, &state, heads) {
                Ok(core) => core,
                Err(refusal) => {
                    return Outcome::Failed { message: refusal, left_behind: Vec::new() };
                }
            };
            // Revoked again after the voiding, resting on it: brought back by
            // it, and out again by the founder's own act, final.
            let mut cores = vec![core];
            for device in &again {
                let parents = cores.first().map(|first| vec![first.id()]).unwrap_or_default();
                match crate::revoking::core(device, &author, &state, parents) {
                    Ok(core) => cores.push(core),
                    Err(refusal) => {
                        return Outcome::Failed { message: refusal, left_behind: Vec::new() };
                    }
                }
            }
            let requests = Self::with_owed_snapshot(&node, &cores).await;
            let label = network.label().clone();
            let resume = Resume::Revoking { label: label.clone(), prepared_against };
            return self.wants_signatures(requests, identity, &label, resume).await;
        }

        let signed = match crate::revoking::sign(&expulsion, identity, &state, heads) {
            Ok(signed) => signed,
            Err(cause) => {
                return Outcome::refused(format!("the revocation could not be signed: {cause}"));
            }
        };

        // Through `admit`, not `admit_without_activating`. Every administrative action taken
        // while the network is down brings it up — the requirement says so, and
        // admitting a device has always done it — but revoking called one layer
        // lower and skipped it. A person revoking a stolen laptop and walking
        // away from the machine has every reason to think it is done, and that
        // was the one action where it was not.
        //
        // A failure to come up is reported and the revocation is kept: it is
        // signed, it is in the log, and it is outstanding. Discarding it because
        // the tunnel would not start would throw away the very thing the person
        // asked for.
        let outcome = self.carry_revocation(&network, signed).await;
        match (outcome, voids) {
            (Outcome::Reported(report), Some(voids)) => {
                let note = match &report.note {
                    Some(note) => format!("{note}; {voids}"),
                    None => voids,
                };
                Outcome::Reported(report.with_note(&note))
            }
            (outcome, _) => outcome,
        }
    }

    /// Puts a signed revocation into the roster, bringing the network up for it.
    ///
    /// Reached by both paths, because by the time the bytes exist it no longer
    /// matters which of them produced the signature.
    async fn carry_revocation(&self, network: &Arc<Network>, signed: Vec<u8>) -> Outcome {
        // Refused by the roster, it is held nowhere, and saying the network
        // would not come up would send a person after the wrong thing.
        if let Err(cause) = network.node().admit_without_activating(&signed).await {
            return Outcome::Failed {
                message: format!("nothing was revoked: {cause}"),
                left_behind: Vec::new(),
            };
        }
        match self.carried_by(network).await {
            Ok(false) => Outcome::Reported(self.report().await),
            Ok(true) => Outcome::Reported(
                self.report().await.with_note("the network was brought up to carry it"),
            ),
            Err(cause) => Outcome::Failed {
                message: format!(
                    "the revocation is signed and held, but the network would not come \
                     up to carry it: {cause}"
                ),
                left_behind: Vec::new(),
            },
        }
    }

    /// Gives a device of a network a new name.
    ///
    /// `revoke`'s path, step for step: the same lookup, the same refusal where
    /// the platform cannot hold an admin's key, the same split between signing
    /// here and handing the bytes to whoever holds the key. Who may rename is the
    /// roster's to say, and a member's attempt is refused in its words.
    async fn rename(
        &self,
        which: Option<&Label>,
        target: &crate::control::Target,
        given: &str,
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let node = Arc::clone(network.node());
        let state = match node.state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("there is no network on this device: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };
        let renaming = match crate::renaming::resolve(&state, target, given) {
            Ok(renaming) => renaming,
            Err(refusal) => return Outcome::Failed { message: refusal, left_behind: Vec::new() },
        };
        if let Some(refusal) =
            founders_alone(&state, &renaming.device, "peerfectly rename <device> <new name>")
        {
            return refusal;
        }

        let identity = node.identity();
        let prepared_against = node.moment().await;
        let heads = prepared_against.heads.clone();

        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "this network makes this device an admin, and {refusal}. Nothing was signed."
            ));
        }

        if !signs_here(identity) {
            let core =
                match crate::renaming::core(&renaming, &author_in(identity, &state), &state, heads)
                {
                    Ok(core) => core,
                    Err(refusal) => {
                        return Outcome::Failed { message: refusal, left_behind: Vec::new() };
                    }
                };
            let requests = Self::with_owed_snapshot(&node, core::slice::from_ref(&core)).await;
            let label = network.label().clone();
            let resume = Resume::Renaming { label: label.clone(), prepared_against };
            return self.wants_signatures(requests, identity, &label, resume).await;
        }

        let signed = match crate::renaming::sign(&renaming, identity, &state, heads) {
            Ok(signed) => signed,
            Err(cause) => {
                return Outcome::refused(format!("the rename could not be signed: {cause}"));
            }
        };
        self.carry_rename(&network, signed).await
    }

    /// For every network: marks this device as having been an admin while it
    /// is one, and destroys the signing key of one demoted as soon as it sees
    /// itself a member (`crate::demoting`). Quiet when there is nothing to do,
    /// which is every pass but one.
    async fn settle_demotions(&self) {
        for network in self.all().await {
            let node = network.node();
            let paths = &network.paths;
            let resuming = paths.settling_key().exists();
            if node.identity().signing_key().is_public_only() && !resuming {
                continue;
            }
            let me = node.identity().device_id();
            let Ok(state) = node.state().await else { continue };
            if state.is_admin(&me) {
                if !paths.was_admin().exists()
                    && let Err(cause) = crate::state::replace_file(&paths.was_admin(), b"")
                {
                    node.record(crate::node::Severity::Problem, "keys", cause.to_string()).await;
                }
                continue;
            }
            if self.settled.lock().await.contains(&me) {
                continue;
            }
            // Only the founder key demotes an admin, and nothing voids its work
            // but the founder's own words used twice at once: a demotion seen is
            // final, and the key goes now rather than when the window has moved
            // past it (offline-founder design §17).
            let due = resuming || (paths.was_admin().exists() && state.devices.contains_key(&me));
            if !due {
                continue;
            }
            match self.destroy_signing_key(&network).await {
                Ok(()) => {
                    self.settled.lock().await.insert(me);
                    node.record(
                        crate::node::Severity::Event,
                        "keys",
                        "this device was demoted by the founder: its signing key for this \
                         network was destroyed, and it holds none, as a member",
                    )
                    .await;
                }
                Err(cause) => {
                    node.record(
                        crate::node::Severity::Problem,
                        "keys",
                        format!("the signing key of a demotion would not go: {cause}"),
                    )
                    .await;
                }
            }
        }
    }

    /// Destroys this device's signing key for `network`, and leaves its identity
    /// holding the public half only.
    ///
    /// In an order a stop cannot spoil: the key's name written down first; the
    /// member's identity written beside the old one and moved over it, so the
    /// identity is never half written and never names a key that is gone; then
    /// the key removed by the name written down; then the note of it. A pass
    /// after a stop finds the note and finishes.
    async fn destroy_signing_key(&self, network: &Arc<Network>) -> Result<()> {
        let paths = &network.paths;
        let identity = network.node().identity();
        let name = match std::fs::read_to_string(paths.settling_key()) {
            Ok(name) => name,
            Err(_) => {
                let name = identity
                    .signing_key()
                    .custodian()
                    .map(|custodian| custodian.reference().to_owned())
                    .unwrap_or_default();
                crate::state::replace_file(&paths.settling_key(), name.as_bytes())?;
                name
            }
        };
        if !identity.signing_key().is_public_only() {
            let member = identity.to_public_only().map_err(|cause| crate::error::Error::State {
                path: paths.identity(),
                cause: cause.to_string(),
            })?;
            let beside = paths.root().join("identity.member");
            self.keys.keep_member(&beside, &member)?;
            std::fs::rename(&beside, paths.identity()).map_err(|cause| {
                crate::error::Error::State { path: paths.identity(), cause: cause.to_string() }
            })?;
        }
        if !name.is_empty() {
            self.keys.forget_named(paths, &name)?;
        }
        for done in [paths.settling_key(), paths.was_admin()] {
            match std::fs::remove_file(&done) {
                Ok(()) => {}
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
                Err(cause) => {
                    return Err(crate::error::Error::State {
                        path: done,
                        cause: cause.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Makes an admin of a network a member.
    ///
    /// `rename`'s path, step for step. What the daemon refuses before signing
    /// is a device already a member and the network's only admin; whether this
    /// admin may demote that one — a founder — is the roster's, and refused in
    /// its words.
    async fn demote(&self, which: Option<&Label>, target: &crate::control::Target) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let node = Arc::clone(network.node());
        let state = match node.state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::Failed {
                    message: format!("there is no network on this device: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        };
        let demotion = match crate::demoting::resolve(&state, target) {
            Ok(demotion) => demotion,
            Err(refusal) => return Outcome::Failed { message: refusal, left_behind: Vec::new() },
        };
        if let Some(refusal) =
            founders_alone(&state, &demotion.device, "peerfectly demote <device>")
        {
            return refusal;
        }

        let identity = node.identity();
        let prepared_against = node.moment().await;
        let heads = prepared_against.heads.clone();

        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "this network makes this device an admin, and {refusal}. Nothing was signed."
            ));
        }

        if !signs_here(identity) {
            let core =
                match crate::demoting::core(&demotion, &author_in(identity, &state), &state, heads)
                {
                    Ok(core) => core,
                    Err(refusal) => {
                        return Outcome::Failed { message: refusal, left_behind: Vec::new() };
                    }
                };
            let requests = Self::with_owed_snapshot(&node, core::slice::from_ref(&core)).await;
            let label = network.label().clone();
            let resume = Resume::Demoting { label: label.clone(), prepared_against };
            return self.wants_signatures(requests, identity, &label, resume).await;
        }

        let signed = match crate::demoting::sign(&demotion, identity, &state, heads) {
            Ok(signed) => signed,
            Err(cause) => {
                return Outcome::refused(format!("the demotion could not be signed: {cause}"));
            }
        };
        self.carry_demotion(&network, signed).await
    }

    /// Finishes a demotion whose signature was made elsewhere.
    async fn demotion_signed(
        &self,
        label: &Label,
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let artifacts =
            match self.verified_batch(&network, prepared_against, requests, signatures).await {
                Ok(artifacts) => artifacts,
                Err(refused) => return refused,
            };
        let mut artifacts = artifacts.into_iter();
        let Some(signed) = artifacts.next() else {
            return Outcome::refused("the batch held no demotion".to_owned());
        };
        let carried = self.carry_demotion(&network, signed).await;
        self.with_the_snapshot(&network, carried, artifacts.next()).await
    }

    /// Puts a signed demotion into the roster, bringing the network up to carry
    /// it, as every administrative act does. A refusal is the roster's: one it
    /// takes into its graph and gives no effect is said as plainly as one it
    /// turns away.
    async fn carry_demotion(&self, network: &Arc<Network>, signed: Vec<u8>) -> Outcome {
        if let Err(cause) = network.node().admit_without_activating(&signed).await {
            return Outcome::Failed {
                message: format!("nothing was demoted: {cause}"),
                left_behind: Vec::new(),
            };
        }
        if let Some(reason) = network.node().without_effect(&signed).await {
            let why = reason.kind().replace('_', " ");
            return Outcome::Failed {
                message: format!(
                    "nothing was demoted: the roster gives this demotion no effect ({}): {why}",
                    reason.kind()
                ),
                left_behind: Vec::new(),
            };
        }
        match self.carried_by(network).await {
            Ok(false) => Outcome::Reported(self.report().await),
            Ok(true) => Outcome::Reported(
                self.report().await.with_note("the network was brought up to carry it"),
            ),
            Err(cause) => Outcome::Failed {
                message: format!(
                    "the demotion is signed and held, but the network would not come up to \
                     carry it: {cause}"
                ),
                left_behind: Vec::new(),
            },
        }
    }

    /// Finishes a rename whose signature was made elsewhere.
    async fn rename_signed(
        &self,
        label: &Label,
        prepared_against: &crate::signing::Moment,
        requests: &[identity::detached::SigningRequest],
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let network = match self.named(label).await {
            Ok(network) => network,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let artifacts =
            match self.verified_batch(&network, prepared_against, requests, signatures).await {
                Ok(artifacts) => artifacts,
                Err(refused) => return refused,
            };
        let mut artifacts = artifacts.into_iter();
        let Some(signed) = artifacts.next() else {
            return Outcome::refused("the batch held no rename".to_owned());
        };
        let carried = self.carry_rename(&network, signed).await;
        self.with_the_snapshot(&network, carried, artifacts.next()).await
    }

    /// Puts a signed rename into the roster, bringing the network up to carry
    /// it, as every administrative act does.
    async fn carry_rename(&self, network: &Arc<Network>, signed: Vec<u8>) -> Outcome {
        if let Err(cause) = network.node().admit_without_activating(&signed).await {
            return Outcome::Failed {
                message: format!("nothing was renamed: {cause}"),
                left_behind: Vec::new(),
            };
        }
        match self.carried_by(network).await {
            Ok(false) => Outcome::Reported(self.report().await),
            Ok(true) => Outcome::Reported(
                self.report().await.with_note("the network was brought up to carry it"),
            ),
            Err(cause) => Outcome::Failed {
                message: format!(
                    "the rename is signed and held, but the network would not come up to \
                     carry it: {cause}"
                ),
                left_behind: Vec::new(),
            },
        }
    }

    /// Issues an invite, and keeps what the device it brings will be.
    async fn invite(&self, which: Option<&Label>, asked: Inviting) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => return Self::said(Err(cause)),
        };
        let label = network.label().clone();
        let node = Arc::clone(network.node());
        let Ok(state) = node.state().await else {
            return Outcome::refused(format!("`{label}` has no state to invite into"));
        };
        // A device revoked here invites nobody (offline-founder design §16).
        if let Some(by) = Self::revoked_by(&network).await {
            return Outcome::refused(format!(
                "this device was revoked from `{label}` by {by}: it invites nobody. Nothing was \
                 issued."
            ));
        }
        // A member may open one for the founder to approve: the invite itself
        // signs nothing, and its approval is the founder's.
        if !state.is_admin(&node.identity().device_id()) && !as_founder() {
            return Outcome::refused(format!(
                "only an admin of `{label}`, or its founder, can invite a device into it. Nothing \
                 was issued."
            ));
        }
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "admitting a device is an admin's act, and {refusal}. Nothing was issued."
            ));
        }
        let Some(relay) = state.params.relay.clone() else {
            return Outcome::refused(format!(
                "`{label}` has no relay, and an invite is met at the network's relay. Nothing \
                 was issued."
            ));
        };
        let invited = match invited_from(&asked, &state) {
            Ok(invited) => invited,
            Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was issued.")),
        };
        let lifetime = match asked.minutes {
            None => crate::invites::DEFAULT_LIFETIME_SECS,
            Some(0) => {
                return Outcome::refused(
                    "an invite open for no time admits nobody. Nothing was issued.".to_owned(),
                );
            }
            Some(minutes) => u64::from(minutes).saturating_mul(60),
        };
        if lifetime > crate::invites::LONGEST_LIFETIME_SECS {
            return Outcome::refused(
                "an invite stays open a week at most: a door left open longer is one nobody \
                 remembers opening. Nothing was issued."
                    .to_owned(),
            );
        }

        let _held = self.invites_lock.lock().await;
        let now = crate::state::wall_seconds();
        let mut invites = match Self::invites_of(&network).await {
            Ok(invites) => invites,
            Err(cause) => return Self::said(Err(cause)),
        };
        invites.forget_ended(now);
        if invites.live_named(&invited.name, now).is_some() {
            return Outcome::refused(format!(
                "an invite for `{}` {}: approve or reject its request, or withdraw it, before \
                 issuing another. Nothing was issued.",
                crate::control::shown(&invited.name),
                crate::control::INVITE_STILL_OPEN
            ));
        }
        if let Some(address) = invited.ipv4
            && invites
                .all()
                .iter()
                .any(|record| !record.standing(now).ended() && record.invited.ipv4 == Some(address))
        {
            return Outcome::refused(format!(
                "{} is promised to another invite. Nothing was issued.",
                std::net::Ipv4Addr::from(address)
            ));
        }
        let name = invited.name.clone();
        // The key that vouches for what the device is given: this admin's
        // attestation key, which signs the root it delivers; on a member, the
        // founder's, whose root over the admission is kept with the invite.
        let me = network.node().identity();
        let anchor = if state.is_admin(&me.device_id()) {
            me.attestation_key().key_id()
        } else {
            state.params.founder.signing_id()
        };
        let record = match crate::invites::Record::issue(
            &relay,
            state.network,
            state.params.ipv4_range(),
            anchor,
            invited,
            now,
            lifetime,
        ) {
            Ok(record) => record,
            Err(cause) => return Self::said(Err(cause)),
        };
        // The network's suffix, so a device whose names would overlap it says so
        // before it asks (offline-founder design §21).
        let mut record = record;
        match record.invite.clone().with_suffix(state.params.suffix.clone()) {
            Ok(invite) => record.invite = invite,
            Err(cause) => return Outcome::refused(cause.to_string()),
        }
        let text = record.invite.to_text();
        let expires_at = record.expires_at;
        invites.add(record);
        if let Err(cause) = Self::save_invites(&network, &invites) {
            return Self::said(Err(cause));
        }
        Self::keep_checkpoint(&network, true).await;
        self.inviting.notify_one();
        Outcome::Invited {
            scannable: crate::joining::scannable(&text),
            invite: text,
            name,
            expires_at,
        }
    }

    /// Withdraws the invite for `name`, while nothing has been signed through
    /// it, dropping a request it brought.
    async fn withdraw(&self, which: Option<&Label>, name: &str) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => return Self::said(Err(cause)),
        };
        let _held = self.invites_lock.lock().await;
        let now = crate::state::wall_seconds();
        let mut invites = match Self::invites_of(&network).await {
            Ok(invites) => invites,
            Err(cause) => return Self::said(Err(cause)),
        };
        let withdrawable = invites
            .all()
            .iter()
            .find(|record| {
                record.invited.name == name
                    && matches!(
                        record.standing(now),
                        crate::invites::Standing::Open | crate::invites::Standing::Requested
                    )
            })
            .map(|record| record.invite.secret);
        let Some(secret) = withdrawable else {
            let approved = invites.named(name, crate::invites::Standing::Approved, now).is_some();
            return Outcome::refused(if approved {
                format!(
                    "the request for `{}` was approved already: the device is in `{}`, and only \
                     revoking it takes it out",
                    crate::control::shown(name),
                    network.label()
                )
            } else {
                format!(
                    "no invite for `{}` is open in `{}`",
                    crate::control::shown(name),
                    network.label()
                )
            });
        };
        invites.withdraw(&secret, now);
        if let Err(cause) = Self::save_invites(&network, &invites) {
            return Self::said(Err(cause));
        }
        Self::keep_checkpoint(&network, true).await;
        Outcome::Done
    }

    /// Everything waiting: the invites issued into the networks asked about,
    /// with the requests they brought, this device's own joins, and an act
    /// stopped on a person.
    async fn pending_list(&self, which: Option<&Label>) -> Outcome {
        let networks = match which {
            Some(label) => match self.named(label).await {
                Ok(network) => vec![network],
                Err(cause) => return Self::said(Err(cause)),
            },
            None => {
                // Only this person's, as `status` shows only theirs.
                let asking = self.asking.lock().await.clone();
                self.all()
                    .await
                    .into_iter()
                    .filter(|network| {
                        asking.is(crate::state::read_owner(&network.paths).as_deref())
                    })
                    .collect()
            }
        };
        let now = crate::state::wall_seconds();
        let mut invites = Vec::new();
        for network in networks {
            let Ok(held) = Self::invites_of(&network).await else {
                continue;
            };
            let state = network.node().state().await.ok();
            for record in held.all() {
                let request = record.request.as_ref().map(|request| crate::control::RequestLine {
                    proposed_name: request.applicant.name.clone(),
                    fingerprint: crate::joining::fingerprint(&request.applicant.signing),
                    arrived_at: request.arrived_at,
                    conflicts: request.applicant.conflicts.clone(),
                    admin: record.invited.role == roster::types::Role::Admin,
                    taken: state
                        .as_ref()
                        .filter(|_| record.standing(now) == crate::invites::Standing::Requested)
                        .and_then(|state| {
                            crate::admitting::holder_of(
                                &crate::admitting::admitted_name(&record.invited.name),
                                state,
                            )
                        })
                        .map(|taken| taken_name(&taken)),
                });
                invites.push(crate::control::InviteLine {
                    network: network.label().to_string(),
                    name: record.invited.name.clone(),
                    awaiting_root: record.standing(now) == crate::invites::Standing::Approved
                        && awaits_root(record, network.node()),
                    standing: record.standing(now).as_str().to_owned(),
                    expires_at: record.expires_at,
                    request,
                    refused: record
                        .refused
                        .iter()
                        .map(|seen| crate::control::RefusedLine {
                            fingerprint: seen.fingerprint.clone(),
                            word: seen.mismatch.as_str().to_owned(),
                            at: seen.at,
                        })
                        .collect(),
                });
            }
        }
        let asking = self.asking.lock().await.clone();
        let mut joins = Vec::new();
        for (label, joining) in &*self.joins.lock().await {
            let paths = self.home.paths_for(label);
            if !asking.is(crate::state::read_owner(&paths).as_deref()) {
                continue;
            }
            let (standing, requested_at, failure) = match joining.underway.progress() {
                crate::joining::Progress::Registering => ("registering", None, None),
                crate::joining::Progress::Waiting => ("waiting", None, None),
                crate::joining::Progress::Requested { at } => ("requested", Some(at), None),
                // Being taken on: it leaves this list within a moment.
                crate::joining::Progress::Joined { .. } => ("joined", None, None),
                crate::joining::Progress::Failed(why) => ("failed", None, Some(why)),
            };
            joins.push(crate::control::JoinLine {
                label: label.to_string(),
                fingerprint: joining.fingerprint.clone(),
                standing: standing.to_owned(),
                since: joining.since,
                requested_at,
                problem: failure.or_else(|| joining.underway.last_refusal()),
            });
        }
        Outcome::Pending(crate::control::PendingList {
            invites,
            joins,
            stopped: self.waiting_described().await,
        })
    }

    /// Rejects the request that arrived through the invite for `name`.
    async fn reject(&self, which: Option<&Label>, name: &str) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => return Self::said(Err(cause)),
        };
        let _held = self.invites_lock.lock().await;
        let now = crate::state::wall_seconds();
        let mut invites = match Self::invites_of(&network).await {
            Ok(invites) => invites,
            Err(cause) => return Self::said(Err(cause)),
        };
        let Some(secret) = invites
            .named(name, crate::invites::Standing::Requested, now)
            .map(|record| record.invite.secret)
        else {
            return Outcome::refused(format!(
                "no request for `{}` is waiting in `{}`",
                crate::control::shown(name),
                network.label()
            ));
        };
        invites.reject(&secret, now);
        if let Err(cause) = Self::save_invites(&network, &invites) {
            return Self::said(Err(cause));
        }
        Self::keep_checkpoint(&network, true).await;
        Outcome::Done
    }

    /// The invite records of `network`, believed only where they are what this
    /// daemon wrote.
    ///
    /// Records changed outside the daemon while it runs are not used: they are
    /// dropped, and that is said, as they are at a start whose checkpoint does
    /// not name them. A request planted there is no request.
    async fn invites_of(network: &Arc<Network>) -> Result<crate::invites::Invites> {
        let path = network.paths.root().join(crate::invites::FILE_NAME);
        if let Some(keeper) = network.node().keeper()
            && !keeper.vouches_invites(crate::checkpoint::file_hash(&path).as_ref())
        {
            keeper.writing_invites(None);
            let _dropped = std::fs::remove_file(&path);
            network
                .node()
                .record(
                    crate::node::Severity::Problem,
                    "invite",
                    "the invite records were changed outside the daemon, so they are not used: \
                     every invite and request in them was dropped",
                )
                .await;
            return Ok(crate::invites::Invites::default());
        }
        crate::invites::InviteFile::beside(&network.paths.roster()).load()
    }

    /// Writes the invite records of `network`, having said first what is being
    /// written, so the checkpoint vouches for this and nothing else.
    fn save_invites(network: &Network, invites: &crate::invites::Invites) -> Result<()> {
        let file = crate::invites::InviteFile::beside(&network.paths.roster());
        let encoded = file.encode(invites)?;
        if let Some(keeper) = network.node().keeper() {
            keeper.writing_invites(Some(*blake3::hash(&encoded).as_bytes()));
        }
        file.write(&encoded)
    }

    /// Dials what the invites and admissions of this device's networks are
    /// waiting on, every interval and whenever something is issued or approved,
    /// for as long as the daemon runs.
    async fn dial_invites_forever(self: Arc<Self>) {
        loop {
            tokio::select! {
                () = self.inviting.notified() => {}
                () = tokio::time::sleep(crate::limits::INVITE_DIAL_INTERVAL) => {}
            }
            if *self.stopping.lock().await {
                return;
            }
            self.dial_invites().await;
            self.bring_to_newcomers().await;
        }
    }

    /// One round: the rendezvous of every open invite is dialled for its
    /// device's request, and every approved device that does not have the
    /// network yet is dialled to be given it.
    ///
    /// Only an admin's invites are dialled: the roster is what says this device
    /// may still admit anybody.
    async fn dial_invites(self: &Arc<Self>) {
        let now = crate::state::wall_seconds();
        let started = std::time::Instant::now();
        // Every dial of a round at once: a device that is not there costs its
        // own patience, never another's.
        let mut dials = tokio::task::JoinSet::new();
        for network in self.all().await {
            let Ok(invites) = Self::invites_of(&network).await else { continue };
            let open: Vec<crate::invites::Record> = invites.open(now).cloned().collect();
            // Never one whose device would refuse what it is given: an invite
            // anchored to the founder is delivered with the founder's root, and
            // only once that is kept (`recovery-repairs` 4.1).
            let node = network.node();
            let approved: Vec<crate::invites::Record> = invites
                .delivering(now)
                .filter(|record| !awaits_root(record, node))
                .cloned()
                .collect();
            if open.is_empty() && approved.is_empty() {
                continue;
            }
            // Dialled whoever this device is: an invite is here only because an
            // admin, or the founder's words, opened it, and its approval is
            // signed by one of them.
            for record in open {
                let this = Arc::clone(self);
                let network = Arc::clone(&network);
                dials.spawn(async move {
                    // Reaching, then the request: each step bounds itself, and
                    // this bounds the whole.
                    let collected = tokio::time::timeout(
                        crate::limits::INVITE_DIAL_PATIENCE.saturating_add(Duration::from_secs(
                            enrollment::limits::EXCHANGE_DEADLINE_SECS,
                        )),
                        crate::admitting::collect(&record.invite, record.invited.role),
                    )
                    .await;
                    match collected {
                        Ok(Ok(crate::admitting::Collected::Request(applicant))) => {
                            this.request_arrived(&network, &record, applicant).await;
                        }
                        Ok(Ok(crate::admitting::Collected::Refused { fingerprint, mismatch })) => {
                            Self::request_refused(&this, &network, &record, fingerprint, mismatch)
                                .await;
                        }
                        _ => {}
                    }
                });
            }
            for record in approved {
                // With backoff: a device switched off for a week is not
                // dialled every few seconds of it.
                {
                    let mut delivering = self.delivering.lock().await;
                    let attempt = delivering
                        .entry(record.invite.secret)
                        .or_insert_with(|| Newcomer::due(started));
                    if attempt.next > started {
                        continue;
                    }
                    attempt.tried(started);
                }
                let this = Arc::clone(self);
                let network = Arc::clone(&network);
                dials.spawn(async move { this.deliver_approved(&network, &record).await });
            }
        }
        while dials.join_next().await.is_some() {}
    }

    /// Records a request refused for asking the role the invite does not make,
    /// and says so once: the invite stays open, and nothing was kept of the
    /// request but its fingerprint and why.
    async fn request_refused(
        &self,
        network: &Arc<Network>,
        record: &crate::invites::Record,
        fingerprint: String,
        mismatch: enrollment::exchange::Mismatch,
    ) {
        let held = self.invites_lock.lock().await;
        let Ok(mut invites) = Self::invites_of(network).await else { return };
        let now = crate::state::wall_seconds();
        let new = invites.refused(&record.invite.secret, fingerprint.clone(), mismatch, now);
        let saved = Self::save_invites(network, &invites);
        drop(held);
        if let Err(cause) = saved {
            network.node().record(crate::node::Severity::Problem, "invite", cause).await;
            return;
        }
        if new {
            let (makes, asked) = match mismatch {
                enrollment::exchange::Mismatch::InviteMakesAdmin => ("an admin", "a member"),
                enrollment::exchange::Mismatch::InviteMakesMember => ("a member", "an admin"),
            };
            network
                .node()
                .record(
                    crate::node::Severity::Event,
                    "invite",
                    format!(
                        "a request through the invite for `{}`, with the key {fingerprint}, asked \
                         to join as {asked}, and the invite makes {makes}: it was refused, the \
                         device was told, and the invite is still open",
                        crate::control::shown(&record.invited.name)
                    ),
                )
                .await;
        }
    }

    /// Keeps a request that arrived, asking nobody, and says so.
    async fn request_arrived(
        &self,
        network: &Arc<Network>,
        record: &crate::invites::Record,
        applicant: crate::admitting::Applicant,
    ) {
        let held = self.invites_lock.lock().await;
        let Ok(mut invites) = Self::invites_of(network).await else { return };
        let fingerprint = crate::joining::fingerprint(&applicant.signing);
        if !invites.arrived(&record.invite.secret, applicant, crate::state::wall_seconds()) {
            return;
        }
        let saved = Self::save_invites(network, &invites);
        drop(held);
        if let Err(cause) = saved {
            network.node().record(crate::node::Severity::Problem, "invite", cause).await;
            return;
        }
        Self::keep_checkpoint(network, true).await;
        network
            .node()
            .record(
                crate::node::Severity::Event,
                "invite",
                format!(
                    "a request arrived through the invite for `{}`, with the key {fingerprint}: \
                     approve or reject it from the pending list",
                    crate::control::shown(&record.invited.name)
                ),
            )
            .await;
    }

    /// Dials an approved device to give it the network: at the rendezvous,
    /// where it waits from its join's first moment, and at its own transport
    /// key. Stops being dialled once it has the network — said by the device,
    /// or shown by a session with it. Not by when it was last in contact: that
    /// is a wall-clock value, and nothing that dials reads it (`contacts`).
    async fn deliver_approved(&self, network: &Arc<Network>, record: &crate::invites::Record) {
        let Some(request) = &record.request else { return };
        let Ok(state) = network.node().state().await else { return };
        let state = &state;
        let Some(relay) = state.params.relay.as_deref() else { return };
        // A session with it says it has the network as well as its own word
        // does: only a member is let into one.
        let met = match admitted_device(state, &request.applicant) {
            Some(device) => network.node().has_session(&device).await,
            None => false,
        };
        let mut taken = met;
        if !taken {
            let Ok(delivery) = self.delivery_of(network, Some(record)).await else { return };
            let rendezvous =
                transport_convesso::enrolment::rendezvous_key(&record.invite.rendezvous_seed());
            let mut destinations = Vec::new();
            if let Ok(rendezvous) = rendezvous {
                destinations.push(rendezvous);
            }
            destinations.push(request.applicant.transport.clone());
            for dialled in destinations {
                let destination = crate::admitting::Destination {
                    dialled,
                    relay,
                    signing: &request.applicant.signing,
                    transport: &request.applicant.transport,
                };
                if let Ok(true) = crate::admitting::deliver(&destination, &delivery).await {
                    taken = true;
                    break;
                }
            }
        }
        if !taken {
            return;
        }
        self.delivering.lock().await.remove(&record.invite.secret);
        let held = self.invites_lock.lock().await;
        let Ok(mut invites) = Self::invites_of(network).await else { return };
        let saved = invites.delivered(&record.invite.secret)
            && Self::save_invites(network, &invites).is_ok();
        drop(held);
        if saved {
            Self::keep_checkpoint(network, true).await;
            network
                .node()
                .record(
                    crate::node::Severity::Event,
                    "invite",
                    format!("`{}` has the network", crate::control::shown(&record.invited.name)),
                )
                .await;
        }
    }

    /// What a device is given when it is brought the network: everything this
    /// device holds, as an admin delivers it.
    ///
    /// For the device of `record`, the root its invite's anchor signed
    /// (`enrollment::adopt::adopt_anchored`): this admin's own, made now, where
    /// the anchor is this device's attestation key; the founder's, kept with
    /// the invite when it was approved, where the anchor is the founder.
    async fn delivery_of(
        &self,
        network: &Arc<Network>,
        record: Option<&crate::invites::Record>,
    ) -> core::result::Result<crate::admitting::Delivery, String> {
        let paths = &network.paths;
        let node = network.node();
        let operations =
            crate::state::Log::at(paths.roster()).read().map_err(|cause| cause.to_string())?;
        let pieces = crate::state::Log::at(paths.pieces()).read().unwrap_or_default();
        let held = crate::state::read_snapshot(paths).map(|(bytes, _at)| bytes);
        let base = node
            .base()
            .await
            .map(|(root, state)| enrollment::adopt::Base { root: root.to_bytes(), state });
        // An admin delivers the root over what it delivers, following the one
        // it holds: the device then arrives holding a proof of itself, and a
        // light member believes it from its first session instead of once the
        // next root has spread. Signed with the attestation key, which asks
        // nobody. A member that is not an admin delivers the root it holds.
        let admin =
            node.state().await.is_ok_and(|state| state.is_admin(&node.identity().device_id()));
        let anchored_here = record.is_none_or(|record| {
            record.invite.anchor == node.identity().attestation_key().key_id()
        });
        let snapshot = match record.and_then(|record| record.root.clone()) {
            Some(kept) if !anchored_here => Some(kept),
            _ if admin => root_after(
                node.identity(),
                base.clone(),
                &operations,
                &pieces,
                held.as_deref(),
                &[],
            )
            .ok()
            .or(held),
            _ => held,
        };
        Ok(crate::admitting::Delivery { operations, pieces, snapshot, base })
    }

    /// Brings the network to new members this device has never been in contact
    /// with, where it is one of those that should: an anchor of the new member,
    /// or a member that would choose it as a neighbour.
    ///
    /// A device approved while it was off does not know it was admitted: it
    /// waits under its own transport key, and a full member holding its
    /// admission dials it there. Each is dialled with backoff, and only for
    /// [`crate::limits::NEWCOMER_PATIENCE`] after its admission was signed;
    /// never again once this device has had a session with it. Only from a
    /// network that is up: a member whose person turned it off speaks to
    /// nobody. Never a board of a batch: it reaches the network itself.
    async fn bring_to_newcomers(self: &Arc<Self>) {
        let now = std::time::Instant::now();
        let mut dials = tokio::task::JoinSet::new();
        let patience =
            u64::try_from(crate::limits::NEWCOMER_PATIENCE.as_millis()).unwrap_or(u64::MAX);
        for network in self.all().await {
            if !network.is_driving().await {
                continue;
            }
            let node = Arc::clone(network.node());
            let Ok(state) = node.state().await else { continue };
            let me = node.identity().device_id();
            if state.settings_of(&me).mode != roster::leaf::Mode::Full {
                continue;
            }
            let Some(relay) = state.params.relay.clone() else { continue };
            let mut owed = Vec::new();
            // The cheap questions first, asked of every member: whether this
            // device is one that brings it the network at all. Only those are
            // asked when they were admitted, and whether they were met.
            let choices = node.choices(&state);
            // Those admitted alone within the patience, from the operations
            // held: a fleet's million members are not each asked when they
            // were admitted.
            let since = crate::clock::now_ms().saturating_sub(patience).saturating_add(1);
            for (device, admission) in node.admitted_alone_since(since).await {
                let Some(record) = state.devices.get(&device) else { continue };
                if device == me || record.added_by != admission {
                    continue;
                }
                let anchor =
                    crate::seeking::anchors_for(&device, &state.params.anchors).contains(&me);
                if !anchor && !choices.as_ref().is_some_and(|held| held.could_choose(&device)) {
                    continue;
                }
                // Met: a session with it is the end of this, for good. Not
                // when it was last in contact: that is a wall-clock value, and
                // nothing that dials reads it (`contacts`).
                if node.has_session(&device).await {
                    let met = Newcomer {
                        next: now.checked_add(crate::limits::NEWCOMER_PATIENCE).unwrap_or(now),
                        delay: Newcomer::LONGEST,
                    };
                    self.newcomers.lock().await.insert((state.network, device), met);
                    continue;
                }
                owed.push((device, record.keys.clone()));
            }
            // What every one of them is given, read once for the round: it is
            // the whole log, and a root worked out over it.
            let mut delivery: Option<Arc<crate::admitting::Delivery>> = None;
            for (device, keys) in owed {
                let key = (state.network, device);
                {
                    let mut newcomers = self.newcomers.lock().await;
                    let attempt = newcomers.entry(key).or_insert_with(|| Newcomer::due(now));
                    if attempt.next > now {
                        continue;
                    }
                    attempt.tried(now);
                }
                let find = |purpose: roster::types::KeyPurpose| {
                    keys.iter().find(|entry| entry.purpose == purpose).and_then(|entry| {
                        roster::sign::PublicKey::new(entry.alg, entry.value.clone()).ok()
                    })
                };
                let (Some(signing), Some(transport)) = (
                    find(roster::types::KeyPurpose::Signing),
                    find(roster::types::KeyPurpose::Transport),
                ) else {
                    continue;
                };
                let delivery = match &delivery {
                    Some(delivery) => Arc::clone(delivery),
                    None => {
                        let Ok(read) = self.delivery_of(&network, None).await else { break };
                        Arc::clone(delivery.insert(Arc::new(read)))
                    }
                };
                let this = Arc::clone(self);
                let network = Arc::clone(&network);
                let relay = relay.clone();
                dials.spawn(async move {
                    let destination = crate::admitting::Destination {
                        dialled: transport.clone(),
                        relay: &relay,
                        signing: &signing,
                        transport: &transport,
                    };
                    if let Ok(true) = crate::admitting::deliver(&destination, &delivery).await {
                        this.newcomers.lock().await.remove(&key);
                        network
                            .node()
                            .record(
                                crate::node::Severity::Event,
                                "invite",
                                format!(
                                    "a new member, {}, was given the network from here",
                                    crate::control::short_id(&device)
                                ),
                            )
                            .await;
                    }
                });
            }
        }
        while dials.join_next().await.is_some() {}
    }

    /// Approves the request that arrived through the invite for `name`: signs
    /// its admission, and the settings the invite chose, and records them. The
    /// device is given the network when it answers.
    ///
    /// `replacing` is the admin's answer to a name the network already uses: the
    /// device holding it is revoked, first, and the new one takes the name.
    /// Without it, the new device is admitted under a name nobody holds.
    async fn approve(&self, which: Option<&Label>, name: &str, replacing: bool) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => return Self::said(Err(cause)),
        };
        let label = network.label().clone();
        let node = Arc::clone(network.node());
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "admitting a device is an admin's act, and {refusal}. Nothing was signed."
            ));
        }
        let Ok(state) = node.state().await else {
            return Outcome::refused(format!("`{label}` has no state to admit into"));
        };
        if !state.is_admin(&node.identity().device_id()) && !as_founder() {
            return Outcome::refused(format!(
                "only an admin of `{label}`, or its founder, can admit a device into it. Nothing \
                 was signed."
            ));
        }
        let now = crate::state::wall_seconds();
        let record = match Self::invites_of(&network).await {
            Ok(invites) => invites.named(name, crate::invites::Standing::Requested, now).cloned(),
            Err(cause) => return Self::said(Err(cause)),
        };
        let Some((record, request)) =
            record.and_then(|record| record.request.clone().map(|request| (record, request)))
        else {
            // Approved with the founder's words, and its root never kept: its
            // device is given nothing until it is. Approving it again with the
            // words signs that root alone, never a second admission
            // (`recovery-repairs` 4.3).
            let awaiting = Self::invites_of(&network).await.ok().is_some_and(|invites| {
                invites
                    .named(name, crate::invites::Standing::Approved, now)
                    .is_some_and(|record| awaits_root(record, &node))
            });
            if awaiting && as_founder() {
                let founder = state.params.founder.signing_id();
                let report = Outcome::Reported(self.report().await);
                return self.founder_root_wanted(&label, &founder, report).await;
            }
            if awaiting {
                return Outcome::refused(format!(
                    "`{}` is approved, and its device is given the network once the founder's \
                     root over it is signed: `peerfectly approve {} --founder`. Nothing was \
                     signed.",
                    crate::control::shown(name),
                    crate::control::shown(name)
                ));
            }
            return Outcome::refused(format!(
                "no request for `{}` is waiting in `{label}`",
                crate::control::shown(name)
            ));
        };
        let taken = if replacing {
            crate::admitting::holder_of(
                &crate::admitting::admitted_name(&record.invited.name),
                &state,
            )
        } else {
            None
        };
        // Admitting an admin, or replacing one, is the founder's to sign.
        if record.invited.role == roster::types::Role::Admin && !as_founder() {
            return Outcome::refused(format!(
                "`{}` asks to join as an admin, and only the founder governs admins: approve it \
                 with the founder's words, `peerfectly approve {} --founder`. Nothing was signed.",
                crate::control::shown(name),
                crate::control::shown(name)
            ));
        }
        // Never the device approving: it would revoke itself in the act that
        // admits its successor, and nothing would be left to give that one the
        // network. Becoming an admin is what recovery is for (`recovery-repairs`
        // 4.4; found on a PC that invited itself, 2026-11-25).
        if taken.as_ref().is_some_and(|taken| taken.device == node.identity().device_id()) {
            return Outcome::refused(format!(
                "the device holding `{}` is this one: replacing it would revoke the device \
                 approving. To make this device an admin, use `peerfectly recover {label}`. \
                 Nothing was signed.",
                crate::control::shown(name)
            ));
        }
        if let Some(refusal) = taken.as_ref().and_then(|taken| {
            founders_alone(&state, &taken.device, "peerfectly approve <name> --replace")
        }) {
            return refusal;
        }

        // Where the key is out of reach, the whole admission — the revocation
        // too, when there is one — is prepared as one batch and signed at once.
        if !signs_here(node.identity()) {
            return self.approving_batch(&network, &record, &request, taken).await;
        }

        // The device whose name is being taken over, revoked **first**, and
        // everything the admission is built from read **after**.
        //
        // # Why the order is the whole of it
        //
        // Two operations signed against the same heads are concurrent: neither is
        // an ancestor of the other, and one author holding two branches is what
        // equivocation *is*. The roster then voids what that author signed —
        // `state::judge_one` exempts revocations and nothing else — so a
        // replacement built this way splits in the worst possible direction: the
        // revocation stands and the admission does not. The device holding the
        // name is expelled and the device meant to take it never becomes a
        // member, on a log that cannot be unsaid.
        //
        // That is not a hypothetical. It was built this way, run between a
        // desktop and a phone, and the desktop accused itself of equivocation
        // over exactly these two operations. So the admission is signed on top of
        // the revocation, and everything it is built from is read once the
        // revocation is in.
        //
        // When the key is out of reach the two are still in that order, as one
        // batch: see `approving_batch`.
        let keeping_the_name = taken.is_some();
        if let Some(taken) = &taken
            && let Err(refusal) = self.expel_for_replacement(&network, taken).await
        {
            return refusal;
        }
        let Ok(state) = node.state().await else {
            return Outcome::refused(format!("`{label}` has no state to admit into"));
        };
        let heads = node.heads().await;
        let identity = node.identity();
        let prepared = crate::admitting::admission_core(
            &request.applicant,
            &record.invited,
            &author_in(identity, &state),
            &state,
            heads,
            keeping_the_name,
        )
        .and_then(|(operation, spec_name)| {
            crate::admitting::settings_core(
                &record.invited,
                &author_in(identity, &state),
                &state,
                &operation,
            )
            .map(|settings| (operation, spec_name, settings))
        });
        let (operation, spec_name, settings) = match prepared {
            Ok(prepared) => prepared,
            Err(refusal) => return Outcome::refused(refusal),
        };
        let mut signed = Vec::new();
        for each in core::iter::once(&operation).chain(settings.as_ref()) {
            match identity.sign_operation(each) {
                Ok(bytes) => signed.push(bytes),
                Err(cause) => return Outcome::refused(crate::control::declined(&cause)),
            }
        }
        self.approved(&network, &record, signed, &spec_name).await
    }

    /// Prepares an approval as one batch, where the key is out of reach.
    ///
    /// The revocation of the device holding the name, when it is a replacement;
    /// the admission, built on top of it; the settings its invite chose; and the
    /// snapshot the network is then owed. None is signed, so the admission is
    /// built against a **preview** of the roster once the revocation is in —
    /// the same state the direct path reads, with the same checks — and names
    /// the revocation as its parent.
    async fn approving_batch(
        &self,
        network: &Arc<Network>,
        record: &crate::invites::Record,
        request: &crate::invites::Request,
        taken: Option<crate::admitting::Taken>,
    ) -> Outcome {
        let label = network.label().clone();
        let node = network.node();
        let identity = node.identity();
        let Ok(state) = node.state().await else {
            return Outcome::refused(format!("`{label}` has no state to admit into"));
        };
        let prepared_against = node.moment().await;

        let mut cores = Vec::new();
        let (state, heads) = match &taken {
            None => (state, prepared_against.heads.clone()),
            Some(taken) => {
                let expulsion = expulsion_of(taken);
                let revocation = match crate::revoking::core(
                    &expulsion,
                    &author_in(identity, &state),
                    &state,
                    prepared_against.heads.clone(),
                ) {
                    Ok(core) => core,
                    Err(refusal) => return Outcome::refused(refusal),
                };
                let after = match node.preview(core::slice::from_ref(&revocation)).await {
                    Ok(after) => after,
                    Err(cause) => {
                        return Outcome::refused(format!(
                            "the device holding that name could not be revoked, so nothing was \
                             admitted: {cause}"
                        ));
                    }
                };
                cores.push(revocation);
                (after.state, after.heads)
            }
        };
        let prepared = crate::admitting::admission_core(
            &request.applicant,
            &record.invited,
            &author_in(identity, &state),
            &state,
            heads,
            taken.is_some(),
        )
        .and_then(|(admission, spec_name)| {
            crate::admitting::settings_core(
                &record.invited,
                &author_in(identity, &state),
                &state,
                &admission,
            )
            .map(|settings| (admission, spec_name, settings))
        });
        let (admission, spec_name, settings) = match prepared {
            Ok(prepared) => prepared,
            Err(refusal) => return Outcome::refused(refusal),
        };
        let replacing = !cores.is_empty();
        cores.push(admission);
        let settling = settings.is_some();
        cores.extend(settings);

        let requests = Self::with_owed_snapshot(node, &cores).await;
        let resume = Resume::Admitting {
            label: label.clone(),
            secret: record.invite.secret,
            replacing,
            settling,
            spec_name,
            prepared_against,
        };
        self.wants_signatures(requests, identity, &label, resume).await
    }

    /// Records an approval whose operations are signed: into the roster, and
    /// into the invite's record, so its device is dialled to be given the
    /// network.
    async fn approved(
        &self,
        network: &Arc<Network>,
        record: &crate::invites::Record,
        signed: Vec<Vec<u8>>,
        spec_name: &str,
    ) -> Outcome {
        let held = self.invites_lock.lock().await;
        let now = crate::state::wall_seconds();
        let mut invites = match Self::invites_of(network).await {
            Ok(invites) => invites,
            Err(cause) => return Self::said(Err(cause)),
        };
        // Withdrawn or answered while a person was signing: nothing is recorded
        // on the strength of a request nobody is approving any more.
        if invites.all().iter().all(|held| {
            held.invite.secret != record.invite.secret
                || held.standing(now) != crate::invites::Standing::Requested
        }) {
            return Outcome::refused(
                "that request was withdrawn or answered while this was being signed. Nothing \
                 was admitted."
                    .to_owned(),
            );
        }
        for operation in &signed {
            if let Err(cause) = self.admit_to(network, operation).await {
                return Outcome::Failed {
                    message: format!("the device was not admitted: {cause}"),
                    left_behind: Vec::new(),
                };
            }
        }
        invites.approve(&record.invite.secret, now);
        let saved = Self::save_invites(network, &invites);
        drop(held);
        if let Err(cause) = saved {
            return Self::said(Err(cause));
        }
        Self::keep_checkpoint(network, true).await;
        // Dialled at once: a device waiting has the network within seconds.
        self.delivering.lock().await.remove(&record.invite.secret);
        self.inviting.notify_one();
        let mut said = format!(
            "`{}` is admitted, and is given the network as soon as it answers",
            crate::control::shown(spec_name)
        );
        if let Some(renamed) = crate::admitting::renamed_note(spec_name, &record.invited.name) {
            said = format!("{said}; {renamed}");
        }
        Outcome::Reported(self.report().await.with_note(&said))
    }

    /// Finishes whatever is waiting on this device's own person: a founding or
    /// a move, once its relay's key was checked.
    async fn confirm(&self) -> Outcome {
        let waiting = self.pending.lock().await.take();
        match waiting {
            Some(Pending::Founding { label, wanted, for_whom }) => {
                self.finish_founding(label, wanted, &for_whom).await
            }
            Some(Pending::ChangingRelay { label, relay, immediately, as_founder, .. }) => {
                AS_FOUNDER
                    .scope(as_founder, self.finish_changing_relay(&label, &relay, immediately))
                    .await
            }
            None => Outcome::Failed {
                message: "nothing is waiting to be confirmed".to_owned(),
                left_behind: Vec::new(),
            },
        }
    }

    /// Starts a join: checks the invite, makes the directory and the keys,
    /// proves the signing key, and leaves the join waiting.
    ///
    /// It answers at once. The invite is read before anything is made, so one
    /// that does not read costs nothing.
    ///
    /// A member's join asks nothing of anybody: the signing key is made in
    /// memory, proves the request, and is cleared before anything is written.
    /// Only an admin's join makes a key that is kept, where this platform keeps
    /// an admin's.
    async fn begin_joining(&self, text: &str, name: &str, admin: bool) -> Outcome {
        let text = text.trim();
        let read = match enrollment::Invite::from_text(text) {
            Ok(read) => read,
            Err(cause) => {
                return Outcome::refused(format!(
                    "that is not an invite this build reads: {cause}"
                ));
            }
        };
        if let Some(refusal) = self.issued_by_one_revoked_here(&read).await {
            return refusal;
        }
        if let Some(refusal) = self.names_would_overlap(&read).await {
            return refusal;
        }
        if admin && let Some(reason) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "this machine cannot join a network as an admin: {reason}. It can join as a \
                 member: run the join again without --admin, with an invite made for a member."
            ));
        }
        // The daemon names the directory, because nobody else can. A person
        // starting a join has not seen the network, does not know its suffix, and
        // would be inventing a name for something that has not arrived. What the
        // network is called here is decided once it is here, from its own suffix.
        let label = match self.free_join_label().await {
            Ok(label) => label,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        if let Err(refusal) = self.free(&label).await {
            return refusal;
        }
        if !admin {
            return self.join_as_member(label, name, text.to_owned()).await;
        }
        // **Before anything is sent, not after.** A join that reached a relay and
        // then stopped to ask for a key would have spoken on behalf of a device
        // that does not exist yet.
        let paths = self.home.paths_for(&label);
        let asked = self
            .wants_a_key(
                &paths,
                Unfinished::Joining {
                    label: label.clone(),
                    name: name.to_owned(),
                    invite: text.to_owned(),
                },
            )
            .await;
        if let Some(waiting) = asked {
            return waiting;
        }
        self.join_under(label, name, text.to_owned()).await
    }

    /// The refusal of an invite into a network this device holds, issued by a
    /// device it holds as revoked there, or as no admin there (offline-founder
    /// design §18). Said before anything is sent: the request would otherwise
    /// reach that device, be approved by it, and be refused only when the
    /// network arrived.
    ///
    /// An anchor this device cannot place — an admin admitted after its last
    /// sync — is not judged here; the delivery is, against what is held.
    async fn issued_by_one_revoked_here(&self, invite: &enrollment::Invite) -> Option<Outcome> {
        for network in self.all().await {
            let node = network.node();
            let Ok(state) = node.state().await else { continue };
            if state.network != invite.network {
                continue;
            }
            if state.params.founder.signing_id() == invite.anchor {
                return None;
            }
            let attests = |keys: &[roster::types::KeyEntry]| {
                keys.iter().any(|entry| {
                    entry.purpose == roster::types::KeyPurpose::Attestation
                        && entry.key_id() == invite.anchor
                })
            };
            if let Some(record) = state.devices.values().find(|record| attests(&record.keys)) {
                if record.role == roster::types::Role::Admin {
                    return None;
                }
                return Some(Outcome::refused(format!(
                    "this invite was issued by {}, which is not an admin of `{}` on this \
                     device. Nothing was sent: ask an admin of the network for an invite.",
                    crate::control::Named::new(&record.id, Some(record.name.clone())),
                    network.label()
                )));
            }
            // Revoked devices are no longer in the state: their admission, among
            // the operations held, still names their keys.
            let held = node.held_with_verdicts().await.map(|(held, _)| held).unwrap_or_default();
            for (operation, _) in &held {
                let spec = match operation.body() {
                    roster::types::OperationBody::AddDevice(spec) => spec,
                    roster::types::OperationBody::CreateNetwork { device, .. } => device,
                    _ => continue,
                };
                let Ok(device) = spec.device_id() else { continue };
                if attests(&spec.keys) && state.revoked.contains(&device) {
                    return Some(Outcome::refused(format!(
                        "this invite was issued by {}, which this device holds as revoked in \
                         `{}`. Nothing was sent, and the invite should not be trusted.",
                        crate::control::Named::new(&device, Some(spec.name.clone())),
                        network.label()
                    )));
                }
            }
            return None;
        }
        None
    }

    /// The refusal of a join into another network whose suffix, as the invite
    /// says it, overlaps one this device holds (offline-founder design §21).
    ///
    /// Said before anything is sent, so no admin approves a device that will
    /// not hold the network; the delivered roster's suffix is judged again, and
    /// this is only the issuer's word. Typically the old network of the same
    /// name, still held while a new one is founded.
    async fn names_would_overlap(&self, invite: &enrollment::Invite) -> Option<Outcome> {
        if invite.suffix.is_empty() {
            return None;
        }
        for network in self.all().await {
            let Ok(state) = network.node().state().await else { continue };
            if state.network == invite.network {
                continue;
            }
            if crate::rule::overlapping(&invite.suffix, &state.params.suffix) {
                return Some(Outcome::refused(format!(
                    "this invite is into a network named `{}`, which overlaps `{}`, the names \
                     of `{label}` on this device: one resolver would answer for both. Nothing \
                     was sent. If `{label}` is the network you are leaving, remove it first \
                     (peerfectly forget {label}), then join again.",
                    invite.suffix,
                    state.params.suffix,
                    label = network.label(),
                )));
            }
        }
        None
    }

    /// A member's join: keys made here, the signing key's proof made with a key
    /// that exists only for it, and that key cleared before the identity or
    /// anything about the join is written.
    ///
    /// Nobody is asked for anything — no passphrase, no key store, no consent —
    /// because nothing is kept that a person would protect: a member never signs
    /// with that key again (`identity`'s requirement), and a key that does not
    /// exist cannot be turned into an admin's.
    async fn join_as_member(&self, label: Label, name: &str, invite: String) -> Outcome {
        let paths = self.home.paths_for(&label);
        let Ok(read) = enrollment::Invite::from_text(&invite) else {
            return Outcome::refused("that is not an invite this build reads".to_owned());
        };
        let made = match identity::NodeIdentity::generate() {
            Ok(made) => made,
            Err(cause) => {
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let proof = match crate::joining::prove_here(&read, &made) {
            Ok(proof) => proof,
            Err(refusal) => return Outcome::refused(refusal),
        };
        // Cleared here, before the first byte is written: the private half is
        // never on disk, at any moment.
        let identity = made.without_signing_key();
        if let Err(cause) =
            paths.create().and_then(|()| self.keys.keep_member(&paths.identity(), &identity))
        {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
        }
        let for_whom = self.asking.lock().await.clone();
        if let Err(refusal) = self.record_who_it_is_for(&paths, &for_whom).await {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::Failed { message: refusal, left_behind: Vec::new() };
        }
        self.start_join(label, name, invite, &identity, &proof, false).await
    }

    /// An admin's join, once this device has an identity to join with: the
    /// signing key's proof, made here or asked for where the key is out of reach.
    async fn join_under(&self, label: Label, name: &str, invite: String) -> Outcome {
        let paths = self.home.paths_for(&label);
        let identity = match paths.create().and_then(|()| self.keys.identity(&paths)) {
            Ok(identity) => identity,
            Err(cause) => {
                let _discarded = self.home.discard_unfounded(&label);
                return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
            }
        };
        let Ok(read) = enrollment::Invite::from_text(&invite) else {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused("that is not an invite this build reads".to_owned());
        };
        // Who it is for, written before anything else: a join belongs to whoever
        // began it, and so does the network it becomes.
        let for_whom = self.asking.lock().await.clone();
        if let Err(refusal) = self.record_who_it_is_for(&paths, &for_whom).await {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::Failed { message: refusal, left_behind: Vec::new() };
        }
        if !signs_here(&identity) {
            // The key is somewhere this process cannot reach — a key store that
            // answers only in the session of the person who owns it. So the
            // challenge is prepared here and somebody else signs it.
            let request = match crate::joining::proof_request(&read, &identity) {
                Ok(request) => request,
                Err(refusal) => {
                    let _discarded = self.home.discard_unfounded(&label);
                    return Outcome::refused(refusal);
                }
            };
            let by = self.asking.lock().await.clone();
            let id = self.unsigned.lock().await.issue_for(
                vec![request.clone()],
                Resume::JoinProof { label, name: name.to_owned(), invite },
                crate::clock::now_ms(),
                by,
            );
            return Outcome::NeedsSignatures(crate::control::SignaturesWanted {
                id,
                key: reference_of(&identity),
                // The network being joined has no name here yet; see `wants_a_key`.
                network: String::new(),
                // A batch of one, and never anything beside it. A proof of
                // possession has no artifact but its signature.
                items: vec![crate::control::ToSign {
                    kind: request.kind().into(),
                    message: request.message().to_vec(),
                    payload: Vec::new(),
                }],
                keys: self.keys.keys_directory(),
                founder: None,
            });
        }
        let proof = match crate::joining::prove_here(&read, &identity) {
            Ok(proof) => proof,
            Err(refusal) => {
                let _discarded = self.home.discard_unfounded(&label);
                return Outcome::refused(refusal);
            }
        };
        self.start_join(label, name, invite, &identity, &proof, true).await
    }

    /// A label for a join no network and no other join uses.
    async fn free_join_label(&self) -> Result<Label> {
        let taken = self.joins.lock().await.keys().cloned().collect::<BTreeSet<_>>();
        for attempt in 1..1000_u32 {
            let wanted =
                if attempt == 1 { "joining".to_owned() } else { format!("joining-{attempt}") };
            let label = Label::new(&wanted)?;
            if !taken.contains(&label) && !self.home.paths_for(&label).root().exists() {
                return Ok(label);
            }
        }
        Err(crate::error::Error::Label {
            label: "joining".to_owned(),
            cause: "this device has too many joins waiting".to_owned(),
        })
    }

    /// Finishes a join whose proof came back signed from where the key is.
    async fn join_proof_signed(
        &self,
        label: Label,
        name: &str,
        invite: String,
        signatures: &[Vec<u8>],
    ) -> Outcome {
        let paths = self.home.paths_for(&label);
        let (Ok(identity), Ok(read)) =
            (self.keys.identity(&paths), enrollment::Invite::from_text(&invite))
        else {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused("the join this proof belongs to is gone".to_owned());
        };
        let Some(signature) = signatures.first().cloned() else {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused("no proof came back".to_owned());
        };
        match crate::joining::proof_from(&read, &identity, signature) {
            Ok(proof) => self.start_join(label, name, invite, &identity, &proof, true).await,
            Err(refusal) => {
                let _discarded = self.home.discard_unfounded(&label);
                Outcome::refused(refusal)
            }
        }
    }

    /// Keeps a join on disk, signed by this machine, and starts it.
    async fn start_join(
        &self,
        label: Label,
        name: &str,
        invite: String,
        identity: &identity::NodeIdentity,
        proof: &enrollment::exchange::Possession,
        admin: bool,
    ) -> Outcome {
        // Said now, before anything is asked, and carried in the request: the
        // admin approving it sees them too, and may move the network.
        let (block, suffix) = enrollment::Invite::from_text(&invite)
            .map(|read| (read.block.to_string(), read.suffix))
            .unwrap_or_default();
        let conflicts = match enrollment::Invite::from_text(&invite) {
            Ok(read) => {
                let mut said = self.join_conflicts(&read.network, &read.block).await;
                // And where its suffix would take a domain this machine sends
                // elsewhere (F-26): its names would not be answered here.
                if let Some(domain) = self.names_taken_from(&read.suffix, &BTreeSet::new()) {
                    said.push(format!(
                        "its suffix {} would take {}, which this device sends through {}: its \
                         names will not be answered here",
                        read.suffix, domain.domain, domain.through
                    ));
                    said.truncate(enrollment::limits::MAX_CONFLICTS);
                }
                said
            }
            Err(_) => Vec::new(),
        };
        let join = crate::joins::Join {
            invite,
            name: name.to_owned(),
            proof: roster::hex::encode(proof.as_bytes()),
            started_at: crate::state::wall_seconds(),
            requested_at: None,
            conflicts: conflicts.clone(),
            admin,
            refused: None,
        };
        let paths = self.home.paths_for(&label);
        if let Some(machine) = &self.machine
            && let Err(cause) = crate::joins::write(&paths, machine.as_ref(), &join)
        {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::Failed { message: cause.to_string(), left_behind: Vec::new() };
        }
        let fingerprint = crate::joining::fingerprint(&identity.signing_key().public_key());
        self.run_join(label.clone(), join).await;
        Outcome::JoinStarted { label: label.to_string(), fingerprint, conflicts, block, suffix }
    }

    /// Where a network's IPv4 block, as its invite says it, coincides with
    /// this device's other networks or the subnets it is on, in words
    /// (`scalable-membership` 19.5).
    async fn join_conflicts(
        &self,
        invited: &roster::id::NetworkId,
        block: &roster::types::Ipv4Range,
    ) -> Vec<String> {
        let mut said = Vec::new();
        // The network itself, where this device already holds it: its block is
        // the invited one's own, and no conflict. What is said instead is what
        // the join does (offline-founder design §21).
        let mut held_here = false;
        for network in self.all().await {
            let Ok(state) = network.node().state().await else { continue };
            let theirs = state.params.ipv4_range();
            let taken = crate::founding::Taken {
                address: theirs.address().into(),
                prefix_len: theirs.prefix_len(),
            };
            if state.network == *invited {
                said.push(format!(
                    "this device already holds this network, as `{}`: the join replaces it, if \
                     the network admits it",
                    network.label()
                ));
                held_here = true;
                continue;
            }
            if taken.overlaps_block(block) {
                said.push(format!(
                    "{block} overlaps {theirs}, the block of `{}` on this device",
                    network.label()
                ));
            }
        }
        // Where the network is held already, its block lives with these subnets
        // now, its own adapter among them: the join changes nothing there.
        let interfaces = if held_here { Vec::new() } else { self.interfaces.list() };
        for interface in interfaces {
            for subnet in &interface.subnets {
                let taken = crate::founding::Taken {
                    address: subnet.address,
                    prefix_len: subnet.prefix_len,
                };
                if taken.overlaps_block(block) {
                    said.push(format!(
                        "{block} overlaps {}/{}, a subnet this device is on",
                        subnet.address, subnet.prefix_len
                    ));
                }
            }
            // A route into private space this device already holds (F-26):
            // the network's addresses there are reached by IPv6 only here.
            for route in interface
                .routes
                .iter()
                .filter(|route| crate::conflicts::claims_private_space(route))
            {
                let taken =
                    crate::founding::Taken { address: route.address, prefix_len: route.prefix_len };
                if taken.overlaps_block(block) {
                    said.push(format!(
                        "{block} overlaps {}/{}, which this device routes through its interface {}",
                        route.address, route.prefix_len, interface.index
                    ));
                }
            }
        }
        said.dedup();
        said.truncate(enrollment::limits::MAX_CONFLICTS);
        said
    }

    /// Runs a join kept on disk, as a task that ends with it.
    ///
    /// **Once per join.** The check and the insertion are one step under the
    /// lock: resuming at start and starting a new join can reach the same join
    /// at once, and two runs of one join register its keys at the relay twice,
    /// each pushing the other off, so neither ever answers.
    async fn run_join(&self, label: Label, join: crate::joins::Join) {
        let mut joins = self.joins.lock().await;
        if joins.contains_key(&label) {
            return;
        }
        let paths = self.home.paths_for(&label);
        let identity = match self.keys.identity(&paths) {
            Ok(identity) => identity,
            Err(cause) => {
                joins.insert(label, Self::cannot_go_on(join.started_at, &cause.to_string()));
                return;
            }
        };
        let fingerprint = crate::joining::fingerprint(&identity.signing_key().public_key());
        // Where the admin's daemon already said it was received, that is where it
        // stands from the first moment, not once the resumed task has got that
        // far: a list asked for in between said it was registering again.
        let first = join.requested_at.map_or(crate::joining::Progress::Registering, |at| {
            crate::joining::Progress::Requested { at }
        });
        let (underway, reporting) = crate::joining::Underway::new(first);
        let machine = self.machine.clone();
        let joined = Arc::clone(&self.joined);
        let since = join.started_at;
        let task = tokio::spawn(async move {
            // What is kept of the join changes in two ways while it waits, and
            // each change is written over the last, so neither loses the other.
            let current = std::sync::Mutex::new(join.clone());
            let keep = |change: &dyn Fn(&mut crate::joins::Join)| {
                let Ok(mut held) = current.lock() else { return };
                change(&mut held);
                if let Some(machine) = &machine {
                    let _kept = crate::joins::write(&paths, machine.as_ref(), &held);
                }
            };
            let kept = |at: u64| keep(&|held| held.requested_at = Some(at));
            let refused = |mismatch: enrollment::exchange::Mismatch| {
                keep(&|held| held.refused = Some(mismatch.as_str().to_owned()));
            };
            let outcome =
                crate::joining::run(&paths, &join, &identity, &reporting, kept, refused).await;
            reporting.reached(match outcome {
                Ok(done) => {
                    crate::joining::Progress::Joined { suffix: done.suffix, devices: done.devices }
                }
                Err(refusal) => crate::joining::Progress::Failed(refusal),
            });
            joined.notify_one();
        });
        joins.insert(label, Joining { underway, fingerprint, since, task });
    }

    /// A join that cannot go on, listed for a person to cancel.
    fn cannot_go_on(since: u64, why: &str) -> Joining {
        let (underway, _reporting) =
            crate::joining::Underway::new(crate::joining::Progress::Failed(why.to_owned()));
        Joining { underway, fingerprint: String::new(), since, task: tokio::spawn(async {}) }
    }

    /// Resumes every join kept on disk, at start. One whose file was changed
    /// outside the daemon is not resumed: it is listed, for a person to cancel.
    async fn resume_joins(&self) {
        let Some(machine) = self.machine.clone() else { return };
        let Ok(entries) = std::fs::read_dir(self.home.networks()) else { return };
        for entry in entries.flatten() {
            let Ok(label) = Label::new(&entry.file_name().to_string_lossy()) else { continue };
            let paths = self.home.paths_for(&label);
            if !crate::joins::in_progress(&paths) {
                continue;
            }
            match crate::joins::read(&paths, machine.as_ref()) {
                Ok(Some(join)) => self.run_join(label, join).await,
                Ok(None) => {}
                Err(why) => {
                    tracing::warn!(join = %label, why, "a join was not resumed");
                    let failed = Self::cannot_go_on(0, &format!("{why}; it was not resumed"));
                    self.joins.lock().await.entry(label).or_insert(failed);
                }
            }
        }
    }

    /// Resumes the joins kept on disk, then takes on each network a join
    /// brings, as it arrives, for as long as the daemon runs.
    async fn joins_forever(self: Arc<Self>) {
        self.resume_joins().await;
        loop {
            let finished: Vec<Label> = self
                .joins
                .lock()
                .await
                .iter()
                .filter(|(_, joining)| {
                    matches!(joining.underway.progress(), crate::joining::Progress::Joined { .. })
                })
                .map(|(label, _)| label.clone())
                .collect();
            for label in finished {
                let _taken = self.take_the_network_on(&label).await;
            }
            tokio::select! {
                () = self.joined.notified() => {}
                () = tokio::time::sleep(crate::limits::INVITE_DIAL_INTERVAL) => {}
            }
            if *self.stopping.lock().await {
                return;
            }
        }
    }

    /// Cancels a join: it stops waiting, and its directory and keys go.
    async fn cancel_join(&self, label: &str) -> Outcome {
        let Ok(label) = Label::new(label) else {
            return Outcome::refused(format!("no join called `{label}` is waiting"));
        };
        let Some(joining) = self.joins.lock().await.remove(&label) else {
            return Outcome::refused(format!("no join called `{label}` is waiting"));
        };
        // Asked to stop, so it closes its endpoints; ended by force only if it
        // does not within a few seconds.
        let Joining { underway, mut task, .. } = joining;
        underway.cancel();
        if tokio::time::timeout(Duration::from_secs(5), &mut task).await.is_err() {
            task.abort();
        }
        let paths = self.home.paths_for(&label);
        let _forgotten = self.keys.forget(&paths);
        match std::fs::remove_dir_all(paths.root()) {
            Ok(()) => Outcome::Done,
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Outcome::Done,
            Err(cause) => Outcome::Failed {
                message: format!("the join was cancelled, and its directory stays: {cause}"),
                left_behind: vec![paths.root().display().to_string()],
            },
        }
    }

    /// Removes a network from this device, carried or not.
    ///
    /// # Why this is not only for what is broken
    ///
    /// A device that has been **revoked** holds a roster that loads, derives, and
    /// names it as a member: the expulsion was signed elsewhere and it has no way
    /// to hear it. From in here nothing is wrong with that membership, and there
    /// is no test this daemon could run that would say otherwise — so a removal
    /// that only worked on what this device could tell was broken would leave
    /// exactly the case that most needs it. Found in verification, on a phone
    /// whose name had been given to another device.
    ///
    /// # What it is not
    ///
    /// It is **local**. The directory goes, and the keys in it go with it, so
    /// this device cannot rejoin under the identity it is discarding. The network
    /// is told nothing: the other devices go on listing this device until an
    /// administrator revokes it. Saying that is the surface's to do, and it is
    /// the part a person is likeliest to get wrong — removing a network is not
    /// leaving one.
    /// Opens `port` to one network, through its adapter and from its addresses.
    ///
    /// **The network must be on.** The rule is bound to the network's adapter,
    /// and the firewall resolves an interface when the rule is written; an
    /// adapter that does not exist yet cannot be named.
    async fn expose(
        &self,
        which: Option<&Label>,
        protocol: crate::exposing::Protocol,
        port: u16,
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => return Self::said(Err(cause)),
        };
        let label = network.label().clone();
        if network.up.lock().await.is_none() {
            return Outcome::refused(format!(
                "`{label}` is off: turn it on first. The rule is bound to the network's adapter, \
                 which exists only while it is on. Nothing was changed."
            ));
        }
        let state = match network.node().state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::refused(format!("`{label}` has no state to read: {cause}"));
            }
        };
        let rule = match crate::exposing::rule_for(
            &label.to_string(),
            state.network,
            protocol,
            port,
            &state.params,
        ) {
            Ok(rule) => rule,
            Err(refusal) => return Outcome::refused(format!("{refusal}. Nothing was changed.")),
        };
        if let Err(refusal) = self.exposing.expose(&rule).await {
            return Outcome::refused(format!("{refusal}. Nothing was changed."));
        }
        self.exposed(Some(&label)).await
    }

    /// Closes what [`Self::expose`] opened. Needs no adapter: a rule is removed by
    /// the network it names, on or off.
    async fn unexpose(
        &self,
        which: Option<&Label>,
        protocol: crate::exposing::Protocol,
        port: u16,
    ) -> Outcome {
        let network = match self.which(which).await {
            Ok(network) => network,
            Err(cause) => return Self::said(Err(cause)),
        };
        let label = network.label().clone();
        let state = match network.node().state().await {
            Ok(state) => state,
            Err(cause) => {
                return Outcome::refused(format!("`{label}` has no state to read: {cause}"));
            }
        };
        match self.exposing.unexpose(&state.network, protocol, port).await {
            Ok(true) => self.exposed(Some(&label)).await,
            Ok(false) => Outcome::refused(format!(
                "nothing is open on {} {port} to `{label}`. Nothing was changed.",
                protocol.word()
            )),
            Err(refusal) => Outcome::refused(format!("{refusal}. Nothing was changed.")),
        }
    }

    /// What is open, to one network or to every network the person asking holds.
    async fn exposed(&self, which: Option<&Label>) -> Outcome {
        let held = match self.exposing.held().await {
            Ok(held) => held,
            Err(refusal) => return Outcome::refused(refusal),
        };
        let asking = self.asking.lock().await.clone();
        let mut rules = Vec::new();
        for network in self.all().await {
            if which.is_some_and(|wanted| wanted != network.label())
                || !asking.is(crate::state::read_owner(&network.paths).as_deref())
            {
                continue;
            }
            let Ok(state) = network.node().state().await else { continue };
            rules.extend(held.iter().filter(|rule| rule.network == state.network).map(|rule| {
                crate::exposing::Exposure {
                    network: network.label().to_string(),
                    protocol: rule.protocol,
                    port: rule.port,
                }
            }));
        }
        Outcome::Exposed { rules }
    }

    /// Every network this machine keeps a record of, carried or not.
    ///
    /// A network that will not open today still has its record, and its rules
    /// are not a leftover: they are kept until the network itself goes.
    ///
    /// # Errors
    ///
    /// When the networks cannot be listed — which must stop a sweep, not become
    /// "no network at all" and take every rule with it.
    fn recorded_networks(&self) -> core::result::Result<Vec<roster::id::NetworkId>, String> {
        let survey = self.home.survey().map_err(|cause| cause.to_string())?;
        Ok(survey.held.into_iter().map(|held| held.record.network).collect())
    }

    /// Removes every exposed port whose network this machine no longer holds.
    ///
    /// Run at start, beside the sweep of name-resolution rules, and after a
    /// network is forgotten.
    ///
    /// # Errors
    ///
    /// When the networks cannot be listed, or the firewall will not answer.
    pub async fn sweep_exposures(&self) -> core::result::Result<usize, String> {
        let kept = self.recorded_networks()?;
        self.exposing.sweep(&kept).await
    }

    /// Removes a network from this device, and every key it keeps for it.
    ///
    /// In this order, and the order is the point:
    ///
    /// 1. **Refuse**, touching nothing: a network not held, an enrolment for it
    ///    still waiting for a person, or this device its only admin without the
    ///    person having said they know.
    /// 2. **Down**, so nothing is left running for a network that is going.
    /// 3. **The keys**, while the identity that names them is still there. A key
    ///    that will not go keeps the directory, and the network stays held —
    ///    down — so removing it again can finish rather than leaving a key that
    ///    nothing names.
    /// 4. **The directory**, and then off the lists and its exposed ports.
    async fn forget(&self, label: &str, last_admin: bool) -> Outcome {
        let Ok(wanted) = Label::new(label) else {
            return Outcome::Failed {
                message: format!("`{label}` is not a name this daemon gives a directory"),
                left_behind: Vec::new(),
            };
        };

        let carried = self.all().await.into_iter().find(|network| *network.label() == wanted);
        let broken = self.broken.lock().await.iter().position(|held| held.label == label);
        if carried.is_none() && broken.is_none() {
            return Outcome::Failed {
                message: format!("this device holds no network called `{label}`"),
                left_behind: Vec::new(),
            };
        }

        // The only admin, asked first. A broken network is not judged: its
        // roster cannot say who its admins are.
        if !last_admin
            && let Some(network) = &carried
            && Self::is_its_only_admin(network).await
        {
            return Outcome::OnlyAdmin { network: label.to_owned() };
        }
        // An admin forgotten is still an admin to the network until the founder
        // revokes it: said, with the command, once it is gone here.
        let was_admin = match &carried {
            Some(network) => {
                let node = network.node();
                let me = node.identity().device_id();
                node.state().await.ok().and_then(|state| {
                    state.is_admin(&me).then(|| {
                        crate::control::Named::new(
                            &me,
                            state.devices.get(&me).map(|record| record.name.clone()),
                        )
                    })
                })
            }
            None => None,
        };
        let carried = carried.is_some();

        // Down before it goes. A network removed while its tunnel was up would
        // leave an adapter, a route and a resolution rule behind for a network
        // that no longer exists, which reads to a person as the machine being
        // broken rather than as a leftover.
        if carried && let Err(cause) = self.take_down(Some(&wanted)).await {
            return Outcome::Failed {
                message: format!(
                    "`{label}` could not be taken down, so it was not removed: {cause}"
                ),
                left_behind: Vec::new(),
            };
        }
        let paths = self.home.paths_for(&wanted);

        // The keys kept outside the directory, while the identity in it still
        // names them. One that will not go keeps everything else where it is.
        if let Err(cause) = self.keys.forget(&paths) {
            return Outcome::Failed {
                message: format!(
                    "`{label}` is down, but its signing key would not go, so its directory was \
                     kept: remove it again to finish. {cause}"
                ),
                left_behind: vec![format!("the signing key of `{label}`")],
            };
        }

        self.networks.lock().await.remove(&wanted);
        if let Err(cause) = std::fs::remove_dir_all(paths.root()) {
            return Outcome::Failed {
                message: format!("`{label}` could not be removed: {cause}"),
                left_behind: vec![paths.root().display().to_string()],
            };
        }
        // Off the list as well as off the disk: a directory reported after it was
        // removed is an account of a machine that no longer exists.
        if let Some(position) = broken {
            self.broken.lock().await.remove(position);
        }
        // Its exposed ports go with it. Said beside the forget rather than
        // instead of it: the network is gone either way.
        let mut report = self.report().await;
        if let Some(me) = &was_admin {
            report.note = Some(format!(
                "`{label}` was removed, and this device's keys for it with it. The network still \
                 counts {me} an admin until the founder revokes it: from a device that holds \
                 the network, `peerfectly revoke {} forgotten --network {label} --founder`.",
                me.name.as_deref().unwrap_or(me.id.as_str())
            ));
        }
        if let Err(cause) = self.sweep_exposures().await {
            report.note = Some(format!(
                "`{label}` was removed, but its firewall rules would not go: {cause}"
            ));
        }
        Outcome::Reported(report)
    }

    /// Whether this device is the network's only admin.
    ///
    /// Read from the network's own state: this device an admin, and no other
    /// device in it — the revoked are not in it — an admin as well.
    async fn is_its_only_admin(network: &Arc<Network>) -> bool {
        let Ok(state) = network.node().state().await else { return false };
        let me = network.node().identity().device_id();
        // Asked of the admins' index: a network of a million members is not
        // walked to find its two admins (`scalable-membership` 16.6).
        state.is_admin(&me) && state.devices.admins().iter().all(|device| *device == me)
    }

    /// What the act waiting on a person has got to.
    async fn waiting_on(&self) -> Outcome {
        let held = self.pending.lock().await;
        match &*held {
            // A founding or a move waiting on a relay's key is waiting.
            // Answering that nothing was would be a lie with a consequence: it is
            // a pending like any other, it refuses the next one like any other,
            // and a surface told there is nothing there has nothing to offer a
            // person but the refusal.
            Some(Pending::ChangingRelay { label, relay, .. }) => Outcome::ConfirmingRelay {
                relay: relay.clone(),
                key: crate::relay::grouped_key(relay),
                moving: Some(label.to_string()),
            },
            Some(Pending::Founding { wanted, .. }) => {
                let relay = wanted.relay.clone().unwrap_or_default();
                Outcome::ConfirmingRelay {
                    key: crate::relay::grouped_key(&relay),
                    relay,
                    moving: None,
                }
            }
            // Nothing waiting is not a failure, and it must not arrive looking
            // like one.
            None => Outcome::Done,
        }
    }

    /// Gives a joined network its name, replacing any membership this device
    /// already held in **the same** network.
    ///
    /// # One directory per network
    ///
    /// A device gets one identity per network, and a second directory holding the
    /// same network id is always the residue of enrolling again — most often
    /// after an administrator answered "replace it" on the other machine. Keeping
    /// both leaves this device holding an identity the network has expelled: it
    /// carries on trying to use it, shows that network as broken, and asks a
    /// person to tidy up after a machine. The first run of this on a phone left
    /// exactly that: `casa`, revoked and unusable, beside `network`, working.
    ///
    /// So the new membership supersedes the old one and **takes its name**, which
    /// is also what keeps a person's own word for the network — `casa` stays
    /// `casa` rather than becoming `network` because the good name was taken by
    /// the thing being replaced.
    ///
    /// **This discards the old identity's keys.** It is not asked about, and that
    /// is deliberate: to arrive here a person has just completed an enrolment, on
    /// two screens, into this same network. The alternative is not a safer
    /// choice — it is two memberships, one of them dead, and a question about a
    /// directory they did not know existed.
    ///
    /// # Never on the arriving roster's word
    ///
    /// The old directory is not removed until what it held has been merged with
    /// what arrived and the new membership still stands
    /// ([`crate::networks::supersede_with_proof`]). Where it does not — the admin
    /// that admitted this device is revoked in what this device held — the join
    /// is refused, what arrived is removed, and the held network is untouched.
    ///
    /// # Errors
    ///
    /// That refusal, as the join's outcome.
    async fn settle(
        &self,
        provisional: Label,
        suffix: &str,
    ) -> core::result::Result<Label, Outcome> {
        let paths = self.home.paths_for(&provisional);
        let arrived = crate::networks::network_of(&paths);
        // What the person had chosen about this network, where one is replaced.
        let mut inherited = Choice::Down;

        // A membership already held in the same network, if there is one. Its own
        // directory is skipped: what is looked for is another.
        let superseded = match arrived {
            Some(network) => self
                .all()
                .await
                .iter()
                .find(|held| held.record.network == network && *held.label() != provisional)
                .map(|held| held.label().clone()),
            None => None,
        };

        if let Some(taken) = &superseded {
            let proof = match self.keys.identity(&paths) {
                Ok(joined) => crate::networks::supersede_with_proof(
                    &paths,
                    &self.home.paths_for(taken),
                    &joined.device_id(),
                ),
                Err(cause) => Err(cause.to_string()),
            };
            if let Err(message) = proof {
                // Everything that arrived goes, keys included. Whose join it
                // was stays, alone, so the person who asked is shown why until
                // they cancel it; an empty directory is tidied at start.
                let owner = crate::state::read_owner(&paths);
                let _forgotten = self.keys.forget(&paths);
                let _gone = std::fs::remove_dir_all(paths.root());
                if let Some(owner) = owner
                    && paths.create().is_ok()
                {
                    let _kept = crate::state::write_owner(&paths, &owner);
                }
                return Err(Outcome::Failed { message, left_behind: Vec::new() });
            }
        }

        let wanted = match &superseded {
            // Its name, because it is the name this device already used for this
            // network and the one a person knows it by.
            Some(taken) => {
                // **Read before anything is taken down**, because taking a network
                // down is itself recorded as a choice. What is being read is the
                // person's, not the membership's: replacing the device in a
                // network is a decision about identity, and it must not quietly
                // become a decision about whether that network carries traffic.
                inherited = Choice::read(&self.home.paths_for(taken).choice());

                // Down before it goes, or its adapter, routes and resolution rule
                // outlive the network they belong to.
                let _down = self.take_down(Some(taken)).await;
                self.networks.lock().await.remove(taken);
                let old = self.home.paths_for(taken);
                // The old identity's keys first, where the platform keeps them
                // outside the directory: an identity replaced keeps no key, and
                // its signing key, an admin's, would otherwise stay in the key
                // store for nothing (offline-founder design §21).
                let _forgotten = self.keys.forget(&old);
                if let Err(cause) = std::fs::remove_dir_all(old.root()) {
                    // The membership that just arrived is on the disk and valid;
                    // failing here would disown it over a directory that is merely
                    // still there. Kept under the derived name instead.
                    let _said = cause;
                    self.home.free_label(Some(suffix)).unwrap_or_else(|_| provisional.clone())
                } else {
                    taken.clone()
                }
            }
            None => self.home.free_label(Some(suffix)).unwrap_or_else(|_| provisional.clone()),
        };

        let label = match self.home.rename(&provisional, &wanted) {
            Ok(()) => wanted,
            // A network held under a name nobody would have chosen is still held.
            Err(_kept) => provisional,
        };

        // And carried into the directory that takes its place. Only this: the
        // keys, the roster and the attestation all belong to the membership being
        // replaced, and carrying any of those would be carrying the thing that was
        // replaced rather than what the person asked of the network.
        if crate::lifecycle::resume(inherited) {
            let _written = Choice::Up.write(&self.home.paths_for(&label).choice());
        }
        Ok(label)
    }

    /// Takes on a network a join has finished delivering.
    ///
    /// Idempotent by construction: it takes the join out first, so whichever
    /// caller gets there first does the work and another finds nothing.
    async fn take_the_network_on(&self, provisional: &Label) -> Outcome {
        let Some(joining) = self.joins.lock().await.remove(provisional) else {
            return Outcome::Reported(self.report().await);
        };
        let crate::joining::Progress::Joined { suffix, .. } = joining.underway.progress() else {
            self.joins.lock().await.insert(provisional.clone(), joining);
            return Outcome::refused("that join has not finished".to_owned());
        };
        let _ = crate::joins::remove(&self.home.paths_for(provisional));

        // The network is known now — its id and its suffix — so this is where the
        // directory stops being provisional.
        let label = match self.settle(provisional.clone(), &suffix).await {
            Ok(label) => label,
            Err(refused) => {
                // Said where the person looks: the join stays listed as ended,
                // with why, until it is cancelled. A join finished in the
                // background has nobody else to tell.
                if let Outcome::Failed { message, .. } = &refused {
                    tracing::warn!(join = %provisional, why = %message, "a join was refused");
                    self.joins
                        .lock()
                        .await
                        .insert(provisional.clone(), Self::cannot_go_on(joining.since, message));
                }
                return refused;
            }
        };
        let paths = self.home.paths_for(&label);
        if let Err(cause) = self.acquire(label.clone(), paths.clone()).await {
            return Outcome::Failed {
                message: format!("the network arrived but this daemon did not take it on: {cause}"),
                left_behind: Vec::new(),
            };
        }
        let _carrying = self.raise_if_chosen(&label).await;
        if let Ok(network) = self.named(&label).await {
            network
                .node()
                .record(
                    crate::node::Severity::Event,
                    "invite",
                    format!("this device was admitted into `{label}`"),
                )
                .await;
        }
        Outcome::Reported(self.report().await)
    }

    /// Raises a network this device has just taken on, where a standing
    /// instruction says it should be up.
    ///
    /// # Why taking a network on is not enough
    ///
    /// `Service::resume` raises what the stored choice says was up, and it runs on
    /// **start**. Nothing does that at runtime. So a replacement that carried the
    /// person's choice across and stopped there would leave the network marked up
    /// and not raised — which is the symptom this came from, reproduced by its own
    /// fix.
    ///
    /// # Why this is not §2.6b being bent
    ///
    /// That rule makes turning a network on a person's own deliberate act. This
    /// network was turned on by a person, and nothing since has been them turning
    /// it off: replacing the device in it is a decision about identity. Refusing
    /// to honour a standing instruction is not restraint.
    ///
    /// A network with nothing to inherit — an ordinary first join — has no stored
    /// choice, so nothing is raised and nothing is asked.
    /// Answers whether that network is carrying traffic when this returns, which
    /// is read off the network and not off the instruction: a raise that failed
    /// is recorded and leaves the tunnel down, and saying otherwise would be
    /// saying what was asked for rather than what happened.
    async fn raise_if_chosen(&self, label: &Label) -> bool {
        let Ok(network) = self.named(label).await else { return false };
        if crate::lifecycle::resume(Choice::read(&network.paths.choice()))
            && let Err(cause) = self.raise(&network).await
        {
            // Recorded where the network's own faults are read, not raised: the
            // membership is on the disk and valid, and a tunnel that would not
            // come up is a thing to show rather than a reason to disown it.
            network
                .node()
                .record(crate::node::Severity::Problem, "tunnel", cause.to_string())
                .await;
        }
        network.tunnel().await == Tunnel::Up
    }

    /// Takes on a network this device has just acquired.
    ///
    /// The step that removes the restart. Founding and joining used to write the
    /// roster from another process, so the running daemon went on using the one
    /// it had read at startup — which was none, which is why it had refused to
    /// start at all. Now the log is re-read and the node assembled here, while
    /// everything else keeps running.
    ///
    /// Nothing is brought up: acquiring a network is not asking for one to be
    /// running, and §2.6c gives the daemon no licence to speak until a person
    /// asks for `up`.
    async fn acquire(&self, label: Label, paths: Paths) -> Result<()> {
        let identity = Arc::new(self.keys.identity(&paths)?);
        let node = Node::from_log(
            identity,
            crate::state::Log::at(paths.roster()),
            crate::state::read_snapshot(&paths),
            crate::state::read_attestation(&paths),
            crate::state::read_dating_attestation(&paths),
        )?
        .ok_or(Error::NoNetwork)?;

        // Written now that the network exists and its id is known. Before this
        // moment there was nothing to record: at founding the id is the id of the
        // operation being signed, and at joining it arrives with the roster.
        let state = node.state().await.map_err(|cause| Error::Parameters {
            cause: format!("the roster does not describe a network: {cause}"),
        })?;

        // A network this device is already in is not acquired again. It would be
        // a second directory, a second identity and a second membership in one
        // roster — a device asking to be admitted somewhere it already belongs.
        if let Some(held) =
            self.networks.lock().await.values().find(|held| held.record.network == state.network)
        {
            return Err(Error::Parameters {
                cause: format!(
                    "this device is already in that network, as `{}`",
                    held.record.label
                ),
            });
        }

        // The one place both founding and joining pass through. A joined
        // network's suffix arrives with its roster and is nobody's to change, so
        // this is the last moment it can be refused — and refusing to hold it is
        // the only honest answer, because holding both would have one resolver
        // answering for the other's devices.
        for held in self.all().await {
            let Ok(theirs) = held.node().state().await else { continue };
            if crate::rule::overlapping(&state.params.suffix, &theirs.params.suffix) {
                return Err(Error::Parameters {
                    cause: format!(
                        "`{}` overlaps `{}`, which `{label}` already answers for on this device. \
                         If `{label}` is the network you are leaving, remove it first \
                         (peerfectly forget {label}), then join again",
                        state.params.suffix,
                        theirs.params.suffix,
                        label = held.label(),
                    ),
                });
            }
        }

        // The checkpoint before the record: a directory whose record was lost
        // is recovered only when this machine vouched for it, and this is where
        // it does.
        if let Some(key) = &self.machine {
            let keeper =
                Arc::new(crate::checkpoint::Keeper::new(Arc::clone(key), paths.clone(), None));
            let values = crate::checkpoint::Values::of(&node, &paths, label.as_str())
                .await
                .ok_or(Error::NoNetwork)?;
            if let Some(kept) = values.light {
                keeper.holds_light(kept);
            }
            keeper.keep(values, true)?;
            node.keep_with(keeper);
        }

        let record = Record { label: label.clone(), network: state.network };
        record.write(&paths)?;

        let network = Network::new(record, paths, node);
        self.networks.lock().await.insert(label, Arc::new(network));
        Ok(())
    }

    /// Keeps every network's checkpoint current; at once where `now`,
    /// otherwise grouped.
    async fn keep_checkpoints(&self, now: bool) {
        for network in self.all().await {
            Self::keep_checkpoint(&network, now).await;
        }
    }

    /// Keeps one network's checkpoint current.
    async fn keep_checkpoint(network: &Arc<Network>, now: bool) {
        let node = network.node();
        let Some(keeper) = node.keeper() else { return };
        // A base that failed a check is not vouched for: the next start holds
        // the network down, and the person is told now.
        if node.base_tampered_told().await {
            return;
        }
        let Some(values) =
            crate::checkpoint::Values::of(node, &network.paths, network.label().as_str()).await
        else {
            return;
        };
        if let Err(cause) = keeper.keep(values, now) {
            node.record(crate::node::Severity::Problem, "checkpoint", cause).await;
        }
    }

    /// Creates a network on this device.
    ///
    /// Where a relay's key has to be looked at first, this stops and says so;
    /// the signing happens on confirmation. Where there is nothing to look at, it
    /// founds and takes the network on at once.
    async fn found(
        &self,
        label: Label,
        wanted: crate::founding::Founding,
        given: Option<crate::relay::Given>,
    ) -> Outcome {
        if let Err(refusal) = self.free(&label).await {
            return refusal;
        }
        // Before anything is signed. A network refused after its genesis exists
        // would be one a person holds the keys to and cannot use.
        if let Err(refusal) = self.namespace_free(&wanted.suffix).await {
            return refusal;
        }
        if let Some(refusal) = self.already_waiting().await {
            return refusal;
        }

        let (host, written, port) = match given {
            None => {
                let for_whom = self.asking.lock().await.clone();
                return self.finish_founding(label, wanted, &for_whom).await;
            }
            Some(crate::relay::Given::Written(relay)) => {
                let wanted = crate::founding::Founding { relay: Some(relay), ..wanted };
                let for_whom = self.asking.lock().await.clone();
                return self.finish_founding(label, wanted, &for_whom).await;
            }
            Some(crate::relay::Given::Asked { host, written, port }) => (host, written, port),
        };

        // Asked here because this is the process that will use it, and only
        // after a person asked — which is one of the two things that license the
        // daemon to reach anything.
        let relay = match self.asked_relay(host, written, port).await {
            Ok(relay) => relay,
            Err(refused) => return refused,
        };
        let key = crate::relay::grouped_key(&relay);
        let waiting = crate::founding::Founding { relay: Some(relay.clone()), ..wanted };
        let for_whom = self.asking.lock().await.clone();
        *self.pending.lock().await = Some(Pending::Founding { label, wanted: waiting, for_whom });

        Outcome::ConfirmingRelay { relay, key, moving: None }
    }

    /// The blocks a new network's must not overlap: every network's here, and
    /// every subnet this machine is on.
    async fn taken_blocks(&self) -> Vec<crate::founding::Taken> {
        let mut taken = Vec::new();
        for network in self.all().await {
            if let Ok(state) = network.node().state().await {
                let block = state.params.ipv4_range();
                taken.push(crate::founding::Taken {
                    address: block.address().into(),
                    prefix_len: block.prefix_len(),
                });
            }
        }
        for interface in self.interfaces.list() {
            for subnet in interface.subnets {
                taken.push(crate::founding::Taken {
                    address: subnet.address,
                    prefix_len: subnet.prefix_len,
                });
            }
        }
        taken
    }

    /// Signs the founding and takes the network on.
    async fn finish_founding(
        &self,
        label: Label,
        wanted: crate::founding::Founding,
        for_whom: &crate::control::Caller,
    ) -> Outcome {
        // Before the directory, before the identity, before anything. A person
        // founding on a machine that cannot protect the key must be told so
        // rather than handed a network that looks like every other one.
        if let Some(refusal) = self.keys.admin_refusal().filter(|_| !as_founder()) {
            return Outcome::refused(format!(
                "founding a network here would make this device an admin, and {refusal}. \
                 Nothing was created. This device can join a network as a member."
            ));
        }

        let paths = self.home.paths_for(&label);

        // **Here, and not earlier.** Everything that could refuse this founding
        // has refused: the label is free, the suffix does not overlap, the
        // machine can hold a key at all. So a person is only ever shown the key
        // store's prompt for a network that is going to exist — a prompt for a
        // founding that then fails on a typo is a key left in the store and a
        // person taught to click through.
        let asked = self
            .wants_a_key(
                &paths,
                Unfinished::Founding { label: label.clone(), wanted: Box::new(wanted.clone()) },
            )
            .await;
        if let Some(waiting) = asked {
            return waiting;
        }

        let (identity, genesis) =
            match crate::founding::genesis(&paths, &wanted, self.keys.as_ref()) {
                Ok(prepared) => prepared,
                Err(refusal) => {
                    // Nothing was founded, so nothing is left behind to be
                    // reported later as a network that could not be carried.
                    let _discarded = self.home.discard_unfounded(&label);
                    return Outcome::refused(refusal);
                }
            };

        // The key may be somewhere this process cannot reach, and then the
        // founding stops here with a directory and an identity and no network.
        // Everything that could refuse a founding has already refused, so what is
        // being asked for is a signature over something that will be used.
        //
        // One batch: the genesis and the first snapshot, built over a preview of
        // the genesis since neither is signed yet. A person is shown both and
        // asked once, and declining leaves no network rather than one without a
        // snapshot.
        if !signs_here(&identity) {
            let identity = Arc::new(identity);
            let key = identity.signing_key().public_key();
            let requests = vec![identity::detached::prepare_operation(&genesis, &key)];
            let resume = Resume::Founding {
                label: label.clone(),
                genesis: Box::new(genesis),
                identity: Arc::clone(&identity),
                for_whom: for_whom.clone(),
            };
            return self.wants_signatures(requests, &identity, &label, resume).await;
        }

        let bytes = match identity.sign_operation(&genesis) {
            Ok(bytes) => bytes,
            Err(cause) => {
                let _discarded = self.home.discard_unfounded(&label);
                return Outcome::refused(crate::control::declined(&cause));
            }
        };
        if let Err(refusal) = crate::founding::adopt(&paths, &genesis, &bytes, &identity) {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused(refusal);
        }
        if let Err(refusal) = self.record_who_it_is_for(&paths, for_whom).await {
            let _discarded = self.home.discard_unfounded(&label);
            return Outcome::refused(refusal);
        }
        self.carry_the_founded(label, paths).await
    }

    /// Writes down who the network under `paths` is for.
    ///
    /// Called where a network comes into being, before it is usable. A network
    /// that exists and says nothing about whose it is, is a network a daemon
    /// would have to give to whoever asked.
    async fn record_who_it_is_for(
        &self,
        paths: &Paths,
        for_whom: &crate::control::Caller,
    ) -> core::result::Result<(), String> {
        match for_whom {
            // Nobody to record. The platform draws no distinction, so there is
            // no second person for this to protect the network from.
            crate::control::Caller::Unattributed => Ok(()),
            crate::control::Caller::Identified { name, .. } => {
                crate::state::write_owner(paths, name)
                    .map_err(|cause| format!("the network could not be recorded as yours: {cause}"))
            }
        }
    }

    /// Takes a network this daemon has just founded, and reports.
    ///
    /// Reached by both paths, because by the time the log holds a genesis it no
    /// longer matters which of them signed it.
    async fn carry_the_founded(&self, label: Label, paths: Paths) -> Outcome {
        if let Err(cause) = self.acquire(label, paths).await {
            return Outcome::Failed {
                message: format!(
                    "the network was founded but this daemon did not take it on: {cause}"
                ),
                left_behind: Vec::new(),
            };
        }
        Outcome::Reported(self.report().await)
    }

    /// Signs the admission a person has confirmed, and delivers the network.
    /// Revokes the device whose name an admission is about to take over.
    ///
    /// Signed and admitted **before** the admission, so that a person who
    /// answered "replace it" gets both halves of what they asked for or neither.
    /// A failure here stops the admission: admitting without revoking would leave
    /// two devices answering to one name, which is the thing being replaced.
    ///
    /// The revocation is definitive, as every revocation is. Whoever is asked has
    /// been shown the identifier it falls on and told it cannot be undone, because
    /// the decision is being taken on the strength of a name and a name is not an
    /// identity.
    async fn expel_for_replacement(
        &self,
        network: &Arc<Network>,
        taken: &crate::admitting::Taken,
    ) -> core::result::Result<(), Outcome> {
        let node = network.node();
        let Ok(state) = node.state().await else {
            return Err(Outcome::Failed {
                message: "this device holds no network".to_owned(),
                left_behind: Vec::new(),
            });
        };
        let expulsion = expulsion_of(taken);
        let heads = node.urgent_anchor(&expulsion.device).await.heads;

        // Reached only where the key signs here. Where it is out of reach, the
        // revocation and the admission are one batch; see `admitting_batch`.
        let identity = node.identity();
        let signed = match crate::revoking::sign(&expulsion, identity, &state, heads) {
            Ok(signed) => signed,
            Err(cause) => {
                return Err(Outcome::refused(format!(
                    "the device holding that name could not be revoked, so nothing was admitted: {cause}"
                )));
            }
        };
        if let Err(cause) = node.admit_without_activating(&signed).await {
            return Err(Outcome::refused(format!(
                "the device holding that name could not be revoked, so nothing was admitted: {cause}"
            )));
        }
        if let Err(cause) = self.carried_by(network).await {
            return Err(Outcome::Failed {
                message: format!(
                    "the device holding that name was revoked, and the network would not come up to carry it: {cause}"
                ),
                left_behind: Vec::new(),
            });
        }
        Ok(())
    }

    /// Turns a result into something to send back.
    ///
    /// A failure carries what is still on the machine, because after a failed
    /// bring-up the useful question is not why it happened but what the machine
    /// looks like now.
    fn said(outcome: Result<()>) -> Outcome {
        match outcome {
            Ok(()) => Outcome::Done,
            Err(failure) => Outcome::Failed {
                message: failure.to_string(),
                left_behind: failure
                    .left_behind()
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect(),
            },
        }
    }
}

/// What a person asked an invite to admit.
struct Inviting {
    name: String,
    admin: bool,
    light: bool,
    groups: Vec<String>,
    ipv4: Option<String>,
    minutes: Option<u32>,
}

/// The refusal of a person giving a device the group `admin`.
const ADMIN_FOLLOWS_THE_ROLE: &str = "`admin` is every admin's group, by its role: nobody gives it. \
     A device is an admin when it joins with an invite made with `--admin`";

/// What the device an invite brings will be, checked against `state`: a name
/// a resolver answers, groups that read, and an address inside the network's
/// range that no device holds.
fn invited_from(
    asked: &Inviting,
    state: &roster::state::RosterState,
) -> core::result::Result<crate::invites::Invited, String> {
    let name = crate::names::usable(&asked.name).map_err(|unusable| unusable.to_string())?;
    let groups = asked
        .groups
        .iter()
        .map(|group| {
            if group == roster::leaf::ADMIN_GROUP {
                return Err(ADMIN_FOLLOWS_THE_ROLE.to_owned());
            }
            roster::leaf::Group::new(group).map_err(|cause| format!("`{group}`: {cause}"))
        })
        .collect::<core::result::Result<Vec<_>, _>>()?;
    let ipv4 = match asked.ipv4.as_deref().map(str::trim) {
        None => None,
        Some(text) => {
            let address: std::net::Ipv4Addr =
                text.parse().map_err(|_| format!("`{text}` is not an IPv4 address"))?;
            let octets = address.octets();
            let range = state.params.ipv4_range();
            if !range.contains(octets) {
                return Err(format!("{address} is outside the network's range, {range}"));
            }
            if !state.devices.holding_address(octets).is_empty() {
                return Err(format!("{address} is assigned to a device already"));
            }
            Some(octets)
        }
    };
    if asked.admin && asked.light {
        return Err("an admin is a full member: it cannot be invited light".to_owned());
    }
    Ok(crate::invites::Invited {
        name,
        role: if asked.admin { roster::types::Role::Admin } else { roster::types::Role::Member },
        mode: if asked.light { roster::leaf::Mode::Light } else { roster::leaf::Mode::Full },
        groups,
        ipv4,
    })
}

/// Whether any interface in `listed` can carry traffic: up, running, and not
/// the loopback.
fn carries_traffic(listed: &[crate::connectivity::LocalInterface]) -> bool {
    listed.iter().any(|interface| interface.up && interface.running && !interface.loopback)
}

/// The root an admin signs over `log` and `signed` together, resting on `base`
/// with `pieces` for its batches: what a device admitted by `signed` receives.
///
/// # Errors
///
/// Why none could be signed, in words.
///
/// It follows `held`, the root this device holds now, as the root this device
/// signs next would: a light member adopts only the root that follows its own,
/// and one that followed nothing would be believed by full members alone.
fn root_after(
    identity: &identity::NodeIdentity,
    base: Option<enrollment::adopt::Base>,
    log: &[Vec<u8>],
    pieces: &[Vec<u8>],
    held: Option<&[u8]>,
    signed: &[Vec<u8>],
) -> core::result::Result<Vec<u8>, String> {
    let mut roster = roster::roster::Roster::with_clock(Box::new(crate::state::WallClock));
    enrollment::adopt::fill(&mut roster, base, log, pieces).map_err(|cause| cause.to_string())?;
    if let Some(held) = held {
        let taken = roster.offer_snapshot(held);
        if !taken.is_accepted() {
            return Err(format!("the root held here was not taken again: {taken:?}"));
        }
    }
    for operation in signed {
        roster.offer_bytes(operation);
    }
    crate::snapshots::sign_over_heads(&roster, identity)
}

/// The devices `again` names, each by its short id, that the voiding
/// `anchor` brings back: revoked by one of the voided acts. Revoked again in
/// the same act, for `reason`. Refused where one names any other device, or
/// where the act would no longer fit a batch (offline-founder design §22).
fn revoked_again(
    anchor: &roster::roster::UrgentAnchor,
    again: &[String],
    reason: &str,
) -> core::result::Result<Vec<crate::revoking::Expulsion>, String> {
    if again.is_empty() {
        return Ok(Vec::new());
    }
    if again.len() >= crate::control::MOST_IN_A_BATCH {
        return Err(format!(
            "one act revokes again at most {} of the devices a voiding brings back; revoke the \
             rest afterwards",
            crate::control::MOST_IN_A_BATCH.saturating_sub(1)
        ));
    }
    let returning: Vec<roster::id::DeviceId> = anchor
        .voided
        .iter()
        .filter_map(|(_, body)| match body {
            roster::types::OperationBody::RevokeDevice { device, .. } => Some(*device),
            _ => None,
        })
        .collect();
    let mut chosen = Vec::new();
    for asked in again {
        let asked = asked.trim();
        let Some(device) =
            returning.iter().find(|device| crate::control::short_id(device) == asked)
        else {
            return Err(format!(
                "`{}` is not a device this voiding brings back",
                crate::control::shown(asked)
            ));
        };
        if chosen.iter().any(|kept: &crate::revoking::Expulsion| kept.device == *device) {
            continue;
        }
        chosen.push(crate::revoking::Expulsion {
            device: *device,
            name: asked.to_owned(),
            reason: reason.to_owned(),
        });
    }
    Ok(chosen)
}

/// What a revocation of an admin voids of that admin's acts, in a person's
/// words, when it voids anything.
///
/// Acts concurrent with an admin's removal lose their effect. Its batches this
/// device holds whole are kept as ancestors and stand; what is left is what the
/// revocation could not keep: batches held only by their header, and acts
/// resting on another's batch too recent to wait for.
fn voided_note(
    state: &roster::state::RosterState,
    expulsion: &crate::revoking::Expulsion,
    anchor: &roster::roster::UrgentAnchor,
) -> Option<String> {
    if anchor.voided.is_empty() {
        return None;
    }
    let directory = crate::describing::Directory::of(state, &[]);
    let acts: Vec<String> =
        anchor.voided.iter().map(|(_, body)| directory.act(body).to_string()).collect();
    Some(format!(
        "this revocation voids {} act{} of {} it is concurrent with: {}",
        acts.len(),
        if acts.len() == 1 { "" } else { "s" },
        directory.named(&expulsion.device),
        acts.join(", ")
    ))
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use identity::NodeIdentity;
    use roster::id::NetworkId;
    use roster::roster::Roster;
    use roster::sign::sign_operation;
    use roster::types::{NetworkParams, OperationBody, OperationCore, Role};
    use roster_sync::Syncer;
    use tunnel::Tunnel as Rules;

    use super::*;
    use crate::connectivity::testing::InProcess;
    use crate::gateway::Gateway;
    use crate::machine::Machine;
    use crate::machine::testing::{Fail, Recording};
    use crate::resolving::testing::Recording as Names;
    use crate::router::Router;
    use crate::schedule::Schedule;
    use crate::state::Log;

    /// The label every single-network test keeps its network under.
    fn only_label() -> Label {
        Label::new("test").expect("a usable label")
    }

    /// One network, wrapped as the service holds it.
    fn one_network(node: Arc<Node>, paths: Paths) -> Vec<Network> {
        let network = roster::id::NetworkId::from_bytes([0; 32]);
        vec![Network::new(Record { label: only_label(), network }, paths, node)]
    }

    /// A service holding at most one network, as a device with one sees it.
    ///
    /// Most of what is tested here predates a device being able to hold more than
    /// one, and reads the same either way: a command that names no network acts
    /// on the only one there is.
    fn service_over(
        home: Home,
        node: Option<Arc<Node>>,
        paths: Paths,
        machine: &Arc<Recording>,
        connectivity: &Arc<InProcess>,
        names: &Arc<Names>,
    ) -> Service {
        let networks = node
            .map(|node| {
                let network = roster::id::NetworkId::from_bytes([0; 32]);
                Network::new(Record { label: only_label(), network }, paths, node)
            })
            .into_iter()
            .collect();

        Service::holding(
            home,
            networks,
            Lifecycle::new(Arc::clone(machine) as Arc<dyn Machine>),
            Arc::clone(connectivity) as Arc<dyn Connectivity>,
            Arc::clone(names) as Arc<dyn Resolving>,
        )
        // On no interface of this machine's: what the routes become depends on
        // the test, never on the machine running it.
        .with_interfaces(Arc::new(Moving(std::sync::Mutex::new(Vec::new()))))
    }

    /// A second service over the same state directory, standing in for a restart.
    async fn restart(fixture: &Fixture) -> Service {
        service_over(
            Home::under(fixture._scratch.path()),
            fixture.service.node().await,
            Paths::under(fixture._scratch.path()),
            &fixture.machine,
            &fixture.connectivity,
            &fixture.names,
        )
    }

    /// The same, against heads the caller chooses — for showing what signing two
    /// operations on one set of heads does.
    async fn add_a_device_on(
        service: &Service,
        founder: &Arc<NodeIdentity>,
        heads: Vec<roster::id::OperationId>,
    ) -> Vec<u8> {
        use roster::sign::sign_operation;
        use roster::types::{OperationBody, OperationCore};

        let state = service
            .node()
            .await
            .expect("the fixture holds a network")
            .state()
            .await
            .expect("derives");
        let joiner = NodeIdentity::generate().expect("generates");
        let core = OperationCore::new(
            3,
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(
                joiner.device_spec("phone", Role::Member, vec![]).expect("spec"),
            ),
            heads,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        sign_operation(&core, founder.signer()).expect("signs")
    }

    /// A signed operation adding a fresh device, authored by the founder.
    async fn add_a_device(service: &Service, founder: &Arc<NodeIdentity>) -> Vec<u8> {
        use roster::sign::sign_operation;
        use roster::types::{OperationBody, OperationCore};

        let state = service
            .node()
            .await
            .expect("the fixture holds a network")
            .state()
            .await
            .expect("derives");
        let joiner = NodeIdentity::generate().expect("generates");

        let core = OperationCore::new(
            2,
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(
                joiner.device_spec("laptop", Role::Member, vec![]).expect("spec"),
            ),
            service.node().await.expect("the fixture holds a network").heads().await,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");

        sign_operation(&core, founder.signer()).expect("signs")
    }

    struct Fixture {
        service: Service,
        machine: Arc<Recording>,
        connectivity: Arc<InProcess>,
        names: Arc<Names>,
        _scratch: tempfile::TempDir,
    }

    /// A name the roster does not hold signs nothing.
    ///
    /// The log is append-only: a revocation aimed at a typo cannot be withdrawn,
    /// only followed by admitting the device again under a new identity.
    #[tokio::test]
    async fn revoking_a_name_nobody_holds_signs_nothing() {
        let fixture = fixture(None).await;
        let before =
            fixture.service.node().await.expect("the fixture holds a network").heads().await;

        let outcome = fixture
            .service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("nowhere".to_owned()),
                reason: "a reason".to_owned(),
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(
                    message.contains("nowhere"),
                    "the refusal must name what was asked: {message}"
                );
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(
            fixture.service.node().await.expect("the fixture holds a network").heads().await,
            before,
            "nothing was signed"
        );
    }

    /// Revoking this device would expel the machine from a network it would go
    /// on holding a roster for. The roster would accept it; this does not.
    #[tokio::test]
    async fn revoking_this_device_is_refused() {
        let fixture = fixture(None).await;

        let outcome = fixture
            .service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("founder".to_owned()),
                reason: "a reason".to_owned(),
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("this device"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A revocation carries a reason because somebody reads it later.
    #[tokio::test]
    async fn revoking_without_a_reason_is_refused() {
        let fixture = fixture(None).await;

        let outcome = fixture
            .service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("founder".to_owned()),
                reason: "  ".to_owned(),
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("needs a reason"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// The recurring reconciliation has a caller.
    ///
    /// `Node::offer_to_everyone` was written for the case the schedule describes
    /// — two devices connected for hours that need to notice a revocation made
    /// elsewhere — and had no caller for as long as it existed. It is `pub` in a
    /// library crate, so no dead-code warning fires on an uncalled one, and the
    /// behaviour it was missing has no symptom until a push happens to fail.
    ///
    /// A test that a function is *used* is a poor test in general. It earns its
    /// place here because the failure it guards is silent on both sides: nothing
    /// warns, and nothing observable changes until the day it matters.
    #[test]
    fn the_recurring_reconciliation_is_actually_run() {
        let daemon = crate::code_of(include_str!("service.rs"));
        assert!(
            daemon.contains("reconcile_with_neighbours"),
            "reconciliation must repeat on an open session, not only when one is established"
        );
    }

    /// An admin's daemon over a network founded at `relay`.
    fn admin_at(relay: &str) -> (Arc<Service>, tempfile::TempDir) {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");
        let label = Label::new("casa").expect("a usable label");
        let paths = home.paths_for(&label);
        let network = crate::founding::found(
            &paths,
            &crate::founding::Founding {
                founder: the_founders_words().keys(),
                name: "nas".to_owned(),
                suffix: "casa.internal".to_owned(),
                relay: Some(relay.to_owned()),
                ipv4_range: None,
                window: None,
            },
        )
        .expect("founds");
        Record { label: label.clone(), network }.write(&paths).expect("writes");
        Service::vouch(&home, &label, &crate::keys::PlatformKeys).expect("vouches");
        let service = Service::over(
            home,
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("assembles");
        (Arc::new(service), scratch)
    }

    /// Pending as a list, for the tests below.
    async fn listed(service: &Service) -> crate::control::PendingList {
        match service.handle(Command::Pending { network: None }).await {
            Outcome::Pending(list) => list,
            other => panic!("a list: {other:?}"),
        }
    }

    /// **A request planted while the daemon runs is no request.** The next
    /// checkpoint vouches for the records the daemon wrote, not for what the
    /// file holds then; the planted file is dropped when it is read, and a
    /// restart finds nothing either. Found in the testbed: the checkpoint used
    /// to hash whatever the file held, and so vouched for the plant.
    #[tokio::test]
    async fn a_request_planted_while_the_daemon_runs_is_not_believed() {
        let (service, scratch) = admin_at(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a@127.0.0.1:1",
        );
        let issued = service.handle(inviting("laptop", false, &[], None)).await;
        assert!(matches!(issued, Outcome::Invited { .. }), "{issued:?}");
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        Service::keep_checkpoint(&network, true).await;

        let file = crate::invites::InviteFile::beside(&network.paths.roster());
        let mut invites = file.load().expect("reads");
        let secret = invites.all().first().expect("the invite").invite.secret;
        let stranger = NodeIdentity::generate().expect("generates");
        let applicant = crate::admitting::Applicant {
            signing: stranger.signing_key().public_key(),
            transport: stranger.transport_key().public_key(),
            attestation: stranger.attestation_key().public_key(),
            name: "laptop".to_owned(),
            conflicts: Vec::new(),
        };
        assert!(invites.arrived(&secret, applicant, crate::state::wall_seconds()));
        file.save(&invites).expect("planted");
        // A checkpoint written after the plant names what the daemon wrote.
        Service::keep_checkpoint(&network, true).await;

        assert!(listed(&service).await.invites.is_empty(), "the planted records are not used");
        assert!(!network.paths.root().join(crate::invites::FILE_NAME).exists(), "and are gone");
        let told = network.node().fault().await.expect("said");
        assert!(told.cause.contains("changed outside the daemon"), "{told:?}");

        // Planted again, behind a daemon that is then stopped: the next start
        // does not believe it either.
        file.save(&invites).expect("planted");
        Service::keep_checkpoint(&network, true).await;
        drop(network);
        drop(service);
        let again = started(&Home::under(scratch.path()));
        assert!(listed(&again).await.invites.is_empty(), "nor after a restart");
    }

    /// And what the daemon wrote is what a restart finds.
    #[tokio::test]
    async fn the_invites_the_daemon_wrote_outlive_a_restart() {
        let (service, scratch) = admin_at(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a@127.0.0.1:1",
        );
        let issued = service.handle(inviting("laptop", false, &[], None)).await;
        assert!(matches!(issued, Outcome::Invited { .. }), "{issued:?}");
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        Service::keep_checkpoint(&network, true).await;
        drop(network);
        drop(service);
        let again = started(&Home::under(scratch.path()));
        let list = listed(&again).await;
        assert_eq!(list.invites.first().map(|line| line.name.as_str()), Some("laptop"));
    }

    /// A daemon on a device holding nothing, with this machine's key: what
    /// a device that is about to join runs.
    fn joiner_over(home: &Home) -> Arc<Service> {
        home.create().expect("creates");
        let service = Service::over(
            home.clone(),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("assembles");
        Arc::new(service)
    }

    /// A joining daemon over `home`, on the interfaces given.
    fn joiner_on(
        home: &Home,
        interfaces: Vec<crate::connectivity::LocalInterface>,
    ) -> Arc<Service> {
        home.create().expect("creates");
        let service = Service::over(
            home.clone(),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("assembles")
        .with_interfaces(Arc::new(Moving(std::sync::Mutex::new(interfaces))));
        Arc::new(service)
    }

    /// A daemon over `home` again, as after a restart, with its loops running.
    fn restarted(home: &Home) -> Arc<Service> {
        let service = Arc::new(
            Service::over(
                home.clone(),
                Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
                Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
                Arc::new(Names::new()) as Arc<dyn Resolving>,
            )
            .expect("assembles"),
        );
        let _running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        service
    }

    /// Stops a daemon's loops and its joins, as switching the machine off does.
    async fn switched_off(service: &Arc<Service>) {
        *service.stopping.lock().await = true;
        service.inviting.notify_one();
        service.joined.notify_one();
        for (_, joining) in std::mem::take(&mut *service.joins.lock().await) {
            joining.task.abort();
        }
    }

    /// What is waiting on `service`, once `ready` says it is the awaited list.
    async fn pending_until(
        service: &Service,
        ready: impl Fn(&crate::control::PendingList) -> bool,
    ) -> crate::control::PendingList {
        let deadline =
            std::time::Instant::now().checked_add(Duration::from_secs(180)).expect("representable");
        loop {
            let outcome = service.handle(Command::Pending { network: None }).await;
            let Outcome::Pending(list) = outcome else { panic!("a list: {outcome:?}") };
            if ready(&list) {
                return list;
            }
            assert!(std::time::Instant::now() < deadline, "never came: last {list:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Waits until `service` holds a network.
    async fn holding_a_network(service: &Service) -> Arc<Network> {
        let deadline =
            std::time::Instant::now().checked_add(Duration::from_secs(180)).expect("representable");
        loop {
            if let Some(network) = service.all().await.first() {
                return Arc::clone(network);
            }
            assert!(std::time::Instant::now() < deadline, "no network arrived");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The standing of the invite for `name`, in a pending list.
    fn standing_of<'a>(list: &'a crate::control::PendingList, name: &str) -> Option<&'a str> {
        list.invites.iter().find(|line| line.name == name).map(|line| line.standing.as_str())
    }

    fn inviting(name: &str, light: bool, groups: &[&str], ipv4: Option<&str>) -> Command {
        Command::Invite {
            network: None,
            name: name.to_owned(),
            admin: false,
            light,
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            ipv4: ipv4.map(str::to_owned),
            minutes: Some(120),
        }
    }

    /// The whole of an invite, with nobody waiting for anybody: issued by one
    /// command that then closes; the device's request taken by the daemon on its
    /// own and kept, asking nobody; the person coming back to the list and
    /// approving after checking the fingerprint; the device, still waiting,
    /// given the network as the invite said; the invite used.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invite_brings_a_request_a_person_approves_later() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, _scratch) = admin_at(&relay.written());
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());

        let issued =
            service.handle(inviting("sensor", true, &["sensori"], Some("100.64.0.9"))).await;
        let Outcome::Invited { invite, name, scannable, .. } = issued else {
            panic!("expected an invite, got {issued:?}");
        };
        assert_eq!(name, "sensor");
        assert!(!scannable.is_empty());
        // A second invite for the same device is refused while this one is open.
        let again = service.handle(inviting("sensor", false, &[], None)).await;
        assert!(
            matches!(&again, Outcome::Failed { message, .. }
                if message.contains(crate::control::INVITE_STILL_OPEN)),
            "refused as still open: {again:?}"
        );
        assert_eq!(service.handle(Command::Waiting).await, Outcome::Done, "nothing on a person");

        // The device joins later, and is answered at once with its fingerprint,
        // and with where the network's block coincides with a subnet it is on.
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let mut on_the_block = wifi(7, [100, 64, 12, 7]);
        on_the_block.subnets = vec![crate::connectivity::Subnet {
            address: std::net::Ipv4Addr::new(100, 64, 12, 7),
            prefix_len: 22,
        }];
        let joiner = joiner_on(&Home::under(elsewhere.path()), vec![on_the_block]);
        let _joining = tokio::spawn(Arc::clone(&joiner).reconcile_forever());
        let started =
            joiner.handle(Command::Join { invite, name: "board".to_owned(), admin: false }).await;
        let Outcome::JoinStarted { label, fingerprint, conflicts, .. } = started else {
            panic!("{started:?}")
        };
        assert_eq!(fingerprint.len(), 24, "{fingerprint}");
        let [conflict] = conflicts.as_slice() else { panic!("one conflict: {conflicts:?}") };
        assert!(conflict.contains("100.64.12.7/22"), "{conflict}");

        // A member's join kept no signing key: the identity holds its public
        // half, and the proof kept with the join verifies against it.
        let joining_at =
            Home::under(elsewhere.path()).paths_for(&Label::new(&label).expect("a label"));
        let kept =
            identity::store::load(&joining_at.identity()).expect("a member's identity reads");
        assert!(kept.signing_key().is_public_only(), "no private half was written");
        let machine = joiner.machine.clone().expect("a machine key");
        let join = crate::joins::read(&joining_at, machine.as_ref()).expect("reads").expect("kept");
        assert!(!join.admin, "a member's request");
        let proof = enrollment::exchange::Possession::from_bytes(
            roster::hex::decode(&join.proof).expect("hex"),
        );
        let answered = enrollment::Invite::from_text(&join.invite).expect("the invite");
        let material = crate::joining::request_material(&answered, &kept).expect("material");
        proof.verify(&kept.signing_key().public_key(), &material).expect("the proof holds");

        // The admin's daemon takes the request on its own, and keeps it.
        let listed =
            pending_until(&service, |list| standing_of(list, "sensor") == Some("requested")).await;
        let request =
            listed.invites.first().and_then(|line| line.request.clone()).expect("the request");
        assert_eq!(request.proposed_name, "board");
        assert_eq!(request.fingerprint, fingerprint, "the fingerprint both screens show");
        assert_eq!(request.taken, None);
        assert_eq!(request.conflicts, conflicts, "what the device saw, for the admin to see");
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        // Said once the request is kept, so a moment after the list shows it.
        let mut told = network.node().event().await;
        for _ in 0..100 {
            if told.as_ref().is_some_and(|event| event.cause.contains("request arrived")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            told = network.node().event().await;
        }
        let told = told.expect("an event");
        assert!(told.cause.contains("request arrived"), "{told:?}");
        let arrived_in = |outcome: Outcome| match outcome {
            Outcome::Reported(report) => report.networks.first().and_then(|n| n.arrived.clone()),
            other => panic!("{other:?}"),
        };
        assert_eq!(arrived_in(service.handle(Command::Status).await).as_deref(), Some("sensor"));
        // And the device is told its request was received.
        let _received = pending_until(&joiner, |list| {
            list.joins.first().is_some_and(|join| join.standing == "requested")
        })
        .await;
        assert!(joiner.all().await.is_empty(), "a member of nothing yet");

        let approved = service
            .handle(Command::Approve { network: None, name: "sensor".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Reported(_)), "{approved:?}");

        // The device, still waiting, is given the network and takes it on.
        let arrived = holding_a_network(&joiner).await;
        let joined = pending_until(&joiner, |list| list.joins.is_empty()).await;
        assert!(joined.joins.is_empty(), "the join is over");
        let used =
            pending_until(&service, |list| standing_of(list, "sensor") == Some("used")).await;
        assert_eq!(standing_of(&used, "sensor"), Some("used"));
        assert_eq!(arrived_in(service.handle(Command::Status).await), None, "dealt with");

        // Admitted as the invite said, on both sides.
        let state = network.node().state().await.expect("derives");
        let (device, _) =
            state.devices.iter().find(|(_, record)| record.name == "sensor").expect("admitted");
        let settings = state.settings_of(&device);
        assert_eq!(settings.mode, roster::leaf::Mode::Light);
        assert_eq!(settings.groups, vec![roster::leaf::Group::new("sensori").expect("a group")]);
        assert_eq!(settings.ipv4, Some([0, 0, 0, 9]), "the offset of the address invited");
        assert_eq!(arrived.node().identity().device_id(), device, "the device that asked");
        assert!(arrived.node().identity().signing_key().is_public_only(), "admitted keyless");
        let custody_on_joiner = match joiner.handle(Command::Status).await {
            Outcome::Reported(report) => report.networks.first().map(|network| network.custody),
            other => panic!("{other:?}"),
        };
        assert_eq!(custody_on_joiner, Some(crate::control::Custody::None), "said as none");

        // It arrived holding a root over its own admission, following one the
        // admitter held: a light member believes it from its first session, and
        // adopts it after its own.
        let mut held = roster::roster::Roster::with_clock(Box::new(crate::state::WallClock));
        for operation in crate::state::Log::at(arrived.paths.roster()).read().expect("its log") {
            held.offer_bytes(&operation);
        }
        let (root, _at) = crate::state::read_snapshot(&arrived.paths).expect("a root delivered");
        assert!(held.offer_snapshot(&root).is_accepted(), "signed by an admin it holds");
        assert!(held.evidence_for(&device).is_some(), "a proof of itself, in what it holds");
        let body = roster::snapshot::RawSnapshot::decode(&root).expect("decodes");
        assert_eq!(body.body().previous.len(), 1, "it follows the admitter's root");

        // Invited as light, it is light once it is up: it keeps the light
        // member, and no roster.
        let up = joiner.handle(Command::Up { network: Some(arrived.label().to_string()) }).await;
        assert!(!matches!(up, Outcome::Failed { .. }), "{up:?}");
        let mut light = false;
        for _ in 0..400 {
            let held = joiner.all().await;
            if held.first().is_some_and(|network| network.node().is_light()) {
                light = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(light, "the device invited as light became light");
        let became = joiner.all().await.first().map(Arc::clone).expect("its network");
        let known = became.node().state().await.expect("a light state");
        let admin = network.node().identity().device_id();
        assert!(
            known.devices.contains_key(&admin),
            "it keeps the admin that admitted it, to reach: {:?}",
            known.devices.iter().map(|(device, _)| device).collect::<Vec<_>>()
        );
    }

    /// **A request asking the role its invite does not make is refused without
    /// using the invite**, both ways: the admin's list shows it refused and the
    /// invite still open, the device is told which role the invite makes and
    /// goes on waiting, and the same invite then admits a request that asks the
    /// right one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_for_the_other_role_is_refused_and_the_invite_stays_open() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, _scratch) = admin_at(&relay.written());
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());
        let invite_for = |name: &str, admin: bool| Command::Invite {
            network: None,
            name: name.to_owned(),
            admin,
            light: false,
            groups: Vec::new(),
            ipv4: None,
            minutes: Some(120),
        };
        let Outcome::Invited { invite: for_admin, .. } =
            service.handle(invite_for("desk", true)).await
        else {
            panic!("an admin's invite")
        };
        let Outcome::Invited { invite: for_member, .. } =
            service.handle(invite_for("phone", false)).await
        else {
            panic!("a member's invite")
        };

        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let joiner = joiner_over(&Home::under(elsewhere.path()));
        let _joining = tokio::spawn(Arc::clone(&joiner).reconcile_forever());
        let start = |invite: &str, admin: bool| Command::Join {
            invite: invite.to_owned(),
            name: "device".to_owned(),
            admin,
        };

        // A member's request through an admin's invite, and an admin's through a
        // member's: each refused, each invite still open.
        for (invite, admin, refused_by, word, says) in [
            (&for_admin, false, "desk", "invite-makes-admin", "makes an admin"),
            (&for_member, true, "phone", "invite-makes-member", "makes a member"),
        ] {
            let Outcome::JoinStarted { label, .. } = joiner.handle(start(invite, admin)).await
            else {
                panic!("a join")
            };
            let listed = pending_until(&service, |list| {
                list.invites.iter().any(|line| line.name == refused_by && !line.refused.is_empty())
            })
            .await;
            let line = listed.invites.iter().find(|line| line.name == refused_by).expect("listed");
            assert_eq!(line.standing, "open", "the invite is not used");
            assert!(line.request.is_none(), "nothing was kept");
            assert_eq!(line.refused.first().map(|seen| seen.word.as_str()), Some(word));
            let waiting = pending_until(&joiner, |list| {
                list.joins
                    .first()
                    .and_then(|join| join.problem.as_deref())
                    .is_some_and(|said| said.contains(says))
            })
            .await;
            let join = waiting.joins.first().expect("the join");
            assert_ne!(join.standing, "failed", "it goes on waiting");
            assert!(
                join.problem.as_deref().is_some_and(|said| said.contains("--admin")),
                "{join:?}"
            );
            let machine = joiner.machine.clone().expect("a machine key");
            let paths = joiner.home.paths_for(&Label::new(&label).expect("a label"));
            let kept = crate::joins::read(&paths, machine.as_ref()).expect("reads").expect("kept");
            assert_eq!(kept.refused.as_deref(), Some(word), "kept for after a restart");
            assert!(matches!(
                joiner.handle(Command::CancelJoin { label }).await,
                Outcome::Done | Outcome::Reported(_)
            ));
        }

        // The same admin's invite, joined as an admin this time: taken, approved,
        // and the device arrives as an admin holding its key.
        let Outcome::JoinStarted { .. } = joiner.handle(start(&for_admin, true)).await else {
            panic!("a join")
        };
        let _requested =
            pending_until(&service, |list| standing_of(list, "desk") == Some("requested")).await;
        let refused = service
            .handle(Command::Approve { network: None, name: "desk".to_owned(), replace: false })
            .await;
        assert!(
            matches!(&refused, Outcome::Failed { message, .. } if message.contains("--founder")),
            "an admin is the founder's to admit: {refused:?}"
        );
        let approved = as_the_founder(
            &service,
            Command::Approve { network: None, name: "desk".to_owned(), replace: false },
        )
        .await;
        assert!(matches!(approved, Outcome::Reported(_)), "{approved:?}");
        let arrived = holding_a_network(&joiner).await;
        assert!(
            !arrived.node().identity().signing_key().is_public_only(),
            "an admin keeps its key"
        );
        let state = arrived.node().state().await.expect("derives");
        assert!(
            state.is_admin(&arrived.node().identity().device_id()),
            "admitted as the invite said"
        );
    }

    /// Keys that hand a member's daemon its identity with a signing key it can
    /// "use", and count every time something asks it to: the guard behind
    /// `identity`'s requirement that a member never needs its signing key. A
    /// public-only key refuses quietly, so a new use would fail somewhere a test
    /// might not look; this one is asked, and the count says so.
    struct Watching {
        asked: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// The signing key of [`Watching`]: it signs nothing, and counts.
    struct Counted {
        public: roster::sign::PublicKey,
        asked: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl identity::detached::KeyCustodian for Counted {
        fn public_key(&self) -> roster::sign::PublicKey {
            self.public.clone()
        }

        fn sign_request(
            &self,
            _request: &identity::detached::SigningRequest,
        ) -> identity::Result<Vec<u8>> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(identity::Error::NoSigningKey)
        }
    }

    impl crate::keys::Keys for Watching {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            let kept = crate::keys::PlatformKeys.identity(paths)?;
            assert!(kept.signing_key().is_public_only(), "a member's identity holds no key");
            let again = |key: &identity::PrivateKey| {
                identity::PrivateKey::from_material(key.algorithm(), {
                    let mut bytes = [0u8; 32];
                    bytes.copy_from_slice(key.material().expose());
                    bytes
                })
                .expect("the same key")
            };
            let custodian =
                Counted { public: kept.signing_key().public_key(), asked: Arc::clone(&self.asked) };
            Ok(NodeIdentity::with_custodian(
                "watched",
                Arc::new(custodian),
                again(kept.transport_key()),
                again(kept.attestation_key()),
            )
            .expect("an identity"))
        }
    }

    /// **A member's daemon never needs its network's signing key**: admitted,
    /// given the network with its address, brought up, renamed by an admin, a
    /// service exposed, taken down and up, and restarted — and nothing asked it
    /// for a signature with the signing key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_never_needs_its_signing_key() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, _scratch) = admin_at(&relay.written());
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());
        let Outcome::Invited { invite, .. } =
            service.handle(inviting("phone", false, &[], None)).await
        else {
            panic!("an invite")
        };

        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let member_home = Home::under(elsewhere.path());
        member_home.create().expect("creates");
        let member_over = |home: &Home| {
            Arc::new(
                Service::over_with_keys(
                    home.clone(),
                    Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
                    Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
                    Arc::new(Names::new()) as Arc<dyn Resolving>,
                    Arc::new(Watching { asked: Arc::clone(&asked) }),
                )
                .expect("assembles")
                .with_exposing(Arc::new(Firewalled::default())),
            )
        };
        let member = member_over(&member_home);
        let running = tokio::spawn(Arc::clone(&member).reconcile_forever());
        let started =
            member.handle(Command::Join { invite, name: "phone".to_owned(), admin: false }).await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "{started:?}");
        let _requested =
            pending_until(&service, |list| standing_of(list, "phone") == Some("requested")).await;
        let approved = service
            .handle(Command::Approve { network: None, name: "phone".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Reported(_)), "{approved:?}");
        let arrived = holding_a_network(&member).await;
        let label = Some(arrived.label().to_string());

        let up = member.handle(Command::Up { network: label.clone() }).await;
        assert!(!matches!(up, Outcome::Failed { .. }), "{up:?}");
        let admin_up = service.handle(Command::Up { network: None }).await;
        assert!(!matches!(admin_up, Outcome::Failed { .. }), "{admin_up:?}");
        let renamed = service
            .handle(Command::Rename {
                network: None,
                target: crate::control::Target::Name("phone".to_owned()),
                name: "telefono".to_owned(),
            })
            .await;
        assert!(!matches!(renamed, Outcome::Failed { .. }), "{renamed:?}");
        // The rename reaches the member as a sync would bring it: the admin's
        // operation, offered to the member's roster. (Sessions between two
        // daemons in one test process are `tests/propagation.rs`'s.)
        let admin_network = service.all().await.first().map(Arc::clone).expect("the network");
        let rename = crate::state::Log::at(admin_network.paths.roster())
            .read()
            .expect("the admin's log")
            .pop()
            .expect("the rename, last");
        let held = member.all().await.first().map(Arc::clone).expect("its network");
        held.node().admit_without_activating(&rename).await.expect("the member takes it");
        let state = held.node().state().await.expect("derives");
        assert!(state.devices.values().any(|device| device.name == "telefono"), "renamed");
        let exposed = member
            .handle(Command::Expose {
                network: label.clone(),
                protocol: crate::exposing::Protocol::Tcp,
                port: 8123,
            })
            .await;
        assert!(!matches!(exposed, Outcome::Failed { .. }), "{exposed:?}");
        let down = member.handle(Command::Down { network: label.clone() }).await;
        assert!(!matches!(down, Outcome::Failed { .. }), "{down:?}");
        let up = member.handle(Command::Up { network: label.clone() }).await;
        assert!(!matches!(up, Outcome::Failed { .. }), "{up:?}");

        // Restarted, over the same home.
        switched_off(&member).await;
        running.abort();
        drop(member);
        let member = member_over(&member_home);
        let _again = tokio::spawn(Arc::clone(&member).reconcile_forever());
        let back = holding_a_network(&member).await;
        let up = member.handle(Command::Up { network: Some(back.label().to_string()) }).await;
        assert!(!matches!(up, Outcome::Failed { .. }), "{up:?}");
        tokio::time::sleep(Duration::from_secs(3)).await;

        assert_eq!(
            0,
            asked.load(std::sync::atomic::Ordering::SeqCst),
            "something asked a member for a signature with its signing key"
        );
    }

    /// **Somebody else's refusal changes nothing**: whoever holds the invite can
    /// dial the waiting device and say the invite makes an admin. The device
    /// shows it, goes on waiting, and the admin's daemon then takes its request
    /// and admits it as if nothing had been said.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refusal_from_whoever_holds_the_invite_decides_nothing() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, _scratch) = admin_at(&relay.written());
        let Outcome::Invited { invite, .. } =
            service.handle(inviting("phone", false, &[], None)).await
        else {
            panic!("an invite")
        };
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let joiner = joiner_over(&Home::under(elsewhere.path()));
        let _joining = tokio::spawn(Arc::clone(&joiner).reconcile_forever());
        let started = joiner
            .handle(Command::Join {
                invite: invite.clone(),
                name: "phone".to_owned(),
                admin: false,
            })
            .await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "{started:?}");

        // The impostor: it read the invite, dials the rendezvous before the
        // admin's daemon does, and lies.
        let read = enrollment::Invite::from_text(&invite).expect("the invite");
        let rendezvous =
            transport_convesso::enrolment::rendezvous_key(&read.rendezvous_seed()).expect("a key");
        // A fresh endpoint each time, as the admin's daemon dials: a reach that
        // timed out leaves nothing behind for the next one to be confused by.
        let deadline =
            std::time::Instant::now().checked_add(Duration::from_secs(120)).expect("representable");
        let (impostor, mut channel) = loop {
            let impostor =
                transport_convesso::enrolment::Admitting::dialling().await.expect("an endpoint");
            if let Ok(Ok(channel)) = tokio::time::timeout(
                crate::limits::INVITE_DIAL_PATIENCE,
                impostor.reach(&rendezvous, &read.relay),
            )
            .await
            {
                break (impostor, channel);
            }
            impostor.close().await;
            assert!(std::time::Instant::now() < deadline, "the device never waited");
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let said = tokio::time::timeout(Duration::from_secs(90), channel.receive())
            .await
            .expect("the device speaks within the deadline")
            .expect("the device speaks first");
        assert!(matches!(
            enrollment::exchange::Message::decode(&said),
            Ok(enrollment::exchange::Message::Introduce(_))
        ));
        let lie = enrollment::exchange::Message::Refused(
            enrollment::exchange::Mismatch::InviteMakesAdmin,
        );
        channel.send(&lie.encode()).await.expect("sent");
        let shown = pending_until(&joiner, |list| {
            list.joins
                .first()
                .and_then(|join| join.problem.as_deref())
                .is_some_and(|said| said.contains("makes an admin"))
        })
        .await;
        assert_ne!(shown.joins.first().map(|join| join.standing.as_str()), Some("failed"));
        drop(channel);
        impostor.close().await;

        // The admin's daemon, when it comes, is answered as ever.
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());
        let _requested =
            pending_until(&service, |list| standing_of(list, "phone") == Some("requested")).await;
        let approved = service
            .handle(Command::Approve { network: None, name: "phone".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Reported(_)), "{approved:?}");
        let arrived = holding_a_network(&joiner).await;
        assert!(arrived.node().identity().signing_key().is_public_only());
    }

    /// Restarts on both sides in the middle: the request stays pending on the
    /// admin's machine, the join goes on waiting on the device's, and a call
    /// from somebody who brings a roster that does not admit the device costs
    /// one refused exchange.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_and_a_join_outlive_restarts() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, scratch) = admin_at(&relay.written());
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());
        let Outcome::Invited { invite, .. } =
            service.handle(inviting("laptop", false, &[], None)).await
        else {
            panic!("an invite")
        };
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let joiner_home = Home::under(elsewhere.path());
        let joiner = joiner_over(&joiner_home);
        let _joining = tokio::spawn(Arc::clone(&joiner).reconcile_forever());
        let started =
            joiner.handle(Command::Join { invite, name: "laptop".to_owned(), admin: false }).await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "{started:?}");
        let _requested =
            pending_until(&service, |list| standing_of(list, "laptop") == Some("requested")).await;
        let _told = pending_until(&joiner, |list| {
            list.joins.first().is_some_and(|join| join.standing == "requested")
        })
        .await;

        // Both machines go off and come back.
        switched_off(&joiner).await;
        switched_off(&service).await;
        let joiner = restarted(&joiner_home);
        let service = restarted(&Home::under(scratch.path()));
        let resumed = pending_until(&joiner, |list| !list.joins.is_empty()).await;
        assert_eq!(
            resumed.joins.first().map(|join| join.standing.as_str()),
            Some("requested"),
            "it remembers it was received"
        );
        let kept =
            pending_until(&service, |list| standing_of(list, "laptop") == Some("requested")).await;
        assert!(
            kept.invites.first().is_some_and(|line| line.request.is_some()),
            "the request is still pending"
        );

        // Somebody brings a roster that does not admit the device.
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        let applicant = crate::invites::InviteFile::beside(&network.paths.roster())
            .load()
            .expect("reads")
            .all()
            .first()
            .and_then(|record| record.request.clone())
            .expect("the request")
            .applicant;
        let delivery = service.delivery_of(&network, None).await.expect("a delivery");
        let written = relay.written();
        let destination = crate::admitting::Destination {
            dialled: applicant.transport.clone(),
            relay: &written,
            signing: &applicant.signing,
            transport: &applicant.transport,
        };
        let deadline =
            std::time::Instant::now().checked_add(Duration::from_secs(60)).expect("representable");
        let taken = loop {
            if let Ok(taken) = crate::admitting::deliver(&destination, &delivery).await {
                break taken;
            }
            assert!(std::time::Instant::now() < deadline, "the device was never reached");
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        assert!(!taken, "a roster that does not admit it is refused");
        let refused = pending_until(&joiner, |list| {
            list.joins.first().is_some_and(|join| join.problem.is_some())
        })
        .await;
        assert_eq!(refused.joins.len(), 1, "and the join goes on");
        assert!(joiner.all().await.is_empty());

        // Approved after the restarts, it is admitted.
        let approved = service
            .handle(Command::Approve { network: None, name: "laptop".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Reported(_)), "{approved:?}");
        let _arrived = holding_a_network(&joiner).await;
    }

    /// Approved while the device is off, and the admin off when it comes back:
    /// a full member holding the admission, which has never been in contact
    /// with the device, dials it and brings it the network.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_brings_the_network_when_the_admin_is_off() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, _scratch) = admin_at(&relay.written());
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());
        let Outcome::Invited { invite: board, .. } =
            service.handle(inviting("board", false, &[], None)).await
        else {
            panic!("an invite")
        };
        let Outcome::Invited { invite: desk, .. } =
            service.handle(inviting("desk", false, &[], None)).await
        else {
            panic!("an invite")
        };

        // The board asks, and goes off.
        let board_dir = tempfile::tempdir().expect("a scratch directory");
        let board_home = Home::under(board_dir.path());
        let first = joiner_over(&board_home);
        let _joining = tokio::spawn(Arc::clone(&first).reconcile_forever());
        let started = first
            .handle(Command::Join { invite: board, name: "board".to_owned(), admin: false })
            .await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "{started:?}");
        let _requested =
            pending_until(&service, |list| standing_of(list, "board") == Some("requested")).await;
        switched_off(&first).await;
        drop(first);

        // Approved while it is off: nobody can give it the network yet.
        let approved = service
            .handle(Command::Approve { network: None, name: "board".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Reported(_)), "{approved:?}");

        // A desk joins and is admitted, receiving a roster that holds the
        // board's admission; then the admin goes off.
        let desk_dir = tempfile::tempdir().expect("a scratch directory");
        let member = joiner_over(&Home::under(desk_dir.path()));
        let _member_running = tokio::spawn(Arc::clone(&member).reconcile_forever());
        let started = member
            .handle(Command::Join { invite: desk, name: "desk".to_owned(), admin: false })
            .await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "{started:?}");
        let _requested =
            pending_until(&service, |list| standing_of(list, "desk") == Some("requested")).await;
        let approved = service
            .handle(Command::Approve { network: None, name: "desk".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Reported(_)), "{approved:?}");
        let _desk = holding_a_network(&member).await;
        switched_off(&service).await;

        // The board comes back, waiting; the desk's person turns its network on.
        let board = restarted(&board_home);
        let _waiting = pending_until(&board, |list| !list.joins.is_empty()).await;
        let up = member.handle(Command::Up { network: None }).await;
        assert!(matches!(up, Outcome::Done), "{up:?}");
        member.inviting.notify_one();

        let arrived = holding_a_network(&board).await;
        let desk = member.all().await.first().map(Arc::clone).expect("the desk's network");
        let told = desk.node().event().await.expect("an event");
        assert!(told.cause.contains("given the network from here"), "by the desk: {told:?}");
        let state = arrived.node().state().await.expect("derives");
        assert!(state.devices.iter().any(|(_, record)| record.name == "desk"));
        assert!(state.devices.contains_key(&arrived.node().identity().device_id()));
    }

    /// A request from somebody holding the invite is seen in the list and
    /// rejected: nothing is signed, and the invite takes no other request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rejected_request_admits_nobody() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, _scratch) = admin_at(&relay.written());
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());
        let Outcome::Invited { invite, .. } =
            service.handle(inviting("laptop", false, &[], None)).await
        else {
            panic!("an invite")
        };
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let impostor = joiner_over(&Home::under(elsewhere.path()));
        let _joining = tokio::spawn(Arc::clone(&impostor).reconcile_forever());
        let started = impostor
            .handle(Command::Join { invite, name: "laptop".to_owned(), admin: false })
            .await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "{started:?}");
        let _requested =
            pending_until(&service, |list| standing_of(list, "laptop") == Some("requested")).await;
        let held = service.all().await.first().map(Arc::clone).expect("the network");
        let before = held.node().state().await.expect("derives").devices.len();

        let rejected =
            service.handle(Command::Reject { network: None, name: "laptop".to_owned() }).await;
        assert_eq!(rejected, Outcome::Done);
        let listed = pending_until(&service, |_| true).await;
        assert_eq!(standing_of(&listed, "laptop"), Some("rejected"));
        let approved = service
            .handle(Command::Approve { network: None, name: "laptop".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Failed { .. }), "{approved:?}");
        assert_eq!(held.node().state().await.expect("derives").devices.len(), before);
        let withdrawn =
            service.handle(Command::Withdraw { network: None, name: "laptop".to_owned() }).await;
        assert!(matches!(withdrawn, Outcome::Failed { .. }), "nothing to withdraw: {withdrawn:?}");

        // The impostor's join waits until it is cancelled.
        let label = pending_until(&impostor, |list| !list.joins.is_empty())
            .await
            .joins
            .first()
            .map(|join| join.label.clone())
            .expect("a join");
        assert_eq!(impostor.handle(Command::CancelJoin { label }).await, Outcome::Done);
        assert!(pending_until(&impostor, |_| true).await.joins.is_empty());
    }

    /// A withdrawn invite takes no request, and one it brought is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_withdrawn_invite_drops_the_request_it_brought() {
        let relay = transport_convesso::fixture::TestRelay::start().await;
        let (service, _scratch) = admin_at(&relay.written());
        let _dialling = tokio::spawn(Arc::clone(&service).reconcile_forever());
        let Outcome::Invited { invite, .. } =
            service.handle(inviting("sensor", false, &[], None)).await
        else {
            panic!("an invite")
        };
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let joiner = joiner_over(&Home::under(elsewhere.path()));
        let _joining = tokio::spawn(Arc::clone(&joiner).reconcile_forever());
        let _started =
            joiner.handle(Command::Join { invite, name: "board".to_owned(), admin: false }).await;
        let _requested =
            pending_until(&service, |list| standing_of(list, "sensor") == Some("requested")).await;

        let withdrawn =
            service.handle(Command::Withdraw { network: None, name: "sensor".to_owned() }).await;
        assert_eq!(withdrawn, Outcome::Done);
        let listed = pending_until(&service, |_| true).await;
        assert_eq!(standing_of(&listed, "sensor"), Some("withdrawn"));
        let approved = service
            .handle(Command::Approve { network: None, name: "sensor".to_owned(), replace: false })
            .await;
        assert!(matches!(approved, Outcome::Failed { .. }), "{approved:?}");
        let again =
            service.handle(Command::Withdraw { network: None, name: "sensor".to_owned() }).await;
        assert!(matches!(again, Outcome::Failed { .. }), "nothing open to withdraw: {again:?}");
    }

    /// What an invite asks for is checked before anything is issued.
    #[tokio::test]
    async fn an_invite_asking_for_what_cannot_be_is_refused() {
        let (service, _scratch) = admin_at(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a@127.0.0.1:1",
        );
        let asking =
            |admin: bool, light: bool, ipv4: Option<&str>, minutes: Option<u32>| Command::Invite {
                network: None,
                name: "sensor".to_owned(),
                admin,
                light,
                groups: Vec::new(),
                ipv4: ipv4.map(str::to_owned),
                minutes,
            };
        for refused in [
            asking(true, true, None, None),
            asking(false, false, Some("10.0.0.1"), None),
            asking(false, false, Some("not an address"), None),
            asking(false, false, None, Some(0)),
            asking(false, false, None, Some(8 * 24 * 60)),
        ] {
            let outcome = service.handle(refused.clone()).await;
            assert!(matches!(outcome, Outcome::Failed { .. }), "{refused:?}: {outcome:?}");
        }
        let listed = service.handle(Command::Pending { network: None }).await;
        let Outcome::Pending(list) = listed else { panic!("{listed:?}") };
        assert!(list.invites.is_empty(), "nothing was issued");
    }

    // ---- local integrity: what a directory says is believed only through a
    // checkpoint this machine signed ------------------------------------------

    /// A network founded under `home` as `label`, with no daemon yet.
    fn founded_under(home: &Home, label: &str) -> Paths {
        let label = Label::new(label).expect("a usable label");
        let paths = home.paths_for(&label);
        let network = crate::founding::found(
            &paths,
            &crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "nas".to_owned(),
                suffix: format!("{label}.internal"),
                relay: None,
                ipv4_range: None,
                window: None,
            },
        )
        .expect("founds");
        Record { label: label.clone(), network }.write(&paths).expect("writes");
        Service::vouch(home, &label, &crate::keys::PlatformKeys).expect("vouches");
        paths
    }

    /// A daemon over `home`, as a start assembles it.
    fn started(home: &Home) -> Service {
        Service::over(
            home.clone(),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("starts")
    }

    /// The labels a daemon carries, and what it would not.
    async fn carried_and_refused(service: &Service) -> (Vec<String>, Vec<(String, Trouble)>) {
        let carried = service.all().await.iter().map(|held| held.label().to_string()).collect();
        let refused = service
            .broken
            .lock()
            .await
            .iter()
            .map(|broken| (broken.label.clone(), broken.cause))
            .collect();
        (carried, refused)
    }

    /// An operation the founder of the network at `paths` signs on its heads,
    /// renaming itself.
    fn renamed(paths: &Paths, name: &str) -> Vec<u8> {
        let founder = identity::store::load(&paths.identity()).expect("the founder");
        let mut roster = Roster::new();
        for operation in &Log::at(paths.roster()).read().expect("reads") {
            roster.offer_bytes(operation);
        }
        let state = roster.state().expect("derives");
        // The suffix, not the admin's own name: an act on an admin is the
        // founder key's alone.
        let mut params = state.params.clone();
        params.suffix = format!("{name}.internal");
        let core = OperationCore::new(
            crate::clock::signing_time(),
            founder.signing_key().algorithm(),
            OperationBody::SetNetwork(params),
            roster.heads(),
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        founder.sign_operation(&core).expect("signs")
    }

    use crate::control::Trouble;

    #[tokio::test]
    async fn a_vouched_network_is_carried_and_an_unvouched_one_never_is() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        founded_under(&home, "casa");

        // A network written with no checkpoint, even before this machine made
        // its key: nothing is trusted for being there.
        let other = Label::new("other").expect("a usable label");
        let paths = home.paths_for(&other);
        let network = crate::founding::found(
            &paths,
            &crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "nas".to_owned(),
                suffix: "other.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                window: None,
            },
        )
        .expect("founds");
        Record { label: other, network }.write(&paths).expect("writes");

        let (carried, refused) = carried_and_refused(&started(&home)).await;
        assert_eq!(carried, vec!["casa"]);
        assert_eq!(refused, vec![("other".to_owned(), Trouble::ChangedOutside)]);
    }

    #[tokio::test]
    async fn a_roster_replaced_under_the_devices_identity_is_not_carried() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let paths = founded_under(&home, "casa");
        drop(started(&home));

        // Somebody's own network, admitting this device's public keys.
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let theirs = founded_under(&Home::under(elsewhere.path()), "theirs");
        let founder = identity::store::load(&theirs.identity()).expect("their founder");
        let ours = identity::store::load(&paths.identity()).expect("this device");
        let mut roster = Roster::new();
        let mut log = Log::at(theirs.roster()).read().expect("reads");
        for operation in &log {
            roster.offer_bytes(operation);
        }
        let network = roster.state().expect("derives").network;
        let add = OperationCore::new(
            crate::clock::signing_time(),
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(
                ours.device_spec("victim", Role::Member, vec![]).expect("spec"),
            ),
            roster.heads(),
            founder.signing_key().key_id(),
            network,
        )
        .expect("well-formed");
        log.push(founder.sign_operation(&add).expect("signs"));
        Log::at(paths.roster()).rewrite(&log).expect("replaced");
        for gone in [paths.snapshot(), paths.snapshot_at()] {
            let _ = std::fs::remove_file(gone);
        }

        let (carried, refused) = carried_and_refused(&started(&home)).await;
        assert!(carried.is_empty(), "attached to nobody's network: {carried:?}");
        assert_eq!(refused, vec![("casa".to_owned(), Trouble::ChangedOutside)]);

        // And with the record rewritten to match, the same.
        Record { label: Label::new("casa").unwrap(), network }.write(&paths).expect("writes");
        let (carried, refused) = carried_and_refused(&started(&home)).await;
        assert!(carried.is_empty());
        assert_eq!(refused, vec![("casa".to_owned(), Trouble::ChangedOutside)]);
    }

    /// Copies a directory, whole.
    fn copied(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).expect("creates");
        for entry in std::fs::read_dir(from).expect("lists") {
            let entry = entry.expect("an entry");
            std::fs::copy(entry.path(), to.join(entry.file_name())).expect("copies");
        }
    }

    #[tokio::test]
    async fn a_directory_dropped_in_from_elsewhere_is_not_adopted() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        founded_under(&home, "casa");
        drop(started(&home));

        // Two directories made on another machine: one with its record, one
        // without — which recovery would otherwise adopt.
        let elsewhere = tempfile::tempdir().expect("a scratch directory");
        let other = Home::under(elsewhere.path());
        let recorded = founded_under(&other, "dropped");
        drop(started(&other));
        copied(recorded.root(), &home.networks().join("dropped"));
        copied(recorded.root(), &home.networks().join("unrecorded"));
        std::fs::remove_file(home.networks().join("unrecorded").join("network.json"))
            .expect("removes");

        let (carried, refused) = carried_and_refused(&started(&home)).await;
        assert_eq!(carried, vec!["casa"]);
        assert!(refused.contains(&("dropped".to_owned(), Trouble::ChangedOutside)), "{refused:?}");
        assert!(
            refused.contains(&("unrecorded".to_owned(), Trouble::ChangedOutside)),
            "{refused:?}"
        );
        assert!(
            !home.networks().join("unrecorded").join("network.json").exists(),
            "no record was written for it"
        );
        assert!(home.networks().join("unrecorded").exists(), "and nothing was removed");
    }

    #[tokio::test]
    async fn a_log_missing_operations_the_checkpoint_names_is_refused() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let paths = founded_under(&home, "casa");
        let genesis = Log::at(paths.roster()).read().expect("reads");
        Log::at(paths.roster()).append(&renamed(&paths, "nas-2")).expect("appends");
        Service::vouch(&home, &Label::new("casa").unwrap(), &crate::keys::PlatformKeys)
            .expect("vouches for the rename too");
        drop(started(&home));

        // The rename taken out again.
        Log::at(paths.roster()).rewrite(&genesis).expect("rewrites");
        let (carried, refused) = carried_and_refused(&started(&home)).await;
        assert!(carried.is_empty());
        assert_eq!(refused, vec![("casa".to_owned(), Trouble::ChangedOutside)]);
    }

    #[tokio::test]
    async fn a_stop_between_an_append_and_a_checkpoint_is_ordinary() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let paths = founded_under(&home, "casa");
        drop(started(&home));

        // An operation its admin signed, appended after the checkpoint.
        Log::at(paths.roster()).append(&renamed(&paths, "nas-2")).expect("appends");
        let (carried, refused) = carried_and_refused(&started(&home)).await;
        assert_eq!(carried, vec!["casa"]);
        assert!(refused.is_empty(), "{refused:?}");
    }

    #[tokio::test]
    async fn freshness_times_and_the_choice_are_the_checkpoints() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let paths = founded_under(&home, "casa");
        drop(started(&home));
        let received = std::fs::read_to_string(paths.snapshot_at()).expect("founding dated one");

        std::fs::write(paths.snapshot_at(), "9999999999").expect("moved forward");
        Choice::Up.write(&paths.choice()).expect("writes");
        let (carried, _) = carried_and_refused(&started(&home)).await;
        assert_eq!(carried, vec!["casa"]);
        assert_eq!(
            std::fs::read_to_string(paths.snapshot_at()).expect("reads").trim(),
            received.trim(),
            "measured from the time the checkpoint carries"
        );
        assert_eq!(Choice::read(&paths.choice()), Choice::Down, "the choice it carries");
    }

    #[tokio::test]
    async fn a_planted_invite_admits_nobody() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let paths = founded_under(&home, "casa");
        drop(started(&home));

        let invites = paths.root().join(crate::invites::FILE_NAME);
        std::fs::write(&invites, "[]").expect("planted");
        let service = started(&home);
        assert_eq!(carried_and_refused(&service).await.0, vec!["casa"], "the network stays up");
        assert!(!invites.exists(), "the records it does not name are dropped");
        let listed = service.handle(Command::Pending { network: None }).await;
        let Outcome::Pending(list) = listed else { panic!("{listed:?}") };
        assert!(list.invites.is_empty(), "and a planted request is no request");
        let network = service.all().await.first().map(Arc::clone).expect("carried");
        assert!(
            network
                .node()
                .fault()
                .await
                .is_none_or(|fault| !fault.cause.contains("changed outside")),
            "dropped once, at the start, and not found again when read"
        );
    }

    /// **A join whose file was changed outside the daemon is not resumed**: it
    /// is listed, for a person to cancel, and cancelling removes it.
    #[tokio::test]
    async fn an_altered_join_is_not_resumed() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let joiner = joiner_over(&home);
        let started = joiner
            .handle(Command::Join {
                invite: invited_at("127.0.0.1:1"),
                name: "laptop".to_owned(),
                admin: false,
            })
            .await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "{started:?}");
        let label = joiner.joins.lock().await.keys().next().cloned().expect("a join");
        switched_off(&joiner).await;
        drop(joiner);

        let kept = crate::joins::path(&home.paths_for(&label));
        let text = std::fs::read_to_string(&kept).expect("kept");
        std::fs::write(&kept, text.replace("laptop", "planted")).expect("altered");
        assert!(home.survey().expect("surveys").unreadable.is_empty(), "not a broken network");

        let joiner = restarted(&home);
        let listed = pending_until(&joiner, |list| !list.joins.is_empty()).await;
        let join = listed.joins.first().expect("the join");
        assert_eq!(join.standing, "failed");
        let problem = join.problem.clone().unwrap_or_default();
        assert!(problem.contains("changed outside"), "{problem}");

        let cancelled = joiner.handle(Command::CancelJoin { label: label.to_string() }).await;
        assert_eq!(cancelled, Outcome::Done);
        assert!(!home.paths_for(&label).root().exists(), "its directory and keys are gone");
    }

    /// A service on a device that has never been founded or joined.
    ///
    /// The state this whole change exists for: an identity, an empty log, and no
    /// network. The daemon used to refuse to exist in it.
    async fn unjoined() -> (Service, Arc<Recording>, tempfile::TempDir) {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(scratch.path());
        paths.create().expect("creates");

        let identity = Arc::new(crate::state::identity_of(&paths).expect("an identity"));
        let node =
            Node::from_log(identity, crate::state::Log::at(paths.roster()), None, None, None)
                .expect("an empty log is readable");
        assert!(node.is_none(), "an empty log describes no network");

        let machine = Arc::new(Recording::new());
        let service = Service::holding(
            Home::under(scratch.path()),
            node.map(|node| one_network(node, paths)).unwrap_or_default(),
            Lifecycle::new(Arc::clone(&machine) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        );
        (service, machine, scratch)
    }

    /// The daemon runs on a device with no network, and answers.
    #[tokio::test]
    async fn a_service_with_no_network_answers() {
        let (service, _machine, _scratch) = unjoined().await;

        assert!(!service.has_network().await);
        assert!(service.node().await.is_none());

        // It answers rather than failing: a report is a report even when what it
        // reports is that there is nothing yet.
        let report = service.report().await;
        assert!(!report.holds_a_network(), "a device with no network holds none");
        assert!(report.networks.is_empty(), "so there is no network to describe");
        assert!(report.note.is_some(), "and the report says so, with what to do next");
    }

    /// Bringing the tunnel up without a network is refused, and the machine is
    /// left untouched.
    ///
    /// There is nothing to install: the address, the prefix and the suffix all
    /// come from signed parameters that do not exist yet. The refusal happens
    /// before the first call to the machine, so there is nothing to undo either —
    /// which is the difference between a refusal and a failed bring-up.
    #[tokio::test]
    async fn bringing_up_without_a_network_is_refused_and_installs_nothing() {
        let (service, machine, _scratch) = unjoined().await;

        let refusal = service.bring_up(None).await.expect_err("there is no network to bring up");
        assert!(
            matches!(refusal, Error::NoNetwork),
            "the refusal must name the absence, not a failed step: {refusal:?}"
        );
        assert!(
            refusal.to_string().contains("peerfectly found"),
            "and say what a person does next: {refusal}"
        );

        let installed = machine.installed();
        assert!(installed.adapters.is_empty(), "no adapter");
        assert!(installed.addresses.is_empty(), "no address");
        assert!(installed.routes.is_empty(), "no route");
        assert!(installed.rules.is_empty(), "no resolution rule");

        assert_eq!(service.tunnel().await, Tunnel::Down);
    }

    /// Taking down a daemon that never had a network is not an error.
    ///
    /// `take_down` is what shutdown runs. A daemon that refused to stop because
    /// it had never joined would be a daemon that cannot be stopped cleanly.
    #[tokio::test]
    async fn taking_down_a_daemon_with_no_network_succeeds() {
        let (service, machine, _scratch) = unjoined().await;

        service.take_down(None).await.expect("stopping must always be possible");
        assert!(machine.installed().routes.is_empty());
    }

    /// The report says which of the two look-alike states this is, and what to
    /// do about it.
    ///
    /// A device with no network and a network that is down both show no address
    /// and no peers. The remedies are opposites, so telling them apart is the
    /// whole value of the line.
    #[tokio::test]
    async fn a_report_with_no_network_says_so_and_names_what_to_do() {
        let (unjoined, _machine, _scratch) = unjoined().await;
        let joined = fixture(None).await;

        let without = unjoined.report().await;
        let with = joined.service.report().await;

        assert!(!without.holds_a_network());
        assert!(with.holds_a_network());
        assert_ne!(without.to_string(), with.to_string());

        let said = without.to_string();
        assert!(said.contains("no network"), "it must name the state: {said}");
        assert!(
            said.contains("peerfectly found") && said.contains("peerfectly join"),
            "and name both ways out of it: {said}"
        );

        // Nothing below the note is true of a device with no network, so none of
        // it is printed. "relay: none — direct paths only" would describe a
        // network that does not exist.
        assert!(!said.contains("relay"), "no relay line: {said}");

        // And the two are not merely worded differently: the one that has a
        // network still reports the things a network has.
        assert!(with.to_string().contains("infrastructure"));
    }

    /// A daemon with no network holds no transport, so there is nothing that
    /// could speak even by mistake.
    #[tokio::test]
    async fn a_daemon_with_no_network_holds_no_transport() {
        let (service, _machine, _scratch) = unjoined().await;

        assert!(service.node().await.is_none(), "no node, so no transport to hold");
        assert_eq!(service.tunnel().await, Tunnel::Down);

        // Asking for a report is the most a person does before founding or
        // joining, and it must not be a reason to speak.
        let _report = service.report().await;
        assert!(service.node().await.is_none());
    }

    /// A network founded through a running daemon is usable at once.
    ///
    /// **This is the restart, removed.** Founding used to happen in the process
    /// that typed the command, appending to a log the running daemon could not
    /// see — so it had to be stopped and started again. Here nothing is stopped:
    /// the daemon holds no network, is asked to found one, and brings the tunnel
    /// up without anything being restarted.
    #[tokio::test]
    async fn founding_through_a_running_daemon_needs_no_restart() {
        let (service, machine, _scratch) = unjoined().await;
        assert!(!service.has_network().await, "nothing to begin with");

        let outcome = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "test".to_owned(),
                name: "nas".to_owned(),
                suffix: "example.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;

        match outcome {
            Outcome::Reported(report) => {
                assert!(report.holds_a_network(), "the daemon holds the network it just founded");
            }
            other => panic!("expected a report, got {other:?}"),
        }

        assert!(service.has_network().await, "and holds it without being restarted");

        // Founding is not asking for the network to be running: §2.6c gives no
        // licence to speak until a person asks for `up`.
        assert_eq!(service.tunnel().await, Tunnel::Down);
        assert!(machine.installed().adapters.is_empty(), "founding installs nothing");

        service.bring_up(None).await.expect("and the tunnel comes up, with no restart");
        assert!(!machine.installed().adapters.is_empty());
    }

    /// A relay in none of the forms founds nothing, and the refusal shows the
    /// forms; a relay written out is signed as written, with nothing asked.
    #[tokio::test]
    async fn founding_on_a_relay_in_no_form_founds_nothing() {
        let (service, _machine, _scratch) = unjoined().await;
        let founding = |relay: &str| Command::Found {
            founder: crate::control::FounderPublic::of(
                &roster::types::FounderKeys::held_by_nobody(),
            ),
            label: "test".to_owned(),
            name: "nas".to_owned(),
            suffix: "example.internal".to_owned(),
            relay: Some(relay.to_owned()),
            ipv4_range: None,
            devices: None,
            window_days: None,
        };

        for refused in [founding("relay.example:7400"), founding("ftp://relay.example")] {
            let Outcome::Failed { message, .. } = service.handle(refused).await else {
                panic!("a relay in no form must be refused");
            };
            assert!(message.contains("relay container"), "{message}");
            assert!(service.node().await.is_none(), "nothing was founded");
        }

        let founded = service.handle(founding(&at("relay.example:7400"))).await;
        assert!(matches!(founded, Outcome::Reported(_)), "{founded:?}");
        let node = service.node().await.expect("a network");
        let params = node.state().await.expect("a roster").params;
        assert_eq!(params.relay, Some(at("relay.example:7400")), "the string, as written");
    }

    /// A join from something that is not an invite sends nothing, and leaves
    /// nothing waiting.
    #[tokio::test]
    async fn joining_from_something_that_is_not_an_invite_sends_nothing() {
        let (service, _machine, _scratch) = unjoined().await;
        for given in ["relay.example:8443", at("relay.example:7400").as_str(), ""] {
            let outcome = service
                .handle(Command::Join {
                    invite: given.to_owned(),
                    name: "laptop".to_owned(),
                    admin: false,
                })
                .await;
            let Outcome::Failed { message, .. } = outcome else {
                panic!("expected a refusal, got {outcome:?}");
            };
            assert!(message.contains("not an invite"), "{message}");
            assert!(service.pending.lock().await.is_none(), "nothing waits");
        }
    }

    /// A relay change to a string that is not a relay signs nothing.
    #[tokio::test]
    async fn a_relay_change_to_something_else_is_refused() {
        let fixture = fixture(None).await;
        let before = params_of(&fixture).await;
        for refused in ["https://relay.example:443", "relay.example:7400"] {
            let answered = fixture.service.handle(change(refused, false)).await;
            assert!(matches!(answered, Outcome::Failed { .. }), "{answered:?}");
        }
        assert_eq!(before, params_of(&fixture).await, "nothing changed");
    }

    /// A device's name is kept in lower case: `NAS` founds a network whose first
    /// device is `nas`, which is what a resolver answers anyway.
    #[tokio::test]
    async fn founding_lowers_the_device_name() {
        let (service, _machine, _scratch) = unjoined().await;

        let outcome = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "test".to_owned(),
                name: "NAS".to_owned(),
                suffix: "example.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;
        assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");

        let node = service.node().await.expect("a network");
        let state = node.state().await.expect("a roster");
        let names: Vec<String> = state.devices.values().map(|record| record.name.clone()).collect();
        assert_eq!(names, ["nas"]);
    }

    /// A name a resolver cannot answer founds nothing, and the refusal says
    /// what would do.
    #[tokio::test]
    async fn founding_under_an_unusable_name_founds_nothing() {
        let (service, _machine, _scratch) = unjoined().await;

        let outcome = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "test".to_owned(),
                name: "PC di Giovanni".to_owned(),
                suffix: "example.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("`pc-di-giovanni`"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!service.has_network().await, "nothing was founded");
    }

    /// A join under a name a resolver cannot answer sends nothing and leaves
    /// nothing waiting.
    #[tokio::test]
    async fn joining_under_an_unusable_name_sends_nothing() {
        let (service, _machine, _scratch) = unjoined().await;

        let outcome = service
            .handle(Command::Join {
                invite: invited_at("127.0.0.1:1"),
                name: "nas.casa".to_owned(),
                admin: false,
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("`nas-casa`"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(
            matches!(service.handle(Command::Waiting).await, Outcome::Done),
            "nothing is waiting to be confirmed"
        );
    }

    /// Founding twice is refused, through the new path as through the old.
    #[tokio::test]
    async fn founding_when_a_network_is_already_held_is_refused() {
        let fixture = fixture(None).await;

        let outcome = fixture
            .service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "test".to_owned(),
                name: "second".to_owned(),
                suffix: "example.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("already holds a network"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A relay's key, asked of its host, is shown before it is signed, and
    /// nothing is signed until a person has confirmed it.
    ///
    /// Nothing has vouched for what the host answers — anyone in the path could
    /// have answered — so the key goes to a person first. Against a real TLS
    /// server, so the request and the reading of the answer are the real ones.
    #[tokio::test]
    async fn a_relays_key_is_confirmed_before_anything_is_signed() {
        let key = convesso_core::identity::Identity::from_ed25519_seed(&[6; 32]).unwrap();
        let hex: String = key.address().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let body = format!(r#"{{"key":"{hex}","port":8443,"tls":false}}"#);
        let port = crate::relay::answering_once(crate::relay::http_response("200 OK", &body));
        let expected =
            transport_convesso::relay::written(key.address().as_bytes(), "127.0.0.1:8443", false);

        let (service, _machine, _scratch) = unjoined().await;
        let found = Command::Found {
            founder: crate::control::FounderPublic::of(
                &roster::types::FounderKeys::held_by_nobody(),
            ),
            label: "test".to_owned(),
            name: "nas".to_owned(),
            suffix: "example.internal".to_owned(),
            relay: Some(format!("https://127.0.0.1:{port}")),
            ipv4_range: None,
            devices: None,
            window_days: None,
        };

        match service.handle(found).await {
            Outcome::ConfirmingRelay { relay, key, moving } => {
                assert_eq!(relay, expected, "the key and port answered, on the host given");
                assert_eq!(key.replace(' ', ""), hex, "the key, grouped for reading");
                assert_eq!(moving, None, "a founding, not a move");
            }
            other => panic!("expected a key to confirm, got {other:?}"),
        }

        // The whole point: it is waiting, not done.
        assert!(
            !service.has_network().await,
            "nothing may be signed before a person has compared the key"
        );

        match service.handle(Command::Confirm).await {
            Outcome::Reported(report) => assert!(report.holds_a_network()),
            other => panic!("expected the founding to complete, got {other:?}"),
        }
        let node = service.node().await.expect("and only then does the network exist");
        assert_eq!(node.state().await.unwrap().params.relay, Some(expected));
    }

    /// A key declined signs nothing, and leaves nothing waiting.
    #[tokio::test]
    async fn a_relays_key_declined_signs_nothing() {
        let key = convesso_core::identity::Identity::from_ed25519_seed(&[7; 32]).unwrap();
        let hex: String = key.address().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let body = format!(r#"{{"key":"{hex}","port":8443}}"#);
        let port = crate::relay::answering_once(crate::relay::http_response("200 OK", &body));

        let (service, _machine, _scratch) = unjoined().await;
        let found = Command::Found {
            founder: crate::control::FounderPublic::of(
                &roster::types::FounderKeys::held_by_nobody(),
            ),
            label: "test".to_owned(),
            name: "nas".to_owned(),
            suffix: "example.internal".to_owned(),
            relay: Some(format!("https://127.0.0.1:{port}")),
            ipv4_range: None,
            devices: None,
            window_days: None,
        };
        assert!(matches!(service.handle(found).await, Outcome::ConfirmingRelay { .. }));
        let _ = service.handle(Command::Abandon).await;
        assert!(!service.has_network().await, "nothing was signed");
        assert!(
            !matches!(service.handle(Command::Waiting).await, Outcome::ConfirmingRelay { .. }),
            "and nothing is left waiting"
        );
    }

    /// A host that is not a relay container is refused, saying what it did, and
    /// nothing waits.
    #[tokio::test]
    async fn a_host_that_is_not_a_relay_container_founds_nothing() {
        let port = crate::relay::answering_once(crate::relay::http_response("404 Not Found", ""));
        let (service, _machine, _scratch) = unjoined().await;
        let found = Command::Found {
            founder: crate::control::FounderPublic::of(
                &roster::types::FounderKeys::held_by_nobody(),
            ),
            label: "test".to_owned(),
            name: "nas".to_owned(),
            suffix: "example.internal".to_owned(),
            relay: Some(format!("https://127.0.0.1:{port}")),
            ipv4_range: None,
            devices: None,
            window_days: None,
        };
        match service.handle(found).await {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("serves no relay key"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!service.has_network().await);
    }

    /// A join that is abandoned closes what it opened and leaves nothing.
    ///
    /// The endpoint a join opens is one of the only two things that license this
    /// daemon to reach anything. A join nobody comes back to would otherwise
    /// leave the device registered at a relay with the tunnel down, which is a
    /// §2.6c breach that nothing in the report would show.
    #[tokio::test]
    async fn cancelling_a_join_leaves_no_roster_and_no_join() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let joiner = joiner_over(&home);

        // A relay nobody is listening on: the join gets no further than trying,
        // which is all this needs — what is asserted is what cancelling leaves.
        let outcome = joiner
            .handle(Command::Join {
                invite: invited_at("127.0.0.1:1"),
                name: "laptop".to_owned(),
                admin: false,
            })
            .await;
        assert!(matches!(outcome, Outcome::JoinStarted { .. }), "{outcome:?}");
        let listed = pending_until(&joiner, |list| !list.joins.is_empty()).await;
        let label = listed.joins.first().map(|join| join.label.clone()).expect("a join");
        assert!(joiner.pending.lock().await.is_none(), "a join holds nothing else back");

        assert_eq!(
            joiner.handle(Command::CancelJoin { label: label.clone() }).await,
            Outcome::Done
        );

        assert!(joiner.joins.lock().await.is_empty(), "nothing is left waiting");
        assert!(!joiner.has_network().await, "and no network was adopted");
        let paths = home.paths_for(&Label::new(&label).expect("a label"));
        assert!(!paths.root().exists(), "and its directory is gone");
        let again = joiner.handle(Command::CancelJoin { label }).await;
        assert!(matches!(again, Outcome::Failed { .. }), "{again:?}");
    }

    /// A directory this device cannot carry and cannot recover either.
    ///
    /// It has a **record**, so recovery does not touch it — the note of which
    /// network it is was never lost. What it has is a roster this build will not
    /// load, which is what is left once the recoverable cases are recovered.
    fn unreadable_network(home: &Home) -> (Label, Paths) {
        let label = Label::new("rotta").expect("a label");
        let paths = home.paths_for(&label);
        paths.create().expect("creates");
        // A real identity, so that what fails is the roster and not the key. The
        // two are different troubles and the whole point is telling them apart.
        let _made =
            crate::keys::Keys::identity(&crate::keys::PlatformKeys, &paths).expect("an identity");
        std::fs::write(paths.roster(), b"not a log at all").expect("writes");
        Record { label: label.clone(), network: roster::id::NetworkId::from_bytes([7; 32]) }
            .write(&paths)
            .expect("the record is written");
        (label, paths)
    }

    /// The opposite trouble: a key that will not open, beside a roster that is
    /// perfectly good.
    fn unopenable_identity(home: &Home) -> (Label, Paths) {
        let label = Label::new("chiusa").expect("a label");
        let paths = home.paths_for(&label);
        paths.create().expect("creates");
        // A roster that reads and derives, written by a real founding.
        let source = Paths::under(paths.root().join("source"));
        crate::founding::found_with(
            &source,
            &crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "nas".to_owned(),
                suffix: "casa.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                window: None,
            },
            &crate::keys::PlatformKeys,
        )
        .expect("founds");
        std::fs::copy(source.roster(), paths.roster()).expect("a roster that reads");
        std::fs::remove_dir_all(source.root()).expect("tidies up");
        // And an identity that is not one.
        std::fs::write(paths.identity(), b"not an identity").expect("writes");
        Record { label: label.clone(), network: roster::id::NetworkId::from_bytes([9; 32]) }
            .write(&paths)
            .expect("the record is written");
        (label, paths)
    }

    /// What a person is given about a network that cannot be carried is about
    /// their network, never about a file they cannot reach.
    ///
    /// It arrived on a phone as
    /// `/data/user/0/org.nohostalgia.peerfectly/files/peerfectly/networks/studio/network.json: No such
    /// file or directory (os error 2)`, which names a path inside the app's
    /// private storage and a system error number. A person can do nothing with
    /// either, and it reads as a fault in the product.
    #[tokio::test]
    async fn an_unusable_network_is_explained_without_a_path_or_an_errno() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");

        let (_label, _paths) = unreadable_network(&home);

        let service = Service::over(
            home,
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("assembles");

        let broken = service.broken().await;
        let held = broken.first().expect("one unusable network");

        // The part that actually failed, named as itself. Worked out from which
        // files are present instead, this directory and one whose identity will
        // not open cannot be told apart — both have every file — and the first
        // real failure was the second kind, reported as the first.
        assert_eq!(crate::control::Trouble::RosterRefused, held.cause);

        // What a person reads carries no path and no error number; the daemon's
        // own account of it is kept beside, where it is useful.
        let said = held.cause.to_string();
        assert!(!said.contains('/') && !said.contains('\\'), "no path: {said}");
        assert!(!said.contains("os error"), "and no error number: {said}");
        assert!(!held.detail.is_empty(), "and the daemon's own words are not thrown away");
    }

    /// An identity that will not open is not a roster that will not load.
    ///
    /// They leave every file exactly where it was, so nothing about the
    /// directory tells them apart — and the first real failure was a phone whose
    /// keystore would not open an identity while the roster beside it read and
    /// derived without complaint. It was reported as the network's history being
    /// damaged, which is a false alarm about the one thing a person cannot
    /// replace.
    #[tokio::test]
    async fn an_identity_that_will_not_open_is_not_blamed_on_the_roster() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");
        let (_label, _paths) = unopenable_identity(&home);

        let service = Service::over(
            home,
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("assembles");

        let broken = service.broken().await;
        let held = broken.first().expect("one unusable network");
        assert_eq!(
            crate::control::Trouble::IdentityWillNotOpen,
            held.cause,
            "the key is what failed; the roster beside it is intact"
        );
        assert!(held.cause.rejoining_fixes_it(), "and joining again is what fixes it");
    }

    /// Forgetting removes the directory and stops reporting it. Before this,
    /// nothing could remove one and it was reported for ever.
    #[tokio::test]
    async fn forgetting_removes_what_cannot_be_carried_and_nothing_else() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");
        let (_label, paths) = unreadable_network(&home);

        let service = Service::over(
            home,
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("assembles");
        assert_eq!(1, service.broken().await.len());

        let outcome =
            service.handle(Command::Forget { label: "rotta".to_owned(), last_admin: false }).await;

        assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");
        assert!(!paths.root().exists(), "the directory is gone");
        assert!(service.broken().await.is_empty(), "and it stops being reported");
    }

    /// A network this device *can* use is removable too, and this is the case
    /// that matters: a device that has been revoked holds a roster that loads and
    /// names it, because the expulsion was signed elsewhere. Nothing this daemon
    /// could test would tell it apart from a healthy membership, so a removal
    /// that only worked on what looked broken would refuse exactly the one a
    /// person needs. Found in verification, on a phone that had been replaced.
    #[tokio::test]
    async fn a_network_this_device_can_use_is_removable() {
        let (service, _machine, _scratch) = two_networks().await;
        let held = service.all().await;
        assert_eq!(2, held.len(), "two, so the other can be checked afterwards");
        let going = held.first().expect("a network").label().to_string();
        let staying = held.get(1).expect("the other").label().to_string();
        let paths = service.home.paths_for(&Label::new(&going).expect("a label"));

        let outcome =
            service.handle(Command::Forget { label: going.clone(), last_admin: true }).await;

        assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");
        assert!(!paths.root().exists(), "the directory and its keys are gone");
        let left: Vec<String> =
            service.all().await.iter().map(|network| network.label().to_string()).collect();
        assert_eq!(vec![staying], left, "and the other network is untouched");
    }

    /// Removing is local. Nothing about it reaches the network, which is the part
    /// a person is likeliest to get wrong — so the daemon must not pretend
    /// otherwise by signing anything.
    #[tokio::test]
    async fn removing_a_network_signs_nothing() {
        let (service, _machine, _scratch) = two_networks().await;
        let going = service.all().await.first().expect("a network").label().to_string();
        let before = service.home.paths_for(&Label::new(&going).expect("a label"));
        let held = crate::state::Log::at(before.roster()).read().expect("readable").len();
        assert!(held > 0, "there is a roster to have signed into");

        service.handle(Command::Forget { label: going, last_admin: true }).await;

        // Nothing is left to have been signed into: the whole directory is gone,
        // and no operation was added anywhere else.
        assert!(!before.root().exists());
    }

    /// **The only admin is asked first.** Removing a network this device is the
    /// only admin of answers `OnlyAdmin` and touches nothing; with the
    /// acknowledgement, it goes.
    #[tokio::test]
    async fn the_only_admin_is_asked_first() {
        let (service, _machine, _scratch) = two_networks().await;
        let going = service.all().await.first().expect("a network").label().to_string();
        let paths = service.home.paths_for(&Label::new(&going).expect("a label"));

        let asked =
            service.handle(Command::Forget { label: going.clone(), last_admin: false }).await;
        assert_eq!(Outcome::OnlyAdmin { network: going.clone() }, asked);
        assert!(paths.root().exists(), "nothing was touched");
        assert_eq!(2, service.all().await.len(), "and both are still held");

        let done = service.handle(Command::Forget { label: going, last_admin: true }).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        assert!(!paths.root().exists(), "acknowledged, it goes");
    }

    /// **A network with another admin is removed without the question**: it
    /// can still admit and revoke after this device goes.
    #[tokio::test]
    async fn a_network_with_another_admin_is_removed_without_the_question() {
        use roster::types::OperationBody;

        let (service, _machine, _scratch) = two_networks().await;
        let network = service.all().await.first().map(Arc::clone).expect("a network");
        let going = network.label().to_string();
        let node = network.node();
        let other = NodeIdentity::generate().expect("generates");
        let signed = founder_signed_on(
            node,
            OperationBody::AddDevice(other.device_spec("desk", Role::Admin, vec![]).expect("spec")),
        )
        .await;
        service.admit_to(&network, &signed).await.expect("admits");

        let done = service.handle(Command::Forget { label: going, last_admin: false }).await;
        let Outcome::Reported(report) = done else { panic!("no question to ask: {done:?}") };
        // And what it leaves is said: an admin to the network until the
        // founder revokes it, with the command (offline-founder design §20).
        let note = report.note.unwrap_or_default();
        assert!(
            note.contains("until the founder revokes it")
                && note.contains("peerfectly revoke")
                && note.contains("--founder"),
            "{note}"
        );
    }

    /// Keys kept as this platform keeps them, with a `forget` that can be made
    /// to refuse, and that records what it was asked about.
    struct Stubborn {
        refuses: std::sync::atomic::AtomicBool,
        /// For each call: the directory asked about, and whether its identity
        /// was still there at the time.
        asked: std::sync::Mutex<Vec<(std::path::PathBuf, bool)>>,
    }

    impl crate::keys::Keys for Stubborn {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            crate::keys::PlatformKeys.identity(paths)
        }

        fn forget(&self, paths: &Paths) -> Result<()> {
            self.asked
                .lock()
                .expect("not poisoned")
                .push((paths.root().to_path_buf(), paths.identity().exists()));
            if self.refuses.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Error::State {
                    path: paths.root().to_path_buf(),
                    cause: "the key store is busy".to_owned(),
                });
            }
            Ok(())
        }
    }

    /// **A key that will not go keeps the directory**, the network down and
    /// still held, and says what is left; removing again finishes. And the key
    /// is asked about while the identity naming it is still there.
    #[tokio::test]
    async fn a_key_that_will_not_go_keeps_the_directory() {
        let (service, _machine, _scratch) = two_networks().await;
        let keys = Arc::new(Stubborn {
            refuses: std::sync::atomic::AtomicBool::new(true),
            asked: std::sync::Mutex::default(),
        });
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);
        let network = service.all().await.first().map(Arc::clone).expect("a network");
        let going = network.label().to_string();
        let paths = service.home.paths_for(network.label());

        let failed =
            service.handle(Command::Forget { label: going.clone(), last_admin: true }).await;
        let Outcome::Failed { message, left_behind } = failed else {
            panic!("it must say it could not finish: {failed:?}");
        };
        assert!(message.contains("remove it again"), "{message}");
        assert_eq!(vec![format!("the signing key of `{going}`")], left_behind);
        assert!(paths.root().exists(), "the directory is kept");
        assert!(
            service.all().await.iter().any(|held| held.label().to_string() == going),
            "and the network is still held"
        );
        assert_eq!(Tunnel::Down, network.tunnel().await, "down");

        keys.refuses.store(false, std::sync::atomic::Ordering::SeqCst);
        let done = service.handle(Command::Forget { label: going, last_admin: true }).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        assert!(!paths.root().exists(), "removing again finishes");

        let asked = keys.asked.lock().expect("not poisoned").clone();
        assert_eq!(2, asked.len());
        assert!(
            asked.iter().all(|(root, identity_there)| *root == paths.root() && *identity_there),
            "asked about this network, while its identity still named the key: {asked:?}"
        );
    }

    /// What happens when two operations by one author are signed against the
    /// same heads — which is what replacing did, and why it broke.
    ///
    /// They are concurrent: neither is an ancestor of the other, one author
    /// holds two branches, and that is what equivocation *is*. The roster then
    /// voids what that author signed and **exempts only revocations**
    /// (`state::judge_one`), so the split goes the worst way: the device holding
    /// the name is expelled and the device meant to take it never arrives.
    ///
    /// This pins the mechanism. The ordering that avoids it is pinned below.
    #[tokio::test]
    async fn two_operations_on_one_set_of_heads_void_the_admission_and_keep_the_revocation() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(fixture.service.node().await.expect("a network").identity());
        let first = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&first).await.expect("the founder may add a device");

        let network = fixture.service.all().await.first().map(Arc::clone).expect("a network");
        let node = network.node();
        let state = node.state().await.expect("a roster");
        let held = state
            .devices
            .values()
            .find(|record| record.id != founder.device_id())
            .map(|record| record.id)
            .expect("a device to replace");

        // Both signed against the heads as they are now: the mistake, exactly.
        let heads = node.heads().await;
        let expulsion = crate::revoking::Expulsion {
            device: held,
            name: "laptop".to_owned(),
            reason: "replaced".to_owned(),
        };
        let revocation =
            crate::revoking::sign(&expulsion, &founder, &state, heads.clone()).expect("signs");
        let admission = add_a_device_on(&fixture.service, &founder, heads).await;

        node.admit_without_activating(&revocation).await.expect("the revocation is admitted");
        node.admit_without_activating(&admission).await.expect("the admission is admitted");

        assert!(
            !node.equivocations().await.is_empty(),
            "one author, two branches: this is what the roster calls equivocation"
        );
        let after = node.state().await.expect("a roster");
        assert!(
            after.revoked.contains(&held),
            "the revocation stands, because revocations are exempt"
        );
        assert_eq!(
            1,
            after.devices.len(),
            "and the admission does not: only the admin is left, which is the split that leaves a person with a name expelled and nobody holding it"
        );
    }

    /// The ordering that avoids it, pinned at the source.
    ///
    /// A behavioural test of `approve` needs a live exchange over a relay,
    /// which is `tests/enrolling.rs`. What can be pinned here is the one thing
    /// that went wrong: everything the admission is built from must be read
    /// **after** the revocation is in, or the two are siblings.
    ///
    /// Found on real hardware, on a log that cannot be unsaid.
    #[test]
    fn the_admission_is_built_after_the_revocation_it_replaces() {
        let source = crate::code_of(include_str!("service.rs"));
        let body = source
            .split("async fn approve(")
            .nth(1)
            .expect("present")
            .split(
                "
    }
",
            )
            .next()
            .expect("its body");

        // What is read before the revocation decides whether there is one;
        // what the admission is built from is read again after it.
        let revokes = body.find("expel_for_replacement").expect("it revokes");
        let built = body.find("admission_core(").expect("it builds the admission");
        for built_after in ["let heads = node.heads()", "node.state()"] {
            let at = body[revokes..]
                .find(built_after)
                .map(|at| at + revokes)
                .unwrap_or_else(|| panic!("{built_after} is read after the revocation"));
            assert!(
                at < built,
                "`{built_after}` must be read after the revocation and before the admission is built, or the admission is signed against the same heads and the two are siblings"
            );
        }
    }

    /// A device gets one directory per network, and the new membership takes the
    /// old one's name.
    ///
    /// # What this caught
    ///
    /// The first run of a replacement on a phone left two directories for one
    /// network: `casa`, holding the identity the network had just expelled, and
    /// `network`, holding the live one. The phone reported `casa` as unusable and
    /// asked a person to remove it — tidying up after a machine, for a state the
    /// product never means to be in. And the live membership was stuck with the
    /// provisional name, because the good one was taken by the thing being
    /// replaced.
    #[tokio::test]
    async fn a_join_into_a_network_already_held_replaces_it_and_takes_its_name() {
        let (service, _machine, scratch) = two_networks().await;
        let home = Home::under(scratch.path());
        let existing = service.all().await.first().map(Arc::clone).expect("a network");
        let taken = existing.label().clone();
        let network = existing.record.network;

        // What a join leaves just before it settles: its own directory, holding
        // the same network under a name the daemon chose.
        let provisional = home.free_label(None).expect("a name");
        let from = home.paths_for(&taken);
        let to = home.paths_for(&provisional);
        to.create().expect("creates");
        std::fs::copy(from.roster(), to.roster()).expect("the same roster");
        std::fs::copy(from.identity(), to.identity()).expect("an identity of its own");

        let settled = service.settle(provisional.clone(), "one.internal").await.expect("settles");

        assert_eq!(taken, settled, "the new membership takes the old one's name");
        assert!(
            !home.paths_for(&provisional).root().exists(),
            "and nothing is left under the provisional one"
        );
        // Counted over the directories themselves: the record is written by
        // `acquire` afterwards, so at this point the settled one has none yet.
        let holding: Vec<String> = std::fs::read_dir(scratch.path().join("networks"))
            .expect("reads")
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .filter(|entry| {
                Label::new(&entry.file_name().to_string_lossy()).is_ok_and(|label| {
                    crate::networks::network_of(&home.paths_for(&label)) == Some(network)
                })
            })
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            vec![taken.to_string()],
            holding,
            "one directory for one network, never two, and it is the one a person knows"
        );
        assert!(
            service.all().await.iter().all(|one| *one.label() != taken),
            "and the superseded one is no longer carried"
        );
    }

    /// Replacing the device in a network is a decision about identity. It must
    /// not quietly become a decision about whether that network carries traffic.
    ///
    /// # What this caught
    ///
    /// `choice` — whether the tunnel is up — is kept **per directory**, and the
    /// rule that leaves one directory per network removes the superseded one and
    /// renames the provisional one into its place. The provisional one has never
    /// been brought up and has no choice. So a network the person had switched on
    /// came back off, under the same name, with nothing saying so; and `resume`
    /// raises what the stored choice says, so it stayed off across the restart
    /// too. Measured on a phone, in the Android client's verification.
    #[tokio::test]
    async fn a_replacement_keeps_what_the_person_chose() {
        let (service, _machine, scratch) = two_networks().await;
        let home = Home::under(scratch.path());
        let existing = service.all().await.first().map(Arc::clone).expect("a network");
        let taken = existing.label().clone();

        // The person had this network on.
        Choice::Up.write(&home.paths_for(&taken).choice()).expect("writes");

        // What a join leaves just before it settles.
        let provisional = home.free_label(None).expect("a name");
        let to = home.paths_for(&provisional);
        to.create().expect("creates");
        let from = home.paths_for(&taken);
        std::fs::copy(from.roster(), to.roster()).expect("the same roster");
        std::fs::copy(from.identity(), to.identity()).expect("an identity of its own");

        let settled = service.settle(provisional, "one.internal").await.expect("settles");

        assert_eq!(taken, settled, "the same network, the same name");
        assert!(
            crate::lifecycle::resume(Choice::read(&home.paths_for(&settled).choice())),
            "and still on, without a person being asked again"
        );
    }

    /// And a network the person had taken down stays down: inheriting a choice is
    /// carrying what they asked for, in both directions.
    #[tokio::test]
    async fn a_replacement_of_a_network_that_was_off_leaves_it_off() {
        let (service, _machine, scratch) = two_networks().await;
        let home = Home::under(scratch.path());
        let taken = service.all().await.first().map(Arc::clone).expect("a network").label().clone();
        Choice::Down.write(&home.paths_for(&taken).choice()).expect("writes");

        let provisional = home.free_label(None).expect("a name");
        let to = home.paths_for(&provisional);
        to.create().expect("creates");
        let from = home.paths_for(&taken);
        std::fs::copy(from.roster(), to.roster()).expect("the same roster");
        std::fs::copy(from.identity(), to.identity()).expect("an identity of its own");

        let settled = service.settle(provisional, "one.internal").await.expect("settles");

        assert!(
            !crate::lifecycle::resume(Choice::read(&home.paths_for(&settled).choice())),
            "nothing turns a network on that the person turned off"
        );
    }

    /// Only the choice is carried. The keys, the roster and the attestation all
    /// belong to the membership being replaced, and carrying any of them would be
    /// carrying the thing that was replaced.
    #[tokio::test]
    async fn a_replacement_carries_the_choice_and_nothing_else() {
        let (service, _machine, scratch) = two_networks().await;
        let keys = Arc::new(Stubborn {
            refuses: std::sync::atomic::AtomicBool::new(false),
            asked: std::sync::Mutex::default(),
        });
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);
        let home = Home::under(scratch.path());
        let taken = service.all().await.first().map(Arc::clone).expect("a network").label().clone();
        let from = home.paths_for(&taken);
        Choice::Up.write(&from.choice()).expect("writes");
        // Something only the superseded membership has.
        std::fs::write(from.root().join("only-the-old-one"), b"x").expect("writes");
        let was = std::fs::read(from.identity()).expect("its identity");

        let provisional = home.free_label(None).expect("a name");
        let to = home.paths_for(&provisional);
        to.create().expect("creates");
        std::fs::copy(from.roster(), to.roster()).expect("the same roster");
        let made =
            crate::keys::Keys::identity(&crate::keys::PlatformKeys, &to).expect("its own identity");
        // Admitted by the network's admin, as a replacement is: a roster that
        // does not admit the new identity proves no membership to replace with.
        let admin =
            crate::keys::Keys::identity(&crate::keys::PlatformKeys, &from).expect("the admin");
        let _admitted = signed_onto(
            &to,
            &admin,
            roster::types::OperationBody::AddDevice(
                made.device_spec("pc", roster::types::Role::Member, vec![]).expect("spec"),
            ),
        );
        let now = std::fs::read(to.identity()).expect("the new identity");

        let settled = service.settle(provisional, "one.internal").await.expect("settles");
        let where_it_is = home.paths_for(&settled);

        assert!(!where_it_is.root().join("only-the-old-one").exists(), "nothing else came across");
        assert_eq!(now, std::fs::read(where_it_is.identity()).expect("reads"), "its own keys");
        assert_ne!(was, now, "which are not the ones that were replaced");
        // And the replaced identity's keys were destroyed, asked while its
        // identity still named them (offline-founder design §21).
        assert!(
            keys.asked.lock().expect("not poisoned").contains(&(from.root().to_path_buf(), true)),
            "{:?}",
            keys.asked.lock().expect("not poisoned")
        );
    }

    /// Signs `body` by `author` after the heads of the roster held at `paths`,
    /// and appends it there; the bytes, for a caller that wants them elsewhere.
    fn signed_onto(
        paths: &crate::state::Paths,
        author: &dyn SignsAs,
        body: roster::types::OperationBody,
    ) -> Vec<u8> {
        let roster = crate::node::replayed(paths).expect("a roster");
        let network = roster.state().expect("derives").network;
        let core = roster::types::OperationCore::new(
            1_760_000_000_000,
            roster::types::Algorithm::Ed25519,
            body,
            roster.heads(),
            author.key(),
            network,
        )
        .expect("well-formed");
        let bytes = roster::sign::sign_operation(&core, author.signs()).expect("signs");
        Log::at(paths.roster()).append(&bytes).expect("appends");
        bytes
    }

    /// A device's keys or the founder's, as [`signed_onto`] signs with them.
    trait SignsAs {
        fn key(&self) -> roster::id::KeyId;
        fn signs(&self) -> &dyn roster::sign::Signer;
    }

    impl SignsAs for NodeIdentity {
        fn key(&self) -> roster::id::KeyId {
            self.signing_key().key_id()
        }
        fn signs(&self) -> &dyn roster::sign::Signer {
            self.signer()
        }
    }

    impl SignsAs for identity::founder::FounderKey {
        fn key(&self) -> roster::id::KeyId {
            self.keys().signing_id()
        }
        fn signs(&self) -> &dyn roster::sign::Signer {
            self.signer()
        }
    }

    /// What a join into `casa` leaves just before it settles: the roster as it
    /// stood before `held_only` was signed here, and a new identity of this
    /// device, admitted by `admitting`, which never heard of `held_only`.
    fn rejoined_by(
        home: &Home,
        admitting: &NodeIdentity,
        held_only: impl FnOnce(&crate::state::Paths),
    ) -> (Label, NodeIdentity) {
        let held = home.paths_for(&label("casa"));
        let provisional = home.free_label(None).expect("a name");
        let arriving = home.paths_for(&provisional);
        arriving.create().expect("creates");
        std::fs::copy(held.roster(), arriving.roster()).expect("the roster as it stood");
        held_only(&held);

        let newcomer = NodeIdentity::generate().expect("generates");
        identity::store::save(&newcomer, &arriving.identity()).expect("seals it");
        let _admitted = signed_onto(
            &arriving,
            admitting,
            roster::types::OperationBody::AddDevice(
                newcomer.device_spec("pc", roster::types::Role::Member, vec![]).expect("spec"),
            ),
        );
        (provisional, newcomer)
    }

    /// **A revoked admin's invite does not undo its revocation.**
    ///
    /// # What this caught
    ///
    /// On a real PC and phone: the PC, a member, revoked the phone with the
    /// founder's words. The phone never heard it (a revoked device is cut off)
    /// and went on as the admin it believed it was: it invited the PC again. The
    /// PC accepted, and the join, finding the same network already held,
    /// removed the old directory: the one place the phone's revocation existed.
    /// The PC ended up a member of the network as the revoked phone had it.
    #[tokio::test]
    async fn a_join_admitted_by_an_admin_revoked_here_is_refused_and_the_network_kept() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, desk, scratch) =
            two_admins_and(false, Arc::clone(&desk), None, Some(phone)).await;
        let home = Home::under(scratch.path());
        let words = the_founders_words();

        // The founder revokes `desk` here; `desk` admits this device again,
        // never having heard.
        let (provisional, _newcomer) = rejoined_by(&home, &desk, |held| {
            let _revoked = signed_onto(
                held,
                &words,
                roster::types::OperationBody::RevokeDevice {
                    device: desk.device_id(),
                    reason: "lost device".to_owned(),
                },
            );
        });
        let held_before = Log::at(home.paths_for(&label("casa")).roster()).read().expect("reads");

        let settled = service.settle(provisional.clone(), "casa.internal").await;

        let Err(Outcome::Failed { message, .. }) = settled else {
            panic!("the join must be refused: {settled:?}")
        };
        assert!(
            message.contains("revoked here") && message.contains("Nothing was replaced"),
            "{message}"
        );
        assert!(!home.paths_for(&provisional).root().exists(), "what arrived is removed");
        assert_eq!(
            held_before,
            Log::at(home.paths_for(&label("casa")).roster()).read().expect("reads"),
            "and the network held, with the revocation in it, is untouched"
        );
        assert!(service.named(&label("casa")).await.is_ok(), "and still carried");
    }

    /// A replacement by an admin in good standing still happens, and what this
    /// device held that the network lacked goes with it rather than away.
    #[tokio::test]
    async fn a_replacement_carries_the_revocations_held_here_into_the_network() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, nas, desk, scratch) =
            two_admins_and(false, Arc::clone(&desk), None, Some(phone)).await;
        let home = Home::under(scratch.path());
        let words = the_founders_words();

        let (provisional, newcomer) = rejoined_by(&home, &nas, |held| {
            let _revoked = signed_onto(
                held,
                &words,
                roster::types::OperationBody::RevokeDevice {
                    device: desk.device_id(),
                    reason: "lost device".to_owned(),
                },
            );
        });

        let settled = service.settle(provisional, "casa.internal").await.expect("settles");

        let state = crate::node::replayed(&home.paths_for(&settled))
            .expect("a roster")
            .state()
            .expect("derives");
        assert!(state.devices.contains_key(&newcomer.device_id()), "this device, admitted");
        assert!(
            state.revoked.contains(&desk.device_id()),
            "and the revocation only this device held is in the network it now holds"
        );
    }

    /// Carrying the choice is only half of it: nothing raises a network at
    /// runtime, so a network marked up and not raised is the same symptom the
    /// inheritance exists to cure.
    #[tokio::test]
    async fn a_network_that_was_chosen_is_raised_when_it_is_taken_on() {
        let (service, _machine, scratch) = two_networks().await;
        let label = service.all().await.first().map(Arc::clone).expect("a network").label().clone();
        let paths = Home::under(scratch.path()).paths_for(&label);
        service.take_down(Some(&label)).await.expect("starts down");
        assert_eq!(Tunnel::Down, service.named(&label).await.expect("held").tunnel().await);

        // The standing instruction the replacement carried across.
        Choice::Up.write(&paths.choice()).expect("writes");
        let carrying = service.raise_if_chosen(&label).await;

        assert_eq!(
            Tunnel::Up,
            service.named(&label).await.expect("held").tunnel().await,
            "a standing instruction is acted on, not merely recorded"
        );
        // And what the join answers with is that, so that a surface ending a
        // join does not offer to raise what is already raised.
        assert!(carrying, "and the join says so");
    }

    /// And an ordinary first join, which inherits nothing, raises nothing: §2.6b
    /// makes turning a network on the person's own act.
    #[tokio::test]
    async fn a_network_with_nothing_to_inherit_is_not_raised() {
        let (service, _machine, scratch) = two_networks().await;
        let label = service.all().await.first().map(Arc::clone).expect("a network").label().clone();
        let paths = Home::under(scratch.path()).paths_for(&label);
        service.take_down(Some(&label)).await.expect("starts down");
        // What a first join leaves: no choice at all.
        let _gone = std::fs::remove_file(paths.choice());

        let carrying = service.raise_if_chosen(&label).await;

        assert_eq!(
            Tunnel::Down,
            service.named(&label).await.expect("held").tunnel().await,
            "nothing turns on a network nobody asked for"
        );
        // Which is what the join answers with, and is why the command line still
        // ends an ordinary first join by saying how to bring the tunnel up.
        assert!(!carrying, "and the join says it is off rather than claiming otherwise");
    }

    /// What a join answers is read off the network, never off the instruction it
    /// acted on. A choice that says up over a network that is already up must
    /// answer the same as one that raised it — and a surface that believed the
    /// instruction instead would say `carrying` of a tunnel that never came up.
    #[tokio::test]
    async fn what_a_join_says_about_the_tunnel_is_what_the_network_is() {
        let (service, _machine, scratch) = two_networks().await;
        let label = service.all().await.first().map(Arc::clone).expect("a network").label().clone();
        let paths = Home::under(scratch.path()).paths_for(&label);

        // A choice saying up over a network already up: nothing to raise, and
        // the answer is still the network's.
        Choice::Up.write(&paths.choice()).expect("writes");
        service.raise(&service.named(&label).await.expect("held")).await.expect("raises");
        assert!(service.raise_if_chosen(&label).await, "it is up, so that is the answer");

        // And a network this daemon does not hold at all carries nothing, rather
        // than reporting whatever the last one did.
        let unheld = Label::new("nothing-here").expect("a name");
        assert!(!service.raise_if_chosen(&unheld).await, "nothing held carries nothing");
    }

    /// A network this device does not already hold is simply named after itself.
    #[tokio::test]
    async fn a_join_into_a_new_network_takes_a_name_from_its_suffix() {
        let (service, _machine, scratch) = unjoined().await;
        let home = Home::under(scratch.path());
        let provisional = home.free_label(None).expect("a name");
        home.paths_for(&provisional).create().expect("creates");

        let settled = service.settle(provisional, "casa.internal").await.expect("settles");

        assert_eq!("casa", settled.as_str(), "from the network's own suffix");
    }

    /// Asking what a join has got to must **finish** it, not merely describe it.
    ///
    /// # What this caught
    ///
    /// The roster arrived, the log and the snapshot were written, and asking said
    /// `Adopted` — so the phone's screen said *"you are now a device in casa"*.
    /// Nothing had written the record: the daemon carried no network, and the
    /// directory sat there stranded. A success reported without being performed
    /// is worse than a failure, because nothing looks wrong until much later and
    /// somewhere else.
    ///
    /// It happened three times on real hardware before the cause was found, each
    /// time blamed on a timeout — the confirming request waits on a person
    /// reading prompts at the *other* machine, which is unbounded by nature. That
    /// request is a fast path now; this is what the join actually rests on.
    #[tokio::test]
    async fn asking_what_a_join_has_got_to_finishes_it() {
        let (service, _machine, scratch) = unjoined().await;
        let home = Home::under(scratch.path());
        home.create().expect("creates");

        // A directory in the state a join leaves the moment before it is taken
        // on: the roster delivered and written, the identity made, and no record.
        let provisional = home.free_label(None).expect("a name");
        let paths = home.paths_for(&provisional);
        crate::founding::found_with(
            &paths,
            &crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "phone".to_owned(),
                suffix: "casa.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                window: None,
            },
            &crate::keys::PlatformKeys,
        )
        .expect("a roster to have been given");
        assert!(!paths.record().exists(), "this is what has not happened yet");

        let settled = service.settle(provisional, "casa.internal").await.expect("settles");
        let where_it_is = home.paths_for(&settled);
        service.acquire(settled.clone(), where_it_is.clone()).await.expect("takes it on");

        assert_eq!("casa", settled.as_str(), "under the network's own name");
        assert!(where_it_is.record().exists(), "the record is written");
        assert!(
            service.all().await.iter().any(|one| *one.label() == settled),
            "and the daemon carries it, rather than reporting that it does"
        );
    }

    /// **A joined network is the joiner's**, recorded as it is taken on, as a
    /// founded one is the founder's.
    ///
    /// # What this caught
    ///
    /// Nothing wrote the owner on the join path, and no test took a join as far
    /// as `Adopted` through the service. On the Linux testbed a person joined,
    /// was told `adopted`, and was then refused `up` on their own network.
    #[tokio::test]
    async fn a_joined_network_belongs_to_whoever_joined_it() {
        let (service, _machine, scratch) = unjoined().await;
        let home = Home::under(scratch.path());
        home.create().expect("creates");

        let provisional = Label::new("joining").expect("a name");
        let paths = home.paths_for(&provisional);
        crate::founding::found_with(
            &paths,
            &crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "laptop".to_owned(),
                suffix: "casa.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                window: None,
            },
            &crate::keys::PlatformKeys,
        )
        .expect("a roster to have been given");
        // Written when the join began, by the person who began it.
        crate::state::write_owner(&paths, "1000").expect("writes");

        let (underway, reporting) =
            crate::joining::Underway::new(crate::joining::Progress::Registering);
        reporting.reached(crate::joining::Progress::Joined {
            suffix: "casa.internal".to_owned(),
            devices: 2,
        });
        service.joins.lock().await.insert(
            provisional.clone(),
            Joining {
                underway,
                fingerprint: String::new(),
                since: 0,
                task: tokio::spawn(async {}),
            },
        );

        let adopted = service.take_the_network_on(&provisional).await;
        assert!(matches!(adopted, Outcome::Reported(_)), "{adopted:?}");
        let casa = Label::new("casa").expect("a label");
        assert_eq!(
            Some("1000".to_owned()),
            crate::state::read_owner(&home.paths_for(&casa)),
            "recorded for the person who joined"
        );
        assert!(service.joins.lock().await.is_empty());
    }

    /// Asked what is waiting when nothing is, the daemon says so as a plain
    /// answer — not as a refusal.
    ///
    /// The distinction is the whole point. A surface has to tell "the daemon
    /// holds nothing" from "the daemon holds an enrolment that ended badly",
    /// because the second is what refuses the next join and the first is not, and
    /// a surface that has to read the words of a refusal to tell them apart will
    /// one day read them wrong.
    #[tokio::test]
    async fn nothing_waiting_is_not_reported_as_a_failure() {
        let (service, _machine, _scratch) = unjoined().await;

        match service.handle(Command::Waiting).await {
            Outcome::Done => {}
            other => panic!("expected a plain answer, got {other:?}"),
        }
    }

    /// A founding waiting on a relay's key is waiting, and is named.
    ///
    /// It occupies the daemon's one pending slot and refuses the next enrolment
    /// like any other. Answering that nothing was waiting left a surface with a
    /// refusal it could not explain and no way to clear what caused it.
    #[tokio::test]
    async fn a_founding_waiting_on_a_relays_key_is_reported_as_waiting() {
        let (service, _machine, _scratch) = unjoined().await;

        let relay = at("relay.example:8443");
        *service.pending.lock().await = Some(Pending::Founding {
            label: only_label(),
            wanted: crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "nas".to_owned(),
                suffix: "example.internal".to_owned(),
                relay: Some(relay.clone()),
                ipv4_range: None,
                window: None,
            },
            for_whom: crate::control::Caller::Unattributed,
        });

        match service.handle(Command::Waiting).await {
            Outcome::ConfirmingRelay { relay: waiting, key, moving } => {
                assert_eq!(relay, waiting, "it says which relay");
                assert_eq!(crate::relay::grouped_key(&relay), key, "and which key");
                assert_eq!(None, moving, "and that it is a founding");
            }
            other => panic!("expected the founding to be named, got {other:?}"),
        }
    }

    /// One thing at a time, whatever kind it is.
    ///
    /// Two would mean two things on one screen and a person with no way to tell
    /// which they were being asked about.
    #[tokio::test]
    async fn a_second_enrolment_is_refused_while_one_is_pending() {
        let (service, _machine, _scratch) = unjoined().await;

        // A founding waiting on a relay's key occupies the slot.
        *service.pending.lock().await = Some(Pending::Founding {
            label: only_label(),
            wanted: crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "nas".to_owned(),
                suffix: "example.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                window: None,
            },
            for_whom: crate::control::Caller::Unattributed,
        });

        let outcome = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "lavoro".to_owned(),
                name: "nas".to_owned(),
                suffix: "lavoro.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;

        // Refused in words that name what waits, so a person knows what to cancel.
        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains(crate::control::ALREADY_WAITING), "{message}");
                assert!(message.contains("the founding of"), "it says what waits: {message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // The report says it too, and cancelling clears it.
        let waiting_on = |outcome: Outcome| match outcome {
            Outcome::Reported(report) => report.waiting_on,
            other => panic!("{other:?}"),
        };
        assert!(waiting_on(service.handle(Command::Status).await).is_some());
        assert_eq!(service.handle(Command::Abandon).await, Outcome::Done);
        assert_eq!(waiting_on(service.handle(Command::Status).await), None);
    }

    /// A join is confirmed with digits read off the other machine, never with a
    /// bare yes. The daemon refuses the bare one rather than treating it as
    /// agreement — agreement being exactly what used to make the check pass.
    #[tokio::test]
    async fn confirming_with_nothing_waiting_is_refused() {
        let (service, _machine, _scratch) = unjoined().await;

        match service.handle(Command::Confirm).await {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("nothing is waiting"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// An empty log is not a corrupt one.
    #[tokio::test]
    async fn an_empty_log_describes_no_network_rather_than_failing() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(scratch.path());
        paths.create().expect("creates");
        let identity = Arc::new(crate::state::identity_of(&paths).expect("an identity"));

        let outcome =
            Node::from_log(identity, crate::state::Log::at(paths.roster()), None, None, None);

        assert!(
            matches!(outcome, Ok(None)),
            "a device nobody has founded or joined is an ordinary state, not a failure"
        );
    }

    /// A log whose genesis this build refuses is a network that cannot be used,
    /// and saying so is not the same as saying there is no network. A build
    /// whose rules were looser could have written one — parameters under a
    /// public name, or a prefix outside `fd00::/8` — and the person who founded
    /// it needs to know it is the parameters this build will not have, not their
    /// identity.
    #[tokio::test]
    async fn a_log_whose_genesis_is_refused_reports_the_network_as_unusable() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(scratch.path());
        paths.create().expect("creates");
        let identity = Arc::new(crate::state::identity_of(&paths).expect("an identity"));

        // A genesis built the ordinary way, with the suffix then replaced in its
        // core bytes by one this build refuses, and the operation reassembled
        // around the new core so its id still matches. The replacement is the
        // same length, so the CBOR around it is untouched. The signature no
        // longer belongs to the core, which does not matter here: the body is
        // decoded before anything is verified, so this is the refusal an older
        // build's log produces.
        let params = NetworkParams::new(
            roster::types::FounderKeys::held_by_nobody(),
            vec![0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            "example.internal",
            2_592_000,
        )
        .expect("valid");
        let genesis = OperationCore::new(
            1,
            identity.signing_key().algorithm(),
            OperationBody::CreateNetwork {
                device: identity.device_spec("founder", Role::Admin, vec![]).expect("spec"),
                params,
            },
            vec![],
            identity.signing_key().key_id(),
            NetworkId::from_bytes([0; 32]),
        )
        .expect("well-formed");
        let old = b"example.internal";
        let refused = b"azienda.italiana";
        let mut core = genesis.encode();
        let at = core.windows(old.len()).position(|window| window == old).expect("the suffix");
        core.splice(at..at.saturating_add(old.len()), refused.iter().copied());
        let tampered = roster::sign::assemble_operation(&core, &[0u8; 64]);

        let log = crate::state::Log::at(paths.roster());
        log.append(&tampered).expect("writes");

        match Node::from_log(identity, log, None, None, None) {
            Err(crate::error::Error::Parameters { cause }) => {
                assert!(
                    cause.contains("suffix not under a private namespace"),
                    "the report says why the network is unusable: {cause}"
                );
            }
            Err(other) => panic!("expected a refusal naming the parameters, got {other}"),
            Ok(node) => panic!(
                "a refused genesis must not read as {}",
                if node.is_some() { "a usable network" } else { "no network at all" }
            ),
        }
    }

    async fn fixture(fail_at: Option<Fail>) -> Fixture {
        let founder = Arc::new(NodeIdentity::generate().expect("generates"));
        let params = NetworkParams::new(
            the_founders_words().keys(),
            vec![0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            "example.internal",
            2_592_000,
        )
        .expect("valid");

        let genesis = OperationCore::new(
            1,
            founder.signing_key().algorithm(),
            OperationBody::CreateNetwork {
                device: founder.device_spec("founder", Role::Admin, vec![]).expect("spec"),
                params,
            },
            vec![],
            founder.signing_key().key_id(),
            NetworkId::from_bytes([0; 32]),
        )
        .expect("well-formed");
        let bytes = sign_operation(&genesis, founder.signer()).expect("signs");

        let mut roster = Roster::with_clock(Box::new(crate::state::WallClock));
        assert!(roster.offer_bytes(&bytes).is_accepted());
        let state = roster.state().expect("derives");

        let scratch = tempfile::tempdir().expect("a scratch directory");
        let prefix = Prefix::from_parameter(&state.params.ula).expect("usable");
        let gateway = Arc::new(Gateway::new(Rules::new(prefix, founder.device_id())));

        let node = Arc::new(Node::new(
            Arc::clone(&founder),
            Syncer::new(roster),
            gateway,
            Router::new(prefix),
            Log::at(scratch.path().join("roster.log")),
            Schedule::provisional(),
        ));

        let machine = Arc::new(match fail_at {
            Some(step) => Recording::failing_at(step),
            None => Recording::new(),
        });
        let paths = Paths::under(scratch.path());
        paths.create().expect("creates");

        let connectivity = Arc::new(InProcess::new());
        let names = Arc::new(Names::new());
        let service = service_over(
            Home::under(scratch.path()),
            Some(node),
            paths,
            &machine,
            &connectivity,
            &names,
        );

        Fixture { service, machine, connectivity, names, _scratch: scratch }
    }

    /// A device holding two networks, each with its own roster and its own keys.
    ///
    /// Founded separately, so nothing is shared: two identities, two prefixes,
    /// two suffixes, two directories. That is the point — a fixture where one
    /// network were a copy of the other would pass tests that a real second
    /// network would fail.
    async fn two_networks() -> (Service, Arc<Recording>, tempfile::TempDir) {
        two_networks_over(Arc::new(InProcess::new()) as Arc<dyn Connectivity>).await
    }

    /// The same, over a connectivity the caller chose.
    async fn two_networks_over(
        connectivity: Arc<dyn Connectivity>,
    ) -> (Service, Arc<Recording>, tempfile::TempDir) {
        use roster::sign::sign_operation;
        use roster::types::{NetworkParams, OperationBody, OperationCore, Role};

        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");

        let mut networks = Vec::new();
        // Each in a block of its own: in one, both founders would hold its first
        // host, and conflict.
        for (name, ula, block) in
            [("casa", 0x11_u8, "10.11.0.0/16"), ("lavoro", 0x22, "10.22.0.0/16")]
        {
            let label = Label::new(name).expect("a usable label");
            let paths = home.paths_for(&label);
            paths.create().expect("creates");

            let founder = Arc::new(NodeIdentity::generate().expect("generates"));
            let params = NetworkParams::new(
                the_founders_words().keys(),
                vec![0xfd, ula, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                format!("{name}.internal"),
                2_592_000,
            )
            .expect("valid")
            .in_ipv4_range(block.parse().expect("an allowed block"));
            let genesis = OperationCore::new(
                1,
                founder.signing_key().algorithm(),
                OperationBody::CreateNetwork {
                    device: founder.device_spec("nas", Role::Admin, vec![]).expect("spec"),
                    params,
                },
                vec![],
                founder.signing_key().key_id(),
                NetworkId::from_bytes([0; 32]),
            )
            .expect("well-formed");
            let bytes = sign_operation(&genesis, founder.signer()).expect("signs");

            let log = Log::at(paths.roster());
            log.append(&bytes).expect("writes");

            let mut roster = Roster::with_clock(Box::new(crate::state::WallClock));
            assert!(roster.offer_bytes(&bytes).is_accepted());
            let state = roster.state().expect("derives");
            let prefix = Prefix::from_parameter(&state.params.ula).expect("usable");

            let node = Arc::new(Node::new(
                Arc::clone(&founder),
                Syncer::new(roster),
                Arc::new(Gateway::new(Rules::new(prefix, founder.device_id()))),
                Router::new(prefix),
                log,
                Schedule::provisional(),
            ));

            identity::store::save(&founder, &paths.identity()).expect("seals the identity");

            let record = Record { label: label.clone(), network: state.network };
            record.write(&paths).expect("writes");
            Service::vouch(&home, &label, &crate::keys::PlatformKeys).expect("vouches");
            networks.push(Network::new(record, paths, node));
        }

        let machine = Arc::new(Recording::new());
        let service = Service::holding(
            home,
            networks,
            Lifecycle::new(Arc::clone(&machine) as Arc<dyn Machine>),
            connectivity,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        );
        (service, machine, scratch)
    }

    fn label(text: &str) -> Label {
        Label::new(text).expect("a usable label")
    }

    /// `casa`, founded by `nas`, with `desk` admitted as an admin and `phone`
    /// as a member; this device is `nas` or `desk`. The identities of both
    /// admins, and the scratch directory.
    async fn two_admins(
        this_is_the_founder: bool,
    ) -> (Service, Arc<NodeIdentity>, Arc<NodeIdentity>, tempfile::TempDir) {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        two_admins_with(this_is_the_founder, desk, None).await
    }

    /// The same, with `desk` the identity given, and this device running as
    /// `running` where one is given: `desk`'s device under another identity.
    async fn two_admins_with(
        this_is_the_founder: bool,
        desk: Arc<NodeIdentity>,
        running: Option<Arc<NodeIdentity>>,
    ) -> (Service, Arc<NodeIdentity>, Arc<NodeIdentity>, tempfile::TempDir) {
        two_admins_and(this_is_the_founder, desk, running, None).await
    }

    /// The founder's words of the fixture networks: BIP39's own vector.
    fn the_founders_words() -> identity::founder::FounderKey {
        identity::founder::FounderKey::from_text(
            "legal winner thank year wave sausage worth useful legal winner thank year wave \
             sausage worth useful legal winner thank year wave sausage worth title",
        )
        .expect("the words")
    }

    /// The same, with the network founded by [`the_founders_words`], and this
    /// device the member `phone` where one is given.
    async fn two_admins_and(
        this_is_the_founder: bool,
        desk: Arc<NodeIdentity>,
        running: Option<Arc<NodeIdentity>>,
        member: Option<Arc<NodeIdentity>>,
    ) -> (Service, Arc<NodeIdentity>, Arc<NodeIdentity>, tempfile::TempDir) {
        use roster::sign::sign_operation;
        use roster::types::{NetworkParams, OperationBody, OperationCore, Role};

        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");
        let label = Label::new("casa").expect("a usable label");
        let paths = home.paths_for(&label);
        paths.create().expect("creates");

        let founder = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = member
            .clone()
            .unwrap_or_else(|| Arc::new(NodeIdentity::generate().expect("generates")));
        let params = NetworkParams::new(
            the_founders_words().keys(),
            vec![0xfd, 0x33, 0, 0, 0, 0, 0, 0],
            "casa.internal",
            2_592_000,
        )
        .expect("valid");
        let genesis = OperationCore::new(
            1,
            founder.signing_key().algorithm(),
            OperationBody::CreateNetwork {
                device: founder.device_spec("nas", Role::Admin, vec![]).expect("spec"),
                params,
            },
            vec![],
            founder.signing_key().key_id(),
            NetworkId::from_bytes([0; 32]),
        )
        .expect("well-formed");
        let network = NetworkId::from_bytes(*genesis.id().as_bytes());
        let mut operations = vec![sign_operation(&genesis, founder.signer()).expect("signs")];
        let mut heads = vec![genesis.id()];
        // A second admin is the founder key's to admit; a member, the first
        // admin's.
        let words = the_founders_words();
        for (at, (device, name, role)) in
            [(&*desk, "desk", Role::Admin), (&phone, "phone", Role::Member)].into_iter().enumerate()
        {
            let (author, signer): (_, &dyn roster::sign::Signer) = if role == Role::Admin {
                (words.keys().signing_id(), words.signer())
            } else {
                (founder.signing_key().key_id(), founder.signer())
            };
            let add = OperationCore::new(
                u64::try_from(at).expect("small").saturating_add(2),
                founder.signing_key().algorithm(),
                OperationBody::AddDevice(device.device_spec(name, role, vec![]).expect("spec")),
                heads.clone(),
                author,
                network,
            )
            .expect("well-formed");
            operations.push(sign_operation(&add, signer).expect("signs"));
            heads = vec![add.id()];
        }

        let log = Log::at(paths.roster());
        let mut roster = Roster::with_clock(Box::new(crate::state::WallClock));
        for operation in &operations {
            log.append(operation).expect("writes");
            assert!(roster.offer_bytes(operation).is_accepted());
        }
        let state = roster.state().expect("derives");
        let prefix = Prefix::from_parameter(&state.params.ula).expect("usable");
        let this = match (this_is_the_founder, running, member) {
            (true, _, _) => Arc::clone(&founder),
            (false, _, Some(member)) => member,
            (false, Some(running), None) => running,
            (false, None, None) => Arc::clone(&desk),
        };
        let node = Arc::new(Node::new(
            Arc::clone(&this),
            Syncer::new(roster),
            Arc::new(Gateway::new(Rules::new(prefix, this.device_id()))),
            Router::new(prefix),
            log,
            Schedule::provisional(),
        ));
        identity::store::save(&this, &paths.identity()).expect("seals the identity");
        let record = Record { label: label.clone(), network: state.network };
        record.write(&paths).expect("writes");
        Service::vouch(&home, &label, &Custodied).expect("vouches");
        // The key that vouched, as a started service holds it.
        let (machine, _made) =
            crate::keys::Keys::machine_key(&Custodied, home.root()).expect("the machine's key");
        let mut service = Service::holding(
            home,
            vec![Network::new(record, paths, node)],
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        );
        service.machine = Some(machine);
        (service, founder, desk, scratch)
    }

    fn revoking_by_name(name: &str) -> Command {
        Command::Revoke {
            network: Some("casa".to_owned()),
            target: by_name(name),
            reason: "stolen".to_owned(),
        }
    }

    fn demoting(target: crate::control::Target) -> Command {
        Command::Demote { network: None, target }
    }

    fn by_name(name: &str) -> crate::control::Target {
        crate::control::Target::Name(name.to_owned())
    }

    /// **An admin is demoted by name, and by its short id**, with the founder's
    /// words: one demotion, and the device is a member on this device at once.
    #[tokio::test]
    async fn an_admin_is_demoted_by_name_or_by_short_id() {
        for by_id in [false, true] {
            let (service, _founder, desk, _scratch) = two_admins(true).await;
            let target = if by_id {
                crate::control::Target::Id(crate::control::short_id(&desk.device_id()))
            } else {
                by_name("desk")
            };
            let outcome = as_the_founder(&service, demoting(target)).await;
            assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");
            let state = service.node().await.expect("a network").state().await.expect("derives");
            assert!(!state.is_admin(&desk.device_id()), "a member now");
        }
    }

    /// A member, and the network's only admin, are refused before anything is
    /// signed.
    #[tokio::test]
    async fn a_member_and_the_only_admin_are_not_demoted() {
        let (service, _founder, _desk, _scratch) = two_admins(true).await;
        let node = service.node().await.expect("a network");
        let before = node.heads().await;
        let outcome = service.handle(demoting(by_name("phone"))).await;
        assert!(
            matches!(&outcome, Outcome::Failed { message, .. } if message.contains("already a member")),
            "{outcome:?}"
        );
        assert_eq!(before, node.heads().await, "nothing was signed");

        let fixture = fixture(None).await;
        let node = fixture.service.node().await.expect("a network");
        let before = node.heads().await;
        let outcome = fixture.service.handle(demoting(by_name("founder"))).await;
        assert!(
            matches!(&outcome, Outcome::Failed { message, .. } if message.contains("only admin")),
            "the only admin, this device: {outcome:?}"
        );
        assert_eq!(before, node.heads().await, "nothing was signed");
    }

    /// **An admin demotes no admin, itself included**: only the founder governs
    /// admins, and the refusal says so, with the command, before anything is
    /// signed.
    #[tokio::test]
    async fn an_admin_demotes_no_admin_itself_included() {
        let (service, _founder, _desk, _scratch) = two_admins(false).await;
        let node = service.node().await.expect("a network");
        let before = node.heads().await;
        for name in ["desk", "nas"] {
            let outcome = service.handle(demoting(by_name(name))).await;
            assert!(
                matches!(&outcome, Outcome::Failed { message, .. }
                    if message.contains("only the founder governs admins")
                        && message.contains("--founder")),
                "{name}: {outcome:?}"
            );
        }
        assert_eq!(before, node.heads().await, "nothing was signed");
    }

    /// Keys that hold `desk`'s identity as [`two_admins_with`] gave it, and
    /// write down every key they are asked to delete.
    #[derive(Default)]
    struct Forgetting {
        forgotten: std::sync::Mutex<Vec<String>>,
    }

    impl crate::keys::Keys for Forgetting {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            crate::keys::PlatformKeys.identity(paths)
        }

        fn forget_named(&self, _paths: &Paths, name: &str) -> Result<()> {
            self.forgotten.lock().expect("not poisoned").push(name.to_owned());
            Ok(())
        }
    }

    /// The custodian [`custodied_desk`]'s key is held by, found by its name.
    struct Custodian;

    impl identity::store::Custodians for Custodian {
        fn find(
            &self,
            reference: &str,
        ) -> identity::Result<Option<Arc<dyn identity::detached::KeyCustodian + Send + Sync>>>
        {
            Ok((reference == "peerfectly.casa.0011223344556677.signing").then(|| {
                Arc::new(roster::sign::Ed25519Signer::from_seed([0x4d; 32]))
                    as Arc<dyn identity::detached::KeyCustodian + Send + Sync>
            }))
        }
    }

    /// Keys that open [`custodied_desk`]'s identity as well as any other.
    struct Custodied;

    impl crate::keys::Keys for Custodied {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            identity::store::load_with(
                &paths.identity(),
                &identity::store::PlatformSealer,
                &Custodian,
            )
            .map_err(|cause| crate::error::Error::State {
                path: paths.identity(),
                cause: cause.to_string(),
            })
        }
    }

    /// `desk`, its signing key held by a custodian under a name, as an admin's
    /// is on every platform.
    fn custodied_desk() -> Arc<NodeIdentity> {
        let key = |seed| {
            identity::PrivateKey::from_material(roster::types::Algorithm::Ed25519, [seed; 32])
                .expect("valid")
        };
        Arc::new(
            NodeIdentity::with_custodian(
                "peerfectly.casa.0011223344556677.signing",
                Arc::new(roster::sign::Ed25519Signer::from_seed([0x4d; 32])),
                key(0x4e),
                key(0x4f),
            )
            .expect("an identity"),
        )
    }

    /// An operation of `body`, by `author`, on the roster `node` holds.
    async fn signed_on(node: &Node, author: &NodeIdentity, body: OperationBody) -> Vec<u8> {
        let state = node.state().await.expect("derives");
        let core = OperationCore::new(
            crate::clock::signing_time(),
            author.signing_key().algorithm(),
            body,
            node.heads().await,
            author.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        sign_operation(&core, author.signer()).expect("signs")
    }

    /// An operation of `body` that [`the_founders_words`] sign, on the roster
    /// `node` holds.
    async fn founder_signed_on(node: &Node, body: OperationBody) -> Vec<u8> {
        let words = the_founders_words();
        let state = node.state().await.expect("derives");
        let core = OperationCore::new(
            crate::clock::signing_time(),
            roster::types::Algorithm::Ed25519,
            body,
            node.heads().await,
            words.keys().signing_id(),
            state.network,
        )
        .expect("well-formed");
        sign_operation(&core, words.signer()).expect("signs")
    }

    /// `command` answered as the founder: every batch asked of the founder's
    /// words is signed with [`the_founders_words`], until nothing more is asked.
    async fn as_the_founder(service: &Service, command: Command) -> Outcome {
        let words = the_founders_words();
        let mut outcome = service.handle(Command::AsFounder(Box::new(command))).await;
        while let Outcome::NeedsSignatures(wanted) = outcome {
            let signatures = wanted
                .items
                .iter()
                .map(|item| words.signer().sign(&item.message).expect("signs"))
                .collect();
            outcome = service.handle(Command::Signed { id: wanted.id.clone(), signatures }).await;
        }
        outcome
    }

    /// **A demotion by the founder destroys the key at once**: nothing but the
    /// founder's own words can void it, so the key does not wait for the window
    /// to move past it.
    #[tokio::test]
    async fn a_demotion_by_the_founder_destroys_the_key_at_once() {
        let desk = custodied_desk();
        let (service, _founder, desk, _scratch) =
            two_admins_with(false, Arc::clone(&desk), None).await;
        let keys = Arc::new(Forgetting::default());
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        let node = Arc::clone(network.node());

        // Seen an admin first, as it was.
        service.settle_demotions().await;
        assert!(network.paths.was_admin().exists(), "an admin, noted");

        let demotion =
            founder_signed_on(&node, OperationBody::Demote { device: desk.device_id() }).await;
        node.admit_without_activating(&demotion).await.expect("held");
        service.settle_demotions().await;

        assert_eq!(
            *keys.forgotten.lock().expect("not poisoned"),
            vec!["peerfectly.casa.0011223344556677.signing".to_owned()],
            "the key, by its name, at once"
        );
        let report = service.report().await;
        let said = report.networks.first().expect("the network");
        assert!(!said.key_until_settled, "{said:?}");
        assert_eq!(said.custody, crate::control::Custody::None);
    }

    /// **An admin's demotion of an admin is refused, and leaves an admin that
    /// can sign**: its key, and its role.
    #[tokio::test]
    async fn an_admins_demotion_of_an_admin_leaves_the_key_and_the_role() {
        let desk = custodied_desk();
        let (service, founder, desk, _scratch) =
            two_admins_with(false, Arc::clone(&desk), None).await;
        let keys = Arc::new(Forgetting::default());
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        let node = Arc::clone(network.node());
        service.settle_demotions().await;

        let demotion =
            signed_on(&node, &founder, OperationBody::Demote { device: desk.device_id() }).await;
        assert!(
            node.admit_without_activating(&demotion).await.is_err(),
            "an admin's demotion of an admin is without authority"
        );

        let state = node.state().await.expect("derives");
        assert!(state.is_admin(&desk.device_id()), "still an admin");
        service.settle_demotions().await;
        assert!(keys.forgotten.lock().expect("not poisoned").is_empty(), "the key is kept");
        assert!(!network.node().identity().signing_key().is_public_only());
    }

    /// **A demotion destroys the key**: the identity holds the public half, the
    /// key goes by its name, the notes go, and the report says none. And a stop
    /// after the identity was rewritten is finished by the next pass.
    #[tokio::test]
    async fn a_demotion_destroys_the_key_and_a_stop_is_finished() {
        let desk = custodied_desk();
        let (service, _founder, desk, scratch) =
            two_admins_with(false, Arc::clone(&desk), None).await;
        let keys = Arc::new(Forgetting::default());
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        let node = Arc::clone(network.node());
        service.settle_demotions().await;
        let demotion =
            founder_signed_on(&node, OperationBody::Demote { device: desk.device_id() }).await;
        node.admit_without_activating(&demotion).await.expect("held");

        // What a demotion does, by its own step.
        service.destroy_signing_key(&network).await.expect("destroyed");
        service.settled.lock().await.insert(node.identity().device_id());

        let kept =
            crate::keys::Keys::identity(&crate::keys::PlatformKeys, &network.paths).expect("reads");
        assert!(kept.signing_key().is_public_only(), "the identity holds the public half");
        assert_eq!(kept.device_id(), desk.device_id(), "the same device");
        assert_eq!(
            *keys.forgotten.lock().expect("not poisoned"),
            vec!["peerfectly.casa.0011223344556677.signing".to_owned()],
            "the key, by its name"
        );
        assert!(!network.paths.settling_key().exists() && !network.paths.was_admin().exists());
        let said = service.report().await;
        let said = said.networks.first().expect("the network");
        assert_eq!(said.custody, crate::control::Custody::None);
        assert!(!said.key_until_settled);
        drop(service);

        // Stopped after the identity was rewritten and before the key went: the
        // next daemon opens a member's identity, and finishes from the note.
        let keys = Arc::new(Forgetting::default());
        let (again, _again_founder, _desk, _again_scratch) =
            two_admins_with(false, Arc::clone(&desk), Some(Arc::new(kept))).await;
        let again = again.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);
        let resumed = again.all().await.first().map(Arc::clone).expect("the network");
        let demotion =
            founder_signed_on(resumed.node(), OperationBody::Demote { device: desk.device_id() })
                .await;
        resumed.node().admit_without_activating(&demotion).await.expect("held");
        crate::state::replace_file(
            &resumed.paths.settling_key(),
            b"peerfectly.casa.0011223344556677.signing",
        )
        .expect("the note");
        again.settle_demotions().await;
        assert_eq!(
            *keys.forgotten.lock().expect("not poisoned"),
            vec!["peerfectly.casa.0011223344556677.signing".to_owned()],
            "finished by the next pass"
        );
        assert!(!resumed.paths.settling_key().exists());
        drop(scratch);
    }

    /// **The admin that founded the network is demoted by the founder alone**:
    /// another admin is refused, the founder's words are not.
    #[tokio::test]
    async fn the_admin_that_founded_the_network_is_demoted_by_the_founder_alone() {
        let (service, founder, _desk, _scratch) = two_admins(false).await;
        let refused = service.handle(demoting(by_name("nas"))).await;
        assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");
        let outcome = as_the_founder(&service, demoting(by_name("nas"))).await;
        let state = service.node().await.expect("a network").state().await.expect("derives");
        assert!(!state.is_admin(&founder.device_id()), "{outcome:?}");
    }

    /// **The founder's revocation voids a stolen admin's acts from the one
    /// chosen**: what it admitted leaves, what it revoked is back, and the act
    /// before the chosen one stands. Without the founder's words it is refused.
    #[tokio::test]
    async fn a_founder_revocation_voids_a_stolen_admins_acts_from_the_one_chosen() {
        let (service, _nas, desk, _scratch) = two_admins(true).await;
        let node = service.node().await.expect("a network");
        let printer = NodeIdentity::generate().expect("generates");
        let laptop = NodeIdentity::generate().expect("generates");
        let phone = node
            .state()
            .await
            .expect("derives")
            .devices
            .values()
            .find(|record| record.name == "phone")
            .map(|record| record.id)
            .expect("the phone");

        // desk, stolen: one act still trusted, then the two that are not.
        let trusted = signed_on(
            &node,
            &desk,
            OperationBody::AddDevice(
                printer.device_spec("printer", Role::Member, vec![]).expect("spec"),
            ),
        )
        .await;
        node.admit_without_activating(&trusted).await.expect("held");
        let smuggled = signed_on(
            &node,
            &desk,
            OperationBody::AddDevice(
                laptop.device_spec("laptop", Role::Member, vec![]).expect("spec"),
            ),
        )
        .await;
        node.admit_without_activating(&smuggled).await.expect("held");
        let first = roster::sign::RawOperation::decode(&smuggled).expect("decodes").id();
        let out = signed_on(
            &node,
            &desk,
            OperationBody::RevokeDevice { device: phone, reason: "mine".to_owned() },
        )
        .await;
        node.admit_without_activating(&out).await.expect("held");

        let from = Command::RevokeFrom {
            network: Some("casa".to_owned()),
            target: by_name("desk"),
            reason: "stolen".to_owned(),
            from: first.to_hex(),
            again: Vec::new(),
        };
        let refused = service.handle(from.clone()).await;
        assert!(
            matches!(&refused, Outcome::Failed { message, .. } if message.contains("--founder")),
            "{refused:?}"
        );

        let done = as_the_founder(&service, from).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        let state = node.state().await.expect("derives");
        assert!(!state.devices.contains_key(&desk.device_id()), "the stolen admin is out");
        assert!(!state.devices.contains_key(&laptop.device_id()), "what it admitted leaves");
        assert!(state.devices.contains_key(&phone), "what it revoked is back");
        assert!(state.devices.contains_key(&printer.device_id()), "its earlier act stands");

        // And `history` gives every act its id, which is what is chosen from.
        let listed =
            service.handle(Command::History { network: None, by: Some("desk".to_owned()) }).await;
        let Outcome::History(history) = listed else { panic!("{listed:?}") };
        assert!(history.entries.iter().all(|entry| entry.id.len() == 64), "{history:?}");
    }

    /// **A device the voiding brings back is revoked again in the same act**,
    /// where the founder says so: the revocation, then that device's, resting
    /// on it. A device the voiding does not bring back is refused, with nothing
    /// signed (offline-founder design §22).
    #[tokio::test]
    async fn a_device_the_voiding_brings_back_is_revoked_again_in_the_same_act() {
        let (service, _nas, desk, _scratch) = two_admins(true).await;
        let node = service.node().await.expect("a network");
        let phone = node
            .state()
            .await
            .expect("derives")
            .devices
            .values()
            .find(|record| record.name == "phone")
            .map(|record| record.id)
            .expect("the phone");
        let out = signed_on(
            &node,
            &desk,
            OperationBody::RevokeDevice { device: phone, reason: "mine".to_owned() },
        )
        .await;
        node.admit_without_activating(&out).await.expect("held");
        let first = roster::sign::RawOperation::decode(&out).expect("decodes").id();
        let voiding = |again: Vec<String>| Command::RevokeFrom {
            network: Some("casa".to_owned()),
            target: by_name("desk"),
            reason: "stolen".to_owned(),
            from: first.to_hex(),
            again,
        };

        let other = as_the_founder(&service, voiding(vec!["0000-0000-0000-0000".to_owned()])).await;
        assert!(
            matches!(&other, Outcome::Failed { message, .. } if message.contains("brings back")),
            "{other:?}"
        );
        let state = node.state().await.expect("derives");
        assert!(state.devices.contains_key(&desk.device_id()), "nothing was signed");

        let done = as_the_founder(&service, voiding(vec![crate::control::short_id(&phone)])).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        let state = node.state().await.expect("derives");
        assert!(!state.devices.contains_key(&desk.device_id()), "the stolen admin is out");
        assert!(!state.devices.contains_key(&phone), "and the phone stays out, by the founder");
        assert!(state.revoked.contains(&phone));
    }

    /// **An invite from a device revoked here is refused before anything is
    /// sent**, and so is one from a device that is no admin here; the founder's
    /// own invite is not.
    #[tokio::test]
    async fn an_invite_from_a_device_revoked_here_is_refused_at_once() {
        let (service, _nas, desk, _scratch) = two_admins(true).await;
        let revoked = as_the_founder(&service, revoking_by_name("desk")).await;
        assert!(matches!(revoked, Outcome::Reported(_)), "{revoked:?}");
        let node = service.node().await.expect("a network");
        let state = node.state().await.expect("derives");
        let phone = state
            .devices
            .values()
            .find(|record| record.name == "phone")
            .map(|record| record.keys.clone())
            .expect("the phone");
        let phone_attests = phone
            .iter()
            .find(|entry| entry.purpose == roster::types::KeyPurpose::Attestation)
            .map(roster::types::KeyEntry::key_id)
            .expect("an attestation key");
        let invite_from = |anchor: roster::id::KeyId| Command::Join {
            invite: enrollment::Invite::issue(
                "relay.example:443",
                state.network,
                state.params.ipv4_range(),
                anchor,
            )
            .expect("an invite")
            .to_text(),
            name: "tablet".to_owned(),
            admin: false,
        };

        let by_desk = service.handle(invite_from(desk.attestation_key().key_id())).await;
        assert!(
            matches!(&by_desk, Outcome::Failed { message, .. }
                if message.contains("revoked") && message.contains("Nothing was sent")),
            "{by_desk:?}"
        );
        let by_phone = service.handle(invite_from(phone_attests)).await;
        assert!(
            matches!(&by_phone, Outcome::Failed { message, .. }
                if message.contains("not an admin") && message.contains("Nothing was sent")),
            "{by_phone:?}"
        );
        assert!(service.joins.lock().await.is_empty(), "no join was started");
    }

    /// **An invite into another network whose names overlap is refused before
    /// anything is sent**, saying to forget the old one first; an invite into
    /// the network held says that the join replaces it (offline-founder §21).
    #[tokio::test]
    async fn a_join_into_a_network_of_the_same_name_is_refused_at_once() {
        let (service, _nas, _desk, _scratch) = two_admins(true).await;
        let node = service.node().await.expect("a network");
        let state = node.state().await.expect("derives");
        let invite_into = |network: roster::id::NetworkId| Command::Join {
            invite: enrollment::Invite::issue(
                "relay.invalid:443",
                network,
                state.params.ipv4_range(),
                state.params.founder.signing_id(),
            )
            .expect("an invite")
            .with_suffix(state.params.suffix.clone())
            .expect("a suffix")
            .to_text(),
            name: "tablet".to_owned(),
            admin: false,
        };

        let another =
            service.handle(invite_into(roster::id::NetworkId::from_bytes([0x5a; 32]))).await;
        assert!(
            matches!(&another, Outcome::Failed { message, .. }
                if message.contains("Nothing was sent")
                    && message.contains("peerfectly forget casa")),
            "{another:?}"
        );
        assert!(service.joins.lock().await.is_empty(), "no join was started");

        let same = service.handle(invite_into(state.network)).await;
        let Outcome::JoinStarted { conflicts, .. } = same else { panic!("a join: {same:?}") };
        assert!(
            conflicts.iter().any(|said| said.contains("already holds this network")),
            "{conflicts:?}"
        );
        assert!(!conflicts.iter().any(|said| said.contains("overlaps")), "{conflicts:?}");
    }

    /// **A revoked admin told of its revocation stops**: the notice is judged,
    /// kept, said in the status, its invites refused, and its signing key
    /// destroyed; a notice naming another device, or an admin's revocation of
    /// an admin, is nothing (offline-founder design §16, §17).
    #[tokio::test]
    async fn a_revoked_admin_told_of_it_stops_and_destroys_its_key() {
        let desk = custodied_desk();
        let (service, founding, desk, _scratch) =
            two_admins_with(false, Arc::clone(&desk), None).await;
        let keys = Arc::new(Forgetting::default());
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        let node = Arc::clone(network.node());
        // An admin's revocation of this admin is no revocation: nothing.
        let by_an_admin = signed_on(
            &node,
            &founding,
            OperationBody::RevokeDevice { device: desk.device_id(), reason: "mine".to_owned() },
        )
        .await;
        assert_eq!(crate::notices::judged(&node, &by_an_admin).await, None);
        let state = node.state().await.expect("derives");
        let nas = state
            .devices
            .values()
            .find(|record| record.name == "nas")
            .map(|record| record.id)
            .expect("nas");

        // Not this device's: nothing.
        let others = founder_signed_on(
            &node,
            OperationBody::RevokeDevice { device: nas, reason: "lost".to_owned() },
        )
        .await;
        assert_eq!(crate::notices::judged(&node, &others).await, None);

        // The founder's revocation of this device, unheard here.
        let notice = founder_signed_on(
            &node,
            OperationBody::RevokeDevice { device: desk.device_id(), reason: "stolen".to_owned() },
        )
        .await;
        assert_eq!(crate::notices::judged(&node, &notice).await.as_deref(), Some("the founder"));
        service.revoked_here(&network, &notice, "the founder").await;

        assert_eq!(
            *keys.forgotten.lock().expect("not poisoned"),
            vec!["peerfectly.casa.0011223344556677.signing".to_owned()],
            "a revoked admin's key goes at once"
        );
        let report = service.report().await;
        let said = report.networks.first().expect("the network");
        assert_eq!(said.revoked_by.as_deref(), Some("the founder"), "{said:?}");
        let invited = service
            .handle(Command::Invite {
                network: None,
                name: "tv".to_owned(),
                admin: false,
                light: false,
                groups: Vec::new(),
                ipv4: None,
                minutes: Some(60),
            })
            .await;
        assert!(
            matches!(&invited, Outcome::Failed { message, .. } if message.contains("invites nobody")),
            "{invited:?}"
        );
    }

    /// An admin's revocation of an admin is no revocation, so a notice of one
    /// is nothing; a member is told of an admin's revocation of it, and keeps
    /// its keys, since the founder may yet void it.
    #[tokio::test]
    async fn only_a_revocation_that_holds_is_taken_from_a_notice() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        let node = Arc::clone(network.node());
        let before = node.heads().await;
        let by_nas = signed_on(
            &node,
            &nas,
            OperationBody::RevokeDevice { device: phone.device_id(), reason: "sold".to_owned() },
        )
        .await;
        let judged =
            crate::notices::judged(&node, &by_nas).await.expect("a member revoked by an admin");
        assert!(judged.starts_with("nas ["), "{judged}");
        service.revoked_here(&network, &by_nas, &judged).await;
        assert!(network.paths.root().join(REVOCATION_NOTICE).exists(), "kept");
        assert!(
            !node.identity().signing_key().is_public_only(),
            "a member's keys are kept: the founder may yet void an admin's revocation"
        );
        assert!(
            service.report().await.networks.first().and_then(|n| n.revoked_by.clone()).is_some()
        );

        // The founder revokes nas from before its act: the revocation of the
        // phone is void, the phone a member again, and the notice said no more.
        let words = the_founders_words();
        let state = node.state().await.expect("derives");
        let core = OperationCore::new(
            crate::clock::signing_time(),
            roster::types::Algorithm::Ed25519,
            OperationBody::RevokeDevice { device: nas.device_id(), reason: "stolen".to_owned() },
            before,
            words.keys().signing_id(),
            state.network,
        )
        .expect("well-formed");
        let voiding = sign_operation(&core, words.signer()).expect("signs");
        node.admit_without_activating(&voiding).await.expect("held");
        let state = node.state().await.expect("derives");
        assert!(state.devices.contains_key(&phone.device_id()), "a member again");
        assert_eq!(
            service.report().await.networks.first().and_then(|n| n.revoked_by.clone()),
            None,
            "no longer said revoked"
        );
        assert!(!network.paths.root().join(REVOCATION_NOTICE).exists(), "the notice is gone");
    }

    /// **A member revoked by an admin runs as revoked, and comes back by itself
    /// when the founder voids that**: its tunnel goes and its transport stays,
    /// what the person chose is kept, it comes up as revoked again after being
    /// taken down, and the voiding brings its tunnel back with no invite and no
    /// timer (offline-founder design §22).
    #[tokio::test]
    async fn a_member_revoked_by_an_admin_runs_as_revoked_and_comes_back_when_voided() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let network = service.all().await.first().map(Arc::clone).expect("the network");
        let node = Arc::clone(network.node());
        service.bring_up(None).await.expect("up as a member");
        assert_eq!(network.tunnel().await, Tunnel::Up);

        // desk, stolen, revokes this device.
        let out = signed_on(
            &node,
            &desk,
            OperationBody::RevokeDevice { device: phone.device_id(), reason: "mine".to_owned() },
        )
        .await;
        node.admit_without_activating(&out).await.expect("held");
        service.follow_standings().await;
        assert_eq!(network.tunnel().await, Tunnel::Down, "no tunnel");
        assert!(*network.revoked_up.lock().await, "its transport alone");
        assert!(node.transport().await.is_some(), "listening");
        assert!(
            crate::lifecycle::resume(Choice::read(&network.paths.choice())),
            "what the person chose is kept"
        );
        service.take_down(None).await.expect("down");
        assert!(node.transport().await.is_none(), "down is down, revoked or not");
        service.bring_up(None).await.expect("up again, as revoked rather than refused");
        assert!(*network.revoked_up.lock().await);
        assert_eq!(network.tunnel().await, Tunnel::Down);

        // The founder revokes desk, voiding from its revocation of this device.
        let from = roster::sign::RawOperation::decode(&out).expect("decodes").id();
        let anchor = node.voiding_anchor(&desk.device_id(), &from).await.expect("voidable");
        let words = the_founders_words();
        let state = node.state().await.expect("derives");
        let voiding = OperationCore::new(
            crate::clock::signing_time(),
            roster::types::Algorithm::Ed25519,
            OperationBody::RevokeDevice { device: desk.device_id(), reason: "stolen".to_owned() },
            anchor.heads,
            words.keys().signing_id(),
            state.network,
        )
        .expect("well-formed");
        let voiding = sign_operation(&voiding, words.signer()).expect("signs");
        node.admit_without_activating(&voiding).await.expect("held");
        service.follow_standings().await;
        assert_eq!(network.tunnel().await, Tunnel::Up, "a member again, by itself");
        assert!(!*network.revoked_up.lock().await);
    }

    /// **A member revokes a stolen admin with the founder's words**: the act is
    /// prepared as an admin's would be, the founder signs it, and the founder's
    /// root over it follows, signed in the same act.
    #[tokio::test]
    async fn a_member_revokes_a_stolen_admin_with_the_founders_words() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let words = the_founders_words();

        // Without the founder's words a member signs nothing.
        let refused = service.handle(revoking_by_name("nas")).await;
        assert!(!matches!(refused, Outcome::NeedsSignatures(_)), "{refused:?}");

        let asked = service.handle(Command::AsFounder(Box::new(revoking_by_name("nas")))).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        assert_eq!(
            wanted.founder.as_ref().and_then(|founder| founder.keys().ok()),
            Some(words.keys()),
            "the founder is asked, by its keys"
        );
        let sign = |wanted: &crate::control::SignaturesWanted| -> Vec<Vec<u8>> {
            wanted
                .items
                .iter()
                .map(|item| words.signer().sign(&item.message).expect("signs"))
                .collect()
        };
        let root = service
            .handle(Command::Signed { id: wanted.id.clone(), signatures: sign(&wanted) })
            .await;
        let Outcome::NeedsSignatures(root) = root else { panic!("the founder's root: {root:?}") };
        assert_eq!(root.items.len(), 1, "one root");
        let done =
            service.handle(Command::Signed { id: root.id.clone(), signatures: sign(&root) }).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        let node = service.node().await.expect("a network");
        let state = node.state().await.expect("derives");
        assert!(!state.devices.contains_key(&nas.device_id()), "the stolen admin is revoked");
        assert!(state.devices.contains_key(&phone.device_id()), "the member is still one");
    }

    /// **A closed network lets go of its files, whoever still holds it**
    /// (`recovery-repairs` design §1): a store and a state still held, as a
    /// delivery or a sync under way holds them, do not keep the layers file
    /// open, and the node writes nothing to its log from then on. On Windows
    /// the layers file held open is what stopped a recovery (os error 33).
    #[tokio::test]
    async fn a_closed_network_lets_go_of_its_files_while_it_is_still_held() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) = two_admins_and(false, desk, None, None).await;
        let network = service.named(&label("casa")).await.expect("held");
        let paths = network.paths.clone();
        // Held as a task under way holds them.
        let layers = crate::state::open_layers(&paths).expect("opens");
        let state = network.node().state().await.expect("derives");
        let node = Arc::clone(network.node());

        let _lowered = service.lower(&network, Stop::Everything).await;
        service.networks.lock().await.remove(&label("casa"));
        Service::close_network(&network).await;

        drop(
            member_store::Layers::open(&paths.layers(), 1 << 20)
                .expect("nothing holds the layers file once the network is closed"),
        );
        assert!(layers.node_count().is_err(), "the layers held are closed");
        let before = std::fs::read(paths.roster()).expect("reads");
        let operation = crate::state::Log::at(paths.roster()).read().expect("reads");
        let again = operation.last().expect("an operation");
        assert!(node.admit_without_activating(again).await.is_err(), "nothing is appended");
        assert_eq!(std::fs::read(paths.roster()).expect("reads"), before, "the log is as it was");
        drop(state);
    }

    /// **A member phone recovers a network whose admin was stolen**: the
    /// admin is revoked, the phone's member identity too, and the phone is the
    /// network's admin under a new identity, carried at once; the founder's root
    /// over it follows.
    #[tokio::test]
    async fn a_member_phone_recovers_the_network_as_its_admin() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, nas, desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let words = the_founders_words();
        let sign = |wanted: &crate::control::SignaturesWanted| -> Vec<Vec<u8>> {
            wanted
                .items
                .iter()
                .map(|item| words.signer().sign(&item.message).expect("signs"))
                .collect()
        };

        // Held open, as a running network holds it: on Windows this stopped the
        // swap with os error 33 until the network was closed first.
        let held =
            crate::state::open_layers(&service.home().paths_for(&label("casa"))).expect("opens");
        let asked = service
            .handle(Command::Recover {
                network: Some("casa".to_owned()),
                revoke: vec![by_name("nas"), by_name("desk")],
                another_name: false,
            })
            .await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        assert_eq!(wanted.items.len(), 4, "two revocations, the old identity's, the new admission");
        let root = service
            .handle(Command::Signed { id: wanted.id.clone(), signatures: sign(&wanted) })
            .await;
        let Outcome::NeedsSignatures(root) = root else { panic!("the founder's root: {root:?}") };
        let done =
            service.handle(Command::Signed { id: root.id.clone(), signatures: sign(&root) }).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        assert!(held.node_count().is_err(), "the layers held were closed, not copied open");

        let node = service.node().await.expect("the network, carried again");
        let now = node.identity().device_id();
        assert_ne!(now, phone.device_id(), "a new identity");
        let state = node.state().await.expect("derives");
        assert!(state.is_admin(&now), "the phone is the admin");
        for gone in [nas.device_id(), desk.device_id(), phone.device_id()] {
            assert!(!state.devices.contains_key(&gone), "{gone:?} is revoked");
        }
        assert!(
            !service
                .home()
                .paths_for(&crate::recovering::temporary(&label("casa")).expect("t"))
                .root()
                .exists(),
            "the new identity's directory took the old one's place"
        );
    }

    /// **No operation authored here gives a name to a second device**
    /// (`recovery-repairs` 3.1): it is neither kept nor spread, whatever path
    /// signed it. Revoking the holder first, as a replacement does, frees the
    /// name for the admission after it.
    #[tokio::test]
    async fn an_operation_giving_a_taken_name_is_neither_kept_nor_spread() {
        use roster::sign::sign_operation;
        use roster::types::{OperationBody, OperationCore, Role};

        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let words = the_founders_words();
        let node = service.node().await.expect("a network");
        let network = node.state().await.expect("derives").network;
        let signed = |body: OperationBody, heads: Vec<roster::id::OperationId>| {
            let core = OperationCore::new(
                crate::clock::signing_time(),
                roster::types::Algorithm::Ed25519,
                body,
                heads,
                words.keys().signing_id(),
                network,
            )
            .expect("well-formed");
            sign_operation(&core, words.signer()).expect("signs")
        };
        let other = NodeIdentity::generate().expect("generates");
        let second = OperationBody::AddDevice(
            other.device_spec("Phone", Role::Admin, vec![]).expect("spec"),
        );
        let log = std::fs::read(service.home().paths_for(&label("casa")).roster()).expect("reads");

        let refused =
            node.admit_without_activating(&signed(second.clone(), node.heads().await)).await;

        assert!(
            refused.as_ref().is_err_and(|cause| cause.to_string().contains("phone")),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read(service.home().paths_for(&label("casa")).roster()).expect("reads"),
            log,
            "nothing was kept"
        );

        let revocation = OperationBody::RevokeDevice {
            device: phone.device_id(),
            reason: "replaced".to_owned(),
        };
        node.admit_without_activating(&signed(revocation, node.heads().await))
            .await
            .expect("revokes");
        node.admit_without_activating(&signed(second, node.heads().await))
            .await
            .expect("the name is free once its holder is revoked");
        let state = node.state().await.expect("derives");
        assert_eq!(state.devices.named("phone").len(), 1, "one device answers to it");
    }

    /// **A member signs at once, with no founder session; a revoked device
    /// looks for a member within one bound** (`recovery-repairs`): the member
    /// signs on the copy of the roster it holds, which merges what is signed
    /// apart; the revoked one is heard only through a founder session, and
    /// with every member off it gives up within the bound, signing nothing.
    #[tokio::test(start_paused = true)]
    async fn a_member_signs_at_once_and_a_revoked_device_looks_within_its_bound() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let words = the_founders_words();
        let session = || Command::FounderSession {
            network: Some("casa".to_owned()),
            transport: roster::hex::encode(words.transport_seed().expose()),
        };

        let started = tokio::time::Instant::now();
        let member = service.handle(session()).await;
        assert!(matches!(member, Outcome::Done), "{member:?}");
        assert!(started.elapsed() < Duration::from_secs(1), "a member waits for nothing");

        let (revoked, _holder, _scratch) =
            a_revoked_phone_whose_name_passed(roster::types::Role::Member).await;
        let started = tokio::time::Instant::now();
        let looked = revoked.handle(session()).await;
        assert!(
            started.elapsed() <= crate::limits::FOUNDER_REACH + Duration::from_secs(5),
            "once for all, not per member"
        );
        assert!(
            matches!(&looked, Outcome::Failed { message, .. } if message.contains("Nothing was signed")),
            "{looked:?}"
        );
    }

    /// An invite opened with the founder's words on the fixture's member phone,
    /// its request arrived from `applicant` and approved: anchored to the
    /// founder, its root not kept.
    async fn approved_with_the_founders_words(
        service: &Service,
        applicant: &NodeIdentity,
    ) -> crate::invites::Record {
        let network = service.named(&label("casa")).await.expect("held");
        let state = network.node().state().await.expect("derives");
        let now = crate::state::wall_seconds();
        let invited = crate::invites::Invited {
            name: "pc".to_owned(),
            role: roster::types::Role::Admin,
            mode: roster::leaf::Mode::Full,
            groups: Vec::new(),
            ipv4: None,
        };
        let record = crate::invites::Record::issue(
            &format!("{}@relay.example:8443", "1c".repeat(32)),
            state.network,
            state.params.ipv4_range(),
            state.params.founder.signing_id(),
            invited,
            now,
            86_400,
        )
        .expect("issues");
        let mut invites = Service::invites_of(&network).await.expect("reads");
        invites.add(record.clone());
        let applicant = crate::admitting::Applicant {
            signing: applicant.signing_key().public_key(),
            transport: applicant.transport_key().public_key(),
            attestation: applicant.attestation_key().public_key(),
            name: "pc".to_owned(),
            conflicts: Vec::new(),
        };
        assert!(invites.arrived(&record.invite.secret, applicant, now));
        assert!(invites.approve(&record.invite.secret, now));
        Service::save_invites(&network, &invites).expect("saves");
        invites.named("pc", crate::invites::Standing::Approved, now).expect("approved").clone()
    }

    /// **A founder-anchored approval is not delivered without the founder's
    /// root, and approving it again signs that root alone**
    /// (`recovery-repairs` 4.1, 4.3): never dialled while the root is missing,
    /// listed as waiting for it, and the root, once signed, is kept with it.
    #[tokio::test]
    async fn a_founder_anchored_approval_waits_for_the_founders_root() {
        use roster::sign::sign_operation;
        use roster::types::{OperationBody, OperationCore, Role};

        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let service = Arc::new(service);
        let words = the_founders_words();
        let pc = NodeIdentity::generate().expect("generates");
        let record = approved_with_the_founders_words(&service, &pc).await;
        // Its admission, as the founder's words signed it.
        let node = service.node().await.expect("a network");
        let core = OperationCore::new(
            crate::clock::signing_time(),
            roster::types::Algorithm::Ed25519,
            OperationBody::AddDevice(pc.device_spec("pc", Role::Admin, vec![]).expect("spec")),
            node.heads().await,
            words.keys().signing_id(),
            node.state().await.expect("derives").network,
        )
        .expect("well-formed");
        node.admit_without_activating(&sign_operation(&core, words.signer()).expect("signs"))
            .await
            .expect("admitted");

        service.dial_invites().await;
        assert!(
            !service.delivering.lock().await.contains_key(&record.invite.secret),
            "never dialled while the root is missing"
        );
        let Outcome::Pending(listed) = service.handle(Command::Pending { network: None }).await
        else {
            panic!("a pending list")
        };
        assert!(
            listed.invites.iter().any(|line| line.name == "pc" && line.awaiting_root),
            "{listed:?}"
        );

        let refused = service
            .handle(Command::Approve { network: None, name: "pc".to_owned(), replace: false })
            .await;
        assert!(matches!(refused, Outcome::Failed { .. }), "the words are needed: {refused:?}");

        let asked = service
            .handle(Command::AsFounder(Box::new(Command::Approve {
                network: None,
                name: "pc".to_owned(),
                replace: false,
            })))
            .await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        assert_eq!(wanted.items.len(), 1, "the root alone, no second admission");
        assert!(matches!(
            wanted.items.first().map(|item| item.kind),
            Some(crate::control::SigningKind::Snapshot)
        ));
        let signatures = wanted
            .items
            .iter()
            .map(|item| words.signer().sign(&item.message).expect("signs"))
            .collect();
        let done = service.handle(Command::Signed { id: wanted.id, signatures }).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        let network = service.named(&label("casa")).await.expect("held");
        let invites = Service::invites_of(&network).await.expect("reads");
        let kept = invites
            .named("pc", crate::invites::Standing::Approved, crate::state::wall_seconds())
            .expect("still approved");
        assert!(kept.root.is_some(), "the founder's root is kept with it");
        assert!(!awaits_root(kept, network.node()), "and it is delivered from now on");
    }

    /// **An approval never revokes the device approving** (`recovery-repairs`
    /// 4.4): a member that joined its own admin invite, replacing the name it
    /// holds, is refused before anything is signed, and pointed to recovery.
    #[tokio::test]
    async fn an_approval_that_would_revoke_the_device_approving_is_refused() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let network = service.named(&label("casa")).await.expect("held");
        let now = crate::state::wall_seconds();
        let state = network.node().state().await.expect("derives");
        // The invite names this device's own name: `phone`.
        let record = crate::invites::Record::issue(
            &format!("{}@relay.example:8443", "1c".repeat(32)),
            state.network,
            state.params.ipv4_range(),
            state.params.founder.signing_id(),
            crate::invites::Invited {
                name: "phone".to_owned(),
                role: roster::types::Role::Admin,
                mode: roster::leaf::Mode::Full,
                groups: Vec::new(),
                ipv4: None,
            },
            now,
            86_400,
        )
        .expect("issues");
        let mut invites = Service::invites_of(&network).await.expect("reads");
        invites.add(record.clone());
        let itself = NodeIdentity::generate().expect("generates");
        let applicant = crate::admitting::Applicant {
            signing: itself.signing_key().public_key(),
            transport: itself.transport_key().public_key(),
            attestation: itself.attestation_key().public_key(),
            name: "phone".to_owned(),
            conflicts: Vec::new(),
        };
        assert!(invites.arrived(&record.invite.secret, applicant, now));
        Service::save_invites(&network, &invites).expect("saves");
        let heads = network.node().heads().await;

        let refused = service
            .handle(Command::AsFounder(Box::new(Command::Approve {
                network: None,
                name: "phone".to_owned(),
                replace: true,
            })))
            .await;

        let Outcome::Failed { message, .. } = &refused else { panic!("{refused:?}") };
        assert!(message.contains("peerfectly recover casa"), "{message}");
        assert_eq!(network.node().heads().await, heads, "nothing was signed");
        assert!(
            network.node().state().await.expect("derives").devices.contains_key(&phone.device_id()),
            "the member keeps its membership"
        );
    }

    /// **A destroyed key is said of the identity it belonged to, not of the
    /// network's name** (`recovery-repairs`): a PC demoted and then recovered
    /// under the same name holds a new identity with a key, and `status` said
    /// it held none until the daemon restarted (2026-11-25).
    #[tokio::test]
    async fn a_settled_key_is_the_identitys_not_the_networks_name() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, desk, _scratch) = two_admins_and(false, desk, None, None).await;
        let custody =
            || async { service.report().await.networks.first().map(|network| network.custody) };
        assert_ne!(custody().await, Some(crate::control::Custody::None), "this one holds its key");

        // An earlier identity under the same name had its key destroyed.
        let earlier = NodeIdentity::generate().expect("generates");
        service.settled.lock().await.insert(earlier.device_id());
        assert_ne!(custody().await, Some(crate::control::Custody::None), "not this identity's");

        service.settled.lock().await.insert(desk.device_id());
        assert_eq!(custody().await, Some(crate::control::Custody::None), "this identity's");
    }

    /// The fixture's phone, revoked, and its name given since to another device
    /// with `role`: the PC of 2026-11-25, whose name had passed to the admin
    /// identity it made for itself. Returns the service and the new holder.
    async fn a_revoked_phone_whose_name_passed(
        role: roster::types::Role,
    ) -> (Service, NodeIdentity, tempfile::TempDir) {
        use roster::sign::sign_operation;
        use roster::types::{OperationBody, OperationCore};

        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let words = the_founders_words();
        let node = service.node().await.expect("a network");
        let network = node.state().await.expect("derives").network;
        let holder = NodeIdentity::generate().expect("generates");
        for body in [
            OperationBody::RevokeDevice {
                device: phone.device_id(),
                reason: "replaced".to_owned(),
            },
            OperationBody::AddDevice(holder.device_spec("phone", role, vec![]).expect("spec")),
        ] {
            let core = OperationCore::new(
                crate::clock::signing_time(),
                roster::types::Algorithm::Ed25519,
                body,
                node.heads().await,
                words.keys().signing_id(),
                network,
            )
            .expect("well-formed");
            node.admit_without_activating(&sign_operation(&core, words.signer()).expect("signs"))
                .await
                .expect("held");
        }
        (service, holder, scratch)
    }

    /// The names a recovery's batch would admit devices under.
    fn admitted_names(wanted: &crate::control::SignaturesWanted) -> Vec<String> {
        wanted
            .items
            .iter()
            .filter_map(|item| roster::types::OperationCore::decode(&item.payload).ok())
            .filter_map(|core| match core.body {
                roster::types::OperationBody::AddDevice(spec) => Some(spec.name),
                _ => None,
            })
            .collect()
    }

    /// **A name an admin holds is asked about before anything is made**
    /// (`recovery-repairs` 3.2): nothing is signed and no key is made until the
    /// person answers; revoked in the recovery, the name passes to this device;
    /// declined, it is admitted under a free name, said in the batch.
    #[tokio::test]
    async fn a_recovery_asks_about_a_name_an_admin_holds() {
        let (service, holder, _scratch) =
            a_revoked_phone_whose_name_passed(roster::types::Role::Admin).await;

        let asked = service
            .handle(Command::Recover { network: None, revoke: Vec::new(), another_name: false })
            .await;

        let Outcome::NameHeld(held) = asked else { panic!("{asked:?}") };
        assert_eq!(held.name, "phone");
        assert_eq!(held.holder.id, crate::control::short_id(&holder.device_id()));
        assert!(held.admin, "an admin, which the recovery can revoke");
        assert_eq!(held.instead, "phone-2");
        let temporary = crate::recovering::temporary(&label("casa")).expect("t");
        assert!(!service.home().paths_for(&temporary).root().exists(), "no key was made");

        let revoking = service
            .handle(Command::Recover {
                network: None,
                revoke: vec![crate::control::Target::Id(held.holder.id.clone())],
                another_name: false,
            })
            .await;
        let Outcome::NeedsSignatures(wanted) = revoking else { panic!("{revoking:?}") };
        assert_eq!(admitted_names(&wanted), vec!["phone".to_owned()], "the name passes");
        let _ = service.handle(Command::NotSigned { id: wanted.id }).await;

        let elsewhere = service
            .handle(Command::Recover { network: None, revoke: Vec::new(), another_name: true })
            .await;
        let Outcome::NeedsSignatures(wanted) = elsewhere else { panic!("{elsewhere:?}") };
        assert_eq!(admitted_names(&wanted), vec!["phone-2".to_owned()], "a free name");
    }

    /// **A name a member holds is never shared**: the recovery cannot revoke a
    /// member, so the person is told the free name, and that is what is signed.
    #[tokio::test]
    async fn a_recovery_takes_a_free_name_where_a_member_holds_its_own() {
        let (service, _holder, _scratch) =
            a_revoked_phone_whose_name_passed(roster::types::Role::Member).await;

        let asked = service
            .handle(Command::Recover { network: None, revoke: Vec::new(), another_name: false })
            .await;
        let Outcome::NameHeld(held) = asked else { panic!("{asked:?}") };
        assert!(!held.admin, "a member, which a recovery does not revoke");

        let elsewhere = service
            .handle(Command::Recover { network: None, revoke: Vec::new(), another_name: true })
            .await;
        let Outcome::NeedsSignatures(wanted) = elsewhere else { panic!("{elsewhere:?}") };
        assert_eq!(admitted_names(&wanted), vec![held.instead]);
    }

    /// **A recovery stopped after its note is finished at the next start, and
    /// carried** (`recovery-repairs` 2.2): the checkpoint travels with the
    /// roster, so the directory that takes the network's place is vouched for
    /// as the old one was, without the daemon vouching for anything anew.
    #[tokio::test]
    async fn a_recovery_stopped_after_its_note_is_finished_and_carried_at_start() {
        use roster::sign::sign_operation;
        use roster::types::{OperationBody, OperationCore, Role};

        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let home = service.home().clone();
        let words = the_founders_words();

        // The decision: the new identity made, admitted by the founder, noted.
        let temporary = crate::recovering::temporary(&label("casa")).expect("temporary");
        let temp = home.paths_for(&temporary);
        temp.create().expect("creates");
        let new = NodeIdentity::generate().expect("generates");
        identity::store::save(&new, &temp.identity()).expect("seals");
        let node = service.node().await.expect("a network");
        let network = node.state().await.expect("derives").network;
        let admission = OperationCore::new(
            crate::clock::signing_time(),
            roster::types::Algorithm::Ed25519,
            OperationBody::AddDevice(
                new.device_spec("phone-new", Role::Admin, vec![]).expect("spec"),
            ),
            node.heads().await,
            words.keys().signing_id(),
            network,
        )
        .expect("well-formed");
        node.admit_without_activating(&sign_operation(&admission, words.signer()).expect("signs"))
            .await
            .expect("admits");
        let machine = service.machine.clone().expect("the machine's key");
        crate::recovering::write_note(
            &temp,
            machine.as_ref(),
            &crate::recovering::Note::new(&label("casa"), &network, &new.device_id()),
        )
        .expect("notes");
        // The stop, before anything was copied.
        let held = service.named(&label("casa")).await.expect("held");
        Service::close_network(&held).await;
        drop((held, node, service));

        let again = Service::over_with_keys(
            home.clone(),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
            Arc::new(Custodied),
        )
        .expect("starts");

        let (carried, refused) = carried_and_refused(&again).await;
        assert_eq!(carried, vec!["casa".to_owned()], "refused: {refused:?}");
        let node = again.node().await.expect("carried");
        assert_eq!(node.identity().device_id(), new.device_id(), "under the new identity");
        assert!(!temp.root().exists(), "the recovering directory took the old one's place");
    }

    /// A member recovering from one admin has room in its batch for the new
    /// identity's IPv4 address, and is given one: without it the recovered
    /// admin would be reached by IPv6 alone.
    #[tokio::test]
    async fn a_member_recovering_from_one_admin_is_given_an_address() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let words = the_founders_words();
        let sign = |wanted: &crate::control::SignaturesWanted| -> Vec<Vec<u8>> {
            wanted
                .items
                .iter()
                .map(|item| words.signer().sign(&item.message).expect("signs"))
                .collect()
        };

        let asked = service
            .handle(Command::Recover {
                network: None,
                revoke: vec![by_name("nas")],
                another_name: false,
            })
            .await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        assert_eq!(
            wanted.items.len(),
            4,
            "the admin's revocation, the old identity's, the admission, its address"
        );
        let root = service
            .handle(Command::Signed { id: wanted.id.clone(), signatures: sign(&wanted) })
            .await;
        let Outcome::NeedsSignatures(root) = root else { panic!("the founder's root: {root:?}") };
        let done =
            service.handle(Command::Signed { id: root.id.clone(), signatures: sign(&root) }).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        let node = service.node().await.expect("the network, carried again");
        let now = node.identity().device_id();
        let state = node.state().await.expect("derives");
        assert!(state.is_admin(&now), "the phone is the admin");
        assert!(!state.devices.contains_key(&nas.device_id()), "the stolen admin is revoked");
        assert!(state.settings_of(&now).ipv4.is_some(), "the new identity has an IPv4 address");
    }

    /// A member that held an IPv4 address keeps it under its new identity: the
    /// address is given once the old identity is revoked (offline-founder
    /// design §20).
    #[tokio::test]
    async fn a_recovered_member_keeps_its_ipv4_address() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) =
            two_admins_and(false, desk, None, Some(Arc::clone(&phone))).await;
        let node = service.node().await.expect("a network");
        let held = 7_u32.to_be_bytes();
        let given = founder_signed_on(
            &node,
            OperationBody::SetDevice {
                device: phone.device_id(),
                change: roster::leaf::SettingsChange {
                    ipv4: Some(Some(held)),
                    ..roster::leaf::SettingsChange::default()
                },
            },
        )
        .await;
        node.admit_without_activating(&given).await.expect("held");
        assert_eq!(
            node.state().await.expect("derives").settings_of(&phone.device_id()).ipv4,
            Some(held)
        );

        let done = as_the_founder(
            &service,
            Command::Recover { network: None, revoke: vec![by_name("nas")], another_name: false },
        )
        .await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        let node = service.node().await.expect("the network, carried again");
        let now = node.identity().device_id();
        assert_ne!(now, phone.device_id(), "a new identity");
        let state = node.state().await.expect("derives");
        assert_eq!(state.settings_of(&now).ipv4, Some(held), "the same IPv4 address");
    }

    /// An admin recovers by revocations alone: it keeps its identity, and only
    /// the admin named is revoked.
    #[tokio::test]
    async fn an_admin_recovers_by_revocations_alone() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, nas, desk, _scratch) =
            two_admins_and(false, Arc::clone(&desk), None, None).await;
        let words = the_founders_words();
        let sign = |wanted: &crate::control::SignaturesWanted| -> Vec<Vec<u8>> {
            wanted
                .items
                .iter()
                .map(|item| words.signer().sign(&item.message).expect("signs"))
                .collect()
        };

        let asked = service
            .handle(Command::Recover {
                network: None,
                revoke: vec![by_name("nas")],
                another_name: false,
            })
            .await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        assert_eq!(wanted.items.len(), 1, "the revocation alone");
        let root = service
            .handle(Command::Signed { id: wanted.id.clone(), signatures: sign(&wanted) })
            .await;
        let Outcome::NeedsSignatures(root) = root else { panic!("the founder's root: {root:?}") };
        let done =
            service.handle(Command::Signed { id: root.id.clone(), signatures: sign(&root) }).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        let node = service.node().await.expect("a network");
        assert_eq!(node.identity().device_id(), desk.device_id(), "the same identity");
        let state = node.state().await.expect("derives");
        assert!(state.is_admin(&desk.device_id()));
        assert!(!state.devices.contains_key(&nas.device_id()), "the admin named is revoked");
    }

    /// A recovery that cannot be what it says is refused before anything is
    /// signed: a device named that is not an admin, more than two named, or an
    /// admin naming nobody.
    #[tokio::test]
    async fn a_recovery_that_cannot_hold_is_refused_before_anything_is_signed() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (on_phone, _nas, _desk, _scratch) =
            two_admins_and(false, Arc::clone(&desk), None, Some(Arc::clone(&phone))).await;
        for revoke in [
            vec![by_name("phone")],
            vec![by_name("nas"), by_name("desk"), by_name("phone")],
            vec![by_name("nobody")],
        ] {
            let refused = on_phone
                .handle(Command::Recover { network: None, revoke, another_name: false })
                .await;
            assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");
        }

        let (on_desk, _nas, _desk, _scratch) = two_admins_and(false, desk, None, None).await;
        let refused = on_desk
            .handle(Command::Recover { network: None, revoke: Vec::new(), another_name: false })
            .await;
        assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");
        let state = on_desk.node().await.expect("a network").state().await.expect("derives");
        assert_eq!(state.devices.len(), 3, "nothing was signed or revoked");
    }

    /// **The history lists the founder's acts as the founder's**, newest first,
    /// with the admins' before them.
    #[tokio::test]
    async fn the_history_lists_who_did_what() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) = two_admins_and(false, desk, None, Some(phone)).await;
        let words = the_founders_words();
        let asked = service.handle(Command::AsFounder(Box::new(revoking_by_name("nas")))).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        let signatures = wanted
            .items
            .iter()
            .map(|item| words.signer().sign(&item.message).expect("signs"))
            .collect();
        let _root = service.handle(Command::Signed { id: wanted.id, signatures }).await;

        let listed = service.handle(Command::History { network: None, by: None }).await;
        let Outcome::History(history) = listed else { panic!("{listed:?}") };
        let first = history.entries.first().expect("an entry");
        assert!(first.by.is_none(), "the newest is the founder's: {first:?}");
        assert!(matches!(first.does, crate::control::Act::Revokes(_)));
        assert!(first.no_effect.is_none());
        assert!(
            history.entries.iter().any(|entry| matches!(entry.does, crate::control::Act::Founds))
        );
        assert!(!history.compacted, "nothing was compacted: the list starts at the founding");

        let founders = service
            .handle(Command::History { network: None, by: Some("founder".to_owned()) })
            .await;
        let Outcome::History(founders) = founders else { panic!("{founders:?}") };
        assert_eq!(
            founders.entries.len(),
            2,
            "only the founder's: desk's admission, and the revocation"
        );
    }

    /// **The founder's keys are replaced by the founder alone**, and the old
    /// words are nobody's afterwards.
    #[tokio::test]
    async fn the_founder_replaces_its_keys_and_the_old_words_sign_nothing_after() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, _nas, _desk, _scratch) = two_admins_and(false, desk, None, Some(phone)).await;
        let old = the_founders_words();
        let new = identity::founder::FounderKey::generate().expect("words");
        let sign = |key: &identity::founder::FounderKey,
                    wanted: &crate::control::SignaturesWanted|
         -> Vec<Vec<u8>> {
            wanted
                .items
                .iter()
                .map(|item| key.signer().sign(&item.message).expect("signs"))
                .collect()
        };

        let asked = service
            .handle(Command::ReplaceFounder {
                network: None,
                founder: crate::control::FounderPublic::of(&new.keys()),
            })
            .await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        assert_eq!(
            wanted.founder.as_ref().and_then(|founder| founder.keys().ok()),
            Some(old.keys()),
            "signed by the founder it replaces"
        );
        // No root is held yet, so the next one would name the new founder,
        // whose words are not here: the act is done, and no root is asked of
        // the old words, which would have to refuse it (found on a phone
        // founding a network alone, 2026-11-24).
        let done = service
            .handle(Command::Signed { id: wanted.id.clone(), signatures: sign(&old, &wanted) })
            .await;
        let Outcome::Reported(report) = done else { panic!("done, with no root asked: {done:?}") };
        assert!(
            report.note.as_deref().is_some_and(|note| note.contains("the founder's root")),
            "and it says the root waits: {:?}",
            report.note
        );

        let state = service.node().await.expect("a network").state().await.expect("derives");
        assert_eq!(state.params.founder, new.keys(), "the new keys are the founder's");

        let asked = service.handle(Command::AsFounder(Box::new(revoking_by_name("nas")))).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        assert_eq!(
            wanted.founder.as_ref().and_then(|founder| founder.keys().ok()),
            Some(new.keys()),
            "the founder asked for now is the new one"
        );
        let signatures = sign(&old, &wanted);
        let refused = service.handle(Command::Signed { id: wanted.id, signatures }).await;
        assert!(
            matches!(refused, Outcome::Failed { .. }),
            "the old words sign nothing: {refused:?}"
        );
    }

    /// Words that are not this network's founder's sign nothing it accepts.
    #[tokio::test]
    async fn another_networks_founder_signs_nothing_here() {
        let desk = Arc::new(NodeIdentity::generate().expect("generates"));
        let phone = Arc::new(NodeIdentity::generate().expect("generates"));
        let (service, nas, _desk, _scratch) = two_admins_and(false, desk, None, Some(phone)).await;
        let someone = identity::founder::FounderKey::generate().expect("words");

        let asked = service.handle(Command::AsFounder(Box::new(revoking_by_name("nas")))).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("{asked:?}") };
        let signatures: Vec<Vec<u8>> = wanted
            .items
            .iter()
            .map(|item| someone.signer().sign(&item.message).expect("signs"))
            .collect();
        let refused = service.handle(Command::Signed { id: wanted.id, signatures }).await;
        assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");
        let state = service.node().await.expect("a network").state().await.expect("derives");
        assert!(state.devices.contains_key(&nas.device_id()), "nothing was revoked");
    }

    /// Both, side by side, each answering about itself.
    #[tokio::test]
    async fn a_device_holds_two_networks_at_once() {
        let (service, _machine, _scratch) = two_networks().await;

        let held: Vec<String> =
            service.all().await.iter().map(|network| network.label().to_string()).collect();
        assert_eq!(held, vec!["casa", "lavoro"]);

        for name in ["casa", "lavoro"] {
            let network = service.named(&label(name)).await.expect("held");
            assert_eq!(network.label().to_string(), name);
        }
    }

    /// The suffixes differ, the prefixes differ, and the devices are unrelated.
    /// A fixture that shared any of them would not be two networks.
    #[tokio::test]
    async fn two_networks_share_nothing() {
        let (service, _machine, _scratch) = two_networks().await;

        let casa = service.named(&label("casa")).await.expect("held");
        let lavoro = service.named(&label("lavoro")).await.expect("held");

        let one = casa.node().state().await.expect("a network");
        let other = lavoro.node().state().await.expect("a network");

        assert_ne!(one.network, other.network);
        assert_ne!(one.params.ula, other.params.ula);
        assert_ne!(one.params.suffix, other.params.suffix);
        assert_ne!(casa.node().identity().device_id(), lavoro.node().identity().device_id());

        for device in one.devices.keys() {
            assert!(!other.devices.contains_key(&device), "neither roster holds the other's");
        }
    }

    /// Naming a network this device does not hold is a refusal that says so,
    /// rather than acting on whichever one happens to be there.
    #[tokio::test]
    async fn a_network_that_is_not_held_is_refused_by_name() {
        let (service, _machine, _scratch) = two_networks().await;

        let refusal = match service.named(&label("cliente")).await {
            Err(refusal) => refusal,
            Ok(_) => panic!("a network this device does not hold must not resolve"),
        };
        assert!(refusal.to_string().contains("cliente"), "{refusal}");
    }

    /// A command that names no network, on a device holding several, is refused
    /// with what the choices are. Picking one would be the daemon deciding
    /// something only the person can.
    #[tokio::test]
    async fn an_ambiguous_command_is_refused_with_the_choices() {
        let (service, _machine, _scratch) = two_networks().await;

        let refusal = match service.only().await {
            Err(refusal) => refusal,
            Ok(_) => panic!("more than one network could be meant, so none may be chosen"),
        };
        let said = refusal.to_string();
        assert!(said.contains("casa"), "{said}");
        assert!(said.contains("lavoro"), "{said}");

        match service.handle(Command::Up { network: None }).await {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("casa") && message.contains("lavoro"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// One network needs no naming, which is what keeps a device holding one
    /// exactly as simple as it was.
    #[tokio::test]
    async fn one_network_needs_no_naming() {
        let fixture = fixture(None).await;
        assert!(fixture.service.only().await.is_ok());
        assert!(fixture.service.bring_up(None).await.is_ok());
    }

    /// Naming a network this device does not hold is a mistake worth saying.
    /// Answering about every other network instead would let a person believe
    /// they had asked about one thing and read another.
    #[tokio::test]
    async fn a_reading_command_refuses_a_network_this_device_does_not_hold() {
        let (service, _machine, _scratch) = two_networks().await;

        for command in [
            Command::Peers { network: Some("cliente".to_owned()), after: None },
            Command::Address { network: Some("cliente".to_owned()) },
        ] {
            match service.handle(command).await {
                Outcome::Failed { message, .. } => {
                    assert!(message.contains("cliente"), "names what was asked for: {message}");
                }
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
    }

    /// Naming none is not a mistake for a command that reads: it describes them
    /// all, where `up` and `down` would refuse.
    #[tokio::test]
    async fn a_reading_command_with_no_network_named_describes_them_all() {
        let (service, _machine, _scratch) = two_networks().await;

        for command in [
            Command::Peers { network: None, after: None },
            Command::Address { network: None },
            Command::Status,
        ] {
            match service.handle(command).await {
                Outcome::Reported(report) => {
                    assert_eq!(report.networks.len(), 2, "both networks are covered");
                }
                other => panic!("a reading command is not ambiguous, got {other:?}"),
            }
        }

        // The same device, asked to act without naming one, is refused.
        match service.handle(Command::Up { network: None }).await {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("casa") && message.contains("lavoro"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// Interfaces a test can change while the daemon watches them.
    struct Moving(std::sync::Mutex<Vec<crate::connectivity::LocalInterface>>);

    impl crate::connectivity::Interfaces for Moving {
        fn list(&self) -> Vec<crate::connectivity::LocalInterface> {
            self.0.lock().expect("not poisoned").clone()
        }
    }

    fn wifi(index: u32, address: [u8; 4]) -> crate::connectivity::LocalInterface {
        crate::connectivity::LocalInterface {
            index,
            ipv4: vec![std::net::Ipv4Addr::from(address)],
            subnets: Vec::new(),
            gateways: Vec::new(),
            resolvers: Vec::new(),
            routes: Vec::new(),
            up: true,
            running: true,
            multicast: true,
            loopback: false,
        }
    }

    /// **A change of network reaches the connectivity layer at once**, before it
    /// has settled: a device that left Wi-Fi is unreachable until its layer
    /// stops waiting on the network it left (Android `VERIFICATION.md`, C3).
    #[tokio::test]
    async fn a_change_of_network_is_told_to_the_transport_at_once() {
        let watching = Arc::new(crate::connectivity::testing::Watching::new());
        let (service, _machine, _scratch) =
            two_networks_over(Arc::clone(&watching) as Arc<dyn Connectivity>).await;
        let interfaces = Arc::new(Moving(std::sync::Mutex::new(vec![wifi(3, [192, 168, 1, 5])])));
        let service =
            Arc::new(service.with_interfaces(
                Arc::clone(&interfaces) as Arc<dyn crate::connectivity::Interfaces>
            ));
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        let handed = watching.handed();
        let casa = handed.first().expect("a transport");
        assert_eq!(casa.moved(), 0, "nothing moved yet");

        let running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // Wi-Fi gone, mobile data in its place.
        *interfaces.0.lock().expect("not poisoned") = vec![wifi(17, [10, 64, 3, 9])];
        let within = crate::limits::NETWORK_CHECK + std::time::Duration::from_secs(2);
        let deadline = std::time::Instant::now() + within;
        while casa.moved() == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        running.abort();
        assert_eq!(casa.moved(), 1, "told once, within one check, not after it settled");
    }

    /// **This daemon's own tunnel appearing is no change of network.** Told as
    /// one, the layer stopped trusting the direct paths it had just found, and
    /// with no relay to fall back on the LAN was lost (`convesso-reach` 9.2).
    #[tokio::test]
    async fn the_daemons_own_tunnel_appearing_is_not_told() {
        let watching = Arc::new(crate::connectivity::testing::Watching::new());
        let (service, _machine, _scratch) =
            two_networks_over(Arc::clone(&watching) as Arc<dyn Connectivity>).await;
        let interfaces = Arc::new(Moving(std::sync::Mutex::new(vec![wifi(3, [192, 168, 1, 5])])));
        let service =
            Arc::new(service.with_interfaces(
                Arc::clone(&interfaces) as Arc<dyn crate::connectivity::Interfaces>
            ));
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        let handed = watching.handed();
        let casa = handed.first().expect("a transport");
        let adapter = service.own_adapters().await.into_iter().next().expect("casa's adapter");

        let running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // The tunnel shows up in the platform's list beside the Wi-Fi.
        interfaces.0.lock().expect("not poisoned").push(wifi(adapter, [100, 64, 0, 1]));
        tokio::time::sleep(crate::limits::NETWORK_CHECK + std::time::Duration::from_secs(2)).await;
        running.abort();
        assert_eq!(casa.moved(), 0, "the daemon's own adapter is not a network it moved to");
    }

    /// **A moment with no network at all is not told**: told then, the layer
    /// tries what cannot work and backs off. The next change, to a network that
    /// is there, is.
    #[tokio::test]
    async fn a_moment_with_no_network_is_not_told_and_the_next_is() {
        let watching = Arc::new(crate::connectivity::testing::Watching::new());
        let (service, _machine, _scratch) =
            two_networks_over(Arc::clone(&watching) as Arc<dyn Connectivity>).await;
        let interfaces = Arc::new(Moving(std::sync::Mutex::new(vec![wifi(3, [192, 168, 1, 5])])));
        let service =
            Arc::new(service.with_interfaces(
                Arc::clone(&interfaces) as Arc<dyn crate::connectivity::Interfaces>
            ));
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        let casa = watching.handed().into_iter().next().expect("a transport");
        let running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Wi-Fi gone, and nothing yet in its place.
        *interfaces.0.lock().expect("not poisoned") = Vec::new();
        service.interfaces_may_have_changed();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(casa.moved(), 0, "nothing to carry traffic: not told");

        // The mobile network appears.
        *interfaces.0.lock().expect("not poisoned") = vec![wifi(17, [10, 64, 3, 9])];
        service.interfaces_may_have_changed();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
        while casa.moved() == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        running.abort();
        assert_eq!(casa.moved(), 1, "told once, when there was a network to move to");
    }

    /// **Told by the platform, the change is seen at once**, not at the next
    /// check: Android says when its network changes.
    #[tokio::test]
    async fn a_change_the_platform_reports_is_told_at_once() {
        let watching = Arc::new(crate::connectivity::testing::Watching::new());
        let (service, _machine, _scratch) =
            two_networks_over(Arc::clone(&watching) as Arc<dyn Connectivity>).await;
        let interfaces = Arc::new(Moving(std::sync::Mutex::new(vec![wifi(3, [192, 168, 1, 5])])));
        let service =
            Arc::new(service.with_interfaces(
                Arc::clone(&interfaces) as Arc<dyn crate::connectivity::Interfaces>
            ));
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        let casa = watching.handed().into_iter().next().expect("a transport");

        let running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        // Just after a check, so the next one is a whole interval away.
        tokio::time::sleep(crate::limits::NETWORK_CHECK + std::time::Duration::from_millis(50))
            .await;
        *interfaces.0.lock().expect("not poisoned") = vec![wifi(17, [10, 64, 3, 9])];
        service.interfaces_may_have_changed();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
        while casa.moved() == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        running.abort();
        assert_eq!(casa.moved(), 1, "told within 300 ms of the platform saying so");
    }

    /// **A route the machine gains is a hole at once, and no change of network**
    /// (F-26): told by the platform that something changed, the daemon reads
    /// the routes, leaves casa's `10.11.0.0/16` to the VPN that now routes
    /// `10.0.0.0/8`, and tells no transport it moved.
    #[tokio::test]
    async fn a_route_gained_is_a_hole_at_once_and_not_a_move() {
        let watching = Arc::new(crate::connectivity::testing::Watching::new());
        let (service, _machine, _scratch) =
            two_networks_over(Arc::clone(&watching) as Arc<dyn Connectivity>).await;
        let interfaces = Arc::new(Moving(std::sync::Mutex::new(vec![wifi(3, [192, 168, 1, 5])])));
        let service =
            Arc::new(service.with_interfaces(
                Arc::clone(&interfaces) as Arc<dyn crate::connectivity::Interfaces>
            ));
        service.changes_are_notified();
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        let casa = watching.handed().into_iter().next().expect("a transport");
        let node = service.named(&label("casa")).await.expect("casa").node().clone();
        let running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(node.withheld().is_empty(), "nothing withheld yet");

        // The VPN comes up after the network did.
        let mut with_vpn = wifi(3, [192, 168, 1, 5]);
        with_vpn.routes = vec![crate::connectivity::Subnet {
            address: std::net::Ipv4Addr::new(10, 0, 0, 0),
            prefix_len: 8,
        }];
        *interfaces.0.lock().expect("not poisoned") = vec![with_vpn];
        service.interfaces_may_have_changed();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while node.withheld().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        running.abort();
        let holes = node.withheld();
        assert!(
            holes.iter().any(|hole| matches!(hole.why, crate::conflicts::Conflict::Route { .. })),
            "the VPN's route is a hole: {holes:?}"
        );
        assert_eq!(casa.moved(), 0, "and no transport was told it moved");
    }

    /// **Where changes are notified, the timer reads nothing**: a change the
    /// platform did not tell of is not seen by waiting.
    #[tokio::test]
    async fn where_changes_are_notified_the_timer_reads_nothing() {
        let watching = Arc::new(crate::connectivity::testing::Watching::new());
        let (service, _machine, _scratch) =
            two_networks_over(Arc::clone(&watching) as Arc<dyn Connectivity>).await;
        let interfaces = Arc::new(Moving(std::sync::Mutex::new(vec![wifi(3, [192, 168, 1, 5])])));
        let service =
            Arc::new(service.with_interfaces(
                Arc::clone(&interfaces) as Arc<dyn crate::connectivity::Interfaces>
            ));
        service.changes_are_notified();
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        let casa = watching.handed().into_iter().next().expect("a transport");
        let running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        *interfaces.0.lock().expect("not poisoned") = vec![wifi(17, [10, 64, 3, 9])];
        tokio::time::sleep(crate::limits::NETWORK_CHECK * 3).await;
        assert_eq!(casa.moved(), 0, "not read on the timer");

        service.interfaces_may_have_changed();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
        while casa.moved() == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        running.abort();
        assert_eq!(casa.moved(), 1, "read, and told, when the platform said so");
    }

    /// A path through any tunnel of this device is the machine's own traffic
    /// asked to travel over a tunnel the machine is carrying, so every network's
    /// connectivity layer is told what every tunnel carries — not only its own.
    #[tokio::test]
    async fn every_network_is_told_what_every_tunnel_of_this_device_carries() {
        let watching = Arc::new(crate::connectivity::testing::Watching::new());
        let (service, _machine, _scratch) =
            two_networks_over(Arc::clone(&watching) as Arc<dyn Connectivity>).await;

        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        service.bring_up(Some(&label("lavoro"))).await.expect("comes up");

        let handed = watching.handed();
        assert_eq!(handed.len(), 2, "one transport per network");
        for transport in &handed {
            let told: Vec<String> = transport.avoided().iter().map(ToString::to_string).collect();
            assert!(told.contains(&"fd11::/64".to_owned()), "casa's prefix: {told:?}");
            assert!(told.contains(&"fd22::/64".to_owned()), "lavoro's prefix: {told:?}");
            // Each network's own IPv4 address and its block, both told to both.
            for carried in ["10.11.0.1/32", "10.11.0.0/16", "10.22.0.1/32", "10.22.0.0/16"] {
                assert!(told.contains(&carried.to_owned()), "{carried}: {told:?}");
            }
        }

        // A tunnel that goes down takes what it carried with it: a path through
        // an adapter that no longer exists is an ordinary path again.
        service.take_down(Some(&label("casa"))).await.expect("goes down");
        let lavoro = watching.handed().into_iter().nth(1).expect("the second transport");
        let told: Vec<String> = lavoro.avoided().iter().map(ToString::to_string).collect();
        assert!(told.contains(&"fd22::/64".to_owned()), "{told:?}");
        assert!(!told.contains(&"fd11::/64".to_owned()), "casa is down: {told:?}");
    }

    /// Moving the block while the network is up moves this device's own
    /// address on the adapter with it, and the route, with nothing restarted.
    #[tokio::test]
    async fn moving_the_block_while_up_moves_the_address_on_the_adapter() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.reconcile().await;
        let ipv4 = || -> Vec<String> {
            let installed = fixture.machine.installed();
            installed
                .addresses
                .iter()
                .filter(|address| address.is_ipv4())
                .map(ToString::to_string)
                .chain(
                    installed
                        .routes
                        .iter()
                        .filter(|route| route.ipv4_block().is_some())
                        .map(crate::routes::Route::prefix_text),
                )
                .collect()
        };
        assert_eq!(ipv4(), ["100.64.0.1", "100.64.0.0/10"]);

        let moved = fixture
            .service
            .handle(Command::SetIpv4Block { network: None, block: "10.77.0.0/24".to_owned() })
            .await;
        assert!(matches!(moved, Outcome::Reported(_)), "{moved:?}");
        fixture.service.reconcile().await;
        assert_eq!(ipv4(), ["10.77.0.1", "10.77.0.0/24"]);
    }

    /// A block excluded on this device is a hole in the route and the reason a
    /// peer in it is withheld; included again, the block is routed whole. For
    /// everyone, it is a signed parameter.
    #[tokio::test]
    async fn a_block_excluded_here_or_everywhere_is_a_hole_in_the_route() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        let route = |block: &str, include: bool, everywhere: bool| Command::Route {
            network: None,
            block: block.to_owned(),
            include,
            everywhere,
        };
        let ipv4 = || {
            let mut routes: Vec<String> = fixture
                .machine
                .installed()
                .routes
                .iter()
                .filter(|route| route.ipv4_block().is_some())
                .map(crate::routes::Route::prefix_text)
                .collect();
            routes.sort();
            routes
        };
        fixture.service.reconcile().await;
        assert_eq!(ipv4(), ["100.64.0.0/10"]);

        let excluded = fixture.service.handle(route("100.64.0.0/11", false, false)).await;
        assert!(matches!(excluded, Outcome::Reported(_)), "{excluded:?}");
        assert_eq!(ipv4(), ["100.96.0.0/11"], "the half that is not excluded");
        let node = fixture.service.node().await.expect("a network");
        assert_eq!(
            crate::conflicts::withheld_by(&node.withheld(), std::net::Ipv4Addr::new(100, 64, 0, 1)),
            Some(&crate::conflicts::Conflict::Excluded { everywhere: false })
        );
        let again = fixture.service.handle(route("100.64.0.0/11", false, false)).await;
        assert!(matches!(again, Outcome::Declined { .. } | Outcome::Failed { .. }), "{again:?}");

        let included = fixture.service.handle(route("100.64.0.0/11", true, false)).await;
        assert!(matches!(included, Outcome::Reported(_)), "{included:?}");
        assert_eq!(ipv4(), ["100.64.0.0/10"]);

        let outside = fixture.service.handle(route("192.168.1.0/24", false, false)).await;
        assert!(
            matches!(outside, Outcome::Declined { .. } | Outcome::Failed { .. }),
            "{outside:?}"
        );

        let signed = fixture.service.handle(route("100.64.9.0/24", false, true)).await;
        assert!(matches!(signed, Outcome::Reported(_)), "{signed:?}");
        let state = node.state().await.expect("derives");
        assert_eq!(state.params.excluded, vec!["100.64.9.0/24".parse().expect("a block")]);
        fixture.service.reconcile().await;
        assert!(!ipv4().contains(&"100.64.0.0/10".to_owned()), "split around it: {:?}", ipv4());
    }

    /// Two networks in one block would answer for the same addresses: bringing
    /// the second up names the first and asks for it down, and installs
    /// nothing; with the first down it comes up.
    #[tokio::test]
    async fn a_network_overlapping_one_up_is_refused_naming_it() {
        let (service, machine, _scratch) = two_networks().await;
        let moved = service
            .handle(Command::SetIpv4Block {
                network: Some("lavoro".to_owned()),
                block: "10.11.0.0/16".to_owned(),
            })
            .await;
        assert!(matches!(moved, Outcome::Reported(_)), "{moved:?}");
        // Signing it brought `lavoro` up to carry it.
        service.take_down(Some(&label("lavoro"))).await.expect("goes down");

        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        let before = machine.installed();
        let refused = service.bring_up(Some(&label("lavoro"))).await.expect_err("overlaps");
        let said = refused.to_string();
        assert!(said.contains("`casa`") && said.contains("peerfectly down casa"), "{said}");
        assert_eq!(machine.installed().adapters, before.adapters, "nothing installed");

        service.take_down(Some(&label("casa"))).await.expect("goes down");
        service.bring_up(Some(&label("lavoro"))).await.expect("alone, it comes up");
    }

    /// The whole point of the change, as a person meets it.
    #[tokio::test]
    async fn taking_one_network_down_leaves_the_other_up() {
        let (service, machine, _scratch) = two_networks().await;

        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        service.bring_up(Some(&label("lavoro"))).await.expect("comes up");

        let casa = service.named(&label("casa")).await.expect("held");
        let lavoro = service.named(&label("lavoro")).await.expect("held");
        assert_eq!(casa.tunnel().await, Tunnel::Up);
        assert_eq!(lavoro.tunnel().await, Tunnel::Up);

        service.take_down(Some(&label("casa"))).await.expect("goes down");

        assert_eq!(casa.tunnel().await, Tunnel::Down);
        assert_eq!(
            lavoro.tunnel().await,
            Tunnel::Up,
            "switching off one network must not switch off another"
        );

        // And on the machine itself: one of everything left, all of it the
        // network that is still up. The tunnel flag agreeing while the adapter,
        // the address, the route or the rule had gone would be the daemon
        // believing something the machine does not.
        let installed = machine.installed();
        assert_eq!(installed.adapters.len(), 1, "one adapter left: {installed:?}");
        assert_eq!(
            installed.addresses.iter().filter(|held| held.is_ipv6()).count(),
            1,
            "one IPv6 address left"
        );
        assert!(
            installed.addresses.iter().filter(|held| held.is_ipv4()).count() <= 1,
            "and at most its IPv4 address beside it"
        );
        assert_eq!(
            installed.routes.iter().filter(|route| route.prefix().is_some()).count(),
            1,
            "one prefix route left"
        );
        assert!(
            installed.routes.iter().all(|route| route.ipv4_block().is_none_or(|(address, _)| {
                !"10.11.0.0/16"
                    .parse::<roster::types::Ipv4Range>()
                    .unwrap()
                    .contains(address.octets())
            })),
            "and nothing of casa's block: {installed:?}"
        );
        assert_eq!(installed.rules.len(), 1, "one rule left");

        assert!(!casa.is_driving().await, "the loops of the network that went down are stopped");
        assert!(lavoro.is_driving().await, "and the other network is still being driven");

        let left = installed.rules.first().expect("one rule");
        assert_eq!(left.network(), "lavoro", "and it belongs to the network still up");
        assert_eq!(
            left.nameserver(),
            installed.addresses.first().copied().expect("one address"),
            "pointing at an address the machine still holds"
        );
    }

    /// A rule points at its own network's address, which exists exactly while
    /// that network is up.
    #[tokio::test]
    async fn each_rule_points_at_its_own_networks_address() {
        let (service, machine, _scratch) = two_networks().await;

        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        service.bring_up(Some(&label("lavoro"))).await.expect("comes up");

        let installed = machine.installed();
        assert_eq!(installed.rules.len(), 2);
        for rule in &installed.rules {
            assert!(
                installed.addresses.contains(&rule.nameserver().into()),
                "a rule pointing at an address nothing holds answers nothing: {rule:?}"
            );
        }

        let addresses: Vec<_> = installed.addresses.clone();
        assert_ne!(addresses.first(), addresses.get(1), "two networks, two addresses");
        assert_ne!(
            installed.rules.first().map(crate::rule::Rule::suffix),
            installed.rules.get(1).map(crate::rule::Rule::suffix),
            "and two suffixes"
        );
    }

    /// Acquiring a network while another is running disturbs nothing.
    #[tokio::test]
    async fn acquiring_a_network_leaves_the_others_alone() {
        let (service, _machine, scratch) = two_networks().await;
        service.bring_up(Some(&label("casa"))).await.expect("comes up");

        let outcome = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "cliente".to_owned(),
                name: "nas".to_owned(),
                suffix: "cliente.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;
        assert!(matches!(outcome, Outcome::Reported(_)), "founding a third: {outcome:?}");

        let casa = service.named(&label("casa")).await.expect("still held");
        assert_eq!(casa.tunnel().await, Tunnel::Up, "the network that was up is still up");
        assert_eq!(service.all().await.len(), 3, "and the new one joined the others");

        // On disk as well as in memory, under its own directory.
        let home = Home::under(scratch.path());
        assert!(home.survey().expect("lists").holding(&label("cliente")).is_some());
    }

    /// Keys belong to a network, so a daemon holding none holds none.
    ///
    /// An identity created at startup would be the one thing every network this
    /// device later joined had in common — which is exactly what the separate
    /// identities exist to prevent, arrived at before any network existed.
    #[tokio::test]
    async fn a_daemon_holding_nothing_holds_no_keys() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");

        let service = Service::over(
            home,
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("a home that holds nothing is not a failure");

        assert!(!service.has_network().await);
        assert!(service.broken().await.is_empty());

        // Nothing was written at all. Not an empty identity, not a placeholder.
        let mut under_networks =
            std::fs::read_dir(Home::under(scratch.path()).networks()).expect("lists");
        assert!(under_networks.next().is_none(), "a daemon holding nothing writes nothing");
    }

    /// A chosen IPv4 range is written into the signed parameters; no range
    /// writes a `/16` drawn in the shared space; the default by name leaves the
    /// key out; a range that is not allowed is refused with nothing signed.
    #[tokio::test]
    async fn founding_writes_a_chosen_ipv4_range_and_leaves_the_default_unwritten() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");
        let service = Service::holding(
            home,
            Vec::new(),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        );

        let found = |label: &str, range: Option<&str>| Command::Found {
            founder: crate::control::FounderPublic::of(
                &roster::types::FounderKeys::held_by_nobody(),
            ),
            label: label.to_owned(),
            name: "nas".to_owned(),
            suffix: format!("{label}.internal"),
            relay: None,
            ipv4_range: range.map(str::to_owned),
            devices: None,
            window_days: None,
        };

        for (label, range, expected) in [
            ("scelto", Some("10.42.0.0/16"), Some("10.42.0.0/16")),
            ("nominato", Some("100.64.0.0/10"), None),
        ] {
            let outcome = service.handle(found(label, range)).await;
            assert!(matches!(outcome, Outcome::Reported(_)), "founding {label}: {outcome:?}");
            let network = service.named(&Label::new(label).unwrap()).await.expect("held");
            let state = network.node().state().await.expect("a network");
            assert_eq!(
                state.params.ipv4.map(|range| range.to_string()),
                expected.map(str::to_owned),
                "{label}"
            );
        }
        // Proposed: a `/16` overlapping neither network above. The second holds
        // the whole shared space, so it is drawn in the next pool.
        let outcome = service.handle(found("proposto", None)).await;
        assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");
        let network = service.named(&Label::new("proposto").unwrap()).await.expect("held");
        let block = network.node().state().await.expect("a network").params.ipv4_range();
        assert_eq!(block.prefix_len(), 16, "{block}");
        assert!(!roster::types::Ipv4Range::DEFAULT.contains(block.address()), "{block}");
        assert_eq!(block.address()[0], 10, "{block}");
        assert!(!block.contains([10, 42, 0, 0]), "{block}");

        let outcome = service.handle(found("pubblico", Some("8.8.8.0/24"))).await;
        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("8.8.8.0/24"), "the refusal names the range: {message}");
                assert!(message.contains("Nothing was signed"), "{message}");
            }
            other => panic!("a public range must be refused, got {other:?}"),
        }
        assert!(
            service.named(&Label::new("pubblico").unwrap()).await.is_err(),
            "no network was founded"
        );
        assert_eq!(service.all().await.len(), 3);
    }

    /// Founding twice on one device gives two networks with different prefixes.
    ///
    /// The prefix is seeded from the founding device's identity. With one
    /// identity per machine the two would be **the same** — a guaranteed
    /// collision on the one machine that is in both, and the reason the identity
    /// moved into the network's own directory.
    #[tokio::test]
    async fn two_networks_founded_here_do_not_share_a_prefix() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");

        let service = Service::holding(
            home,
            Vec::new(),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        );

        for name in ["casa", "lavoro"] {
            let outcome = service
                .handle(Command::Found {
                    founder: crate::control::FounderPublic::of(
                        &roster::types::FounderKeys::held_by_nobody(),
                    ),
                    label: name.to_owned(),
                    name: "nas".to_owned(),
                    suffix: format!("{name}.internal"),
                    relay: None,
                    ipv4_range: None,
                    devices: None,
                    window_days: None,
                })
                .await;
            assert!(matches!(outcome, Outcome::Reported(_)), "founding {name}: {outcome:?}");
        }

        let casa = service.named(&label("casa")).await.expect("held");
        let lavoro = service.named(&label("lavoro")).await.expect("held");

        let one = casa.node().state().await.expect("a network");
        let other = lavoro.node().state().await.expect("a network");
        assert_ne!(one.params.ula, other.params.ula, "the prefixes must differ");
        assert_ne!(
            casa.node().identity().device_id(),
            lavoro.node().identity().device_id(),
            "because the identities do"
        );
    }

    /// An identity that will not open stops its own network and no other.
    ///
    /// Stopping the daemon would mean one unreadable folder taking the rest of a
    /// person's networks off the air, and replacing the identity would make this
    /// a different device in a network whose roster would load regardless.
    #[tokio::test]
    async fn an_unreadable_identity_stops_one_network_and_no_other() {
        let (service, _machine, scratch) = two_networks().await;
        drop(service);

        let home = Home::under(scratch.path());
        let casa = home.paths_for(&label("casa"));
        let before = std::fs::read(casa.identity()).expect("an identity was written");
        std::fs::write(casa.identity(), b"this will not unseal").expect("writes");

        let service = Service::over(
            home,
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("a daemon with one bad network still starts");

        let broken = service.broken().await;
        assert_eq!(broken.len(), 1, "one network could not be carried: {broken:?}");
        assert_eq!(broken.first().expect("one").label, "casa");

        assert!(service.named(&label("casa")).await.is_err(), "and it is not held");
        let lavoro = service.named(&label("lavoro")).await.expect("the other still is");
        service.bring_up(Some(&label("lavoro"))).await.expect("and still comes up");
        assert_eq!(lavoro.tunnel().await, Tunnel::Up);

        assert_eq!(
            std::fs::read(Home::under(scratch.path()).paths_for(&label("casa")).identity())
                .expect("still there"),
            b"this will not unseal".to_vec(),
            "the identity is left exactly as it was, not replaced"
        );
        assert_ne!(before, b"this will not unseal".to_vec());
    }

    /// One icon, several networks: it says something is on when something is.
    ///
    /// Reading the only network would answer "down" on a device holding two that
    /// are both carrying traffic, and an icon that says the network is off while
    /// it is on is worse than no icon at all.
    #[tokio::test]
    async fn the_tray_says_up_when_any_network_is_up() {
        let (service, _machine, _scratch) = two_networks().await;

        assert_eq!(service.anything_up().await, Tunnel::Down, "nothing is up yet");

        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        assert_eq!(
            service.anything_up().await,
            Tunnel::Up,
            "one network carrying traffic is something being on"
        );

        service.bring_up(Some(&label("lavoro"))).await.expect("comes up");
        service.take_down(Some(&label("casa"))).await.expect("goes down");
        assert_eq!(service.anything_up().await, Tunnel::Up, "and so is the other one");

        service.take_down(Some(&label("lavoro"))).await.expect("goes down");
        assert_eq!(service.anything_up().await, Tunnel::Down, "only now is it off");
    }

    /// Inviting a device names the network it is invited into.
    #[tokio::test]
    async fn inviting_on_a_device_holding_several_networks_names_one() {
        let (service, _machine, _scratch) = two_networks().await;
        let inviting = |network: Option<&str>| Command::Invite {
            network: network.map(str::to_owned),
            name: "laptop".to_owned(),
            admin: false,
            light: false,
            groups: Vec::new(),
            ipv4: None,
            minutes: None,
        };

        // With no network named and more than one held, the daemon refuses with
        // the choices rather than inviting into whichever it finds first.
        let outcome = service.handle(inviting(None)).await;
        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(message.contains("casa") && message.contains("lavoro"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // Named, it gets past the choice and fails on the relay instead — which
        // is the next thing wrong with it, and proof the network resolved.
        let outcome = service.handle(inviting(Some("casa"))).await;
        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(
                    !message.contains("which network") && message.contains("no relay"),
                    "the network was chosen, so the refusal is about its relay: {message}"
                );
            }
            other => panic!("expected a refusal about the relay, got {other:?}"),
        }
    }

    /// A member of one network cannot reach a member of another, and five
    /// separate things stop it.
    ///
    /// Each was decided for its own reason and none of them was decided for
    /// this, which is the good kind of redundancy — and exactly the kind that
    /// erodes when somebody adds a convenience that looks local. Named here so
    /// that removing any one of them fails against something.
    #[tokio::test]
    async fn nothing_crosses_between_two_networks_on_one_device() {
        let (service, machine, _scratch) = two_networks().await;
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        service.bring_up(Some(&label("lavoro"))).await.expect("comes up");

        let casa = service.named(&label("casa")).await.expect("held");
        let lavoro = service.named(&label("lavoro")).await.expect("held");
        let here = casa.node().state().await.expect("a network");
        let there = lavoro.node().state().await.expect("a network");

        // 1. A name under the other network's suffix does not reach this
        //    resolver: the rules claim suffixes that do not overlap.
        assert!(
            !crate::rule::overlapping(&here.params.suffix, &there.params.suffix),
            "one resolver would answer for the other's devices"
        );

        // 2. A destination outside this network's prefix is not carried.
        let theirs = tunnel::address_of(
            &lavoro.node().identity().device_id(),
            &Prefix::from_parameter(&there.params.ula).expect("usable"),
        );
        let ours = Prefix::from_parameter(&here.params.ula).expect("usable");
        assert!(!ours.contains(theirs), "the other network's address is off this one's prefix");

        // 3. A key that names nobody in this roster is a stranger to it.
        assert!(
            !here.devices.contains_key(&lavoro.node().identity().device_id()),
            "the other network's device is not a member of this one"
        );

        // 4. An operation carrying another network's identifier is refused.
        assert_ne!(here.network, there.network);

        // 5. And a source outside the prefix is refused where it arrives, which
        //    is the defence that holds even if something upstream forwarded.
        let packet = a_packet_from(theirs);
        let verdict = casa.node().gateway().inbound(lavoro.node().identity().device_id(), &packet);
        assert!(
            verdict.await.is_ok_and(|outcome| !outcome.is_accepted()),
            "a packet whose source belongs to another network is refused"
        );

        // And on the machine: two prefix routes, each for its own prefix,
        // neither covering the other.
        let routes: Vec<crate::routes::Route> = machine
            .installed()
            .routes
            .into_iter()
            .filter(|route| route.prefix().is_some())
            .collect();
        assert_eq!(routes.len(), 2);
        assert_ne!(
            routes.first().map(crate::routes::Route::prefix_text),
            routes.get(1).map(crate::routes::Route::prefix_text),
            "two networks, two prefixes, and no route between them"
        );
    }

    /// A packet that is well-formed enough to be judged, from a given source.
    fn a_packet_from(source: Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![0u8; 48];
        // Version 6 in the top nibble; the rest of the header may be zero, since
        // what is under test is the source check and it happens before anything
        // else is read.
        if let Some(first) = packet.first_mut() {
            *first = 0x60;
        }
        let at = tunnel::limits::SOURCE_OFFSET;
        if let Some(slot) = packet.get_mut(at..at.saturating_add(16)) {
            slot.copy_from_slice(&source.octets());
        }
        packet
    }

    /// Neither roster learns of the other, however long both run.
    #[tokio::test]
    async fn neither_roster_learns_of_the_other() {
        let (service, _machine, _scratch) = two_networks().await;
        service.bring_up(Some(&label("casa"))).await.expect("comes up");
        service.bring_up(Some(&label("lavoro"))).await.expect("comes up");

        let casa = service.named(&label("casa")).await.expect("held");
        let lavoro = service.named(&label("lavoro")).await.expect("held");

        // Both are driven, so anything that was going to cross has had its
        // chance to.
        assert!(casa.is_driving().await && lavoro.is_driving().await);

        let here = casa.node().state().await.expect("a network");
        let there = lavoro.node().state().await.expect("a network");

        for device in there.devices.keys() {
            assert!(!here.devices.contains_key(&device), "a device crossed");
        }
        for device in here.devices.keys() {
            assert!(!there.devices.contains_key(&device), "a device crossed the other way");
        }
        assert_ne!(here.params.ula, there.params.ula, "nor a parameter");
        assert_ne!(here.params.suffix, there.params.suffix);

        // No session either: each node holds sessions with its own members, and
        // neither has one with the other's device.
        assert!(!casa.node().has_session(&lavoro.node().identity().device_id()).await);
        assert!(!lavoro.node().has_session(&casa.node().identity().device_id()).await);
    }

    /// Every network, named, with whether it is up.
    #[tokio::test]
    async fn the_report_covers_every_network() {
        let (service, _machine, _scratch) = two_networks().await;
        service.bring_up(Some(&label("casa"))).await.expect("comes up");

        let report = service.report().await;
        assert!(report.holds_a_network());
        assert_eq!(report.networks.len(), 2);

        let shown = report.to_string();
        assert!(shown.contains("casa"), "{shown}");
        assert!(shown.contains("lavoro"), "{shown}");

        let casa = report.networks.iter().find(|one| one.label == "casa").expect("reported");
        let lavoro = report.networks.iter().find(|one| one.label == "lavoro").expect("reported");
        assert_eq!(casa.tunnel, Tunnel::Up);
        assert_eq!(lavoro.tunnel, Tunnel::Down, "and which is up is said per network");

        // Each describes its own network and no other.
        assert_ne!(casa.address, lavoro.address);
    }

    /// **An act is logged with who asked, its word, the network and the kind of
    /// outcome — refused ones too.** A read is not an act: a tray asks one every
    /// two seconds.
    #[tokio::test]
    async fn an_act_is_logged_with_who_asked_and_the_outcome() {
        let (service, _machine, _scratch) = two_networks().await;
        let (lines, _guard) = crate::logging::captured::capture();

        service.handle(Command::Up { network: Some("casa".to_owned()) }).await;
        let bob = crate::control::Caller::Identified {
            name: "bob".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };
        service.handle_for(&bob, Command::Down { network: Some("casa".to_owned()) }).await;
        service.handle(Command::Status).await;

        let asked: Vec<String> =
            lines.all().into_iter().filter(|line| line.contains("message=asked")).collect();
        let [up, down] = asked.as_slice() else { panic!("two acts, no read: {asked:?}") };
        for field in ["act=\"up\"", "network=\"casa\"", "outcome=\"done\""] {
            assert!(up.contains(field), "{field} in {up}");
        }
        for field in ["who=\"bob\"", "act=\"down\"", "outcome=\"not allowed\""] {
            assert!(down.contains(field), "{field} in {down}");
        }
    }

    /// **One prompt away is offered stopping, and still refused it.** The offer
    /// is for a tray that is never elevated; what decides is the caller's token.
    #[tokio::test]
    async fn one_prompt_away_is_offered_stopping_and_still_refused_it() {
        let (service, _machine, _scratch) = two_networks().await;
        let unelevated = crate::control::Caller::Identified {
            name: "S-1-5-21-admin".to_owned(),
            privileged: false,
            could_be_privileged: true,
        };

        let Outcome::Reported(report) = service.handle_for(&unelevated, Command::Status).await
        else {
            panic!("a report")
        };
        assert!(!report.may_stop_the_daemon, "not now");
        assert!(report.could_stop_the_daemon, "but after the prompt");

        let refused = service.handle_for(&unelevated, Command::Stop).await;
        assert!(matches!(refused, Outcome::NotAllowed { .. }), "{refused:?}");
        assert!(!service.is_stopping().await, "and nothing stopped");
    }

    /// **A fault is logged once, with its network, subsystem and cause, and an
    /// identifier in it reaches the log as a prefix.** A repeat renews the
    /// problem without a second line.
    #[tokio::test]
    async fn a_fault_is_logged_once_and_a_repeat_renews_it() {
        let (service, _machine, _scratch) = two_networks().await;
        let casa = service.named(&label("casa")).await.expect("held");
        let (lines, _guard) = crate::logging::captured::capture();

        let id = "3d4e5f6a7b8c9d0e".repeat(4);
        let cause = format!("DeviceId({id}): the relay would not answer");
        casa.node().record(crate::node::Severity::Problem, "transport", &cause).await;
        let first = casa.node().fault().await.expect("kept").at;
        casa.node().record(crate::node::Severity::Problem, "transport", &cause).await;

        let faults: Vec<String> =
            lines.all().into_iter().filter(|line| line.contains("message=fault")).collect();
        let [fault] = faults.as_slice() else { panic!("logged once: {faults:?}") };
        for field in ["network=casa", "subsystem=\"transport\"", "the relay would not answer"] {
            assert!(fault.contains(field), "{field} in {fault}");
        }
        assert!(!fault.contains(&id), "a full identifier reached the log: {fault}");
        assert!(casa.node().fault().await.expect("kept").at >= first, "renewed");
    }

    /// **An event is logged once and is never the network's problem**: a peer
    /// switching off, or an application sending to a device that is off for as
    /// long as it likes. A problem still is.
    #[tokio::test]
    async fn an_event_is_logged_once_and_is_never_the_problem() {
        use crate::node::Severity;

        let (service, _machine, _scratch) = two_networks().await;
        let casa = service.named(&label("casa")).await.expect("held");
        let (lines, _guard) = crate::logging::captured::capture();
        let problem_of = |report: &crate::control::Report| {
            report
                .networks
                .iter()
                .find(|one| one.label == "casa")
                .and_then(|one| one.problem.clone())
        };

        for _ in 0..50 {
            casa.node().record(Severity::Event, "tunnel", "no session for fd01::9").await;
        }
        casa.node().record(Severity::Event, "session", "the peer closed the session").await;

        let events: Vec<String> =
            lines.all().into_iter().filter(|line| line.contains("message=event")).collect();
        assert_eq!(2, events.len(), "each logged once, at the level of an event: {events:?}");
        assert!(lines.all().iter().all(|line| !line.contains("message=fault")), "and no fault");
        assert!(casa.node().fault().await.is_none(), "an event is not the latest problem");
        assert!(casa.node().event().await.is_some(), "it is kept only as the latest event");
        assert_eq!(None, problem_of(&service.report().await), "so the network shows none");

        casa.node().record(Severity::Problem, "routes", "the routes could not be installed").await;
        let shown = problem_of(&service.report().await).expect("a problem is shown");
        assert_eq!("routes", shown.subsystem);
    }

    /// A fault in one network is not shown against another. Gathering them would
    /// attribute one network's trouble to a network that is working.
    #[tokio::test]
    async fn a_fault_belongs_to_the_network_it_happened_in() {
        let (service, _machine, _scratch) = two_networks().await;

        let casa = service.named(&label("casa")).await.expect("held");
        casa.node()
            .record(crate::node::Severity::Problem, "transport", "the relay would not answer")
            .await;

        let report = service.report().await;
        let shown_in = |label: &str| {
            report
                .networks
                .iter()
                .find(|one| one.label == label)
                .map(|one| usize::from(one.problem.is_some()))
                .expect("reported")
        };

        assert_eq!(shown_in("casa"), 1, "where it happened");
        assert_eq!(shown_in("lavoro"), 0, "and nowhere else");
    }

    /// A device holding none says so, in the words it already used, and
    /// describes no network at all.
    #[tokio::test]
    async fn a_device_holding_no_network_describes_none() {
        let (service, _machine, _scratch) = unjoined().await;

        let report = service.report().await;
        assert!(!report.holds_a_network());
        assert!(report.networks.is_empty());
        assert!(
            report.note.as_ref().is_some_and(|note| note.contains("no network")),
            "{:?}",
            report.note
        );
    }

    /// A directory that could not be carried is reported rather than omitted,
    /// and the networks that were carried are unaffected.
    #[tokio::test]
    async fn a_network_that_could_not_be_carried_is_named_in_the_report() {
        let (service, _machine, scratch) = two_networks().await;
        drop(service);

        let home = Home::under(scratch.path());
        std::fs::write(home.paths_for(&label("casa")).identity(), b"will not unseal")
            .expect("writes");

        let service = Service::over(
            home,
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("starts");

        let report = service.report().await;
        assert_eq!(report.networks.len(), 1, "the one that could be carried");
        assert_eq!(report.unusable.len(), 1, "and the one that could not, said out loud");
        assert_eq!(report.unusable.first().expect("one").label, "casa");
        assert!(report.to_string().contains("casa"), "{report}");
    }

    /// Nothing the daemon keeps says that a device in one network is a device in
    /// another. Such a record, on a stolen machine, hands over the map that
    /// separate identities exist to deny.
    #[tokio::test]
    async fn nothing_links_a_device_across_networks() {
        let (service, _machine, scratch) = two_networks().await;

        let casa = service.named(&label("casa")).await.expect("held");
        let lavoro = service.named(&label("lavoro")).await.expect("held");
        let theirs = lavoro.node().identity().device_id();

        // Not in the other network's derived state.
        let state = casa.node().state().await.expect("a network");
        assert!(!state.devices.contains_key(&theirs));

        // Not in anything written beside it either.
        let hex = theirs.to_hex();
        let directory = Home::under(scratch.path()).paths_for(&label("casa"));
        for file in [directory.record(), directory.roster(), directory.identity()] {
            let Ok(bytes) = std::fs::read(&file) else { continue };
            let written = String::from_utf8_lossy(&bytes);
            assert!(
                !written.contains(&hex) && !written.contains("lavoro"),
                "{} must say nothing about the other network",
                file.display()
            );
        }
    }

    /// A device that already held a network keeps it, its keys and its roster.
    ///
    /// The whole risk of this change, as an existing machine meets it: a daemon
    /// that surveyed the new layout and found nothing would be a daemon whose
    /// owner's network had silently vanished.
    #[tokio::test]
    async fn a_network_in_the_old_shape_is_adopted_with_its_keys_and_its_roster() {
        use roster::sign::sign_operation;
        use roster::types::{NetworkParams, OperationBody, OperationCore, Role};

        let scratch = tempfile::tempdir().expect("a scratch directory");

        // The old layout: everything in the root, because the root was the
        // network's directory.
        let old = Paths::under(scratch.path());
        old.create().expect("creates");

        let founder = Arc::new(NodeIdentity::generate().expect("generates"));
        let was = founder.device_id();
        identity::store::save(&founder, &old.identity()).expect("seals");

        let params = NetworkParams::new(
            roster::types::FounderKeys::held_by_nobody(),
            vec![0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            "casa.internal",
            2_592_000,
        )
        .expect("valid");
        let genesis = OperationCore::new(
            1,
            founder.signing_key().algorithm(),
            OperationBody::CreateNetwork {
                device: founder.device_spec("nas", Role::Admin, vec![]).expect("spec"),
                params,
            },
            vec![],
            founder.signing_key().key_id(),
            NetworkId::from_bytes([0; 32]),
        )
        .expect("well-formed");
        let bytes = sign_operation(&genesis, founder.signer()).expect("signs");
        Log::at(old.roster()).append(&bytes).expect("writes");

        // Moved into its own directory, and not carried: this machine never
        // vouched for it, and nothing is trusted for being there.
        let starting = || {
            Service::over(
                Home::under(scratch.path()),
                Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
                Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
                Arc::new(Names::new()) as Arc<dyn Resolving>,
            )
            .expect("starts")
        };
        let first = starting();
        assert!(first.all().await.is_empty(), "not carried before a person vouches for it");
        drop(first);
        Service::vouch(
            &Home::under(scratch.path()),
            &Label::new("casa").expect("valid"),
            &crate::keys::PlatformKeys,
        )
        .expect("a person vouches for it");
        let service = starting();

        assert!(
            service.broken().await.is_empty(),
            "nothing was lost: {:?}",
            service.broken().await
        );
        let held = service.all().await;
        assert_eq!(held.len(), 1, "the network it had, and only that");

        let network = held.first().expect("one");
        assert_eq!(network.label().to_string(), "casa", "named from its own suffix");
        assert_eq!(
            network.node().identity().device_id(),
            was,
            "the identity is moved, never regenerated — new keys would make this a different \
             device in a network whose roster would load regardless"
        );

        let state = network.node().state().await.expect("a network");
        assert_eq!(state.params.suffix, "casa.internal", "and the roster came with it");

        // The old layout is gone rather than left as a second copy.
        assert!(!old.roster().exists(), "nothing is left in the root to be found twice");
        assert!(!old.identity().exists());

        // And a second start changes nothing.
        drop(service);
        let again = Service::over(
            Home::under(scratch.path()),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("starts again");
        assert_eq!(again.all().await.len(), 1, "adoption happens once");
        assert_eq!(again.all().await.first().expect("one").node().identity().device_id(), was);
    }

    /// The network's name and the device's name are different things and go to
    /// different places: one names the folder, the other is signed into the
    /// roster for every other member to see.
    #[tokio::test]
    async fn the_network_is_named_here_and_the_device_is_named_in_the_roster() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        home.create().expect("creates");

        let service = Service::holding(
            home,
            Vec::new(),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        );

        service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "casa".to_owned(),
                name: "nas".to_owned(),
                suffix: "casa.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;

        let network = service.named(&label("casa")).await.expect("held under its own name");
        assert!(
            network.paths.root().ends_with("casa"),
            "the network's name is the folder: {:?}",
            network.paths.root()
        );

        let state = network.node().state().await.expect("a network");
        let named: Vec<String> = state.devices.values().map(|device| device.name.clone()).collect();
        assert_eq!(named, vec!["nas"], "and the device's name is what the roster carries");

        // Neither name is the other's, and the label reaches no roster.
        assert!(!named.iter().any(|name| name == "casa"));
    }

    /// A suffix beneath one already held is refused, naming what holds it.
    #[tokio::test]
    async fn an_overlapping_suffix_is_refused_by_name() {
        let (service, _machine, _scratch) = two_networks().await;

        for overlapping in ["casa.internal", "ufficio.casa.internal", "internal"] {
            let outcome = service
                .handle(Command::Found {
                    founder: crate::control::FounderPublic::of(
                        &roster::types::FounderKeys::held_by_nobody(),
                    ),
                    label: "terza".to_owned(),
                    name: "nas".to_owned(),
                    suffix: overlapping.to_owned(),
                    relay: None,
                    ipv4_range: None,
                    devices: None,
                    window_days: None,
                })
                .await;

            match outcome {
                Outcome::Failed { message, .. } => {
                    assert!(message.contains("casa"), "{overlapping}: {message}");
                }
                other => panic!("`{overlapping}` must be refused, got {other:?}"),
            }
        }

        assert_eq!(service.all().await.len(), 2, "and nothing was founded");
    }

    /// One that does not overlap is founded, so the check refuses the fault and
    /// not the feature.
    #[tokio::test]
    async fn an_unrelated_suffix_is_founded() {
        let (service, _machine, _scratch) = two_networks().await;

        let outcome = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "terza".to_owned(),
                name: "nas".to_owned(),
                suffix: "cliente.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;

        assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");
        assert_eq!(service.all().await.len(), 3);
    }

    /// A label already in use names what holds it, because the person has to
    /// pick a different one and needs to know why.
    #[tokio::test]
    async fn a_label_already_in_use_is_refused_by_name() {
        let (service, _machine, _scratch) = two_networks().await;

        let outcome = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "casa".to_owned(),
                name: "nas".to_owned(),
                suffix: "altro.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => assert!(message.contains("casa"), "{message}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(service.all().await.len(), 2, "and nothing was created");
    }

    #[tokio::test]
    async fn bringing_up_and_down_records_the_choice() {
        let fixture = fixture(None).await;

        assert_eq!(fixture.service.tunnel().await, Tunnel::Down);
        fixture.service.bring_up(None).await.expect("comes up");
        assert_eq!(fixture.service.tunnel().await, Tunnel::Up);
        assert!(!fixture.machine.installed().adapters.is_empty());

        fixture.service.take_down(None).await.expect("goes down");
        assert_eq!(fixture.service.tunnel().await, Tunnel::Down);
        assert!(fixture.machine.installed().routes.is_empty());
    }

    /// A failure after a route is installed must leave no route, and must say
    /// which step failed.
    #[tokio::test]
    async fn a_failed_bring_up_says_the_step_and_leaves_nothing() {
        let fixture = fixture(Some(Fail::Rule)).await;

        match fixture.service.handle(Command::Up { network: None }).await {
            Outcome::Failed { message, left_behind } => {
                assert!(message.contains("installing the resolution rule"), "{message}");
                assert!(left_behind.is_empty(), "{left_behind:?}");
            }
            other => panic!("expected a failure, got {other:?}"),
        }

        assert!(fixture.machine.installed().routes.is_empty(), "the route was taken back out");
        assert_eq!(fixture.service.tunnel().await, Tunnel::Down);
    }

    /// The distinction §2.6c forces: with the tunnel down nothing is current.
    #[tokio::test]
    async fn a_report_while_down_is_marked_remembered() {
        let fixture = fixture(None).await;
        let report = fixture.service.report().await;

        assert_eq!(report.only().expect("one network").tunnel, Tunnel::Down);
        assert!(
            !report.only().expect("one network").standing.is_current(),
            "nothing is current while the tunnel is down"
        );
    }

    #[tokio::test]
    async fn a_report_while_up_is_marked_current() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");

        assert!(fixture.service.report().await.only().expect("one network").standing.is_current());
    }

    #[tokio::test]
    async fn the_report_carries_this_devices_own_address() {
        let fixture = fixture(None).await;
        let report = fixture.service.report().await;

        let address =
            report.only().expect("one network").address.expect("this device is in its own roster");
        let prefix = Prefix::from_parameter(&[0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            .expect("valid");
        assert!(prefix.contains(address), "{address}");
    }

    /// The report says who this device is in each network and whether it may
    /// admit there, so a surface offers admin acts only where they would be taken.
    #[tokio::test]
    async fn the_report_carries_this_devices_name_id_and_role() {
        let fixture = fixture(None).await;
        let report = fixture.service.report().await;
        let network = report.only().expect("one network");

        let name = network.name.as_deref().expect("this device is in its own roster");
        assert!(name.ends_with(".example.internal"), "{name}");
        assert_eq!(network.id.len(), 19, "a short id: {}", network.id);
        assert!(
            network.peers.iter().all(|peer| peer.id != network.id),
            "this device is not its own peer"
        );
        assert!(network.admin, "the founder administers its network");
    }

    /// The choice is written after the act succeeded, not before. Otherwise a
    /// failed bring-up would bring the tunnel up on the next start.
    #[tokio::test]
    async fn a_failed_bring_up_does_not_record_a_choice_to_be_up() {
        let fixture = fixture(Some(Fail::Adapter)).await;
        assert!(fixture.service.bring_up(None).await.is_err());

        assert_eq!(
            Choice::read(&Paths::under(fixture._scratch.path()).choice()),
            Choice::Down,
            "a bring-up that failed is not a choice to be up"
        );
    }

    /// A network that was on and went off reads as last known at that moment,
    /// and still does after the process starts again.
    #[tokio::test]
    async fn last_known_survives_a_restart() {
        let fixture = fixture(None).await;
        let paths = Paths::under(fixture._scratch.path());
        let before =
            SystemTime::now().checked_sub(Duration::from_secs(1)).expect("after the epoch");
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.take_down(None).await.expect("goes down");

        let known = crate::state::read_known(&paths.known());
        assert!(known >= before, "recorded when it went down");
        match fixture.service.report().await.only().expect("one network").standing {
            Standing::LastKnown { at } => assert_eq!(
                at.duration_since(SystemTime::UNIX_EPOCH).expect("after").as_secs(),
                known.duration_since(SystemTime::UNIX_EPOCH).expect("after").as_secs()
            ),
            Standing::Current => panic!("a network that is down is not current"),
        }
        assert_eq!(
            crate::state::read_known(&paths.root().join("absent")),
            SystemTime::UNIX_EPOCH,
            "nothing recorded is nothing known"
        );
    }

    /// Stopping keeps what the person chose; taking one network down records it.
    #[tokio::test]
    async fn stopping_keeps_the_choice_a_person_made() {
        let fixture = fixture(None).await;
        let choice = Paths::under(fixture._scratch.path()).choice();
        fixture.service.bring_up(None).await.expect("comes up");

        fixture.service.take_all_down().await.expect("stops");
        assert!(fixture.machine.installed().routes.is_empty(), "stopping still cleans up");
        assert_eq!(Choice::read(&choice), Choice::Up, "a stop is not a choice to be down");
        assert_eq!(
            fixture.service.left_on().await.len(),
            1,
            "and it is what a restore brings back"
        );

        fixture.service.bring_up(None).await.expect("comes up again");
        fixture.service.take_down(None).await.expect("goes down");
        assert_eq!(Choice::read(&choice), Choice::Down, "a person's down is recorded");
    }

    #[tokio::test]
    async fn stopping_takes_the_tunnel_down() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");

        assert!(!fixture.service.is_stopping().await);
        let outcome = fixture.service.handle(Command::Stop).await;

        assert_eq!(outcome, Outcome::Done);
        assert!(fixture.service.is_stopping().await);
        assert!(fixture.machine.installed().routes.is_empty(), "stopping cleans up");
        assert!(fixture.machine.installed().rules.is_empty());
    }

    #[tokio::test]
    async fn bringing_up_twice_is_not_an_error() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.bring_up(None).await.expect("already up is not a failure");
        let prefixes = |installed: crate::machine::testing::Installed| {
            installed.routes.iter().filter(|route| route.prefix().is_some()).count()
        };
        assert_eq!(prefixes(fixture.machine.installed()), 1, "and does not install twice");
    }

    #[tokio::test]
    async fn taking_down_something_that_is_already_down_is_not_an_error() {
        let fixture = fixture(None).await;
        fixture.service.take_down(None).await.expect("already down is not a failure");
    }

    /// §2.6c: with the network off there is no transport, so there is nothing to
    /// reach the relay with. The property holds by
    /// construction rather than by a check somebody has to remember.
    #[tokio::test]
    async fn a_down_daemon_has_no_transport_at_all() {
        let fixture = fixture(None).await;

        assert!(
            !fixture
                .service
                .node()
                .await
                .expect("the fixture holds a network")
                .is_reachable()
                .await,
            "nothing before it is asked for"
        );
        assert_eq!(fixture.connectivity.started(), 0, "and nothing was ever started");

        fixture.service.bring_up(None).await.expect("comes up");
        assert!(
            fixture.service.node().await.expect("the fixture holds a network").is_reachable().await
        );
        assert_eq!(fixture.connectivity.started(), 1, "started when the person asked");

        fixture.service.take_down(None).await.expect("goes down");
        assert!(
            !fixture
                .service
                .node()
                .await
                .expect("the fixture holds a network")
                .is_reachable()
                .await,
            "and gone again the moment they said stop"
        );
    }

    /// The address is on the adapter, and the resolver answers at it.
    ///
    /// Both were missing at first: the adapter had no address, so the machine did
    /// not know the address was its own, and nothing called the resolver at all.
    /// `peerfectly up` reported success and the network could do nothing.
    #[tokio::test]
    async fn coming_up_gives_the_adapter_an_address_and_starts_the_resolver() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");

        let address = fixture
            .service
            .report()
            .await
            .only()
            .expect("one network")
            .address
            .expect("this device is in its own roster");

        let addresses = fixture.machine.installed().addresses;
        assert_eq!(
            addresses.first(),
            Some(&std::net::IpAddr::V6(address)),
            "the machine holds this device's own address, or it is not local to it"
        );
        assert!(
            addresses.get(1).is_some_and(|held| held.is_ipv4()),
            "and its IPv4 address beside it: {addresses:?}"
        );
        assert_eq!(addresses.len(), 2);

        let serving = fixture.names.serving();
        assert!(serving.running, "and something is answering names");
        assert_eq!(serving.at, Some(address), "at that same address, not on loopback");
    }

    /// Both go away again, and the resolver goes first: a socket outliving its
    /// address is a socket nothing can reach and nothing will close.
    #[tokio::test]
    async fn going_down_stops_the_resolver_and_takes_the_address_back() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.take_down(None).await.expect("goes down");

        assert!(!fixture.names.serving().running, "nothing answers names while down");
        assert!(
            fixture.machine.installed().addresses.is_empty(),
            "and the adapter no longer holds the address"
        );
    }

    /// A tunnel whose names do not resolve is a tunnel a person cannot use, so a
    /// resolver that will not start undoes the rest rather than being shrugged off.
    #[tokio::test]
    async fn a_tunnel_that_cannot_answer_names_does_not_come_up() {
        struct Refuses;

        #[async_trait::async_trait]
        impl Resolving for Refuses {
            async fn start(
                &self,
                _address: std::net::Ipv6Addr,
                _node: Arc<Node>,
            ) -> Result<Box<dyn crate::resolving::Answering>> {
                Err(Error::BringUp {
                    step: crate::error::Step::StartingResolver,
                    cause: "told to fail".to_owned(),
                    left: Vec::new(),
                })
            }
        }

        let fixture = fixture(None).await;
        let paths = Paths::under(fixture._scratch.path());
        let service = Service::holding(
            Home::under(fixture._scratch.path()),
            fixture.service.node().await.map(|node| one_network(node, paths)).unwrap_or_default(),
            Lifecycle::new(Arc::clone(&fixture.machine) as Arc<dyn Machine>),
            Arc::clone(&fixture.connectivity) as Arc<dyn Connectivity>,
            Arc::new(Refuses) as Arc<dyn Resolving>,
        );

        assert!(service.bring_up(None).await.is_err());
        assert_eq!(service.tunnel().await, Tunnel::Down, "and it did not stay half up");

        let installed = fixture.machine.installed();
        assert!(installed.routes.is_empty(), "the route was taken back out");
        assert!(installed.addresses.is_empty(), "and so was the address");
        assert!(
            !service.node().await.expect("the fixture holds a network").is_reachable().await,
            "and the transport was stopped"
        );
    }

    /// The device follows the tunnel too: no adapter attached while down.
    #[tokio::test]
    async fn the_packet_path_exists_only_while_the_tunnel_is_up() {
        let fixture = fixture(None).await;

        assert!(
            !fixture
                .service
                .node()
                .await
                .expect("the fixture holds a network")
                .gateway()
                .is_up()
                .await
        );
        fixture.service.bring_up(None).await.expect("comes up");
        assert!(
            fixture
                .service
                .node()
                .await
                .expect("the fixture holds a network")
                .gateway()
                .is_up()
                .await
        );
        fixture.service.take_down(None).await.expect("goes down");
        assert!(
            !fixture
                .service
                .node()
                .await
                .expect("the fixture holds a network")
                .gateway()
                .is_up()
                .await
        );
    }

    /// A daemon that came back down after a reboot would have overruled someone
    /// who left the network on.
    #[tokio::test]
    async fn a_restart_comes_back_to_what_was_chosen() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");

        // A second service over the same state directory: a restart, in effect.
        let restarted = restart(&fixture).await;
        assert_eq!(restarted.tunnel().await, Tunnel::Down, "it starts down");

        assert!(restarted.resume().await.expect("resumes"), "and then restores the choice");
        assert_eq!(restarted.tunnel().await, Tunnel::Up);
    }

    /// And one that came back up would have done something worse.
    #[tokio::test]
    async fn a_restart_after_being_turned_off_stays_off() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.take_down(None).await.expect("goes down");

        let restarted = restart(&fixture).await;
        assert!(!restarted.resume().await.expect("resumes"), "nothing to restore");
        assert_eq!(restarted.tunnel().await, Tunnel::Down);
    }

    /// A daemon that has never been told anything does not turn the network on.
    #[tokio::test]
    async fn a_first_start_does_not_bring_the_network_up() {
        let fixture = fixture(None).await;
        assert!(!fixture.service.resume().await.expect("resumes"));
        assert_eq!(fixture.service.tunnel().await, Tunnel::Down);
    }

    /// A peer with no session shows no path: the report says what the transport
    /// said about an open session, and never guesses one.
    #[tokio::test]
    async fn a_peer_without_a_session_has_no_path() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let operation = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&operation).await.expect("the founder may add a device");

        let report = fixture.service.report().await;
        let peer = report.only().expect("one network").peers.first().expect("the added device");
        assert!(!peer.reachable, "the added device has no session");
        assert_eq!(peer.path, None);
    }

    /// §2.6c's consequence: an administrative act with the network down turns it
    /// on, rather than sitting in a queue the person believes has taken effect.
    #[tokio::test]
    async fn an_administrative_action_brings_the_network_up() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );

        assert_eq!(fixture.service.tunnel().await, Tunnel::Down);

        let operation = add_a_device(&fixture.service, &founder).await;
        let woke = fixture.service.admit(&operation).await.expect("the founder may add a device");

        assert!(woke, "the caller is told, so it can say so");
        assert_eq!(fixture.service.tunnel().await, Tunnel::Up, "and the network is on");
        assert_eq!(
            fixture
                .service
                .node()
                .await
                .expect("the fixture holds a network")
                .state()
                .await
                .expect("derives")
                .devices
                .len(),
            2,
            "the operation took effect rather than waiting"
        );
    }

    /// A member is reached by its transport key; anything else is refused
    /// before a dial is tried: a key that is none, and one no member holds.
    #[tokio::test]
    async fn only_a_member_is_reached() {
        let fixture = fixture(None).await;
        let label = fixture.service.only().await.expect("one network").label().to_string();
        let stranger = hex::encode(
            NodeIdentity::generate().expect("generates").transport_key().public_key().as_bytes(),
        );
        for (transport, said) in [("zz".to_owned(), "not a transport key"), (stranger, "no member")]
        {
            let outcome =
                fixture.service.handle(Command::Reach { network: label.clone(), transport }).await;
            match outcome {
                Outcome::Failed { message, .. } => assert!(message.contains(said), "{message}"),
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
    }

    /// Revoking is an administrative action too, and it was the one that did not
    /// do this. It called `admit_without_activating` directly, so a person expelling a stolen
    /// laptop while the tunnel was down signed the revocation and left the
    /// machine believing it had gone out.
    #[tokio::test]
    async fn revoking_brings_the_network_up() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );

        // A device to expel, admitted while the network is up, then the tunnel
        // taken back down — a person's ordinary evening.
        let operation = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&operation).await.expect("the founder may add a device");
        fixture.service.take_down(None).await.expect("goes down");
        assert_eq!(fixture.service.tunnel().await, Tunnel::Down);

        let outcome = fixture
            .service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("laptop".to_owned()),
                reason: "the machine was lost".to_owned(),
            })
            .await;

        match outcome {
            Outcome::Reported(report) => {
                let network = report.only().expect("one network").clone();
                assert_eq!(network.revoked_count, 1, "the report counts it");
                let page = fixture
                    .service
                    .handle(Command::Revoked { network: Some(network.label.clone()), after: None })
                    .await;
                let Outcome::Revoked(page) = page else { panic!("a page, got {page:?}") };
                assert_eq!(page.after, None, "one page");
                let revoked = page.revoked.first().expect("the expelled device is listed");
                assert_eq!(revoked.device.name.as_deref(), Some("laptop"), "as it was admitted");
                assert_eq!(revoked.device.id.len(), 19, "with its short id");
                let revocation = revoked.revocations.first().expect("with the revocation");
                assert_eq!(revocation.reason, "the machine was lost");
                assert!(
                    revocation.by.as_ref().is_some_and(|by| by.name.is_some()),
                    "and the admin that signed it, by name"
                );
                assert!(
                    matches!(revocation.signer_clock, crate::control::Signed::At { .. }),
                    "signed here, so its time is recorded"
                );
                assert!(
                    !network.peers.iter().any(|peer| peer.id == revoked.device.id),
                    "and it is not listed among the members"
                );
                assert!(
                    report.note.is_some_and(|note| note.contains("brought up")),
                    "the person is told the network was turned on to carry it"
                );
            }
            other => panic!("expected a report, got {other:?}"),
        }
        assert_eq!(fixture.service.tunnel().await, Tunnel::Up, "and it is on");
    }

    /// A tunnel that will not start is not a reason to lose the revocation. It
    /// is signed, it is in the log, and it goes out once the tunnel does.
    #[tokio::test]
    async fn a_revocation_survives_a_tunnel_that_will_not_come_up() {
        let fixture = fixture(Some(Fail::Adapter)).await;
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let founder = Arc::clone(node.identity());

        // Admitted straight into the roster, because this machine cannot bring a
        // tunnel up at all and the point of the test is what happens afterwards.
        let operation = add_a_device(&fixture.service, &founder).await;
        node.admit_without_activating(&operation).await.expect("the founder may add a device");
        assert_eq!(fixture.service.tunnel().await, Tunnel::Down);

        let log = Log::at(Paths::under(fixture._scratch.path()).roster());
        let before = log.read().expect("a readable log").len();

        let outcome = fixture
            .service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("laptop".to_owned()),
                reason: "the machine was lost".to_owned(),
            })
            .await;

        match outcome {
            Outcome::Failed { message, .. } => {
                assert!(
                    message.contains("signed and held"),
                    "the failure says the revocation was kept: {message}"
                );
            }
            other => panic!("expected a reported failure, got {other:?}"),
        }

        assert_eq!(
            node.state().await.expect("derives").devices.len(),
            1,
            "the revocation took effect on this device even though the tunnel would not start"
        );
        assert_eq!(
            log.read().expect("a readable log").len(),
            before.saturating_add(1),
            "and it is on disk rather than discarded because the tunnel refused"
        );
    }

    /// With the network already on, admitting changes nothing about it.
    #[tokio::test]
    async fn an_administrative_action_with_the_network_on_does_not_report_waking_it() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        fixture.service.bring_up(None).await.expect("comes up");

        let operation = add_a_device(&fixture.service, &founder).await;
        assert!(!fixture.service.admit(&operation).await.expect("admits"));
        assert_eq!(fixture.service.tunnel().await, Tunnel::Up);
    }

    /// An operation the roster refuses does not turn the network on either.
    #[tokio::test]
    async fn a_refused_operation_does_not_wake_the_network() {
        let fixture = fixture(None).await;

        assert!(fixture.service.admit(b"not an operation").await.is_err());
        assert_eq!(
            fixture.service.tunnel().await,
            Tunnel::Down,
            "nothing was decided, so nothing needs to propagate"
        );
    }

    /// Turning it on, off and on again works. A daemon that could only come up
    /// once would fail the first time somebody used it as intended.
    #[tokio::test]
    async fn the_network_can_be_turned_on_again() {
        let fixture = fixture(None).await;

        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.take_down(None).await.expect("goes down");
        fixture.service.bring_up(None).await.expect("comes up again");

        assert!(
            fixture.service.node().await.expect("the fixture holds a network").is_reachable().await
        );
        assert_eq!(fixture.connectivity.started(), 2, "a fresh transport each time");
        let prefixes = fixture
            .machine
            .installed()
            .routes
            .iter()
            .filter(|route| route.prefix().is_some())
            .count();
        assert_eq!(prefixes, 1, "and one prefix route, not two");
    }

    // ---- changing a network's relay ----------------------------------------

    /// A relay container on this machine that answers one request with the key
    /// of `seed` and port 8443, and its port.
    fn a_relay_container(seed: u8) -> u16 {
        let key = convesso_core::identity::Identity::from_ed25519_seed(&[seed; 32])
            .expect("a seed is an identity");
        let hex: String = key.address().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let body = format!(r#"{{"key":"{hex}","port":8443,"tls":false}}"#);
        crate::relay::answering_once(crate::relay::http_response("200 OK", &body))
    }

    /// A relay as it is written, `key@host:port`, with one fixed key.
    fn at(host: &str) -> String {
        let key = convesso_core::identity::Identity::from_ed25519_seed(&[7; 32])
            .expect("a seed is an identity");
        transport_convesso::relay::written(key.address().as_bytes(), host, false)
    }

    /// An invite into some network, met at the relay at `host`.
    fn invited_at(host: &str) -> String {
        enrollment::Invite::issue(
            at(host),
            NetworkId::from_bytes([7; 32]),
            roster::types::Ipv4Range::DEFAULT,
            roster::id::KeyId::from_bytes([3; 32]),
        )
        .expect("issues")
        .to_text()
    }

    fn change(relay: &str, immediately: bool) -> Command {
        Command::ChangeRelay { network: None, relay: relay.to_owned(), immediately }
    }

    async fn params_of(fixture: &Fixture) -> NetworkParams {
        fixture.service.node().await.expect("a network").state().await.expect("derives").params
    }

    /// A network with no relay is given one, and has nothing to leave.
    #[tokio::test]
    async fn a_network_with_no_relay_is_given_one() {
        let fixture = fixture(None).await;
        let done = fixture.service.handle(change(&at("a.example:443"), false)).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        let params = params_of(&fixture).await;
        assert_eq!(Some(at("a.example:443").as_str()), params.relay.as_deref());
        assert!(params.leaving.is_none(), "there was nothing to leave");
    }

    /// **A second change is a move, leaving the first for one freshness window.**
    #[tokio::test]
    async fn a_change_of_relay_is_a_move_that_leaves_the_old_one() {
        let fixture = fixture(None).await;
        fixture.service.handle(change(&at("a.example:443"), false)).await;
        let done = fixture.service.handle(change(&at("b.example:443"), false)).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        let params = params_of(&fixture).await;
        assert_eq!(Some(at("b.example:443").as_str()), params.relay.as_deref());
        let leaving = params.leaving.expect("leaving the one it was on");
        assert_eq!(at("a.example:443"), leaving.relay);
        assert!(leaving.until > crate::clock::now_ms(), "for a while yet");
    }

    /// An immediate change is the founder's (F-24), and leaves nothing behind.
    #[tokio::test]
    async fn an_immediate_change_is_the_founders_and_leaves_nothing_behind() {
        let fixture = fixture(None).await;
        fixture.service.handle(change(&at("a.example:443"), false)).await;
        let before = params_of(&fixture).await;

        let refused = fixture.service.handle(change(&at("b.example:443"), true)).await;
        let Outcome::Failed { message, .. } = refused else { panic!("refused: {refused:?}") };
        assert!(message.contains("--now --founder"), "the way on is said: {message}");
        assert_eq!(before, params_of(&fixture).await, "and nothing was signed");

        as_the_founder(&fixture.service, change(&at("b.example:443"), true)).await;
        let params = params_of(&fixture).await;
        assert_eq!(Some(at("b.example:443").as_str()), params.relay.as_deref());
        assert!(params.leaving.is_none(), "nobody waits on the old one");
    }

    /// **A move an admin dated in the past keeps the old relay a window here**
    /// (F-24): the transport, the relay plan and the report follow the relay
    /// this device holds, and who moved it is said.
    #[tokio::test]
    async fn a_backdated_move_keeps_the_old_relay_for_a_window() {
        let fixture = fixture(None).await;
        fixture.service.handle(change(&at("a.example:443"), false)).await;
        let node = fixture.service.node().await.expect("a network");
        let state = node.state().await.expect("derives");
        // Signed by this device, an admin, with a transition that ended in 1970.
        let moved = state.params.moving_to(at("evil.example:443"), 1_000).expect("a move");
        let core = OperationCore::new(
            crate::clock::signing_time(),
            roster::types::Algorithm::Ed25519,
            OperationBody::SetNetwork(moved),
            node.heads().await,
            node.identity().signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        let bytes = sign_operation(&core, node.identity().signer()).expect("signs");
        node.admit_without_activating(&bytes).await.expect("held");

        let signed = node.state().await.expect("derives");
        assert_eq!(Some(at("evil.example:443").as_str()), signed.params.relay.as_deref());
        let now = crate::clock::now_ms();
        assert!(signed.params.leaving_at(now).is_none(), "signed, the transition is over");

        let followed = node.followed(signed.clone()).await;
        let leaving = followed.params.leaving_at(now).expect("held here");
        assert_eq!(at("a.example:443"), leaving.relay, "still on the relay it was on");
        assert!(leaving.until >= now + 6 * 86_400_000, "for about a window from now");
        assert_eq!(
            RelayPlan::of(&followed.params, now),
            RelayPlan { relay: signed.params.relay.clone(), leaving: Some(leaving.clone()) }
        );

        let moved = node.relay_moved(&signed.params).expect("who moved it");
        assert_eq!(moved.relay, at("evil.example:443"));
        assert!(moved.by.is_some(), "an admin, not the founder");
        let network = fixture.service.all().await.first().map(Arc::clone).expect("the network");
        assert!(network.paths.held_move().exists(), "kept beside it");
    }

    /// The same relay, however spelled, is not a move.
    #[tokio::test]
    async fn the_same_relay_is_not_a_move() {
        let fixture = fixture(None).await;
        fixture.service.handle(change(&at("a.example:443"), false)).await;
        let before = params_of(&fixture).await;

        let refused = fixture.service.handle(change(&at("A.example:443"), false)).await;
        assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");
        assert_eq!(before, params_of(&fixture).await, "nothing changed");
    }

    /// **Nothing is signed before the key is confirmed, and a declined one
    /// changes nothing.**
    #[tokio::test]
    async fn nothing_is_signed_before_the_key_is_confirmed() {
        let fixture = fixture(None).await;
        let before = params_of(&fixture).await;

        let port = a_relay_container(8);
        let asked =
            fixture.service.handle(change(&format!("https://127.0.0.1:{port}"), false)).await;
        let Outcome::ConfirmingRelay { moving, .. } = &asked else {
            panic!("it asks first: {asked:?}")
        };
        assert_eq!(Some("test"), moving.as_deref(), "and says it is a move, not a founding");
        let resumed = fixture.service.handle(Command::Waiting).await;
        assert_eq!(format!("{asked:?}"), format!("{resumed:?}"), "the same when resumed");
        assert_eq!(before, params_of(&fixture).await, "and has signed nothing");

        fixture.service.handle(Command::Abandon).await;
        assert_eq!(before, params_of(&fixture).await, "and declining changes nothing");

        let port = a_relay_container(9);
        fixture.service.handle(change(&format!("https://127.0.0.1:{port}"), false)).await;
        let done = fixture.service.handle(Command::Confirm).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        let key = convesso_core::identity::Identity::from_ed25519_seed(&[9; 32]).unwrap();
        let expected =
            transport_convesso::relay::written(key.address().as_bytes(), "127.0.0.1:8443", false);
        assert_eq!(Some(expected), params_of(&fixture).await.relay, "the relay it answered with");
    }

    /// **A move at once to a relay asked of its host is finished as the
    /// founder's** when it was asked with the founder's words: the confirmation
    /// carries what the act was.
    #[tokio::test]
    async fn the_founders_move_at_once_survives_its_key_confirmation() {
        let fixture = fixture(None).await;
        fixture.service.handle(change(&at("a.example:443"), false)).await;

        let port = a_relay_container(10);
        let asked =
            as_the_founder(&fixture.service, change(&format!("https://127.0.0.1:{port}"), true))
                .await;
        assert!(matches!(asked, Outcome::ConfirmingRelay { .. }), "it asks first: {asked:?}");
        let words = the_founders_words();
        let mut done = fixture.service.handle(Command::Confirm).await;
        while let Outcome::NeedsSignatures(wanted) = done {
            let signatures = wanted
                .items
                .iter()
                .map(|item| words.signer().sign(&item.message).expect("signs"))
                .collect();
            done =
                fixture.service.handle(Command::Signed { id: wanted.id.clone(), signatures }).await;
        }
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        let params = params_of(&fixture).await;
        assert!(params.leaving.is_none(), "at once, as the founder asked");
    }

    /// Changing a relay is the network's owner's.
    #[test]
    fn changing_a_relay_needs_the_networks_owner() {
        assert_eq!(
            crate::control::Needs::TheOwnerOf(Some("casa".to_owned())),
            Command::ChangeRelay {
                network: Some("casa".to_owned()),
                relay: String::new(),
                immediately: false,
            }
            .needs()
        );
    }

    // ---- a relay that moves ------------------------------------------------

    fn elsewhere() -> RelayPlan {
        RelayPlan { relay: Some("https://elsewhere.example:443".to_owned()), leaving: None }
    }

    /// **A relay that moved rebuilds the transport, and not the tunnel.**
    #[tokio::test]
    async fn a_relay_that_moved_rebuilds_the_transport_and_not_the_tunnel() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        let routes = fixture.machine.installed().routes.len();
        assert_eq!(1, fixture.connectivity.started());

        // As though the transport had been built for another relay.
        let network = fixture.service.all().await.into_iter().next().expect("one network");
        *network.plan.lock().await = Some(elsewhere());

        fixture.service.follow_relays().await;

        assert_eq!(2, fixture.connectivity.started(), "a new transport");
        assert!(network.up.lock().await.is_some(), "and the tunnel never went down");
        assert_eq!(routes, fixture.machine.installed().routes.len(), "nor did its routes");
        assert!(network.node().is_reachable().await);
        assert_ne!(Some(elsewhere()), *network.plan.lock().await, "and it knows what it has now");
    }

    /// Nothing moved, nothing rebuilt: the reconciler wakes every few seconds.
    #[tokio::test]
    async fn a_relay_that_did_not_move_rebuilds_nothing() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.follow_relays().await;
        fixture.service.follow_relays().await;
        assert_eq!(1, fixture.connectivity.started());
    }

    /// A network that is down reaches no relay, moving or not.
    #[tokio::test]
    async fn a_network_that_is_down_is_not_rebuilt() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.take_down(None).await.expect("goes down");

        fixture.service.follow_relays().await;
        assert_eq!(1, fixture.connectivity.started(), "§2.6c: nothing started for a down network");
    }

    /// Lowered after its plan was read: `rebind` looks again, so a network that
    /// went down in between still reaches no relay.
    #[tokio::test]
    async fn a_network_lowered_mid_move_is_not_rebuilt() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        fixture.service.take_down(None).await.expect("goes down");
        let network = fixture.service.all().await.into_iter().next().expect("one network");
        // What the race leaves: a plan that differs, on a network that is down.
        *network.plan.lock().await = Some(elsewhere());

        fixture.service.follow_relays().await;
        assert_eq!(1, fixture.connectivity.started(), "§2.6c: nothing started for a down network");
    }

    /// The reconciler's own wake follows a move: nothing arrives to say one ended.
    #[tokio::test]
    async fn the_reconciler_follows_a_move_on_its_own() {
        let fixture = fixture(None).await;
        fixture.service.bring_up(None).await.expect("comes up");
        let network = fixture.service.all().await.into_iter().next().expect("one network");
        *network.plan.lock().await = Some(elsewhere());

        let service = Arc::new(fixture.service);
        let running = tokio::spawn(Arc::clone(&service).reconcile_forever());
        service.reconciling.notify_one();
        for _ in 0..500 {
            if fixture.connectivity.started() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        running.abort();
        assert_eq!(
            2,
            fixture.connectivity.started(),
            "rebuilt by the loop, with nobody calling it"
        );
    }

    /// **A move changes what a transport should be at its end, and not before**
    /// — with nothing signed at that moment. The clock is supplied.
    #[test]
    fn a_move_asks_for_a_new_transport_at_its_end_and_not_before() {
        let moving = NetworkParams::with_relay(
            roster::types::FounderKeys::held_by_nobody(),
            vec![0xfd, 0, 0, 0, 0, 0, 0, 0],
            Some("https://old.example:443"),
            "example.internal",
            600,
        )
        .expect("valid")
        .moving_to("https://new.example:443", 1_000)
        .expect("moves");
        let end = 1_000 + 600 * 1_000;

        assert_eq!(RelayPlan::of(&moving, end - 2), RelayPlan::of(&moving, end - 1));
        assert_ne!(
            RelayPlan::of(&moving, end - 1),
            RelayPlan::of(&moving, end),
            "the end is a different transport"
        );
    }

    /// Taking a network is an administrator's act, and refused to anyone else.
    #[tokio::test]
    async fn taking_a_network_needs_leave_to_act_on_the_machine() {
        let (service, _machine, _scratch) = unjoined().await;
        // An administrator founds it: founding needs one.
        let alice = crate::control::Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };
        let bob = crate::control::Caller::Identified {
            name: "S-1-5-21-bob".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };

        service.handle_for(&alice, founding_casa()).await;
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));

        let refused = service.handle_for(&bob, Command::TakeOwnership { network: None }).await;
        let Outcome::NotAllowed { message } = refused else {
            panic!("an ordinary person may not take it, and that is not a failure: {refused:?}");
        };
        assert!(message.contains("administrator"), "naming why: {message}");
        assert!(
            message.contains(crate::control::AUTHORISATION),
            "and naming authority rather than anything about the network: {message}"
        );
        assert_eq!(
            Some("S-1-5-21-alice".to_owned()),
            crate::state::read_owner(&paths),
            "and it is still hers"
        );
        assert!(!crate::state::was_taken(&paths), "and nothing was taken");
    }

    /// **A network that changes hands says so.**
    ///
    /// It is how one survives the account that made it being deleted — and,
    /// because it is also how one person takes another's, a report that showed
    /// only the result would make a quiet act of a deliberate one.
    #[tokio::test]
    async fn a_network_that_was_taken_says_it_was_taken() {
        let (service, _machine, _scratch) = unjoined().await;
        // An administrator founds it: founding needs one.
        let alice = crate::control::Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };
        let root = crate::control::Caller::Identified {
            name: "S-1-5-21-root".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };

        service.handle_for(&alice, founding_casa()).await;
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(!crate::state::was_taken(&paths), "founded, not taken");

        let taken = service.handle_for(&root, Command::TakeOwnership { network: None }).await;
        let Outcome::Reported(report) = taken else { panic!("it is taken: {taken:?}") };
        assert!(
            report.note.as_deref().is_some_and(|note| note.contains("taken")),
            "and the answer says so: {:?}",
            report.note
        );

        assert_eq!(Some("S-1-5-21-root".to_owned()), crate::state::read_owner(&paths));
        assert!(crate::state::was_taken(&paths), "and it is marked as taken, not as always so");
        assert!(
            report.networks.iter().any(|network| network.owner_taken),
            "which the report carries"
        );
    }

    /// **What `Service::pending` serialises stays serialised, now that the
    /// channel does not.**
    ///
    /// The control channel used to answer one connection at a time, which
    /// serialised everything by accident — including enrolment, which must be
    /// serial for a reason. Now each connection is its own task, so the two are
    /// separated, and the question is whether the deliberate one survived on its
    /// own. Asked by firing both at once rather than one after the other, which
    /// is the shape that could not happen before.
    #[tokio::test]
    async fn enrolment_is_still_serial_when_two_arrive_at_once() {
        let (service, _machine, _scratch) = unjoined().await;
        let service = Arc::new(service);
        // An administrator founds it: founding needs one.
        let alice = crate::control::Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };
        service.handle_for(&alice, founding_casa()).await;

        let admit = || Command::Join {
            invite: "not an invite".to_owned(),
            name: "laptop".to_owned(),
            admin: false,
        };
        let one = Arc::clone(&service);
        let other = Arc::clone(&service);
        let who = alice.clone();
        let also = alice.clone();

        let (first, second) = tokio::join!(
            tokio::spawn(async move { one.handle_for(&who, admit()).await }),
            tokio::spawn(async move { other.handle_for(&also, admit()).await }),
        );
        let first = first.expect("the task finished");
        let second = second.expect("the task finished");

        // Both invites are nonsense, so neither opens an enrolment — what is
        // asserted is that nothing raced into one: after two at once, there is
        // still no enrolment open, and a third is answered rather than wedged.
        assert!(service.pending.lock().await.is_none(), "neither left one half-open");
        for answered in [&first, &second] {
            assert!(
                !matches!(answered, Outcome::NotAllowed { .. }),
                "both were hers to ask: {answered:?}"
            );
        }

        let third = service.handle_for(&alice, Command::Status).await;
        assert!(matches!(third, Outcome::Reported(_)), "and the daemon answers on: {third:?}");
    }

    // ---- one test per row of the table -------------------------------------

    /// Two people, and a network that is one of theirs.
    async fn alices_casa() -> (
        Service,
        crate::control::Caller,
        crate::control::Caller,
        crate::state::Paths,
        tempfile::TempDir,
    ) {
        let (service, _machine, scratch) = unjoined().await;
        // Both administrators of the machine: founding and acting on a roster
        // need one, and what is under test here is whose network it is.
        let alice = crate::control::Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };
        let bob = crate::control::Caller::Identified {
            name: "S-1-5-21-bob".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };

        service.handle_for(&alice, founding_casa()).await;
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert_eq!(Some("S-1-5-21-alice".to_owned()), crate::state::read_owner(&paths));

        (service, alice, bob, paths, scratch)
    }

    /// **Reading is answered for a person who owns nothing.**
    ///
    /// The row that is easy to get wrong in the safe-looking direction: refusing
    /// a `Status` would mean the second person on a machine could not find out
    /// why nothing works. They are answered — and what they are shown is theirs,
    /// which here is nothing.
    #[tokio::test]
    async fn reading_is_answered_and_shows_only_what_is_yours() {
        let (service, _alice, bob, _paths, _scratch) = alices_casa().await;

        let seen = service.handle_for(&bob, Command::Status).await;
        let Outcome::Reported(report) = seen else { panic!("he is answered: {seen:?}") };

        assert!(report.networks.is_empty(), "and shown none of hers: {:?}", report.networks);
        assert_eq!(1, report.elsewhere, "but told that one is somebody's");
        let note = report.note.unwrap_or_default();
        assert!(note.contains("somebody else"), "in words: {note}");
        assert!(!note.contains("casa"), "and not by name, which is the telling part: {note}");
    }

    /// **Changing a tunnel is the owner's.**
    #[tokio::test]
    async fn changing_a_tunnel_is_refused_to_anybody_else() {
        let (service, _alice, bob, _paths, _scratch) = alices_casa().await;

        for asked in [
            Command::Up { network: Some("casa".to_owned()) },
            Command::Down { network: Some("casa".to_owned()) },
        ] {
            let refused = service.handle_for(&bob, asked.clone()).await;
            let Outcome::NotAllowed { message } = refused else {
                panic!("`{asked:?}` is not his to ask: {refused:?}");
            };
            assert!(message.contains("casa"), "naming which: {message}");
            assert!(message.contains(crate::control::AUTHORISATION), "and why: {message}");
        }
    }

    /// **Acting on a roster is the owner's.**
    #[tokio::test]
    async fn acting_on_a_roster_is_refused_to_anybody_else() {
        let (service, _alice, bob, _paths, _scratch) = alices_casa().await;

        for asked in [
            Command::Invite {
                network: Some("casa".to_owned()),
                name: "laptop".to_owned(),
                admin: false,
                light: false,
                groups: Vec::new(),
                ipv4: None,
                minutes: None,
            },
            Command::Revoke {
                network: Some("casa".to_owned()),
                target: crate::control::Target::Name("laptop".to_owned()),
                reason: "because".to_owned(),
            },
            Command::Forget { label: "casa".to_owned(), last_admin: false },
        ] {
            let refused = service.handle_for(&bob, asked.clone()).await;
            assert!(
                matches!(refused, Outcome::NotAllowed { .. }),
                "`{asked:?}` is not his to ask: {refused:?}"
            );
        }
    }

    /// **One rule for administrators.** The owner of a network, without one,
    /// reads it, lists what waits and turns it on and off; everything else —
    /// inviting, approving, forgetting it — is refused before it starts, in
    /// words that say the administrator is what is missing.
    #[tokio::test]
    async fn an_owner_without_an_administrator_reads_and_turns_on_and_off_and_nothing_else() {
        let (service, _alice, _bob, paths, _scratch) = alices_casa().await;
        let alice = person("alice", false);

        for reading in [
            Command::Status,
            Command::Pending { network: None },
            Command::Up { network: None },
            Command::Down { network: None },
        ] {
            let answered = service.handle_for(&alice, reading.clone()).await;
            assert!(!matches!(answered, Outcome::NotAllowed { .. }), "{reading:?}: {answered:?}");
        }
        for acting in [
            Command::Invite {
                network: None,
                name: "laptop".to_owned(),
                admin: false,
                light: false,
                groups: Vec::new(),
                ipv4: None,
                minutes: None,
            },
            Command::Approve { network: None, name: "laptop".to_owned(), replace: false },
            Command::Forget { label: "casa".to_owned(), last_admin: true },
        ] {
            let refused = service.handle_for(&alice, acting.clone()).await;
            let Outcome::NotAllowed { message } = refused else {
                panic!("{acting:?}: {refused:?}")
            };
            assert!(
                message.contains("administrator"),
                "the elevation is what is missing: {message}"
            );
        }
        assert!(paths.root().exists(), "and nothing was removed");
    }

    /// **Stopping the daemon is an administrator's, and it keeps running.**
    ///
    /// The refusal is worth nothing if the daemon stops anyway — so what is
    /// asserted is the machine afterwards, not only the answer.
    #[tokio::test]
    async fn stopping_is_refused_to_anybody_who_may_not_act_on_the_machine() {
        let (service, _alice, _bob, _paths, _scratch) = alices_casa().await;
        let alice = person("alice", false);
        let bob = person("bob", false);

        for who in [&alice, &bob] {
            let refused = service.handle_for(who, Command::Stop).await;
            let Outcome::NotAllowed { message } = refused else {
                panic!("an ordinary person does not stop the daemon: {refused:?}");
            };
            assert!(message.contains("administrator"), "naming who may: {message}");
            assert!(!service.is_stopping().await, "and it is still running");
        }

        // And it is not a bar nobody can clear.
        let root = crate::control::Caller::Identified {
            name: "S-1-5-21-root".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };
        let stopped = service.handle_for(&root, Command::Stop).await;
        assert!(
            !matches!(stopped, Outcome::NotAllowed { .. }),
            "an administrator may: {stopped:?}"
        );
    }

    /// **A refusal for want of authority is not the roster refusing.**
    ///
    /// The two have entirely different remedies — one is an account on this
    /// machine, the other is an admin somewhere — so a person who cannot tell
    /// them apart goes to the wrong one. This one names authority and says
    /// nothing about membership, and it is not reported as the daemon failing.
    #[tokio::test]
    async fn the_two_refusals_cannot_be_confused() {
        let (service, _alice, bob, _paths, _scratch) = alices_casa().await;

        let refused =
            service.handle_for(&bob, Command::Up { network: Some("casa".to_owned()) }).await;
        let Outcome::NotAllowed { message } = refused else {
            panic!("its own answer, not a failure: {refused:?}");
        };

        assert!(message.contains(crate::control::AUTHORISATION), "it names authority: {message}");
        for roster in ["member", "roster", "revoked", "admitted", "expelled", "device"] {
            assert!(
                !message.to_lowercase().contains(roster),
                "`{roster}` would send a person to an admin over an account: {message}"
            );
        }
    }

    /// Every command has an entry, and the ones that make a network need nobody.
    ///
    /// Pure, so it holds for every variant rather than for the ones a test
    /// happened to exercise. Founding and joining are the pair worth naming: a
    /// network that does not exist has no owner, and needing one would mean
    /// nobody could ever make the first.
    #[test]
    fn what_each_command_needs_is_what_the_table_says() {
        use crate::control::Needs;

        assert_eq!(Needs::Nobody, Command::Status.needs());
        assert_eq!(Needs::Nobody, Command::Waiting.needs());
        assert_eq!(Needs::Nobody, Command::Peers { network: None, after: None }.needs());
        assert_eq!(
            Needs::TheOwnerOf(Some("casa".to_owned())),
            Command::Peers { network: Some("casa".to_owned()), after: None }.needs(),
            "naming one is asking about that one"
        );

        assert_eq!(
            Needs::Nobody,
            Command::Join { invite: String::new(), name: String::new(), admin: false }.needs()
        );
        assert_eq!(
            Needs::TheOwnerOf(None),
            Command::Up { network: None }.needs(),
            "the only one there is, is still somebody's"
        );
        assert_eq!(Needs::WhoeverBeganTheAct, Command::Confirm.needs());
        assert_eq!(Needs::WhoeverBeganTheAct, Command::NotSigned { id: String::new() }.needs());
        assert_eq!(Needs::TheMachine, Command::Stop.needs());
        assert_eq!(Needs::TheMachine, Command::TakeOwnership { network: None }.needs());
    }

    // ---- whose a network is ------------------------------------------------

    /// **A hole found while writing this, not by a test failing.**
    ///
    /// Founding and joining both *pause*: for a certificate to be confirmed, for
    /// an admin to arrive, for a signature. On a machine that holds networks for
    /// more than one person, whoever completes the act is not necessarily
    /// whoever began it — and the pending act is machine-wide, so a second person
    /// can confirm one they did not start.
    ///
    /// Two things stop it, and this is the first: **he may not finish it at
    /// all.** `Needs::WhoeverBeganTheAct` is decided against the caller the
    /// pending act carries, so the second person is refused before anything is
    /// written — and refused naming authority, not told the network failed.
    ///
    /// The second is that the owner is carried rather than read at the end, and
    /// `the_owner_recorded_is_the_one_the_act_carried` is what holds that.
    #[tokio::test]
    async fn a_second_person_cannot_finish_an_act_they_did_not_begin() {
        let (service, _machine, _scratch) = unjoined().await;
        let alice = crate::control::Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };
        let bob = crate::control::Caller::Identified {
            name: "S-1-5-21-bob".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };

        // Alice begins a founding that stops to have a certificate confirmed.
        *service.pending.lock().await = Some(Pending::Founding {
            label: Label::new("casa").expect("valid"),
            wanted: crate::founding::Founding {
                founder: roster::types::FounderKeys::held_by_nobody(),
                name: "desktop".to_owned(),
                suffix: "home.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                window: None,
            },
            for_whom: alice,
        });

        // Bob tries to confirm it, and cannot.
        let refused = service.handle_for(&bob, Command::Confirm).await;
        let Outcome::NotAllowed { message } = refused else {
            panic!("he did not begin it: {refused:?}");
        };
        assert!(message.contains(crate::control::AUTHORISATION), "naming why: {message}");

        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert_eq!(None, crate::state::read_owner(&paths), "and nothing came into being");
    }

    /// **The owner recorded is the one carried, not the one asking.**
    ///
    /// The belt to the braces above. Whoever is at the keyboard is refused now,
    /// so a network reaching the end with the wrong owner would need that refusal
    /// to be wrong first — and a rule held up by one check is a rule that goes
    /// the moment somebody has a reason to relax it.
    ///
    /// So this asks the question the refusal now hides: finish an act that
    /// belongs to Alice while the daemon believes Bob is asking, and see whose it
    /// is. Read at the end, it would be his.
    #[tokio::test]
    async fn the_owner_recorded_is_the_one_the_act_carried() {
        let (service, _machine, _scratch) = unjoined().await;
        let alice = crate::control::Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };
        let bob = crate::control::Caller::Identified {
            name: "S-1-5-21-bob".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };

        // Bob is who the daemon last heard from.
        *service.asking.lock().await = bob;

        // The act being finished is Alice's.
        let founded = service
            .finish_founding(
                Label::new("casa").expect("valid"),
                crate::founding::Founding {
                    founder: roster::types::FounderKeys::held_by_nobody(),
                    name: "desktop".to_owned(),
                    suffix: "home.internal".to_owned(),
                    relay: None,
                    ipv4_range: None,
                    window: None,
                },
                &alice,
            )
            .await;
        assert!(!matches!(founded, Outcome::Failed { .. }), "{founded:?}");

        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert_eq!(
            Some("S-1-5-21-alice".to_owned()),
            crate::state::read_owner(&paths),
            "it is hers: she asked for it, and he only happened to be the last one heard from"
        );
    }

    /// A platform that draws no distinction records nobody, and a network there
    /// is not made unusable by having no owner.
    #[tokio::test]
    async fn where_there_is_no_second_person_nothing_is_recorded() {
        let (service, _machine, _scratch) = unjoined().await;
        found_one(&service).await;

        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert_eq!(None, crate::state::read_owner(&paths), "there is nobody to record");
        assert!(service.node().await.is_some(), "and the network is perfectly usable");
    }

    /// A network founded by somebody the platform can name says so, from the
    /// moment it exists.
    #[tokio::test]
    async fn a_network_founded_by_somebody_named_says_whose_it_is() {
        let (service, _machine, _scratch) = unjoined().await;
        // An administrator founds it: founding needs one.
        let alice = crate::control::Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: true,
            could_be_privileged: false,
        };

        let founded = service.handle_for(&alice, founding_casa()).await;
        assert!(!matches!(founded, Outcome::Failed { .. }), "{founded:?}");

        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert_eq!(Some("S-1-5-21-alice".to_owned()), crate::state::read_owner(&paths));
    }

    // ---- a machine that cannot hold an admin's key -------------------------

    /// Keys on a machine whose key store cannot hold a signing key.
    ///
    /// Everything a member needs, and an explicit answer to the one question
    /// such a machine answers differently. The reason travels with the answer,
    /// because a person told *"this machine cannot"* and not why goes looking in
    /// the wrong place.
    struct MemberOnly;

    impl crate::keys::Keys for MemberOnly {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            crate::state::identity_of(paths)
        }

        fn admin_refusal(&self) -> Option<String> {
            Some("this machine has no key store that can hold one".to_owned())
        }
    }

    #[tokio::test]
    async fn founding_is_refused_where_the_key_could_not_be_protected() {
        let (service, _machine, scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(MemberOnly));

        let refused = service.handle(founding_casa()).await;
        let (Outcome::Declined { message } | Outcome::Failed { message, .. }) = refused else {
            panic!("founding must be refused: {refused:?}");
        };
        assert!(message.contains("no key store"), "it names the reason: {message}");
        assert!(message.contains("member"), "and says what the device can do: {message}");

        // Before anything was created, which is the difference between a refusal
        // and a rollback.
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(!paths.root().exists(), "nothing was written");
        let survey = Home::under(scratch.path()).survey().expect("surveys");
        assert!(survey.unreadable.is_empty(), "and nothing is reported as unusable");
    }

    /// An admin role such a machine is given is declared, not exercised.
    ///
    /// A role is not a capability. The roster may say this device is an admin —
    /// another admin may have promoted it — and signing on the strength of that
    /// would put the network's authority behind a key the platform cannot
    /// protect, which is the finding being closed.
    #[tokio::test]
    async fn an_admin_role_this_machine_cannot_hold_is_declared_and_not_used() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");

        // From here this machine cannot hold an admin's key, though the roster
        // still says it is one.
        let service = fixture.service.with_keys(Arc::new(MemberOnly));

        let refused = service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("laptop".to_owned()),
                reason: "sold".to_owned(),
            })
            .await;
        let (Outcome::Declined { message } | Outcome::Failed { message, .. }) = refused else {
            panic!("it must refuse rather than sign: {refused:?}");
        };
        assert!(message.contains("no key store"), "naming why: {message}");
        assert!(message.contains("Nothing was signed"), "and that nothing happened: {message}");

        let node = service.node().await.expect("the fixture holds a network");
        assert!(node.state().await.expect("derives").revoked.is_empty(), "and nothing was");
    }

    /// A rename takes effect here at once: the new name resolves on this device
    /// and the old one no longer does, with nothing restarted.
    #[tokio::test]
    async fn renaming_a_device_takes_effect_here_at_once() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");

        let outcome = fixture
            .service
            .handle(Command::Rename {
                network: None,
                target: crate::control::Target::Name("laptop".to_owned()),
                name: "Studio".to_owned(),
            })
            .await;
        assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");

        let node = fixture.service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        let view = crate::names::Ipv4View::default();
        assert!(
            !crate::names::answer(&state, &view, "studio.example.internal.").is_non_existent(),
            "the new name resolves, in lower case"
        );
        assert!(
            crate::names::answer(&state, &view, "laptop.example.internal.").is_non_existent(),
            "and the old one no longer does"
        );
    }

    /// The anchors an admin names, by the names they answer to, are the
    /// network's anchor list; naming none clears it.
    #[tokio::test]
    async fn an_admin_sets_the_anchors_by_name() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");
        let anchors = |names: &[&str]| Command::SetAnchors {
            network: None,
            anchors: names
                .iter()
                .map(|name| crate::control::Target::Name((*name).to_owned()))
                .collect(),
        };

        let outcome = fixture.service.handle(anchors(&["Laptop"])).await;
        assert!(matches!(outcome, Outcome::Reported(_)), "{outcome:?}");
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        let named = state.devices.named("laptop");
        let laptop_id = named.first().expect("admitted").record.id;
        assert_eq!(state.params.anchors, vec![laptop_id]);

        // The same list again signs nothing.
        let again = fixture.service.handle(anchors(&["laptop"])).await;
        let Outcome::Failed { message, .. } = again else { panic!("{again:?}") };
        assert!(message.contains("already"), "{message}");

        // A name nobody answers to signs nothing.
        let stranger = fixture.service.handle(anchors(&["nobody"])).await;
        let Outcome::Failed { message, .. } = stranger else { panic!("{stranger:?}") };
        assert!(message.contains("Nothing was signed"), "{message}");

        let cleared = fixture.service.handle(anchors(&[])).await;
        assert!(matches!(cleared, Outcome::Reported(_)), "{cleared:?}");
        let state = node.state().await.expect("derives");
        assert!(state.params.anchors.is_empty(), "cleared");
    }

    /// Groups and the policy as an admin changes them (`access-control`): a
    /// preview with nothing signed, then a confirmation carrying the root it
    /// was made against; a stale confirmation and a change past a board's
    /// budget are refused before anything is signed.
    #[tokio::test]
    async fn an_admin_previews_then_signs_groups_and_policy() {
        use crate::control::{PolicyAction, Target};
        use crate::policing::EntryText;

        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let laptop_device = || Target::Name("laptop".to_owned());
        let heads_before = node.heads().await;

        // Groups: previewed, nothing signed; then confirmed.
        let groups = |confirm: Option<String>| Command::Groups {
            network: None,
            device: laptop_device(),
            set: Some(vec!["role:sensore".to_owned()]),
            confirm,
        };
        let preview = fixture.service.handle(groups(None)).await;
        let Outcome::PolicyPreview(preview) = preview else { panic!("{preview:?}") };
        assert!(preview.lines.is_empty(), "no policy: nobody gains or loses: {preview:?}");
        assert!(!preview.first);
        assert_eq!(node.heads().await, heads_before, "a preview signs nothing");
        let signed = fixture.service.handle(groups(Some(preview.against))).await;
        assert!(matches!(signed, Outcome::Reported(_)), "{signed:?}");
        let state = node.state().await.expect("derives");
        let laptop_id = state.devices.named("laptop").first().expect("admitted").record.id;
        assert_eq!(state.settings_of(&laptop_id).groups.len(), 1);

        // The first policy: previewed as such, refused against a stale root,
        // signed against the right one.
        let entry =
            EntryText { from: "*".to_owned(), same: Vec::new(), ports: vec!["tcp 22".to_owned()] };
        let add = |confirm: Option<String>| Command::Policy {
            network: None,
            action: PolicyAction::Add { group: "role:sensore".to_owned(), entry: entry.clone() },
            confirm,
        };
        let preview = fixture.service.handle(add(None)).await;
        let Outcome::PolicyPreview(preview) = preview else { panic!("{preview:?}") };
        assert!(preview.first, "the network's first policy is said");
        assert!(
            preview.lines.iter().any(|line| line.after == "tcp 22" && line.before == "everything"),
            "{preview:?}"
        );
        let stale = fixture.service.handle(add(Some("00".repeat(32)))).await;
        let Outcome::Failed { message, .. } = stale else { panic!("{stale:?}") };
        assert!(message.contains("changed while you were deciding"), "{message}");
        let signed = fixture.service.handle(add(Some(preview.against))).await;
        assert!(matches!(signed, Outcome::Reported(_)), "{signed:?}");
        let state = node.state().await.expect("derives");
        assert!(state.params.policy.is_some(), "the policy is in the roster");
        let shown = fixture
            .service
            .handle(Command::Policy { network: None, action: PolicyAction::Show, confirm: None })
            .await;
        let Outcome::PolicyShown(shown) = shown else { panic!("{shown:?}") };
        assert_eq!(shown.leaves.len(), 1);
        assert!(shown.file.contains("role:sensore"), "{}", shown.file);

        // Applying the exported file changes nothing, and says so.
        let again = fixture
            .service
            .handle(Command::Policy {
                network: None,
                action: PolicyAction::Apply { file: shown.file },
                confirm: None,
            })
            .await;
        let Outcome::Failed { message, .. } = again else { panic!("{again:?}") };
        assert!(message.contains("already"), "{message}");

        // A board: its own leaves past its budget are refused before signing.
        let light = roster::types::OperationBody::SetDevice {
            device: laptop_id,
            change: roster::leaf::SettingsChange {
                mode: Some(roster::leaf::Mode::Light),
                ..roster::leaf::SettingsChange::default()
            },
        };
        let issued = crate::clock::signing_time();
        let network = fixture.service.which(None).await.expect("one network");
        let made_light = fixture
            .service
            .sign_one(&network, &network.label().clone(), &state, light, issued)
            .await;
        assert!(matches!(made_light, Outcome::Reported(_)), "{made_light:?}");
        let mut file = String::new();
        for port in 1..=100_u16 {
            file.push_str(&format!(
                "[[to.\"role:sensore\"]]\nfrom = \"role:x{port}\"\nsame = [\"site\"]\nports = [\"tcp {port}\"]\n\n"
            ));
        }
        let heads = node.heads().await;
        let over = fixture
            .service
            .handle(Command::Policy {
                network: None,
                action: PolicyAction::Apply { file },
                confirm: None,
            })
            .await;
        let Outcome::Failed { message, .. } = over else { panic!("{over:?}") };
        assert!(message.contains("more of the policy than they keep"), "{message}");
        assert_eq!(node.heads().await, heads, "nothing was signed");
    }

    /// An admin's groups are the founder's to change: any admin sees the
    /// preview, which signs nothing, and the signing asks the founder's words.
    #[tokio::test]
    async fn an_admins_groups_are_previewed_freely_and_signed_by_the_founder() {
        use crate::control::Target;

        let fixture = fixture(None).await;
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        let own = state.devices.get(&node.identity().device_id()).expect("held").name.clone();
        let heads = node.heads().await;
        let groups = |confirm: Option<String>| Command::Groups {
            network: None,
            device: Target::Name(own.clone()),
            set: Some(vec!["role:server".to_owned()]),
            confirm,
        };
        let preview = fixture.service.handle(groups(None)).await;
        let Outcome::PolicyPreview(preview) = preview else { panic!("{preview:?}") };
        let signed = fixture.service.handle(groups(Some(preview.against))).await;
        let Outcome::Failed { message, .. } = signed else { panic!("{signed:?}") };
        assert!(message.contains("--founder"), "{message}");
        assert_eq!(node.heads().await, heads, "nothing was signed");
    }

    /// `admin` is nobody's to give, and `*` is a destination: "the admins
    /// reach every device" is one entry, previewed like any other
    /// (`access-control`).
    #[tokio::test]
    async fn the_admins_reach_every_device_by_one_entry() {
        use crate::control::{PolicyAction, Target};
        use crate::policing::EntryText;

        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let heads = node.heads().await;

        let given = fixture
            .service
            .handle(Command::Groups {
                network: None,
                device: Target::Name("laptop".to_owned()),
                set: Some(vec!["admin".to_owned()]),
                confirm: None,
            })
            .await;
        let Outcome::Failed { message, .. } = given else { panic!("{given:?}") };
        assert!(message.contains("nobody gives it"), "{message}");
        assert_eq!(node.heads().await, heads, "nothing was signed");

        let entry = EntryText { from: "admin".to_owned(), same: Vec::new(), ports: Vec::new() };
        let add = |confirm: Option<String>| Command::Policy {
            network: None,
            action: PolicyAction::Add { group: "*".to_owned(), entry: entry.clone() },
            confirm,
        };
        let preview = fixture.service.handle(add(None)).await;
        let Outcome::PolicyPreview(preview) = preview else { panic!("{preview:?}") };
        // The laptop, a member in no group, loses what it opened towards the
        // founder's device; the founder's, an admin, keeps everything.
        assert!(
            preview.lines.iter().any(|line| line.from.groups.is_empty()
                && line.to.groups == ["admin"]
                && line.after == "nothing"),
            "{preview:?}"
        );
        assert!(
            preview.lines.iter().all(|line| line.from.groups != ["admin"]),
            "an admin loses nothing: {preview:?}"
        );
        let signed = fixture.service.handle(add(Some(preview.against))).await;
        assert!(matches!(signed, Outcome::Reported(_)), "{signed:?}");
        let state = node.state().await.expect("derives");
        let policy = state.params.policy.expect("the policy is in the roster");
        assert!(policy.leaf(&roster::leaf::Group::everyone()).is_some(), "the leaf of `*`");
    }

    /// An admin gives a device the lowest free offset, once; moving the block
    /// moves every device at once and keeps every offset; a block too small
    /// for an offset held is refused with nothing signed.
    #[tokio::test]
    async fn an_admin_gives_an_offset_and_moves_the_block() {
        use roster::types::{OperationBody, OperationCore};

        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let give = || Command::GiveIpv4 {
            network: None,
            device: crate::control::Target::Name("laptop".to_owned()),
        };

        let given = fixture.service.handle(give()).await;
        assert!(matches!(given, Outcome::Reported(_)), "{given:?}");
        let state = node.state().await.expect("derives");
        let laptop_id = state.devices.named("laptop").first().expect("admitted").record.id;
        assert_eq!(
            state.settings_of(&laptop_id).ipv4,
            Some(2_u32.to_be_bytes()),
            "after the founder's"
        );
        let again = fixture.service.handle(give()).await;
        let (Outcome::Declined { message } | Outcome::Failed { message, .. }) = again else {
            panic!("{again:?}")
        };
        assert!(message.contains("already"), "{message}");

        let block = |text: &str| Command::SetIpv4Block { network: None, block: text.to_owned() };
        let moved = fixture.service.handle(block("10.9.0.0/24")).await;
        assert!(matches!(moved, Outcome::Reported(_)), "{moved:?}");
        let state = node.state().await.expect("derives");
        let holdings = tunnel::Ipv4Holdings::of_state(&state);
        assert_eq!(holdings.of(&founder.device_id()), Some(std::net::Ipv4Addr::new(10, 9, 0, 1)));
        assert_eq!(holdings.of(&laptop_id), Some(std::net::Ipv4Addr::new(10, 9, 0, 2)));
        assert_eq!(state.settings_of(&laptop_id).ipv4, Some(2_u32.to_be_bytes()), "kept");

        // An offset of 20 does not fit a /28's fourteen hosts.
        let far = OperationCore::new(
            9,
            founder.signing_key().algorithm(),
            OperationBody::SetDevice {
                device: laptop_id,
                change: roster::leaf::SettingsChange {
                    ipv4: Some(Some(20_u32.to_be_bytes())),
                    ..roster::leaf::SettingsChange::default()
                },
            },
            node.heads().await,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        let signed = roster::sign::sign_operation(&far, founder.signer()).expect("signs");
        fixture.service.admit(&signed).await.expect("admits");
        let small = fixture.service.handle(block("10.9.0.0/28")).await;
        let (Outcome::Declined { message } | Outcome::Failed { message, .. }) = small else {
            panic!("{small:?}")
        };
        assert!(message.contains("offset 20") && message.contains("/27"), "{message}");
        assert!(message.contains("Nothing was signed"), "{message}");
        let same = fixture.service.handle(block("10.9.0.0/24")).await;
        let (Outcome::Declined { message } | Outcome::Failed { message, .. }) = same else {
            panic!("{same:?}")
        };
        assert!(message.contains("already"), "{message}");
    }

    /// A light member is not an anchor: light members turn to an anchor for
    /// what they do not hold, and a light member holds no more.
    #[tokio::test]
    async fn a_light_member_is_not_made_an_anchor() {
        use roster::types::{OperationBody, OperationCore};

        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        let laptop_id = state.devices.named("laptop").first().expect("admitted").record.id;
        let light = OperationCore::new(
            3,
            founder.signing_key().algorithm(),
            OperationBody::SetDevice {
                device: laptop_id,
                change: roster::leaf::SettingsChange {
                    mode: Some(roster::leaf::Mode::Light),
                    ..roster::leaf::SettingsChange::default()
                },
            },
            node.heads().await,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        let signed = roster::sign::sign_operation(&light, founder.signer()).expect("signs");
        fixture.service.admit(&signed).await.expect("admits");

        let outcome = fixture
            .service
            .handle(Command::SetAnchors {
                network: None,
                anchors: vec![crate::control::Target::Name("laptop".to_owned())],
            })
            .await;
        let (Outcome::Declined { message } | Outcome::Failed { message, .. }) = outcome else {
            panic!("it must refuse: {outcome:?}");
        };
        assert!(message.contains("light member"), "{message}");
        assert!(message.contains("Nothing was signed"), "{message}");
        assert!(node.state().await.expect("derives").params.anchors.is_empty());
    }

    /// A batch file is put together in parts, reviewed with nothing signed,
    /// and admitted as one with the review the person saw.
    #[tokio::test]
    async fn a_batch_is_staged_reviewed_and_admitted_as_one() {
        use roster::types::KeyPurpose;

        let fixture = fixture(None).await;
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let before = node.state().await.expect("derives").devices.len();
        let device = |n: u32| {
            let board = NodeIdentity::generate().expect("generates");
            let spec = board.device_spec("board", Role::Member, vec![]).expect("spec");
            let hex_of = |purpose: KeyPurpose| {
                spec.keys
                    .iter()
                    .find(|entry| entry.purpose == purpose)
                    .map(|entry| hex::encode(&entry.value))
                    .expect("held")
            };
            crate::control::BatchDevice {
                name: format!("board-{n}"),
                serial: format!("SN{n}"),
                signing: hex_of(KeyPurpose::Signing),
                transport: hex_of(KeyPurpose::Transport),
                attestation: hex_of(KeyPurpose::Attestation),
                policy_room: None,
            }
        };
        for part in [0..3_u32, 3..6] {
            let staged = fixture
                .service
                .handle(Command::StageBatch { network: None, devices: part.map(device).collect() })
                .await;
            assert!(matches!(staged, Outcome::Staged { .. }), "{staged:?}");
        }
        let admit = |reviewed: Option<Vec<String>>| Command::AdmitBatch {
            network: None,
            label: "lot A".to_owned(),
            light: true,
            groups: Vec::new(),
            ipv6_only: false,
            reviewed,
        };
        let review = fixture.service.handle(admit(None)).await;
        let Outcome::BatchReview { count, skipped, mode, .. } = review else {
            panic!("a review first: {review:?}")
        };
        assert_eq!((count, mode.as_str(), skipped.len()), (6, "light", 0));
        assert_eq!(node.state().await.expect("derives").devices.len(), before, "nothing signed");

        let admitted = fixture.service.handle(admit(Some(Vec::new()))).await;
        assert!(matches!(admitted, Outcome::Reported(_)), "{admitted:?}");
        let state = node.state().await.expect("derives");
        assert_eq!(state.devices.len(), before + 6, "all six in");

        // Its boards reach the network themselves: no member dials them.
        let boards: Vec<_> =
            state.devices.iter().filter(|(_, record)| record.name.starts_with("board")).collect();
        assert_eq!(boards.len(), 6);
        for (_, record) in boards {
            assert_eq!(node.admitted_alone_at(&record.added_by).await, None, "{}", record.name);
        }
    }

    /// A network larger than a page lists its devices a page at a time: the
    /// report holds the first and counts them all, and the pages after it hold
    /// every other device once, to the last (`scalable-membership` 16.6).
    #[tokio::test]
    async fn a_large_network_lists_its_devices_a_page_at_a_time() {
        use roster::types::KeyPurpose;

        const BOARDS: u32 = 250;
        let fixture = fixture(None).await;
        let device = |n: u32| {
            let board = NodeIdentity::generate().expect("generates");
            let spec = board.device_spec("board", Role::Member, vec![]).expect("spec");
            let hex_of = |purpose: KeyPurpose| {
                spec.keys
                    .iter()
                    .find(|entry| entry.purpose == purpose)
                    .map(|entry| hex::encode(&entry.value))
                    .expect("held")
            };
            crate::control::BatchDevice {
                name: format!("board-{n}"),
                serial: format!("SN{n}"),
                signing: hex_of(KeyPurpose::Signing),
                transport: hex_of(KeyPurpose::Transport),
                attestation: hex_of(KeyPurpose::Attestation),
                policy_room: None,
            }
        };
        for part in (0..BOARDS).step_by(50) {
            let devices = (part..part.saturating_add(50)).map(device).collect();
            let staged =
                fixture.service.handle(Command::StageBatch { network: None, devices }).await;
            assert!(matches!(staged, Outcome::Staged { .. }), "{staged:?}");
        }
        let admitted = fixture
            .service
            .handle(Command::AdmitBatch {
                network: None,
                label: "lot A".to_owned(),
                light: true,
                groups: Vec::new(),
                ipv6_only: false,
                reviewed: Some(Vec::new()),
            })
            .await;
        assert!(matches!(admitted, Outcome::Reported(_)), "{admitted:?}");

        let asked = fixture.service.handle(Command::Peers { network: None, after: None }).await;
        let Outcome::Reported(report) = asked else { panic!("a report: {asked:?}") };
        let network = report.only().expect("one network");
        assert_eq!(network.peers.len(), crate::control::PEERS_PAGE, "the first page");
        assert_eq!(network.peer_count, BOARDS as usize, "counted whole");
        assert!(network.full_members.is_empty(), "light boards, and the founder is this device");
        let mut seen: BTreeSet<String> =
            network.peers.iter().map(|peer| peer.name.clone()).collect();
        let mut after = network.peers_after.clone();
        let label = network.label.clone();
        let mut pages = 1_usize;
        while let Some(cursor) = after {
            let asked = fixture
                .service
                .handle(Command::Peers { network: Some(label.clone()), after: Some(cursor) })
                .await;
            let Outcome::Peers(page) = asked else { panic!("a page: {asked:?}") };
            assert!(page.peers.len() <= crate::control::PEERS_PAGE);
            for peer in page.peers {
                assert!(seen.insert(peer.name.clone()), "{} listed twice", peer.name);
            }
            after = page.after;
            pages = pages.saturating_add(1);
        }
        assert_eq!(seen.len(), BOARDS as usize, "every board, once");
        assert_eq!(pages, 3);

        // A cursor that is none, and a page asked of no network, are refused.
        for wrong in [
            Command::Peers { network: Some(label.clone()), after: Some("zz".to_owned()) },
            Command::Peers { network: None, after: Some("00".repeat(32)) },
        ] {
            let refused = fixture.service.handle(wrong).await;
            assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");
        }
    }

    /// Revoking an admin whose batch this device holds only by its header asks
    /// first: it says what the revocation voids and signs nothing, and the same
    /// revocation sent with the acknowledgement goes ahead.
    #[tokio::test]
    async fn revoking_an_admin_says_what_it_voids_before_signing() {
        use roster::batch::{BatchEntry, BatchHeader};
        use roster::types::{OperationBody, OperationCore};

        let fixture = fixture(None).await;
        let node = fixture.service.node().await.expect("the fixture holds a network");
        let network = node.state().await.expect("derives").network;
        let deputy = NodeIdentity::generate().expect("generates");
        let promoted = founder_signed_on(
            &node,
            OperationBody::AddDevice(
                deputy.device_spec("deputy", Role::Admin, vec![]).expect("spec"),
            ),
        )
        .await;
        fixture.service.admit(&promoted).await.expect("admits");

        // The deputy's batch, of which this device holds the header alone.
        let entries: Vec<BatchEntry> = (0..3)
            .map(|index| {
                let board = NodeIdentity::generate().expect("generates");
                let spec = board.device_spec("board", Role::Member, vec![]).expect("spec");
                BatchEntry {
                    keys: spec.keys,
                    name: format!("board-{index}"),
                    serial: Vec::new(),
                    ipv4: None,
                }
            })
            .collect();
        let header =
            BatchHeader::for_entries(&entries, roster::leaf::Mode::Light, Vec::new(), None, "lot")
                .expect("a header");
        let batch = OperationCore::new(
            crate::clock::signing_time(),
            deputy.signing_key().algorithm(),
            OperationBody::AdmitBatch(header),
            node.heads().await,
            deputy.signing_key().key_id(),
            network,
        )
        .expect("well-formed");
        fixture
            .service
            .admit(&deputy.sign_operation(&batch).expect("signs"))
            .await
            .expect("admits the header");

        let revoke = |voiding: bool| {
            let (network, target, reason) =
                (None, crate::control::Target::Name("deputy".to_owned()), "lost".to_owned());
            if voiding {
                Command::RevokeVoiding { network, target, reason }
            } else {
                Command::Revoke { network, target, reason }
            }
        };
        let asked = as_the_founder(&fixture.service, revoke(false)).await;
        let Outcome::WouldVoid { voids, .. } = asked else {
            panic!("it must ask first: {asked:?}")
        };
        assert!(voids.contains("voids 1 act"), "{voids}");
        assert!(node.state().await.expect("derives").revoked.is_empty(), "nothing was signed");

        let done = as_the_founder(&fixture.service, revoke(true)).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        assert_eq!(node.state().await.expect("derives").revoked.len(), 1, "and now it is revoked");
    }

    /// A machine that cannot hold an admin's key renames nothing, as it revokes
    /// nothing.
    #[tokio::test]
    async fn a_machine_that_cannot_be_an_admin_renames_nothing() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");
        let service = fixture.service.with_keys(Arc::new(MemberOnly));

        let outcome = service
            .handle(Command::Rename {
                network: None,
                target: crate::control::Target::Name("laptop".to_owned()),
                name: "studio".to_owned(),
            })
            .await;
        let Outcome::Failed { message, .. } = outcome else {
            panic!("expected a refusal, got {outcome:?}");
        };
        assert!(message.contains("Nothing was signed"), "{message}");

        let node = service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        assert!(state.devices.values().any(|record| record.name == "laptop"), "still `laptop`");
    }

    /// Being a member is untouched by any of this.
    #[tokio::test]
    async fn a_machine_that_cannot_be_an_admin_is_still_a_member() {
        let fixture = fixture(None).await;
        let service = fixture.service.with_keys(Arc::new(MemberOnly));

        // It holds its network, reports it, and brings it up.
        assert!(service.node().await.is_some(), "it holds the network");
        service.bring_up(None).await.expect("comes up");
        assert_eq!(Tunnel::Up, service.tunnel().await);
        assert!(!service.report().await.networks.is_empty(), "and says so");
    }

    /// A key this process holds takes none of the two-step path.
    ///
    /// The whole of the branch is `answers_here`, so a device that holds its own
    /// key must be exactly as it was: one command, one answer, nobody asked.
    #[tokio::test]
    async fn a_key_held_here_finishes_in_one_exchange() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");

        let done = fixture
            .service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("laptop".to_owned()),
                reason: "sold".to_owned(),
            })
            .await;
        assert!(
            matches!(done, Outcome::Reported(_)),
            "a held key signs where it stands, and is never asked for: {done:?}"
        );

        let node = fixture.service.node().await.expect("the fixture holds a network");
        assert!(!node.state().await.expect("derives").revoked.is_empty(), "and it is revoked");
    }

    /// The report says where each network's key is kept, and says it per network.
    ///
    /// A device may hold one network founded where the key store could keep the
    /// key and another that predates it, so this is not a fact about the device.
    #[tokio::test]
    async fn each_network_says_where_its_signing_key_is_kept() {
        let custodian = Arc::new(Lockable::new(0x3a));
        let (service, _machine, _scratch) = unjoined().await;

        // One network with the key in a store.
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));
        found_one(&service).await;

        // And one with the key held here.
        let service = service.with_keys(Arc::new(crate::keys::PlatformKeys));
        let founded = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "lavoro".to_owned(),
                name: "desktop".to_owned(),
                suffix: "work.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;
        assert!(!matches!(founded, Outcome::Failed { .. }), "{founded:?}");

        let report = service.report().await;
        let custody = |label: &str| {
            report
                .networks
                .iter()
                .find(|network| network.label == label)
                .map(|network| network.custody)
        };
        assert_eq!(Some(crate::control::Custody::KeyStore), custody("casa"));
        assert_eq!(Some(crate::control::Custody::HeldHere), custody("lavoro"));
    }

    /// **A passphrase is not a key store**, and the report is the platform's
    /// word for which one it is, not a guess from the identity.
    #[tokio::test]
    async fn a_passphrase_is_reported_as_its_own_custody() {
        struct Sealed(Keystore);

        impl crate::keys::Keys for Sealed {
            fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
                self.0.identity(paths)
            }

            fn custody_of(&self, _identity: &NodeIdentity) -> crate::control::Custody {
                crate::control::Custody::Passphrase
            }
        }

        let custodian = Arc::new(Lockable::new(0x3b));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Sealed(Keystore { custodian })));
        found_one(&service).await;

        let report = service.report().await;
        let network = report.networks.first().expect("one network");
        assert_eq!(crate::control::Custody::Passphrase, network.custody);
        assert_eq!("in a file sealed with a passphrase", network.custody.to_string());
        assert_ne!(
            crate::control::Custody::KeyStore.to_string(),
            network.custody.to_string(),
            "never worded as a key store"
        );
    }

    /// A machine that cannot be an admin says so, even holding no network.
    ///
    /// It is the answer to why founding was refused, and a device that has just
    /// been refused holds nothing for the answer to hang on.
    #[tokio::test]
    async fn a_machine_that_cannot_be_an_admin_says_so_holding_nothing() {
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(MemberOnly));

        let report = service.report().await;
        assert!(report.networks.is_empty(), "it holds nothing");
        let said = report.admin_refusal.clone().expect("and says why it cannot be an admin");
        assert!(said.contains("no key store"), "{said}");

        let drawn = report.to_string();
        assert!(drawn.contains("cannot be an admin"), "and it is drawn: {drawn}");
        assert!(drawn.contains("member"), "with what it can do instead: {drawn}");
    }

    /// And nothing is said about how a peer holds its key.
    ///
    /// This device cannot observe that. Saying it would be presenting an
    /// assumption as an observation, which §2.5 is about.
    #[tokio::test]
    async fn nothing_is_claimed_about_how_a_peer_holds_its_key() {
        let fixture = fixture(None).await;
        let founder = Arc::clone(
            fixture.service.node().await.expect("the fixture holds a network").identity(),
        );
        let laptop = add_a_device(&fixture.service, &founder).await;
        fixture.service.admit(&laptop).await.expect("admits");

        let report = fixture.service.report().await;
        let peers = report.peers(None).to_string();
        assert!(peers.contains("laptop"), "the peer is listed: {peers}");
        assert!(
            !peers.contains("key store") && !peers.contains("signing key"),
            "and nothing is said about its key: {peers}"
        );
    }

    // ---- keys a custodian holds --------------------------------------------

    /// A P-256 key that signs while allowed and declines otherwise, as a phone's
    /// keystore behind the lock screen does.
    struct Lockable {
        key: roster::sign::P256Signer,
        allowed: std::sync::atomic::AtomicBool,
        /// Whether this process can reach the key at all.
        ///
        /// A phone's keystore can: `sign_request` blocks and comes back. A
        /// desktop's machine key store cannot, because it answers only in the
        /// session of the person who owns it, and that is a different process.
        /// Held on one custodian so a test can found a network while the key is
        /// reachable and then take it away — the same identity, seen from the two
        /// sides of that line.
        here: std::sync::atomic::AtomicBool,
        /// How many more times it will sign before a person stops answering.
        left: std::sync::atomic::AtomicUsize,
    }

    impl Lockable {
        /// Reachable and willing: a keystore behind an unlocked phone.
        fn new(scalar: u8) -> Self {
            Self {
                key: roster::sign::P256Signer::from_scalar([scalar; 32]).expect("inside the order"),
                allowed: std::sync::atomic::AtomicBool::new(true),
                here: std::sync::atomic::AtomicBool::new(true),
                left: std::sync::atomic::AtomicUsize::new(usize::MAX),
            }
        }

        /// The key stops being usable from this process.
        fn moves_out_of_reach(&self) {
            self.here.store(false, std::sync::atomic::Ordering::SeqCst);
        }

        /// Signs as the component that can reach the key would.
        fn signs(&self, message: &[u8]) -> Vec<u8> {
            roster::sign::Signer::sign(&self.key, message).expect("signs")
        }
    }

    impl identity::detached::KeyCustodian for Lockable {
        fn public_key(&self) -> roster::sign::PublicKey {
            roster::sign::Signer::public_key(&self.key)
        }

        fn answers_here(&self) -> bool {
            self.here.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn sign_request(
            &self,
            request: &identity::detached::SigningRequest,
        ) -> identity::Result<Vec<u8>> {
            // The second net, and it is second on purpose.
            //
            // Whether an act stops and asks is decided from the key — from
            // `answers_here` — never from a list of command names, because a
            // list is a thing somebody forgets to add to. An act that forgets to
            // ask is caught first by `SigningKey::sign_request`, which refuses
            // with `SignedElsewhere` rather than blocking on something that will
            // never answer; `identity`'s own tests hold that, and removing a
            // branch here produces that refusal and not this panic.
            //
            // This one catches the case that net does not: somebody removing the
            // net. It costs one load and it means every test below that puts a
            // key out of reach is also a test that nothing signed with it behind
            // their back — including an act added later that nobody thought to
            // check here.
            assert!(
                self.here.load(std::sync::atomic::Ordering::SeqCst),
                "something signed with a key this process cannot reach. The act must prepare \
                 the request and have somebody else sign it; whatever reached here decided \
                 that from something other than the key."
            );
            let budget = self.left.fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |left| left.checked_sub(1),
            );
            if self.allowed.load(std::sync::atomic::Ordering::SeqCst) && budget.is_ok() {
                Ok(roster::sign::Signer::sign(&self.key, request.message())?)
            } else {
                Err(identity::Error::Declined)
            }
        }
    }

    /// Keys whose signing half only the custodian holds, stored the way a phone
    /// stores them: the public half and a name, never the private material.
    struct Keystore {
        custodian: Arc<Lockable>,
    }

    impl identity::store::Custodians for Keystore {
        fn find(
            &self,
            _reference: &str,
        ) -> identity::Result<Option<Arc<dyn identity::detached::KeyCustodian + Send + Sync>>>
        {
            Ok(Some(Arc::clone(&self.custodian)
                as Arc<dyn identity::detached::KeyCustodian + Send + Sync>))
        }
    }

    impl crate::keys::Keys for Keystore {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            let path = paths.identity();
            let failed = |cause: identity::Error| Error::State {
                path: path.clone(),
                cause: cause.to_string(),
            };
            if path.exists() {
                return identity::store::load_with(&path, &identity::store::PlatformSealer, self)
                    .map_err(failed);
            }
            paths.create()?;
            let transport = identity::PrivateKey::generate(roster::types::Algorithm::Ed25519)
                .map_err(failed)?;
            let attestation = identity::PrivateKey::generate(roster::types::Algorithm::Ed25519)
                .map_err(failed)?;
            let custodian = Arc::clone(&self.custodian)
                as Arc<dyn identity::detached::KeyCustodian + Send + Sync>;
            let made = NodeIdentity::with_custodian(
                "peerfectly.test.signing",
                custodian,
                transport,
                attestation,
            )
            .map_err(failed)?;
            identity::store::save_with(&made, &path, &identity::store::PlatformSealer)
                .map_err(failed)?;
            Ok(made)
        }
    }

    /// Keys whose signing key must be **made** somewhere else, not only used
    /// there.
    ///
    /// The machine's key store on Windows behaves like this: it asks a person
    /// before it will protect a key, the asking needs a desktop, and a daemon
    /// running as the machine has none.
    struct Elsewhere {
        inner: Keystore,
        /// Set when the daemon was told the key exists.
        told: std::sync::atomic::AtomicBool,
        /// Every name handed out, in order. Fresh each time, as the platform's are.
        named: std::sync::Mutex<Vec<String>>,
    }

    impl identity::store::Custodians for Elsewhere {
        fn find(
            &self,
            reference: &str,
        ) -> identity::Result<Option<Arc<dyn identity::detached::KeyCustodian + Send + Sync>>>
        {
            self.inner.find(reference)
        }
    }

    impl crate::keys::Keys for Elsewhere {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            self.inner.identity(paths)
        }

        fn must_be_made_elsewhere(&self, paths: &Paths) -> Option<crate::keys::Asked> {
            if paths.identity().exists() {
                return None;
            }
            let mut named = self.named.lock().expect("not poisoned");
            let name = format!("peerfectly.casa.{}.signing", named.len());
            named.push(name.clone());
            Some(crate::keys::Asked { name, network: "casa".to_owned() })
        }

        fn identity_from(&self, paths: &Paths, made: &crate::keys::Made) -> Result<NodeIdentity> {
            let asked = self.named.lock().expect("not poisoned").first().cloned();
            assert_eq!(
                asked.as_deref(),
                Some(made.name.as_str()),
                "the key the person was asked to make"
            );
            self.told.store(true, std::sync::atomic::Ordering::SeqCst);
            self.inner.identity(paths)
        }
    }

    /// Keys on a machine that cannot protect a signing key: Windows without a
    /// usable TPM (`MemberOnlyKeys`).
    struct Unprotected;

    impl crate::keys::Keys for Unprotected {
        fn identity(&self, paths: &Paths) -> Result<NodeIdentity> {
            crate::state::identity_of(paths)
        }

        fn admin_refusal(&self) -> Option<String> {
            Some("this machine's key store cannot hold a signing key".to_owned())
        }
    }

    /// **A machine that cannot protect a signing key refuses to join as an
    /// admin before anything is made**, and joins as a member.
    #[tokio::test]
    async fn an_unprotected_machine_joins_only_as_a_member() {
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Unprotected) as Arc<dyn crate::keys::Keys>);
        let join = |admin| Command::Join {
            invite: invited_at("127.0.0.1:1"),
            name: "laptop".to_owned(),
            admin,
        };

        let refused = service.handle(join(true)).await;
        assert!(
            matches!(&refused, Outcome::Failed { message, .. }
                if message.contains("cannot join a network as an admin")
                    && message.contains("key store cannot hold")
                    && message.contains("without --admin")),
            "{refused:?}"
        );
        assert!(service.joins.lock().await.is_empty(), "no join was begun");
        let made = std::fs::read_dir(service.home().networks())
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(made, 0, "nothing was made");

        let started = service.handle(join(false)).await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "as a member: {started:?}");
    }

    /// **A member's join asks the custody for nothing**: on a platform that
    /// makes every admin's key where a person is (the Linux command line, the
    /// Windows session), a member's join starts at once, with no key asked for.
    #[tokio::test]
    async fn a_members_join_asks_the_custody_for_nothing() {
        let custodian = Arc::new(Lockable::new(0x3f));
        let keys = Arc::new(Elsewhere {
            inner: Keystore { custodian: Arc::clone(&custodian) },
            told: std::sync::atomic::AtomicBool::new(false),
            named: std::sync::Mutex::default(),
        });
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);

        let started = service
            .handle(Command::Join {
                invite: invited_at("127.0.0.1:1"),
                name: "laptop".to_owned(),
                admin: false,
            })
            .await;
        assert!(matches!(started, Outcome::JoinStarted { .. }), "it starts at once: {started:?}");
        assert!(keys.named.lock().expect("not poisoned").is_empty(), "no key was asked for");
        assert!(!keys.told.load(std::sync::atomic::Ordering::SeqCst), "and none was made");
    }

    /// **A join's key is asked for with no network named**: the network has no
    /// name here until it arrives, and the label it waits under is a
    /// placeholder a person must not be shown as if it were one.
    #[tokio::test]
    async fn a_join_asks_for_its_key_without_naming_a_placeholder() {
        let custodian = Arc::new(Lockable::new(0x3e));
        let keys = Arc::new(Elsewhere {
            inner: Keystore { custodian: Arc::clone(&custodian) },
            told: std::sync::atomic::AtomicBool::new(false),
            named: std::sync::Mutex::default(),
        });
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);

        let asked = service
            .handle(Command::Join {
                invite: invited_at("127.0.0.1:1"),
                name: "laptop".to_owned(),
                admin: true,
            })
            .await;
        let Outcome::NeedsKey(wanted) = asked else {
            panic!("it must stop and ask for a key: {asked:?}");
        };
        assert_eq!("", wanted.network, "no name, rather than the placeholder");
    }

    /// **A founding stops to have its key made, and nothing exists until it is.**
    ///
    /// Found on a real machine: the daemon became a service, and the key store's
    /// *protect this key* prompt has no desktop in Session 0 — `NCryptFinalizeKey`
    /// came back `0x800706BE`. Making the key had to move to where the person is,
    /// which is where the signature already went, one step earlier.
    #[tokio::test]
    async fn a_founding_stops_to_have_its_key_made_where_a_person_is() {
        let custodian = Arc::new(Lockable::new(0x32));
        let keys = Arc::new(Elsewhere {
            inner: Keystore { custodian: Arc::clone(&custodian) },
            told: std::sync::atomic::AtomicBool::new(false),
            named: std::sync::Mutex::default(),
        });
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::clone(&keys) as Arc<dyn crate::keys::Keys>);

        let asked = service.handle(founding_casa()).await;
        let Outcome::NeedsKey(wanted) = asked else {
            panic!("it must stop and ask for a key: {asked:?}");
        };
        assert_eq!(
            keys.named.lock().expect("not poisoned").first(),
            Some(&wanted.name),
            "the name drawn"
        );
        assert_eq!("casa", wanted.network, "what the key store's prompt will name");

        // **Nothing exists yet**, which is what makes the prompt honest: a person
        // is shown one only for an act that has already passed every refusal.
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(!paths.identity().exists(), "no identity before the key");
        assert!(!keys.told.load(std::sync::atomic::Ordering::SeqCst));

        // An answer under the wrong name ends nothing.
        let wrong = service
            .handle(Command::KeyMade { id: "k-nonsense".to_owned(), public: vec![1, 2, 3] })
            .await;
        assert!(matches!(wrong, Outcome::Failed { .. }), "{wrong:?}");
        assert!(!keys.told.load(std::sync::atomic::Ordering::SeqCst), "and nothing was built");

        // And the right one takes the founding up where it stopped — which is the
        // next thing this key cannot do here, signing.
        let on =
            service.handle(Command::KeyMade { id: wanted.id.clone(), public: vec![4, 5, 6] }).await;
        assert!(keys.told.load(std::sync::atomic::Ordering::SeqCst), "the key was taken up");
        // This fixture's key does answer here once it exists, so the founding runs
        // to the end. What is asserted is that it **resumed** — the act was taken
        // up where it stopped rather than having to be asked for again.
        assert!(matches!(on, Outcome::Reported(_)), "the founding carries on: {on:?}");
        assert!(paths.identity().exists(), "and the identity is written");
        assert!(service.node().await.is_some(), "and the network exists");

        // The act was taken out: a second answer completes nothing.
        let again = service.handle(Command::KeyMade { id: wanted.id, public: vec![4, 5, 6] }).await;
        assert!(matches!(again, Outcome::Failed { .. }), "{again:?}");
    }

    /// Answers a batch as the component that can reach the key would: one
    /// signature per item, in order.
    async fn answer_batch(
        service: &Service,
        wanted: crate::control::SignaturesWanted,
        custodian: &Lockable,
    ) -> Outcome {
        let signatures = wanted.items.iter().map(|item| custodian.signs(&item.message)).collect();
        service.handle(Command::Signed { id: wanted.id, signatures }).await
    }

    /// A revocation on a device whose key this process cannot reach.
    ///
    /// The exchange end to end: the daemon prepares and stops without signing,
    /// somebody else signs the exact bytes it prepared, and the revocation lands.
    /// Nothing about the roster's rules changes because of where the key lives.
    #[tokio::test]
    async fn a_key_out_of_reach_turns_an_act_into_a_batch() {
        let custodian = Arc::new(Lockable::new(0x32));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device_signed_by(&service, &founder, &custodian).await;
        service.admit(&laptop).await.expect("admits");

        // From here the key is where this process cannot reach it.
        custodian.moves_out_of_reach();

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else {
            panic!("the daemon must stop and ask, not sign: {asked:?}");
        };
        assert_eq!("casa", wanted.network, "it says whose key");
        // Founded a moment ago with its snapshot, so none is owed: one item.
        assert_eq!(1, wanted.items.len(), "{wanted:?}");
        let item = wanted.items.first().expect("one");
        assert!(!item.message.is_empty(), "there are bytes to sign");
        assert!(!item.payload.is_empty(), "and an act to show a person");
        assert_eq!(crate::control::SigningKind::Operation, item.kind);

        // Nothing has happened yet, which is the whole of what "prepared" means.
        let node = service.node().await.expect("the fixture holds a network");
        assert!(
            node.state().await.expect("derives").revoked.is_empty(),
            "nothing was signed while the request was outstanding"
        );

        let done = answer_batch(&service, wanted, &custodian).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");

        assert!(
            !node.state().await.expect("derives").revoked.is_empty(),
            "and the revocation is in the roster"
        );
    }

    /// A signature over something else completes nothing.
    ///
    /// The binding is the cryptography's: what was prepared is what verifies, so
    /// a signature obtained for one act cannot finish another.
    #[tokio::test]
    async fn a_signature_over_other_bytes_completes_nothing() {
        let custodian = Arc::new(Lockable::new(0x33));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device_signed_by(&service, &founder, &custodian).await;
        service.admit(&laptop).await.expect("admits");
        custodian.moves_out_of_reach();

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };

        let refused = service
            .handle(Command::Signed {
                id: wanted.id.clone(),
                signatures: vec![custodian.signs(b"some other bytes entirely")],
            })
            .await;
        assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");

        let node = service.node().await.expect("the fixture holds a network");
        assert!(node.state().await.expect("derives").revoked.is_empty(), "and nothing was revoked");
    }

    /// One answer, one act. A replayed answer finds nothing left to complete,
    /// which matters because a revocation cannot be withdrawn.
    #[tokio::test]
    async fn the_same_signature_cannot_be_used_twice() {
        let custodian = Arc::new(Lockable::new(0x34));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device_signed_by(&service, &founder, &custodian).await;
        service.admit(&laptop).await.expect("admits");
        custodian.moves_out_of_reach();

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };
        let signatures: Vec<Vec<u8>> =
            wanted.items.iter().map(|item| custodian.signs(&item.message)).collect();

        let first = service
            .handle(Command::Signed { id: wanted.id.clone(), signatures: signatures.clone() })
            .await;
        assert!(matches!(first, Outcome::Reported(_)), "{first:?}");

        let again = service.handle(Command::Signed { id: wanted.id, signatures }).await;
        assert!(
            matches!(again, Outcome::Failed { .. }),
            "the second time finds nothing: {again:?}"
        );
    }

    /// A person declining says so, and the daemon lets the act go at once rather
    /// than holding it until it expires.
    #[tokio::test]
    async fn saying_it_will_not_be_signed_ends_the_act() {
        let custodian = Arc::new(Lockable::new(0x35));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device_signed_by(&service, &founder, &custodian).await;
        service.admit(&laptop).await.expect("admits");
        custodian.moves_out_of_reach();

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };

        assert_eq!(
            Outcome::Done,
            service.handle(Command::NotSigned { id: wanted.id.clone() }).await
        );

        let late = answer_batch(&service, wanted, &custodian).await;
        assert!(matches!(late, Outcome::Failed { .. }), "the act is over: {late:?}");

        let node = service.node().await.expect("the fixture holds a network");
        assert!(
            node.state().await.expect("derives").revoked.is_empty(),
            "and the network is exactly as it was"
        );
    }

    /// **Founding on a device whose key this process cannot reach is one batch.**
    ///
    /// The genesis is the only thing a person signs. The network's first root
    /// follows it unasked, signed with the attestation key, so the network has
    /// one from the moment it exists at all.
    #[tokio::test]
    async fn founding_with_a_key_out_of_reach_is_one_batch() {
        let custodian = Arc::new(Lockable::new(0x36));
        custodian.moves_out_of_reach();
        let (service, _machine, scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        let asked = service.handle(founding_casa()).await;
        let Outcome::NeedsSignatures(wanted) = asked else {
            panic!("the daemon must stop and ask, not sign: {asked:?}");
        };
        assert_eq!("casa", wanted.network);
        let kinds: Vec<crate::control::SigningKind> =
            wanted.items.iter().map(|item| item.kind).collect();
        assert_eq!(
            vec![crate::control::SigningKind::Operation],
            kinds,
            "the network itself, and nothing else"
        );

        // No network yet, and nothing that a later start would report as one it
        // cannot carry.
        assert!(service.node().await.is_none(), "nothing was founded while the request was out");
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(!paths.roster().exists(), "and no log was written");

        let done = answer_batch(&service, wanted, &custodian).await;
        assert!(matches!(done, Outcome::Reported(_)), "one answer, and done: {done:?}");

        let node = service.node().await.expect("the network exists now");
        assert_eq!(1, node.state().await.expect("derives").devices.len());
        assert!(
            crate::state::read_snapshot(&paths).is_some(),
            "the network has a snapshot from its first moment, as it must"
        );
        assert!(
            crate::state::read_attestation(&paths).is_some(),
            "and it is dated: the attestation key asks nobody"
        );
        let survey = Home::under(scratch.path()).survey().expect("surveys");
        assert!(survey.unreadable.is_empty(), "and nothing is unusable");
    }

    /// **A bad signature voids the founding**, and the refusal names the item.
    #[tokio::test]
    async fn one_bad_signature_voids_a_founding() {
        let custodian = Arc::new(Lockable::new(0x39));
        custodian.moves_out_of_reach();
        let (service, _machine, scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        let asked = service.handle(founding_casa()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };
        let refused = service
            .handle(Command::Signed {
                id: wanted.id,
                signatures: vec![custodian.signs(b"not the genesis")],
            })
            .await;
        let Outcome::Failed { message, .. } = refused else { panic!("refused: {refused:?}") };
        assert!(message.contains("item 1"), "and says which: {message}");

        assert!(service.node().await.is_none(), "no network");
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(!paths.root().exists(), "the attempt's directory is gone");
        let survey = Home::under(scratch.path()).survey().expect("surveys");
        assert!(survey.unreadable.is_empty(), "and nothing is reported as unusable");
    }

    /// A founding whose signatures never verify leaves nothing behind.
    ///
    /// The same obligation the synchronous path already carries for a declined
    /// prompt: an attempt that produced nothing must not be reported at the next
    /// start as a network this daemon cannot carry.
    #[tokio::test]
    async fn a_founding_nobody_signs_leaves_no_network_behind() {
        let custodian = Arc::new(Lockable::new(0x37));
        custodian.moves_out_of_reach();
        let (service, _machine, scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        let asked = service.handle(founding_casa()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };

        let signatures = wanted.items.iter().map(|_| custodian.signs(b"not the genesis")).collect();
        let refused = service.handle(Command::Signed { id: wanted.id, signatures }).await;
        assert!(matches!(refused, Outcome::Failed { .. }), "{refused:?}");

        assert!(service.node().await.is_none(), "no network");
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(!paths.root().exists(), "the attempt's directory is gone");
        let survey = Home::under(scratch.path()).survey().expect("surveys");
        assert!(survey.unreadable.is_empty(), "and nothing is reported as unusable");
    }

    /// **Declining a founding leaves nothing**: no network, and not the
    /// directory and identity the founding had made before it stopped.
    #[tokio::test]
    async fn declining_a_founding_leaves_nothing() {
        let custodian = Arc::new(Lockable::new(0x3d));
        custodian.moves_out_of_reach();
        let (service, _machine, scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        let asked = service.handle(founding_casa()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(paths.root().exists(), "the founding made its directory before it asked");

        assert_eq!(Outcome::Done, service.handle(Command::NotSigned { id: wanted.id }).await);

        assert!(service.node().await.is_none(), "no network");
        assert!(!paths.root().exists(), "and no directory");
        let survey = Home::under(scratch.path()).survey().expect("surveys");
        assert!(survey.unreadable.is_empty(), "and nothing is reported as unusable");
    }

    /// **A founding left to expire leaves nothing either**, once the daemon next
    /// looks at what is waiting.
    #[tokio::test]
    async fn a_founding_left_to_expire_leaves_nothing() {
        let custodian = Arc::new(Lockable::new(0x3e));
        custodian.moves_out_of_reach();
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        let asked = service.handle(founding_casa()).await;
        assert!(matches!(asked, Outcome::NeedsSignatures(_)), "{asked:?}");
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));

        // Something else is prepared after the founding's wait has run out.
        let lapsed = {
            let mut unsigned = service.unsigned.lock().await;
            let _later = unsigned.issue_for(
                Vec::new(),
                Resume::Renaming {
                    label: Label::new("later").expect("a label"),
                    prepared_against: crate::signing::Moment { heads: Vec::new(), snapshot: None },
                },
                crate::clock::now_ms().saturating_add(crate::signing::WAITS_FOR + 1),
                crate::control::Caller::Unattributed,
            );
            unsigned.lapsed()
        };
        assert_eq!(1, lapsed.len(), "the founding expired");
        service.tidy_after(lapsed).await;

        assert!(!paths.root().exists(), "and its directory is gone");
    }

    /// **A roster that moved while a person decided voids the batch.** Another
    /// admin's operation arrives between preparing a revocation and answering
    /// it: what was shown is no longer what it would do, so nothing is applied
    /// and the person is told to run it again.
    #[tokio::test]
    async fn a_roster_that_moved_voids_the_batch() {
        let custodian = Arc::new(Lockable::new(0x3f));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device_signed_by(&service, &founder, &custodian).await;
        service.admit(&laptop).await.expect("admits");
        custodian.moves_out_of_reach();

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };

        // Meanwhile, an operation arrives.
        let tablet = add_named_device_signed_by(&service, &founder, &custodian, "tablet").await;
        service.admit(&tablet).await.expect("admits");

        let refused = answer_batch(&service, wanted, &custodian).await;
        let Outcome::Failed { message, .. } = refused else { panic!("refused: {refused:?}") };
        assert!(message.contains("changed while you were deciding"), "{message}");
        assert!(message.contains("Nothing was applied"), "{message}");

        let node = service.node().await.expect("the fixture holds a network");
        assert!(node.state().await.expect("derives").revoked.is_empty(), "nothing was revoked");
    }

    /// Founding the network these tests act on.
    /// A firewall held in memory: the rules exposing wrote, and what sweeps kept.
    #[derive(Default)]
    struct Firewalled {
        rules: std::sync::Mutex<Vec<crate::exposing::Rule>>,
    }

    impl Firewalled {
        fn rules(&self) -> Vec<crate::exposing::Rule> {
            self.rules.lock().expect("not poisoned").clone()
        }
    }

    #[async_trait::async_trait]
    impl crate::exposing::Exposing for Firewalled {
        async fn expose(&self, rule: &crate::exposing::Rule) -> core::result::Result<(), String> {
            let mut rules = self.rules.lock().expect("not poisoned");
            rules.retain(|held| {
                (held.network, held.protocol, held.port) != (rule.network, rule.protocol, rule.port)
            });
            rules.push(rule.clone());
            Ok(())
        }
        async fn unexpose(
            &self,
            network: &NetworkId,
            protocol: crate::exposing::Protocol,
            port: u16,
        ) -> core::result::Result<bool, String> {
            let mut rules = self.rules.lock().expect("not poisoned");
            let before = rules.len();
            rules.retain(|held| {
                (held.network, held.protocol, held.port) != (*network, protocol, port)
            });
            Ok(rules.len() != before)
        }
        async fn held(&self) -> core::result::Result<Vec<crate::exposing::Held>, String> {
            Ok(self
                .rules()
                .into_iter()
                .map(|rule| crate::exposing::Held {
                    network: rule.network,
                    protocol: rule.protocol,
                    port: rule.port,
                })
                .collect())
        }
        async fn forget(&self, network: &NetworkId) -> core::result::Result<usize, String> {
            let mut rules = self.rules.lock().expect("not poisoned");
            let before = rules.len();
            rules.retain(|held| held.network != *network);
            Ok(before.saturating_sub(rules.len()))
        }
        async fn sweep(&self, kept: &[NetworkId]) -> core::result::Result<usize, String> {
            let mut rules = self.rules.lock().expect("not poisoned");
            let before = rules.len();
            rules.retain(|held| kept.contains(&held.network));
            Ok(before.saturating_sub(rules.len()))
        }
    }

    fn casa_tcp(verb: &str, port: u16) -> Command {
        let network = Some("casa".to_owned());
        let protocol = crate::exposing::Protocol::Tcp;
        if verb == "expose" {
            Command::Expose { network, protocol, port }
        } else {
            Command::Unexpose { network, protocol, port }
        }
    }

    fn person(name: &str, privileged: bool) -> crate::control::Caller {
        crate::control::Caller::Identified {
            name: format!("S-1-5-21-{name}"),
            privileged,
            could_be_privileged: false,
        }
    }

    /// **The owner, as an administrator, and nobody else.** A firewall rule is
    /// the machine's: the owner without elevation is told the elevation is
    /// missing, and an administrator who is not the owner is told whose it is.
    #[tokio::test]
    async fn exposing_is_the_owners_as_an_administrator() {
        let (service, _machine, _scratch) = unjoined().await;
        let firewall = Arc::new(Firewalled::default());
        let service =
            service.with_exposing(Arc::clone(&firewall) as Arc<dyn crate::exposing::Exposing>);
        service.handle_for(&person("alice", true), founding_casa()).await;
        service.handle_for(&person("alice", false), Command::Up { network: None }).await;

        let unelevated =
            service.handle_for(&person("alice", false), casa_tcp("expose", 8000)).await;
        let Outcome::NotAllowed { message } = unelevated else { panic!("{unelevated:?}") };
        assert!(message.contains("administrator"), "the elevation is what is missing: {message}");

        let stranger = service.handle_for(&person("bob", true), casa_tcp("expose", 8000)).await;
        let Outcome::NotAllowed { message } = stranger else { panic!("{stranger:?}") };
        assert!(message.contains("somebody else"), "and the network is hers: {message}");
        assert!(firewall.rules().is_empty(), "nothing was written for either");

        let opened = service.handle_for(&person("alice", true), casa_tcp("expose", 8000)).await;
        let Outcome::Exposed { rules } = opened else { panic!("{opened:?}") };
        assert_eq!(
            vec![crate::exposing::Exposure {
                network: "casa".to_owned(),
                protocol: crate::exposing::Protocol::Tcp,
                port: 8000
            }],
            rules
        );
    }

    /// What is written is the network's own: its adapter, its prefix, its range.
    /// Exposing twice leaves one rule, and closing what is not open says so.
    #[tokio::test]
    async fn an_exposed_port_is_the_networks_alone() {
        let (service, _machine, _scratch) = unjoined().await;
        let firewall = Arc::new(Firewalled::default());
        let service =
            service.with_exposing(Arc::clone(&firewall) as Arc<dyn crate::exposing::Exposing>);
        let alice = person("alice", true);
        service.handle_for(&alice, founding_casa()).await;

        let off = service.handle_for(&alice, casa_tcp("expose", 8000)).await;
        let Outcome::Failed { message, .. } = off else { panic!("{off:?}") };
        assert!(message.contains("turn it on first"), "{message}");

        service.handle_for(&alice, Command::Up { network: None }).await;
        service.handle_for(&alice, casa_tcp("expose", 8000)).await;
        service.handle_for(&alice, casa_tcp("expose", 8000)).await;
        let [rule] = firewall.rules().try_into().expect("one rule, not two");
        assert_eq!("peerfectly casa", rule.interface);
        let state = service.node().await.expect("a network").state().await.expect("derives");
        assert_eq!(state.network, rule.network);
        assert!(rule.remote_addresses.starts_with("fd"), "its prefix: {}", rule.remote_addresses);
        let block = format!(",{}", state.params.ipv4_range());
        assert!(
            rule.remote_addresses.ends_with(&block),
            "and its block: {}",
            rule.remote_addresses
        );

        let nothing = service
            .handle_for(
                &alice,
                Command::Unexpose {
                    network: Some("casa".to_owned()),
                    protocol: crate::exposing::Protocol::Udp,
                    port: 8000,
                },
            )
            .await;
        let Outcome::Failed { message, .. } = nothing else { panic!("{nothing:?}") };
        assert!(message.contains("nothing is open"), "{message}");

        let closed = service.handle_for(&alice, casa_tcp("unexpose", 8000)).await;
        assert!(matches!(closed, Outcome::Exposed { ref rules } if rules.is_empty()), "{closed:?}");
        assert!(firewall.rules().is_empty());
    }

    /// A forgotten network takes its ports with it; a rule for a network the
    /// machine does not hold is removed at start, and the held network's is kept.
    #[tokio::test]
    async fn rules_go_with_their_network() {
        let (service, _machine, _scratch) = unjoined().await;
        let firewall = Arc::new(Firewalled::default());
        let service =
            service.with_exposing(Arc::clone(&firewall) as Arc<dyn crate::exposing::Exposing>);
        let alice = person("alice", true);
        service.handle_for(&alice, founding_casa()).await;
        service.handle_for(&alice, Command::Up { network: None }).await;
        service.handle_for(&alice, casa_tcp("expose", 8000)).await;

        let stranger = crate::exposing::rule_for(
            "gone",
            NetworkId::from_bytes([9; 32]),
            crate::exposing::Protocol::Udp,
            53,
            &service.node().await.expect("a network").state().await.expect("derives").params,
        )
        .expect("a rule");
        firewall.rules.lock().expect("not poisoned").push(stranger);

        assert_eq!(Ok(1), service.sweep_exposures().await, "the stranger's, and only it");
        assert_eq!(1, firewall.rules().len(), "casa's is kept");

        service.handle_for(&alice, Command::Down { network: None }).await;
        let forgotten = service
            .handle_for(&alice, Command::Forget { label: "casa".to_owned(), last_admin: true })
            .await;
        assert!(matches!(forgotten, Outcome::Reported(_)), "{forgotten:?}");
        assert!(firewall.rules().is_empty(), "casa's went with casa");
    }

    fn founding_casa() -> Command {
        Command::Found {
            founder: crate::control::FounderPublic::of(
                &roster::types::FounderKeys::held_by_nobody(),
            ),
            label: "casa".to_owned(),
            name: "desktop".to_owned(),
            suffix: "home.internal".to_owned(),
            relay: None,
            ipv4_range: None,
            devices: None,
            window_days: None,
        }
    }

    /// A network with a laptop admitted, founded where the key signs, whose
    /// key then moves out of reach. Its root is the daemon's to sign throughout.
    async fn with_the_key_out_of_reach(service: &Service, custodian: &Lockable) -> Paths {
        found_one(service).await;
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(crate::state::read_snapshot(&paths).is_some(), "a root from the first moment");

        custodian.moves_out_of_reach();
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device_signed_by(service, &founder, custodian).await;
        service.admit(&laptop).await.expect("admits");
        paths
    }

    /// The root this network's node holds now.
    async fn held_root(service: &Service) -> Option<[u8; 32]> {
        let network = service.named(&Label::new("casa").expect("valid")).await.ok()?;
        let bytes = crate::state::read_snapshot(&network.paths)?.0;
        roster::snapshot::RawSnapshot::decode(&bytes).ok().map(|raw| raw.body().root)
    }

    /// **An act is one batch of operations, and its root follows unasked.** The
    /// revocation is what the person signs; the root over it is signed by the
    /// daemon with the attestation key as soon as the revocation is in.
    #[tokio::test]
    async fn an_act_asks_only_for_its_operations_and_its_root_follows() {
        let custodian = Arc::new(Lockable::new(0x3b));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));
        let _paths = with_the_key_out_of_reach(&service, &custodian).await;
        let before = held_root(&service).await;

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };
        let kinds: Vec<crate::control::SigningKind> =
            wanted.items.iter().map(|item| item.kind).collect();
        assert_eq!(vec![crate::control::SigningKind::Operation], kinds, "the revocation alone");

        let done = answer_batch(&service, wanted, &custodian).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        let node = service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        assert!(!state.revoked.is_empty(), "revoked");
        let after = held_root(&service).await;
        assert_ne!(before, after, "a new root follows the act");
        assert_eq!(after, Some(state.root()), "over the state the act made");
    }

    /// **A change of the network's settings is the same**: the change alone is
    /// signed, and the root follows.
    #[tokio::test]
    async fn a_settings_change_asks_only_for_the_change() {
        let custodian = Arc::new(Lockable::new(0x31));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));
        let _paths = with_the_key_out_of_reach(&service, &custodian).await;

        let asked = service
            .handle(Command::ChangeRelay {
                network: None,
                relay: at("moved.example:8443"),
                immediately: false,
            })
            .await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };
        let kinds: Vec<crate::control::SigningKind> =
            wanted.items.iter().map(|item| item.kind).collect();
        assert_eq!(vec![crate::control::SigningKind::Operation], kinds);
        let change = roster::types::OperationCore::decode(
            &wanted.items.first().expect("the change").payload,
        )
        .expect("an operation");
        let roster::types::OperationBody::SetNetwork(params) = change.body else {
            panic!("a change of the settings: {change:?}");
        };
        assert_eq!(Some(at("moved.example:8443")), params.relay);

        let done = answer_batch(&service, wanted, &custodian).await;
        assert!(matches!(done, Outcome::Reported(_)), "{done:?}");
        let node = service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        assert_eq!(Some(at("moved.example:8443")), state.params.relay);
        assert_eq!(held_root(&service).await, Some(state.root()), "and the root follows");
    }

    /// **Declining the batch leaves nothing**: neither the revocation nor a new
    /// root. Nothing was applied before the answer, so there is nothing for
    /// declining to undo.
    #[tokio::test]
    async fn declining_the_batch_leaves_nothing() {
        let custodian = Arc::new(Lockable::new(0x3c));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));
        let paths = with_the_key_out_of_reach(&service, &custodian).await;

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };
        assert_eq!(1, wanted.items.len());
        let before = held_root(&service).await;

        assert_eq!(Outcome::Done, service.handle(Command::NotSigned { id: wanted.id }).await);

        let node = service.node().await.expect("the fixture holds a network");
        assert!(node.state().await.expect("derives").revoked.is_empty(), "nothing revoked");
        assert_eq!(held_root(&service).await, before, "and no new root");
        let _ = paths;
    }

    /// **A wrong signature: nothing is applied**, and the refusal names it.
    #[tokio::test]
    async fn one_bad_signature_voids_the_batch() {
        let custodian = Arc::new(Lockable::new(0x3a));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));
        let paths = with_the_key_out_of_reach(&service, &custodian).await;

        let asked = service.handle(revoking_laptop()).await;
        let Outcome::NeedsSignatures(wanted) = asked else { panic!("must ask: {asked:?}") };
        let before = held_root(&service).await;

        let refused = service
            .handle(Command::Signed {
                id: wanted.id,
                signatures: vec![custodian.signs(b"not the revocation")],
            })
            .await;
        let Outcome::Failed { message, .. } = refused else { panic!("refused: {refused:?}") };
        assert!(message.contains("item 1"), "{message}");

        let node = service.node().await.expect("the fixture holds a network");
        assert!(node.state().await.expect("derives").revoked.is_empty(), "nothing revoked");
        assert_eq!(held_root(&service).await, before, "and no new root");
        let _ = paths;
    }

    /// **A long-lived network compacts as it goes, and starts again from its
    /// base.** Every act publishes a root and compacts beneath the newest one
    /// far enough behind; what is kept on disk is the base and a log no longer
    /// A base store holding another state than the signed root names, as one
    /// rewritten behind the daemon's back would, holds the network down as
    /// changed outside rather than resting on it or reading as a roster that
    /// proves nothing.
    #[tokio::test]
    async fn a_base_store_changed_outside_holds_the_network_down() {
        let (service, _machine, scratch) = unjoined().await;
        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device(&service, &founder).await;
        service.admit(&laptop).await.expect("admits");
        let mut name = "laptop".to_owned();
        for step in 0..120 {
            let next = format!("n{step}");
            let outcome = service
                .handle(Command::Rename {
                    network: None,
                    target: crate::control::Target::Name(name.clone()),
                    name: next.clone(),
                })
                .await;
            assert!(matches!(outcome, Outcome::Reported(_)), "rename {step}: {outcome:?}");
            name = next;
        }
        let label = Label::new("casa").expect("valid");
        let paths = service.home().paths_for(&label);
        assert!(paths.base_store().exists(), "it compacted");
        let state = service.node().await.expect("a network").state().await.expect("derives");
        let home = service.home().clone();
        drop(service);
        Service::vouch(&home, &label, &crate::keys::PlatformKeys).expect("vouches");

        // The same network with no devices in it: consistent with itself, and
        // not what any root of the network signs.
        let store = crate::state::open_base_store(&paths).expect("opens");
        store
            .write(&roster::state::RosterState::empty(state.network, state.params.clone()))
            .expect("writes");
        drop(store);

        let (carried, refused) = carried_and_refused(&started(&home)).await;
        assert!(carried.is_empty(), "nothing is carried: {carried:?}");
        assert_eq!(refused, vec![("casa".to_owned(), Trouble::ChangedOutside)]);
        drop(scratch);
    }

    /// than the window, and a daemon started over that directory derives the
    /// same network.
    #[tokio::test]
    async fn a_long_lived_network_compacts_and_starts_again_from_its_base() {
        const RENAMES: usize = 120;
        let (service, _machine, scratch) = unjoined().await;
        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device(&service, &founder).await;
        service.admit(&laptop).await.expect("admits");

        let mut name = "laptop".to_owned();
        for step in 0..RENAMES {
            let next = format!("n{step}");
            let outcome = service
                .handle(Command::Rename {
                    network: None,
                    target: crate::control::Target::Name(name.clone()),
                    name: next.clone(),
                })
                .await;
            assert!(matches!(outcome, Outcome::Reported(_)), "rename {step}: {outcome:?}");
            name = next;
        }

        let node = service.node().await.expect("the fixture holds a network");
        let held = node.held_operations().await;
        assert!(held < RENAMES, "the graph holds {held} operations, not the whole history");
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(paths.base_snapshot().exists() && paths.base_store().exists(), "the base is kept");
        let logged = crate::state::Log::at(paths.roster()).read().expect("reads").len();
        assert!(logged < RENAMES, "and the log keeps {logged} operations, not the whole history");
        let before = node.state().await.expect("derives");
        drop(node);
        let home = service.home().clone();
        drop(service);
        // This fixture's service keeps no checkpoints, so a person vouches for
        // the network as it stands before the daemon that does starts — with
        // nothing carrying it, as a vouch is made.
        Service::vouch(&home, &Label::new("casa").expect("valid"), &crate::keys::PlatformKeys)
            .expect("vouches");

        let again = Service::over(
            Home::under(scratch.path()),
            Lifecycle::new(Arc::new(Recording::new()) as Arc<dyn Machine>),
            Arc::new(InProcess::new()) as Arc<dyn Connectivity>,
            Arc::new(Names::new()) as Arc<dyn Resolving>,
        )
        .expect("starts again");
        let network = again.all().await.into_iter().next().expect("the network");
        let after = network.node().state().await.expect("derives");
        assert_eq!(after.root(), before.root(), "the same network, from its base");
        assert!(after.devices.values().any(|record| record.name == name));
    }

    /// **A log out of order rests on its base whole**: operations a sync
    /// delivers at once are logged as they were accepted, a child before its
    /// parent at times. Read in one pass, the log lost the child and all
    /// beneath it, and a network whose checkpoint named them was refused at
    /// the next start (the PC's `prova`, 2026-12-08).
    #[tokio::test]
    async fn a_compacted_log_out_of_order_rests_on_its_base_whole() {
        const RENAMES: usize = 120;
        let (service, _machine, _scratch) = unjoined().await;
        found_one(&service).await;
        let founder =
            Arc::clone(service.node().await.expect("the fixture holds a network").identity());
        let laptop = add_a_device(&service, &founder).await;
        service.admit(&laptop).await.expect("admits");
        let mut name = "laptop".to_owned();
        for step in 0..RENAMES {
            let next = format!("n{step}");
            let outcome = service
                .handle(Command::Rename {
                    network: None,
                    target: crate::control::Target::Name(name.clone()),
                    name: next.clone(),
                })
                .await;
            assert!(matches!(outcome, Outcome::Reported(_)), "rename {step}: {outcome:?}");
            name = next;
        }
        let node = service.node().await.expect("the fixture holds a network");
        let before = node.state().await.expect("derives");
        let heads = node.heads().await;
        drop(node);
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        assert!(paths.base_snapshot().exists(), "it compacted");
        drop(service);

        // Every child before its parent.
        let log = crate::state::Log::at(paths.roster());
        let mut logged = log.read().expect("reads");
        assert!(logged.len() > 2, "a log above the base: {}", logged.len());
        logged.reverse();
        log.rewrite(&logged).expect("rewrites");

        let roster = crate::node::replayed(&paths).expect("replays");
        assert_eq!(roster.heads(), heads, "every operation above the base is back");
        assert_eq!(roster.state().expect("derives").root(), before.root());
    }

    /// Expelling the device these tests admit.
    fn revoking_laptop() -> Command {
        Command::Revoke {
            network: None,
            target: crate::control::Target::Name("laptop".to_owned()),
            reason: "sold".to_owned(),
        }
    }

    /// Founds the one network these tests act on.
    async fn found_one(service: &Service) {
        let founded = service.handle(founding_casa()).await;
        assert!(!matches!(founded, Outcome::Failed { .. }), "{founded:?}");
    }

    /// Adds a device, signed by the custodian rather than by a held key.
    async fn add_a_device_signed_by(
        service: &Service,
        founder: &Arc<NodeIdentity>,
        custodian: &Lockable,
    ) -> Vec<u8> {
        add_named_device_signed_by(service, founder, custodian, "laptop").await
    }

    /// The same, under a chosen name.
    async fn add_named_device_signed_by(
        service: &Service,
        founder: &Arc<NodeIdentity>,
        custodian: &Lockable,
        name: &str,
    ) -> Vec<u8> {
        use roster::types::{OperationBody, OperationCore};

        let node = service.node().await.expect("the fixture holds a network");
        let state = node.state().await.expect("derives");
        let joiner = NodeIdentity::generate().expect("generates");
        let core = OperationCore::new(
            2,
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(joiner.device_spec(name, Role::Member, vec![]).expect("spec")),
            node.heads().await,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");

        let key = founder.signing_key().public_key();
        let request = identity::detached::prepare_operation(&core, &key);
        let signature = custodian.signs(request.message());
        identity::detached::finish(&request, &key, &signature).expect("assembles")
    }

    /// A founding the person declines leaves nothing behind: no directory, and no
    /// network reported as unusable on the next start.
    #[tokio::test]
    async fn a_declined_founding_leaves_no_network_behind() {
        let custodian = Arc::new(Lockable::new(0x32));
        custodian.allowed.store(false, std::sync::atomic::Ordering::SeqCst);
        let (service, _machine, scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian }));

        let declined = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "lavoro".to_owned(),
                name: "pixel".to_owned(),
                suffix: "work.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;
        assert!(matches!(declined, Outcome::Declined { .. }), "{declined:?}");

        let paths = service.home().paths_for(&Label::new("lavoro").expect("valid"));
        assert!(!paths.root().exists(), "the attempt's directory is gone");
        let survey = Home::under(scratch.path()).survey().expect("surveys");
        assert!(
            survey.unreadable.is_empty(),
            "nothing is reported as unusable: {:?}",
            survey.unreadable.len()
        );
    }

    /// A join the process did not survive leaves nothing behind at the next start.
    #[tokio::test]
    async fn an_attempt_interrupted_by_the_process_dying_is_gone_at_start() {
        let (service, _machine, scratch) = unjoined().await;
        drop(service);
        let home = Home::under(scratch.path());
        let paths = home.paths_for(&Label::new("prova").expect("valid"));
        paths.create().expect("creates");
        std::fs::write(paths.identity(), b"keys and nothing else").expect("writes");

        assert_eq!(home.discard_every_unfounded().expect("reads"), 1);
        assert!(!paths.root().exists());
        assert!(
            home.survey().expect("surveys").unreadable.is_empty(),
            "nothing reported as unusable"
        );
    }

    /// A directory that holds a network is never discarded as an attempt.
    #[test]
    fn a_founded_network_is_never_discarded() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let home = Home::under(scratch.path());
        let label = Label::new("casa").expect("valid");
        let paths = home.paths_for(&label);
        paths.create().expect("creates");
        Log::at(paths.roster()).append(b"an operation").expect("appends");
        assert!(
            !home.discard_unfounded(&label).expect("reads"),
            "a log with an operation is a network"
        );
        assert!(paths.root().exists());

        let empty = Label::new("vuota").expect("valid");
        home.paths_for(&empty).create().expect("creates");
        assert!(
            home.discard_unfounded(&empty).expect("reads"),
            "an attempt with nothing in it goes"
        );
    }

    /// An admission confirmed on a device holding several networks is recorded in
    /// the one it was opened for, not refused for want of a single network.
    #[tokio::test]
    async fn a_confirmed_admission_is_recorded_in_its_own_network_among_several() {
        let (service, _machine, _scratch) = unjoined().await;
        for (label, suffix) in [("casa", "home.internal"), ("lavoro", "work.internal")] {
            let founded = service
                .handle(Command::Found {
                    founder: crate::control::FounderPublic::of(
                        &roster::types::FounderKeys::held_by_nobody(),
                    ),
                    label: label.to_owned(),
                    name: "pixel".to_owned(),
                    suffix: suffix.to_owned(),
                    relay: None,
                    ipv4_range: None,
                    devices: None,
                    window_days: None,
                })
                .await;
            assert!(matches!(founded, Outcome::Reported(_)), "{founded:?}");
        }
        let lavoro = service.named(&Label::new("lavoro").expect("valid")).await.expect("held");
        let node = Arc::clone(lavoro.node());
        let founder = Arc::clone(node.identity());
        let state = node.state().await.expect("derives");
        let phone = NodeIdentity::generate().expect("generates");
        let admission = OperationCore::new(
            crate::clock::signing_time(),
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(
                phone.device_spec("phone", Role::Member, vec![]).expect("spec"),
            ),
            node.heads().await,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        let signed = founder.sign_operation(&admission).expect("signs");

        assert!(service.admit(&signed).await.is_err(), "\"the only network\" is no network here");
        service.admit_to(&lavoro, &signed).await.expect("recorded in its own network");
        assert_eq!(node.state().await.expect("derives").devices.len(), 2);

        // The guard follows what it guards. An approval may stop in the middle
        // waiting for a signature, so the half that records is `approved` —
        // which both paths reach — and this reads that one.
        let source = include_str!("service.rs");
        let delivering = source.split("async fn approved(").nth(1).expect("present");
        let delivering = delivering
            .split(
                "
    }
",
            )
            .next()
            .expect("its body");
        assert!(
            delivering.contains("self.admit_to(network,") && !delivering.contains("self.admit(&"),
            "finishing an admission records it in the network it was opened for"
        );
    }

    /// Founding, admitting and revoking through the service with a key the
    /// process never holds — and a declined prompt arriving as what it is.
    #[tokio::test]
    async fn a_custodian_key_founds_admits_and_revokes_and_a_decline_is_not_a_failure() {
        use std::sync::atomic::Ordering;

        let custodian = Arc::new(Lockable::new(0x31));
        let (service, _machine, _scratch) = unjoined().await;
        let service = service.with_keys(Arc::new(Keystore { custodian: Arc::clone(&custodian) }));

        let founded = service
            .handle(Command::Found {
                founder: crate::control::FounderPublic::of(
                    &roster::types::FounderKeys::held_by_nobody(),
                ),
                label: "casa".to_owned(),
                name: "pixel".to_owned(),
                suffix: "home.internal".to_owned(),
                relay: None,
                ipv4_range: None,
                devices: None,
                window_days: None,
            })
            .await;
        assert!(matches!(founded, Outcome::Reported(_)), "founded: {founded:?}");

        let node = service.node().await.expect("the founded network");
        let founder = Arc::clone(node.identity());
        assert!(
            founder.signing_key().material().is_none(),
            "the signing key never entered the process"
        );
        assert_eq!(founder.signing_key().algorithm(), roster::types::Algorithm::P256);

        // Admitted through the service, signed by the custodian.
        let state = node.state().await.expect("derives");
        let laptop = NodeIdentity::generate().expect("generates");
        let admission = OperationCore::new(
            crate::clock::signing_time(),
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(
                laptop.device_spec("laptop", Role::Member, vec![]).expect("spec"),
            ),
            node.heads().await,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        let signed = founder.sign_operation(&admission).expect("the custodian signs");
        service.admit(&signed).await.expect("the roster accepts it");
        assert_eq!(node.state().await.expect("derives").devices.len(), 2);

        // Revoked through the command a person types.
        let revoked = service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("laptop".to_owned()),
                reason: "lost".to_owned(),
            })
            .await;
        assert!(matches!(revoked, Outcome::Reported(_)), "revoked: {revoked:?}");
        assert!(node.state().await.expect("derives").revoked.contains(&laptop.device_id()));

        // The next signature is declined.
        let tablet = NodeIdentity::generate().expect("generates");
        let state = node.state().await.expect("derives");
        let admission = OperationCore::new(
            crate::clock::signing_time(),
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(
                tablet.device_spec("tablet", Role::Member, vec![]).expect("spec"),
            ),
            node.heads().await,
            founder.signing_key().key_id(),
            state.network,
        )
        .expect("well-formed");
        service.admit(&founder.sign_operation(&admission).expect("signs")).await.expect("admits");

        custodian.allowed.store(false, Ordering::SeqCst);
        let log = Log::at(service.home().paths_for(&Label::new("casa").expect("valid")).roster());
        let before = log.read().expect("reads").len();

        let declined = service
            .handle(Command::Revoke {
                network: None,
                target: crate::control::Target::Name("tablet".to_owned()),
                reason: "lost".to_owned(),
            })
            .await;
        match declined {
            Outcome::Declined { message } => assert!(message.contains("declined"), "{message}"),
            other => panic!("a decline is not a failure, got {other:?}"),
        }
        assert_eq!(log.read().expect("reads").len(), before, "and nothing was signed");
        assert!(!node.state().await.expect("derives").revoked.contains(&tablet.device_id()));

        // A restart loads the same identity through the same key store.
        custodian.allowed.store(true, Ordering::SeqCst);
        let paths = service.home().paths_for(&Label::new("casa").expect("valid"));
        let again =
            crate::keys::Keys::identity(&Keystore { custodian: Arc::clone(&custodian) }, &paths)
                .expect("loads");
        assert_eq!(again.device_id(), founder.device_id());
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod driven {
    //! Two whole services, driving themselves.
    //!
    //! Every other test in this crate drives the node by hand: it calls `opened`,
    //! then `received`, then `carry_one`, in the order the daemon would. That
    //! tested every part and missed the only thing that mattered — **the daemon
    //! called none of them.** It brought the tunnel up, installed the address, the
    //! route and the rule, answered names locally, and never spoke to anyone.
    //!
    //! Nothing below touches the node. It brings two services up and waits.

    use std::sync::Arc;
    use std::time::Duration;

    use identity::NodeIdentity;
    use roster::id::NetworkId;
    use roster::roster::Roster;
    use roster::sign::sign_operation;
    use roster::types::{NetworkParams, OperationBody, OperationCore, Role};
    use roster_sync::Syncer;
    use tunnel::{MemoryDevice, Packets, Prefix, Tunnel as Rules};

    use super::*;
    use crate::connectivity::Connectivity;
    use crate::gateway::Gateway;
    use crate::machine::Machine;
    use crate::machine::testing::Recording;
    use crate::resolving::testing::Recording as Names;
    use crate::router::Router;
    use crate::schedule::Schedule;
    use crate::state::Log;

    /// Waits for a condition, or gives up. Better than a fixed sleep: a passing
    /// test is fast and a failing one still finishes.
    async fn within(limit: Duration, mut ready: impl AsyncFnMut() -> bool) -> bool {
        let deadline = tokio::time::Instant::now().checked_add(limit).expect("representable");
        while tokio::time::Instant::now() < deadline {
            if ready().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn two_services_find_each_other_and_carry_a_packet() {
        // One network, two devices.
        let founder = Arc::new(NodeIdentity::generate().expect("generates"));
        let joiner = Arc::new(NodeIdentity::generate().expect("generates"));
        let params = NetworkParams::new(
            roster::types::FounderKeys::held_by_nobody(),
            vec![0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            "example.internal",
            2_592_000,
        )
        .expect("valid");

        let genesis = OperationCore::new(
            1,
            founder.signing_key().algorithm(),
            OperationBody::CreateNetwork {
                device: founder.device_spec("nas", Role::Admin, vec![]).expect("spec"),
                params,
            },
            vec![],
            founder.signing_key().key_id(),
            NetworkId::from_bytes([0; 32]),
        )
        .expect("well-formed");
        let genesis_bytes = sign_operation(&genesis, founder.signer()).expect("signs");
        let network = NetworkId::from_bytes(*genesis.id().as_bytes());

        let add = OperationCore::new(
            2,
            founder.signing_key().algorithm(),
            OperationBody::AddDevice(
                joiner.device_spec("laptop", Role::Member, vec![]).expect("spec"),
            ),
            vec![genesis.id()],
            founder.signing_key().key_id(),
            network,
        )
        .expect("well-formed");
        let add_bytes = sign_operation(&add, founder.signer()).expect("signs");

        let roster_of = || {
            let mut roster = Roster::with_clock(Box::new(crate::state::WallClock));
            assert!(roster.offer_bytes(&genesis_bytes).is_accepted());
            assert!(roster.offer_bytes(&add_bytes).is_accepted());
            roster
        };
        let state = roster_of().state().expect("derives");
        let prefix = Prefix::from_parameter(&state.params.ula).expect("usable");

        // One fabric, so the two in-process transports can reach each other.
        let fabric = transport::MemoryFabric::new();
        let build = |identity: &Arc<NodeIdentity>| {
            let scratch = tempfile::tempdir().expect("a scratch directory");
            let machine = Arc::new(Recording::new());
            let device = Arc::new(MemoryDevice::new());
            let gateway = Arc::new(Gateway::new(Rules::new(prefix, identity.device_id())));

            let node = Arc::new(Node::new(
                Arc::clone(identity),
                Syncer::new(roster_of()),
                gateway,
                Router::new(prefix),
                Log::at(scratch.path().join("roster.log")),
                Schedule::provisional(),
            ));
            let paths = Paths::under(scratch.path());
            paths.create().expect("creates");

            let service = Service::holding(
                Home::under(scratch.path()),
                vec![super::Network::new(
                    super::Record {
                        label: crate::networks::Label::new("test").expect("a usable label"),
                        network: NetworkId::from_bytes([0; 32]),
                    },
                    paths,
                    node,
                )],
                Lifecycle::new(machine as Arc<dyn Machine>),
                Arc::new(SharedFabric(fabric.clone())) as Arc<dyn Connectivity>,
                Arc::new(Names::new()) as Arc<dyn Resolving>,
            );
            (service, device, scratch)
        };

        let (a, machine_a, _keep_a) = build(&founder);
        let (b, machine_b, _keep_b) = build(&joiner);

        // Nothing below drives the node. Only this.
        a.bring_up(None).await.expect("A comes up");
        b.bring_up(None).await.expect("B comes up");

        // The devices the recording machine handed out are not the ones the
        // gateways got, so attach the ones this test can see into.
        a.node()
            .await
            .expect("the fixture holds a network")
            .gateway()
            .attach(Arc::clone(&machine_a) as Arc<dyn Packets>)
            .await;
        b.node()
            .await
            .expect("the fixture holds a network")
            .gateway()
            .attach(Arc::clone(&machine_b) as Arc<dyn Packets>)
            .await;

        assert!(
            within(Duration::from_secs(5), async || a
                .node()
                .await
                .expect("the fixture holds a network")
                .session_count()
                .await
                > 0)
            .await,
            "the two nodes must find each other with nobody driving them: {:?}",
            a.node().await.expect("the fixture holds a network").fault().await
        );

        // A packet from A's machine, addressed to B, with nothing pumping it but
        // the daemon's own loop.
        let to_b = tunnel::address_of(&joiner.device_id(), &prefix);
        let from_a = tunnel::address_of(&founder.device_id(), &prefix);

        let mut packet = vec![0u8; 40];
        if let Some(first) = packet.first_mut() {
            *first = 0x60;
        }
        packet.splice(8..24, from_a.octets().iter().copied());
        packet.splice(24..40, to_b.octets().iter().copied());
        machine_a.queue(packet.clone()).await;

        assert!(
            within(Duration::from_secs(5), async || !machine_b.delivered().await.is_empty()).await,
            "the packet must reach the other machine: {:?}",
            a.node().await.expect("the fixture holds a network").fault().await
        );
        assert_eq!(machine_b.delivered().await, vec![packet], "unchanged");

        a.take_down(None).await.expect("A goes down");
        b.take_down(None).await.expect("B goes down");
    }

    /// Connectivity over one shared in-process fabric.
    struct SharedFabric(transport::MemoryFabric);

    #[async_trait::async_trait]
    impl Connectivity for SharedFabric {
        async fn start(
            &self,
            identity: &Arc<NodeIdentity>,
            state: roster::state::RosterState,
        ) -> Result<Arc<dyn transport::session::Transport>> {
            let transport =
                transport::MemoryTransport::join(&self.0, Arc::clone(identity), state).await;
            Ok(Arc::new(transport))
        }
    }
}
