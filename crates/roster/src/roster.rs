//! The local half: admission, the pending set, and the staleness filter.
//!
//! Everything here is allowed to differ between nodes, because it depends on
//! what a node happens to know. Two nodes may reasonably disagree about whether
//! to *admit* an operation — one has seen recent history, the other has been
//! switched off for a month.
//!
//! What they may never disagree about is the roster a set of operations
//! implies. That is why [`crate::state::derive`] takes a [`Dag`] and not a
//! `Roster`: nothing in this module can reach derivation, so no amount of local
//! policy can move derived state. Moving the staleness check inside derivation
//! would make two nodes holding identical operations compute different
//! households, order-dependently — a consensus split wearing the costume of a
//! configuration option.
//!
//! # The pending set holds unverified operations
//!
//! An operation whose parents are missing usually *cannot* be signature-checked
//! yet: the author's public key is resolved from roster state, which is derived
//! from the very ancestors that are absent. So pending entries have passed only
//! the self-contained checks — bounded size, canonical encoding, and an id that
//! matches the bytes. Verification happens at integration, never before.
//!
//! Discarding an operation because its parents have not arrived is not an
//! option. The operation that cannot yet be placed may be a revocation.

use crate::prelude::*;
use alloc::borrow::Cow;
use alloc::collections::VecDeque;

use crate::collections::{HashMap, HashSet};

use crate::attestation::{RawAttestation, SignedAttestation};
use crate::dag::Dag;
use crate::error::{Error, Result};
use crate::id::DeviceId;
use crate::id::KeyId;
use crate::id::OperationId;
use crate::limits;
use crate::sign::{PublicKey, RawOperation, VerifiedOperation};
use crate::snapshot::{RawSnapshot, SignedSnapshot};

/// How many verified roots a roster remembers as places to compact.
const MAX_CHECKPOINTS: usize = 256;

/// How many batches a roster holds incomplete at once.
///
/// Each may declare up to `MAX_BATCH_ENTRIES` entries, so this bounds what a
/// node stores for batches that never finish arriving.
pub const MAX_INCOMPLETE_BATCHES: usize = 8;

/// How many entries the incomplete batches a roster holds may declare between
/// them: two whole batches' worth, whatever their number.
pub const MAX_INCOMPLETE_ENTRIES: u64 = 2 * limits::MAX_BATCH_ENTRIES;

/// How young a batch must be, in milliseconds, for an urgent act to be anchored
/// off it.
///
/// A node can still be fetching the pieces of a batch this young. A revocation
/// naming it as an ancestor would wait there, pending, for as long as the
/// pieces take.
pub const URGENT_BATCH_AGE_MS: u64 = 5 * 60 * 1000;

/// Where an urgent act — a revocation or a demotion — should hang, and what it
/// would void.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrgentAnchor {
    /// The heads to name as parents: every head, less any recent batch and
    /// what rests on one.
    pub heads: Vec<OperationId>,
    /// The target's own acts the act would be concurrent with, and so void:
    /// when the target is an admin, what it signed that these heads leave
    /// out, and its batches this node holds only the header of.
    pub voided: Vec<(OperationId, OperationBody)>,
}

/// Why a founder revocation cannot void from the act chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoidingRefused {
    /// The act is not held here, or was not signed by the device named.
    NotItsAct,
    /// The founder's own act, not a revocation, rests on what would be voided.
    /// Left out of the revocation's ancestry it would be concurrent with the
    /// revocation: two acts of one author at once, of which only revocations
    /// hold. Voiding from a later act keeps it.
    FounderRestsOn(OperationId),
}

/// A batch's header, verified, waiting for the rest of its entries.
#[derive(Debug, Clone)]
struct Incomplete {
    /// The header operation, verified and authorised.
    operation: VerifiedOperation,
    /// Its header.
    header: crate::batch::BatchHeader,
    /// The pieces in so far, by index, as they arrived: each checked against
    /// the header's layout, and passed on as it is.
    pieces: alloc::collections::BTreeMap<u64, Vec<u8>>,
}

/// A batch whose header a roster holds and whose pieces it does not all hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialBatch {
    /// The batch.
    pub batch: OperationId,
    /// How many pieces it has.
    pub pieces: u64,
    /// The indices of those held.
    pub held: Vec<u64>,
}

/// What became of an offered batch piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PieceAdmission {
    /// Taken, and worth passing on; `complete` when it was the last and the
    /// batch is now in the graph.
    Taken {
        /// The batch it belongs to.
        batch: OperationId,
        /// Whether the batch is now whole and in the graph.
        complete: bool,
    },
    /// The piece, or the whole batch, is already held; nothing changed.
    AlreadyHeld {
        /// The batch.
        batch: OperationId,
    },
    /// Refused, with the reason.
    Refused {
        /// Why.
        reason: Error,
    },
}
use crate::state::{RosterState, derive};
use crate::types::{OperationBody, OperationCore, Role};

/// A source of local elapsed time.
///
/// Injected rather than read directly, for two reasons. Tests can drive it
/// without sleeping; and it is visible in the type signatures that
/// [`crate::state::derive`] never receives one, so no amount of clock skew can
/// move derived state.
///
/// `Send + Sync` because a [`Roster`] holding one must be able to cross threads.
/// Without it a roster is pinned to the thread that built it, and any daemon
/// wanting to reconcile on one task while carrying packets on another cannot
/// hold one at all — which is how this bound came to be added: `windows-daemon`
/// was the first thing to try.
pub trait Clock: core::fmt::Debug + Send + Sync {
    /// Seconds elapsed on some monotonic-if-possible scale.
    ///
    /// Only differences are ever used, never the absolute value, so the epoch
    /// does not matter. A monotonic source is preferred; where only a wall
    /// clock is available a backwards jump is reported rather than absorbed.
    fn now_seconds(&self) -> u64;

    /// Seconds since the Unix epoch, where this clock knows them.
    ///
    /// The one absolute reading a roster needs. An attestation says when its
    /// author signed it on that scale, so a roster can only age a received
    /// attestation by the time it already had, or date one it signs, where its
    /// clock can say what time it is. `None` — the default, and what a clock of
    /// elapsed time answers — dates a received attestation from its receipt, as
    /// before attestations carried a time, and signs none.
    fn unix_seconds(&self) -> Option<u64> {
        None
    }
}

/// The clock a daemon uses: elapsed time since process start.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct SystemClock {
    /// When this clock was created.
    origin: std::time::Instant,
}

#[cfg(feature = "std")]
impl SystemClock {
    /// Starts a clock.
    #[must_use]
    pub fn new() -> Self {
        Self { origin: std::time::Instant::now() }
    }
}

#[cfg(feature = "std")]
impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "std")]
impl Clock for SystemClock {
    fn now_seconds(&self) -> u64 {
        // `Instant` is monotonic on every platform this runs on, so this cannot
        // go backwards. The backwards-jump reporting exists for hosts that must
        // substitute a wall clock.
        self.origin.elapsed().as_secs()
    }
}

/// What became of an offered attestation.
///
/// Exhaustive, as [`SnapshotAdmission`] is: a caller that has to decide what to
/// keep and what to report should stop compiling when a new outcome appears,
/// rather than fall through a wildcard arm that quietly does nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationAdmission {
    /// Accepted: this node holds the heads it names, and its author is an admin
    /// this roster knows and has not revoked.
    Accepted {
        /// Its sequence number.
        seq: u64,
    },

    /// Valid, and about heads this node does not have.
    ///
    /// Not a refusal of the attestation, and not freshness either. The author
    /// knew more than this node does; what the node has learned is that it is
    /// behind, and being behind is what syncing is for.
    HeadsNotHeld {
        /// Its sequence number.
        seq: u64,
    },

    /// The attestation this node already holds, offered again: by signer and
    /// body the same.
    ///
    /// Not a refusal, and not a regression. An admin sends the one it holds to
    /// every session it opens, so that a device back in reach is dated at
    /// once, and the device very often holds that one already. Said as a
    /// regression, it filled the log with one, and a real one looked the same.
    AlreadyHeld {
        /// Its sequence number.
        seq: u64,
    },

    /// Refused, with the reason.
    Refused {
        /// Why.
        reason: Error,
    },
}

impl AttestationAdmission {
    /// Whether this attestation dated the roster.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }
}

/// What became of an offered snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotAdmission {
    /// Verified against operations this node holds, and accepted.
    Accepted {
        /// Its sequence number.
        seq: u64,
    },
    /// Adopted without verification, because this node holds none of the
    /// operations it covers.
    ///
    /// The state rests on the signing admin's key alone. A node in this
    /// position has nothing to check against, and nothing to discard either.
    AdoptedUnverified {
        /// Its sequence number.
        seq: u64,
    },
    /// Already held; nothing changed.
    AlreadyHeld {
        /// Its sequence number.
        seq: u64,
    },
    /// Valid, but lighter than the root held: a sibling, or an older root.
    ///
    /// Not an error. Roots from admins acting at once are siblings by design,
    /// and every node keeps the heavier of two — the higher generation, then
    /// the greater root hash — so all of them converge without talking.
    Lighter {
        /// Its generation.
        seq: u64,
    },
    /// Refused, with the reason.
    Refused {
        /// Why.
        reason: Error,
    },
}

impl SnapshotAdmission {
    /// Whether the snapshot is now this node's base.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(
            self,
            Self::Accepted { .. } | Self::AdoptedUnverified { .. } | Self::AlreadyHeld { .. }
        )
    }

    /// The refusal reason, if it was refused.
    #[must_use]
    pub const fn refusal(&self) -> Option<&Error> {
        match self {
            Self::Refused { reason } => Some(reason),
            _ => None,
        }
    }
}

/// How current this node believes its roster to be.
///
/// Measured from **local receipt time**, never from a timestamp carried in a
/// snapshot or an operation. Do not "fix" this by reading `ts`: the signer
/// chooses that value, so a compromised admin would set it far in the future
/// and leave the revocation window unbounded on every node that accepted the
/// snapshot — worse than having no window, because it would still look like a
/// protection. It would also break the rule that timestamps never influence
/// validity.
///
/// The one signed time it uses is an attestation's `issued_at`, and only to move
/// the receipt **back** by the age the attestation already had — so that one
/// relayed late reads as old as it is. It can never move the receipt forward,
/// which is the direction the paragraph above forbids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// A snapshot was accepted within the network's window.
    Fresh,
    /// The window has elapsed with nothing fresher. §3.3's cautious mode.
    Stale,
    /// No snapshot has been accepted, so there is nothing to measure against.
    Unknown,
    /// The clock moved backwards between observations.
    ///
    /// A correction and tampering look identical from in here, and only one is
    /// benign, so this is reported rather than absorbed.
    ClockWentBackwards,
}

/// What became of an offered operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Integrated into the graph.
    Accepted(OperationId),
    /// Already held; nothing changed.
    AlreadyHeld(OperationId),
    /// Held awaiting parents, which are named so the caller can fetch them.
    ///
    /// This is deliberately not an error. A caller that treated it as one, and
    /// dropped the operation, would eventually drop a revocation.
    Pending {
        /// The operation now waiting.
        operation: OperationId,
        /// The parents it is waiting for.
        missing: Vec<OperationId>,
    },
    /// Refused, with the reason.
    Refused {
        /// The operation refused.
        operation: OperationId,
        /// Why.
        reason: Error,
    },
    /// A batch's header, verified and authorised, held until every entry has
    /// arrived in its pieces. It takes effect then, and not before.
    AwaitingPieces(OperationId),
}

impl Admission {
    /// Whether the operation is now in the graph.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted(_) | Self::AlreadyHeld(_))
    }

    /// Whether the operation is waiting for parents.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending { .. })
    }

    /// The refusal reason, if it was refused.
    #[must_use]
    pub const fn refusal(&self) -> Option<&Error> {
        match self {
            Self::Refused { reason, .. } => Some(reason),
            _ => None,
        }
    }
}

/// A node's view of one network: the graph it holds, plus local policy.
///
/// Everything this type owns beyond the graph is local and may differ between
/// nodes. Nothing here can reach [`crate::state::derive`], which takes the graph
/// alone — move the staleness check inside derivation and two nodes holding the
/// same operations will compute different rosters, order-dependently.
#[derive(Debug)]
pub struct Roster {
    /// The deterministic graph.
    dag: Dag,
    /// The state at the current heads, kept rather than derived each time.
    ///
    /// Deriving costs more than a pass over the graph, and admission needs a
    /// state for every operation offered — which is how a member flooding a
    /// network came to cost every node twenty-four minutes of CPU. Kept here, the
    /// ordinary case costs one operation applied to what was already known.
    ///
    /// `None` before the graph has a foundation, and whenever anything happened
    /// that this cannot follow in one step; the next reader derives afresh.
    /// Derivation remains the authority — this is only ever what derivation
    /// would say, and the property tests check that after every admission.
    at_heads: Option<RosterState>,
    /// Operations waiting for parents: their bytes, and the parents they wait
    /// on. Bytes rather than a decoded operation, because a pending entry has
    /// not been verified and `VerifiedOperation` is proof that it has. Bounded
    /// by `MAX_PENDING_OPERATIONS` times the maximum operation size.
    pending: HashMap<OperationId, PendingEntry>,
    /// How far behind the frontier an operation may be anchored.
    staleness_depth: u64,
    /// Refusals since the last drain, oldest first.
    refusals: Vec<(OperationId, Error)>,
    /// The accepted snapshot, if any.
    snapshot: Option<SignedSnapshot>,
    /// Whether that snapshot was verified against operations this node holds.
    /// Only a verified snapshot may be compacted against.
    snapshot_verified: bool,
    /// The state the accepted snapshot commits to, where this node derived it
    /// when verifying the snapshot. What a compaction rests on: a snapshot
    /// carries only the root of its state.
    snapshot_state: Option<RosterState>,
    /// Roots verified here and held in turn, oldest first: what compaction may
    /// rest on.
    ///
    /// The root held is always at the frontier, inside the staleness horizon,
    /// so compaction never rests on it; it rests on the newest of these that
    /// lies far enough behind.
    checkpoints: VecDeque<SignedSnapshot>,
    /// The latest roots this roster took, oldest first, whatever compaction
    /// did: what it serves a light member that missed some.
    recent_roots: VecDeque<SignedSnapshot>,
    /// Valid roots lighter than the one held that it does not follow, oldest
    /// first: siblings, where admins acted at once. The next root this node
    /// signs follows them too, so that a member which set one aside sees it
    /// joined; they are let go once a root taken here names them.
    siblings: VecDeque<SignedSnapshot>,
    /// Batches whose header is in and whose entries are not all in yet.
    incomplete: HashMap<OperationId, Incomplete>,
    /// Local time at which the snapshot was accepted.
    ///
    /// Kept because a restored snapshot is still dated, and because a caller
    /// asks what it holds. It no longer decides freshness: an attestation does.
    snapshot_received_at: Option<u64>,
    /// The accepted attestation, if any.
    attestation: Option<SignedAttestation>,
    /// Local time at which that attestation counts as having arrived: its
    /// receipt, moved back by the age it already had when it arrived.
    ///
    /// A snapshot carries state and is delivered where a device needs state;
    /// dating a roster is a different job, done by an object that can say nothing
    /// else.
    attestation_received_at: Option<u64>,
    /// What freshness is measured from: the dating of the last attestation that
    /// counts for this node.
    ///
    /// Usually the held attestation's. It differs where the network has more
    /// than one admin and the held attestation is this node's own: an admin's
    /// word about itself does not keep it fresh while there are others who could
    /// have revoked something it has not heard about.
    freshness_since: Option<u64>,
    /// This node's own device, where the caller has said which it is.
    own_device: Option<DeviceId>,
    /// The highest attestation sequence accepted, which never decreases.
    attestation_seq: Option<u64>,
    /// The last clock reading, for spotting a backwards jump.
    last_reading: Option<u64>,
    /// The local clock.
    clock: Box<dyn Clock>,
}

#[cfg(feature = "std")]
impl Default for Roster {
    fn default() -> Self {
        Self::new()
    }
}

/// One operation, as the bytes that arrived and the signature over them.
///
/// The received bytes and not a re-encoding: a re-serialized operation is no
/// longer the thing that was signed, so evidence that had been through a decode
/// and encode round trip would fail to verify under the accused key and prove
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The operation's identifier.
    pub id: OperationId,
    /// The exact received bytes of the signed core.
    pub core_bytes: Vec<u8>,
    /// The signature over them.
    pub signature: [u8; crate::limits::SIGNATURE_LEN],
}

/// Evidence that one device signed two histories.
///
/// **What the pair proves on its own:** that both signatures verify under the
/// accused device's key and that it authored both. That is the half which names
/// a culprit, and it needs nothing but these bytes.
///
/// **What it does not:** that the two are causally concurrent. One could be an
/// ancestor of the other through a chain neither names directly, so settling that
/// needs the operations between them. Every member already holds them — the
/// roster is synced — so any member reaches the verdict from its own copy without
/// trusting whoever reported it. The evidence removes the need to be believed, not
/// the need to hold the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation {
    /// The device that signed both.
    pub author: KeyId,
    /// One of the two.
    pub first: Proof,
    /// The other.
    pub second: Proof,
}

/// What a set of operations would make of a roster, before any of them is signed.
///
/// See [`Roster::preview`]. Everything a snapshot body needs from the graph, and
/// nothing that could be mistaken for a roster that holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// The state the graph would derive.
    pub state: RosterState,
    /// Its heads.
    pub heads: Vec<OperationId>,
    /// The causal depth of each head, positionally matching `heads`.
    pub depths: Vec<u64>,
}

impl Roster {
    /// An empty roster using the default staleness threshold.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Box::new(SystemClock::new()))
    }

    /// An empty roster driven by a given clock.
    #[must_use]
    pub fn with_clock(clock: Box<dyn Clock>) -> Self {
        Self {
            dag: Dag::new(),
            at_heads: None,
            pending: HashMap::new(),
            staleness_depth: limits::DEFAULT_STALENESS_DEPTH,
            refusals: Vec::new(),
            snapshot: None,
            snapshot_verified: false,
            snapshot_state: None,
            checkpoints: VecDeque::new(),
            recent_roots: VecDeque::new(),
            siblings: VecDeque::new(),
            incomplete: HashMap::new(),
            snapshot_received_at: None,
            attestation: None,
            attestation_received_at: None,
            freshness_since: None,
            own_device: None,
            attestation_seq: None,
            last_reading: None,
            clock,
        }
    }

    /// Keeps the layers of the batches that become whole from here on in
    /// `store` rather than in memory: what a full member of a fleet does, so
    /// that what it holds in memory follows the operations it holds and not the
    /// boards they admit. Given before the log is replayed, it holds every
    /// batch so.
    pub fn keep_layers_in(&mut self, store: crate::sync::Arc<dyn crate::members::LayerStore>) {
        self.dag.keep_layers_in(store);
    }

    /// The roots of every tree in the layer store this roster still reaches:
    /// the states it keeps — at its heads, at the root it holds, the base it
    /// rests on — and each layer's entries tree and the trees it remembers.
    /// What the store collects around (`member_store::Layers::collect`): a
    /// node none of them reaches is held for nothing.
    #[must_use]
    pub fn layer_roots(&self) -> Vec<crate::merkle::Hash> {
        let states = [self.at_heads.as_ref(), self.snapshot_state.as_ref(), self.dag.base_state()];
        let mut roots: Vec<crate::merkle::Hash> =
            states.into_iter().flatten().map(|state| state.devices.root()).collect();
        for layer in self.dag.layers() {
            roots.extend(layer.roots());
        }
        roots.sort_unstable();
        roots.dedup();
        roots
    }

    /// An empty roster with an explicit staleness threshold.
    ///
    /// Tightening this narrows the window in which a demoted admin's backdated
    /// operation can be admitted, at the cost of refusing honest work from a
    /// device that was legitimately away. It cannot affect derived state.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn with_staleness_depth(depth: u64) -> Self {
        Self { staleness_depth: depth, ..Self::new() }
    }

    /// An empty roster with an explicit threshold and clock.
    #[must_use]
    pub fn with_staleness_and_clock(depth: u64, clock: Box<dyn Clock>) -> Self {
        Self { staleness_depth: depth, ..Self::with_clock(clock) }
    }

    /// The accepted snapshot, if any.
    #[must_use]
    pub const fn snapshot(&self) -> Option<&SignedSnapshot> {
        self.snapshot.as_ref()
    }

    /// The state the accepted snapshot commits to, where this node derived it
    /// while verifying the snapshot.
    ///
    /// What the next root's signer is proved in: a root names the one before it
    /// and proves its signer against that one's state.
    #[must_use]
    pub const fn snapshot_state(&self) -> Option<&RosterState> {
        self.snapshot_state.as_ref()
    }

    /// The state the accepted root commits to: the one kept when it was
    /// verified, or, for a root accepted before the operations it covers were
    /// held, derived from them now that they are. `None` where they are still
    /// not all held.
    #[must_use]
    pub fn held_root_state(&self) -> Option<RosterState> {
        if let Some(state) = &self.snapshot_state {
            return Some(state.clone());
        }
        let held = self.snapshot.as_ref()?;
        let state = self.derive_covered_state(held)?;
        (state.root() == held.body().root).then_some(state)
    }

    /// Whether the accepted snapshot was verified against held operations.
    #[must_use]
    pub const fn snapshot_is_verified(&self) -> bool {
        self.snapshot_verified
    }

    /// The highest snapshot sequence number accepted.
    #[must_use]
    pub fn highest_sequence(&self) -> Option<u64> {
        self.snapshot.as_ref().map(|held| held.body().generation)
    }

    /// Every fork this roster holds evidence of, with the evidence.
    ///
    /// One device signed two causally concurrent operations: two histories from
    /// one identity. An honest device anchors each operation to its own previous
    /// one, so this means a deliberate fork or one identity running in two
    /// places — the same evidence and the same remedy either way.
    ///
    /// **Nothing here revokes anything.** Membership changes because a signed
    /// operation says so; an accusation and an expulsion are different acts, and
    /// the second is a person's. What this returns is what that person acts on.
    #[must_use]
    pub fn equivocations(&self) -> Vec<Equivocation> {
        let mut found = self
            .dag
            .forks()
            .into_iter()
            .filter_map(|fork| {
                let one = self.dag.operation(fork.first)?;
                let other = self.dag.operation(fork.second)?;

                // Already named by id rather than by position: `forks` does
                // that, so every consumer gets the same pair the same way round.
                let (first, second) = (one, other);

                Some(Equivocation {
                    author: fork.author,
                    first: Proof {
                        id: first.id(),
                        core_bytes: first.core_bytes().to_vec(),
                        signature: *first.signature(),
                    },
                    second: Proof {
                        id: second.id(),
                        core_bytes: second.core_bytes().to_vec(),
                        signature: *second.signature(),
                    },
                })
            })
            .collect::<Vec<_>>();

        // Forks whose operations a compaction discarded. Their ancestry is gone,
        // so the graph can no longer find them, but the accusation stands and so
        // does its proof.
        for (author, first, second) in self.dag.kept_evidence() {
            let already = found.iter().any(|held: &Equivocation| held.first.id == first.id());
            if !already {
                found.push(Equivocation {
                    author: *author,
                    first: Proof {
                        id: first.id(),
                        core_bytes: first.core_bytes().to_vec(),
                        signature: *first.signature(),
                    },
                    second: Proof {
                        id: second.id(),
                        core_bytes: second.core_bytes().to_vec(),
                        signature: *second.signature(),
                    },
                });
            }
        }

        // A revocation settles the question. The revoked set carries the outcome
        // from then on, so the accusation has nothing left to add and reporting
        // it would keep a person looking at something already dealt with.
        if let Some(state) = self.current() {
            found.retain(|held| {
                state
                    .device_for_key(&held.author)
                    .is_some_and(|device| !state.revoked.contains(&device.id))
            });
        }

        found.sort_by(|left, right| {
            (left.author, left.first.id, left.second.id).cmp(&(
                right.author,
                right.first.id,
                right.second.id,
            ))
        });
        found
    }

    /// Offers a snapshot as bytes, received now.
    ///
    /// The order of checks is deliberate: signature first, because an unsigned
    /// claim deserves nothing else; then authority; then the sequence rules,
    /// which are cheap; then the state comparison, which is the expensive one
    /// and the one that matters.
    pub fn offer_snapshot(&mut self, bytes: &[u8]) -> SnapshotAdmission {
        let now = self.observe_clock();
        self.take_snapshot(bytes, now)
    }

    /// Restores a snapshot that was accepted earlier, with the receipt time it
    /// was given then.
    ///
    /// Every check [`Self::offer_snapshot`] makes is made again: a stored
    /// snapshot is bytes off a disk, and a caller handing them back is not
    /// evidence of anything. What differs is only the moment it counts as having
    /// arrived.
    ///
    /// **This is what makes freshness outlive a process.** A snapshot is not an
    /// operation and is not in the log, so a node that replayed its log would hold
    /// none, and one that re-offered its own stored snapshot on start would date
    /// it from the start. The second is the dangerous one: it would make
    /// restarting a way out of a stale roster, and a stale roster is exactly the
    /// state a device should not be able to leave by turning itself off and on.
    ///
    /// `received_at` must be read from the same clock this roster was given.
    pub fn restore_snapshot(&mut self, bytes: &[u8], received_at: u64) -> SnapshotAdmission {
        // The reading is still taken, so that a clock which has moved backwards
        // since is caught on the next question rather than on the one after.
        let _now = self.observe_clock();
        self.take_snapshot(bytes, received_at)
    }

    /// Accepts a snapshot as having arrived at `received_at`.
    fn take_snapshot(&mut self, bytes: &[u8], received_at: u64) -> SnapshotAdmission {
        let raw = match RawSnapshot::decode(bytes) {
            Ok(raw) => raw,
            Err(reason) => return SnapshotAdmission::Refused { reason },
        };

        if let Some(network) = self.dag.network()
            && raw.body().network != network
        {
            return SnapshotAdmission::Refused { reason: Error::ForeignNetwork };
        }

        let Some(key) = self.resolve_snapshot_signer(&raw) else {
            return SnapshotAdmission::Refused { reason: Error::UnauthorizedAuthor };
        };
        let signed = match raw.verify(&key) {
            Ok(signed) => signed,
            Err(reason) => return SnapshotAdmission::Refused { reason },
        };

        if !self.signer_is_admin(&signed) {
            return SnapshotAdmission::Refused { reason: Error::UnauthorizedAuthor };
        }

        let seq = signed.body().generation;

        // The root already held, re-signed or re-sent: nothing changes.
        if let Some(held) = &self.snapshot
            && held.body().root == signed.body().root
        {
            return SnapshotAdmission::AlreadyHeld { seq };
        }

        // Verification before trust: where this node holds what the snapshot
        // covers, its own derivation is authoritative.
        let coverage = self.coverage_of(&signed);
        let mut derived = None;
        let verified = match coverage {
            Coverage::Full => match self.derive_covered_state(&signed) {
                Some(expected) if expected.root() == signed.body().root => {
                    derived = Some(expected);
                    true
                }
                Some(_) => {
                    return SnapshotAdmission::Refused { reason: Error::SnapshotStateMismatch };
                }
                None => {
                    return SnapshotAdmission::Refused { reason: Error::SnapshotUnverified };
                }
            },
            // Holding part of the covered set is not partial verification: the
            // claimed state cannot be reproduced, so nothing has been checked.
            Coverage::Partial | Coverage::None => false,
        };

        // Of two valid roots the heavier is held: the higher generation, then
        // the greater root hash. The same rule everywhere, so every node holds
        // the same one once it has seen both.
        let weight = (seq, signed.body().root);
        if let Some(held) = &self.snapshot
            && weight < (held.body().generation, held.body().root)
        {
            if !self.precedes_held(&signed.body().root) {
                self.keep_sibling(signed);
            }
            return SnapshotAdmission::Lighter { seq };
        }
        // The root held until now, where this one does not follow it, is a
        // sibling from here on; those this one follows are joined.
        if let Some(held) = self.snapshot.take()
            && !signed.body().previous.contains(&held.body().root)
        {
            self.keep_sibling(held);
        }
        let follows = &signed.body().previous;
        self.siblings.retain(|sibling| {
            !follows.contains(&sibling.body().root) && sibling.body().root != signed.body().root
        });

        if verified {
            self.checkpoints.push_back(signed.clone());
            while self.checkpoints.len() > MAX_CHECKPOINTS {
                self.checkpoints.pop_front();
            }
        }
        self.recent_roots.push_back(signed.clone());
        while self.recent_roots.len() > MAX_CHECKPOINTS {
            self.recent_roots.pop_front();
        }
        self.snapshot = Some(signed);
        self.snapshot_verified = verified;
        self.snapshot_state = derived;
        self.snapshot_received_at = Some(received_at);
        if verified {
            SnapshotAdmission::Accepted { seq }
        } else {
            SnapshotAdmission::AdoptedUnverified { seq }
        }
    }

    /// The most siblings kept: what a root may name besides the one held.
    const MAX_SIBLINGS: usize = limits::MAX_SNAPSHOT_HEADS.saturating_sub(1);

    /// Keeps a valid root this node does not follow as a sibling, once,
    /// within [`Self::MAX_SIBLINGS`].
    fn keep_sibling(&mut self, root: SignedSnapshot) {
        if self.siblings.iter().any(|sibling| sibling.body().root == root.body().root) {
            return;
        }
        self.siblings.push_back(root);
        while self.siblings.len() > Self::MAX_SIBLINGS {
            self.siblings.pop_front();
        }
    }

    /// Whether `root` is one the root held follows, as far as the roots this
    /// node took tell: an older root of its own chain, not a sibling.
    fn precedes_held(&self, root: &crate::merkle::Hash) -> bool {
        let Some(held) = &self.snapshot else { return false };
        let mut reached: Vec<crate::merkle::Hash> = held.body().previous.clone();
        let mut at = 0;
        while let Some(hash) = reached.get(at).copied() {
            if hash == *root {
                return true;
            }
            if let Some(taken) = self.recent_roots.iter().find(|taken| taken.body().root == hash) {
                for previous in &taken.body().previous {
                    if !reached.contains(previous) {
                        reached.push(*previous);
                    }
                }
            }
            at = at.saturating_add(1);
        }
        false
    }

    /// The valid roots lighter than the one held that it does not follow,
    /// oldest first: what the next root signed here follows besides the one
    /// held ([`Snapshot::following_all`]).
    pub fn siblings(&self) -> impl Iterator<Item = &SignedSnapshot> {
        self.siblings.iter()
    }

    /// The siblings, each by its state root and as signed: what a node keeps
    /// beside the root it holds, so a restart does not forget them.
    #[must_use]
    pub fn siblings_signed(&self) -> Vec<(crate::merkle::Hash, Vec<u8>)> {
        self.siblings.iter().map(|sibling| (sibling.body().root, sibling.to_bytes())).collect()
    }

    /// The siblings whose state this node can derive, with it: those a root
    /// signed here can follow, its signer proved and its delta made in them.
    #[must_use]
    pub fn siblings_with_states(&self) -> Vec<(SignedSnapshot, RosterState)> {
        self.siblings
            .iter()
            .filter_map(|sibling| {
                let state = self.derive_covered_state(sibling)?;
                (state.root() == sibling.body().root).then(|| (sibling.clone(), state))
            })
            .collect()
    }

    /// How much of a snapshot's covered set this node holds.
    fn coverage_of(&self, snapshot: &SignedSnapshot) -> Coverage {
        let held = snapshot.body().heads.iter().filter(|head| self.dag.contains(head)).count();
        if held == snapshot.body().heads.len() && !snapshot.body().heads.is_empty() {
            Coverage::Full
        } else if held == 0 {
            Coverage::None
        } else {
            Coverage::Partial
        }
    }

    /// Derives the state a snapshot claims, from operations this node holds.
    fn derive_covered_state(&self, snapshot: &SignedSnapshot) -> Option<RosterState> {
        // A root over exactly the heads, which is what an admin publishes after
        // its act: the state kept at the heads is the state it covers, so it is
        // not derived again. Derived, it cost a full member 366 ms for every
        // copy of a root at ten thousand devices (`daemon::simulator`).
        if let Some(state) = &self.at_heads {
            let heads = self.dag.heads();
            let covered = &snapshot.body().heads;
            if heads.len() == covered.len() && covered.iter().all(|head| heads.contains(head)) {
                return Some(state.clone());
            }
        }
        let region = self.dag.covered_region(snapshot)?;
        crate::state::derive_region(&self.dag, &region).ok()
    }

    /// The public key that signed a snapshot, if this node can name it.
    ///
    /// Tried against this node's own derived state first. A node with no
    /// operations falls back to the signer's leaf the snapshot itself carries —
    /// which is circular, and is exactly the bootstrapping limit: such a node
    /// trusts the admin's signature and has no way to check the claim.
    fn resolve_snapshot_signer(&self, raw: &RawSnapshot) -> Option<PublicKey> {
        let author = raw.body().author;
        // Read where it is kept: copying the state to look up one key cost as
        // much as the lookup a hundred times over, at ten thousand devices.
        let found = match &self.at_heads {
            Some(state) => root_key_of(state, &author),
            None => derive(&self.dag).ok().and_then(|state| root_key_of(&state, &author)),
        };
        if let Some(key) = found {
            return Some(key);
        }
        raw.body().named_key().ok()
    }

    /// Whether a snapshot's signer holds the admin role.
    fn signer_is_admin(&self, snapshot: &SignedSnapshot) -> bool {
        let signer = snapshot.signer();
        // A root is signed with the admin's attestation key, which asks nobody;
        // a key of either purpose names its device.
        if let Some(state) = self.current() {
            // The founder signs a root as it signs an operation: by the key the
            // state's `founder` leaf names.
            if state.is_founder_key(&signer) {
                return true;
            }
            if let Some(device) = state.device_holding(&signer) {
                return state.is_admin(&device) && !state.revoked.contains(&device);
            }
        }
        let body = snapshot.body();
        body.signer_proved(&body.proved_against())
    }

    /// Every operation the graph holds, as bytes, in an order they can be
    /// offered back in: what a node keeps on disk once it has compacted.
    #[must_use]
    pub fn retained_operations(&self) -> Vec<Vec<u8>> {
        self.dag.operations().iter().map(VerifiedOperation::to_bytes).collect()
    }

    /// Rests an empty roster on a root and the state it commits to — a base a
    /// node kept when it last compacted — with the root's covered heads.
    ///
    /// The state is checked against the root, the root's signature against its
    /// author in that state, and each head's signature against its author: what
    /// is kept on disk is believed only as far as signatures cover it.
    /// Operations after the heads are offered afterwards, as any are.
    ///
    /// # Errors
    ///
    /// When this roster already holds operations, or anything above does not
    /// check out.
    pub fn rest_on(
        &mut self,
        snapshot: &[u8],
        state: RosterState,
        heads: &[Vec<u8>],
    ) -> Result<()> {
        if !self.dag.is_empty() {
            return Err(Error::CompactionRefused("a roster resting on a base starts empty"));
        }
        let raw = RawSnapshot::decode(snapshot)?;
        if state.root() != raw.body().root {
            return Err(Error::SnapshotStateMismatch);
        }
        let key = root_key_of(&state, &raw.body().author).ok_or(Error::UnauthorizedAuthor)?;
        let signed = raw.verify(&key)?;
        let mut verified = Vec::with_capacity(heads.len());
        for bytes in heads {
            let operation = RawOperation::decode(bytes)?;
            let author =
                root_key_of(&state, &operation.core().author).ok_or(Error::UnauthorizedAuthor)?;
            verified.push(operation.verify(&author)?);
        }
        // The root this node already holds, when it is this one: checked now
        // against the state it commits to, which is what it lacked.
        if self.snapshot.as_ref().is_some_and(|held| held.body().root == signed.body().root) {
            self.snapshot_verified = true;
            self.snapshot_state = Some(state.clone());
        }
        self.dag = Dag::from_snapshot(signed, state, verified)?;
        self.at_heads = None;
        // What waited on the base can be placed now, and what the base holds
        // waits no longer.
        let dag = &self.dag;
        self.pending.retain(|id, _| !dag.contains(id));
        self.integrate_pending();
        Ok(())
    }

    /// Puts `state` in place of the state this roster rests on, as
    /// [`Dag::replace_base_state`] does, and derives the state at the heads over
    /// it: what a node does once it has written its base to a store, so that
    /// what it holds in memory is the store's and no longer a copy.
    ///
    /// # Errors
    ///
    /// As [`Dag::replace_base_state`].
    pub fn replace_base_state(&mut self, state: RosterState) -> Result<()> {
        let root = state.root();
        if self.snapshot.as_ref().is_some_and(|held| held.body().root == root)
            && self.snapshot_state.is_some()
        {
            self.snapshot_state = Some(state.clone());
        }
        self.dag.replace_base_state(state)?;
        self.at_heads = derive(&self.dag).ok();
        Ok(())
    }

    /// The state behind `root`, where this node holds it: the current state,
    /// the base it rests on, or the one its held root was checked against.
    ///
    /// What a full member serves a peer that holds nothing and was given the
    /// root, so that it can rest on it.
    #[must_use]
    pub fn state_for_root(
        &self,
        root: &crate::merkle::Hash,
    ) -> Option<(SignedSnapshot, RosterState)> {
        if let Some(held) = &self.snapshot
            && held.body().root == *root
        {
            if let Some(state) = &self.snapshot_state {
                return Some((held.clone(), state.clone()));
            }
            if let Ok(state) = self.state()
                && state.root() == *root
            {
                return Some((held.clone(), state));
            }
        }
        match (self.dag.base_snapshot(), self.dag.base_state()) {
            (Some(base), Some(state)) if base.body().root == *root => {
                Some((base.clone(), state.clone()))
            }
            _ => None,
        }
    }

    /// What `device` shows a peer as a session opens: its leaf and proof against
    /// the root this roster holds, with that root.
    ///
    /// `None` where no root is held, the state behind it is not, or the device
    /// is not a member under it.
    #[must_use]
    pub fn evidence_for(&self, device: &DeviceId) -> Option<crate::membership::Evidence> {
        let held = self.snapshot.as_ref()?;
        let evidence = |state: &RosterState, root: &SignedSnapshot| {
            Some(crate::membership::Evidence {
                leaf: state.leaf(device)?,
                proof: crate::membership::MembershipProof::of(state, device)?,
                root: root.to_bytes(),
            })
        };
        if let Some(state) = self.held_state() {
            return evidence(state, held);
        }
        let (root, state) = self.state_for_root(&held.body().root)?;
        evidence(&state, &root)
    }

    /// `device`'s leaf, its proof and the hash of the root this roster holds,
    /// what [`Self::evidence_for`] gives with the root's hash in place of its
    /// bytes, made without copying them: a light member is handed this for a
    /// lookup, a footing or a renewal (`light-streaming`), and a root may be
    /// tens of kilobytes. `None` where `device` is not in that root, or no
    /// root is held.
    #[must_use]
    pub fn shown_for(&self, device: &DeviceId) -> Option<crate::membership::Shown> {
        let against = self.snapshot.as_ref()?.body().root;
        let shown = |state: &RosterState| {
            Some(crate::membership::Shown {
                leaf: state.leaf(device)?,
                proof: crate::membership::MembershipProof::of(state, device)?,
                against,
            })
        };
        if let Some(state) = self.held_state() {
            return shown(state);
        }
        let (_, state) = self.state_for_root(&against)?;
        shown(&state)
    }

    /// [`Self::shown_for`] where this roster keeps the state of the root it
    /// holds, and `None` where it would have to copy one: what a full member
    /// adds to every push of a root to a light member, which it makes for each
    /// of them after every act (`light-streaming` D8).
    #[must_use]
    pub fn held_shown_for(&self, device: &DeviceId) -> Option<crate::membership::Shown> {
        let against = self.snapshot.as_ref()?.body().root;
        let state = self.held_state()?;
        Some(crate::membership::Shown {
            leaf: state.leaf(device)?,
            proof: crate::membership::MembershipProof::of(state, device)?,
            against,
        })
    }

    /// The state the root this roster holds commits to, read where it is kept
    /// rather than copied out. `None` where it is not kept, which
    /// [`Self::state_for_root`] still answers, with a copy.
    ///
    /// A state of ten thousand devices took 14 ms to copy, for one leaf and
    /// its proof; a full member answers that for every lookup, renewal and
    /// footing a light member asks (`daemon::simulator`).
    #[must_use]
    pub fn held_state(&self) -> Option<&RosterState> {
        let root = self.snapshot.as_ref()?.body().root;
        self.snapshot_state
            .as_ref()
            .filter(|state| state.root() == root)
            .or_else(|| self.at_heads.as_ref().filter(|state| state.root() == root))
    }

    /// The roots this roster took after `since`, oldest first, as bytes: the
    /// chain a light member that remembers `since` needs to reach the current
    /// one. Every root remembered, where `since` is not among them.
    ///
    /// The siblings it holds come first: a root joining them proves its signer
    /// in the first it follows, which may be one of them, and a member that
    /// never saw it could not place the root that joins it.
    #[must_use]
    pub fn roots_after(&self, since: &crate::merkle::Hash) -> Vec<Vec<u8>> {
        self.signed_after(since).into_iter().map(SignedSnapshot::to_bytes).collect()
    }

    /// [`Self::roots_after`], by their names: each root's state root and the
    /// id of its stream (`crate::stream`), which a light member asks its
    /// pieces under.
    #[must_use]
    pub fn roots_named_after(
        &self,
        since: &crate::merkle::Hash,
    ) -> Vec<(crate::merkle::Hash, crate::stream::StreamId)> {
        self.signed_after(since)
            .into_iter()
            .map(|root| (root.body().root, root.stream_id()))
            .collect()
    }

    /// At most `room` bytes of the stream `stream` of a root this roster took
    /// or keeps as a sibling, from `at` on: what it serves a light member
    /// reading that root in pieces. Cut from the root held, its stream's id
    /// taken when it was verified: serving a piece costs the piece. `None`
    /// where it holds no such root any more.
    #[must_use]
    pub fn root_piece(
        &self,
        stream: &crate::stream::StreamId,
        at: usize,
        room: usize,
    ) -> Option<Vec<u8>> {
        self.recent_roots
            .iter()
            .rev()
            .chain(self.siblings.iter())
            .find(|root| root.stream_id() == *stream)
            .map(|root| root.stream_piece(at, room))
    }

    /// The roots served after `since`, siblings first: as
    /// [`Self::roots_after`] says.
    fn signed_after(&self, since: &crate::merkle::Hash) -> Vec<&SignedSnapshot> {
        let start = self
            .recent_roots
            .iter()
            .position(|root| root.body().root == *since)
            .map_or(0, |at| at.saturating_add(1));
        let after = || self.recent_roots.iter().skip(start);
        // A sibling taken after `since`, held until a heavier one came, is
        // served in its place there.
        self.siblings
            .iter()
            .filter(|sibling| {
                sibling.body().root != *since
                    && !after().any(|taken| taken.body().root == sibling.body().root)
            })
            .chain(after())
            .collect()
    }

    /// The bytes of an operation held pending, as they arrived.
    #[must_use]
    pub fn pending_bytes(&self, id: &OperationId) -> Option<Vec<u8>> {
        self.pending.get(id).map(|entry| entry.bytes.clone())
    }

    /// Discards the operations beneath the newest verified root that may be
    /// compacted against.
    ///
    /// Deliberate rather than a side effect of accepting a snapshot: nothing is
    /// ever thrown away because a message arrived. The roots tried are the ones
    /// this node verified and held, newest first; the first that passes every
    /// gate is the one compacted against, and the roots beneath it are dropped.
    ///
    /// # Errors
    ///
    /// The refusal of the newest root tried, when none may be compacted
    /// against.
    pub fn compact(&mut self) -> Result<usize> {
        if self.snapshot.is_none() {
            return Err(Error::CompactionRefused("no snapshot accepted"));
        }
        let mut newest_refusal = None;
        for position in (0..self.checkpoints.len()).rev() {
            let Some(candidate) = self.checkpoints.get(position).cloned() else { continue };
            match self.compaction_gates(&candidate) {
                Ok(state) => {
                    let discarded = self.dag.compact(candidate, state)?;
                    self.checkpoints.drain(..=position);
                    // What derivation now says: the revocations the base
                    // absorbed leave the revoked set, the device merely absent.
                    // Kept as it was, the state still named them until the next
                    // derivation, found by `tests/layers.rs`.
                    self.follow(false);
                    return Ok(discarded);
                }
                Err(refusal) => {
                    newest_refusal.get_or_insert(refusal);
                }
            }
        }
        Err(newest_refusal.unwrap_or(Error::CompactionRefused("snapshot was not verified locally")))
    }

    /// Whether the graph may be compacted against `snapshot`, and the state it
    /// would rest on.
    fn compaction_gates(&self, snapshot: &SignedSnapshot) -> Result<RosterState> {
        let Some(region) = self.dag.covered_region(snapshot) else {
            return Err(Error::CompactionRefused("a covered head is not held"));
        };
        let in_region: Vec<bool> =
            (0..self.dag.len()).map(|index| region.binary_search(&index).is_ok()).collect();

        // Gate 2 first, being one subtraction: most roots tried are recent, and
        // fail it at once. Anything anchoring into the region later would already be
        // refused as stale, and the frontier only advances. Without this, a
        // divergent history defeats gate 1: an operation deep on one branch is
        // genuinely concurrent with a shallow one on another.
        let frontier = self.dag.frontier_depth();
        let deepest = region.iter().map(|index| self.dag.depth(*index)).max().unwrap_or(0);
        if frontier.saturating_sub(deepest) <= self.staleness_depth {
            return Err(Error::CompactionRefused(
                "the covered region is within the staleness horizon",
            ));
        }

        // Gate 1. A held operation concurrent with the region still needs the
        // ancestry that discarding would destroy.
        for outside in 0..self.dag.len() {
            if in_region.get(outside).copied().unwrap_or(false) {
                continue;
            }
            for inside in &region {
                if self.dag.concurrent(outside, *inside) {
                    return Err(Error::CompactionRefused(
                        "a held operation is concurrent with the covered region",
                    ));
                }
            }
        }

        // Gate 3. Only roots verified here are checkpoints at all; the state is
        // derived again from what is held, which is what the root was checked
        // against.
        let state = crate::state::derive_region(&self.dag, &region)
            .map_err(|_| Error::CompactionRefused("snapshot was not verified locally"))?;
        if state.root() != snapshot.body().root {
            return Err(Error::CompactionRefused("snapshot was not verified locally"));
        }
        Ok(state)
    }

    /// When the accepted snapshot was received, on this roster's own clock.
    ///
    /// For a caller deciding whether to sign a fresher one. [`Self::freshness`]
    /// answers whether the window has passed, which is too late to be the trigger
    /// for replacing it: an admin that waited for stale would leave every other
    /// device stale first.
    #[must_use]
    pub const fn snapshot_received_at(&self) -> Option<u64> {
        self.snapshot_received_at
    }

    /// The accepted attestation, if any.
    #[must_use]
    pub const fn attestation(&self) -> Option<&SignedAttestation> {
        self.attestation.as_ref()
    }

    /// When the accepted attestation was received, on this roster's own clock.
    ///
    /// For a caller deciding whether to produce a fresher one, and for the one
    /// that stores it beside the log so freshness outlives the process.
    #[must_use]
    pub const fn attestation_received_at(&self) -> Option<u64> {
        self.attestation_received_at
    }

    /// When freshness is measured from, on this roster's own clock.
    ///
    /// The same as [`Self::attestation_received_at`] except where the held
    /// attestation is this node's own and the network has other admins. A caller
    /// that keeps attestations beside the log keeps the one this dates too, so
    /// that a restart does not lose it.
    #[must_use]
    pub const fn freshness_since(&self) -> Option<u64> {
        self.freshness_since
    }

    /// Says which device this node is.
    ///
    /// Only freshness uses it: an attestation this device signed does not keep
    /// its own roster fresh where the network has more than one admin.
    pub fn set_own_device(&mut self, device: DeviceId) {
        self.own_device = Some(device);
    }

    /// The time since the Unix epoch, where this roster's clock knows it.
    ///
    /// What an attestation signed here is dated with. See
    /// [`Clock::unix_seconds`].
    #[must_use]
    pub fn unix_now(&self) -> Option<u64> {
        self.clock.unix_seconds()
    }

    /// Offers an attestation, dated as arriving now — less the age it already
    /// had, where this roster's clock can tell.
    pub fn offer_attestation(&mut self, bytes: &[u8]) -> AttestationAdmission {
        let now = self.observe_clock();
        self.take_attestation(bytes, now, true)
    }

    /// Restores an attestation accepted earlier, with the receipt time it had.
    ///
    /// Every check [`Self::offer_attestation`] makes is made again: stored bytes
    /// are bytes off a disk, and a caller handing them back is not evidence of
    /// anything. What differs is only the moment it counts as having arrived —
    /// which is what stops a restart being a way out of a stale roster.
    pub fn restore_attestation(&mut self, bytes: &[u8], received_at: u64) -> AttestationAdmission {
        // The reading is still taken, so a clock that has moved backwards since
        // is caught on the next question rather than the one after.
        let _now = self.observe_clock();
        // What was stored is already the dating it was given on arrival, its age
        // included, so it is not aged a second time.
        self.take_attestation(bytes, received_at, false)
    }

    /// Accepts an attestation as having arrived at `received_at`.
    ///
    /// With `age` set, the arrival is moved back by the age the attestation
    /// already had: the time between its author signing it and now, on the
    /// Unix clock. Measuring from the earlier of the two is what makes a
    /// signer-chosen time safe — it can only move the start back. A time in the
    /// future gives no age, and the attestation is dated from its receipt, as one
    /// was before attestations carried a time.
    fn take_attestation(
        &mut self,
        bytes: &[u8],
        received_at: u64,
        age: bool,
    ) -> AttestationAdmission {
        let raw = match RawAttestation::decode(bytes) {
            Ok(raw) => raw,
            Err(reason) => return AttestationAdmission::Refused { reason },
        };

        if let Some(network) = self.dag.network()
            && raw.body().network != network
        {
            return AttestationAdmission::Refused { reason: Error::ForeignNetwork };
        }

        // Resolved against this node's own roster and nothing else. An
        // attestation carries no state, so there is nothing in it that could
        // claim who its author is — the case a snapshot has, and this does not.
        let Some(state) = self.current() else {
            return AttestationAdmission::Refused { reason: Error::UnauthorizedAuthor };
        };
        let Some(key) = attestation_key_of(&state, &raw.body().author) else {
            return AttestationAdmission::Refused { reason: Error::UnauthorizedAuthor };
        };
        let signed = match raw.verify(&key) {
            Ok(signed) => signed,
            Err(reason) => return AttestationAdmission::Refused { reason },
        };

        let Some(record) = state
            .device_for_key_of_purpose(&signed.signer(), crate::types::KeyPurpose::Attestation)
        else {
            return AttestationAdmission::Refused { reason: Error::UnauthorizedAuthor };
        };
        if record.role != Role::Admin || state.revoked.contains(&record.id) {
            return AttestationAdmission::Refused { reason: Error::UnauthorizedAuthor };
        }

        let seq = signed.body().seq;
        // The one held, by signer and body: an Ed25519 signature over the same
        // body by the same key is the same signature, so this is the same
        // attestation, whatever bytes carried it.
        if self
            .attestation
            .as_ref()
            .is_some_and(|held| held.signer() == signed.signer() && held.body() == signed.body())
        {
            return AttestationAdmission::AlreadyHeld { seq };
        }
        if self.attestation_seq.is_some_and(|held| seq <= held) {
            return AttestationAdmission::Refused { reason: Error::SnapshotSequenceRegressed };
        }

        // The rule that makes this mean something: an admin's word that it knew
        // these heads says nothing to a node that does not have them. Such a
        // node has learned that it is behind, which is not freshness.
        if !signed.body().heads.iter().all(|head| self.dag.contains(head)) {
            return AttestationAdmission::HeadsNotHeld { seq };
        }

        let dated = if age {
            let already = self
                .clock
                .unix_seconds()
                .map_or(0, |unix| unix.saturating_sub(signed.body().issued_at));
            received_at.saturating_sub(already)
        } else {
            received_at
        };

        // An admin's own word dates its roster only where nobody else could have
        // revoked anything: with other admins, an admin isolated from all of them
        // would otherwise stay fresh for ever and honour a device they expelled.
        let own = self.own_device.is_some_and(|own| own == record.id);
        let admins = state
            .devices
            .values()
            .filter(|device| device.role == Role::Admin && !state.revoked.contains(&device.id))
            .count();
        if !own || admins <= 1 {
            self.freshness_since = Some(dated);
        }

        self.attestation = Some(signed);
        self.attestation_received_at = Some(dated);
        self.attestation_seq = Some(seq);
        AttestationAdmission::Accepted { seq }
    }

    /// How current this node believes its roster to be.
    ///
    /// Measured from the earlier of local receipt and the attestation's signed
    /// time, never from a timestamp that could move it later. A signer-chosen
    /// expiry would let a compromised admin set a far-future value and leave the
    /// revocation window unbounded on every node that accepted it — worse than no
    /// window, because it would look like a protection. A signed time that can
    /// only make a roster older cannot do that.
    pub fn freshness(&mut self) -> Freshness {
        // A network that sets no window is never stale: there is nothing for
        // an island to wait out, and nothing to be cautious about.
        if self.current().is_some_and(|state| state.params.snapshot_window == 0) {
            return Freshness::Fresh;
        }
        let Some(received_at) = self.freshness_since else {
            return Freshness::Unknown;
        };
        let previous = self.last_reading;
        let now = self.observe_clock();
        if previous.is_some_and(|earlier| now < earlier) {
            return Freshness::ClockWentBackwards;
        }
        // A receipt later than the clock's own reading is a clock that moved, not
        // a roster that just arrived. Left to the subtraction below it would
        // saturate to zero elapsed and read as fresh, so a clock set forward once
        // while a snapshot was accepted would leave this node fresh for ever.
        if now < received_at {
            return Freshness::ClockWentBackwards;
        }
        let window = match self.current() {
            Some(state) => state.params.snapshot_window,
            None => return Freshness::Unknown,
        };
        if now.saturating_sub(received_at) > window { Freshness::Stale } else { Freshness::Fresh }
    }

    /// Reads the clock and remembers the reading.
    fn observe_clock(&mut self) -> u64 {
        let now = self.clock.now_seconds();
        self.last_reading = Some(now);
        now
    }

    /// The graph, for deriving state.
    #[must_use]
    pub const fn dag(&self) -> &Dag {
        &self.dag
    }

    /// The roster this node's operations imply, lent where it is kept and
    /// derived only where it is not.
    ///
    /// For the reads that need a field or two: a copy of the state costs as
    /// much as the roster is large, and these run for every operation, root
    /// and attestation a node receives (`daemon::simulator`).
    fn current(&self) -> Option<Cow<'_, RosterState>> {
        match &self.at_heads {
            Some(state) => Some(Cow::Borrowed(state)),
            None => derive(&self.dag).ok().map(Cow::Owned),
        }
    }

    /// The roster this node's operations imply.
    pub fn state(&self) -> Result<RosterState> {
        // What was kept, when it is there. It is only ever what `derive` would
        // say — `follow` either applies one operation to it, in the case where
        // that is the whole of the answer, or derives afresh.
        match &self.at_heads {
            Some(state) => Ok(state.clone()),
            None => derive(&self.dag),
        }
    }

    /// The mode a member runs in, or `None` for a device that is not one.
    ///
    /// Read from the kept state without copying it: asked for every message a
    /// node sends, and a copy of a large roster per message would cost more
    /// than the message.
    #[must_use]
    pub fn mode_of(&self, device: &DeviceId) -> Option<crate::leaf::Mode> {
        let of = |state: &RosterState| {
            state.devices.contains_key(device).then(|| state.settings_of(device).mode)
        };
        match &self.at_heads {
            Some(state) => of(state),
            None => derive(&self.dag).ok().as_ref().and_then(of),
        }
    }

    /// The state `derive` computes from the graph, ignoring what was kept.
    ///
    /// For the checks that hold the kept state to derivation. Nothing on the
    /// ordinary path should need this: if the two ever differ, the bug is here
    /// and not in the caller.
    ///
    /// # Errors
    ///
    /// As [`Self::state`].
    pub fn derived_state(&self) -> Result<RosterState> {
        derive(&self.dag)
    }

    /// The roster these operations would make, before any of them is signed.
    ///
    /// # Why this exists
    ///
    /// An administrative act can need several signatures — an operation, and a
    /// snapshot over the roster once the operation is in. Signing them one at a
    /// time means asking a person once for each, and showing them the second
    /// only after they have authorised the first. Neither depends on the other's
    /// signature: an operation's id hashes its core, and a snapshot covers ids
    /// and the derived state. So the whole act can be prepared first — and the
    /// snapshot needs *this*, the state the operations will imply.
    ///
    /// # Why it is safe
    ///
    /// Nothing here is admitted. The operations go into a **copy** of the graph,
    /// that copy is derived and dropped, and this roster is untouched. What
    /// leaves is a state, heads and depths — the ingredients of a snapshot body
    /// that somebody will then sign, and that a roster (this one included) will
    /// accept only by deriving the same state from operations it has verified.
    /// A wrong preview is therefore a refused snapshot, never a trusted one.
    ///
    /// The operations are taken in order, each after its parents, as they will
    /// be admitted.
    ///
    /// # Errors
    ///
    /// When an operation's parents are not in the graph or earlier in `cores`,
    /// or when the result derives no state.
    pub fn preview(&self, cores: &[OperationCore]) -> Result<Preview> {
        let mut dag = self.dag.clone();
        for core in cores {
            dag.insert(VerifiedOperation::unsigned_for_preview(core))?;
        }
        let state = derive(&dag)?;
        let heads = dag.heads();
        let mut depths = Vec::with_capacity(heads.len());
        for head in &heads {
            let index = dag.position(head).ok_or(Error::MissingField)?;
            depths.push(dag.depth(index));
        }
        Ok(Preview { state, heads, depths })
    }

    /// How many operations are waiting for parents.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// The ids of operations waiting for parents.
    #[must_use]
    pub fn pending_ids(&self) -> Vec<OperationId> {
        let mut ids: Vec<OperationId> = self.pending.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// The tips a peer needs in order to tell what this node already knows.
    #[must_use]
    pub fn heads(&self) -> Vec<OperationId> {
        self.dag.heads()
    }

    /// Refusals recorded so far, oldest first.
    ///
    /// A refusal is never merely dropped: a stale operation authored by a key
    /// that is still a valid admin means either a backdating attempt or a badly
    /// out-of-date device, and both are worth a person's attention.
    #[must_use]
    pub fn refusals(&self) -> &[(OperationId, Error)] {
        &self.refusals
    }

    /// Takes the recorded refusals, clearing them.
    pub fn take_refusals(&mut self) -> Vec<(OperationId, Error)> {
        core::mem::take(&mut self.refusals)
    }

    /// Whether a refused operation was authored by a key that currently holds
    /// the admin role — the case that deserves an alert rather than a log line.
    #[must_use]
    pub fn refusal_is_from_current_admin(&self, operation: &VerifiedOperation) -> bool {
        let Some(state) = self.current() else { return false };
        state
            .device_for_key(&operation.core().author)
            .is_some_and(|record| record.role == crate::types::Role::Admin)
    }

    /// Offers an operation as bytes, exactly as it arrived from a peer.
    ///
    /// This is the single entry point; everything else routes through it, so
    /// there is one place only where the order of checks is decided.
    pub fn offer_bytes(&mut self, bytes: &[u8]) -> Admission {
        match RawOperation::decode(bytes) {
            Ok(raw) => self.offer(&raw),
            Err(reason) => {
                // The stated id cannot be trusted from bytes that did not
                // decode, so the refusal is recorded against what arrived.
                let id = OperationId::of_core(bytes);
                self.refuse(id, reason)
            }
        }
    }

    /// Offers a decoded operation, verifying it against this roster.
    ///
    /// Order matters. Parents first, because an operation that cannot be placed
    /// cannot be verified either. Then staleness, which is cheap and needs no
    /// state. Then authority and the signature.
    pub fn offer(&mut self, raw: &RawOperation<'_>) -> Admission {
        let id = raw.id();
        if self.dag.contains(&id) {
            return Admission::AlreadyHeld(id);
        }
        if self.pending.contains_key(&id) {
            return Admission::Pending { operation: id, missing: self.missing_for(raw) };
        }

        // Structural, and so independent of what this node happens to hold:
        // only the founding operation may be parentless. Checking it here keeps
        // the refusal reason the same whatever order operations arrive in.
        if raw.core().parents.is_empty()
            && raw.core().operation_type() != crate::types::OperationType::CreateNetwork
        {
            return self.refuse(id, Error::ParentlessOperation);
        }

        let missing = self.missing_for(raw);
        if !missing.is_empty() {
            return self.hold(raw, missing);
        }

        if let Some(reason) = self.staleness_refusal(raw) {
            return self.refuse(id, reason);
        }

        // Whether this operation extends every head, which decides both how it
        // is judged and how the kept state follows it. Read before the insert,
        // because inserting is what changes the heads.
        let extends_every_head = self.extends_every_head(raw);

        // Authority, before anything is inserted. The graph is bounded and every
        // node forwards what it admits, so an operation admitted and then
        // disregarded costs every node in the network a slot it cannot recover —
        // which is how one member could leave a network unable to revoke anybody
        // again. The rule is derivation's own, judged against the state this
        // operation's own ancestors imply, so an operation valid when it was
        // signed is admitted by every node whatever order it arrives in.
        if let Some(reason) = self.without_authority(raw, extends_every_head) {
            return self.refuse(id, reason);
        }

        let Some(key) = self.resolve_author_key(raw) else {
            // Every parent is present, so derived state is as complete as it is
            // going to get. An author it still does not name has no authority.
            return self.refuse(id, Error::UnauthorizedAuthor);
        };
        match raw.verify(&key) {
            Ok(verified) if matches!(verified.body(), OperationBody::AdmitBatch(_)) => {
                self.park_batch(verified)
            }
            Ok(verified) => match self.dag.insert(verified) {
                Ok(()) => {
                    self.follow(extends_every_head);
                    self.integrate_pending();
                    Admission::Accepted(id)
                }
                Err(reason) => self.refuse(id, reason),
            },
            Err(reason) => self.refuse(id, reason),
        }
    }

    /// Holds a verified batch header until its pieces arrive.
    fn park_batch(&mut self, operation: VerifiedOperation) -> Admission {
        let id = operation.id();
        if self.incomplete.contains_key(&id) {
            return Admission::AwaitingPieces(id);
        }
        let OperationBody::AdmitBatch(header) = operation.body() else {
            return self.refuse(id, Error::BodySchema);
        };
        if self.incomplete.len() >= MAX_INCOMPLETE_BATCHES {
            return self.refuse(id, Error::LimitExceeded("incomplete batches"));
        }
        let declared: u64 = self.incomplete.values().map(|waiting| waiting.header.count).sum();
        if declared.saturating_add(header.count) > MAX_INCOMPLETE_ENTRIES {
            return self.refuse(id, Error::LimitExceeded("entries of incomplete batches"));
        }
        let header = header.clone();
        self.incomplete.insert(
            id,
            Incomplete { operation, header, pieces: alloc::collections::BTreeMap::new() },
        );
        Admission::AwaitingPieces(id)
    }

    /// The heads an urgent act against `target` should name, at local time
    /// `now_ms`.
    ///
    /// Anchored off batches younger than [`URGENT_BATCH_AGE_MS`], so a node
    /// still completing one is not held back from the act. Nothing is lost by
    /// it: a revocation wins over what it is concurrent with.
    ///
    /// Where the target is an admin, its own batches stay as ancestors. Left
    /// out, they would be concurrent with its removal, and void; held whole
    /// here, they are its acts from before the removal, and stand. What is
    /// voided anyway is reported, for the person to see before signing.
    ///
    /// The batch that admitted the target stays too: left out, the act would
    /// name a device its own ancestors do not hold, and be refused as aimed at
    /// nobody. Found in the testbed (18.1): a board revoked minutes after its
    /// batch could not be revoked at all.
    #[must_use]
    pub fn urgent_anchor(&self, target: &DeviceId, now_ms: u64) -> UrgentAnchor {
        let heads = self.dag.heads();
        let Some(state) = self.current() else {
            return UrgentAnchor { heads, voided: Vec::new() };
        };
        let target_is_admin = state.is_admin(target);
        let by_target = |author: &KeyId| state.device_holding(author).as_ref() == Some(target);

        let operations = self.dag.operations();
        let recent: Vec<usize> = operations
            .iter()
            .enumerate()
            .filter(|(_, operation)| {
                matches!(operation.body(), OperationBody::AdmitBatch(_))
                    && operation.core().ts.saturating_add(URGENT_BATCH_AGE_MS) > now_ms
                    && !(target_is_admin && by_target(&operation.core().author))
                    && self.dag.batch_entry(&operation.id(), target).is_none()
            })
            .map(|(index, _)| index)
            .collect();
        let left_out: Vec<bool> = (0..operations.len())
            .map(|index| {
                recent.iter().any(|batch| *batch == index || self.dag.is_ancestor(*batch, index))
            })
            .collect();

        // The kept operations are closed under ancestry, so their heads are
        // those no kept operation names as a parent.
        let mut named: HashSet<OperationId> = HashSet::new();
        for (index, operation) in operations.iter().enumerate() {
            if !left_out.get(index).copied().unwrap_or(true) {
                named.extend(operation.core().parents.iter().copied());
            }
        }
        let mut kept: Vec<OperationId> = operations
            .iter()
            .enumerate()
            .filter(|(index, operation)| {
                !left_out.get(*index).copied().unwrap_or(true) && !named.contains(&operation.id())
            })
            .map(|(_, operation)| operation.id())
            .collect();
        kept.sort_unstable();
        if kept.is_empty() {
            kept = heads;
        }

        let mut voided = Vec::new();
        if target_is_admin {
            for (index, operation) in operations.iter().enumerate() {
                if left_out.get(index).copied().unwrap_or(false)
                    && by_target(&operation.core().author)
                {
                    voided.push((operation.id(), operation.body().clone()));
                }
            }
            let mut waiting: Vec<&Incomplete> = self
                .incomplete
                .values()
                .filter(|waiting| by_target(&waiting.operation.core().author))
                .collect();
            waiting.sort_by_key(|waiting| waiting.operation.id());
            for waiting in waiting {
                voided.push((waiting.operation.id(), waiting.operation.body().clone()));
            }
        }
        UrgentAnchor { heads: kept, voided }
    }

    /// The anchor of a founder revocation of `target` that voids `from`, every
    /// act of `target` that is not an ancestor of `from`, and what rests on
    /// them (offline-founder design §15).
    ///
    /// Everything else held is an ancestor of the revocation, so what other
    /// authors signed stands: the causal authorship rule voids only the work of
    /// the device removed. What only had effect through a voided act loses it.
    ///
    /// # Errors
    ///
    /// [`VoidingRefused::NotItsAct`] when `from` is not held or not `target`'s;
    /// [`VoidingRefused::FounderRestsOn`] when an act of the founder other than
    /// a revocation rests on what would be left out.
    pub fn voiding_anchor(
        &self,
        target: &DeviceId,
        from: &OperationId,
    ) -> core::result::Result<UrgentAnchor, VoidingRefused> {
        let state = self.current().ok_or(VoidingRefused::NotItsAct)?;
        let by_target = |author: &KeyId| state.device_holding(author).as_ref() == Some(target);
        let operations = self.dag.operations();
        let chosen = self.dag.position(from).ok_or(VoidingRefused::NotItsAct)?;
        if !operations.get(chosen).is_some_and(|operation| by_target(&operation.core().author)) {
            return Err(VoidingRefused::NotItsAct);
        }

        // In causal order, every parent before its children: an operation is
        // left out when it is the chosen act, an act of the target's that the
        // chosen one does not rest on, or rests on one left out.
        let mut left_out = vec![false; operations.len()];
        for (index, operation) in operations.iter().enumerate() {
            let seeded = index == chosen
                || (by_target(&operation.core().author) && !self.dag.is_ancestor(index, chosen));
            let rests = operation.core().parents.iter().any(|parent| {
                self.dag
                    .position(parent)
                    .is_some_and(|at| left_out.get(at).copied().unwrap_or(false))
            });
            if let Some(slot) = left_out.get_mut(index) {
                *slot = seeded || rests;
            }
        }

        let mut voided = Vec::new();
        for (index, operation) in operations.iter().enumerate() {
            if !left_out.get(index).copied().unwrap_or(false) {
                continue;
            }
            let author = &operation.core().author;
            let revokes = matches!(operation.body(), OperationBody::RevokeDevice { .. });
            if state.is_founder_key(author) && !revokes {
                return Err(VoidingRefused::FounderRestsOn(operation.id()));
            }
            if by_target(author) {
                voided.push((operation.id(), operation.body().clone()));
            }
        }
        let mut waiting: Vec<&Incomplete> = self
            .incomplete
            .values()
            .filter(|waiting| by_target(&waiting.operation.core().author))
            .collect();
        waiting.sort_by_key(|waiting| waiting.operation.id());
        for waiting in waiting {
            voided.push((waiting.operation.id(), waiting.operation.body().clone()));
        }

        // The kept operations are closed under ancestry, so their heads are
        // those no kept operation names as a parent.
        let mut named: HashSet<OperationId> = HashSet::new();
        for (index, operation) in operations.iter().enumerate() {
            if !left_out.get(index).copied().unwrap_or(true) {
                named.extend(operation.core().parents.iter().copied());
            }
        }
        let mut heads: Vec<OperationId> = operations
            .iter()
            .enumerate()
            .filter(|(index, operation)| {
                !left_out.get(*index).copied().unwrap_or(true) && !named.contains(&operation.id())
            })
            .map(|(_, operation)| operation.id())
            .collect();
        heads.sort_unstable();
        if heads.is_empty() {
            heads = self.dag.heads();
        }
        Ok(UrgentAnchor { heads, voided })
    }

    /// The batches whose header is in and whose entries are not all in yet.
    #[must_use]
    pub fn awaiting_pieces(&self) -> Vec<OperationId> {
        let mut ids: Vec<OperationId> = self.incomplete.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Offers one piece of a batch.
    ///
    /// A piece is taken only after its header: before it, nothing could check
    /// it, and holding what cannot be checked is what a flood would use. Each
    /// piece proves against the header's layout as it arrives, and is worth
    /// passing on from then; once the last is in, the batch enters the graph as
    /// one operation and takes effect.
    pub fn offer_piece(&mut self, piece: &[u8]) -> PieceAdmission {
        let batch = match crate::batch::BatchPiece::batch_of(piece) {
            Ok(batch) => batch,
            Err(reason) => return PieceAdmission::Refused { reason },
        };
        if self.dag.contains(&batch) {
            return PieceAdmission::AlreadyHeld { batch };
        }
        let Some(waiting) = self.incomplete.get_mut(&batch) else {
            return PieceAdmission::Refused {
                reason: Error::InvalidValue("a piece of a batch whose header is not held"),
            };
        };
        let index = match crate::batch::BatchPiece::verified(piece, &batch, &waiting.header) {
            Ok(checked) => checked.index,
            Err(reason) => return PieceAdmission::Refused { reason },
        };
        if waiting.pieces.contains_key(&index) {
            return PieceAdmission::AlreadyHeld { batch };
        }
        waiting.pieces.insert(index, piece.to_vec());
        if (waiting.pieces.len() as u64) < waiting.header.pieces {
            return PieceAdmission::Taken { batch, complete: false };
        }
        let Some(whole) = self.incomplete.remove(&batch) else {
            return PieceAdmission::Taken { batch, complete: false };
        };
        let mut entries: Vec<crate::batch::BatchEntry> = Vec::new();
        for bytes in whole.pieces.values() {
            if let Ok(checked) = crate::batch::BatchPiece::verified(bytes, &batch, &whole.header) {
                entries.extend(checked.entries);
            }
        }
        if !crate::batch::matches(&whole.header, &entries) {
            let reason = Error::InvalidValue("a batch whose pieces do not hold its entries");
            self.refusals.push((batch, reason.clone()));
            return PieceAdmission::Refused { reason };
        }
        match self.dag.insert_batch(whole.operation, entries) {
            Ok(()) => {
                // Derived again rather than followed: what a batch does depends on
                // its entries, which the one-step path does not read.
                self.follow(false);
                self.integrate_pending();
                PieceAdmission::Taken { batch, complete: true }
            }
            Err(reason) => PieceAdmission::Refused { reason },
        }
    }

    /// The batches this roster holds the header of and not every piece.
    #[must_use]
    pub fn partial_batches(&self) -> Vec<PartialBatch> {
        let mut out: Vec<PartialBatch> = self
            .incomplete
            .iter()
            .map(|(batch, waiting)| PartialBatch {
                batch: *batch,
                pieces: waiting.header.pieces,
                held: waiting.pieces.keys().copied().collect(),
            })
            .collect();
        out.sort_by_key(|partial| partial.batch);
        out
    }

    /// The headers waiting for their pieces, as their verified bytes.
    ///
    /// Offered and passed on like any verified operation: a peer needs the
    /// header before it can take a piece, and a node passing on pieces before
    /// the batch is whole must pass on the header first.
    #[must_use]
    pub fn waiting_headers(&self) -> Vec<(OperationId, Vec<u8>)> {
        let mut out: Vec<(OperationId, Vec<u8>)> = self
            .incomplete
            .iter()
            .map(|(batch, waiting)| (*batch, waiting.operation.to_bytes()))
            .collect();
        out.sort_by_key(|(batch, _)| *batch);
        out
    }

    /// The batches this roster holds whole.
    #[must_use]
    pub fn whole_batches(&self) -> Vec<OperationId> {
        self.dag
            .operations()
            .iter()
            .filter(|operation| matches!(operation.body(), OperationBody::AdmitBatch(_)))
            .map(VerifiedOperation::id)
            .collect()
    }

    /// The pieces of a batch this roster holds, by index.
    ///
    /// All of them for a batch in the graph, cut again from its entries: the
    /// cut is canonical, so they are the bytes its author sent. Those that have
    /// arrived for one still incomplete.
    #[must_use]
    pub fn pieces_held(&self, batch: &OperationId) -> Vec<(u64, Vec<u8>)> {
        if let Some(entries) = self.dag.entries_of(batch) {
            return crate::batch::pieces_of(batch, &entries)
                .map(|pieces| (0_u64..).zip(pieces).collect())
                .unwrap_or_default();
        }
        self.incomplete.get(batch).map_or_else(Vec::new, |waiting| {
            waiting.pieces.iter().map(|(index, bytes)| (*index, bytes.clone())).collect()
        })
    }

    /// Offers an already-verified operation, for callers that hold one.
    pub fn admit(&mut self, operation: VerifiedOperation) -> Admission {
        self.offer_bytes(&operation.to_bytes())
    }

    /// The parents of an operation this node does not hold.
    fn missing_for(&self, raw: &RawOperation<'_>) -> Vec<OperationId> {
        raw.core().parents.iter().filter(|parent| !self.dag.contains(parent)).copied().collect()
    }

    /// Why an offered operation may not be inserted, when it may not.
    ///
    /// The founding operation is exempt: it declares the admin it is authored by,
    /// and there is no earlier state to consult. Everything else is judged
    /// against the state its own parents imply, by the roster's one authority
    /// rule — [`crate::state::unauthorized_author`] — so that this cannot drift
    /// from what derivation decides about the same operation.
    ///
    /// A graph this node cannot derive a state for yields `None`: judging is then
    /// impossible, and refusing on a question that could not be asked would make
    /// admission depend on this node's own trouble rather than on the operation.
    fn without_authority(&self, raw: &RawOperation<'_>, extends_every_head: bool) -> Option<Error> {
        if raw.core().parents.is_empty() {
            return None;
        }

        // Asked first because it costs a scan and answers most of the attack.
        // Working out an author's authority properly means resolving the state
        // its ancestors imply, and an attacker chooses the ancestors: operations
        // anchored just behind the frontier are within the staleness window and
        // are not the current heads, so each would cost a derivation. Refusing at
        // a derivation apiece is still a denial of service.
        if self.never_granted_admin(&raw.core().author) {
            return Some(Error::UnauthorizedAuthor);
        }

        // An operation naming every head descends from the whole graph, so the
        // state at the heads *is* the state its ancestors imply — already kept,
        // and the case an honest client produces. Anything else is resolved from
        // its own ancestors, which costs a derivation over them.
        let resolved;
        let ancestor_state = match (extends_every_head, self.at_heads.as_ref()) {
            // Borrowed: a copy of the state per operation offered was most of
            // what admitting one cost, at ten thousand devices.
            (true, Some(state)) => state,
            _ => {
                resolved = crate::state::state_for_parents(&self.dag, &raw.core().parents).ok()?;
                &resolved
            }
        };
        if crate::state::unauthorized_act(ancestor_state, &raw.core().author, &raw.core().body)
            .is_some()
        {
            return Some(Error::UnauthorizedAuthor);
        }

        // And that the operation has somebody to act on. An operation naming a
        // device its own ancestors do not know can never have an effect —
        // derivation ignores it — so admitting it would spend a slot on nothing.
        // A revocation is the case that matters: without this, the room kept for
        // revocations could be filled with revocations of invented devices.
        if let Some(target) = crate::dag::Dag::target_of(&raw.core().body) {
            let absent = !ancestor_state.devices.contains_key(&target);
            let already_revoked = ancestor_state.revoked.contains(&target);
            if absent || already_revoked {
                return Some(Error::UnknownTarget);
            }
        }
        None
    }

    /// Whether an offered operation names exactly the graph's current heads.
    ///
    /// The case an honest client produces: it writes from where it is. Such an
    /// operation is concurrent with nothing, so its ancestors are the whole graph
    /// and the state at the heads is the state it must be judged against.
    fn extends_every_head(&self, raw: &RawOperation<'_>) -> bool {
        let heads = self.dag.heads();
        !heads.is_empty()
            && heads.len() == raw.core().parents.len()
            && heads.iter().all(|head| raw.core().parents.contains(head))
    }

    /// Brings the kept state up to what the graph now says.
    ///
    /// `in_one_step` is whether the operation just inserted extended every head,
    /// which is the only case that can be followed by applying it. Anything else
    /// derives: a merge, an integration from the pending set, an operation
    /// anchored behind the frontier. Deriving is the expensive path and the
    /// correct one, and it is taken whenever there is any doubt at all.
    fn follow(&mut self, in_one_step: bool) {
        let kept = self.at_heads.take();
        let extended = in_one_step.then_some(kept).flatten().and_then(|state| {
            self.dag
                .operations()
                .last()
                .and_then(|operation| crate::state::extend(state, operation))
        });
        self.at_heads = match extended {
            Some(next) => Some(next),
            None => derive(&self.dag).ok(),
        };
    }

    /// Whether nothing in this graph has ever granted a key's device the admin
    /// role.
    ///
    /// A cheap, monotone over-approximation of "has no authority anywhere". A
    /// device is a candidate for authority only if the `add_device` that
    /// introduced it declared the admin role, if some `promote` names it, or if
    /// it is the founder. That set only grows as operations arrive, and it
    /// contains every device that could be an admin in any ancestor state — so a
    /// key outside it can be refused without resolving any state at all.
    ///
    /// Being an over-approximation is what makes it safe: a device promoted and
    /// later demoted stays in it and gets the precise check below. This can only
    /// ever say "look more carefully", never "refuse".
    ///
    /// A graph resting on a snapshot answers `false`: the devices the snapshot
    /// carries were admitted before the operations it discarded, so the grants
    /// are no longer here to find, and the precise check must decide.
    fn never_granted_admin(&self, author: &crate::id::KeyId) -> bool {
        if !matches!(self.dag.foundation(), Some(crate::dag::Foundation::Genesis(_))) {
            return false;
        }

        let mut admin_devices: Vec<crate::id::DeviceId> = Vec::new();
        let mut keys_of: Vec<(crate::id::DeviceId, Vec<crate::id::KeyId>)> = Vec::new();
        for operation in self.dag.operations() {
            match &operation.core().body {
                crate::types::OperationBody::CreateNetwork { device, .. }
                | crate::types::OperationBody::AddDevice(device) => {
                    let Ok(id) = device.device_id() else { continue };
                    let signing: Vec<crate::id::KeyId> = device
                        .keys
                        .iter()
                        .filter(|entry| entry.purpose == crate::types::KeyPurpose::Signing)
                        .map(crate::types::KeyEntry::key_id)
                        .collect();
                    if device.role == crate::types::Role::Admin {
                        admin_devices.push(id);
                    }
                    keys_of.push((id, signing));
                }
                crate::types::OperationBody::Promote { device, .. } => admin_devices.push(*device),
                _ => {}
            }
            // A founder key, current or replaced, is an author this check cannot
            // rule out: the state its operation's ancestors imply decides.
            let founder = match &operation.core().body {
                crate::types::OperationBody::CreateNetwork { params, .. }
                | crate::types::OperationBody::SetNetwork(params) => Some(params.founder),
                _ => None,
            };
            if founder.is_some_and(|keys| keys.signing_id() == *author) {
                return false;
            }
        }

        !keys_of.iter().any(|(id, signing)| {
            admin_devices.contains(id) && signing.iter().any(|key| key == author)
        })
    }

    /// The public key that should have signed an operation, if this node knows
    /// the author.
    fn resolve_author_key(&self, raw: &RawOperation<'_>) -> Option<PublicKey> {
        // The founding operation carries its own author's key, so it can be
        // verified with nothing else held.
        if raw.core().parents.is_empty()
            && let crate::types::OperationBody::CreateNetwork { device, .. } = &raw.core().body
        {
            return device
                .keys
                .iter()
                .find(|entry| {
                    entry.purpose == crate::types::KeyPurpose::Signing
                        && entry.key_id() == raw.core().author
                })
                .and_then(|entry| PublicKey::new(entry.alg, entry.value.clone()).ok());
        }
        let state = self.current()?;
        // The founder's key, as the state names it now or as any operation held
        // named it: a key since replaced still verifies what it signed before,
        // and derivation judges whether it was the founder's there.
        let author = raw.core().author;
        let founders = core::iter::once(state.params.founder).chain(
            self.dag.operations().iter().filter_map(|operation| match &operation.core().body {
                crate::types::OperationBody::CreateNetwork { params, .. }
                | crate::types::OperationBody::SetNetwork(params) => Some(params.founder),
                _ => None,
            }),
        );
        for founder in founders {
            if founder.signing_id() == author {
                let entry = founder.signing_entry();
                return PublicKey::new(entry.alg, entry.value).ok();
            }
        }
        let signs = |entry: &&crate::types::KeyEntry| {
            entry.purpose == crate::types::KeyPurpose::Signing && entry.key_id() == author
        };
        if let Some(record) = state.device_for_key(&author) {
            return record
                .keys
                .iter()
                .find(signs)
                .and_then(|entry| PublicKey::new(entry.alg, entry.value.clone()).ok());
        }
        // A device the state no longer holds — revoked since — whose admission
        // is still among the operations held: its operation is verified and
        // admitted, and derivation judges it, as every node holding the
        // revocation in another order does. Refused here instead, two nodes
        // would hold different graphs for the same operations.
        self.dag.operations().iter().find_map(|operation| match &operation.core().body {
            crate::types::OperationBody::AddDevice(spec)
            | crate::types::OperationBody::CreateNetwork { device: spec, .. } => spec
                .keys
                .iter()
                .find(signs)
                .and_then(|entry| PublicKey::new(entry.alg, entry.value.clone()).ok()),
            _ => None,
        })
    }

    /// Whether an operation is anchored too far behind the local frontier.
    ///
    /// Local policy. The comparison uses the shallowest parent: an operation
    /// naming one parent beyond the horizon is anchored there, whatever recent
    /// parent it names beside it. Judged on the deepest, it was taken here and
    /// held pending for ever by a node that had compacted that parent away,
    /// the two then deriving different states (`tests/layers.rs`). An honest
    /// author names its heads, and is never anchored behind them.
    fn staleness_refusal(&self, operation: &RawOperation<'_>) -> Option<Error> {
        if self.dag.is_empty() {
            return None;
        }
        let anchor_depth = operation
            .core()
            .parents
            .iter()
            .filter_map(|parent| self.dag.position(parent))
            .map(|index| self.dag.depth(index))
            .min()?;
        let frontier = self.dag.frontier_depth();
        let behind = frontier.saturating_sub(anchor_depth);
        (behind > self.staleness_depth).then_some(Error::StaleOperation)
    }

    /// Puts an operation in the pending set.
    fn hold(&mut self, raw: &RawOperation<'_>, missing: Vec<OperationId>) -> Admission {
        let id = raw.id();
        if self.pending.len() >= limits::MAX_PENDING_OPERATIONS {
            // Reported, never silent. A caller that is not told the set is full
            // cannot tell a busy sync from a peer flooding it.
            return self.refuse(id, Error::LimitExceeded("pending operations"));
        }
        self.pending.insert(
            id,
            PendingEntry { bytes: raw.to_bytes(), parents: raw.core().parents.clone() },
        );
        Admission::Pending { operation: id, missing }
    }

    /// Records a refusal and reports it.
    fn refuse(&mut self, operation: OperationId, reason: Error) -> Admission {
        self.refusals.push((operation, reason.clone()));
        Admission::Refused { operation, reason }
    }

    /// Integrates every pending operation whose parents are now present,
    /// cascading through entries the previous round unblocked.
    fn integrate_pending(&mut self) {
        loop {
            // Sorted, so a round integrates entries in the same order on every
            // node. Derivation does not care, but a reproducible refusal log is
            // worth having when diagnosing a sync.
            let mut ready: Vec<OperationId> = self
                .pending
                .iter()
                .filter(|(_, entry)| entry.parents.iter().all(|p| self.dag.contains(p)))
                .map(|(id, _)| *id)
                .collect();
            if ready.is_empty() {
                return;
            }
            ready.sort_unstable();

            for id in ready {
                let Some(entry) = self.pending.remove(&id) else { continue };
                let Ok(raw) = RawOperation::decode(&entry.bytes) else {
                    self.refusals.push((id, Error::NonCanonical));
                    continue;
                };
                if let Some(reason) = self.staleness_refusal(&raw) {
                    self.refusals.push((id, reason));
                    continue;
                }
                // The same authority check `offer` makes, because this is the
                // other door into the graph. Without it, offering a child before
                // its parent would be a way to walk past admission entirely: the
                // child waits here, and the arrival of its parent lets it in
                // unexamined.
                if let Some(reason) = self.without_authority(&raw, false) {
                    self.refusals.push((id, reason));
                    continue;
                }
                // Verification happens here rather than on the way in: the key
                // that checks this signature only became resolvable now that the
                // ancestors establishing its author are present.
                let Some(key) = self.resolve_author_key(&raw) else {
                    self.refusals.push((id, Error::UnauthorizedAuthor));
                    continue;
                };
                match raw.verify(&key) {
                    Ok(verified) if matches!(verified.body(), OperationBody::AdmitBatch(_)) => {
                        // A header waits for its pieces here too; a refusal is
                        // recorded by the park itself.
                        let _parked = self.park_batch(verified);
                    }
                    Ok(verified) => {
                        // Integration is never the simple case: the operation
                        // waited, so the graph moved on around it.
                        if let Err(reason) = self.dag.insert(verified) {
                            self.refusals.push((id, reason));
                        }
                        self.follow(false);
                    }
                    Err(reason) => self.refusals.push((id, reason)),
                }
            }
        }
    }
}

/// How much of a snapshot's covered set a node holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coverage {
    /// Every covered head is held, so the claim can be checked.
    Full,
    /// Some but not all: the claim cannot be reproduced, so nothing is checked.
    Partial,
    /// None. A bootstrapping node.
    None,
}

/// The signing key a state holds for a given key id.
///
/// Looked up by name rather than found by trial, so a signature that does not
/// verify is reported as such instead of being mistaken for an unknown signer.
fn attestation_key_of(state: &RosterState, author: &crate::id::KeyId) -> Option<PublicKey> {
    let record = state.device_for_key_of_purpose(author, crate::types::KeyPurpose::Attestation)?;
    let entry = record.keys.iter().find(|entry| {
        entry.purpose == crate::types::KeyPurpose::Attestation && entry.key_id() == *author
    })?;
    PublicKey::new(entry.alg, entry.value.clone()).ok()
}

/// The signing key a device record names, by its key id.
/// The public key a root names as its author: a signing or attestation key of
/// some device in `state`.
fn root_key_of(state: &RosterState, author: &crate::id::KeyId) -> Option<PublicKey> {
    if state.is_founder_key(author) {
        let entry = state.params.founder.signing_entry();
        return PublicKey::new(entry.alg, entry.value).ok();
    }
    let signs = |purpose| {
        matches!(purpose, crate::types::KeyPurpose::Signing | crate::types::KeyPurpose::Attestation)
    };
    let holder = state.devices.holding_for(author, signs)?;
    holder
        .keys
        .iter()
        .find(|entry| entry.key_id() == *author && signs(entry.purpose))
        .and_then(|entry| PublicKey::new(entry.alg, entry.value.clone()).ok())
}

/// An operation held until its parents arrive.
#[derive(Debug, Clone)]
struct PendingEntry {
    /// The operation exactly as it arrived.
    bytes: Vec<u8>,
    /// The parents it is waiting for.
    parents: Vec<OperationId>,
}
