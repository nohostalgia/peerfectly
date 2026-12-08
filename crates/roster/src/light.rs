//! What a member holding no roster knows, and how it judges a peer.
//!
//! A light member holds one current root and the chain of roots before it that
//! it can remember, each with its delta, and a set of invalidations carried by
//! roots it did not choose. It needs no admin keys and no clock:
//!
//! - **a root is valid** when its signer, proved against the root it follows,
//!   was an admin there, and no root this member holds that does not precede it
//!   demotes or revokes that signer;
//! - **a root is adopted** when it follows the current one; of two that do not
//!   follow each other, the heavier stays — higher generation, then greater root
//!   hash — so every member converges without talking;
//! - **a revocation applies from any valid root**, chosen or not: its delta goes
//!   into the invalidations not yet joined, and leaves only once a root following
//!   it is adopted;
//! - **a peer's proof is accepted** against a root of the chain while every
//!   delta from that root on is still remembered and none names the peer. Older
//!   than that, the proof must be renewed.
//!
//! # Deltas kept in part
//!
//! A root read in pieces (`crate::stream`) may have its delta kept only for the
//! devices the member knew as it read it — itself, its contact, its peers, the
//! admins it saw sign — when it names others (`light-streaming` D4). Such a
//! delta tells only about the devices it was kept for:
//! - a device it was kept for is judged as by a whole delta;
//! - any other, against a root before it, is asked to renew its proof;
//! - while such a root is set aside and not joined, any other device is not
//!   accepted at all: whether that root revoked it is not known.
//!
//! The same goes for the signer of a root: one a delta kept in part tells
//! nothing about may have been revoked there. Its root is set aside, its
//! revocations held, and never followed while it is unknown; a root following
//! it, signed by an admin known to stand, brings it back.
//!
//! How much is remembered is this member's own choice, bounded by its memory,
//! and decides nothing anybody else derives.
//!
//! Uses `core` and `alloc` only, so it runs on a microcontroller.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::cbor::piece;
use crate::id::{DeviceId, NetworkId};
use crate::leaf::DeviceLeaf;
use crate::membership::MembershipProof;
use crate::merkle::Hash;
use crate::snapshot::Snapshot;
use crate::stream::ReadRoot;

/// Canonical key order of a light member's view. `partial` and `signers` are
/// absent where empty, and in a view saved before them.
pub const LIGHT_VIEW_SCHEMA: &[&str] =
    &["aside", "chain", "budget", "network", "partial", "signers", "unjoined"];

/// The keys of a view that may be absent.
const LIGHT_VIEW_OPTIONAL: &[&str] = &["partial", "signers"];

/// Canonical key order of a remembered root. `partial` is absent for a whole
/// delta, and in a root saved before it.
pub const REMEMBERED_SCHEMA: &[&str] = &["root", "delta", "partial", "previous", "generation"];

/// The keys of a remembered root that may be absent.
const REMEMBERED_OPTIONAL: &[&str] = &["partial"];

/// Canonical key order of an invalidation not yet joined.
pub const UNJOINED_SCHEMA: &[&str] = &["root", "device"];

/// Canonical key order of a root not yet joined whose delta was kept in part.
pub const PARTLY_SCHEMA: &[&str] = &["root", "covered"];

/// The most roots a view read back may remember: what a member's budget could
/// ever reasonably be.
const MAX_REMEMBERED: usize = 4096;

/// How many admins seen signing a root a member remembers: whose entries it
/// keeps of every delta, so the roots they sign next are judged in full. Past
/// it the oldest is forgotten, which only makes judging more cautious.
pub const MAX_SIGNERS: usize = 16;

/// The most bytes the roots a light member remembers may take, on the chain
/// and set aside each, unless told otherwise: the remembered deltas' share of a
/// board's control budget. Past it the oldest are forgotten, as past the count,
/// and a proof against one of them is asked to be renewed. Kept whatever their
/// size: the current root and the one before it, where a sibling of the current
/// root (two admins at once) is placed; the root last set aside, which the root
/// continuing it climbs back by; and every invalidation not yet joined, since
/// forgetting one would let a revoked device in.
///
/// In ordinary use it is never reached: 64 roots of one change each take about
/// 13 KB on a 64-bit computer, 11 KB on a 32-bit board. It bounds a member
/// handed roots changing hundreds of devices each.
pub const DEFAULT_DELTA_BYTES: usize = 16 * 1024;

/// How many roots of the chain are kept whatever their bytes: the current one
/// and the one before it.
const KEPT_ON_CHAIN: usize = 2;

/// What each list a remembered root holds costs beside its hashes: the
/// allocator's own header and rounding, near enough on a board's heap and a
/// computer's.
const ALLOCATION_OVERHEAD: usize = 16;

/// A root as a light member remembers it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Remembered {
    /// Its state root.
    root: Hash,
    /// Its generation.
    generation: u64,
    /// The devices it invalidated: all of them, or those of `covered`.
    delta: Vec<DeviceId>,
    /// The devices its delta was kept for, sorted, where it left any out;
    /// `None` where it is whole.
    covered: Option<Vec<DeviceId>>,
    /// The roots it follows: what a branch set aside is climbed back by, to
    /// the root where it left the chain.
    previous: Vec<Hash>,
}

impl Remembered {
    fn of(snapshot: &Snapshot) -> Self {
        Self {
            root: snapshot.root,
            generation: snapshot.generation,
            delta: snapshot.delta.clone(),
            covered: None,
            previous: snapshot.previous.clone(),
        }
    }

    fn read(read: &ReadRoot) -> Self {
        Self { covered: read.covered.clone(), ..Self::of(&read.root) }
    }

    /// Whether its delta tells about `device`: whole, or kept for it.
    fn tells(&self, device: &DeviceId) -> bool {
        self.covered.as_ref().is_none_or(|covered| covered.binary_search(device).is_ok())
    }

    /// About how many bytes it takes in memory: its place in the queue, and
    /// each list it allocated as allocated, header included. Counted as the
    /// heap is spent, as on a board that is what runs out: a C3 remembering
    /// 58 roots kept 11 KB of them on flash, and more in its heap
    /// (`light-streaming` 7.1).
    fn bytes(&self) -> usize {
        let list = |capacity: usize| {
            if capacity == 0 {
                0
            } else {
                capacity.saturating_mul(32).saturating_add(ALLOCATION_OVERHEAD)
            }
        };
        let covered = self.covered.as_ref().map_or(0, |covered| list(covered.capacity()));
        core::mem::size_of::<Self>()
            .saturating_add(list(self.delta.capacity()))
            .saturating_add(list(self.previous.capacity()))
            .saturating_add(covered)
    }

    /// The order siblings are weighed by.
    fn weight(&self) -> (u64, Hash) {
        (self.generation, self.root)
    }

    /// Writes it in pieces ([`piece`]): a device of its delta each.
    fn encode_pieces(&self, put: &mut dyn FnMut(&[u8])) {
        piece(put, |writer| {
            writer.map(if self.covered.is_some() { 5 } else { 4 });
            writer.key("root").bytes(&self.root);
            writer.key("delta").array(self.delta.len() as u64);
        });
        for device in &self.delta {
            piece(put, |writer| {
                writer.bytes(device.as_bytes());
            });
        }
        if let Some(covered) = &self.covered {
            piece(put, |writer| {
                writer.key("partial").array(covered.len() as u64);
            });
            for device in covered {
                piece(put, |writer| {
                    writer.bytes(device.as_bytes());
                });
            }
        }
        piece(put, |writer| {
            writer.key("previous").array(self.previous.len() as u64);
            for root in &self.previous {
                writer.bytes(root);
            }
            writer.key("generation").u64(self.generation);
        });
    }

    fn decode(reader: &mut crate::cbor::Reader<'_>) -> crate::error::Result<Self> {
        let mut entry = reader.map_with_optional(REMEMBERED_SCHEMA, REMEMBERED_OPTIONAL)?;
        let root = hash(entry.key("root")?)?;
        let devices = entry.key("delta")?;
        let many = devices.array(crate::limits::MAX_OPERATION_SIZE, "delta")?;
        let mut delta = Vec::with_capacity(many);
        for _ in 0..many {
            delta.push(DeviceId::from_bytes(hash(devices)?));
        }
        let covered = match entry.optional_key("partial")? {
            Some(devices) => Some(ascending_devices(devices)?),
            None => None,
        };
        let roots = entry.key("previous")?;
        let many = roots.array(MAX_REMEMBERED, "roots followed")?;
        let mut previous = Vec::with_capacity(many);
        for _ in 0..many {
            previous.push(hash(roots)?);
        }
        let generation = entry.key("generation")?.u64()?;
        entry.finish()?;
        Ok(Self { root, generation, delta, covered, previous })
    }
}

/// Reads a 32-byte hash.
fn hash(reader: &mut crate::cbor::Reader<'_>) -> crate::error::Result<Hash> {
    Hash::try_from(reader.fixed_bytes(32)?).map_err(|_| crate::error::Error::IdentifierLength)
}

/// Reads a list of devices, strictly ascending: the one spelling a set has.
fn ascending_devices(reader: &mut crate::cbor::Reader<'_>) -> crate::error::Result<Vec<DeviceId>> {
    let many = reader.array(crate::limits::MAX_OPERATION_SIZE, "devices")?;
    let mut devices: Vec<DeviceId> = Vec::with_capacity(many);
    for _ in 0..many {
        let device = DeviceId::from_bytes(hash(reader)?);
        if devices.last().is_some_and(|last| *last >= device) {
            return Err(crate::error::Error::NonCanonical);
        }
        devices.push(device);
    }
    Ok(devices)
}

/// What became of an offered root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOutcome {
    /// It follows the current root and is now current.
    Adopted,
    /// It is the current root, or one already remembered.
    AlreadyKnown,
    /// A sibling heavier than the current root: now current.
    Switched,
    /// A sibling lighter than the current root, or one whose signer a delta
    /// kept in part tells nothing about: kept aside, its revocations applied.
    KeptAside,
    /// It follows a root this member does not remember: the chain between is
    /// needed first.
    NeedsChain,
    /// Not a valid root here.
    Refused(RootRefusal),
}

/// Why an offered root was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootRefusal {
    /// It belongs to another network.
    ForeignNetwork,
    /// Its signer is not proved an admin in the root it follows.
    SignerNotProved,
    /// Its signer was demoted or revoked by a root this member holds that does
    /// not precede it.
    SignerInvalidated,
}

/// What a light member makes of a peer's proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofVerdict {
    /// The peer is a member, as its leaf says.
    Accepted,
    /// The proof is against a root older than what this member remembers, or
    /// one it does not know, or before a delta that tells nothing about the
    /// peer: the peer must renew it.
    Renew,
    /// The proof does not hold, a delta this member holds names the peer, or
    /// a root set aside whose delta tells nothing about the peer is not yet
    /// joined.
    Refused,
}

/// Where an offered root stands, as far as its head tells.
enum Placed {
    /// What becomes of it is known.
    Settled(RootOutcome),
    /// It follows the chain at this place. `unknown` where whether its signer
    /// still stands is not known.
    OnChain { follows_at: usize, unknown: bool },
    /// It continues a branch set aside.
    Aside,
}

/// A light member's view of its network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightView {
    /// The network.
    network: NetworkId,
    /// The remembered chain, oldest first; the last is current.
    chain: VecDeque<Remembered>,
    /// How many roots to remember at most.
    budget: usize,
    /// How many bytes the roots remembered may take, on the chain and set
    /// aside each. Not kept with the view: one read back takes the default.
    bytes: usize,
    /// Invalidations carried by roots not on the chain: the device, and the
    /// root that carried it.
    unjoined: Vec<(DeviceId, Hash)>,
    /// Of the roots carrying those, the ones whose delta was kept in part, and
    /// the devices it was kept for: kept as long as their invalidations are.
    partly: Vec<(Hash, Vec<DeviceId>)>,
    /// Roots valid but not on the chain — siblings kept aside, or the branch
    /// left for a heavier one — most recent last.
    ///
    /// A root joining two branches proves its signer against one of them,
    /// which may be the one set aside. A heavier root continuing a branch set
    /// aside is switched to by climbing that branch back to the chain.
    aside: VecDeque<Remembered>,
    /// The admins seen signing a root, most recent last.
    signers: Vec<DeviceId>,
}

impl LightView {
    /// Starts from a root this member was given — at its admission, over a
    /// cable — and so trusts by how it arrived.
    ///
    /// `budget` is how many roots to remember; at least one is kept.
    #[must_use]
    pub fn starting_from(root: &Snapshot, budget: usize) -> Self {
        Self::start(root, Remembered::of(root), budget)
    }

    /// [`Self::starting_from`], from a root read in pieces.
    #[must_use]
    pub fn starting_from_read(read: &ReadRoot, budget: usize) -> Self {
        Self::start(&read.root, Remembered::read(read), budget)
    }

    fn start(root: &Snapshot, remembered: Remembered, budget: usize) -> Self {
        let mut chain = VecDeque::new();
        chain.push_back(remembered);
        Self {
            network: root.network,
            chain,
            budget: budget.max(1),
            bytes: DEFAULT_DELTA_BYTES,
            unjoined: Vec::new(),
            partly: Vec::new(),
            aside: VecDeque::new(),
            signers: root.signer_device().into_iter().collect(),
        }
    }

    /// The same view, its remembered roots held to `bytes` on the chain and
    /// set aside each, rather than [`DEFAULT_DELTA_BYTES`].
    #[must_use]
    pub fn with_delta_bytes(mut self, bytes: usize) -> Self {
        self.bytes = bytes;
        self.keep_to_budget();
        self
    }

    /// The same view remembering at most `budget` roots on the chain and set
    /// aside each, whatever it was started with: the oldest past it are
    /// forgotten at once, and the memory they held given back. A proof
    /// against one forgotten is asked to be renewed; every invalidation not
    /// yet joined is kept, as ever.
    #[must_use]
    pub fn with_budget(mut self, budget: usize) -> Self {
        self.budget = budget.max(1);
        self.keep_to_budget();
        self.chain.shrink_to_fit();
        self.aside.shrink_to_fit();
        self
    }

    /// The current root.
    #[must_use]
    pub fn current(&self) -> Option<Hash> {
        self.chain.back().map(|remembered| remembered.root)
    }

    /// Whether `root` is one this member remembers, on the chain or set aside.
    #[must_use]
    pub fn knows(&self, root: &Hash) -> bool {
        self.position(root).is_some() || self.is_aside(root)
    }

    /// Whether `root` is the current root, or one set aside: one a root
    /// named so need not be read for. A state the chain only passed through
    /// is not: a newer root may bring the network back to it, which only its
    /// head tells.
    #[must_use]
    pub fn holds(&self, root: &Hash) -> bool {
        self.current() == Some(*root) || self.is_aside(root)
    }

    /// How many roots are remembered.
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.chain.len()
    }

    /// The admins seen signing a root, most recent last: a member keeps
    /// their entries of every delta it reads.
    #[must_use]
    pub fn signers(&self) -> &[DeviceId] {
        &self.signers
    }

    /// Whether a delta not yet joined names `device`.
    #[must_use]
    pub fn invalidated(&self, device: &DeviceId) -> bool {
        self.unjoined.iter().any(|(named, _)| named == device)
    }

    /// Offers a root, its delta whole.
    pub fn offer(&mut self, root: &Snapshot) -> RootOutcome {
        self.take(root, Remembered::of(root))
    }

    /// Offers a root read in pieces, its delta kept for the devices it was
    /// read for.
    pub fn offer_read(&mut self, read: &ReadRoot) -> RootOutcome {
        self.take(&read.root, Remembered::read(read))
    }

    /// What offering the root `head` states would come to, where its head
    /// alone tells: one known, refused, or needing the chain first. `None`
    /// where its delta is needed to place it. Changes nothing.
    #[must_use]
    pub fn prejudge(&self, head: &Snapshot) -> Option<RootOutcome> {
        match self.place(head) {
            Placed::Settled(outcome) => Some(outcome),
            Placed::OnChain { .. } | Placed::Aside => None,
        }
    }

    /// Where `root` stands, as far as its head tells.
    fn place(&self, root: &Snapshot) -> Placed {
        if root.network != self.network {
            return Placed::Settled(RootOutcome::Refused(RootRefusal::ForeignNetwork));
        }
        // Known: the root the chain stands on, or one set aside. A state the
        // chain passed through before is not known when the root offered
        // follows the current one: the network came back to it (a rule
        // removed and put back, a group taken and given again), and the root
        // that says so is newer than the one this member stands on. Taken as
        // known, it left a board on the state in between (C3, 2026-12-03).
        let follows_current =
            root.previous.iter().any(|previous| Some(*previous) == self.current());
        if self.current() == Some(root.root)
            || self.is_aside(&root.root)
            || (self.position(&root.root).is_some() && !follows_current)
        {
            return Placed::Settled(RootOutcome::AlreadyKnown);
        }
        // The root its signer is proved in must be one this member remembers,
        // on the chain or set aside.
        let proved_against = root.proved_against();
        if self.position(&proved_against).is_none() && !self.is_aside(&proved_against) {
            return Placed::Settled(RootOutcome::NeedsChain);
        }
        if !root.signer_proved(&proved_against) {
            return Placed::Settled(RootOutcome::Refused(RootRefusal::SignerNotProved));
        }
        // The roots it follows that sit on the chain, and the latest of them:
        // everything after that on the chain does not precede it. None on the
        // chain: it continues a branch set aside.
        let Some(follows_at) =
            root.previous.iter().filter_map(|previous| self.position(previous)).max()
        else {
            return Placed::Aside;
        };
        // The founder is not a device: no delta can name it, so nothing after
        // the root it follows invalidates it.
        let mut unknown = false;
        if let Some(signer) = root.signer_device() {
            let after = || self.chain.iter().skip(follows_at.saturating_add(1));
            if after().any(|remembered| remembered.delta.contains(&signer))
                || self.invalidated(&signer)
            {
                return Placed::Settled(RootOutcome::Refused(RootRefusal::SignerInvalidated));
            }
            unknown =
                after().any(|remembered| !remembered.tells(&signer)) || self.blind_to(&signer, &[]);
        }
        Placed::OnChain { follows_at, unknown }
    }

    /// Takes a valid root's place.
    fn take(&mut self, root: &Snapshot, offered: Remembered) -> RootOutcome {
        let outcome = match self.place(root) {
            Placed::Settled(outcome) => return outcome,
            Placed::Aside => self.continue_aside(root, offered),
            Placed::OnChain { unknown: true, .. } => {
                // Whether its signer still stands is not known: its
                // revocations hold, and it is never followed while so.
                self.hold_aside(offered);
                RootOutcome::KeptAside
            }
            Placed::OnChain { follows_at, unknown: false } => {
                let current_at = self.chain.len().saturating_sub(1);
                if follows_at == current_at {
                    self.adopt(offered, &root.previous);
                    RootOutcome::Adopted
                } else if self
                    .chain
                    .back()
                    .is_some_and(|current| offered.weight() > current.weight())
                {
                    // A sibling heavier than the current branch: the branch it
                    // leaves goes aside, its revocations kept.
                    while self.chain.len() > follows_at.saturating_add(1) {
                        if let Some(dropped) = self.chain.pop_back() {
                            self.hold_aside(dropped);
                        }
                    }
                    self.adopt(offered, &root.previous);
                    RootOutcome::Switched
                } else {
                    // A lighter sibling. Its revocations hold whichever is kept.
                    self.hold_aside(offered);
                    RootOutcome::KeptAside
                }
            }
        };
        let placed = matches!(
            outcome,
            RootOutcome::Adopted | RootOutcome::Switched | RootOutcome::KeptAside
        );
        if placed && let Some(signer) = root.signer_device() {
            self.saw_sign(signer);
        }
        outcome
    }

    /// A valid root continuing a branch set aside: its revocations hold.
    ///
    /// Heavier than the current root, it is switched to: the branch it
    /// continues is climbed back to the chain, the chain from there goes
    /// aside, and the branch takes its place. Where the branch cannot be
    /// climbed back, the chain between is needed first. Found in the
    /// testbed (18.1): a light member following one admin's branch, handed
    /// the other's chain, set every root of it aside and believed nobody.
    fn continue_aside(&mut self, root: &Snapshot, offered: Remembered) -> RootOutcome {
        let heavier = self.chain.back().is_none_or(|current| offered.weight() > current.weight());
        let mut unknown = false;
        if heavier && let Some((fork, branch)) = self.branch_back(&offered.previous) {
            // Its signer may be named by nothing on the chain it leaves, nor
            // by an invalidation from anywhere but the branch it continues.
            if let Some(signer) = root.signer_device() {
                let leaves = || self.chain.iter().skip(fork.saturating_add(1));
                let named_on_chain = leaves().any(|remembered| remembered.delta.contains(&signer));
                let named_elsewhere = self
                    .unjoined
                    .iter()
                    .any(|(device, carrier)| *device == signer && !branch.contains(carrier));
                if named_on_chain || named_elsewhere {
                    return RootOutcome::Refused(RootRefusal::SignerInvalidated);
                }
                unknown = leaves().any(|remembered| !remembered.tells(&signer))
                    || self.blind_to(&signer, &branch);
            }
            if !unknown {
                while self.chain.len() > fork.saturating_add(1) {
                    if let Some(dropped) = self.chain.pop_back() {
                        self.hold_aside(dropped);
                    }
                }
                for hash in &branch {
                    let Some(at) = self.aside.iter().position(|aside| aside.root == *hash) else {
                        continue;
                    };
                    if let Some(taken) = self.aside.remove(at) {
                        // On the chain now: its delta counts from there.
                        self.unjoined.retain(|(_, carrier)| carrier != hash);
                        self.partly.retain(|(carrier, _)| carrier != hash);
                        self.chain.push_back(taken);
                    }
                }
                let follows = offered.previous.clone();
                self.adopt(offered, &follows);
                return RootOutcome::Switched;
            }
        }
        // Its revocations hold either way, once each.
        self.unjoin(&offered);
        if heavier && !unknown {
            // Not set aside: still unknown, it is what a peer is asked the
            // chain to.
            return RootOutcome::NeedsChain;
        }
        self.set_aside(offered);
        RootOutcome::KeptAside
    }

    /// The branch set aside that ends at one of `previous`, oldest first, and
    /// where on the chain it starts: climbed back through the roots set aside
    /// until one follows a root on the chain. `None` where it never gets there.
    fn branch_back(&self, previous: &[Hash]) -> Option<(usize, Vec<Hash>)> {
        let mut branch: Vec<Hash> = Vec::new();
        let mut at = previous.iter().find(|hash| self.is_aside(hash)).copied()?;
        // Every step is a root set aside, and there are no more of those.
        for _ in 0..=self.aside.len() {
            let remembered = self.aside.iter().find(|aside| aside.root == at)?;
            branch.push(at);
            if let Some(fork) =
                remembered.previous.iter().filter_map(|hash| self.position(hash)).max()
            {
                branch.reverse();
                return Some((fork, branch));
            }
            at = remembered.previous.iter().find(|hash| self.is_aside(hash)).copied()?;
        }
        None
    }

    /// Whether a root is one set aside.
    fn is_aside(&self, root: &Hash) -> bool {
        self.aside.iter().any(|aside| aside.root == *root)
    }

    /// Whether a root not yet joined, other than those of `besides`, kept its
    /// delta in part and not for `device`: what it did to `device` is not
    /// known.
    fn blind_to(&self, device: &DeviceId, besides: &[Hash]) -> bool {
        self.partly.iter().any(|(carrier, covered)| {
            !besides.contains(carrier) && covered.binary_search(device).is_err()
        })
    }

    /// Holds a root's revocations as not yet joined, once each, and where its
    /// delta was kept in part, whom it was kept for.
    fn unjoin(&mut self, root: &Remembered) {
        for device in &root.delta {
            if !self.unjoined.contains(&(*device, root.root)) {
                self.unjoined.push((*device, root.root));
            }
        }
        if let Some(covered) = &root.covered
            && !self.partly.iter().any(|(carrier, _)| *carrier == root.root)
        {
            self.partly.push((root.root, covered.clone()));
        }
    }

    /// Sets a valid root aside, its revocations held.
    fn hold_aside(&mut self, root: Remembered) {
        self.unjoin(&root);
        self.set_aside(root);
    }

    /// Remembers a root set aside, within budget.
    fn set_aside(&mut self, root: Remembered) {
        self.aside.push_back(root);
        self.keep_to_budget();
    }

    /// Remembers an admin seen signing a valid root, as the most recent.
    fn saw_sign(&mut self, signer: DeviceId) {
        self.signers.retain(|seen| *seen != signer);
        self.signers.push(signer);
        if self.signers.len() > MAX_SIGNERS {
            self.signers.remove(0);
        }
    }

    /// Forgets the oldest roots past the count, and past the bytes all but
    /// the last two of the chain and the last set aside.
    fn keep_to_budget(&mut self) {
        let bytes = |roots: &VecDeque<Remembered>| {
            roots.iter().fold(0_usize, |sum, root| sum.saturating_add(root.bytes()))
        };
        while self.chain.len() > self.budget
            || (self.chain.len() > KEPT_ON_CHAIN && bytes(&self.chain) > self.bytes)
        {
            self.chain.pop_front();
        }
        while self.aside.len() > self.budget
            || (self.aside.len() > 1 && bytes(&self.aside) > self.bytes)
        {
            self.aside.pop_front();
        }
    }

    /// Where `device` stands under `against` without its proof: refused, to
    /// renew, or `None` where nothing this member holds stands against it.
    fn verdict(&self, device: &DeviceId, against: &Hash) -> Option<ProofVerdict> {
        let Some(at) = self.position(against) else {
            return Some(ProofVerdict::Renew);
        };
        let since = || self.chain.iter().skip(at.saturating_add(1));
        if since().any(|remembered| remembered.delta.contains(device))
            || self.invalidated(device)
            || self.blind_to(device, &[])
        {
            return Some(ProofVerdict::Refused);
        }
        if since().any(|remembered| !remembered.tells(device)) {
            return Some(ProofVerdict::Renew);
        }
        None
    }

    /// Judges a peer's leaf and proof against `against`, one of the roots on
    /// this member's chain.
    #[must_use]
    pub fn judge(
        &self,
        leaf: &DeviceLeaf,
        proof: &MembershipProof,
        against: &Hash,
    ) -> ProofVerdict {
        if let Some(verdict) = self.verdict(&leaf.record.id, against) {
            return verdict;
        }
        if proof.verifies(against, &self.network, leaf) {
            ProofVerdict::Accepted
        } else {
            ProofVerdict::Refused
        }
    }

    /// Where `device` stands under `against`, one of the roots on this
    /// member's chain, without a proof to check: for a proof already checked.
    #[must_use]
    pub fn standing(&self, device: &DeviceId, against: &Hash) -> ProofVerdict {
        self.verdict(device, against).unwrap_or(ProofVerdict::Accepted)
    }

    /// Writes the view.
    #[cfg(test)]
    pub(crate) fn encode(&self, writer: &mut crate::cbor::Writer) {
        self.encode_pieces(&mut |piece| {
            writer.raw(piece);
        });
    }

    /// Writes the view in pieces ([`piece`]), none larger than a root's
    /// header or a device's entry, however many roots it remembers.
    pub(crate) fn encode_pieces(&self, put: &mut dyn FnMut(&[u8])) {
        let optional = usize::from(!self.partly.is_empty())
            .saturating_add(usize::from(!self.signers.is_empty()));
        piece(put, |writer| {
            writer.map(5_u64.saturating_add(optional as u64));
            writer.key("aside").array(self.aside.len() as u64);
        });
        for remembered in &self.aside {
            remembered.encode_pieces(put);
        }
        piece(put, |writer| {
            writer.key("chain").array(self.chain.len() as u64);
        });
        for remembered in &self.chain {
            remembered.encode_pieces(put);
        }
        piece(put, |writer| {
            writer.key("budget").u64(self.budget as u64);
            writer.key("network").bytes(self.network.as_bytes());
        });
        if !self.partly.is_empty() {
            piece(put, |writer| {
                writer.key("partial").array(self.partly.len() as u64);
            });
            for (root, covered) in &self.partly {
                piece(put, |writer| {
                    writer.map(2);
                    writer.key("root").bytes(root);
                    writer.key("covered").array(covered.len() as u64);
                });
                for device in covered {
                    piece(put, |writer| {
                        writer.bytes(device.as_bytes());
                    });
                }
            }
        }
        if !self.signers.is_empty() {
            // At most `MAX_SIGNERS`.
            piece(put, |writer| {
                writer.key("signers").array(self.signers.len() as u64);
                for device in &self.signers {
                    writer.bytes(device.as_bytes());
                }
            });
        }
        piece(put, |writer| {
            writer.key("unjoined").array(self.unjoined.len() as u64);
        });
        for (device, root) in &self.unjoined {
            piece(put, |writer| {
                writer.map(2);
                writer.key("root").bytes(root);
                writer.key("device").bytes(device.as_bytes());
            });
        }
    }

    /// Reads a view back: one saved before deltas were kept in part reads as
    /// holding them whole, as it did.
    pub(crate) fn decode(reader: &mut crate::cbor::Reader<'_>) -> crate::error::Result<Self> {
        use crate::error::Error;
        let mut map = reader.map_with_optional(LIGHT_VIEW_SCHEMA, LIGHT_VIEW_OPTIONAL)?;
        let field = map.key("aside")?;
        let count = field.array(MAX_REMEMBERED, "roots set aside")?;
        let mut aside = VecDeque::with_capacity(count);
        for _ in 0..count {
            aside.push_back(Remembered::decode(field)?);
        }
        let field = map.key("chain")?;
        let count = field.array(MAX_REMEMBERED, "roots remembered")?;
        let mut chain = VecDeque::with_capacity(count);
        for _ in 0..count {
            chain.push_back(Remembered::decode(field)?);
        }
        let budget = usize::try_from(map.key("budget")?.u64()?).map_err(|_| Error::NonCanonical)?;
        let network = NetworkId::from_bytes(hash(map.key("network")?)?);
        let mut partly = Vec::new();
        if let Some(field) = map.optional_key("partial")? {
            let count = field.array(MAX_REMEMBERED, "roots kept in part")?;
            partly.reserve(count);
            for _ in 0..count {
                let mut entry = field.map(PARTLY_SCHEMA)?;
                let root = hash(entry.key("root")?)?;
                let covered = ascending_devices(entry.key("covered")?)?;
                entry.finish()?;
                partly.push((root, covered));
            }
        }
        let mut signers = Vec::new();
        if let Some(field) = map.optional_key("signers")? {
            let count = field.array(MAX_SIGNERS, "signers")?;
            for _ in 0..count {
                signers.push(DeviceId::from_bytes(hash(field)?));
            }
        }
        let field = map.key("unjoined")?;
        let count = field.array(crate::limits::MAX_OPERATION_SIZE, "invalidations")?;
        let mut unjoined = Vec::with_capacity(count);
        for _ in 0..count {
            let mut entry = field.map(UNJOINED_SCHEMA)?;
            let root = hash(entry.key("root")?)?;
            let device = DeviceId::from_bytes(hash(entry.key("device")?)?);
            entry.finish()?;
            unjoined.push((device, root));
        }
        map.finish()?;
        if chain.is_empty() {
            return Err(Error::InvalidValue("a view remembering no root"));
        }
        let mut view = Self {
            network,
            chain,
            budget: budget.max(1),
            bytes: DEFAULT_DELTA_BYTES,
            unjoined,
            partly,
            aside,
            signers,
        };
        view.keep_to_budget();
        Ok(view)
    }

    /// Makes `offered` current, joining what it follows and keeping to budget.
    fn adopt(&mut self, offered: Remembered, follows: &[Hash]) {
        // Invalidations carried by a root this one follows are joined into it.
        self.unjoined.retain(|(_, carrier)| !follows.contains(carrier));
        self.partly.retain(|(carrier, _)| !follows.contains(carrier));
        self.aside.retain(|aside| !follows.contains(&aside.root));
        self.chain.push_back(offered);
        self.keep_to_budget();
    }

    /// Where a root sits on the chain, if it is remembered: the latest place,
    /// where the network came back to a state it held before.
    fn position(&self, root: &Hash) -> Option<usize> {
        self.chain.iter().rposition(|remembered| remembered.root == *root)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use super::*;
    use crate::cbor::is_canonical_schema;

    #[test]
    fn the_schemas_are_canonical() {
        for schema in [LIGHT_VIEW_SCHEMA, REMEMBERED_SCHEMA, UNJOINED_SCHEMA, PARTLY_SCHEMA] {
            assert!(is_canonical_schema(schema), "{schema:?}");
        }
    }

    fn device(byte: u8) -> DeviceId {
        DeviceId::from_bytes([byte; 32])
    }

    /// A view as 0.7 wrote it: five keys, each remembered root four, no
    /// delta kept in part, nobody seen signing.
    fn saved_by_0_7() -> Vec<u8> {
        let mut writer = crate::cbor::Writer::new();
        writer.map(5);
        writer.key("aside").array(0);
        writer.key("chain").array(2);
        for (root, delta, previous) in [([1; 32], [2; 32], None), ([3; 32], [4; 32], Some([1; 32]))]
        {
            writer.map(4);
            writer.key("root").bytes(&root);
            writer.key("delta").array(1);
            writer.bytes(&delta);
            writer.key("previous").array(u64::from(previous.is_some()));
            if let Some(previous) = previous {
                writer.bytes(&previous);
            }
            writer.key("generation").u64(if previous.is_some() { 2 } else { 1 });
        }
        writer.key("budget").u64(64);
        writer.key("network").bytes(&[9; 32]);
        writer.key("unjoined").array(1);
        writer.map(2);
        writer.key("root").bytes(&[5; 32]);
        writer.key("device").bytes(&[6; 32]);
        writer.finish()
    }

    /// **A view saved by 0.7 reads back as holding its deltas whole**, and is
    /// written back exactly as it was while nothing kept in part is added.
    #[test]
    fn a_view_saved_by_0_7_reads_back_whole() {
        let bytes = saved_by_0_7();
        let mut reader = crate::cbor::Reader::new(&bytes);
        let view = LightView::decode(&mut reader).unwrap();
        reader.finish().unwrap();
        assert_eq!(view.current(), Some([3; 32]));
        assert!(view.chain.iter().all(|remembered| remembered.covered.is_none()));
        assert!(view.partly.is_empty() && view.signers.is_empty());
        // Whole deltas: a device they name is refused, any other judged.
        assert_eq!(view.standing(&device(4), &[1; 32]), ProofVerdict::Refused);
        assert_eq!(view.standing(&device(7), &[1; 32]), ProofVerdict::Accepted);
        assert_eq!(view.standing(&device(6), &[3; 32]), ProofVerdict::Refused, "unjoined");

        let mut writer = crate::cbor::Writer::new();
        view.encode(&mut writer);
        assert_eq!(writer.finish(), bytes, "the same bytes, nothing added");
    }

    /// A view holding deltas kept in part, the roots set aside so, and the
    /// admins seen signing reads back as it was.
    #[test]
    fn a_view_kept_in_part_reads_back_as_it_was() {
        let bytes = saved_by_0_7();
        let mut view = LightView::decode(&mut crate::cbor::Reader::new(&bytes)).unwrap();
        if let Some(current) = view.chain.back_mut() {
            current.covered = Some(alloc::vec![device(4), device(8)]);
        }
        view.partly.push(([5; 32], alloc::vec![device(1), device(2)]));
        view.signers = alloc::vec![device(10), device(11)];

        let mut writer = crate::cbor::Writer::new();
        view.encode(&mut writer);
        let written = writer.finish();
        let mut reader = crate::cbor::Reader::new(&written);
        assert_eq!(LightView::decode(&mut reader).unwrap(), view);
        reader.finish().unwrap();

        // A list of devices out of order is not a set's one spelling.
        if let Some(current) = view.chain.back_mut() {
            current.covered = Some(alloc::vec![device(8), device(4)]);
        }
        let mut writer = crate::cbor::Writer::new();
        view.encode(&mut writer);
        let written = writer.finish();
        assert!(LightView::decode(&mut crate::cbor::Reader::new(&written)).is_err());
    }
}
