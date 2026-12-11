//! A light member: what a device holding no roster keeps, and how it keeps it.
//!
//! It holds:
//! - its own leaf, the proof of it, and the hash of the root they rest on —
//!   never that root's bytes, which a board could not hold (`light-streaming`
//!   D5) — or, a board provisioned before it was admitted, the public keys it
//!   made and nothing more, until a full member gives it its proof
//!   ([`LightMember::awaiting`]);
//! - its view of the network's roots ([`LightView`]): the current one, the
//!   chain before it it can remember, and the invalidations not yet joined;
//! - the network's parameters, as far as it uses them;
//! - the peers it has checked, each with the leaf and proof it was shown —
//!   among them the full members it can turn to besides its contact.
//!
//! The parameters follow the roots: a full member hands over the parameters
//! with the root of the devices' tree, and the two together must make the root
//! this member holds — so a member far from any admin still moves with a relay
//! change or a new anchor list, and believes nothing it cannot check.
//!
//! From these it answers what a full member answers from its roster, for the
//! devices it knows: [`LightMember::state`] is a roster state holding itself and
//! its checked peers, so everything that reads a state — addresses, names,
//! routes — works on a light member unchanged, over what it knows.
//!
//! Uses `core` and `alloc` only, so it runs on a microcontroller.

use alloc::vec::Vec;

use crate::cbor::{Reader, Writer, piece};
use crate::error::{Error, Result};
use crate::id::{DeviceId, NetworkId};
use crate::leaf::{DeviceLeaf, Mode};
use crate::light::{LightView, ProofVerdict, RootOutcome};
use crate::membership::{Evidence, MembershipProof, Shown};
use crate::merkle::Hash;
use crate::snapshot::{RawSnapshot, Snapshot};
use crate::state::RosterState;
use crate::stream::{ReadRoot, RootReader, StreamId};
use crate::types::{KeyEntry, KeyPurpose, NetworkParams};

/// Canonical key order of a light member.
pub const LIGHT_MEMBER_SCHEMA: &[&str] = &["own", "view", "peers", "params", "contact", "network"];

/// Canonical key order of a peer a light member checked.
pub const KNOWN_PEER_SCHEMA: &[&str] = &["leaf", "proof", "against"];

/// Canonical key order of what a light member awaiting admission keeps of
/// itself.
pub const AWAITING_SCHEMA: &[&str] = &["keys"];

/// How many roots a light member remembers unless told otherwise.
pub const DEFAULT_BUDGET: usize = 64;

/// How many peers a light member keeps unless told otherwise
/// ([`LightMember::with_peers`]): past it, the one learned least recently is
/// forgotten.
pub const DEFAULT_PEERS: usize = 64;

/// A peer a light member checked: its leaf, and the proof it was shown.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Known {
    leaf: DeviceLeaf,
    proof: MembershipProof,
    /// The root the proof is against.
    against: Hash,
}

/// What a light member is of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant, reason = "one per light member, nearly always admitted")]
enum Own {
    /// Admitted: its leaf and proof, and the hash of the root they rest on, as
    /// its admission or its last renewal gave them.
    Admitted(Shown),
    /// Provisioned and not yet admitted: the public keys it made, which its
    /// leaf must name once it is, and the device they make.
    Awaiting { device: DeviceId, keys: Vec<KeyEntry> },
}

/// What a light member holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightMember {
    network: NetworkId,
    own: Own,
    view: LightView,
    params: NetworkParams,
    /// The peers it checked, the one learned least recently first: full
    /// members a footing named, and devices it looked up. A peer that opens a
    /// session shows its own proof and is not kept here.
    peers: Vec<Known>,
    /// How many peers it keeps; not kept with it: one read back takes
    /// [`DEFAULT_PEERS`].
    most_peers: usize,
    /// The admin that signed the latest root this member took: a full member,
    /// and the one it reaches first where it knows no anchor.
    contact: DeviceLeaf,
    /// What became of the leaves of its own groups, last it tried; in memory
    /// only. The leaves themselves are in its store (`policy::held`).
    policy: Option<crate::policy::Taken>,
}

/// The signed root behind `bytes`, its signature checked against the key its
/// own signer leaf names: whether that signer had the authority to sign is the
/// view's to judge.
fn signed_root(bytes: &[u8]) -> Result<Snapshot> {
    signed_raw(&RawSnapshot::decode(bytes)?)
}

/// As [`signed_root`], for a root already read.
fn signed_raw(raw: &RawSnapshot) -> Result<Snapshot> {
    let key = raw.body().named_key()?;
    Ok(raw.verify(&key)?.body().clone())
}

/// A root verified whole, as a reader would have read it: its delta whole.
fn whole(root: Snapshot, bytes: &[u8]) -> ReadRoot {
    let stream = RawSnapshot::decode(bytes)
        .map_or([0; 32], |raw| crate::stream::stream_id(&raw.body().network, raw.body_bytes()));
    ReadRoot { root, covered: None, stream }
}

/// The admin a member starts out calling: the signer of the root it starts
/// from. A member starts from an admin's root, never the founder's, which names
/// no device to call.
fn first_contact(root: &Snapshot) -> Result<DeviceLeaf> {
    root.signer_leaf().cloned().ok_or(Error::UnauthorizedAuthor)
}

impl LightMember {
    /// A member starting from the evidence its admission gave it, which it
    /// trusts by how it arrived, and the parameters it uses.
    ///
    /// # Errors
    ///
    /// When the root does not verify under its signer's key, or the proof does
    /// not lead to it.
    pub fn new(own: Evidence, params: NetworkParams, budget: usize) -> Result<Self> {
        let read = whole(signed_root(&own.root)?, &own.root);
        let own = Shown { leaf: own.leaf, proof: own.proof, against: read.root.root };
        Self::starting(own, &read, params, budget)
    }

    /// A member starting from its leaf and proof and the root they rest on,
    /// read in pieces (`crate::stream`): what a board is given over its cable.
    /// The root is trusted by how it arrived, its signature checked as it was
    /// read.
    ///
    /// # Errors
    ///
    /// When the proof is not against that root, or does not lead to it.
    pub fn starting(
        own: Shown,
        read: &ReadRoot,
        params: NetworkParams,
        budget: usize,
    ) -> Result<Self> {
        let root = &read.root;
        if own.against != root.root || !own.proof.verifies(&root.root, &root.network, &own.leaf) {
            return Err(Error::SignatureInvalid);
        }
        Ok(Self {
            network: root.network,
            view: LightView::starting_from_read(read, budget),
            contact: first_contact(root)?,
            own: Own::Admitted(own),
            params,
            peers: Vec::new(),
            most_peers: DEFAULT_PEERS,
            policy: None,
        })
    }

    /// A member provisioned before it was admitted: the public `keys` it made,
    /// the signed `root` it starts from, which it trusts by how it arrived (the
    /// board's cable), and the parameters under it, believed only with the
    /// root of the devices' tree beside them making that root.
    ///
    /// It shows nothing as a session opens, and its peers judge it by their
    /// rosters: refused until its batch is admitted, then given its proof by
    /// asking, as a renewal ([`Self::renew`]).
    ///
    /// # Errors
    ///
    /// When the keys name no signing key, the root does not verify under its
    /// signer's key, or the parameters do not make it.
    pub fn awaiting(
        keys: Vec<KeyEntry>,
        root: &[u8],
        devices_root: &Hash,
        params: NetworkParams,
        budget: usize,
    ) -> Result<Self> {
        let read = whole(signed_root(root)?, root);
        Self::awaiting_read(keys, &read, devices_root, params, budget)
    }

    /// [`Self::awaiting`], from a root read in pieces: what a board is given
    /// over its cable before it is admitted.
    ///
    /// # Errors
    ///
    /// As [`Self::awaiting`].
    pub fn awaiting_read(
        keys: Vec<KeyEntry>,
        read: &ReadRoot,
        devices_root: &Hash,
        params: NetworkParams,
        budget: usize,
    ) -> Result<Self> {
        let signing = keys
            .iter()
            .find(|entry| entry.purpose == KeyPurpose::Signing)
            .ok_or(Error::MissingSigningKey)?;
        let device = DeviceId::of_signing_key(&signing.value);
        let root = &read.root;
        let made = RosterState::root_of(&root.network, devices_root, &params.tree().root());
        if made != root.root {
            return Err(Error::SnapshotStateMismatch);
        }
        Ok(Self {
            network: root.network,
            view: LightView::starting_from_read(read, budget),
            contact: first_contact(root)?,
            own: Own::Awaiting { device, keys },
            params,
            peers: Vec::new(),
            most_peers: DEFAULT_PEERS,
            policy: None,
        })
    }

    /// The same member remembering at most `budget` roots, whatever it was
    /// started or kept with ([`LightView::with_budget`]): what a board read
    /// back from its flash holds itself to, so one provisioned with a longer
    /// memory gives back the heap it held.
    #[must_use]
    pub fn with_budget(mut self, budget: usize) -> Self {
        self.view = self.view.with_budget(budget);
        self
    }

    /// How many roots it remembers on its chain.
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.view.remembered()
    }

    /// The same member keeping at most `most` peers, whatever it held: those
    /// learned least recently past it are forgotten at once. What a board
    /// holds itself to, as every peer costs it some 0.5 to 0.9 KB. A peer
    /// forgotten loses nothing it is owed: it proves itself again as it next
    /// opens or is looked up, and is asked to renew only where its proof is
    /// older than a root whose delta this member kept in part.
    #[must_use]
    pub fn with_peers(mut self, most: usize) -> Self {
        self.most_peers = most;
        self.trim_peers();
        self.peers.shrink_to_fit();
        self
    }

    /// How many peers it keeps now.
    #[must_use]
    pub fn peers(&self) -> usize {
        self.peers.len()
    }

    /// Keeps `known` as the peer learned most recently, forgetting the one
    /// learned least recently past [`Self::with_peers`].
    fn remember(&mut self, known: Known) {
        let device = known.leaf.record.id;
        self.peers.retain(|kept| kept.leaf.record.id != device);
        self.peers.push(known);
        self.trim_peers();
    }

    fn trim_peers(&mut self) {
        let over = self.peers.len().saturating_sub(self.most_peers);
        self.peers.drain(..over);
    }

    /// Whether this member was admitted: it holds its own proof.
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        matches!(self.own, Own::Admitted(_))
    }

    /// The network.
    #[must_use]
    pub const fn network(&self) -> NetworkId {
        self.network
    }

    /// This device.
    #[must_use]
    pub const fn device(&self) -> DeviceId {
        match &self.own {
            Own::Admitted(own) => own.leaf.record.id,
            Own::Awaiting { device, .. } => *device,
        }
    }

    /// Its own leaf, once admitted.
    #[must_use]
    pub const fn own_leaf(&self) -> Option<&DeviceLeaf> {
        match &self.own {
            Own::Admitted(own) => Some(&own.leaf),
            Own::Awaiting { .. } => None,
        }
    }

    /// The devices whose entries it keeps of a root's delta as it reads one:
    /// itself, its contact, the peers it holds, and the admins it saw sign a
    /// root (`light-streaming` D4).
    #[must_use]
    pub fn keeping(&self) -> Vec<DeviceId> {
        let mut keep: Vec<DeviceId> = Vec::with_capacity(
            self.peers.len().saturating_add(self.view.signers().len()).saturating_add(2),
        );
        keep.push(self.device());
        keep.push(self.contact());
        keep.extend(self.peers.iter().map(|known| known.leaf.record.id));
        keep.extend(self.view.signers().iter().copied());
        keep.sort_unstable();
        keep.dedup();
        keep
    }

    /// A reader of a root's stream for this member: keeping
    /// [`Self::keeping`], and taking a head of at most `room` bytes.
    #[must_use]
    pub fn reader(&self, stream: Option<StreamId>, room: usize) -> RootReader {
        RootReader::new(stream, self.keeping(), room)
    }

    /// What offering the root a reader's head states would come to, where the
    /// head alone tells: one already held, refused, or needing the chain
    /// first. `None` where its delta is needed. Asked before the entries are
    /// taken, so a root not wanted is not read.
    #[must_use]
    pub fn prejudge(&self, head: &Snapshot) -> Option<RootOutcome> {
        self.view.prejudge(head)
    }

    /// The parameters this member uses.
    #[must_use]
    pub const fn params(&self) -> &NetworkParams {
        &self.params
    }

    /// The groups this member is judged by, as its leaf carries them
    /// (`leaf::judged_groups`).
    #[must_use]
    pub fn own_groups(&self) -> Vec<crate::leaf::Group> {
        match &self.own {
            Own::Admitted(own) => own.leaf.judged_groups(),
            Own::Awaiting { .. } => Vec::new(),
        }
    }

    /// The destinations whose leaves govern this member: its own groups', and
    /// `*`'s (`access-control`).
    #[must_use]
    pub fn destinations(&self) -> Vec<crate::leaf::Group> {
        let mut destinations = crate::policy::governing(&self.own_groups());
        destinations.sort();
        destinations.dedup();
        destinations
    }

    /// What a store must hold for this member under its parameters: the
    /// leaves of its destinations, proved against the policy root. `None`
    /// where the network has no policy.
    #[must_use]
    pub fn policy_key(&self) -> Option<crate::policy::StoreKey> {
        let root = self.params.policy.as_ref()?.root();
        Some(crate::policy::StoreKey::new(root, &self.destinations()))
    }

    /// What became of the policy leaves, last this member tried; `None`
    /// before it tried.
    #[must_use]
    pub const fn policy_taken(&self) -> Option<crate::policy::Taken> {
        self.policy
    }

    /// Records what became of the policy leaves.
    pub const fn set_policy_taken(&mut self, taken: crate::policy::Taken) {
        self.policy = Some(taken);
    }

    /// What a peer carrying `opener` may open towards this member, from the
    /// leaves in `store`: everything with no policy, nothing while the store
    /// holds no leaves for this member's [`Self::policy_key`], or where what
    /// matched cannot be held.
    #[must_use]
    pub fn allowance_for(
        &self,
        store: &mut dyn crate::policy::PolicyStore,
        opener: &[crate::leaf::Group],
    ) -> crate::policy::Allowance {
        let Some(key) = self.policy_key() else {
            return crate::policy::Allowance::everything();
        };
        if store.held() != Some(key) {
            return crate::policy::Allowance::default();
        }
        crate::policy::allowance_from(store, opener, &self.own_groups()).unwrap_or_default()
    }

    /// The full member this one reaches first where it knows no anchor: the
    /// admin that signed the latest root it took.
    #[must_use]
    pub const fn contact(&self) -> DeviceId {
        self.contact.record.id
    }

    /// The current root's hash.
    #[must_use]
    pub fn current(&self) -> Option<Hash> {
        self.view.current()
    }

    /// Whether `root` is one this member remembers, on its chain or set aside.
    #[must_use]
    pub fn knows(&self, root: &Hash) -> bool {
        self.view.knows(root)
    }

    /// Whether `root` is its current root, or one set aside: a root named so
    /// need not be read ([`LightView::holds`]).
    #[must_use]
    pub fn holds(&self, root: &Hash) -> bool {
        self.view.holds(root)
    }

    /// Where a peer's compact evidence rests on `against`, a root this member
    /// knows nothing of: the root to ask the peer the chain after — its own
    /// current one. `None` for a root it knows.
    #[must_use]
    pub fn behind(&self, against: &Hash) -> Option<Hash> {
        if self.view.knows(against) {
            return None;
        }
        self.view.current()
    }

    /// Whether this member believes a peer's compact evidence: the proof
    /// holds against a root it remembers, in this network, and nothing since
    /// names the device. A root it does not remember is not believed on the
    /// peer's word: it is caught up to first, from the roots themselves.
    #[must_use]
    pub fn believes_shown(&self, shown: &crate::membership::Shown) -> bool {
        self.view.judge(&shown.leaf, &shown.proof, &shown.against) == ProofVerdict::Accepted
    }

    /// Takes a chain of roots a peer sent, in the order sent, and again while
    /// any of those that could not be placed yet can now: a peer's chain is in
    /// the order it took them, which need not be the order they follow each
    /// other. Whether any was taken.
    pub fn take_chain(&mut self, roots: &[Vec<u8>]) -> bool {
        let mut waiting: Vec<&[u8]> = roots.iter().map(Vec::as_slice).collect();
        let mut taken = false;
        loop {
            let before = waiting.len();
            waiting.retain(|bytes| match self.offer_root(bytes) {
                Ok(RootOutcome::Adopted | RootOutcome::Switched | RootOutcome::KeptAside) => {
                    taken = true;
                    false
                }
                Ok(RootOutcome::NeedsChain) => true,
                Ok(RootOutcome::AlreadyKnown | RootOutcome::Refused(_)) | Err(_) => false,
            });
            if waiting.is_empty() || waiting.len() == before {
                return taken;
            }
        }
    }

    /// The full members this one can turn to besides its contact: the peers it
    /// checked whose leaf says they are full. Sorted.
    #[must_use]
    pub fn known_fulls(&self) -> Vec<DeviceId> {
        let mut fulls: Vec<DeviceId> = self
            .peers
            .iter()
            .filter(|known| known.leaf.settings.mode == Mode::Full)
            .map(|known| known.leaf.record.id)
            .filter(|device| *device != self.contact())
            .collect();
        fulls.sort_unstable();
        fulls
    }

    /// Whether `key` is the transport key of a full member this one knows: its
    /// contact, where nothing since revoked it, or a full member it checked.
    /// One it trusts to serve it roots before a peer it has yet to judge.
    #[must_use]
    pub fn knows_full_by_key(&self, key: &[u8]) -> bool {
        let contact = (!self.view.invalidated(&self.contact.record.id)).then_some(&self.contact);
        let fulls = self
            .peers
            .iter()
            .map(|known| &known.leaf)
            .filter(|leaf| leaf.settings.mode == Mode::Full);
        contact.into_iter().chain(fulls).any(|leaf| {
            leaf.record.keys.iter().any(|entry| {
                entry.purpose == KeyPurpose::Transport
                    && entry.alg == crate::types::Algorithm::Ed25519
                    && entry.value == key
            })
        })
    }

    /// Takes the parameters a full member handed over, with the root of the
    /// devices' tree beside them: believed only where the two make the current
    /// root, which this member holds signed. Whether they changed anything.
    ///
    /// # Errors
    ///
    /// When this member holds no root, or the two do not make it.
    pub fn take_params(&mut self, devices_root: &Hash, params: NetworkParams) -> Result<bool> {
        let current = self.view.current().ok_or(Error::SnapshotUnverified)?;
        let made = RosterState::root_of(&self.network, devices_root, &params.tree().root());
        if made != current {
            return Err(Error::SnapshotStateMismatch);
        }
        let changed = params != self.params;
        self.params = params;
        Ok(changed)
    }

    /// Whether this member's own proof rests on a root before its current one:
    /// still believed by a member that kept every delta since, but not by one
    /// that kept a delta since in part and did not know this member then
    /// (`light-streaming` D8). Renewed once, it follows the current root.
    #[must_use]
    pub fn proof_behind(&self) -> bool {
        match &self.own {
            Own::Admitted(own) => self.view.current().is_some_and(|current| current != own.against),
            Own::Awaiting { .. } => false,
        }
    }

    /// Whether this member's own proof must be renewed: a root it holds names
    /// it, or no root it remembers is the one its proof rests on.
    #[must_use]
    pub fn needs_renewal(&self) -> bool {
        // Awaiting admission, its proof is what it asks for.
        let Own::Admitted(own) = &self.own else { return true };
        self.view.standing(&self.device(), &own.against) != ProofVerdict::Accepted
    }

    /// The state this member knows: itself and the peers it checked, under its
    /// parameters.
    #[must_use]
    pub fn state(&self) -> RosterState {
        let mut state = RosterState::empty(self.network, self.params.clone());
        // The contact too, where nothing since revoked it: not proved under the
        // current root, and not needing to be — it is only dialled, and proves
        // itself as any peer does when the session opens.
        let contact = (!self.view.invalidated(&self.contact.record.id)).then_some(&self.contact);
        let own = match &self.own {
            Own::Admitted(own) => Some(&own.leaf),
            Own::Awaiting { .. } => None,
        };
        let leaves =
            own.into_iter().chain(contact).chain(self.peers.iter().map(|known| &known.leaf));
        for leaf in leaves {
            state.devices.insert(leaf.record.id, leaf.record.clone());
            state.set_settings(leaf.record.id, leaf.settings.clone());
        }
        state
    }

    /// Whether this member believes `leaf` under the root `root`: the root is
    /// one it remembers, and nothing since names the device.
    #[must_use]
    pub fn believes(&self, root: &RawSnapshot, leaf: &DeviceLeaf) -> bool {
        root.body().network == self.network
            && self.view.standing(&leaf.record.id, &root.body().root) == ProofVerdict::Accepted
    }

    /// Offers a root, as bytes. On adopting one, the peers it names are
    /// forgotten: they are judged again when next met.
    ///
    /// # Errors
    ///
    /// When the bytes are not a root signed by its own signer.
    pub fn offer_root(&mut self, bytes: &[u8]) -> Result<RootOutcome> {
        Ok(self.offer_signed(&signed_root(bytes)?))
    }

    /// Offers the root a peer showed beside its evidence: one newer than this
    /// member's is verified as any root is, and adopted where it follows.
    ///
    /// # Errors
    ///
    /// When it is not a root signed by its own signer.
    pub fn offer_shown_root(&mut self, root: &RawSnapshot) -> Result<RootOutcome> {
        Ok(self.offer_signed(&signed_raw(root)?))
    }

    /// Offers a root read in pieces (`crate::stream`), its delta kept for
    /// [`Self::keeping`]. On adopting one, the peers it names are forgotten,
    /// as by [`Self::offer_root`].
    pub fn offer_read(&mut self, read: &ReadRoot) -> RootOutcome {
        let outcome = self.view.offer_read(read);
        self.after_offer(&read.root, outcome)
    }

    fn offer_signed(&mut self, root: &Snapshot) -> RootOutcome {
        let outcome = self.view.offer(root);
        self.after_offer(root, outcome)
    }

    /// What follows a root offered: the contact it names, the peers it names
    /// forgotten.
    fn after_offer(&mut self, root: &Snapshot, outcome: RootOutcome) -> RootOutcome {
        // A root the founder signed names no device to call: the member keeps
        // calling the one it had.
        if matches!(outcome, RootOutcome::Adopted | RootOutcome::Switched)
            && let Some(leaf) = root.signer_leaf()
        {
            self.contact = leaf.clone();
        }
        if matches!(outcome, RootOutcome::Adopted | RootOutcome::Switched | RootOutcome::KeptAside)
        {
            let view = &self.view;
            self.peers.retain(|known| {
                let device = &known.leaf.record.id;
                !view.invalidated(device)
                    && view.standing(device, &known.against) != ProofVerdict::Refused
            });
        }
        outcome
    }

    /// Checks a peer's evidence and remembers the peer.
    ///
    /// # Errors
    ///
    /// When the evidence does not read, its proof does not hold, or this
    /// member does not believe it.
    pub fn learn(&mut self, evidence: &[u8]) -> Result<DeviceId> {
        let evidence = Evidence::from_bytes(evidence)?;
        let root = RawSnapshot::decode(&evidence.root)?;
        let against = root.body().root;
        match self.view.judge(&evidence.leaf, &evidence.proof, &against) {
            ProofVerdict::Accepted => {}
            ProofVerdict::Renew => return Err(Error::SnapshotUnverified),
            ProofVerdict::Refused => return Err(Error::SignatureInvalid),
        }
        let device = evidence.leaf.record.id;
        if device == self.device() {
            return Ok(device);
        }
        self.remember(Known { leaf: evidence.leaf, proof: evidence.proof, against });
        Ok(device)
    }

    /// What this member shows without the root, as bytes: for an announcement.
    #[must_use]
    pub fn shown(&self) -> Vec<u8> {
        match &self.own {
            Own::Admitted(own) => own.to_bytes(),
            Own::Awaiting { .. } => Vec::new(),
        }
    }

    /// Checks a peer's compact evidence against a root this member remembers,
    /// and remembers the peer.
    ///
    /// # Errors
    ///
    /// When it does not read, rests on a root this member does not remember,
    /// or does not hold.
    pub fn learn_shown(&mut self, shown: &[u8]) -> Result<DeviceId> {
        let shown = crate::membership::Shown::from_bytes(shown)?;
        match self.view.judge(&shown.leaf, &shown.proof, &shown.against) {
            ProofVerdict::Accepted => {}
            ProofVerdict::Renew => return Err(Error::SnapshotUnverified),
            ProofVerdict::Refused => return Err(Error::SignatureInvalid),
        }
        let device = shown.leaf.record.id;
        if device != self.device() {
            self.remember(Known { leaf: shown.leaf, proof: shown.proof, against: shown.against });
        }
        Ok(device)
    }

    /// Replaces this member's own evidence with a renewed one: for a member
    /// awaiting admission, the first, which must name exactly the keys it
    /// made.
    ///
    /// # Errors
    ///
    /// When it is not this device's, names other keys than those it made, or
    /// this member does not believe it.
    pub fn renew(&mut self, evidence: Evidence) -> Result<()> {
        self.renew_shown(evidence.shown()?)
    }

    /// [`Self::renew`], from the leaf, its proof and the hash of the root they
    /// rest on: what a full member hands a light member (`light-streaming`).
    ///
    /// # Errors
    ///
    /// As [`Self::renew`].
    pub fn renew_shown(&mut self, shown: Shown) -> Result<()> {
        if shown.leaf.record.id != self.device() {
            return Err(Error::InvalidValue("another device's evidence"));
        }
        if let Own::Awaiting { keys, .. } = &self.own {
            let mut named = shown.leaf.record.keys.clone();
            let mut made = keys.clone();
            named.sort_by(|one, other| one.value.cmp(&other.value));
            made.sort_by(|one, other| one.value.cmp(&other.value));
            if named != made {
                return Err(Error::InvalidValue("a leaf naming other keys than this device made"));
            }
        }
        if self.view.judge(&shown.leaf, &shown.proof, &shown.against) != ProofVerdict::Accepted {
            return Err(Error::SignatureInvalid);
        }
        self.own = Own::Admitted(shown);
        Ok(())
    }

    /// Replaces the parameters this member uses, as a full member gave them.
    pub fn set_params(&mut self, params: NetworkParams) {
        self.params = params;
    }

    /// Its canonical bytes: [`Self::write_pieces`] one after another.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.write_pieces(&mut |piece| bytes.extend_from_slice(piece));
        bytes
    }

    /// Its canonical bytes in pieces, handed to `put` in order: each small
    /// whatever the whole (its own proof, a peer's, a root it remembers, a
    /// device of a delta), so that a board writes itself to its flash without
    /// holding the whole in one block, which its heap, broken up, may not have
    /// (`light-streaming`, C3 run of 2026-12-05). Put back together they are
    /// [`Self::to_bytes`].
    pub fn write_pieces(&self, put: &mut dyn FnMut(&[u8])) {
        piece(put, |writer| {
            writer.map(6);
            writer.key("own").bytes(&self.own.to_bytes());
            writer.key("view");
        });
        self.view.encode_pieces(put);
        piece(put, |writer| {
            writer.key("peers").array(self.peers.len() as u64);
        });
        for known in &self.peers {
            piece(put, |writer| {
                writer.map(3);
                writer.key("leaf");
                known.leaf.encode(writer);
                writer.key("proof");
                known.proof.encode(writer);
                writer.key("against").bytes(&known.against);
            });
        }
        piece(put, |writer| {
            writer.key("params");
            self.params.encode(writer);
            writer.key("contact");
            self.contact.encode(writer);
            writer.key("network").bytes(self.network.as_bytes());
        });
    }

    /// Reads a member back.
    ///
    /// # Errors
    ///
    /// When the bytes are not a canonical light member.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(input);
        let mut map = reader.map(LIGHT_MEMBER_SCHEMA)?;
        let own = Own::from_bytes(map.key("own")?.bytes(usize::MAX, "evidence")?)?;
        let view = LightView::decode(map.key("view")?)?;
        let peers_reader = map.key("peers")?;
        let count = peers_reader.array(input.len(), "known peers")?;
        let mut peers: Vec<Known> = Vec::with_capacity(count.min(DEFAULT_PEERS));
        for _ in 0..count {
            let mut entry = peers_reader.map(KNOWN_PEER_SCHEMA)?;
            let leaf = DeviceLeaf::decode(entry.key("leaf")?)?;
            let proof = MembershipProof::decode(entry.key("proof")?)?;
            let against = Hash::try_from(entry.key("against")?.fixed_bytes(32)?)
                .map_err(|_| Error::IdentifierLength)?;
            entry.finish()?;
            // Each peer once: they are kept in the order they were learned.
            if peers.iter().any(|kept| kept.leaf.record.id == leaf.record.id) {
                return Err(Error::NonCanonical);
            }
            peers.push(Known { leaf, proof, against });
        }
        let params = NetworkParams::decode(map.key("params")?)?;
        let contact = DeviceLeaf::decode(map.key("contact")?)?;
        let network = NetworkId::decode(map.key("network")?)?;
        map.finish()?;
        reader.finish()?;
        let mut member = Self {
            network,
            own,
            view,
            params,
            peers,
            most_peers: DEFAULT_PEERS,
            contact,
            policy: None,
        };
        member.trim_peers();
        Ok(member)
    }
}

impl Own {
    /// Its bytes: the evidence, or what a member awaiting admission keeps.
    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Admitted(own) => own.to_bytes(),
            Self::Awaiting { keys, .. } => {
                let mut writer = Writer::new();
                writer.map(1);
                writer.key("keys").array(keys.len() as u64);
                for entry in keys {
                    entry.encode(&mut writer);
                }
                writer.finish()
            }
        }
    }

    /// Reads it back: its leaf, proof and root's hash; the evidence a member
    /// saved before kept with the root's bytes, of which the hash is kept
    /// from now on; or the keys of a member awaiting admission.
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if let Ok(own) = Shown::from_bytes(bytes) {
            return Ok(Self::Admitted(own));
        }
        if let Ok(own) = Evidence::from_bytes(bytes) {
            return Ok(Self::Admitted(own.shown()?));
        }
        let mut reader = Reader::new(bytes);
        let mut map = reader.map(AWAITING_SCHEMA)?;
        let keys = crate::types::decode_keys(map.key("keys")?)?;
        map.finish()?;
        reader.finish()?;
        let signing = keys
            .iter()
            .find(|entry| entry.purpose == KeyPurpose::Signing)
            .ok_or(Error::MissingSigningKey)?;
        let device = DeviceId::of_signing_key(&signing.value);
        Ok(Self::Awaiting { device, keys })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::is_canonical_schema;

    #[test]
    fn the_schemas_are_canonical() {
        assert!(is_canonical_schema(LIGHT_MEMBER_SCHEMA));
        assert!(is_canonical_schema(KNOWN_PEER_SCHEMA));
        assert!(is_canonical_schema(AWAITING_SCHEMA));
    }
}
