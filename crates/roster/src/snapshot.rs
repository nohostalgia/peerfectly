//! Snapshots: an admin's signed attestation that the state up to here is X.
//!
//! A snapshot is **not** an operation. It has no place in the DAG, is never
//! named as a parent, and never takes part in merge. That is the structural
//! reason DESIGN.md §4.6 can call a snapshot "not authoritative in a strong
//! sense" without needing a rule to enforce it: a snapshot cannot suppress an
//! operation, because it does not live in the graph the operations live in.
//!
//! Keeping it out also protects the closed set of operation types. Each new
//! type must be multiplied against the conflict rules of every existing one,
//! and for a snapshot that would mean deciding how two snapshots *merge*.
//!
//! # What a snapshot commits to
//!
//! A snapshot is a **root**: it commits to the state by its Merkle root, names
//! the roots it follows, and carries the proof that its signer was an admin in
//! the first of them.
//!
//! ```text
//! Snapshot = { "root": bstr(32), "delta": [ bstr(32) ... ],
//!              "heads": [ bstr(32) ... ], "author": bstr(32),
//!              "depths": [ uint ... ], "signer": Signer, "network": bstr(32),
//!              "previous": [ bstr(32) ... ], "generation": uint }
//! Signer   = { "device": { "leaf": DeviceLeaf, "proof": MembershipProof } }
//!          / { "founder": { "keys": FounderKeys, "proof": FounderProof } }
//! ```
//!
//! A root is signed by an admin, proved by its leaf, or by the founder, proved
//! by the `founder` parameter leaf: either way against the root it follows, so
//! a member holding no roster stores no key of anybody's to check one.
//!
//! `author` names the key that signed, exactly as an operation's does. Without
//! it a verifier has to try every admin key in turn, which conflates two quite
//! different failures — a signature that does not verify, and a signer with no
//! authority — into one unhelpful answer.
//!
//! `depths` is the field easiest to think unnecessary and most damaging to
//! omit. Causal depth is the primary key of the last-writer-wins rule, so a
//! node that compacted and then guessed depths would resolve concurrent renames
//! differently from a node that kept its history — a fork that only appears
//! when two admins rename the same device at once.
//!
//! # A separate signing tag
//!
//! Snapshots sign under [`SNAPSHOT_DOMAIN_TAG`], never the operation tag. The
//! operation envelope's third component is an operation type drawn from a
//! closed set; smuggling snapshots through it would put a value in that
//! position that no operation may hold, which is the sort of near-miss a second
//! implementation gets wrong. Two tags make confusion structurally impossible
//! in both directions.

use crate::cbor::{Reader, Writer};
use crate::error::{Error, Result};
use crate::id::{DeviceId, KeyId, NetworkId, OperationId};
use crate::leaf::DeviceLeaf;
use crate::limits;
use crate::membership::MembershipProof;
use crate::merkle::Hash;
use crate::merkle::Proof;
use crate::prelude::*;
use crate::sign::{PublicKey, Signer};
use crate::state::RosterState;
use crate::types::FounderKeys;

/// Field names of a snapshot body, in canonical order.
pub const SNAPSHOT_SCHEMA: &[&str] =
    &["root", "delta", "heads", "author", "depths", "signer", "network", "previous", "generation"];

/// The two ways a root can be signed, as the `signer` map's one key.
pub const ROOT_SIGNER_SCHEMA: &[&str] = &["device", "founder"];
/// An admin signer: its leaf and the proof of it.
pub const DEVICE_SIGNER_SCHEMA: &[&str] = &["leaf", "proof"];
/// The founder as signer: its keys and the proof of their leaf.
pub const FOUNDER_SIGNER_SCHEMA: &[&str] = &["keys", "proof"];
/// A founder proof: the devices root beside the parameter proof.
pub const FOUNDER_PROOF_SCHEMA: &[&str] = &["devices", "parameters"];

/// A proof that the founder's keys are the `founder` parameter of a state root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FounderProof {
    /// The root of the devices tree, the parameters tree's sibling.
    pub devices: Hash,
    /// The `founder` leaf's proof within the parameters tree.
    pub parameters: Proof,
}

impl FounderProof {
    /// The proof of the founder's keys in `state`.
    #[must_use]
    pub fn of(state: &RosterState) -> Option<Self> {
        let parameters =
            state.params.tree().prove(&crate::parameters::Parameter::position("founder"))?;
        Some(Self { devices: state.devices_tree().root(), parameters })
    }

    /// Whether `keys` are the founder of the state `root` of `network`.
    #[must_use]
    pub fn verifies(&self, root: &Hash, network: &NetworkId, keys: &FounderKeys) -> bool {
        let leaf = crate::parameters::Parameter::Founder(*keys);
        let Some(parameters_root) = self
            .parameters
            .root_for(&crate::parameters::Parameter::position("founder"), &leaf.value_hash())
        else {
            return false;
        };
        RosterState::root_of(network, &self.devices, &parameters_root) == *root
    }

    fn encode(&self, writer: &mut Writer) {
        writer.map(2);
        writer.key("devices").bytes(&self.devices);
        writer.key("parameters");
        self.parameters.encode(writer);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut map = reader.map(FOUNDER_PROOF_SCHEMA)?;
        let devices = hash(map.key("devices")?)?;
        let parameters = Proof::decode(map.key("parameters")?)?;
        map.finish()?;
        Ok(Self { devices, parameters })
    }
}

/// Who signed a root, and the proof of their authority against the root it
/// follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootSigner {
    /// An admin, by its leaf as the root it follows holds it.
    Device {
        /// The admin's leaf.
        leaf: DeviceLeaf,
        /// The leaf's proof.
        proof: MembershipProof,
    },
    /// The founder, by its keys as the root it follows holds them.
    Founder {
        /// The founder's keys.
        keys: FounderKeys,
        /// The proof of their leaf.
        proof: FounderProof,
    },
}

impl RootSigner {
    fn encode(&self, writer: &mut Writer) {
        writer.map(1);
        match self {
            Self::Device { leaf, proof } => {
                writer.key("device").map(2);
                writer.key("leaf");
                leaf.encode(writer);
                writer.key("proof");
                proof.encode(writer);
            }
            Self::Founder { keys, proof } => {
                writer.key("founder").map(2);
                writer.key("keys");
                keys.encode(writer);
                writer.key("proof");
                proof.encode(writer);
            }
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut map = reader.map_with_optional(ROOT_SIGNER_SCHEMA, ROOT_SIGNER_SCHEMA)?;
        let device = match map.optional_key("device")? {
            Some(value) => {
                let mut inner = value.map(DEVICE_SIGNER_SCHEMA)?;
                let leaf = DeviceLeaf::decode(inner.key("leaf")?)?;
                let proof = MembershipProof::decode(inner.key("proof")?)?;
                inner.finish()?;
                Some(Self::Device { leaf, proof })
            }
            None => None,
        };
        let founder = match map.optional_key("founder")? {
            Some(value) => {
                let mut inner = value.map(FOUNDER_SIGNER_SCHEMA)?;
                let keys = FounderKeys::decode(inner.key("keys")?)?;
                let proof = FounderProof::decode(inner.key("proof")?)?;
                inner.finish()?;
                Some(Self::Founder { keys, proof })
            }
            None => None,
        };
        map.finish()?;
        match (device, founder) {
            (Some(signer), None) | (None, Some(signer)) => Ok(signer),
            // Exactly one: a root signed by two is no spelling the format has.
            _ => Err(Error::MissingField),
        }
    }
}

/// Field names of the signed snapshot wrapper, in canonical order.
pub const SIGNED_SNAPSHOT_SCHEMA: &[&str] = &["sig", "body"];

/// The version tag every snapshot signature is bound to.
///
/// Distinct from the operation tag so that neither kind of signature can be
/// made to verify as the other.
pub const SNAPSHOT_DOMAIN_TAG: &str = "roster-snapshot/v2";

/// Builds the byte string a snapshot signature covers.
///
/// Framed exactly as the operation envelope is: each variable-length component
/// preceded by its length as a big-endian `u16`, so no two component tuples can
/// concatenate to the same bytes.
#[must_use]
pub fn snapshot_signing_input(network: &NetworkId, body_bytes: &[u8]) -> Vec<u8> {
    let tag = SNAPSHOT_DOMAIN_TAG.as_bytes();
    let mut out = Vec::with_capacity(
        tag.len().saturating_add(limits::ID_LEN).saturating_add(body_bytes.len()).saturating_add(6),
    );
    push_framed(&mut out, tag);
    push_framed(&mut out, network.as_bytes());
    push_framed(&mut out, body_bytes);
    out
}

/// Appends a component preceded by its big-endian `u16` length.
fn push_framed(out: &mut Vec<u8>, component: &[u8]) {
    let len = u16::try_from(component.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(component);
}

/// The body of a snapshot — a **root**: what is signed, and what is hashed.
///
/// It commits to the roster state by its Merkle root rather than by carrying
/// the state, so it is the same size for five devices or five million. The
/// state itself travels as leaves, each provable against [`Self::root`].
///
/// A root follows the root or roots it names in [`Self::previous`], and its
/// signer proves, against the first of those, that it was an admin there: a
/// member holding no roster checks a root with the root before it and nothing
/// else. A root that follows nothing — the first — proves its signer against
/// itself, and is trusted the way a first root always is: by how it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// One more than the highest generation among the roots it follows; 1 for
    /// a root that follows nothing.
    pub generation: u64,
    /// The state roots of the roots this one follows, sorted, without repeats.
    pub previous: Vec<Hash>,
    /// The root of the state everything the heads cover derives.
    pub root: Hash,
    /// The causal depth of each head, positionally matching `heads`.
    pub depths: Vec<u64>,
    /// The heads this snapshot covers. Its covered set is every causal ancestor
    /// of these, together with the heads themselves.
    pub heads: Vec<OperationId>,
    /// The devices whose leaf in the root it follows this root no longer holds
    /// as it was: revoked, or changed in any way. Sorted, without repeats.
    /// Admissions are not listed: they invalidate no earlier proof.
    pub delta: Vec<DeviceId>,
    /// Who signed, with the proof of it against the first previous root, or
    /// against [`Self::root`] when there is none.
    pub signer: RootSigner,
    /// The id of the key that signed, one of [`Self::signer`]'s keys.
    pub author: KeyId,
    /// The network this snapshot belongs to.
    pub network: NetworkId,
}

/// The parts of a snapshot that come from the graph rather than from the
/// state: which heads it covers and how deep each is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Covering {
    /// The heads.
    pub heads: Vec<OperationId>,
    /// Their depths, positionally matching.
    pub depths: Vec<u64>,
}

impl Snapshot {
    /// Builds a snapshot body, checking its bounds and internal consistency.
    ///
    /// # Errors
    ///
    /// When it covers no heads, a head has no depth, the bounds are exceeded,
    /// the lists are out of order, or the author is not one of the signer's
    /// keys.
    #[allow(clippy::too_many_arguments, reason = "every field of the format, checked once")]
    pub fn new(
        generation: u64,
        previous: Vec<Hash>,
        root: Hash,
        covering: Covering,
        delta: Vec<DeviceId>,
        signer: RootSigner,
        author: KeyId,
        network: NetworkId,
    ) -> Result<Self> {
        let Covering { heads, depths } = covering;
        if heads.is_empty() {
            // A snapshot covering nothing attests to nothing.
            return Err(Error::MissingField);
        }
        if heads.len() != depths.len() {
            return Err(Error::MissingField);
        }
        if heads.len() > limits::MAX_SNAPSHOT_HEADS || previous.len() > limits::MAX_SNAPSHOT_HEADS {
            return Err(Error::LimitExceeded("snapshot heads"));
        }
        if delta.len() > limits::MAX_OPERATIONS {
            return Err(Error::LimitExceeded("snapshot delta"));
        }
        if generation == 0 || (previous.is_empty() != (generation == 1)) {
            return Err(Error::InvalidValue("snapshot generation"));
        }
        if !strictly_ascending(&previous) || !strictly_ascending(&delta) {
            return Err(Error::NonCanonical);
        }
        let names_author = match &signer {
            RootSigner::Device { leaf, .. } => {
                leaf.record.keys.iter().any(|entry| entry.key_id() == author)
            }
            RootSigner::Founder { keys, .. } => keys.signing_id() == author,
        };
        if !names_author {
            return Err(Error::AuthorKeyMismatch);
        }
        Ok(Self { generation, previous, root, depths, heads, delta, signer, author, network })
    }

    /// The snapshot of `state` covering `covering`, signed by the device
    /// holding `author`, following `previous` when there is one.
    ///
    /// The signer is proved in the previous state, which is what a member that
    /// holds only the previous root can check; the delta is everything the
    /// previous state held that this one no longer holds as it was.
    ///
    /// # Errors
    ///
    /// When the signer is not an admin in the state it is proved in, or the
    /// body is not well formed.
    pub fn over(
        state: &RosterState,
        covering: Covering,
        author: KeyId,
        previous: Option<(&Self, &RosterState)>,
    ) -> Result<Self> {
        Self::joining(state, covering, author, previous.as_slice())
    }

    /// The snapshot of `state` covering `covering`, signed by the device
    /// holding `author`, following every root of `previous`: a root joining
    /// two branches, where admins acted at once.
    ///
    /// The roots it follows are named in root order, and the signer is proved
    /// in the first of them, which is what [`Self::proved_against`] reads. The
    /// delta names every device whose leaf in **any** root it follows this one
    /// no longer holds as it was: a member on either branch finds in it what
    /// the other branch changed, so a member that set a branch aside can let
    /// that branch's invalidations go once it adopts this root.
    ///
    /// # Errors
    ///
    /// When the signer is not an admin in the state it is proved in, or the
    /// body is not well formed: the delta holds more than a root may, or more
    /// roots are followed than a root may name.
    pub fn joining(
        state: &RosterState,
        covering: Covering,
        author: KeyId,
        previous: &[(&Self, &RosterState)],
    ) -> Result<Self> {
        let mut previous = previous.to_vec();
        previous.sort_by_key(|(root, _)| root.root);
        previous.dedup_by_key(|(root, _)| root.root);
        let proved_in = previous.first().map_or(state, |(_, before)| before);
        let signer = if proved_in.is_founder_key(&author) {
            let proof = FounderProof::of(proved_in).ok_or(Error::UnauthorizedAuthor)?;
            RootSigner::Founder { keys: proved_in.params.founder, proof }
        } else {
            let device = proved_in.device_holding(&author).ok_or(Error::UnauthorizedAuthor)?;
            let leaf = proved_in.leaf(&device).ok_or(Error::UnauthorizedAuthor)?;
            if leaf.record.role != crate::types::Role::Admin {
                return Err(Error::UnauthorizedAuthor);
            }
            let proof = MembershipProof::of(proved_in, &device).ok_or(Error::UnauthorizedAuthor)?;
            RootSigner::Device { leaf, proof }
        };
        let generation = previous
            .iter()
            .map(|(before, _)| before.generation)
            .max()
            .map_or(1, |highest| highest.saturating_add(1));
        let mut delta: Vec<DeviceId> =
            previous.iter().flat_map(|(_, before)| state.delta_from(before)).collect();
        delta.sort_unstable();
        delta.dedup();
        Self::new(
            generation,
            previous.iter().map(|(before, _)| before.root).collect(),
            state.root(),
            covering,
            delta,
            signer,
            author,
            state.network,
        )
    }

    /// The snapshot of `state` following `held` and, as far as it can,
    /// `siblings`: the valid roots lighter than `held` that `held` does not
    /// follow ([`crate::roster::Roster::siblings`]). A member that set one of
    /// them aside holds its invalidations, and those it kept only in part
    /// stop it accepting what it did not know, until a root naming that one
    /// is adopted: this is that root.
    ///
    /// Every sibling is followed where together they make a root. Where they
    /// do not, as many as do, oldest first: each is taken where the root with
    /// it is still one — its signer proved in the first in root order, its
    /// delta within a root's bounds — and left out where it is not. A sibling
    /// left out stays kept, and the next root tries it again: one that cannot
    /// be joined does not keep the others from being joined. What is left
    /// with none is [`Self::over`] `held`.
    ///
    /// # Errors
    ///
    /// As [`Self::over`] `held`.
    pub fn following_all(
        state: &RosterState,
        covering: &Covering,
        author: KeyId,
        held: (&Self, &RosterState),
        siblings: &[(&Self, &RosterState)],
    ) -> Result<Self> {
        let candidates: Vec<(&Self, &RosterState)> =
            siblings.iter().filter(|(sibling, _)| sibling.root != held.0.root).copied().collect();
        let with = |joined: &[(&Self, &RosterState)]| {
            let mut previous = joined.to_vec();
            previous.push(held);
            Self::joining(state, covering.clone(), author, &previous)
        };
        if candidates.is_empty() {
            return with(&[]);
        }
        if let Ok(root) = with(&candidates) {
            return Ok(root);
        }
        let mut joined: Vec<(&Self, &RosterState)> = Vec::with_capacity(candidates.len());
        for sibling in candidates {
            joined.push(sibling);
            if with(&joined).is_err() {
                joined.pop();
            }
        }
        with(&joined)
    }

    /// Whether the signer is proved, against `previous_root` — the first root
    /// this one follows, or its own root when it follows none — an admin, or
    /// the founder.
    #[must_use]
    pub fn signer_proved(&self, previous_root: &Hash) -> bool {
        match &self.signer {
            RootSigner::Device { leaf, proof } => {
                leaf.record.role == crate::types::Role::Admin
                    && proof.verifies(previous_root, &self.network, leaf)
            }
            RootSigner::Founder { keys, proof } => {
                proof.verifies(previous_root, &self.network, keys)
            }
        }
    }

    /// The admin that signed, or `None` for a root the founder signed.
    #[must_use]
    pub const fn signer_leaf(&self) -> Option<&DeviceLeaf> {
        match &self.signer {
            RootSigner::Device { leaf, .. } => Some(leaf),
            RootSigner::Founder { .. } => None,
        }
    }

    /// The id of the admin that signed, or `None` for the founder.
    #[must_use]
    pub fn signer_device(&self) -> Option<DeviceId> {
        self.signer_leaf().map(|leaf| leaf.record.id)
    }

    /// The key [`Self::author`] names, as the signer carries it.
    ///
    /// # Errors
    ///
    /// [`Error::UnauthorizedAuthor`] when the signer carries no such key.
    pub fn named_key(&self) -> Result<PublicKey> {
        match &self.signer {
            RootSigner::Device { leaf, .. } => leaf
                .record
                .keys
                .iter()
                .find(|entry| entry.key_id() == self.author)
                .ok_or(Error::UnauthorizedAuthor)
                .and_then(|entry| PublicKey::new(entry.alg, entry.value.clone())),
            RootSigner::Founder { keys, .. } => {
                let entry = keys.signing_entry();
                PublicKey::new(entry.alg, entry.value)
            }
        }
    }

    /// The root the signer's proof is against: the first previous root, or
    /// this root.
    #[must_use]
    pub fn proved_against(&self) -> Hash {
        self.previous.first().copied().unwrap_or(self.root)
    }

    /// The depth recorded for a covered head.
    #[must_use]
    pub fn depth_of(&self, head: &OperationId) -> Option<u64> {
        let position = self.heads.iter().position(|candidate| candidate == head)?;
        self.depths.get(position).copied()
    }

    /// The greatest depth among the covered heads.
    ///
    /// Everything the snapshot covers sits at or below this, so every operation
    /// after it sits strictly above — which is what makes derivation compose
    /// across the boundary.
    #[must_use]
    pub fn frontier_depth(&self) -> u64 {
        self.depths.iter().copied().max().unwrap_or(0)
    }

    /// The canonical bytes of this body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.map(9);
        writer.key("root").bytes(&self.root);
        writer.key("delta").array(self.delta.len() as u64);
        for device in &self.delta {
            device.encode(&mut writer);
        }
        writer.key("heads").array(self.heads.len() as u64);
        for head in &self.heads {
            writer.bytes(head.as_bytes());
        }
        writer.key("author").bytes(self.author.as_bytes());
        writer.key("depths").array(self.depths.len() as u64);
        for depth in &self.depths {
            writer.u64(*depth);
        }
        writer.key("signer");
        self.signer.encode(&mut writer);
        writer.key("network").bytes(self.network.as_bytes());
        writer.key("previous").array(self.previous.len() as u64);
        for root in &self.previous {
            writer.bytes(root);
        }
        writer.key("generation").u64(self.generation);
        writer.finish()
    }

    /// Reads a body from its canonical bytes.
    ///
    /// Public for the reason [`crate::types::OperationCore::decode`] is: a body
    /// prepared and not yet signed is a thing somebody has to be **shown**
    /// before they authorise it, and what they are shown must be read from the
    /// bytes that will be signed rather than from a description sent beside
    /// them.
    ///
    /// # Errors
    ///
    /// When the bytes are not a canonical snapshot body.
    pub fn decode(body_bytes: &[u8]) -> Result<Self> {
        Self::decode_parts(body_bytes, true).map(|(body, _)| body)
    }

    /// Reads a body from its bytes with `delta`'s entries left out — a root's
    /// head (`crate::stream`) — under every bound and check
    /// [`Self::decode`] makes. The body comes back with an empty `delta`,
    /// beside where in `head_bytes` the entries were left out and how many
    /// the body says there are.
    ///
    /// # Errors
    ///
    /// When the bytes are not a canonical snapshot body with its entries
    /// left out.
    pub fn decode_head(head_bytes: &[u8]) -> Result<(Self, LeftOut)> {
        Self::decode_parts(head_bytes, false)
    }

    /// [`Self::decode`], reading `delta`'s entries or, without `entries`,
    /// finding them left out.
    pub(crate) fn decode_parts(body_bytes: &[u8], entries: bool) -> Result<(Self, LeftOut)> {
        let mut reader = Reader::new(body_bytes);
        let mut map = reader.map(SNAPSHOT_SCHEMA)?;
        let root = hash(map.key("root")?)?;

        let delta_reader = map.key("delta")?;
        let delta_count = delta_reader.array(limits::MAX_OPERATIONS, "snapshot delta")?;
        let left_out = LeftOut {
            at: body_bytes.len().saturating_sub(delta_reader.remaining()),
            count: delta_count,
        };
        let mut delta = Vec::with_capacity(if entries { delta_count } else { 0 });
        if entries {
            for _ in 0..delta_count {
                delta.push(DeviceId::decode(delta_reader)?);
            }
        }

        let heads_reader = map.key("heads")?;
        let head_count = heads_reader.array(limits::MAX_SNAPSHOT_HEADS, "snapshot heads")?;
        let mut heads = Vec::with_capacity(head_count);
        for _ in 0..head_count {
            heads.push(OperationId::decode(heads_reader)?);
        }

        let author = KeyId::decode(map.key("author")?)?;

        let depths_reader = map.key("depths")?;
        let depth_count = depths_reader.array(limits::MAX_SNAPSHOT_HEADS, "snapshot heads")?;
        let mut depths = Vec::with_capacity(depth_count);
        for _ in 0..depth_count {
            depths.push(depths_reader.u64()?);
        }

        let signer = RootSigner::decode(map.key("signer")?)?;
        let network = NetworkId::decode(map.key("network")?)?;

        let previous_reader = map.key("previous")?;
        let previous_count = previous_reader.array(limits::MAX_SNAPSHOT_HEADS, "snapshot heads")?;
        let mut previous = Vec::with_capacity(previous_count);
        for _ in 0..previous_count {
            previous.push(hash(previous_reader)?);
        }

        let generation = map.key("generation")?.u64()?;
        map.finish()?;
        reader.finish()?;

        let body = Self::new(
            generation,
            previous,
            root,
            Covering { heads, depths },
            delta,
            signer,
            author,
            network,
        )?;
        Ok((body, left_out))
    }
}

/// Where a body's `delta` entries are, or were left out: the place in its
/// bytes right after `delta`'s array header, and how many it says there are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftOut {
    /// The place, in bytes from the body's start.
    pub at: usize,
    /// How many entries.
    pub count: usize,
}

/// Reads a 32-byte hash.
fn hash(reader: &mut Reader<'_>) -> Result<Hash> {
    Hash::try_from(reader.fixed_bytes(32)?).map_err(|_| Error::IdentifierLength)
}

/// Whether every item is greater than the one before it.
fn strictly_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| matches!(pair, [first, second] if first < second))
}

/// A decoded snapshot whose signature has not been checked.
///
/// Holds the received body bytes, not a re-encoding: verification runs over
/// exactly what arrived, for the same reason it does for operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSnapshot {
    /// The signature bytes.
    signature: [u8; limits::SIGNATURE_LEN],
    /// The exact received bytes of the signed body.
    body_bytes: Vec<u8>,
    /// The decoded body.
    body: Snapshot,
    /// Where its `delta` entries are in the body.
    left_out: LeftOut,
}

impl RawSnapshot {
    /// Decodes a snapshot.
    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() > limits::MAX_SNAPSHOT_SIZE {
            return Err(Error::LimitExceeded("snapshot size"));
        }
        let mut reader = Reader::new(input);
        let mut map = reader.map(SIGNED_SNAPSHOT_SCHEMA)?;
        let signature_bytes = map.key("sig")?.fixed_bytes(limits::SIGNATURE_LEN)?;
        let body_bytes =
            map.key("body")?.bytes(limits::MAX_SNAPSHOT_SIZE, "snapshot size")?.to_vec();
        map.finish()?;
        reader.finish()?;

        let mut signature = [0u8; limits::SIGNATURE_LEN];
        signature.copy_from_slice(signature_bytes);
        let (body, left_out) = Snapshot::decode_parts(&body_bytes, true)?;
        Ok(Self { signature, body_bytes, body, left_out })
    }

    /// The decoded body. Authentic only once [`Self::verify`] succeeds.
    #[must_use]
    pub const fn body(&self) -> &Snapshot {
        &self.body
    }

    /// The exact received bytes of the signed body.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }

    /// The signature.
    #[must_use]
    pub const fn signature(&self) -> &[u8; limits::SIGNATURE_LEN] {
        &self.signature
    }

    /// Re-encodes for forwarding, reproducing the received bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_signed(&self.signature, &self.body_bytes)
    }

    /// Checks the signature against `key`.
    ///
    /// Proves the snapshot was signed by the holder of that key over exactly
    /// these bytes. It proves nothing about whether the state it claims is
    /// true — that is [`crate::roster::Roster`]'s job, by deriving it.
    pub fn verify(&self, key: &PublicKey) -> Result<SignedSnapshot> {
        if key.key_id() != self.body.author {
            return Err(Error::AuthorKeyMismatch);
        }
        let message = snapshot_signing_input(&self.body.network, &self.body_bytes);
        key.verify(&message, &self.signature)?;
        Ok(SignedSnapshot {
            signature: self.signature,
            body_bytes: self.body_bytes.clone(),
            body: self.body.clone(),
            signer: self.body.author,
            // The stream's id is the hash of the signing input
            // (`crate::stream::stream_id`), taken once here rather than at
            // every piece served.
            stream: *blake3::hash(&message).as_bytes(),
            left_out: self.left_out,
        })
    }
}

/// A snapshot whose signature has been checked against a public key.
///
/// Obtainable only through [`RawSnapshot::verify`], so a function taking this
/// type cannot be handed unchecked bytes. As with operations, this means
/// authentic — not that the state it states is the state that is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSnapshot {
    /// The signature bytes.
    signature: [u8; limits::SIGNATURE_LEN],
    /// The exact received bytes of the signed body.
    body_bytes: Vec<u8>,
    /// The decoded body.
    body: Snapshot,
    /// The key id that signed it.
    signer: KeyId,
    /// The id of its stream (`crate::stream`).
    stream: crate::stream::StreamId,
    /// Where its `delta` entries are in the body: what its stream moves.
    left_out: LeftOut,
}

impl SignedSnapshot {
    /// The snapshot body.
    #[must_use]
    pub const fn body(&self) -> &Snapshot {
        &self.body
    }

    /// The key that signed it.
    #[must_use]
    pub const fn signer(&self) -> KeyId {
        self.signer
    }

    /// The exact received body bytes.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body_bytes
    }

    /// The signature.
    #[must_use]
    pub const fn signature(&self) -> &[u8; limits::SIGNATURE_LEN] {
        &self.signature
    }

    /// Encodes for transmission.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_signed(&self.signature, &self.body_bytes)
    }

    /// The id of its stream (`crate::stream`): what a light member asks its
    /// pieces under.
    #[must_use]
    pub const fn stream_id(&self) -> crate::stream::StreamId {
        self.stream
    }

    /// How long its stream is.
    #[must_use]
    pub fn stream_len(&self) -> usize {
        crate::stream::HEAD_FRONT.saturating_add(self.body_bytes.len())
    }

    /// At most `room` bytes of its stream from `at` on, empty from its end on:
    /// the bytes [`crate::stream::RootStream::of`] makes, cut from the body
    /// held, so serving a piece neither decodes nor copies the root.
    #[must_use]
    pub fn stream_piece(&self, at: usize, room: usize) -> Vec<u8> {
        let entries_len = self.left_out.count.saturating_mul(crate::stream::ENTRY_LEN);
        let (before, rest) = self.body_bytes.split_at(self.left_out.at.min(self.body_bytes.len()));
        let (entries, after) = rest.split_at(entries_len.min(rest.len()));
        // The head is bounded far below 64 KiB (`limits::MAX_ROOT_HEAD`).
        let head_len = u16::try_from(before.len().saturating_add(after.len()))
            .unwrap_or(u16::MAX)
            .to_be_bytes();
        let parts: [&[u8]; 5] = [&self.signature, &head_len, before, after, entries];
        let mut piece = Vec::with_capacity(room.min(self.stream_len().saturating_sub(at)));
        let mut skip = at;
        for part in parts {
            if piece.len() >= room {
                break;
            }
            let Some(rest) = part.get(skip..) else {
                skip = skip.saturating_sub(part.len());
                continue;
            };
            skip = 0;
            let take = rest.len().min(room.saturating_sub(piece.len()));
            piece.extend_from_slice(rest.get(..take).unwrap_or(rest));
        }
        piece
    }

    /// Whether two snapshots are the same attestation.
    ///
    /// Compared on the signed bytes rather than the signature, so re-signing
    /// the same content is not mistaken for a conflicting claim.
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.body_bytes == other.body_bytes
    }
}

/// Writes the wire form of a signed snapshot.
fn encode_signed(signature: &[u8; limits::SIGNATURE_LEN], body_bytes: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.map(2);
    writer.key("sig").bytes(signature);
    writer.key("body").bytes(body_bytes);
    writer.finish()
}

/// Signs a snapshot body and produces the encoded artifact.
pub fn sign_snapshot(body: &Snapshot, signer: &dyn Signer) -> Result<Vec<u8>> {
    if signer.key_id() != body.author {
        // Signing under a key the body does not name would produce a snapshot
        // that could never verify.
        return Err(Error::AuthorKeyMismatch);
    }
    let body_bytes = body.encode();
    if body_bytes.len() > limits::MAX_SNAPSHOT_SIZE {
        return Err(Error::LimitExceeded("snapshot size"));
    }
    let message = snapshot_signing_input(&body.network, &body_bytes);
    let signature_bytes = signer.sign(&message)?;
    let signature: [u8; limits::SIGNATURE_LEN] =
        signature_bytes.as_slice().try_into().map_err(|_| Error::SignatureEncoding)?;
    Ok(encode_signed(&signature, &body_bytes))
}

/// Assembles a signed snapshot from parts that need not match.
///
/// For the corpus, which must be able to build snapshots whose signature does
/// not belong to their body so that every implementation can be shown refusing
/// them.
#[must_use]
pub fn assemble_snapshot(body_bytes: &[u8], signature: &[u8; limits::SIGNATURE_LEN]) -> Vec<u8> {
    encode_signed(signature, body_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor;

    #[test]
    fn schemas_are_in_canonical_order() {
        assert!(cbor::is_canonical_schema(SNAPSHOT_SCHEMA));
        assert!(cbor::is_canonical_schema(SIGNED_SNAPSHOT_SCHEMA));
    }

    /// The tags must differ, or a signature over one kind could be made to
    /// verify as the other.
    #[test]
    fn the_snapshot_tag_differs_from_the_operation_tag() {
        assert_ne!(SNAPSHOT_DOMAIN_TAG, crate::sign::DOMAIN_TAG);
    }
}
