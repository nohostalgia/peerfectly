//! The access policy: who may open connections towards whom
//! (`access-control`).
//!
//! # Leaves, by destination group
//!
//! The policy is a set of **leaves**, one per destination group. A leaf holds
//! the entries that allow members to open connections towards devices in that
//! group. It is split this way because **the receiver decides**: a device needs
//! the leaves of its own groups and nothing else, so a light member holds a
//! handful of them whatever the size of the network, and two admins changing
//! the leaves of two groups at once both take effect.
//!
//! The leaves form a tree of their own, a compressed sparse Merkle tree
//! positioned by destination group, and the network's `policy` parameter
//! carries its root. A member holding the parameters — a board included —
//! holds 32 bytes of policy and checks any leaf it is handed against them.
//!
//! # Two forms
//!
//! [`Policy`] is either the leaves themselves, as a full member holds them, or
//! their root alone, as a light member holds it (`Policy::pruned`). Both make
//! the same parameter leaf and the same state root, and compare equal.
//!
//! # Matching
//!
//! An entry matches an opener when its `from` is `*` or one of the opener's
//! groups, and for each key in its `same` both ends carry a group with that key
//! and the same value. What it allows is its ports: all of them when it names
//! none. [`Allowance`] is what every matching entry of the leaves governing the
//! receiver allows together, computed once per peer and judged per opening.
//!
//! The leaves governing a device are those of its groups and the leaf of `*`,
//! whose entries allow openings towards every device ([`governing`]). Both ends
//! are judged by their groups as `leaf::judged_groups` reads them: an admin's
//! include `admin`, whatever its leaf carries.
//!
//! # Where it can run
//!
//! `core` and `alloc` only: a board compiles its own leaves with this module,
//! in the compact form [`CompactEntry`], and keeps them in its store within the
//! room it declared ([`held`]).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cbor::{Reader, Writer};
use crate::error::{Error, Result};
use crate::leaf::{Group, value_of};
use crate::limits;
use crate::merkle::{self, Hash, Proof};

pub mod held;
pub use held::{
    COMPUTER_ROOM, LeafVerifier, MemoryStore, POLICY_ROOM, Piece, PolicyStore, READ_BLOCK,
    STORE_LEAF_HEAD, StoreKey, Taken, Taking, allowance_from, entry_bytes, leaf_absence,
    leaf_entries, leaf_head, policy_room, room_capability, split_entries,
};

/// The context a policy leaf's position is derived under.
const POSITION_CONTEXT: &str = "peerfectly policy position v1";

/// The context a policy leaf's bytes are hashed under.
const VALUE_CONTEXT: &str = "peerfectly policy leaf v1";

/// The context a name is hashed under for a board's compact form.
const COMPACT_NAME_CONTEXT: &str = "peerfectly policy compact name v1";

/// Canonical key order of an entry. `dst` is reserved for subnet routers and
/// refused in decoding until they exist.
pub const ENTRY_SCHEMA: &[&str] = &["dst", "from", "same", "ports"];

/// The keys of an entry that may be absent: only the reserved one, which is
/// always absent in this version.
pub const ENTRY_OPTIONAL: &[&str] = &["dst"];

/// Canonical key order of a port range.
pub const RANGE_SCHEMA: &[&str] = &["last", "first", "proto"];

/// Canonical key order of a leaf in the full form.
pub const LEAF_ITEM_SCHEMA: &[&str] = &["group", "entries"];

/// Canonical key order of a `set_policy` body.
pub const CHANGE_SCHEMA: &[&str] = &["leaves"];

/// Canonical key order of the policy as the parameters carry it: exactly one
/// of the two.
pub const POLICY_SCHEMA: &[&str] = &["root", "leaves"];

/// The source every member matches.
pub const EVERYONE: &str = "*";

/// The protocol a port range is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// Both TCP and UDP.
    Any,
}

impl Proto {
    /// The protocol's encoded name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Any => "any",
        }
    }

    /// Reads a protocol name, refusing any other.
    ///
    /// # Errors
    ///
    /// For a name other than `tcp`, `udp` or `any`.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "any" => Ok(Self::Any),
            _ => Err(Error::InvalidValue("port protocol")),
        }
    }
}

/// Ports `first` to `last`, both included, on one protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    /// The protocol.
    pub proto: Proto,
    /// The first port.
    pub first: u16,
    /// The last port, at least the first.
    pub last: u16,
}

impl PortRange {
    /// A range, refusing one that ends before it starts or starts at port 0.
    ///
    /// # Errors
    ///
    /// When `last` is below `first`, or `first` is zero.
    pub fn new(proto: Proto, first: u16, last: u16) -> Result<Self> {
        if first == 0 || last < first {
            return Err(Error::InvalidValue("port range"));
        }
        Ok(Self { proto, first, last })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.map(3);
        writer.key("last").u64(u64::from(self.last));
        writer.key("first").u64(u64::from(self.first));
        writer.key("proto").str(self.proto.as_str());
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut map = reader.map(RANGE_SCHEMA)?;
        let last = port(map.key("last")?.u64()?)?;
        let first = port(map.key("first")?.u64()?)?;
        let proto = Proto::parse(map.key("proto")?.str(limits::MAX_MAP_KEY_LEN, "protocol")?)?;
        map.finish()?;
        Self::new(proto, first, last)
    }
}

impl core::str::FromStr for PortRange {
    type Err = Error;

    /// Reads `tcp 1883`, `udp 5000-5010` or `any 53`.
    fn from_str(text: &str) -> Result<Self> {
        let (proto, ports) =
            text.trim().split_once(' ').ok_or(Error::InvalidValue("port range"))?;
        let proto = Proto::parse(proto.trim())?;
        let (first, last) = match ports.trim().split_once('-') {
            Some((first, last)) => (first.trim(), last.trim()),
            None => (ports.trim(), ports.trim()),
        };
        let first = first.parse().map_err(|_| Error::InvalidValue("port range"))?;
        let last = last.parse().map_err(|_| Error::InvalidValue("port range"))?;
        Self::new(proto, first, last)
    }
}

impl core::fmt::Display for PortRange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.first == self.last {
            write!(f, "{} {}", self.proto.as_str(), self.first)
        } else {
            write!(f, "{} {}-{}", self.proto.as_str(), self.first, self.last)
        }
    }
}

/// A port number read from the wire.
fn port(value: u64) -> Result<u16> {
    u16::try_from(value).map_err(|_| Error::InvalidValue("port"))
}

/// Who an entry lets open: every member, or the members of one group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// `*`: every member.
    Everyone,
    /// The members of a group.
    Group(Group),
}

impl Source {
    /// The source's spelling: `*` or the group's name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Everyone => EVERYONE,
            Self::Group(group) => group.as_str(),
        }
    }

    /// Reads `*` or a group's name.
    ///
    /// # Errors
    ///
    /// When the text is neither.
    pub fn parse(text: &str) -> Result<Self> {
        if text == EVERYONE { Ok(Self::Everyone) } else { Group::new(text).map(Self::Group) }
    }

    /// Whether a member carrying `groups` is this source.
    #[must_use]
    pub fn matches(&self, groups: &[Group]) -> bool {
        match self {
            Self::Everyone => true,
            Self::Group(group) => groups.contains(group),
        }
    }
}

/// One entry of a leaf: who may open towards the leaf's group, and on what.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    /// Who may open.
    pub from: Source,
    /// Keys both ends must carry with the same value, sorted, without repeats.
    pub same: Vec<String>,
    /// The ranges allowed, sorted, without repeats. None is every protocol and
    /// every port.
    pub ports: Vec<PortRange>,
}

impl Entry {
    /// An entry, sorting `same` and `ports` and refusing repeats and excess.
    ///
    /// # Errors
    ///
    /// When a key in `same` is not a group key's spelling, or either list
    /// repeats an item or exceeds its bound.
    pub fn new(from: Source, mut same: Vec<String>, mut ports: Vec<PortRange>) -> Result<Self> {
        if same.len() > limits::MAX_SAME_KEYS {
            return Err(Error::LimitExceeded("same keys"));
        }
        if ports.len() > limits::MAX_PORT_RANGES {
            return Err(Error::LimitExceeded("port ranges"));
        }
        for key in &same {
            // A key is spelled as a plain group name is.
            if key.contains(':') || Group::new(key.as_str()).is_err() {
                return Err(Error::InvalidValue("same key"));
            }
        }
        same.sort();
        ports.sort();
        if !strictly_ascending(&same) {
            return Err(Error::InvalidValue("repeated same key"));
        }
        if !strictly_ascending(&ports) {
            return Err(Error::InvalidValue("repeated port range"));
        }
        Ok(Self { from, same, ports })
    }

    /// Whether this entry matches an opener carrying `opener` towards a
    /// receiver carrying `receiver`.
    #[must_use]
    pub fn matches(&self, opener: &[Group], receiver: &[Group]) -> bool {
        self.from.matches(opener)
            && self.same.iter().all(|key| {
                matches!(
                    (value_of(opener, key), value_of(receiver, key)),
                    (Some(theirs), Some(ours)) if theirs == ours
                )
            })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.map(3);
        writer.key("from").str(self.from.as_str());
        writer.key("same").array(self.same.len() as u64);
        for key in &self.same {
            writer.str(key);
        }
        writer.key("ports").array(self.ports.len() as u64);
        for range in &self.ports {
            range.encode(writer);
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut map = reader.map_with_optional(ENTRY_SCHEMA, ENTRY_OPTIONAL)?;
        if map.optional_key("dst")?.is_some() {
            return Err(Error::InvalidValue("destination ranges are not supported yet"));
        }
        let from = Source::parse(map.key("from")?.str(limits::MAX_GROUP_LEN, "entry source")?)?;
        let value = map.key("same")?;
        let count = value.array(limits::MAX_SAME_KEYS, "same keys")?;
        let mut same = Vec::with_capacity(count);
        for _ in 0..count {
            same.push(String::from(value.str(limits::MAX_GROUP_LEN, "same key")?));
        }
        let value = map.key("ports")?;
        let count = value.array(limits::MAX_PORT_RANGES, "port ranges")?;
        let mut ports = Vec::with_capacity(count);
        for _ in 0..count {
            ports.push(PortRange::decode(value)?);
        }
        map.finish()?;
        if !strictly_ascending(&same) || !strictly_ascending(&ports) {
            return Err(Error::NonCanonical);
        }
        Self::new(from, same, ports)
    }
}

/// The entries of one destination group: who may open towards its members.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicyLeaf {
    entries: Vec<Entry>,
}

impl PolicyLeaf {
    /// A leaf, sorting its entries and refusing none, repeats and excess.
    ///
    /// # Errors
    ///
    /// When there is no entry — no entry is no leaf — or too many, or one
    /// repeated.
    pub fn new(mut entries: Vec<Entry>) -> Result<Self> {
        if entries.is_empty() {
            return Err(Error::InvalidValue("a policy leaf with no entry is no leaf"));
        }
        if entries.len() > limits::MAX_POLICY_ENTRIES {
            return Err(Error::LimitExceeded("policy entries"));
        }
        entries.sort();
        if !strictly_ascending(&entries) {
            return Err(Error::InvalidValue("repeated policy entry"));
        }
        Ok(Self { entries })
    }

    /// The entries, sorted.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Where the leaf of `group` sits in the policy tree.
    #[must_use]
    pub fn position(group: &Group) -> Hash {
        blake3::derive_key(POSITION_CONTEXT, group.as_str().as_bytes())
    }

    /// The hash the policy tree holds for this leaf.
    #[must_use]
    pub fn value_hash(&self) -> Hash {
        blake3::derive_key(VALUE_CONTEXT, &self.to_bytes())
    }

    /// The leaf's canonical bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.finish()
    }

    /// Reads a leaf from its canonical bytes, refusing anything else.
    ///
    /// # Errors
    ///
    /// When the bytes are not one canonical leaf.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(input);
        let leaf = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(leaf)
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.array(self.entries.len() as u64);
        for entry in &self.entries {
            entry.encode(writer);
        }
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        Self::decode_optional(reader)?
            .ok_or(Error::InvalidValue("a policy leaf with no entry is no leaf"))
    }

    /// Writes `leaf`'s entries, or none for no leaf: how a `set_policy` says
    /// what it sets.
    pub(crate) fn encode_optional(leaf: Option<&Self>, writer: &mut Writer) {
        match leaf {
            Some(leaf) => leaf.encode(writer),
            None => {
                writer.array(0);
            }
        }
    }

    /// Reads entries, `None` for none.
    pub(crate) fn decode_optional(reader: &mut Reader<'_>) -> Result<Option<Self>> {
        let count = reader.array(limits::MAX_POLICY_ENTRIES, "policy entries")?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(Entry::decode(reader)?);
        }
        if entries.is_empty() {
            return Ok(None);
        }
        if !strictly_ascending(&entries) {
            return Err(Error::NonCanonical);
        }
        Self::new(entries).map(Some)
    }
}

/// A network's policy: its leaves, or their root alone.
///
/// Equal when the roots are: the two forms of one policy are one policy.
#[derive(Debug, Clone)]
pub struct Policy {
    root: Hash,
    leaves: Option<BTreeMap<Group, PolicyLeaf>>,
}

impl PartialEq for Policy {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root
    }
}

impl Eq for Policy {}

impl Policy {
    /// The policy made of `leaves`; `None` for no leaf, which is no policy.
    #[must_use]
    pub fn of(leaves: BTreeMap<Group, PolicyLeaf>) -> Option<Self> {
        if leaves.is_empty() {
            return None;
        }
        let root = tree_of(&leaves).root();
        Some(Self { root, leaves: Some(leaves) })
    }

    /// A policy known by its root alone, as a light member holds it.
    #[must_use]
    pub const fn from_root(root: Hash) -> Self {
        Self { root, leaves: None }
    }

    /// The root of the policy tree: what the `policy` parameter carries.
    #[must_use]
    pub const fn root(&self) -> Hash {
        self.root
    }

    /// The leaves, where this is the full form.
    #[must_use]
    pub const fn leaves(&self) -> Option<&BTreeMap<Group, PolicyLeaf>> {
        self.leaves.as_ref()
    }

    /// The leaf of `group`, where this is the full form and it has one.
    #[must_use]
    pub fn leaf(&self, group: &Group) -> Option<&PolicyLeaf> {
        self.leaves.as_ref()?.get(group)
    }

    /// This policy with the leaf of `group` set to `leaf`, or removed for
    /// `None`; `None` when no leaf is left. Starting from the root alone is
    /// starting from nothing known, so it needs the full form.
    ///
    /// # Errors
    ///
    /// When this policy is known by its root alone, or the change would leave
    /// more leaves than [`limits::MAX_POLICY_LEAVES`].
    pub fn with(
        this: Option<&Self>,
        group: Group,
        leaf: Option<PolicyLeaf>,
    ) -> Result<Option<Self>> {
        let mut leaves = match this {
            None => BTreeMap::new(),
            Some(policy) => policy.leaves.clone().ok_or(Error::InvalidValue("a pruned policy"))?,
        };
        match leaf {
            Some(leaf) => {
                leaves.insert(group, leaf);
            }
            None => {
                leaves.remove(&group);
            }
        }
        if leaves.len() > limits::MAX_POLICY_LEAVES {
            return Err(Error::LimitExceeded("policy leaves"));
        }
        Ok(Self::of(leaves))
    }

    /// The same policy known by its root alone: what a light member is handed.
    #[must_use]
    pub const fn pruned(&self) -> Self {
        Self::from_root(self.root)
    }

    /// The proof of `group`'s leaf against the root, where this is the full
    /// form and the leaf exists.
    #[must_use]
    pub fn prove(&self, group: &Group) -> Option<Proof> {
        let leaves = self.leaves.as_ref()?;
        leaves.contains_key(group).then(|| tree_of(leaves).prove(&PolicyLeaf::position(group)))?
    }

    /// The proof that `group` has no leaf, where this is the full form and it
    /// has none.
    #[must_use]
    pub fn prove_absent(&self, group: &Group) -> Option<merkle::Absence> {
        let leaves = self.leaves.as_ref()?;
        if leaves.contains_key(group) {
            return None;
        }
        tree_of(leaves).prove_absent(&PolicyLeaf::position(group))
    }

    /// Whether `leaf` is `group`'s leaf under this policy's root, by `proof`.
    #[must_use]
    pub fn verifies(&self, group: &Group, leaf: &PolicyLeaf, proof: &Proof) -> bool {
        proof.verifies(&self.root, &PolicyLeaf::position(group), &leaf.value_hash())
    }

    /// Writes the policy as the parameters carry it: the leaves, or the root.
    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.map(1);
        match &self.leaves {
            None => {
                writer.key("root").bytes(&self.root);
            }
            Some(leaves) => {
                writer.key("leaves").array(leaves.len() as u64);
                for (group, leaf) in leaves {
                    writer.map(2);
                    writer.key("group").str(group.as_str());
                    writer.key("entries");
                    leaf.encode(writer);
                }
            }
        }
    }

    /// Reads a policy as the parameters carry it.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut map = reader.map_with_optional(POLICY_SCHEMA, POLICY_SCHEMA)?;
        let root = match map.optional_key("root")? {
            Some(value) => {
                Some(Hash::try_from(value.fixed_bytes(32)?).map_err(|_| Error::IdentifierLength)?)
            }
            None => None,
        };
        let leaves = match map.optional_key("leaves")? {
            Some(value) => {
                let count = value.array(limits::MAX_POLICY_LEAVES, "policy leaves")?;
                let mut leaves = BTreeMap::new();
                let mut last: Option<Group> = None;
                for _ in 0..count {
                    let mut item = value.map(LEAF_ITEM_SCHEMA)?;
                    let group = Group::destination(
                        item.key("group")?.str(limits::MAX_GROUP_LEN, "group name length")?,
                    )?;
                    let leaf = PolicyLeaf::decode(item.key("entries")?)?;
                    item.finish()?;
                    if last.as_ref().is_some_and(|previous| *previous >= group) {
                        return Err(Error::NonCanonical);
                    }
                    last = Some(group.clone());
                    leaves.insert(group, leaf);
                }
                Some(leaves)
            }
            None => None,
        };
        map.finish()?;
        match (root, leaves) {
            (Some(root), None) => Ok(Self::from_root(root)),
            // No leaf is no policy, which is the key left out.
            (None, Some(leaves)) => Self::of(leaves).ok_or(Error::NonCanonical),
            _ => Err(Error::InvalidValue("a policy is its root or its leaves")),
        }
    }
}

/// One leaf with its destination, as bytes: how a leaf travels on its own,
/// in a state transfer or a light member's footing.
#[must_use]
pub fn item_bytes(group: &Group, leaf: &PolicyLeaf) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.map(2);
    writer.key("group").str(group.as_str());
    writer.key("entries");
    leaf.encode(&mut writer);
    writer.finish()
}

/// Reads one leaf with its destination from [`item_bytes`].
///
/// # Errors
///
/// When the bytes are not one canonical item.
pub fn item_from_bytes(input: &[u8]) -> Result<(Group, PolicyLeaf)> {
    let mut reader = Reader::new(input);
    let mut item = reader.map(LEAF_ITEM_SCHEMA)?;
    let group =
        Group::destination(item.key("group")?.str(limits::MAX_GROUP_LEN, "group name length")?)?;
    let leaf = PolicyLeaf::decode(item.key("entries")?)?;
    item.finish()?;
    reader.finish()?;
    Ok((group, leaf))
}

/// What one `set_policy` operation sets: the leaves of one or more destination
/// groups, each to its entries or, with none, removed. Sorted by group, each
/// group once.
///
/// Several in one act so that one signature — one PIN, one confirmation —
/// covers a policy applied whole; each leaf still resolves on its own, so two
/// admins changing different groups at once both take effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyChange {
    leaves: Vec<(Group, Option<PolicyLeaf>)>,
}

impl PolicyChange {
    /// A change, sorted by group, refusing none and a group named twice.
    ///
    /// # Errors
    ///
    /// When `leaves` is empty, names a group twice, or exceeds
    /// [`limits::MAX_POLICY_LEAVES`].
    pub fn new(mut leaves: Vec<(Group, Option<PolicyLeaf>)>) -> Result<Self> {
        if leaves.is_empty() {
            return Err(Error::InvalidValue("a policy change that changes nothing"));
        }
        if leaves.len() > limits::MAX_POLICY_LEAVES {
            return Err(Error::LimitExceeded("policy leaves"));
        }
        leaves.sort_by(|(first, _), (second, _)| first.cmp(second));
        if leaves.windows(2).any(|pair| matches!(pair, [(a, _), (b, _)] if a == b)) {
            return Err(Error::InvalidValue("a policy change naming a group twice"));
        }
        Ok(Self { leaves })
    }

    /// A change of one group's leaf.
    #[must_use]
    pub fn one(group: Group, leaf: Option<PolicyLeaf>) -> Self {
        Self { leaves: alloc::vec![(group, leaf)] }
    }

    /// The leaves it sets, by group: `None` removes one.
    #[must_use]
    pub fn leaves(&self) -> &[(Group, Option<PolicyLeaf>)] {
        &self.leaves
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.map(1);
        writer.key("leaves").array(self.leaves.len() as u64);
        for (group, leaf) in &self.leaves {
            writer.map(2);
            writer.key("group").str(group.as_str());
            writer.key("entries");
            PolicyLeaf::encode_optional(leaf.as_ref(), writer);
        }
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut map = reader.map(CHANGE_SCHEMA)?;
        let value = map.key("leaves")?;
        let count = value.array(limits::MAX_POLICY_LEAVES, "policy leaves")?;
        let mut leaves = Vec::with_capacity(count);
        for _ in 0..count {
            let mut item = value.map(LEAF_ITEM_SCHEMA)?;
            let group = Group::destination(
                item.key("group")?.str(limits::MAX_GROUP_LEN, "group name length")?,
            )?;
            let leaf = PolicyLeaf::decode_optional(item.key("entries")?)?;
            item.finish()?;
            leaves.push((group, leaf));
        }
        map.finish()?;
        if leaves.windows(2).any(|pair| matches!(pair, [(a, _), (b, _)] if a >= b)) {
            return Err(Error::NonCanonical);
        }
        Self::new(leaves)
    }
}

/// The destinations whose leaves govern a device judged by `groups`: each of
/// them, and `*`.
#[must_use]
pub fn governing(groups: &[Group]) -> Vec<Group> {
    let mut destinations = groups.to_vec();
    destinations.push(Group::everyone());
    destinations
}

/// The policy tree over `leaves`.
fn tree_of(leaves: &BTreeMap<Group, PolicyLeaf>) -> merkle::Tree {
    let mut tree = merkle::Tree::new();
    for (group, leaf) in leaves {
        tree.insert(PolicyLeaf::position(group), leaf.value_hash());
    }
    tree
}

/// Whether every item is greater than the one before it.
fn strictly_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| matches!(pair, [first, second] if first < second))
}

/// What a receiver allows one peer to open towards it: the sum of every
/// matching entry of the receiver's own leaves.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allowance {
    /// Every protocol and every port: a matching entry named no ports.
    pub all: bool,
    /// Some entry matched, on whatever ports: an echo request passes.
    pub any: bool,
    /// TCP port ranges, sorted and merged.
    pub tcp: Vec<(u16, u16)>,
    /// UDP port ranges, sorted and merged.
    pub udp: Vec<(u16, u16)>,
}

impl Allowance {
    /// Everything: what a network without a policy allows.
    #[must_use]
    pub const fn everything() -> Self {
        Self { all: true, any: true, tcp: Vec::new(), udp: Vec::new() }
    }

    /// What the entries of `leaves` — the receiver's own — allow an opener
    /// carrying `opener`, towards a receiver carrying `receiver`.
    #[must_use]
    pub fn compile<'a>(
        leaves: impl IntoIterator<Item = &'a PolicyLeaf>,
        opener: &[Group],
        receiver: &[Group],
    ) -> Self {
        let mut allowance = Self::default();
        for leaf in leaves {
            for entry in &leaf.entries {
                if entry.matches(opener, receiver) {
                    allowance.add(&entry.ports);
                }
            }
        }
        allowance.merge();
        allowance
    }

    /// Adds what one matching entry allows.
    fn add(&mut self, ports: &[PortRange]) {
        self.any = true;
        if ports.is_empty() {
            self.all = true;
        }
        for range in ports {
            if matches!(range.proto, Proto::Tcp | Proto::Any) {
                self.tcp.push((range.first, range.last));
            }
            if matches!(range.proto, Proto::Udp | Proto::Any) {
                self.udp.push((range.first, range.last));
            }
        }
    }

    /// Sorts and merges overlapping or adjacent ranges.
    fn merge(&mut self) {
        merge_ranges(&mut self.tcp);
        merge_ranges(&mut self.udp);
    }

    /// Whether a TCP opening to `port` is allowed.
    #[must_use]
    pub fn tcp(&self, port: u16) -> bool {
        self.all || holds(&self.tcp, port)
    }

    /// Whether a UDP datagram to `port` is allowed.
    #[must_use]
    pub fn udp(&self, port: u16) -> bool {
        self.all || holds(&self.udp, port)
    }

    /// Whether an echo request is allowed: any entry matched.
    #[must_use]
    pub const fn echo(&self) -> bool {
        self.all || self.any
    }

    /// Whether a protocol other than TCP, UDP and ICMP echo is allowed: only by
    /// an entry naming no ports.
    #[must_use]
    pub const fn other(&self) -> bool {
        self.all
    }

    /// Whether nothing at all is allowed.
    #[must_use]
    pub const fn is_nothing(&self) -> bool {
        !self.all && !self.any
    }
}

/// Sorts `ranges` and merges those that overlap or touch.
fn merge_ranges(ranges: &mut Vec<(u16, u16)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for &(first, last) in ranges.iter() {
        match merged.last_mut() {
            Some((_, end)) if first <= end.saturating_add(1) => *end = (*end).max(last),
            _ => merged.push((first, last)),
        }
    }
    *ranges = merged;
}

/// Whether `port` is in one of the sorted, merged `ranges`.
fn holds(ranges: &[(u16, u16)], port: u16) -> bool {
    let index = ranges.partition_point(|&(_, last)| last < port);
    ranges.get(index).is_some_and(|&(first, _)| first <= port)
}

/// A name as a board keeps it: eight bytes of its hash.
#[must_use]
pub fn compact_name(name: &str) -> [u8; 8] {
    let hash = blake3::derive_key(COMPACT_NAME_CONTEXT, name.as_bytes());
    let mut out = [0_u8; 8];
    for (slot, byte) in out.iter_mut().zip(hash.iter()) {
        *slot = *byte;
    }
    out
}

/// One entry as a board keeps it: names as eight-byte hashes.
///
/// Two names chosen by admins hashing alike is the only way two groups could be
/// confused here, and an admin can grant anything anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactEntry {
    /// The source's hash; `None` for `*`.
    pub from: Option<[u8; 8]>,
    /// The hashes of the keys in `same`.
    pub same: Vec<[u8; 8]>,
    /// The ranges.
    pub ports: Vec<PortRange>,
}

/// A leaf as a board keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompactLeaf {
    /// Its entries.
    pub entries: Vec<CompactEntry>,
}

/// Bytes one compact entry takes, before its keys and ranges: the source and
/// the flags and counts beside it.
const COMPACT_ENTRY_BYTES: usize = 12;

/// Bytes one key in `same` takes in the compact form.
const COMPACT_KEY_BYTES: usize = 8;

/// Bytes one port range takes in the compact form.
const COMPACT_RANGE_BYTES: usize = 5;

impl CompactLeaf {
    /// The compact form of `leaf`.
    #[must_use]
    pub fn of(leaf: &PolicyLeaf) -> Self {
        let entries = leaf
            .entries
            .iter()
            .map(|entry| CompactEntry {
                from: match &entry.from {
                    Source::Everyone => None,
                    Source::Group(group) => Some(compact_name(group.as_str())),
                },
                same: entry.same.iter().map(|key| compact_name(key)).collect(),
                ports: entry.ports.clone(),
            })
            .collect();
        Self { entries }
    }

    /// The bytes this form takes in a store, its head included: the same count
    /// on every device, so an admin's device judges a member's room as the
    /// member will.
    #[must_use]
    pub fn size(&self) -> usize {
        self.entries.iter().map(CompactEntry::size).fold(STORE_LEAF_HEAD, usize::saturating_add)
    }

    /// What these entries — the receiver's own — allow an opener carrying
    /// `opener`, towards a receiver carrying `receiver`. The same answer as
    /// [`Allowance::compile`] over the full leaf.
    pub fn allow(&self, allowance: &mut Allowance, opener: &[Group], receiver: &[Group]) {
        for entry in &self.entries {
            let from = match entry.from {
                None => true,
                Some(hash) => opener.iter().any(|group| compact_name(group.as_str()) == hash),
            };
            let same = entry.same.iter().all(|key| {
                let theirs = opener.iter().find(|group| key_hash_is(group, key));
                let ours = receiver.iter().find(|group| key_hash_is(group, key));
                matches!((theirs, ours), (Some(theirs), Some(ours)) if theirs.value() == ours.value())
            });
            if from && same {
                allowance.add(&entry.ports);
            }
        }
        allowance.merge();
    }
}

/// Whether `group` is a `key:value` group whose key hashes to `key`.
fn key_hash_is(group: &Group, key: &[u8; 8]) -> bool {
    group.key().is_some_and(|name| compact_name(name) == *key)
}

/// The bytes a light member judged by `groups` would hold of `policy` in its
/// store: the compact form of each leaf governing it, `*`'s included, with
/// their heads.
#[must_use]
pub fn light_size(policy: &Policy, groups: &[Group]) -> usize {
    governing(groups)
        .iter()
        .filter_map(|group| policy.leaf(group))
        .map(|leaf| CompactLeaf::of(leaf).size())
        .fold(0_usize, usize::saturating_add)
}

#[cfg(test)]
mod tests;
