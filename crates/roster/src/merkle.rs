//! A compressed sparse Merkle tree over 256-bit keys.
//!
//! The roster's state is committed as one of these: every leaf sits at a key
//! that is a hash of what it names, so where a leaf goes depends on the leaf
//! alone and never on the order things were added. A node that rebuilt the
//! state from history and a node that received it as a set of leaves compute
//! the same root.
//!
//! # Compressed
//!
//! A subtree holding a single leaf *is* that leaf: it is not padded with
//! internal nodes down to depth 256. A subtree holding nothing is the empty
//! hash. So a tree of N leaves has internal nodes only where at least two
//! leaves share a prefix, and a proof is about log2(N) hashes plus the empty
//! siblings between them, which an encoding can carry as a bitmap.
//!
//! The shape is a function of the key set: inserting and removing in any
//! order lands on the same tree. Removing collapses a branch left with one
//! leaf back into that leaf, which is what keeps it so.
//!
//! # Hashing
//!
//! Leaves and branches hash under different domain-separation contexts, so a
//! branch can never be read as a leaf. A leaf commits to its key as well as
//! its value: a leaf moved to another key is another leaf.
//!
//! # Where it can run
//!
//! This module uses `core` and `alloc` only, so that the verification half can
//! be built for a microcontroller.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::sync::Arc;

/// A 32-byte hash: a key, a value's hash, or a node.
pub type Hash = [u8; 32];

/// The hash of an empty subtree.
pub const EMPTY: Hash = [0; 32];

/// The context a leaf hashes under.
const LEAF_CONTEXT: &str = "peerfectly membership tree leaf v1";

/// The context a branch hashes under.
const BRANCH_CONTEXT: &str = "peerfectly membership tree branch v1";

/// How many levels a key has.
const KEY_BITS: usize = 256;

/// The hash of a leaf holding `value` at `key`.
#[must_use]
pub fn leaf_hash(key: &Hash, value: &Hash) -> Hash {
    let mut hasher = blake3::Hasher::new_derive_key(LEAF_CONTEXT);
    hasher.update(key);
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

/// The hash of a branch over two subtrees.
#[must_use]
pub fn branch_hash(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = blake3::Hasher::new_derive_key(BRANCH_CONTEXT);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Bit `depth` of `key`, counted from the most significant bit of the first
/// byte. `false` goes left.
fn bit(key: &Hash, depth: usize) -> bool {
    let Some(byte) = depth.checked_shr(3).and_then(|index| key.get(index)) else {
        return false;
    };
    let shift = 7_u32.saturating_sub(u32::try_from(depth & 7).unwrap_or(0));
    byte.checked_shr(shift).is_some_and(|shifted| shifted & 1 == 1)
}

/// A node as a store keeps it: by its hash, holding its children's hashes
/// rather than the children.
///
/// A tree kept this way is believed only through its root. A node loaded by
/// its hash is checked to hash to it, so a walk down from a root that is
/// trusted is checked at every step, and a node the store altered is never
/// taken for the one asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// A leaf: where it sits, and what it holds.
    Leaf {
        /// Where it sits.
        key: Hash,
        /// What it holds.
        value: Hash,
    },
    /// A branch, by its two subtrees' hashes; [`EMPTY`] for an empty one.
    Branch {
        /// The subtree whose keys have this level's bit clear.
        left: Hash,
        /// The subtree whose keys have it set.
        right: Hash,
    },
}

/// How long a stored node's bytes are: a tag and two hashes.
pub const STORED_LEN: usize = 65;

impl Stored {
    /// The hash this node is kept under.
    #[must_use]
    pub fn hash(&self) -> Hash {
        match self {
            Self::Leaf { key, value } => leaf_hash(key, value),
            Self::Branch { left, right } => branch_hash(left, right),
        }
    }

    /// The node's bytes: `0` and key and value for a leaf, `1` and the two
    /// subtrees' hashes for a branch.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; STORED_LEN] {
        let (tag, first, second) = match self {
            Self::Leaf { key, value } => (0, key, value),
            Self::Branch { left, right } => (1, left, right),
        };
        let mut bytes = [0; STORED_LEN];
        let (head, rest) = bytes.split_at_mut(1);
        let (one, two) = rest.split_at_mut(32);
        head.copy_from_slice(&[tag]);
        one.copy_from_slice(first);
        two.copy_from_slice(second);
        bytes
    }

    /// Reads a node's bytes. `None` for anything [`Stored::to_bytes`] does not
    /// write.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&tag, rest) = bytes.split_first()?;
        let (first, second) = rest.split_at_checked(32)?;
        let first = Hash::try_from(first).ok()?;
        let second = Hash::try_from(second).ok()?;
        match tag {
            0 => Some(Self::Leaf { key: first, value: second }),
            1 => Some(Self::Branch { left: first, right: second }),
            _ => None,
        }
    }
}

/// Where a tree's nodes are kept when they are not in memory.
pub trait NodeSource: Send + Sync {
    /// The node kept under `hash`, if the source holds one. The tree checks
    /// that it hashes to `hash`.
    fn node(&self, hash: &Hash) -> Option<Stored>;

    /// Told when a node the source gave, or failed to give, is not the one a
    /// trusted parent names: whatever keeps the nodes was changed by someone
    /// other than the tree. The tree goes on as if the subtree were empty,
    /// which no honest tree has, so its roots stop agreeing with anyone's;
    /// what holds the source is to stop believing it.
    fn tampered(&self);
}

/// Where a tree spills the nodes it made, to load them again by hash: what lets
/// a change too large to hold in memory be made a part at a time.
pub trait NodeSink: NodeSource {
    /// Keeps these nodes, by their hashes.
    fn put_nodes(&self, nodes: &[(Hash, Stored)]);
}

/// A store read as no more than a source or a sink of nodes.
///
/// What turns an `Arc<dyn LayerStore>` into an `Arc<dyn NodeSink>`: the shared
/// pointer of a build without `std` does not turn one trait object into another
/// on stable Rust, so the store is wrapped and the wrapper made one through a
/// `Box`, the same way with `std` and without.
struct Through<S: ?Sized>(Arc<S>);

impl<S: NodeSource + ?Sized> NodeSource for Through<S> {
    fn node(&self, hash: &Hash) -> Option<Stored> {
        self.0.node(hash)
    }

    fn tampered(&self) {
        self.0.tampered();
    }
}

impl<S: NodeSink + ?Sized> NodeSink for Through<S> {
    fn put_nodes(&self, nodes: &[(Hash, Stored)]) {
        self.0.put_nodes(nodes);
    }
}

/// `store` as a source of nodes.
pub(crate) fn source_of<S: NodeSource + ?Sized + 'static>(store: Arc<S>) -> Arc<dyn NodeSource> {
    Arc::from(Box::new(Through(store)) as Box<dyn NodeSource>)
}

/// `store` as a sink of nodes.
pub(crate) fn sink_of<S: NodeSink + ?Sized + 'static>(store: Arc<S>) -> Arc<dyn NodeSink> {
    Arc::from(Box::new(Through(store)) as Box<dyn NodeSink>)
}

/// Two sources read as one: the nodes a tree spilled, then the ones it was
/// rooted in. A node neither holds is the fault of whichever should have, which
/// is not known, so both are told.
struct Spilled {
    spilled: Arc<dyn NodeSink>,
    rooted: Option<Arc<dyn NodeSource>>,
}

impl NodeSource for Spilled {
    fn node(&self, hash: &Hash) -> Option<Stored> {
        self.spilled
            .node(hash)
            .or_else(|| self.rooted.as_ref().and_then(|rooted| rooted.node(hash)))
    }

    fn tampered(&self) {
        self.spilled.tampered();
        if let Some(rooted) = &self.rooted {
            rooted.tampered();
        }
    }
}

/// One node of the tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Node {
    /// Nothing below.
    #[default]
    Empty,
    /// One leaf, standing for its whole subtree.
    Leaf {
        /// Where it sits.
        key: Hash,
        /// What it holds.
        value: Hash,
    },
    /// At least two leaves below, split at this level.
    ///
    /// The subtrees are shared, not owned: a tree is copied by reference, and a
    /// change copies only the path from the root to what changed. That is what
    /// lets every state derived from a roster keep its own tree without paying
    /// for the whole of it.
    Branch {
        /// This branch's hash, kept so that a root costs nothing to read.
        hash: Hash,
        /// The subtree whose keys have this level's bit clear.
        left: Arc<Node>,
        /// The subtree whose keys have it set.
        right: Arc<Node>,
    },
    /// A subtree left in the tree's source, known here by its hash, and
    /// loaded when a walk goes into it.
    Stored(Hash),
}

/// What a walk into stored subtrees needs: where they are, and, for a change,
/// where to note the stored nodes it replaced.
struct Lazy<'a> {
    source: Option<&'a dyn NodeSource>,
    dropped: &'a mut Vec<Hash>,
}

impl Node {
    fn hash(&self) -> Hash {
        match self {
            Self::Empty => EMPTY,
            Self::Leaf { key, value } => leaf_hash(key, value),
            Self::Branch { hash, .. } | Self::Stored(hash) => *hash,
        }
    }

    /// The subtree with this hash, as a node to be loaded when needed.
    fn stub(hash: Hash) -> Self {
        if hash == EMPTY { Self::Empty } else { Self::Stored(hash) }
    }

    /// The node kept under `hash`, checked, with its children left stored.
    fn load(hash: &Hash, source: Option<&dyn NodeSource>) -> Self {
        let Some(source) = source else { return Self::Empty };
        match source.node(hash) {
            Some(stored) if stored.hash() == *hash => match stored {
                Stored::Leaf { key, value } => Self::Leaf { key, value },
                Stored::Branch { left, right } => Self::Branch {
                    hash: *hash,
                    left: Arc::new(Self::stub(left)),
                    right: Arc::new(Self::stub(right)),
                },
            },
            _ => {
                source.tampered();
                Self::Empty
            }
        }
    }

    /// This node, loaded if it is stored, for reading.
    fn read(&self, source: Option<&dyn NodeSource>) -> Option<Self> {
        match self {
            Self::Stored(hash) => Some(Self::load(hash, source)),
            _ => None,
        }
    }

    /// This node, loaded if it is stored, to be changed: a stored node loaded
    /// for a change is replaced by what the change makes of it.
    fn open(self, lazy: &mut Lazy<'_>) -> Self {
        match self {
            Self::Stored(hash) => {
                lazy.dropped.push(hash);
                Self::load(&hash, lazy.source)
            }
            node => node,
        }
    }

    fn branch(left: Self, right: Self) -> Self {
        Self::shared(Arc::new(left), Arc::new(right))
    }

    /// A branch over two subtrees already shared.
    fn shared(left: Arc<Self>, right: Arc<Self>) -> Self {
        let hash = branch_hash(&left.hash(), &right.hash());
        Self::Branch { hash, left, right }
    }

    /// A subtree holding exactly these two leaves, rooted at `depth`.
    ///
    /// Recurses while the keys agree, so the two land at the shallowest level
    /// where they differ.
    fn two(first: (Hash, Hash), second: (Hash, Hash), depth: usize) -> Self {
        if depth >= KEY_BITS {
            // Two different keys always differ somewhere in 256 bits; equal
            // keys never reach here. Keeping the first is the harmless answer.
            return Self::Leaf { key: first.0, value: first.1 };
        }
        let first_side = bit(&first.0, depth);
        let second_side = bit(&second.0, depth);
        let first_leaf = || Self::Leaf { key: first.0, value: first.1 };
        let second_leaf = || Self::Leaf { key: second.0, value: second.1 };
        let next = depth.saturating_add(1);
        match (first_side, second_side) {
            (false, true) => Self::branch(first_leaf(), second_leaf()),
            (true, false) => Self::branch(second_leaf(), first_leaf()),
            (false, false) => Self::branch(Self::two(first, second, next), Self::Empty),
            (true, true) => Self::branch(Self::Empty, Self::two(first, second, next)),
        }
    }

    fn insert(self, key: Hash, value: Hash, depth: usize, lazy: &mut Lazy<'_>) -> Self {
        match self.open(lazy) {
            Self::Empty | Self::Stored(_) => Self::Leaf { key, value },
            Self::Leaf { key: held, value: _ } if held == key => Self::Leaf { key, value },
            Self::Leaf { key: held, value: held_value } => {
                Self::two((held, held_value), (key, value), depth)
            }
            Self::Branch { left, right, .. } => {
                let next = depth.saturating_add(1);
                // Only the side the key goes down is rebuilt; the other is kept
                // as it is, shared with every copy that holds it.
                if bit(&key, depth) {
                    let right = Arc::unwrap_or_clone(right).insert(key, value, next, lazy);
                    Self::shared(left, Arc::new(right))
                } else {
                    let left = Arc::unwrap_or_clone(left).insert(key, value, next, lazy);
                    Self::shared(Arc::new(left), right)
                }
            }
        }
    }

    /// Puts every leaf of `run`, sorted by key and without repeats, beneath
    /// this node at `depth`: each node on the way read once for all of them,
    /// rather than once for each. Where a sink is given, a subtree finished at
    /// [`RUN_SPILL_DEPTH`] goes to it, and only its hash is kept.
    fn insert_run(
        self,
        run: &[(Hash, Hash)],
        depth: usize,
        lazy: &mut Lazy<'_>,
        sink: &mut Option<Gathering<'_>>,
    ) -> Self {
        let node = match run {
            [] => return self,
            [(key, value)] => self.insert(*key, *value, depth, lazy),
            _ => match self.open(lazy) {
                Self::Empty | Self::Stored(_) => Self::build(run, depth, sink),
                Self::Leaf { key: held, value: held_value } => {
                    // The leaf held joins them, unless one of them replaces it.
                    let at = run.partition_point(|(key, _)| *key < held);
                    if run.get(at).is_some_and(|(key, _)| *key == held) {
                        Self::build(run, depth, sink)
                    } else {
                        let mut merged = Vec::with_capacity(run.len().saturating_add(1));
                        merged.extend_from_slice(run.get(..at).unwrap_or_default());
                        merged.push((held, held_value));
                        merged.extend_from_slice(run.get(at..).unwrap_or_default());
                        Self::build(&merged, depth, sink)
                    }
                }
                Self::Branch { left, right, .. } => {
                    let next = depth.saturating_add(1);
                    let (low, high) =
                        run.split_at(run.partition_point(|(key, _)| !bit(key, depth)));
                    let left = if low.is_empty() {
                        left
                    } else {
                        Arc::new(Arc::unwrap_or_clone(left).insert_run(low, next, lazy, sink))
                    };
                    let right = if high.is_empty() {
                        right
                    } else {
                        Arc::new(Arc::unwrap_or_clone(right).insert_run(high, next, lazy, sink))
                    };
                    Self::shared(left, right)
                }
            },
        };
        node.spilled_at(depth, sink)
    }

    /// The subtree holding exactly the leaves of `run`, sorted by key and
    /// without repeats, rooted at `depth`.
    fn build(run: &[(Hash, Hash)], depth: usize, sink: &mut Option<Gathering<'_>>) -> Self {
        let node = match run {
            [] => return Self::Empty,
            [(key, value)] => return Self::Leaf { key: *key, value: *value },
            [(key, value), ..] if depth >= KEY_BITS => {
                // Two keys always differ within 256 bits; as in `two`.
                return Self::Leaf { key: *key, value: *value };
            }
            _ => {
                let next = depth.saturating_add(1);
                let (low, high) = run.split_at(run.partition_point(|(key, _)| !bit(key, depth)));
                Self::branch(Self::build(low, next, sink), Self::build(high, next, sink))
            }
        };
        node.spilled_at(depth, sink)
    }

    /// This subtree as it stands at `depth`: handed to `sink` and kept by its
    /// hash where the depth is the one subtrees are spilled at.
    fn spilled_at(self, depth: usize, sink: &mut Option<Gathering<'_>>) -> Self {
        let Some(gathering) = sink.as_mut().filter(|_| depth == RUN_SPILL_DEPTH) else {
            return self;
        };
        let before = gathering.nodes.len();
        self.fresh(&mut |hash, node| gathering.nodes.push((hash, node)));
        if gathering.nodes.len() == before {
            return self;
        }
        gathering.flush_if_full();
        Self::stub(self.hash())
    }

    /// Removes `key`, collapsing any branch left holding a single leaf.
    fn remove(self, key: &Hash, depth: usize, lazy: &mut Lazy<'_>) -> Self {
        match self.open(lazy) {
            Self::Empty | Self::Stored(_) => Self::Empty,
            Self::Leaf { key: held, .. } if held == *key => Self::Empty,
            leaf @ Self::Leaf { .. } => leaf,
            Self::Branch { left, right, .. } => {
                let next = depth.saturating_add(1);
                let (left, right) = if bit(key, depth) {
                    (left, Arc::new(Arc::unwrap_or_clone(right).remove(key, next, lazy)))
                } else {
                    (Arc::new(Arc::unwrap_or_clone(left).remove(key, next, lazy)), right)
                };
                // A side left stored may be a single leaf, which must come up
                // in place of the branch: only loading it tells.
                let (left, right) = match (&*left, &*right) {
                    (Self::Empty, Self::Stored(_)) => {
                        (left, Arc::new(Arc::unwrap_or_clone(right).open(lazy)))
                    }
                    (Self::Stored(_), Self::Empty) => {
                        (Arc::new(Arc::unwrap_or_clone(left).open(lazy)), right)
                    }
                    _ => (left, right),
                };
                match (&*left, &*right) {
                    (Self::Empty, Self::Empty) => Self::Empty,
                    (Self::Empty, Self::Leaf { .. }) => Arc::unwrap_or_clone(right),
                    (Self::Leaf { .. }, Self::Empty) => Arc::unwrap_or_clone(left),
                    _ => Self::shared(left, right),
                }
            }
        }
    }

    fn get(&self, key: &Hash, depth: usize, source: Option<&dyn NodeSource>) -> Option<Hash> {
        if let Some(loaded) = self.read(source) {
            return loaded.get(key, depth, source);
        }
        match self {
            Self::Empty | Self::Stored(_) => None,
            Self::Leaf { key: held, value } => (held == key).then_some(*value),
            Self::Branch { left, right, .. } => {
                let next = depth.saturating_add(1);
                if bit(key, depth) {
                    right.get(key, next, source)
                } else {
                    left.get(key, next, source)
                }
            }
        }
    }

    /// Collects the siblings on the way to `key`, top first, if it is held.
    fn prove(
        &self,
        key: &Hash,
        depth: usize,
        siblings: &mut Vec<Option<Hash>>,
        source: Option<&dyn NodeSource>,
    ) -> bool {
        if let Some(loaded) = self.read(source) {
            return loaded.prove(key, depth, siblings, source);
        }
        match self {
            Self::Empty | Self::Stored(_) => false,
            Self::Leaf { key: held, .. } => held == key,
            Self::Branch { left, right, .. } => {
                let next = depth.saturating_add(1);
                let (towards, away) = if bit(key, depth) { (right, left) } else { (left, right) };
                let sibling = away.hash();
                siblings.push((sibling != EMPTY).then_some(sibling));
                towards.prove(key, next, siblings, source)
            }
        }
    }

    /// Walks towards `key` as [`Self::prove`] does, to where its path ends
    /// without it: `Some` with the leaf found there, if any; `None` where the
    /// key is held, or a node cannot be read.
    fn prove_absent(
        &self,
        key: &Hash,
        depth: usize,
        siblings: &mut Vec<Option<Hash>>,
        source: Option<&dyn NodeSource>,
    ) -> Option<Option<(Hash, Hash)>> {
        if let Some(loaded) = self.read(source) {
            return loaded.prove_absent(key, depth, siblings, source);
        }
        match self {
            Self::Empty => Some(None),
            Self::Stored(_) => None,
            Self::Leaf { key: held, value } => (held != key).then_some(Some((*held, *value))),
            Self::Branch { left, right, .. } => {
                let next = depth.saturating_add(1);
                let (towards, away) = if bit(key, depth) { (right, left) } else { (left, right) };
                let sibling = away.hash();
                siblings.push((sibling != EMPTY).then_some(sibling));
                towards.prove_absent(key, next, siblings, source)
            }
        }
    }

    fn count(&self, source: Option<&dyn NodeSource>) -> usize {
        if let Some(loaded) = self.read(source) {
            return loaded.count(source);
        }
        match self {
            Self::Empty | Self::Stored(_) => 0,
            Self::Leaf { .. } => 1,
            Self::Branch { left, right, .. } => {
                left.count(source).saturating_add(right.count(source))
            }
        }
    }

    /// Hands `emit` every node from here down that `present` says its keeper
    /// lacks: those held in memory, and those loaded from `source` beneath a
    /// stored one it lacks.
    fn missing(
        &self,
        source: Option<&dyn NodeSource>,
        present: &mut dyn FnMut(&Hash) -> bool,
        emit: &mut dyn FnMut(Hash, Stored),
    ) {
        match self {
            Self::Empty => {}
            Self::Stored(hash) => {
                if !present(hash) {
                    Self::load(hash, source).missing(source, present, emit);
                }
            }
            Self::Leaf { key, value } => {
                emit(self.hash(), Stored::Leaf { key: *key, value: *value });
            }
            Self::Branch { hash, left, right } => {
                emit(*hash, Stored::Branch { left: left.hash(), right: right.hash() });
                left.missing(source, present, emit);
                right.missing(source, present, emit);
            }
        }
    }

    /// Hands `emit` the hash of every node under `old`, kept in `before`, that
    /// this subtree no longer holds: a walk down both where they differ.
    fn replaced(
        &self,
        old: Hash,
        source: Option<&dyn NodeSource>,
        before: &dyn NodeSource,
        emit: &mut dyn FnMut(Hash),
    ) {
        if old == EMPTY {
            return;
        }
        let loaded = self.read(source);
        let now = loaded.as_ref().unwrap_or(self);
        if now.hash() == old {
            return;
        }
        emit(old);
        if let Some(Stored::Branch { left, right }) = before.node(&old) {
            match now {
                Self::Branch { left: now_left, right: now_right, .. } => {
                    now_left.replaced(left, source, before, emit);
                    now_right.replaced(right, source, before, emit);
                }
                _ => {
                    Self::Empty.replaced(left, source, before, emit);
                    Self::Empty.replaced(right, source, before, emit);
                }
            }
        }
    }

    /// Hands every node held in memory to `emit`, stopping at stored ones.
    fn fresh(&self, emit: &mut dyn FnMut(Hash, Stored)) {
        match self {
            Self::Empty | Self::Stored(_) => {}
            Self::Leaf { key, value } => {
                emit(self.hash(), Stored::Leaf { key: *key, value: *value });
            }
            Self::Branch { hash, left, right } => {
                emit(*hash, Stored::Branch { left: left.hash(), right: right.hash() });
                left.fresh(emit);
                right.fresh(emit);
            }
        }
    }
}

/// A proof that a value sits at a key under some root.
///
/// The siblings run from the root down to the level where the leaf stands
/// alone; `None` is an empty sibling, which an encoding carries as one bit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Each level's sibling, top first; `None` where it is empty.
    pub siblings: Vec<Option<Hash>>,
}

impl Proof {
    /// How many non-empty hashes the proof carries.
    #[must_use]
    pub fn hashes(&self) -> usize {
        self.siblings.iter().filter(|sibling| sibling.is_some()).count()
    }

    /// The root this proof leads to for `value` at `key`.
    ///
    /// `None` when the proof is longer than a key has levels, which no tree
    /// produces.
    #[must_use]
    pub fn root_for(&self, key: &Hash, value: &Hash) -> Option<Hash> {
        if self.siblings.len() > KEY_BITS {
            return None;
        }
        let mut hash = leaf_hash(key, value);
        for (depth, sibling) in self.siblings.iter().enumerate().rev() {
            let sibling = sibling.unwrap_or(EMPTY);
            hash = if bit(key, depth) {
                branch_hash(&sibling, &hash)
            } else {
                branch_hash(&hash, &sibling)
            };
        }
        Some(hash)
    }

    /// Whether `value` sits at `key` under `root`.
    #[must_use]
    pub fn verifies(&self, root: &Hash, key: &Hash, value: &Hash) -> bool {
        self.root_for(key, value).is_some_and(|computed| computed == *root)
    }

    /// Writes the proof: its depth, a bitmap of the non-empty siblings, and
    /// those siblings' hashes, top first.
    ///
    /// The bitmap has exactly one bit per level, padded to whole bytes with
    /// zeros, so a proof has one encoding.
    pub(crate) fn encode(&self, writer: &mut crate::cbor::Writer) {
        let mut bits = alloc::vec![0_u8; self.siblings.len().div_ceil(8)];
        for (level, sibling) in self.siblings.iter().enumerate() {
            if sibling.is_some()
                && let Some(byte) = level.checked_shr(3).and_then(|index| bits.get_mut(index))
            {
                let shift = 7_u32.saturating_sub(u32::try_from(level & 7).unwrap_or(0));
                *byte |= 1_u8.checked_shl(shift).unwrap_or(0);
            }
        }
        writer.map(3);
        writer.key("bits").bytes(&bits);
        writer.key("depth").u64(self.siblings.len() as u64);
        writer.key("hashes").array(self.hashes() as u64);
        for hash in self.siblings.iter().flatten() {
            writer.bytes(hash);
        }
    }

    /// Reads a proof, refusing any second spelling of one.
    pub(crate) fn decode(reader: &mut crate::cbor::Reader<'_>) -> crate::error::Result<Self> {
        use crate::error::Error;
        let mut map = reader.map(PROOF_SCHEMA)?;
        let bits = map.key("bits")?.bytes(KEY_BITS.div_ceil(8), "proof bitmap")?.to_vec();
        let depth = usize::try_from(map.key("depth")?.u64()?).map_err(|_| Error::NonCanonical)?;
        if depth > KEY_BITS || bits.len() != depth.div_ceil(8) {
            return Err(Error::NonCanonical);
        }
        let present = |level: usize| {
            level.checked_shr(3).and_then(|index| bits.get(index)).is_some_and(|byte| {
                let shift = 7_u32.saturating_sub(u32::try_from(level & 7).unwrap_or(0));
                byte.checked_shr(shift).is_some_and(|shifted| shifted & 1 == 1)
            })
        };
        // Padding bits past the depth must be zero.
        let set_bits: usize = bits.iter().map(|byte| byte.count_ones() as usize).sum();
        let counted = (0..depth).filter(|level| present(*level)).count();
        if set_bits != counted {
            return Err(Error::NonCanonical);
        }
        let reader = map.key("hashes")?;
        let count = reader.array(KEY_BITS, "proof hashes")?;
        if count != counted {
            return Err(Error::NonCanonical);
        }
        let mut hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let bytes = reader.fixed_bytes(32)?;
            let hash = Hash::try_from(bytes).map_err(|_| Error::IdentifierLength)?;
            // An empty sibling is a clear bit, never the empty hash spelled out.
            if hash == EMPTY {
                return Err(Error::NonCanonical);
            }
            hashes.push(hash);
        }
        map.finish()?;
        let mut hashes = hashes.into_iter();
        let siblings =
            (0..depth).map(|level| if present(level) { hashes.next() } else { None }).collect();
        Ok(Self { siblings })
    }
}

/// Canonical key order of an encoded proof.
pub const PROOF_SCHEMA: &[&str] = &["bits", "depth", "hashes"];

/// A proof that nothing sits at a key under some root.
///
/// The path towards the key, from the root down to where it ends: in an empty
/// subtree, or at a leaf holding another key, which in a compressed tree stands
/// where the key would. Leaves and branches hash apart and a leaf commits to its
/// key, so neither end can be the hash of a subtree holding the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Absence {
    /// Each level's sibling along the key's path, top first; `None` where it
    /// is empty.
    pub siblings: Vec<Option<Hash>>,
    /// The leaf the path ends at, its key and value; `None` for an empty
    /// subtree.
    pub end: Option<(Hash, Hash)>,
}

impl Absence {
    /// Whether nothing sits at `key` under `root`.
    #[must_use]
    pub fn verifies(&self, root: &Hash, key: &Hash) -> bool {
        if self.siblings.len() > KEY_BITS {
            return false;
        }
        let mut hash = match &self.end {
            None => EMPTY,
            Some((held, value)) => {
                // Another key, on the same path as far as the path goes.
                if held == key
                    || (0..self.siblings.len()).any(|depth| bit(held, depth) != bit(key, depth))
                {
                    return false;
                }
                leaf_hash(held, value)
            }
        };
        for (depth, sibling) in self.siblings.iter().enumerate().rev() {
            let sibling = sibling.unwrap_or(EMPTY);
            hash = if bit(key, depth) {
                branch_hash(&sibling, &hash)
            } else {
                branch_hash(&hash, &sibling)
            };
        }
        hash == *root
    }

    /// Writes it: where the path ends — nothing for an empty subtree, else the
    /// leaf's key and value — and the path, as a [`Proof`] writes its siblings.
    pub(crate) fn encode(&self, writer: &mut crate::cbor::Writer) {
        let mut end = Vec::new();
        if let Some((key, value)) = &self.end {
            end.extend_from_slice(key);
            end.extend_from_slice(value);
        }
        writer.map(2);
        writer.key("end").bytes(&end);
        writer.key("path");
        Proof { siblings: self.siblings.clone() }.encode(writer);
    }

    /// Reads one, refusing any second spelling of one.
    pub(crate) fn decode(reader: &mut crate::cbor::Reader<'_>) -> crate::error::Result<Self> {
        use crate::error::Error;
        let mut map = reader.map(ABSENCE_SCHEMA)?;
        let end = map.key("end")?.bytes(64, "absence end")?;
        let end = match end.len() {
            0 => None,
            64 => {
                let (key, value) = end.split_at(32);
                let key = Hash::try_from(key).map_err(|_| Error::IdentifierLength)?;
                let value = Hash::try_from(value).map_err(|_| Error::IdentifierLength)?;
                Some((key, value))
            }
            _ => return Err(Error::NonCanonical),
        };
        let path = Proof::decode(map.key("path")?)?;
        map.finish()?;
        Ok(Self { siblings: path.siblings, end })
    }
}

/// Canonical key order of an encoded absence.
pub const ABSENCE_SCHEMA: &[&str] = &["end", "path"];

/// A compressed sparse Merkle tree.
///
/// Held in memory, or rooted in a [`NodeSource`] and loaded as walks reach
/// into it: then only the paths a change made are in memory, and the stored
/// nodes those paths replaced are noted, so that whoever keeps the source can
/// write the change as the paths it made and the nodes it no longer needs.
#[derive(Clone, Default)]
pub struct Tree {
    root: Node,
    source: Option<Arc<dyn NodeSource>>,
    stored: Option<Hash>,
    dropped: Vec<Hash>,
    /// Where [`Tree::spill`] puts what the tree made, once told.
    sink: Option<Arc<dyn NodeSink>>,
    /// Whether `dropped` no longer says every stored node the tree's changes
    /// replaced: so once it has spilled, which stops keeping it.
    untracked: bool,
}

impl core::fmt::Debug for Tree {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tree").field("root", &self.root()).finish_non_exhaustive()
    }
}

/// Two trees are equal when their roots are: the root commits to every leaf,
/// however much of either is in memory.
impl PartialEq for Tree {
    fn eq(&self, other: &Self) -> bool {
        self.root() == other.root()
    }
}

impl Eq for Tree {}

impl Tree {
    /// An empty tree, whose root is [`EMPTY`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The tree with this root, its nodes kept in `source`.
    #[must_use]
    pub fn stored(root: Hash, source: Arc<dyn NodeSource>) -> Self {
        Self {
            root: Node::stub(root),
            source: Some(source),
            stored: Some(root),
            dropped: Vec::new(),
            sink: None,
            untracked: false,
        }
    }

    /// The root the tree was rooted at in its source, if it was: what tells
    /// two trees over one source apart once one of them has been written.
    #[must_use]
    pub const fn stored_root(&self) -> Option<Hash> {
        self.stored
    }

    fn source(&self) -> Option<&dyn NodeSource> {
        self.source.as_deref()
    }

    /// Puts `value` at `key`, replacing what was there.
    pub fn insert(&mut self, key: Hash, value: Hash) {
        let root = core::mem::take(&mut self.root);
        let mut lazy = Lazy { source: self.source.as_deref(), dropped: &mut self.dropped };
        self.root = root.insert(key, value, 0, &mut lazy);
    }

    /// Puts every leaf of `leaves`, replacing what was at each key: as many
    /// [`Tree::insert`]s, the same root, in one pass.
    ///
    /// Keys must come in increasing order, each once; leaves that do not are
    /// put one at a time instead. Each node on the way is read once for all
    /// of them, rather than once for each, which is what laying a batch of
    /// tens of thousands over a tree of a million in a store costs
    /// (`scalable-membership` 16.7). Where the tree spills
    /// ([`Tree::spill_to`]), every subtree finished goes to the sink as it is
    /// made, and the tree holds no more than a path of the change.
    pub fn insert_sorted(&mut self, leaves: &[(Hash, Hash)]) {
        if !leaves.windows(2).all(|pair| matches!(pair, [one, two] if one.0 < two.0)) {
            for (key, value) in leaves {
                self.insert(*key, *value);
            }
            return;
        }
        let root = core::mem::take(&mut self.root);
        let sink = self.sink.clone();
        let mut gathering = sink.as_deref().map(|sink| Gathering { sink, nodes: Vec::new() });
        let mut lazy = Lazy { source: self.source.as_deref(), dropped: &mut self.dropped };
        self.root = root.insert_run(leaves, 0, &mut lazy, &mut gathering);
        // Handed before anything reads them back: a subtree kept by its hash
        // is loaded from the sink.
        if let Some(gathering) = gathering.as_mut() {
            gathering.flush();
        }
        if sink.is_some() {
            // As `spill` does: what spilled no longer tracks what it replaced.
            self.dropped = Vec::new();
            self.untracked = true;
        }
    }

    /// Removes what is at `key`, if anything.
    pub fn remove(&mut self, key: &Hash) {
        let root = core::mem::take(&mut self.root);
        let mut lazy = Lazy { source: self.source.as_deref(), dropped: &mut self.dropped };
        self.root = root.remove(key, 0, &mut lazy);
    }

    /// The value at `key`, if any.
    #[must_use]
    pub fn get(&self, key: &Hash) -> Option<Hash> {
        self.root.get(key, 0, self.source())
    }

    /// The tree's root.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.root.hash()
    }

    /// How many leaves the tree holds. A stored tree is walked whole.
    #[must_use]
    pub fn len(&self) -> usize {
        self.root.count(self.source())
    }

    /// Whether the tree holds nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self.root, Node::Empty)
    }

    /// A proof that the value now at `key` is there, or `None` if nothing is.
    #[must_use]
    pub fn prove(&self, key: &Hash) -> Option<Proof> {
        let mut siblings = Vec::new();
        self.root.prove(key, 0, &mut siblings, self.source()).then_some(Proof { siblings })
    }

    /// A proof that nothing is at `key`, or `None` if something is.
    #[must_use]
    pub fn prove_absent(&self, key: &Hash) -> Option<Absence> {
        let mut siblings = Vec::new();
        let end = self.root.prove_absent(key, 0, &mut siblings, self.source())?;
        Some(Absence { siblings, end })
    }

    /// The stored nodes changes to this tree replaced, since it was rooted in
    /// its source. Some may be made again, unchanged, by the same changes:
    /// whoever writes the change removes these first and then puts every
    /// [`Tree::fresh`] node.
    ///
    /// Empty once the tree has spilled, which stops keeping them: a change of
    /// a million leaves would hold twenty million hashes. [`Tree::tracks_dropped`]
    /// says which, and [`Tree::replaced`] finds them by walking instead.
    #[must_use]
    pub fn dropped(&self) -> &[Hash] {
        &self.dropped
    }

    /// Whether [`Tree::dropped`] still says every stored node the changes
    /// replaced.
    #[must_use]
    pub const fn tracks_dropped(&self) -> bool {
        !self.untracked
    }

    /// Hands `emit` the hash of every node of the tree rooted at `old` in
    /// `before` that this tree no longer holds: what a store keeping `old`
    /// removes to hold this one instead. A walk down both trees where their
    /// hashes differ, so it costs what changed.
    pub fn replaced(&self, old: Hash, before: &dyn NodeSource, emit: &mut dyn FnMut(Hash)) {
        self.root.replaced(old, self.source(), before, emit);
    }

    /// Hands every node of the tree held in memory, and not in its source, to
    /// `emit`: for a stored tree, the paths its changes made.
    pub fn fresh(&self, emit: &mut dyn FnMut(Hash, Stored)) {
        self.root.fresh(emit);
    }

    /// Hands `emit` every node of the tree that `present` says a keeper lacks:
    /// what is in memory, and what was spilled elsewhere beneath a node the
    /// keeper does not hold. What a store writes to hold this tree, where some
    /// of it was spilled to another.
    pub fn missing(
        &self,
        present: &mut dyn FnMut(&Hash) -> bool,
        emit: &mut dyn FnMut(Hash, Stored),
    ) {
        self.root.missing(self.source(), present, emit);
    }

    /// Spills to `sink` from here on: [`Tree::spill`] puts there what the tree
    /// holds in memory, and the tree loads it back from there and from where it
    /// was rooted.
    pub fn spill_to(&mut self, sink: Arc<dyn NodeSink>) {
        let rooted = self.source.take();
        let both: Box<dyn NodeSource> = Box::new(Spilled { spilled: Arc::clone(&sink), rooted });
        let both = Arc::from(both);
        self.source = Some(both);
        self.sink = Some(sink);
    }

    /// Puts every node held in memory in the sink [`Tree::spill_to`] named,
    /// and holds the tree as its root alone. Nothing, where no sink was named.
    pub fn spill(&mut self) {
        let Some(sink) = &self.sink else { return };
        let mut nodes = Vec::new();
        self.root.fresh(&mut |hash, node| nodes.push((hash, node)));
        if nodes.is_empty() {
            return;
        }
        sink.put_nodes(&nodes);
        self.root = Node::stub(self.root.hash());
        // Kept, the stored nodes replaced would grow with every leaf laid.
        self.dropped = Vec::new();
        self.untracked = true;
    }
}

/// Builds a tree's nodes from its leaves in key order, holding no more than a
/// path of it: what writes a store of a million leaves without a million in
/// memory. Every node goes to `emit` once, and the root is what
/// [`Tree::root`] would be over the same leaves.
pub struct Builder<F: FnMut(Hash, Stored)> {
    emit: F,
    /// Subtrees not yet joined, left to right: a key in each, the level of
    /// its top branch (none for a lone leaf), and its hash there.
    open: Vec<(Hash, Option<usize>, Hash)>,
    /// Between each two neighbours in `open`, the level they split at.
    splits: Vec<usize>,
    last: Option<Hash>,
}

impl<F: FnMut(Hash, Stored)> Builder<F> {
    /// A builder handing its nodes to `emit`.
    pub const fn new(emit: F) -> Self {
        Self { emit, open: Vec::new(), splits: Vec::new(), last: None }
    }

    /// Adds a leaf. Keys must come in increasing order: a key that does not
    /// is refused, and `false` returned.
    pub fn push(&mut self, key: Hash, value: Hash) -> bool {
        if self.last.is_some_and(|last| last >= key) {
            return false;
        }
        let leaf = Stored::Leaf { key, value };
        let hash = leaf.hash();
        (self.emit)(hash, leaf);
        if let Some(last) = self.last {
            // Sorted keys: the level the new leaf splits from the one before
            // is shallower than any split still open to its right of it.
            let split = common_prefix(&last, &key);
            while self.splits.last().is_some_and(|open| *open > split) {
                self.join_top();
            }
            self.splits.push(split);
        }
        self.open.push((key, None, hash));
        self.last = Some(key);
        true
    }

    /// The root over every leaf pushed.
    pub fn finish(mut self) -> Hash {
        while !self.splits.is_empty() {
            self.join_top();
        }
        match self.open.pop() {
            None => EMPTY,
            Some(top) => self.lifted(top, 0),
        }
    }

    /// Joins the two rightmost open subtrees at the level they split at.
    fn join_top(&mut self) {
        let (Some(split), Some(right), Some(left)) =
            (self.splits.pop(), self.open.pop(), self.open.pop())
        else {
            return;
        };
        let below = split.saturating_add(1);
        let left_hash = self.lifted(left, below);
        let right_hash = self.lifted(right, below);
        let branch = Stored::Branch { left: left_hash, right: right_hash };
        let hash = branch.hash();
        (self.emit)(hash, branch);
        self.open.push((left.0, Some(split), hash));
    }

    /// A subtree's hash seen from level `to`: the branches with one empty
    /// side between there and its top. A lone leaf stands at any level.
    fn lifted(&mut self, (key, top, hash): (Hash, Option<usize>, Hash), to: usize) -> Hash {
        let Some(top) = top else { return hash };
        let mut hash = hash;
        for level in (to..top).rev() {
            let branch = if bit(&key, level) {
                Stored::Branch { left: EMPTY, right: hash }
            } else {
                Stored::Branch { left: hash, right: EMPTY }
            };
            hash = branch.hash();
            (self.emit)(hash, branch);
        }
        hash
    }
}

/// The level [`Tree::insert_sorted`] spills its finished subtrees at, where
/// the tree has a sink: 256 subtrees, each out of memory once made.
const RUN_SPILL_DEPTH: usize = 8;

/// How many spilled nodes are gathered before the sink is handed them: each
/// handing is a write a store commits, so they are few and large, and what
/// waits is bounded, some 7 MB.
const SPILL_GATHERED: usize = 1 << 16;

/// The nodes spilled subtrees made, waiting to be handed to the sink at once.
struct Gathering<'a> {
    sink: &'a dyn NodeSink,
    nodes: Vec<(Hash, Stored)>,
}

impl Gathering<'_> {
    fn flush_if_full(&mut self) {
        if self.nodes.len() >= SPILL_GATHERED {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.nodes.is_empty() {
            self.sink.put_nodes(&self.nodes);
            self.nodes.clear();
        }
    }
}

/// How many leading bits two keys share.
fn common_prefix(first: &Hash, second: &Hash) -> usize {
    let mut shared = 0_usize;
    for (one, two) in first.iter().zip(second) {
        let differ = one ^ two;
        if differ != 0 {
            return shared.saturating_add(differ.leading_zeros() as usize);
        }
        shared = shared.saturating_add(8);
    }
    shared
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

    use super::*;
    use proptest::prelude::*;

    fn key(n: u32) -> Hash {
        *blake3::hash(&n.to_be_bytes()).as_bytes()
    }

    fn value(n: u32) -> Hash {
        *blake3::hash(&(n ^ 0xdead_beef).to_be_bytes()).as_bytes()
    }

    #[test]
    fn an_empty_tree_has_the_empty_root() {
        let tree = Tree::new();
        assert_eq!(tree.root(), EMPTY);
        assert!(tree.is_empty());
        assert_eq!(tree.prove(&key(1)), None);
    }

    #[test]
    fn a_single_leaf_is_the_root_and_proves_with_no_siblings() {
        let mut tree = Tree::new();
        tree.insert(key(1), value(1));
        assert_eq!(tree.root(), leaf_hash(&key(1), &value(1)));
        let proof = tree.prove(&key(1)).unwrap();
        assert!(proof.siblings.is_empty());
        assert!(proof.verifies(&tree.root(), &key(1), &value(1)));
    }

    #[test]
    fn every_leaf_proves_and_an_altered_one_does_not() {
        let mut tree = Tree::new();
        for n in 0..200 {
            tree.insert(key(n), value(n));
        }
        let root = tree.root();
        for n in 0..200 {
            let proof = tree.prove(&key(n)).unwrap();
            assert!(proof.verifies(&root, &key(n), &value(n)), "leaf {n}");
            assert!(!proof.verifies(&root, &key(n), &value(n + 1)), "altered value {n}");
            assert!(!proof.verifies(&root, &key(n + 1000), &value(n)), "moved leaf {n}");
        }
    }

    #[test]
    fn a_removed_leaf_no_longer_proves() {
        let mut tree = Tree::new();
        for n in 0..50 {
            tree.insert(key(n), value(n));
        }
        let old = tree.prove(&key(7)).unwrap();
        tree.remove(&key(7));
        assert_eq!(tree.prove(&key(7)), None);
        assert!(!old.verifies(&tree.root(), &key(7), &value(7)));
        assert_eq!(tree.len(), 49);
    }

    #[test]
    fn replacing_a_value_changes_the_root_and_proves_the_new_one() {
        let mut tree = Tree::new();
        for n in 0..20 {
            tree.insert(key(n), value(n));
        }
        let before = tree.root();
        tree.insert(key(3), value(99));
        assert_ne!(tree.root(), before);
        assert_eq!(tree.len(), 20);
        let proof = tree.prove(&key(3)).unwrap();
        assert!(proof.verifies(&tree.root(), &key(3), &value(99)));
        assert!(!proof.verifies(&tree.root(), &key(3), &value(3)));
    }

    #[test]
    fn a_proof_is_about_the_logarithm_of_the_leaf_count() {
        let mut tree = Tree::new();
        for n in 0..65_536 {
            tree.insert(key(n), value(n));
        }
        let longest = (0..65_536).map(|n| tree.prove(&key(n)).unwrap().hashes()).max().unwrap();
        // log2(65536) = 16; random keys put a few leaves some levels deeper.
        assert!(longest <= 40, "longest proof carried {longest} hashes");
    }

    fn encoded(proof: &Proof) -> Vec<u8> {
        let mut writer = crate::cbor::Writer::new();
        proof.encode(&mut writer);
        writer.finish()
    }

    fn decoded(bytes: &[u8]) -> crate::error::Result<Proof> {
        let mut reader = crate::cbor::Reader::new(bytes);
        let proof = Proof::decode(&mut reader)?;
        reader.finish()?;
        Ok(proof)
    }

    #[test]
    fn a_proof_round_trips_through_its_encoding() {
        assert!(crate::cbor::is_canonical_schema(PROOF_SCHEMA));
        let mut tree = Tree::new();
        for n in 0..300 {
            tree.insert(key(n), value(n));
        }
        for n in [0, 17, 299] {
            let proof = tree.prove(&key(n)).unwrap();
            let bytes = encoded(&proof);
            assert_eq!(decoded(&bytes).unwrap(), proof);
            assert!(bytes.len() < 40 * 33, "about one hash per level: {} bytes", bytes.len());
        }
        let alone = Proof { siblings: vec![] };
        assert_eq!(decoded(&encoded(&alone)).unwrap(), alone);
    }

    #[test]
    fn a_proof_with_padding_bits_set_is_refused() {
        let mut writer = crate::cbor::Writer::new();
        writer.map(3);
        writer.key("bits").bytes(&[0b0000_0001]);
        writer.key("depth").u64(3);
        writer.key("hashes").array(1);
        writer.bytes(&[7; 32]);
        assert_eq!(decoded(&writer.finish()), Err(crate::error::Error::NonCanonical));
    }

    #[test]
    fn a_proof_longer_than_a_key_is_refused() {
        let proof = Proof { siblings: vec![None; KEY_BITS + 1] };
        assert_eq!(proof.root_for(&key(1), &value(1)), None);
    }

    fn absence_bytes(absence: &Absence) -> Vec<u8> {
        let mut writer = crate::cbor::Writer::new();
        absence.encode(&mut writer);
        writer.finish()
    }

    fn absence_read(bytes: &[u8]) -> crate::error::Result<Absence> {
        let mut reader = crate::cbor::Reader::new(bytes);
        let absence = Absence::decode(&mut reader)?;
        reader.finish()?;
        Ok(absence)
    }

    /// Every key not in the tree proves absent, through an empty subtree or
    /// another leaf, and its proof says nothing about any key that is there.
    #[test]
    fn every_key_not_held_proves_absent_and_no_held_key_does() {
        let mut tree = Tree::new();
        for n in 0..200 {
            tree.insert(key(n), value(n));
        }
        let root = tree.root();
        let (mut empty, mut leaf) = (0, 0);
        for n in 200..1200 {
            let absence = tree.prove_absent(&key(n)).unwrap();
            assert!(absence.verifies(&root, &key(n)), "key {n}");
            if absence.end.is_some() {
                leaf += 1
            } else {
                empty += 1
            }
            for held in [0, 17, 199] {
                assert!(!absence.verifies(&root, &key(held)), "{n}'s proof says {held} is absent");
            }
            assert_eq!(absence_read(&absence_bytes(&absence)).unwrap(), absence);
        }
        assert!(empty > 0 && leaf > 0, "both ends met: {empty} empty, {leaf} at a leaf");
        for n in 0..200 {
            assert_eq!(tree.prove_absent(&key(n)), None, "held key {n}");
        }
    }

    /// The absence of a key that is there cannot be made up: not by a leaf's
    /// own proof ending at itself, not by another leaf put on its path, not by
    /// an empty end, and not under another root.
    #[test]
    fn an_absence_cannot_be_forged_for_a_held_key() {
        let mut tree = Tree::new();
        for n in 0..64 {
            tree.insert(key(n), value(n));
        }
        let root = tree.root();
        for n in 0..64 {
            let proof = tree.prove(&key(n)).unwrap();
            let itself =
                Absence { siblings: proof.siblings.clone(), end: Some((key(n), value(n))) };
            assert!(!itself.verifies(&root, &key(n)), "its own leaf as the end");
            let empty = Absence { siblings: proof.siblings.clone(), end: None };
            assert!(!empty.verifies(&root, &key(n)), "an empty end where it stands");
            let other =
                Absence { siblings: proof.siblings.clone(), end: Some((key(n + 1), value(n))) };
            assert!(!other.verifies(&root, &key(n)), "another leaf where it stands");
        }
        let absence = tree.prove_absent(&key(500)).unwrap();
        tree.insert(key(500), value(500));
        assert!(!absence.verifies(&tree.root(), &key(500)), "a proof from before it was added");
    }

    /// The end leaf must lie on the key's path: one elsewhere is refused even
    /// before any hash is compared.
    #[test]
    fn an_absence_ending_off_the_path_is_refused() {
        let mut tree = Tree::new();
        for n in 0..64 {
            tree.insert(key(n), value(n));
        }
        let root = tree.root();
        let target = (64..)
            .map(key)
            .find(|k| tree.prove_absent(k).is_some_and(|a| a.end.is_some()))
            .unwrap();
        let mut absence = tree.prove_absent(&target).unwrap();
        let (held, held_value) = absence.end.unwrap();
        let mut moved = held;
        moved[0] ^= 0x80;
        absence.end = Some((moved, held_value));
        assert!(!absence.verifies(&root, &target));
    }

    #[test]
    fn an_empty_tree_proves_every_key_absent() {
        let tree = Tree::new();
        let absence = tree.prove_absent(&key(1)).unwrap();
        assert_eq!(absence, Absence { siblings: vec![], end: None });
        assert!(absence.verifies(&EMPTY, &key(1)));
        assert!(!absence.verifies(&leaf_hash(&key(2), &value(2)), &key(1)));
    }

    #[test]
    fn an_absence_spelled_another_way_is_refused() {
        assert!(crate::cbor::is_canonical_schema(ABSENCE_SCHEMA));
        let mut writer = crate::cbor::Writer::new();
        writer.map(2);
        writer.key("end").bytes(&[1; 32]);
        writer.key("path");
        Proof { siblings: vec![] }.encode(&mut writer);
        assert_eq!(absence_read(&writer.finish()), Err(crate::error::Error::NonCanonical));
        let long = Absence { siblings: vec![None; KEY_BITS + 1], end: None };
        assert!(!long.verifies(&EMPTY, &key(1)));
    }

    proptest! {
        #[test]
        fn the_root_depends_on_the_set_and_not_the_order(
            mut keys in proptest::collection::vec(0u32..5000, 1..120),
            seed in any::<u64>(),
        ) {
            keys.sort_unstable();
            keys.dedup();
            let mut forward = Tree::new();
            for n in &keys {
                forward.insert(key(*n), value(*n));
            }
            // A different order, chosen by the seed.
            let mut shuffled = keys.clone();
            let len = shuffled.len();
            for index in 0..len {
                let other = (seed.wrapping_mul(index as u64 + 1) % len as u64) as usize;
                shuffled.swap(index, other);
            }
            let mut backward = Tree::new();
            for n in &shuffled {
                backward.insert(key(*n), value(*n));
            }
            prop_assert_eq!(forward.root(), backward.root());
            prop_assert_eq!(&forward, &backward);
        }

        #[test]
        fn removing_what_was_added_returns_the_tree_it_was(
            mut base in proptest::collection::vec(0u32..5000, 0..80),
            mut extra in proptest::collection::vec(5000u32..10000, 1..40),
        ) {
            base.sort_unstable();
            base.dedup();
            extra.sort_unstable();
            extra.dedup();
            let mut tree = Tree::new();
            for n in &base {
                tree.insert(key(*n), value(*n));
            }
            let before = tree.clone();
            for n in &extra {
                tree.insert(key(*n), value(*n));
            }
            for n in extra.iter().rev() {
                tree.remove(&key(*n));
            }
            prop_assert_eq!(tree.root(), before.root());
            prop_assert_eq!(tree, before);
        }
    }

    /// Nodes kept in a map, as a store would keep them, counting how often a
    /// node was not what it was asked for.
    #[derive(Default)]
    struct Kept {
        nodes: std::sync::Mutex<std::collections::BTreeMap<Hash, Stored>>,
        tampered: std::sync::atomic::AtomicUsize,
    }

    impl NodeSource for Kept {
        fn node(&self, hash: &Hash) -> Option<Stored> {
            self.nodes.lock().unwrap().get(hash).copied()
        }

        fn tampered(&self) {
            self.tampered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Kept {
        /// A store of the tree over these leaves, built a leaf at a time.
        fn built(leaves: &[u32]) -> (Arc<Self>, Hash) {
            let kept = Arc::new(Self::default());
            let mut sorted: Vec<(Hash, Hash)> =
                leaves.iter().map(|n| (key(*n), value(*n))).collect();
            sorted.sort_unstable();
            sorted.dedup_by_key(|(key, _)| *key);
            let mut builder = Builder::new(|hash, node| {
                kept.nodes.lock().unwrap().insert(hash, node);
            });
            for (key, value) in sorted {
                assert!(builder.push(key, value));
            }
            let root = builder.finish();
            (kept, root)
        }

        /// Writes a changed tree as a store does: what it replaced out, then
        /// what it made in.
        fn write(&self, tree: &Tree) {
            let mut nodes = self.nodes.lock().unwrap();
            for hash in tree.dropped() {
                nodes.remove(hash);
            }
            tree.fresh(&mut |hash, node| {
                nodes.insert(hash, node);
            });
        }

        /// The hashes of every node reachable from `root`.
        fn reachable(&self, root: Hash) -> std::collections::BTreeSet<Hash> {
            let nodes = self.nodes.lock().unwrap();
            let mut seen = std::collections::BTreeSet::new();
            let mut walk = vec![root];
            while let Some(hash) = walk.pop() {
                if hash == EMPTY || !seen.insert(hash) {
                    continue;
                }
                if let Some(Stored::Branch { left, right }) = nodes.get(&hash) {
                    walk.push(*left);
                    walk.push(*right);
                }
            }
            seen
        }
    }

    /// A sink keeping what it is handed in `Kept`, counting the calls.
    struct Sunk {
        kept: Arc<Kept>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl NodeSource for Sunk {
        fn node(&self, hash: &Hash) -> Option<Stored> {
            self.kept.node(hash)
        }

        fn tampered(&self) {
            self.kept.tampered();
        }
    }

    impl NodeSink for Sunk {
        fn put_nodes(&self, nodes: &[(Hash, Stored)]) {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut held = self.kept.nodes.lock().unwrap();
            for (hash, node) in nodes {
                held.insert(*hash, *node);
            }
        }
    }

    fn sorted_leaves(numbers: &[u32]) -> Vec<(Hash, Hash)> {
        let mut leaves: Vec<(Hash, Hash)> =
            numbers.iter().map(|n| (key(*n), value(n.wrapping_mul(7)))).collect();
        leaves.sort_unstable();
        leaves.dedup_by_key(|(key, _)| *key);
        leaves
    }

    proptest! {
        /// Leaves put in one pass make the root as many inserts do: over an
        /// empty tree, over a tree in memory holding some of the same keys
        /// with other values, and over a stored tree spilling to a sink.
        #[test]
        fn leaves_put_in_one_pass_make_the_root_inserts_make(
            held in proptest::collection::vec(0_u32..3_000, 0..400),
            laid in proptest::collection::vec(0_u32..3_000, 0..400),
        ) {
            let leaves = sorted_leaves(&laid);
            let mut one_by_one = Tree::new();
            for n in &held {
                one_by_one.insert(key(*n), value(*n));
            }
            let mut in_one_pass = one_by_one.clone();
            for (key, value) in &leaves {
                one_by_one.insert(*key, *value);
            }
            in_one_pass.insert_sorted(&leaves);
            prop_assert_eq!(in_one_pass.root(), one_by_one.root());

            let (kept, root) = Kept::built(&held);
            let sink = Arc::new(Sunk { kept: Arc::clone(&kept), calls: Default::default() });
            let mut stored = Tree::stored(root, kept.clone());
            stored.spill_to(sink.clone());
            stored.insert_sorted(&leaves);
            stored.spill();
            prop_assert_eq!(stored.root(), one_by_one.root());
            for (key, value) in &leaves {
                prop_assert_eq!(stored.get(key), Some(*value));
            }
            prop_assert_eq!(kept.tampered.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    /// Leaves out of order are put one at a time: the same root still.
    #[test]
    fn leaves_out_of_order_are_put_one_at_a_time() {
        let mut leaves = sorted_leaves(&(0..50).collect::<Vec<_>>());
        leaves.reverse();
        let mut tree = Tree::new();
        tree.insert_sorted(&leaves);
        let mut expected = Tree::new();
        for (key, value) in &leaves {
            expected.insert(*key, *value);
        }
        assert_eq!(tree.root(), expected.root());
    }

    /// Laid over a stored tree, a large run is written a subtree at a time:
    /// no more calls than there are subtrees at the depth spilled at, however
    /// many leaves.
    #[test]
    fn a_run_spills_a_subtree_at_a_time() {
        let (kept, root) = Kept::built(&(0..20_000).collect::<Vec<_>>());
        let sink = Arc::new(Sunk { kept: Arc::clone(&kept), calls: Default::default() });
        let mut tree = Tree::stored(root, kept.clone());
        tree.spill_to(sink.clone());
        tree.insert_sorted(&sorted_leaves(&(20_000..40_000).collect::<Vec<_>>()));
        let calls = sink.calls.load(std::sync::atomic::Ordering::SeqCst);
        assert!(calls <= 2, "a few large writes, not one a subtree: {calls} calls");
        tree.spill();
        assert_eq!(tree.get(&key(39_999)), Some(value(39_999_u32.wrapping_mul(7))));
        assert_eq!(tree.get(&key(5)), Some(value(5)));
    }

    #[test]
    fn a_builder_refuses_keys_out_of_order() {
        let mut builder = Builder::new(|_, _| {});
        let (low, high) = if key(1) < key(2) { (key(1), key(2)) } else { (key(2), key(1)) };
        assert!(builder.push(high, value(1)));
        assert!(!builder.push(low, value(2)), "a lower key");
        assert!(!builder.push(high, value(3)), "the same key");
    }

    #[test]
    fn an_altered_node_is_caught_on_the_way_down() {
        let leaves: Vec<u32> = (0..200).collect();
        let (kept, root) = Kept::built(&leaves);
        let tree = Tree::stored(root, kept.clone());
        assert_eq!(tree.get(&key(7)), Some(value(7)));
        assert_eq!(kept.tampered.load(std::sync::atomic::Ordering::SeqCst), 0);

        // The leaf of 7 swapped for one holding another value, kept under the
        // same hash: the store says it is the node asked for, and it is not.
        let leaf_hash = leaf_hash(&key(7), &value(7));
        kept.nodes.lock().unwrap().insert(leaf_hash, Stored::Leaf { key: key(7), value: value(8) });
        assert_eq!(tree.get(&key(7)), None, "not believed");
        assert_eq!(tree.prove(&key(7)), None);
        assert!(kept.tampered.load(std::sync::atomic::Ordering::SeqCst) > 0, "and reported");
    }

    proptest! {
        #[test]
        fn a_built_tree_is_the_tree_of_its_leaves(
            leaves in proptest::collection::vec(any::<u32>(), 0..300),
        ) {
            let mut tree = Tree::new();
            for n in &leaves {
                tree.insert(key(*n), value(*n));
            }
            let (kept, root) = Kept::built(&leaves);
            prop_assert_eq!(root, tree.root());

            // The nodes it wrote are the tree's, all of them and no more.
            let mut nodes = std::collections::BTreeMap::new();
            tree.fresh(&mut |hash, node| {
                nodes.insert(hash, node);
            });
            prop_assert_eq!(&*kept.nodes.lock().unwrap(), &nodes);

            let stored = Tree::stored(root, kept.clone());
            prop_assert_eq!(stored.len(), tree.len());
            for n in &leaves {
                prop_assert_eq!(stored.get(&key(*n)), Some(value(*n)));
                prop_assert_eq!(stored.prove(&key(*n)), tree.prove(&key(*n)));
            }
            prop_assert_eq!(kept.tampered.load(std::sync::atomic::Ordering::SeqCst), 0);
        }

        #[test]
        fn a_stored_tree_changes_as_one_in_memory_and_writes_only_what_it_reaches(
            base in proptest::collection::vec(0u32..400, 0..200),
            changes in proptest::collection::vec((any::<bool>(), 0u32..500, 0u32..3), 0..60),
        ) {
            let (kept, root) = Kept::built(&base);
            let mut stored = Tree::stored(root, kept.clone());
            let mut memory = Tree::new();
            for n in &base {
                memory.insert(key(*n), value(*n));
            }
            for (insert, n, salt) in &changes {
                if *insert {
                    stored.insert(key(*n), value(n ^ salt));
                    memory.insert(key(*n), value(n ^ salt));
                } else {
                    stored.remove(&key(*n));
                    memory.remove(&key(*n));
                }
                prop_assert_eq!(stored.root(), memory.root());
            }

            kept.write(&stored);
            let written = Tree::stored(stored.root(), kept.clone());
            prop_assert_eq!(written.len(), memory.len());
            prop_assert_eq!(
                kept.nodes.lock().unwrap().keys().copied().collect::<std::collections::BTreeSet<_>>(),
                kept.reachable(stored.root()),
                "no node left behind, none missing"
            );
            prop_assert_eq!(kept.tampered.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }
}
