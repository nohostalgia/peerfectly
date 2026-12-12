//! What a light member holds of the policy, and how it takes it in pieces
//! (`access-control` D16).
//!
//! # The store
//!
//! A light member keeps the compact leaves of the destinations governing it in
//! a [`PolicyStore`]: a flash partition on a board, a file on a desktop or a
//! phone, memory in tests ([`MemoryStore`]). The store holds one set in use and
//! writes the next one beside it, so a set is replaced whole or not at all, and
//! it records what the set in use was proved against ([`StoreKey`]). After a
//! restart the set is used where that key is still the member's.
//!
//! A set is a sequence of leaves, each its head ([`STORE_LEAF_HEAD`] bytes: the
//! destination's compact name and its number of entries) and its entries
//! ([`CompactEntry::size`] bytes each). A peer's [`Allowance`] is computed by
//! reading the set one entry at a time ([`allowance_from`]), so what a light
//! member holds in memory is that peer's ranges, never its leaves. The set is
//! read from the store [`READ_BLOCK`] bytes at a time, and the names an entry
//! is matched against are hashed once for the whole set: on a C3, reading each
//! field on its own and hashing each name for each entry took 53 ms a peer
//! over 15 KB (`access-control` 8.4).
//!
//! # Taking a leaf in pieces
//!
//! A full member hands a leaf as its head — its number of entries and its proof
//! in the policy tree ([`leaf_head`]) — and then its entries, each as its own
//! canonical bytes, as many as fit one message ([`leaf_entries`]). A
//! [`LeafVerifier`] hashes them as they come, in the order the leaf's own bytes
//! hold them, so the hash it ends with is the leaf's, and turns each into its
//! compact form at once. A leaf is believed only when every entry came and the
//! hash proves against the root: until then nothing of it is in use.
//!
//! A destination with no leaf is handed as the proof that the policy tree holds
//! nothing at its position ([`leaf_absence`]). Believed without one, any member
//! could keep a board from every opening the policy allows it, and the board
//! would hold that empty set until the policy changed.
//!
//! # The room
//!
//! What a store holds is bounded by its room, which the member declared when it
//! was admitted (the capability `policy_room:<bytes>`, [`policy_room`]), and
//! which an admin's device compares with [`super::light_size`] before signing.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::cbor::{Reader, Writer};
use crate::error::{Error, Result};
use crate::leaf::Group;
use crate::limits;
use crate::merkle::{Absence, Hash, Proof};
use crate::types::Capability;

use super::{
    Allowance, CompactEntry, Entry, PolicyLeaf, PortRange, Proto, Source, VALUE_CONTEXT,
    compact_name, strictly_ascending,
};

/// The bytes a leaf's head takes in a store: its destination's compact name
/// and its number of entries.
pub const STORE_LEAF_HEAD: usize = 10;

/// The bytes read from a store at once while its set is walked: a read from
/// flash costs about the same for a few bytes as for a few hundred.
pub const READ_BLOCK: usize = 256;

/// The capability a member declares its room by: `policy_room:<bytes>`.
pub const POLICY_ROOM: &str = "policy_room";

/// The room a desktop or a phone declares: far more than any policy governing
/// one device takes.
pub const COMPUTER_ROOM: usize = 4 * 1024 * 1024;

/// The context the destinations a set is of are hashed under.
///
/// v2 since a destination's absence is proved: a set taken under v1 may have
/// believed one that was not, and no store uses it again.
const DESTINATIONS_CONTEXT: &str = "peerfectly policy destinations v2";

/// The room a member declared among its capabilities; none is 0.
#[must_use]
pub fn policy_room(capabilities: &[Capability]) -> usize {
    capabilities
        .iter()
        .find_map(|capability| {
            let (name, value) = capability.as_str().split_once(':')?;
            (name == POLICY_ROOM).then(|| value.parse::<usize>().ok()).flatten()
        })
        .unwrap_or(0)
}

/// The capability declaring `room`.
///
/// # Errors
///
/// Never in practice: the text is far shorter than a capability may be.
pub fn room_capability(room: usize) -> Result<Capability> {
    Capability::new(alloc::format!("{POLICY_ROOM}:{room}"))
}

/// What a set of leaves was proved against: the policy root, and the
/// destinations it holds the leaves of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreKey {
    /// The policy root.
    pub root: Hash,
    /// The hash of the destinations' names, sorted.
    pub destinations: Hash,
}

impl StoreKey {
    /// The key of a set proved against `root`, of `destinations`' leaves.
    #[must_use]
    pub fn new(root: Hash, destinations: &[Group]) -> Self {
        let mut names: Vec<&str> = destinations.iter().map(Group::as_str).collect();
        names.sort_unstable();
        names.dedup();
        let mut hasher = blake3::Hasher::new_derive_key(DESTINATIONS_CONTEXT);
        for name in names {
            hasher.update(&u64::try_from(name.len()).unwrap_or(u64::MAX).to_be_bytes());
            hasher.update(name.as_bytes());
        }
        Self { root, destinations: *hasher.finalize().as_bytes() }
    }

    /// Its bytes: the root, then the destinations' hash.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0_u8; 64];
        out[..32].copy_from_slice(&self.root);
        out[32..].copy_from_slice(&self.destinations);
        out
    }

    /// Read back from [`Self::to_bytes`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        let mut root = [0_u8; 32];
        let mut destinations = [0_u8; 32];
        root.copy_from_slice(&bytes[..32]);
        destinations.copy_from_slice(&bytes[32..]);
        Self { root, destinations }
    }
}

/// Where a light member keeps its compact leaves: one set in use, and the
/// next written beside it.
pub trait PolicyStore: core::fmt::Debug {
    /// The bytes a set may take, leaf heads included.
    fn room(&self) -> usize;
    /// What the set in use was proved against; `None` with none in use.
    fn held(&self) -> Option<StoreKey>;
    /// The bytes of the set in use.
    fn len(&self) -> usize;
    /// Whether no set is in use, or it is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Fills `out` from the set in use, at `offset`. Whether it could.
    fn read(&mut self, offset: usize, out: &mut [u8]) -> bool;
    /// Starts writing a new set beside the one in use, dropping any begun.
    /// Whether it could.
    fn begin(&mut self) -> bool;
    /// Appends to the set being written. Whether it could: not past the room.
    fn append(&mut self, bytes: &[u8]) -> bool;
    /// Makes the set written the one in use, under `key`. Whether it could;
    /// if not, the set in use is the one before.
    fn commit(&mut self, key: StoreKey) -> bool;
    /// A piece of the set being written, as a full member handed it: a store
    /// that keeps those rather than its compact form — a computer's, which
    /// proves them again when it starts — takes note. Nothing by default.
    fn received(&mut self, _piece: Piece<'_>) {}
}

/// A piece of a leaf, as a full member hands it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece<'a> {
    /// The destination has no leaf, and the proof of it ([`leaf_absence`]).
    NoLeaf(&'a Group, &'a [u8]),
    /// The head of the destination's leaf ([`leaf_head`]).
    Head(&'a Group, &'a [u8]),
    /// Entries of the leaf whose head came last ([`leaf_entries`]).
    Entries(&'a [u8]),
}

/// A set of leaves being taken in pieces, into a store: what to ask next, and
/// what each piece makes of it. The same steps whether the pieces come from a
/// full member, one answer at a time, or from a computer's own file again.
#[derive(Debug, Clone)]
pub struct Taking {
    key: StoreKey,
    destinations: Vec<Group>,
    next: usize,
    leaf: Option<LeafVerifier>,
    size: usize,
}

impl Taking {
    /// Starts taking the leaves of `destinations` under `key` into `store`,
    /// beside the set in use.
    ///
    /// # Errors
    ///
    /// [`Taken::Unkept`] where the store cannot begin a set.
    pub fn new(
        store: &mut dyn PolicyStore,
        key: StoreKey,
        destinations: Vec<Group>,
    ) -> core::result::Result<Self, Taken> {
        if !store.begin() {
            return Err(Taken::Unkept);
        }
        Ok(Self { key, destinations, next: 0, leaf: None, size: 0 })
    }

    /// What it is taken under.
    #[must_use]
    pub const fn key(&self) -> StoreKey {
        self.key
    }

    /// What to ask next: a destination's head (`None`), or the entries of
    /// the leaf whose head came, from the one given on. `None` once every
    /// leaf came: then [`Self::finish`].
    #[must_use]
    pub fn next_ask(&self) -> Option<(Group, Option<u16>)> {
        match &self.leaf {
            Some(leaf) => {
                let from = u16::try_from(leaf.seen()).unwrap_or(u16::MAX.saturating_sub(1));
                Some((leaf.group().clone(), Some(from)))
            }
            None => self.destinations.get(self.next).map(|group| (group.clone(), None)),
        }
    }

    /// Takes the answer to [`Self::next_ask`].
    ///
    /// # Errors
    ///
    /// What became of the leaves where this piece ends the taking: one that
    /// does not prove, past the room, or a store that cannot keep it.
    pub fn take(
        &mut self,
        store: &mut dyn PolicyStore,
        piece: Piece<'_>,
    ) -> core::result::Result<(), Taken> {
        let room = store.room();
        let asked = self.next_ask().ok_or(Taken::Unproved)?;
        match (piece, asked) {
            (Piece::NoLeaf(group, absence), (asked, None)) if *group == asked => {
                if !absent(&self.key.root, group, absence) {
                    return Err(Taken::Unproved);
                }
                store.received(piece);
                self.next = self.next.saturating_add(1);
                Ok(())
            }
            (Piece::Head(group, head), (asked, None)) if *group == asked => {
                let leaf = LeafVerifier::new(asked, head).map_err(|_| Taken::Unproved)?;
                self.size = self.size.saturating_add(STORE_LEAF_HEAD);
                if self.size > room {
                    return Err(Taken::OverRoom { room });
                }
                if !store.append(&leaf.store_head()) {
                    return Err(Taken::Unkept);
                }
                store.received(piece);
                self.next = self.next.saturating_add(1);
                self.leaf = Some(leaf);
                Ok(())
            }
            (Piece::Entries(bytes), (_, Some(_))) => {
                let leaf = self.leaf.as_mut().ok_or(Taken::Unproved)?;
                let entries = split_entries(bytes).ok_or(Taken::Unproved)?;
                if entries.is_empty() {
                    return Err(Taken::Unproved);
                }
                for entry in entries {
                    let compact = leaf.entry(entry).map_err(|_| Taken::Unproved)?;
                    self.size = self.size.saturating_add(compact.size());
                    if self.size > room {
                        return Err(Taken::OverRoom { room });
                    }
                    if !store.append(&compact.to_bytes()) {
                        return Err(Taken::Unkept);
                    }
                }
                store.received(piece);
                if leaf.remaining() == 0 {
                    if !leaf.proves(&self.key.root) {
                        return Err(Taken::Unproved);
                    }
                    self.leaf = None;
                }
                Ok(())
            }
            _ => Err(Taken::Unproved),
        }
    }

    /// Ends the taking once every leaf came: the store holds them from now
    /// on. What became of them.
    #[must_use]
    pub fn finish(self, store: &mut dyn PolicyStore) -> Taken {
        if self.next_ask().is_some() {
            return Taken::Unproved;
        }
        if store.commit(self.key) {
            Taken::Held { size: self.size, room: store.room() }
        } else {
            Taken::Unkept
        }
    }
}

/// A store in memory: every test's, and a computer's that keeps it in a file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryStore {
    room: usize,
    in_use: Option<(StoreKey, Vec<u8>)>,
    writing: Option<Vec<u8>>,
}

impl MemoryStore {
    /// An empty store of `room` bytes.
    #[must_use]
    pub const fn new(room: usize) -> Self {
        Self { room, in_use: None, writing: None }
    }

    /// The set in use and its key, to keep in a file.
    #[must_use]
    pub fn in_use(&self) -> Option<(&StoreKey, &[u8])> {
        self.in_use.as_ref().map(|(key, bytes)| (key, bytes.as_slice()))
    }

    /// A store of `room` bytes holding `bytes` under `key`, as kept; `None`
    /// where they do not fit the room or do not read as leaves.
    #[must_use]
    pub fn holding(room: usize, key: StoreKey, bytes: Vec<u8>) -> Option<Self> {
        if bytes.len() > room || !well_formed(&bytes) {
            return None;
        }
        Some(Self { room, in_use: Some((key, bytes)), writing: None })
    }
}

impl PolicyStore for MemoryStore {
    fn room(&self) -> usize {
        self.room
    }

    fn held(&self) -> Option<StoreKey> {
        self.in_use.as_ref().map(|(key, _)| *key)
    }

    fn len(&self) -> usize {
        self.in_use.as_ref().map_or(0, |(_, bytes)| bytes.len())
    }

    fn read(&mut self, offset: usize, out: &mut [u8]) -> bool {
        let Some((_, bytes)) = &self.in_use else { return false };
        let Some(end) = offset.checked_add(out.len()) else { return false };
        bytes.get(offset..end).is_some_and(|slice| {
            out.copy_from_slice(slice);
            true
        })
    }

    fn begin(&mut self) -> bool {
        self.writing = Some(Vec::new());
        true
    }

    fn append(&mut self, bytes: &[u8]) -> bool {
        let Some(writing) = &mut self.writing else { return false };
        if writing.len().saturating_add(bytes.len()) > self.room
            || writing.try_reserve_exact(bytes.len()).is_err()
        {
            return false;
        }
        writing.extend_from_slice(bytes);
        true
    }

    fn commit(&mut self, key: StoreKey) -> bool {
        let Some(writing) = self.writing.take() else { return false };
        self.in_use = Some((key, writing));
        true
    }
}

/// Whether `bytes` read as a set of leaves to their end.
#[must_use]
pub fn well_formed(bytes: &[u8]) -> bool {
    let mut store = MemoryStore { room: bytes.len(), in_use: None, writing: None };
    store.in_use = Some((StoreKey { root: [0; 32], destinations: [0; 32] }, bytes.to_vec()));
    walk(&mut store, |_| {}).is_some()
}

/// The protocol's byte in a compact range.
const fn proto_byte(proto: Proto) -> u8 {
    match proto {
        Proto::Tcp => 0,
        Proto::Udp => 1,
        Proto::Any => 2,
    }
}

/// The protocol a compact range's byte names.
const fn proto_of(byte: u8) -> Option<Proto> {
    match byte {
        0 => Some(Proto::Tcp),
        1 => Some(Proto::Udp),
        2 => Some(Proto::Any),
        _ => None,
    }
}

impl CompactEntry {
    /// The bytes it takes in a store, as an admin's device counts them.
    #[must_use]
    pub fn size(&self) -> usize {
        super::COMPACT_ENTRY_BYTES
            .saturating_add(self.same.len().saturating_mul(super::COMPACT_KEY_BYTES))
            .saturating_add(self.ports.len().saturating_mul(super::COMPACT_RANGE_BYTES))
    }

    /// Its bytes in a store: a flag, the source's hash, the counts, a spare
    /// byte; the keys' hashes; each range as its protocol, first and last port.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size());
        out.push(u8::from(self.from.is_some()));
        out.extend_from_slice(&self.from.unwrap_or_default());
        out.push(u8::try_from(self.same.len()).unwrap_or(u8::MAX));
        out.push(u8::try_from(self.ports.len()).unwrap_or(u8::MAX));
        out.push(0);
        for key in &self.same {
            out.extend_from_slice(key);
        }
        for range in &self.ports {
            out.push(proto_byte(range.proto));
            out.extend_from_slice(&range.first.to_be_bytes());
            out.extend_from_slice(&range.last.to_be_bytes());
        }
        out
    }
}

/// An entry read from a store, held on the stack: its counts are bounded by
/// what an entry may hold.
struct StoredEntry {
    from: Option<[u8; 8]>,
    same: [[u8; 8]; limits::MAX_SAME_KEYS],
    same_len: usize,
    ports: [PortRange; limits::MAX_PORT_RANGES],
    ports_len: usize,
}

/// The set in use read in order, [`READ_BLOCK`] bytes from the store at a
/// time.
struct Blocks<'s> {
    store: &'s mut dyn PolicyStore,
    len: usize,
    block: [u8; READ_BLOCK],
    /// Where the block starts in the set, and how much of it was read.
    start: usize,
    filled: usize,
}

impl<'s> Blocks<'s> {
    fn new(store: &'s mut dyn PolicyStore) -> Self {
        let len = store.len();
        Self { store, len, block: [0; READ_BLOCK], start: 0, filled: 0 }
    }

    /// Fills `out` from `at` in the set: from the block where it holds them,
    /// else from a block read anew from `at`.
    fn read(&mut self, at: usize, out: &mut [u8]) -> bool {
        let Some(end) = at.checked_add(out.len()) else { return false };
        let held = at >= self.start && end <= self.start.saturating_add(self.filled);
        if !held {
            let take = self.len.saturating_sub(at).min(READ_BLOCK);
            let Some(block) = self.block.get_mut(..take) else { return false };
            if take < out.len() || !self.store.read(at, block) {
                return false;
            }
            self.start = at;
            self.filled = take;
        }
        let from = at.saturating_sub(self.start);
        let Some(to) = from.checked_add(out.len()) else { return false };
        self.block.get(from..to).is_some_and(|bytes| {
            out.copy_from_slice(bytes);
            true
        })
    }
}

/// Reads the set in use leaf by leaf and entry by entry, handing each entry
/// to `each`. The bytes read, or `None` where they do not read as leaves.
fn walk(store: &mut dyn PolicyStore, mut each: impl FnMut(&StoredEntry)) -> Option<usize> {
    let mut store = Blocks::new(store);
    let len = store.len;
    let mut at = 0_usize;
    while at < len {
        let mut head = [0_u8; STORE_LEAF_HEAD];
        if !store.read(at, &mut head) {
            return None;
        }
        at = at.checked_add(STORE_LEAF_HEAD)?;
        let count = u16::from_be_bytes([head[8], head[9]]);
        if count == 0 || usize::from(count) > limits::MAX_POLICY_ENTRIES {
            return None;
        }
        for _ in 0..count {
            let mut fixed = [0_u8; super::COMPACT_ENTRY_BYTES];
            if !store.read(at, &mut fixed) {
                return None;
            }
            at = at.checked_add(super::COMPACT_ENTRY_BYTES)?;
            let from = match fixed[0] {
                0 => None,
                1 => Some(<[u8; 8]>::try_from(&fixed[1..9]).ok()?),
                _ => return None,
            };
            let same_len = usize::from(fixed[9]);
            let ports_len = usize::from(fixed[10]);
            if same_len > limits::MAX_SAME_KEYS || ports_len > limits::MAX_PORT_RANGES {
                return None;
            }
            let mut entry = StoredEntry {
                from,
                same: [[0; 8]; limits::MAX_SAME_KEYS],
                same_len,
                ports: [PortRange { proto: Proto::Tcp, first: 1, last: 1 };
                    limits::MAX_PORT_RANGES],
                ports_len,
            };
            for key in entry.same.iter_mut().take(same_len) {
                if !store.read(at, key) {
                    return None;
                }
                at = at.checked_add(super::COMPACT_KEY_BYTES)?;
            }
            for range in entry.ports.iter_mut().take(ports_len) {
                let mut bytes = [0_u8; super::COMPACT_RANGE_BYTES];
                if !store.read(at, &mut bytes) {
                    return None;
                }
                at = at.checked_add(super::COMPACT_RANGE_BYTES)?;
                let proto = proto_of(bytes[0])?;
                let first = u16::from_be_bytes([bytes[1], bytes[2]]);
                let last = u16::from_be_bytes([bytes[3], bytes[4]]);
                *range = PortRange::new(proto, first, last).ok()?;
            }
            each(&entry);
        }
    }
    (at == len).then_some(at)
}

/// What the set in use allows an opener carrying `opener`, towards a receiver
/// carrying `receiver`: the same answer as [`Allowance::compile`] over the
/// full leaves. `None` where the set does not read, or the ranges matched
/// cannot be held: the caller allows nothing then.
#[must_use]
pub fn allowance_from(
    store: &mut dyn PolicyStore,
    opener: &[Group],
    receiver: &[Group],
) -> Option<Allowance> {
    let theirs = Hashed::of(opener)?;
    let ours = Hashed::of(receiver)?;
    let mut allowance = Allowance::default();
    let mut held = true;
    walk(store, |entry| {
        let from = match entry.from {
            None => true,
            Some(hash) => theirs.names.contains(&hash),
        };
        if !from {
            return;
        }
        let same = entry.same.iter().take(entry.same_len).all(|key| {
            matches!((theirs.value_of(key), ours.value_of(key)), (Some(theirs), Some(ours)) if theirs == ours)
        });
        if same {
            let ports = entry.ports.get(..entry.ports_len).unwrap_or_default();
            let tcp = ports.iter().filter(|range| range.proto != Proto::Udp).count();
            let udp = ports.iter().filter(|range| range.proto != Proto::Tcp).count();
            if allowance.tcp.try_reserve(tcp).is_err() || allowance.udp.try_reserve(udp).is_err() {
                held = false;
                return;
            }
            allowance.add(ports);
        }
    })?;
    allowance.merge();
    held.then_some(allowance)
}

/// A side's groups as a store names them, hashed once for a whole walk: an
/// entry is then matched by comparing bytes.
struct Hashed<'g> {
    /// Each group's compact name.
    names: Vec<[u8; 8]>,
    /// Each `key:value` group's key, compact, and its value, in the groups'
    /// order: the first of a key is the one matched, as [`Allowance::compile`]
    /// matches it.
    keys: Vec<([u8; 8], Option<&'g str>)>,
}

impl<'g> Hashed<'g> {
    /// `None` where the names cannot be held.
    fn of(groups: &'g [Group]) -> Option<Self> {
        let mut names = Vec::new();
        names.try_reserve_exact(groups.len()).ok()?;
        let mut keys = Vec::new();
        keys.try_reserve_exact(groups.len()).ok()?;
        for group in groups {
            names.push(compact_name(group.as_str()));
            if let Some(key) = group.key() {
                keys.push((compact_name(key), group.value()));
            }
        }
        Some(Self { names, keys })
    }

    /// The value of the first group whose key is `key`, if one is.
    fn value_of(&self, key: &[u8; 8]) -> Option<Option<&'g str>> {
        self.keys.iter().find(|(hash, _)| hash == key).map(|(_, value)| *value)
    }
}

/// A leaf's head as a full member hands it: its number of entries, then its
/// proof in the policy tree.
#[must_use]
pub fn leaf_head(leaf: &PolicyLeaf, proof: &Proof) -> Vec<u8> {
    let mut writer = Writer::new();
    proof.encode(&mut writer);
    let proof = writer.finish();
    let mut out = Vec::with_capacity(proof.len().saturating_add(2));
    out.extend_from_slice(&u16::try_from(leaf.entries.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&proof);
    out
}

/// The proof that a destination has no leaf, as a full member hands it.
#[must_use]
pub fn leaf_absence(absence: &Absence) -> Vec<u8> {
    let mut writer = Writer::new();
    absence.encode(&mut writer);
    writer.finish()
}

/// Whether `bytes` prove that `group` has no leaf under `root`.
fn absent(root: &Hash, group: &Group, bytes: &[u8]) -> bool {
    let mut reader = Reader::new(bytes);
    let Ok(absence) = Absence::decode(&mut reader) else { return false };
    reader.finish().is_ok() && absence.verifies(root, &PolicyLeaf::position(group))
}

/// One entry's canonical bytes: those the leaf's own bytes hold for it.
#[must_use]
pub fn entry_bytes(entry: &Entry) -> Vec<u8> {
    let mut writer = Writer::new();
    entry.encode(&mut writer);
    writer.finish()
}

/// `leaf`'s entries from `from` on, each as its length and its bytes, as many
/// as fit `room` bytes. At least one where any is left: an entry of the
/// largest size fits any message every end takes.
#[must_use]
pub fn leaf_entries(leaf: &PolicyLeaf, from: usize, room: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in leaf.entries.iter().skip(from) {
        let bytes = entry_bytes(entry);
        let taken = bytes.len().saturating_add(2);
        if !out.is_empty() && out.len().saturating_add(taken) > room {
            break;
        }
        out.extend_from_slice(&u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    out
}

/// The entries' bytes in an answer of [`leaf_entries`], one by one; `None`
/// where they do not split into whole entries.
#[must_use]
pub fn split_entries(mut bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let mut entries = Vec::new();
    while !bytes.is_empty() {
        let (length, rest) = bytes.split_first_chunk::<2>()?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (entry, rest) = rest.split_at_checked(length)?;
        entries.push(entry);
        bytes = rest;
    }
    Some(entries)
}

/// A leaf being taken in pieces: what came of it so far, hashed in order.
#[derive(Debug, Clone)]
pub struct LeafVerifier {
    group: Group,
    proof: Proof,
    count: usize,
    seen: usize,
    hasher: Box<blake3::Hasher>,
    previous: Option<Entry>,
}

impl LeafVerifier {
    /// Starts taking `group`'s leaf from its head ([`leaf_head`]).
    ///
    /// # Errors
    ///
    /// When the head is not one: no entry, too many, or no proof.
    pub fn new(group: Group, head: &[u8]) -> Result<Self> {
        let (count, proof) =
            head.split_first_chunk::<2>().ok_or(Error::InvalidValue("leaf head"))?;
        let count = usize::from(u16::from_be_bytes(*count));
        if count == 0 || count > limits::MAX_POLICY_ENTRIES {
            return Err(Error::InvalidValue("leaf head"));
        }
        let mut reader = Reader::new(proof);
        let proof = Proof::decode(&mut reader)?;
        reader.finish()?;
        let mut hasher = Box::new(blake3::Hasher::new_derive_key(VALUE_CONTEXT));
        let mut writer = Writer::new();
        writer.array(count as u64);
        hasher.update(&writer.finish());
        Ok(Self { group, proof, count, seen: 0, hasher, previous: None })
    }

    /// The destination it is the leaf of.
    #[must_use]
    pub const fn group(&self) -> &Group {
        &self.group
    }

    /// How many entries came.
    #[must_use]
    pub const fn seen(&self) -> usize {
        self.seen
    }

    /// How many entries are still to come.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.count.saturating_sub(self.seen)
    }

    /// Takes the next entry's bytes: its compact form, believed only once the
    /// whole leaf proves.
    ///
    /// # Errors
    ///
    /// When it is one too many, not one canonical entry, or not after the one
    /// before it in the leaf's order.
    pub fn entry(&mut self, bytes: &[u8]) -> Result<CompactEntry> {
        if self.remaining() == 0 {
            return Err(Error::LimitExceeded("policy entries"));
        }
        let mut reader = Reader::new(bytes);
        let entry = Entry::decode(&mut reader)?;
        reader.finish()?;
        if entry_bytes(&entry) != bytes {
            return Err(Error::NonCanonical);
        }
        if let Some(previous) = &self.previous
            && !strictly_ascending(&[previous.clone(), entry.clone()])
        {
            return Err(Error::NonCanonical);
        }
        self.hasher.update(bytes);
        self.seen = self.seen.saturating_add(1);
        let compact = CompactEntry {
            from: match &entry.from {
                Source::Everyone => None,
                Source::Group(group) => Some(compact_name(group.as_str())),
            },
            same: entry.same.iter().map(|key| compact_name(key)).collect(),
            ports: entry.ports.clone(),
        };
        self.previous = Some(entry);
        Ok(compact)
    }

    /// Whether every entry came and the leaf they make proves against `root`.
    #[must_use]
    pub fn proves(&self, root: &Hash) -> bool {
        self.remaining() == 0
            && self.proof.verifies(
                root,
                &PolicyLeaf::position(&self.group),
                self.hasher.finalize().as_bytes(),
            )
    }

    /// The leaf's head in a store: its destination's compact name and its
    /// number of entries.
    #[must_use]
    pub fn store_head(&self) -> [u8; STORE_LEAF_HEAD] {
        let mut out = [0_u8; STORE_LEAF_HEAD];
        out[..8].copy_from_slice(&compact_name(self.group.as_str()));
        out[8..].copy_from_slice(&u16::try_from(self.count).unwrap_or(u16::MAX).to_be_bytes());
        out
    }
}

/// What became of the leaves a light member was to take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// The network has no policy.
    NoPolicy,
    /// Held: the leaves take `size` of the store's `room` bytes.
    Held {
        /// The bytes they take.
        size: usize,
        /// The store's room.
        room: usize,
    },
    /// Being fetched: no opening they govern is allowed until they are held.
    Fetching,
    /// A leaf did not prove against the root: none is held.
    Unproved,
    /// The leaves take more than the store's `room`: none is held.
    OverRoom {
        /// The store's room.
        room: usize,
    },
    /// The store could not keep them.
    Unkept,
}

/// What a light member says of its policy, on its cable for a board.
impl core::fmt::Display for Taken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoPolicy => {
                f.write_str("no access policy: every member may open towards this device")
            }
            Self::Held { size, room } => write!(
                f,
                "access policy held: the leaves of this device's groups, {size} of {room} bytes"
            ),
            Self::Fetching => f.write_str(concat!(
                "access policy being fetched: nothing may open towards this device until it is ",
                "held",
            )),
            Self::Unproved => f.write_str(concat!(
                "access policy not held: a leaf of this device's groups does not prove against ",
                "the network's root; nothing may open towards this device until one does",
            )),
            Self::OverRoom { room } => write!(
                f,
                concat!(
                    "access policy not held: the leaves of this device's groups take more than ",
                    "its room of {} bytes; nothing they govern may open towards this device",
                ),
                room,
            ),
            Self::Unkept => f.write_str(concat!(
                "access policy not held: its store could not keep the leaves; nothing they ",
                "govern may open towards this device",
            )),
        }
    }
}
