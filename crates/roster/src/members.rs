//! The devices a state holds, kept so that copying a state costs little and its
//! root costs nothing to read.
//!
//! # Why not a map
//!
//! A state used to hold its devices in an ordered map and build its tree from
//! them whenever its root was asked for. At a million devices that is 450 MB a
//! copy, and fifteen seconds a root — and derivation copies a state for every
//! operation in its window. So the devices are kept as a **shared base plus the
//! changes made on top of it**, and the tree as a persistent tree whose copies
//! share everything they did not change: a copy costs the changes, a change
//! costs one path, and a root costs nothing.
//!
//! Which device holds a key is asked for every operation, for its author;
//! which holds an address for every address a window assigns; which answers to
//! a name for every name looked up. Each is answered from an index rather than
//! by walking every device.
//!
//! The answers are the ones the map gave, in the same order: every iteration is
//! by device id, and a key two devices hold is answered with the lower id.
//!
//! # A batch is a layer
//!
//! A batch admits thousands of devices at once, and a board nothing else names
//! is exactly what its entry and its batch's header say. So a whole batch is
//! one [`Layer`]: its entries, the devices they admit, and its indexes, built
//! once and shared by every state that admits them. A state holds its base,
//! its layers with the devices each leaves out, and its changes on top. Copying
//! it costs the changes, and a device a layer admits costs nothing per state
//! but the paths its leaf takes in the tree, which the layer builds once for
//! the tree it is laid over and remembers (`scalable-membership` 16.4).
//!
//! # A base kept elsewhere
//!
//! The base is in memory, or in a [`MemberStore`] — on a disk, for a member
//! too big to hold a million devices in memory. A store is believed only
//! through the tree, whose root the caller trusts: every leaf read from it is
//! checked against the leaf the tree holds at the device's position, and every
//! index hit is checked against the leaf it names. What fails a check is not
//! answered, and the store is told, so that whoever keeps it stops believing it.

use crate::prelude::*;
use crate::sync::Arc;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::sync::Mutex;

#[cfg(not(feature = "std"))]
use refused::Mutex;

use crate::batch::BatchEntry;
use crate::id::{DeviceId, KeyId, OperationId};
use crate::leaf::{DeviceLeaf, DeviceSettings, Group, Mode};
use crate::merkle;
use crate::types::{DeviceRecord, KeyPurpose, Role};

/// Where a state's base devices are kept when they are not in memory.
///
/// Nothing a store answers is believed on its own: [`Members`] checks it
/// against the tree, and calls [`merkle::NodeSource::tampered`] when it does
/// not hold.
pub trait MemberStore: merkle::NodeSource {
    /// The leaf the store holds for `device`, if any.
    fn leaf(&self, device: &DeviceId) -> Option<DeviceLeaf>;

    /// Up to `count` leaves with ids after `after` (from the first, when
    /// `None`), in id order.
    fn leaves_after(&self, after: Option<&DeviceId>, count: usize) -> Vec<DeviceLeaf>;

    /// The devices the store's index says hold `key`, with what for.
    fn key_holders(&self, key: &KeyId) -> Vec<(DeviceId, KeyPurpose)>;

    /// The devices the store's index says are assigned `address`.
    fn address_holders(&self, address: [u8; 4]) -> Vec<DeviceId>;

    /// Up to `count` of the claims the store's address index holds, in
    /// address and then device order, from `from` on: what finding the
    /// lowest address free reads, a page at a time.
    fn address_claims_from(
        &self,
        from: ([u8; 4], DeviceId),
        count: usize,
    ) -> Vec<([u8; 4], DeviceId)>;

    /// The devices the store's index says answer to `name`, given in ASCII
    /// lower case.
    fn name_holders(&self, name: &str) -> Vec<DeviceId>;

    /// How many devices the store holds.
    fn count(&self) -> usize;

    /// The devices the store's index of `tag` says derive `value`, or `None`
    /// where it has not built that index.
    fn derived_holders(&self, tag: &[u8; 32], value: [u8; 4]) -> Option<Vec<DeviceId>>;

    /// Builds the index of `tag`: every device the store holds, with what it
    /// derives. Lost when the store is next written.
    fn put_derived(&self, tag: &[u8; 32], rows: &[([u8; 4], DeviceId)]);
}

/// A value each device derives from its id alone — its IPv4 candidate in a
/// network's range, say — and the tag naming that derivation. Devices are
/// indexed by it where they are kept, once per tag, so that who derives a value
/// is asked of an index rather than of every device.
pub struct Derivation<'a> {
    /// What names the derivation: the same tag, the same value for every id.
    pub tag: [u8; 32],
    /// The value a device derives.
    pub of: &'a (dyn Fn(&DeviceId) -> [u8; 4] + Sync),
}

/// How many leaves a walk over a store reads at once.
const PAGE: usize = 512;

/// Where a full member keeps its batches' layers when they are not held in
/// memory: each batch's entries by device, the indexes over them by key,
/// address and name, and the nodes of its entries tree; and the nodes a state's
/// tree spills when a layer is laid in it.
///
/// Nothing it answers is believed on its own. An entry stands only where the
/// batch's entries tree, rooted where the signed header says, holds it at its
/// device's position; an index hit only where the entry it names says so; a
/// node only where it hashes to what its parent names. What fails is not
/// answered, and the store is told.
pub trait LayerStore: merkle::NodeSink {
    /// Keeps the entries of batch `batch`, with their indexes and the nodes of
    /// their tree.
    ///
    /// # Errors
    ///
    /// When they cannot be written, or are not a batch's entries.
    fn put(&self, batch: &OperationId, entries: &[BatchEntry]) -> crate::Result<()>;

    /// The entry the store holds for `device` in batch `batch`.
    fn entry(&self, batch: &OperationId, device: &DeviceId) -> Option<BatchEntry>;

    /// Up to `count` of the batch's entries with device ids after `after` (from
    /// the first, when `None`), in device order.
    fn entries_after(
        &self,
        batch: &OperationId,
        after: Option<&DeviceId>,
        count: usize,
    ) -> Vec<(DeviceId, BatchEntry)>;

    /// The devices its key index says hold `key`.
    fn key_holders(&self, batch: &OperationId, key: &KeyId) -> Vec<DeviceId>;

    /// The devices its address index says are assigned `address`.
    fn address_holders(&self, batch: &OperationId, address: [u8; 4]) -> Vec<DeviceId>;

    /// The addresses its entries assign, each once, in order.
    fn addresses(&self, batch: &OperationId) -> Vec<[u8; 4]>;

    /// Up to `count` of the claims its address index holds for batch
    /// `batch`, in address and then device order, from `from` on.
    fn address_claims_from(
        &self,
        batch: &OperationId,
        from: ([u8; 4], DeviceId),
        count: usize,
    ) -> Vec<([u8; 4], DeviceId)>;

    /// The devices its name index says answer to `name`, in ASCII lower case.
    fn name_holders(&self, batch: &OperationId, name: &str) -> Vec<DeviceId>;

    /// Lets go of a batch: its entries, and its indexes.
    fn forget(&self, batch: &OperationId);

    /// The devices of batch `batch` its index of `tag` says derive `value`, or
    /// `None` where it has not built that index.
    fn derived_holders(
        &self,
        batch: &OperationId,
        tag: &[u8; 32],
        value: [u8; 4],
    ) -> Option<Vec<DeviceId>>;

    /// Builds the index of `tag` for batch `batch`.
    fn put_derived(&self, batch: &OperationId, tag: &[u8; 32], rows: &[([u8; 4], DeviceId)]);
}

/// An index of devices by a derived value, in memory: sorted, for a range
/// lookup.
type DerivedIndex = Arc<Vec<([u8; 4], DeviceId)>>;

/// The indexes a part of a state built in memory, by derivation tag; few, as a
/// network's range changes rarely.
type Derived = Mutex<Vec<([u8; 32], DerivedIndex)>>;

/// The devices `index` says derive `value`.
fn in_index(index: &[([u8; 4], DeviceId)], value: [u8; 4]) -> impl Iterator<Item = DeviceId> + '_ {
    let from = index.partition_point(|(held, _)| *held < value);
    index
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(move |(held, _)| *held == value)
        .map(|(_, device)| *device)
}

/// The index of `tag` among `held`, built from `devices` the first time.
fn built_index(
    held: &Derived,
    tag: &[u8; 32],
    devices: impl Iterator<Item = DeviceId>,
    of: &(dyn Fn(&DeviceId) -> [u8; 4] + Sync),
) -> DerivedIndex {
    if let Ok(held) = held.lock()
        && let Some((_, index)) = held.iter().find(|(built, _)| built == tag)
    {
        return Arc::clone(index);
    }
    let mut index: Vec<([u8; 4], DeviceId)> = devices.map(|device| (of(&device), device)).collect();
    index.sort_unstable();
    let index = Arc::new(index);
    if let Ok(mut held) = held.lock() {
        if held.len() >= 4 {
            held.remove(0);
        }
        held.push((*tag, Arc::clone(&index)));
    }
    index
}

/// How many trees a layer remembers having been laid over: the one the kept
/// state rests on, the one at the root, and those the states a derivation
/// judges against rest on, which are the same few each time.
const TREES_REMEMBERED: usize = 8;

/// A whole batch's devices, held once and shared by every state admitting
/// them: its entries, the device each admits, and indexes by key, address and
/// name, in memory or in a [`LayerStore`]. A device's leaf is built as it is
/// asked for, from its entry and the batch's header, and is the leaf
/// derivation gives a board nothing else names.
pub struct Layer {
    batch: OperationId,
    mode: Mode,
    groups: Vec<Group>,
    /// The capabilities every device of the lot declares, as its header says
    /// (`access-control` D16).
    capabilities: Vec<crate::types::Capability>,
    held: Held,
    /// The trees this layer was laid over, with what it left out, and the tree
    /// that made.
    trees: Mutex<Vec<LaidOver>>,
    /// The devices left out for being skipped against the state the batch's
    /// ancestors imply, by that state's root.
    skipped: Mutex<Vec<Skipped>>,
    /// Its devices by a derived value, by derivation, where held in memory.
    derived: Derived,
}

/// Where a layer's entries are.
enum Held {
    Memory {
        entries: Vec<BatchEntry>,
        /// Each device an entry admits, with the entry's place, in device
        /// order. The first entry naming a device is the one kept.
        devices: Vec<(DeviceId, usize)>,
        /// Every key an admitted device holds, with the device's slot in
        /// `devices`, in (key, device) order.
        keys: Vec<(KeyId, u32)>,
        /// Every address an entry assigns, with the device's slot, in
        /// (address, device) order.
        addresses: Vec<([u8; 4], u32)>,
        /// The device slots in (name in ASCII lower case, device) order.
        names: Vec<u32>,
    },
    Stored {
        store: Arc<dyn LayerStore>,
        /// The batch's entries tree, rooted where its signed header says: what
        /// every entry read from the store is checked against.
        entries: merkle::Tree,
        count: usize,
    },
}

/// The devices a batch skips, against the devices root of the state its
/// ancestors imply.
type Skipped = ([u8; 32], Arc<BTreeSet<DeviceId>>);

/// One of the sources [`Members::lower_iter`] merges.
type Source<'members> = core::iter::Peekable<
    alloc::boxed::Box<dyn Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + Send + 'members>,
>;

/// A tree a layer was laid over: its root and the root of the store it rests
/// on, a digest of the devices left out, and the tree that made.
struct LaidOver {
    root: merkle::Hash,
    stored: Option<merkle::Hash>,
    left_out: [u8; 32],
    tree: merkle::Tree,
    /// How many of the devices left out the layer admits.
    leaving: usize,
}

impl core::fmt::Debug for Layer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Layer")
            .field("batch", &self.batch)
            .field("devices", &self.len())
            .finish_non_exhaustive()
    }
}

impl Layer {
    /// The layer of batch `batch`, admitting in `mode` and `groups` the
    /// devices `entries` name, held in memory.
    #[must_use]
    pub fn new(
        batch: OperationId,
        mode: Mode,
        groups: Vec<Group>,
        entries: Vec<BatchEntry>,
    ) -> Self {
        let mut devices: Vec<(DeviceId, usize)> = entries
            .iter()
            .enumerate()
            .filter_map(|(place, entry)| entry.device_id().ok().map(|device| (device, place)))
            .collect();
        devices.sort_unstable();
        devices.dedup_by_key(|(device, _)| *device);
        let slot = |index: usize| u32::try_from(index).unwrap_or(u32::MAX);
        let mut keys: Vec<(KeyId, u32)> = Vec::new();
        let mut addresses: Vec<([u8; 4], u32)> = Vec::new();
        for (index, (_, place)) in devices.iter().enumerate() {
            let Some(entry) = entries.get(*place) else { continue };
            keys.extend(entry.keys.iter().map(|key| (key.key_id(), slot(index))));
            addresses.extend(entry.ipv4.map(|address| (address, slot(index))));
        }
        // Slots follow device order, so (thing, slot) order is (thing, device).
        keys.sort_unstable();
        addresses.sort_unstable();
        let mut names: Vec<u32> = (0..devices.len()).map(slot).collect();
        names.sort_by(|one, two| {
            let name = |at: &u32| {
                devices
                    .get(*at as usize)
                    .and_then(|(_, place)| entries.get(*place))
                    .map_or("", |entry| entry.name.as_str())
            };
            lower_order(name(one), name(two)).then(one.cmp(two))
        });
        Self::with_held(
            batch,
            mode,
            groups,
            Held::Memory { entries, devices, keys, addresses, names },
        )
    }

    /// The layer of batch `batch`, whose entries `store` keeps and whose
    /// entries tree has root `entries_root`, as its signed header names it.
    /// `count` is how many entries the header says it holds.
    #[must_use]
    pub fn stored(
        batch: OperationId,
        mode: Mode,
        groups: Vec<Group>,
        store: Arc<dyn LayerStore>,
        entries_root: merkle::Hash,
        count: usize,
    ) -> Self {
        let entries = merkle::Tree::stored(entries_root, merkle::source_of(Arc::clone(&store)));
        Self::with_held(batch, mode, groups, Held::Stored { store, entries, count })
    }

    /// The same layer, its devices declaring `capabilities`: what the lot's
    /// header declares for every one of them.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Vec<crate::types::Capability>) -> Self {
        self.capabilities = capabilities;
        self
    }

    fn with_held(batch: OperationId, mode: Mode, groups: Vec<Group>, held: Held) -> Self {
        Self {
            batch,
            mode,
            groups,
            capabilities: Vec::new(),
            held,
            trees: Mutex::new(Vec::new()),
            skipped: Mutex::new(Vec::new()),
            derived: Mutex::new(Vec::new()),
        }
    }

    /// The devices it admits that derive `value` under `derivation`: by an
    /// index built the first time a derivation is asked, in memory or in the
    /// layer's store.
    fn deriving(&self, derivation: &Derivation<'_>, value: [u8; 4]) -> Vec<DeviceId> {
        match &self.held {
            Held::Memory { .. } => {
                let index = built_index(
                    &self.derived,
                    &derivation.tag,
                    self.devices().map(|(device, _)| device),
                    derivation.of,
                );
                in_index(&index, value).collect()
            }
            Held::Stored { store, .. } => {
                if let Some(found) = store.derived_holders(&self.batch, &derivation.tag, value) {
                    return found;
                }
                let mut rows: Vec<([u8; 4], DeviceId)> = Vec::new();
                for (device, _) in self.devices() {
                    rows.push(((derivation.of)(&device), device));
                    if rows.len() >= PAGE.saturating_mul(64) {
                        store.put_derived(&self.batch, &derivation.tag, &rows);
                        rows.clear();
                    }
                }
                store.put_derived(&self.batch, &derivation.tag, &rows);
                store.derived_holders(&self.batch, &derivation.tag, value).unwrap_or_default()
            }
        }
    }

    /// The batch this is the layer of.
    #[must_use]
    pub const fn batch(&self) -> OperationId {
        self.batch
    }

    /// The roots in its store this layer still reaches: its entries tree's, and
    /// those of the trees it remembers having made. Nothing for one in memory.
    #[must_use]
    pub fn roots(&self) -> Vec<merkle::Hash> {
        let Held::Stored { entries, .. } = &self.held else { return Vec::new() };
        let mut roots = vec![entries.root()];
        if let Ok(trees) = self.trees.lock() {
            roots.extend(trees.iter().map(|laid| laid.tree.root()));
        }
        roots
    }

    /// The store the layer is kept in, if it is not in memory.
    #[must_use]
    pub fn store(&self) -> Option<&Arc<dyn LayerStore>> {
        match &self.held {
            Held::Stored { store, .. } => Some(store),
            Held::Memory { .. } => None,
        }
    }

    /// The batch's entries, in device order.
    #[must_use]
    pub fn entries(&self) -> Vec<BatchEntry> {
        self.devices().map(|(_, entry)| entry).collect()
    }

    /// How many devices it admits.
    #[must_use]
    pub fn len(&self) -> usize {
        match &self.held {
            Held::Memory { devices, .. } => devices.len(),
            Held::Stored { count, .. } => *count,
        }
    }

    /// Whether it admits none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The devices it admits, each with its entry, in device order. From a
    /// store, a page at a time, each entry checked.
    pub fn devices(&self) -> impl Iterator<Item = (DeviceId, BatchEntry)> + Send + '_ {
        self.devices_after(None)
    }

    /// The devices it admits after `from`, in device order, as
    /// [`Self::devices`] gives them: a page of a listing, with no pass over
    /// those before.
    pub fn devices_after(
        &self,
        from: Option<DeviceId>,
    ) -> impl Iterator<Item = (DeviceId, BatchEntry)> + Send + '_ {
        let mut slot = match (&self.held, from) {
            (Held::Memory { devices, .. }, Some(from)) => {
                devices.partition_point(|(device, _)| *device <= from)
            }
            _ => 0_usize,
        };
        let mut page: alloc::vec::IntoIter<(DeviceId, BatchEntry)> = Vec::new().into_iter();
        let mut after: Option<DeviceId> = from;
        let mut finished = false;
        core::iter::from_fn(move || match &self.held {
            Held::Memory { entries, devices, .. } => {
                let (device, place) = devices.get(slot)?;
                slot = slot.saturating_add(1);
                entries.get(*place).map(|entry| (*device, entry.clone()))
            }
            Held::Stored { store, .. } => loop {
                if let Some((device, entry)) = page.next() {
                    after = Some(device);
                    if self.checked(&device, &entry) {
                        return Some((device, entry));
                    }
                    continue;
                }
                if finished {
                    return None;
                }
                let next = store.entries_after(&self.batch, after.as_ref(), PAGE);
                finished = next.len() < PAGE;
                // Out of order would loop or skip: stop believing it.
                let first_too_low =
                    next.first().is_some_and(|(first, _)| after.is_some_and(|last| *first <= last));
                let unordered =
                    next.windows(2).any(|pair| matches!(pair, [one, two] if one.0 >= two.0));
                if first_too_low || unordered {
                    store.tampered();
                    return None;
                }
                if next.is_empty() {
                    return None;
                }
                page = next.into_iter();
            },
        })
    }

    /// Every device the layer admits with its entry, in device order, as
    /// [`Self::devices`] gives them: for a whole pass over the batch.
    ///
    /// A stored layer's entries are read in order and checked **together**:
    /// the entries tree they make, each entry naming the device it is kept
    /// under, must have the root the batch's signed header names. One entry
    /// altered, missing or added changes that root, so the check is the one
    /// each entry's own proof makes, for the whole batch at once, without
    /// reading a path of the tree for every entry (`scalable-membership` 16.7).
    /// Where the root is not that, the entries are read and checked one at a
    /// time, as `devices` does: the altered ones hidden, and the store told.
    #[must_use]
    pub fn all_devices(&self) -> Vec<(DeviceId, BatchEntry)> {
        let Held::Stored { store, entries, count } = &self.held else {
            return self.devices().collect();
        };
        let mut read: Vec<(DeviceId, BatchEntry)> = Vec::with_capacity(*count);
        let mut after: Option<DeviceId> = None;
        loop {
            let next = store.entries_after(&self.batch, after.as_ref(), PAGE);
            let finished = next.len() < PAGE;
            let first_too_low =
                next.first().is_some_and(|(first, _)| after.is_some_and(|last| *first <= last));
            let unordered =
                next.windows(2).any(|pair| matches!(pair, [one, two] if one.0 >= two.0));
            if first_too_low || unordered {
                return self.devices().collect();
            }
            after = next.last().map(|(device, _)| *device).or(after);
            read.extend(next);
            if finished || read.len() > *count {
                break;
            }
        }
        let mut leaves: Vec<(merkle::Hash, merkle::Hash)> = Vec::with_capacity(read.len());
        for (device, entry) in &read {
            if !entry.device_id().is_ok_and(|named| named == *device) {
                return self.devices().collect();
            }
            leaves.push((BatchEntry::position(device), entry.value_hash()));
        }
        leaves.sort_unstable_by_key(|(position, _)| *position);
        let mut builder = merkle::Builder::new(|_, _| {});
        for (position, value) in leaves {
            if !builder.push(position, value) {
                return self.devices().collect();
            }
        }
        if read.len() == *count && builder.finish() == entries.root() {
            read
        } else {
            self.devices().collect()
        }
    }

    /// The entry admitting `device`.
    #[must_use]
    pub fn entry(&self, device: &DeviceId) -> Option<BatchEntry> {
        match &self.held {
            Held::Memory { entries, devices, .. } => {
                let slot = devices.binary_search_by_key(device, |(held, _)| *held).ok()?;
                let (_, place) = devices.get(slot)?;
                entries.get(*place).cloned()
            }
            // Absent from the store is taken as absent: a store can hide a
            // board, as a base can, and asking the tree whether it should have
            // been there would cost every lookup of a board the layer does not
            // hold — those of the base and of every other layer — a walk.
            Held::Stored { store, .. } => {
                store.entry(&self.batch, device).filter(|entry| self.checked(device, entry))
            }
        }
    }

    /// Whether it admits `device`.
    #[must_use]
    pub fn admits(&self, device: &DeviceId) -> bool {
        match &self.held {
            Held::Memory { devices, .. } => {
                devices.binary_search_by_key(device, |(held, _)| *held).is_ok()
            }
            Held::Stored { .. } => self.committed(device).is_some(),
        }
    }

    /// What the entries tree holds for `device`'s entry.
    fn committed(&self, device: &DeviceId) -> Option<merkle::Hash> {
        match &self.held {
            Held::Stored { entries, .. } => entries.get(&BatchEntry::position(device)),
            Held::Memory { .. } => None,
        }
    }

    /// Whether an entry the store gave for `device` is the batch's: the one
    /// the entries tree holds at the device's position, naming the device.
    fn checked(&self, device: &DeviceId, entry: &BatchEntry) -> bool {
        let Held::Stored { store, .. } = &self.held else { return true };
        let holds = entry.device_id().is_ok_and(|named| named == *device)
            && self.committed(device) == Some(entry.value_hash());
        if !holds {
            store.tampered();
        }
        holds
    }

    /// Every claim its entries make on an address, in address and then device
    /// order: from its indexes as they stand, a stored layer's a page at a
    /// time, not checked against the entries (`Members::lowest_unclaimed`).
    fn claims(&self) -> Box<dyn Iterator<Item = ([u8; 4], DeviceId)> + Send + '_> {
        match &self.held {
            Held::Memory { devices, addresses, .. } => {
                Box::new(addresses.iter().filter_map(|(address, slot)| {
                    devices.get(*slot as usize).map(|(device, _)| (*address, *device))
                }))
            }
            Held::Stored { store, .. } => {
                let store = Arc::clone(store);
                let batch = self.batch;
                Box::new(paged(move |from| store.address_claims_from(&batch, from, CLAIMS_PAGE)))
            }
        }
    }

    /// The devices whose entry assigns `address`, in device order.
    #[must_use]
    pub fn assigning(&self, address: [u8; 4]) -> Vec<DeviceId> {
        match &self.held {
            Held::Memory { devices, addresses, .. } => {
                let from = addresses.partition_point(|(held, _)| *held < address);
                addresses
                    .get(from..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|(held, _)| *held == address)
                    .filter_map(|(_, slot)| devices.get(*slot as usize).map(|(device, _)| *device))
                    .collect()
            }
            Held::Stored { store, .. } => store
                .address_holders(&self.batch, address)
                .into_iter()
                .filter(|device| {
                    self.entry(device).is_some_and(|entry| entry.ipv4 == Some(address))
                })
                .collect(),
        }
    }

    /// The addresses its entries assign, each once, in order.
    #[must_use]
    pub fn addresses(&self) -> Vec<[u8; 4]> {
        match &self.held {
            Held::Memory { addresses, .. } => {
                let mut out: Vec<[u8; 4]> = addresses.iter().map(|(address, _)| *address).collect();
                out.dedup();
                out
            }
            // Each is checked as it is asked for: one no entry assigns names
            // nobody when `assigning` asks it.
            Held::Stored { store, .. } => store.addresses(&self.batch),
        }
    }

    /// The devices it admits holding `key`, each with what for.
    fn holding(&self, key: &KeyId) -> Vec<(DeviceId, KeyPurpose)> {
        let purpose_in = |entry: &BatchEntry| {
            entry.keys.iter().find(|held| held.key_id() == *key).map(|held| held.purpose)
        };
        match &self.held {
            Held::Memory { entries, devices, keys, .. } => {
                let from = keys.partition_point(|(held, _)| held < key);
                keys.get(from..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|(held, _)| held == key)
                    .filter_map(|(_, slot)| {
                        let (device, place) = devices.get(*slot as usize)?;
                        purpose_in(entries.get(*place)?).map(|purpose| (*device, purpose))
                    })
                    .collect()
            }
            Held::Stored { store, .. } => store
                .key_holders(&self.batch, key)
                .into_iter()
                .filter_map(|device| {
                    let purpose = self.entry(&device).as_ref().and_then(purpose_in);
                    if purpose.is_none() {
                        store.tampered();
                    }
                    purpose.map(|purpose| (device, purpose))
                })
                .collect(),
        }
    }

    /// The devices it admits answering to `name`, given in ASCII lower case.
    fn named(&self, lower: &str) -> Vec<DeviceId> {
        match &self.held {
            Held::Memory { entries, devices, names, .. } => {
                let name_of = |slot: &u32| {
                    devices
                        .get(*slot as usize)
                        .and_then(|(_, place)| entries.get(*place))
                        .map_or("", |entry| entry.name.as_str())
                };
                let from = names.partition_point(|slot| lower_order(name_of(slot), lower).is_lt());
                names
                    .get(from..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|slot| lower_order(name_of(slot), lower).is_eq())
                    .filter_map(|slot| devices.get(*slot as usize).map(|(device, _)| *device))
                    .collect()
            }
            Held::Stored { store, .. } => store
                .name_holders(&self.batch, lower)
                .into_iter()
                .filter(|device| {
                    let holds = self
                        .entry(device)
                        .is_some_and(|entry| entry.name.eq_ignore_ascii_case(lower));
                    if !holds {
                        store.tampered();
                    }
                    holds
                })
                .collect(),
        }
    }

    /// The leaf derivation gives a board nothing else names: its entry's keys
    /// and name, a member and not a founder, admitted by the batch, with the
    /// batch's mode, groups and capabilities and its entry's address: the
    /// leaf `BatchEntry::admitted_spec` makes.
    fn leaf_of(&self, device: DeviceId, entry: &BatchEntry) -> Arc<DeviceLeaf> {
        Arc::new(DeviceLeaf {
            record: DeviceRecord {
                id: device,
                keys: entry.keys.clone(),
                name: entry.name.clone(),
                role: Role::Member,
                added_by: self.batch,
                capabilities: self.capabilities.clone(),
            },
            settings: DeviceSettings::new(self.mode, self.groups.clone(), entry.ipv4, None)
                .unwrap_or_default(),
        })
    }

    /// The devices left out for being skipped against a state of root `root`,
    /// worked out by `skip` the first time.
    pub fn skipped_against(
        &self,
        root: [u8; 32],
        skip: impl FnOnce() -> BTreeSet<DeviceId>,
    ) -> Arc<BTreeSet<DeviceId>> {
        if let Ok(held) = self.skipped.lock()
            && let Some((_, skipped)) = held.iter().find(|(against, _)| *against == root)
        {
            return Arc::clone(skipped);
        }
        let skipped = Arc::new(skip());
        if let Ok(mut held) = self.skipped.lock() {
            if held.len() >= TREES_REMEMBERED {
                held.remove(0);
            }
            held.push((root, Arc::clone(&skipped)));
        }
        skipped
    }

    /// `tree` with the leaf of every device this layer admits, but those in
    /// `left_out`: built the first time, remembered after. A stored layer
    /// spills the paths it makes to its store as it goes, and the tree comes
    /// back rooted in the store and the tree's own source together, holding
    /// nothing of the layer in memory.
    ///
    /// With it, how many of the devices in `left_out` the layer admits:
    /// counted in the same pass over its devices, and remembered with the
    /// tree. Asked of a stored layer a device at a time, it walked the entries
    /// tree on disk for each device left out at every derivation: 57 million
    /// nodes read to replay nine lots of a thousand, 79 s where memory took
    /// one (`light-streaming`, testbed, 2026-12-06).
    fn laid_over(
        &self,
        tree: &merkle::Tree,
        left_out: &BTreeSet<DeviceId>,
    ) -> (merkle::Tree, usize) {
        let digest = {
            let mut hasher = blake3::Hasher::new_derive_key("peerfectly layer left out v1");
            for device in left_out {
                hasher.update(device.as_bytes());
            }
            *hasher.finalize().as_bytes()
        };
        let (root, stored) = (tree.root(), tree.stored_root());
        if let Ok(held) = self.trees.lock()
            && let Some(laid) = held
                .iter()
                .find(|laid| laid.root == root && laid.stored == stored && laid.left_out == digest)
        {
            return (laid.tree.clone(), laid.leaving);
        }
        let mut laid = tree.clone();
        let store = self.store().cloned();
        if let Some(store) = &store {
            laid.spill_to(merkle::sink_of(Arc::clone(store)));
        }
        // In position order, in one pass: each node of the tree beneath read
        // once for the whole batch, where a leaf at a time read its path back
        // from the store for every board, fifty minutes a million
        // (`scalable-membership` 16.7). The leaves are the batch's, bounded as
        // a batch is.
        let mut leaving = 0_usize;
        let mut leaves: Vec<(merkle::Hash, merkle::Hash)> = self
            .all_devices()
            .into_iter()
            .filter(|(device, _)| {
                let out = left_out.contains(device);
                if out {
                    leaving = leaving.saturating_add(1);
                }
                !out
            })
            .map(|(device, entry)| {
                (DeviceLeaf::position(&device), self.leaf_of(device, &entry).value_hash())
            })
            .collect();
        leaves.sort_unstable_by_key(|(position, _)| *position);
        laid.insert_sorted(&leaves);
        drop(leaves);
        if store.is_some() {
            laid.spill();
        }
        if let Ok(mut held) = self.trees.lock() {
            if held.len() >= TREES_REMEMBERED {
                held.remove(0);
            }
            held.push(LaidOver { root, stored, left_out: digest, tree: laid.clone(), leaving });
        }
        (laid, leaving)
    }
}

/// The least claim a source has not yet given, and which source: the heap
/// that merges the sources' claims in order holds these.
type Head = core::cmp::Reverse<(([u8; 4], DeviceId), usize)>;

/// The lock over what a [`Layer`] and [`Members`] cache, without `std`. A
/// microcontroller member keeps no member set, so it keeps no cache either:
/// every lock is refused, as a poisoned one is, and what it would have held is
/// worked out again.
#[cfg(not(feature = "std"))]
mod refused {
    use core::convert::Infallible;
    use core::marker::PhantomData;
    use core::ops::{Deref, DerefMut};

    /// Holds nothing, and lets nobody in.
    pub(crate) struct Mutex<T>(PhantomData<T>);

    /// What a lock that is never given would give.
    pub(crate) struct Guard<T>(Infallible, PhantomData<T>);

    impl<T> Mutex<T> {
        /// Drops `value`: there is nowhere to keep it.
        pub(crate) fn new(value: T) -> Self {
            drop(value);
            Self(PhantomData)
        }

        /// Always refused.
        pub(crate) fn lock(&self) -> Result<Guard<T>, ()> {
            Err(())
        }
    }

    impl<T> Default for Mutex<T> {
        fn default() -> Self {
            Self(PhantomData)
        }
    }

    impl<T> Deref for Guard<T> {
        type Target = T;

        fn deref(&self) -> &T {
            match self.0 {}
        }
    }

    impl<T> DerefMut for Guard<T> {
        fn deref_mut(&mut self) -> &mut T {
            match self.0 {}
        }
    }
}

/// How many claims on addresses a store is read for at a time.
const CLAIMS_PAGE: usize = 1024;

/// The claims `page` gives from a point on, read on as each page is used up:
/// in order, each once, and stopping where a store answers out of order.
fn paged(
    mut page: impl FnMut(([u8; 4], DeviceId)) -> Vec<([u8; 4], DeviceId)> + Send,
) -> impl Iterator<Item = ([u8; 4], DeviceId)> + Send {
    let mut from = Some(([0_u8; 4], DeviceId::from_bytes([0; 32])));
    let mut held: alloc::vec::IntoIter<([u8; 4], DeviceId)> = Vec::new().into_iter();
    let mut last: Option<([u8; 4], DeviceId)> = None;
    core::iter::from_fn(move || {
        loop {
            if let Some(claim) = held.next() {
                if last.is_some_and(|before| claim <= before) {
                    // Out of order would loop: what is read so far stands.
                    from = None;
                    held = Vec::new().into_iter();
                    return None;
                }
                last = Some(claim);
                return Some(claim);
            }
            let at = from?;
            let next = page(at);
            from = match next.last() {
                Some((address, device)) if next.len() >= CLAIMS_PAGE => after(*address, *device),
                _ => None,
            };
            if next.is_empty() {
                return None;
            }
            held = next.into_iter();
        }
    })
}

/// The claim just after this one in address and then device order.
fn after(address: [u8; 4], device: DeviceId) -> Option<([u8; 4], DeviceId)> {
    let mut bytes = *device.as_bytes();
    for byte in bytes.iter_mut().rev() {
        if *byte == u8::MAX {
            *byte = 0;
        } else {
            *byte = byte.saturating_add(1);
            return Some((address, DeviceId::from_bytes(bytes)));
        }
    }
    let next = u32::from_be_bytes(address).checked_add(1)?;
    Some((next.to_be_bytes(), DeviceId::from_bytes([0; 32])))
}

/// Two names in ASCII lower case order, without lowering either.
fn lower_order(one: &str, two: &str) -> core::cmp::Ordering {
    one.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(two.bytes().map(|byte| byte.to_ascii_lowercase()))
}

/// A layer as a state holds it: the layer, and the devices it leaves out of
/// it — those skipped against the batch's ancestors, and those the base or a
/// second batch also speaks of, which the state's changes answer for.
#[derive(Clone)]
struct Laid {
    layer: Arc<Layer>,
    left_out: Arc<BTreeSet<DeviceId>>,
}

impl Laid {
    fn get(&self, device: &DeviceId) -> Option<Arc<DeviceLeaf>> {
        if self.left_out.contains(device) {
            return None;
        }
        self.layer.entry(device).map(|entry| self.layer.leaf_of(*device, &entry))
    }

    fn iter(&self) -> impl Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + Send + '_ {
        self.iter_after(None)
    }

    fn iter_after(
        &self,
        from: Option<DeviceId>,
    ) -> impl Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + Send + '_ {
        self.layer
            .devices_after(from)
            .filter(|(device, _)| !self.left_out.contains(device))
            .map(|(device, entry)| (device, self.layer.leaf_of(device, &entry)))
    }
}

/// The devices a state starts from.
#[derive(Clone)]
enum Base {
    /// In memory, shared by every copy.
    Memory(Arc<Shared>),
    /// In a store, believed through the tree.
    Kept(Arc<dyn MemberStore>),
}

impl Default for Base {
    fn default() -> Self {
        Self::Memory(Arc::default())
    }
}

/// A base in memory: the leaves, and the indexes over them.
#[derive(Default)]
struct Shared {
    leaves: BTreeMap<DeviceId, Arc<DeviceLeaf>>,
    keys: BTreeMap<(KeyId, DeviceId), KeyPurpose>,
    addresses: BTreeSet<([u8; 4], DeviceId)>,
    names: BTreeSet<(String, DeviceId)>,
    /// Its devices by a derived value, by derivation, built as asked.
    derived: Derived,
}

/// The devices of a state: their leaves, which device holds which key and which
/// address, and the tree over them.
///
/// The base, and on top of it what changed: a leaf, or `None` where a device
/// was removed; and the same for the indexes.
#[derive(Clone, Default)]
pub struct Members {
    base: Base,
    /// Whole batches, in the order their batches were admitted, between the
    /// base and the changes. A device is in at most one of them, and in
    /// neither the base nor the changes where it is.
    layers: Vec<Laid>,
    leaves: BTreeMap<DeviceId, Option<Arc<DeviceLeaf>>>,
    keys: BTreeMap<(KeyId, DeviceId), Option<KeyPurpose>>,
    addresses: BTreeMap<([u8; 4], DeviceId), bool>,
    names: BTreeMap<(String, DeviceId), bool>,
    len: usize,
    tree: merkle::Tree,
}

impl core::fmt::Debug for Members {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.base {
            Base::Memory(_) => f.debug_list().entries(self.values()).finish(),
            // A million devices are not printed.
            Base::Kept(_) => f
                .debug_struct("Members")
                .field("len", &self.len)
                .field("root", &self.root())
                .finish_non_exhaustive(),
        }
    }
}

/// Two sets of members are equal when their trees are: the root commits to
/// every leaf, record and settings alike.
impl PartialEq for Members {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.tree.root() == other.tree.root()
    }
}

impl Eq for Members {}

impl Members {
    /// No devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The devices `store` holds, under the tree with this root.
    ///
    /// `root` is the one thing believed: it must come from somewhere the store
    /// does not, a signed root or the machine's own checkpoint.
    #[must_use]
    pub fn stored(store: Arc<dyn MemberStore>, root: merkle::Hash) -> Self {
        Self {
            len: store.count(),
            tree: merkle::Tree::stored(root, merkle::source_of(Arc::clone(&store))),
            base: Base::Kept(store),
            layers: Vec::new(),
            leaves: BTreeMap::new(),
            keys: BTreeMap::new(),
            addresses: BTreeMap::new(),
            names: BTreeMap::new(),
        }
    }

    /// The store the base is kept in, if it is not in memory.
    #[must_use]
    pub fn store(&self) -> Option<&Arc<dyn MemberStore>> {
        match &self.base {
            Base::Kept(store) => Some(store),
            Base::Memory(_) => None,
        }
    }

    /// The device with this id, if it is a member.
    #[must_use]
    pub fn get(&self, device: &DeviceId) -> Option<Arc<DeviceLeaf>> {
        match self.leaves.get(device) {
            Some(changed) => changed.clone(),
            None => self
                .layers
                .iter()
                .rev()
                .find_map(|laid| laid.get(device))
                .or_else(|| self.base_leaf(device)),
        }
    }

    /// Lays `layer` over these members, leaving out the devices in
    /// `left_out`: every other device it admits becomes a member, read from
    /// the layer.
    ///
    /// None of those may be in the base or among the changes: derivation lays
    /// a batch's layer before it changes anything, and leaves out what its
    /// batch skipped against its ancestors and what anything else names.
    pub fn lay(&mut self, layer: Arc<Layer>, left_out: Arc<BTreeSet<DeviceId>>) {
        let (tree, leaving) = layer.laid_over(&self.tree, &left_out);
        self.len = self.len.saturating_add(layer.len().saturating_sub(leaving));
        self.tree = tree;
        self.layers.push(Laid { layer, left_out });
    }

    /// Whether the changes on top of the base and the layers say anything of
    /// `device`: a new leaf, or its removal.
    #[must_use]
    pub fn has_change(&self, device: &DeviceId) -> bool {
        self.leaves.contains_key(device)
    }

    /// The devices the changes on top of the base and the layers speak of, in
    /// order.
    pub fn changed(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.leaves.keys().copied()
    }

    /// The layers laid, in order, each with the devices it leaves out.
    pub fn layers(&self) -> impl Iterator<Item = (&Arc<Layer>, &BTreeSet<DeviceId>)> {
        self.layers.iter().map(|laid| (&laid.layer, laid.left_out.as_ref()))
    }

    /// A device's leaf in the base, checked against the tree where the base is
    /// a store.
    fn base_leaf(&self, device: &DeviceId) -> Option<Arc<DeviceLeaf>> {
        match &self.base {
            Base::Memory(shared) => shared.leaves.get(device).cloned(),
            Base::Kept(store) => {
                // The device is not among the changes, so the tree holds at its
                // position what the base holds.
                let committed = self.tree.get(&DeviceLeaf::position(device));
                match (committed, store.leaf(device)) {
                    (None, None) => None,
                    (Some(value), Some(leaf))
                        if leaf.record.id == *device && leaf.value_hash() == value =>
                    {
                        Some(Arc::new(leaf))
                    }
                    _ => {
                        store.tampered();
                        None
                    }
                }
            }
        }
    }

    /// Whether this device is a member.
    #[must_use]
    pub fn contains_key(&self, device: &DeviceId) -> bool {
        self.get(device).is_some()
    }

    /// How many members there are.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The members' ids, in order.
    pub fn keys(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.iter().map(|(device, _)| device)
    }

    /// The members, by id.
    pub fn values(&self) -> impl Iterator<Item = Arc<DeviceLeaf>> + '_ {
        self.iter().map(|(_, leaf)| leaf)
    }

    /// The members with their ids, by id: the base and the changes merged.
    pub fn iter(&self) -> impl Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + '_ {
        self.iter_after(None)
    }

    /// The members after `from`, by id, as [`Self::iter`] gives them: a page
    /// of a listing begins where the last ended, with no pass over those
    /// before, in memory, in a store or in a batch alike.
    pub fn iter_after(
        &self,
        from: Option<DeviceId>,
    ) -> impl Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + '_ {
        let mut base = self.lower_iter(from).peekable();
        let lower = from.map_or(core::ops::Bound::Unbounded, core::ops::Bound::Excluded);
        let mut over = self.leaves.range((lower, core::ops::Bound::Unbounded)).peekable();
        core::iter::from_fn(move || {
            loop {
                let take_over = match (base.peek(), over.peek()) {
                    (None, None) => return None,
                    (Some(_), None) => false,
                    (None, Some(_)) => true,
                    (Some((base_id, _)), Some((over_id, _))) => *over_id <= base_id,
                };
                if take_over {
                    let (device, changed) = over.next()?;
                    // A change replaces what the base holds under that id.
                    if base.peek().is_some_and(|(base_id, _)| base_id == device) {
                        base.next();
                    }
                    if let Some(leaf) = changed {
                        return Some((*device, Arc::clone(leaf)));
                    }
                } else {
                    return base.next();
                }
            }
        })
    }

    /// The base's leaves and the layers' after `from`, merged by id: what the
    /// changes are laid over. Where two answer for one id, which derivation
    /// never makes, the later layer does.
    fn lower_iter(
        &self,
        from: Option<DeviceId>,
    ) -> impl Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + '_ {
        let mut sources: Vec<Source<'_>> = Vec::with_capacity(self.layers.len().saturating_add(1));
        sources.push(
            (alloc::boxed::Box::new(self.base_iter_after(from))
                as alloc::boxed::Box<dyn Iterator<Item = _> + Send>)
                .peekable(),
        );
        for laid in &self.layers {
            sources.push(
                (alloc::boxed::Box::new(laid.iter_after(from))
                    as alloc::boxed::Box<dyn Iterator<Item = _> + Send>)
                    .peekable(),
            );
        }
        core::iter::from_fn(move || {
            let lowest = sources
                .iter_mut()
                .filter_map(|source| source.peek().map(|(device, _)| *device))
                .min()?;
            let mut found = None;
            for source in &mut sources {
                if source.peek().is_some_and(|(device, _)| *device == lowest) {
                    found = source.next();
                }
            }
            found
        })
    }

    /// The base's leaves by id, checked where the base is a store. A device
    /// among the changes is passed over unchecked: the changes answer for it.
    fn base_iter(&self) -> impl Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + '_ {
        self.base_iter_after(None)
    }

    /// The base's leaves after `from`, as [`Self::base_iter`] gives them.
    fn base_iter_after(
        &self,
        from: Option<DeviceId>,
    ) -> impl Iterator<Item = (DeviceId, Arc<DeviceLeaf>)> + '_ {
        let lower = from.map_or(core::ops::Bound::Unbounded, core::ops::Bound::Excluded);
        let mut memory = match &self.base {
            Base::Memory(shared) => Some(shared.leaves.range((lower, core::ops::Bound::Unbounded))),
            Base::Kept(_) => None,
        };
        let mut page: alloc::vec::IntoIter<DeviceLeaf> = Vec::new().into_iter();
        let mut after: Option<DeviceId> = from;
        let mut finished = false;
        core::iter::from_fn(move || {
            if let Some(memory) = memory.as_mut() {
                return memory.next().map(|(device, leaf)| (*device, Arc::clone(leaf)));
            }
            let Base::Kept(store) = &self.base else { return None };
            loop {
                if let Some(leaf) = page.next() {
                    let device = leaf.record.id;
                    after = Some(device);
                    if self.leaves.contains_key(&device)
                        || self.tree.get(&DeviceLeaf::position(&device)) == Some(leaf.value_hash())
                    {
                        return Some((device, Arc::new(leaf)));
                    }
                    store.tampered();
                    continue;
                }
                if finished {
                    return None;
                }
                let next = store.leaves_after(after.as_ref(), PAGE);
                finished = next.len() < PAGE;
                // A store answering out of order, or with what it was not
                // asked for, would loop or skip: stop believing it.
                let first_too_low = next
                    .first()
                    .is_some_and(|first| after.is_some_and(|last| first.record.id <= last));
                let unordered = next
                    .windows(2)
                    .any(|pair| matches!(pair, [one, two] if one.record.id >= two.record.id));
                if first_too_low || unordered {
                    store.tampered();
                    return None;
                }
                if next.is_empty() {
                    return None;
                }
                page = next.into_iter();
            }
        })
    }

    /// Admits `record`, or replaces the record of the device it names, keeping
    /// the settings it had. The record it replaced, if any.
    pub fn insert(&mut self, device: DeviceId, record: DeviceRecord) -> Option<Arc<DeviceLeaf>> {
        let settings = self.get(&device).map(|held| held.settings.clone()).unwrap_or_default();
        self.put(device, DeviceLeaf { record, settings })
    }

    /// Removes a member. Its leaf, if it was one.
    pub fn remove(&mut self, device: &DeviceId) -> Option<Arc<DeviceLeaf>> {
        let gone = self.get(device)?;
        self.unindex(device, &gone);
        self.leaves.insert(*device, None);
        self.tree.remove(&DeviceLeaf::position(device));
        self.len = self.len.saturating_sub(1);
        Some(gone)
    }

    /// Puts a whole leaf, record and settings, in place of what its device had.
    /// A leaf equal to the one held changes nothing.
    pub fn insert_leaf(&mut self, leaf: DeviceLeaf) {
        let device = leaf.record.id;
        if self.get(&device).is_some_and(|held| *held == leaf) {
            return;
        }
        self.put(device, leaf);
    }

    /// Changes the record of a member in place, keeping its settings. A device
    /// that is not a member is left alone.
    pub fn modify(&mut self, device: &DeviceId, change: impl FnOnce(&mut DeviceRecord)) {
        let Some(held) = self.get(device) else { return };
        let mut leaf = (*held).clone();
        change(&mut leaf.record);
        if leaf != *held {
            self.put(*device, leaf);
        }
    }

    /// Removes every member.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Sets a member's settings. A device that is not a member is left alone.
    pub fn set_settings(&mut self, device: DeviceId, settings: DeviceSettings) {
        let Some(held) = self.get(&device) else { return };
        if held.settings == settings {
            return;
        }
        let record = held.record.clone();
        self.put(device, DeviceLeaf { record, settings });
    }

    /// A member's settings, where they are not the default.
    #[must_use]
    pub fn settings(&self, device: &DeviceId) -> Option<DeviceSettings> {
        self.get(device)
            .map(|leaf| leaf.settings.clone())
            .filter(|settings| *settings != DeviceSettings::default())
    }

    /// The members whose settings are not the default, with them, by id.
    pub fn changed_settings(&self) -> impl Iterator<Item = (DeviceId, DeviceSettings)> + '_ {
        self.iter()
            .filter(|(_, leaf)| leaf.settings != DeviceSettings::default())
            .map(|(device, leaf)| (device, leaf.settings.clone()))
    }

    /// The member holding `key` for `purpose`; of two, the one with the lower
    /// id.
    #[must_use]
    pub fn holding(&self, key: &KeyId, purpose: Option<KeyPurpose>) -> Option<Arc<DeviceLeaf>> {
        self.holding_for(key, |held_for| purpose.is_none_or(|purpose| held_for == purpose))
    }

    /// The member holding `key` for a purpose `accepts`; of two, the one with
    /// the lower id.
    #[must_use]
    pub fn holding_for(
        &self,
        key: &KeyId,
        accepts: impl Fn(KeyPurpose) -> bool,
    ) -> Option<Arc<DeviceLeaf>> {
        let from = (*key, DeviceId::from_bytes([0; 32]));
        // Every device said to hold the key, with what for and whether a
        // store said so.
        let mut holders: BTreeMap<DeviceId, (KeyPurpose, bool)> = BTreeMap::new();
        match &self.base {
            Base::Memory(shared) => {
                for ((_, device), purpose) in
                    shared.keys.range(from..).take_while(|((held, _), _)| held == key)
                {
                    holders.insert(*device, (*purpose, false));
                }
            }
            Base::Kept(store) => {
                for (device, purpose) in store.key_holders(key) {
                    holders.insert(device, (purpose, true));
                }
            }
        }
        for laid in &self.layers {
            for (device, purpose) in laid.layer.holding(key) {
                if !laid.left_out.contains(&device) {
                    holders.insert(device, (purpose, false));
                }
            }
        }
        for ((_, device), purpose) in
            self.keys.range(from..).take_while(|((held, _), _)| held == key)
        {
            match purpose {
                Some(purpose) => holders.insert(*device, (*purpose, false)),
                None => holders.remove(device),
            };
        }
        holders.into_iter().filter(|(_, (purpose, _))| accepts(*purpose)).find_map(
            |(device, (purpose, from_store))| {
                let leaf = self.get(&device)?;
                // A store's index is a hint: its hit stands only if the leaf
                // it names holds the key, for that.
                let holds = leaf
                    .record
                    .keys
                    .iter()
                    .any(|entry| entry.key_id() == *key && entry.purpose == purpose);
                if from_store && !holds {
                    self.told_tampered();
                    return None;
                }
                Some(leaf)
            },
        )
    }

    /// The first of the lowest `count` consecutive addresses from 1 to `last`
    /// that no member is claimed to hold, read as [`Self::holding_address`]
    /// reads one: the base's claims and each layer's, but the devices a layer
    /// leaves out, then the changes, which take a claim away or add one.
    ///
    /// Every index read once, in address order, a page at a time, rather than
    /// asked once for each address: a million devices holding consecutive
    /// addresses cost a pass, where asking took minutes (`scalable-membership`
    /// 16.7). A claim a store's index makes is not checked against its leaf
    /// here, as `holding_address` checks it. What that check stops is a store
    /// claiming an address that is free, which here only skips it; a store
    /// hiding a holder is believed by both, the index being the only place an
    /// address is looked up by.
    #[must_use]
    pub fn lowest_unclaimed(&self, last: u32, count: u32) -> Option<u32> {
        let count = count.max(1);
        let mut start = 1_u32;
        for address in self.claimed() {
            let address = u32::from_be_bytes(address);
            if address < start {
                continue;
            }
            if address.saturating_sub(start) >= count {
                break;
            }
            start = address.checked_add(1)?;
        }
        let end = start.checked_add(count.saturating_sub(1))?;
        (end <= last).then_some(start)
    }

    /// Every address some member is claimed to hold, each once, ascending.
    fn claimed(&self) -> impl Iterator<Item = [u8; 4]> + '_ {
        let mut sources: Vec<Box<dyn Iterator<Item = ([u8; 4], DeviceId)> + '_>> = Vec::new();
        match &self.base {
            Base::Memory(shared) => sources.push(Box::new(shared.addresses.iter().copied())),
            Base::Kept(store) => {
                let store = Arc::clone(store);
                sources.push(Box::new(paged(move |from| {
                    store.address_claims_from(from, CLAIMS_PAGE)
                })));
            }
        }
        for laid in &self.layers {
            let left_out = Arc::clone(&laid.left_out);
            sources.push(Box::new(
                laid.layer.claims().filter(move |(_, device)| !left_out.contains(device)),
            ));
        }
        let mut heads: alloc::collections::BinaryHeap<Head> = alloc::collections::BinaryHeap::new();
        for (index, source) in sources.iter_mut().enumerate() {
            if let Some(claim) = source.next() {
                heads.push(core::cmp::Reverse((claim, index)));
            }
        }
        let changes = &self.addresses;
        let mut last: Option<[u8; 4]> = None;
        let mut changed = changes.iter().peekable();
        core::iter::from_fn(move || {
            loop {
                // The next address any source or change names.
                let below = heads.peek().map(|core::cmp::Reverse(((address, _), _))| *address);
                let changed_at = changed.peek().map(|((address, _), _)| *address);
                let address = match (below, changed_at) {
                    (None, None) => return None,
                    (Some(one), None) | (None, Some(one)) => one,
                    (Some(one), Some(two)) => one.min(two),
                };
                // Who the sources say, at this address, and what changed.
                let mut claimants: Vec<DeviceId> = Vec::new();
                while let Some(core::cmp::Reverse(((held, device), index))) = heads.peek().copied()
                {
                    if held != address {
                        break;
                    }
                    heads.pop();
                    claimants.push(device);
                    if let Some(next) = sources.get_mut(index).and_then(Iterator::next) {
                        heads.push(core::cmp::Reverse((next, index)));
                    }
                }
                let mut added = false;
                while let Some(((held, device), holds)) = changed.peek().copied() {
                    if *held != address {
                        break;
                    }
                    changed.next();
                    if *holds {
                        added = true;
                    } else {
                        claimants.retain(|claimant| claimant != device);
                    }
                }
                if (added || !claimants.is_empty()) && last != Some(address) {
                    last = Some(address);
                    return Some(address);
                }
            }
        })
    }

    /// The members assigned `address`, by id. In a derived state there is at
    /// most one.
    #[must_use]
    pub fn holding_address(&self, address: [u8; 4]) -> Vec<DeviceId> {
        let from = (address, DeviceId::from_bytes([0; 32]));
        // Every device said to hold it, and whether a store said so.
        let mut holders: BTreeMap<DeviceId, bool> = BTreeMap::new();
        match &self.base {
            Base::Memory(shared) => {
                for (_, device) in
                    shared.addresses.range(from..).take_while(|(held, _)| *held == address)
                {
                    holders.insert(*device, false);
                }
            }
            Base::Kept(store) => {
                for device in store.address_holders(address) {
                    holders.insert(device, true);
                }
            }
        }
        for laid in &self.layers {
            for device in laid.layer.assigning(address) {
                if !laid.left_out.contains(&device) {
                    holders.insert(device, false);
                }
            }
        }
        for ((_, device), holds) in
            self.addresses.range(from..).take_while(|((held, _), _)| *held == address)
        {
            if *holds {
                holders.insert(*device, false);
            } else {
                holders.remove(device);
            }
        }
        holders
            .into_iter()
            .filter(|(device, from_store)| {
                if !from_store {
                    return true;
                }
                let holds =
                    self.get(device).is_some_and(|leaf| leaf.settings.ipv4 == Some(address));
                if !holds {
                    self.told_tampered();
                }
                holds
            })
            .map(|(device, _)| device)
            .collect()
    }

    /// The members that derive `value` under `derivation`, by id: asked of an
    /// index in the base and each layer, built there the first time the
    /// derivation is asked, and of the changes, which are few. Every one is
    /// held to the derivation again and to being a member, so an index a
    /// store answers can hide a device and never add one.
    #[must_use]
    pub fn deriving(&self, derivation: &Derivation<'_>, value: [u8; 4]) -> Vec<DeviceId> {
        let mut found: BTreeSet<DeviceId> = BTreeSet::new();
        match &self.base {
            Base::Memory(shared) => {
                let index = built_index(
                    &shared.derived,
                    &derivation.tag,
                    shared.leaves.keys().copied(),
                    derivation.of,
                );
                found.extend(in_index(&index, value));
            }
            Base::Kept(store) => {
                let held = store.derived_holders(&derivation.tag, value).unwrap_or_else(|| {
                    let mut rows: Vec<([u8; 4], DeviceId)> = Vec::new();
                    for (device, _) in self.base_iter() {
                        rows.push(((derivation.of)(&device), device));
                        if rows.len() >= PAGE.saturating_mul(64) {
                            store.put_derived(&derivation.tag, &rows);
                            rows.clear();
                        }
                    }
                    store.put_derived(&derivation.tag, &rows);
                    store.derived_holders(&derivation.tag, value).unwrap_or_default()
                });
                found.extend(held);
            }
        }
        for laid in &self.layers {
            found.extend(
                laid.layer
                    .deriving(derivation, value)
                    .into_iter()
                    .filter(|device| !laid.left_out.contains(device)),
            );
        }
        for (device, changed) in &self.leaves {
            if changed.is_some() && (derivation.of)(device) == value {
                found.insert(*device);
            }
        }
        found
            .into_iter()
            .filter(|device| (derivation.of)(device) == value && self.contains_key(device))
            .collect()
    }

    /// The full members, by id: few in a fleet of light boards, and found
    /// without reading the boards. A layer admits all its devices in its
    /// batch's mode, so a light batch's are passed over whole; the base's are
    /// asked of an index of its full members, built once the first time; the
    /// changes are looked at. Every one is held to its leaf saying full.
    #[must_use]
    pub fn full_members(&self) -> Vec<DeviceId> {
        const FULL: [u8; 4] = [1, 0, 0, 0];
        let mut found: BTreeSet<DeviceId> = BTreeSet::new();
        match &self.base {
            Base::Memory(shared) => found.extend(
                shared
                    .leaves
                    .iter()
                    .filter(|(_, leaf)| leaf.settings.mode == Mode::Full)
                    .map(|(device, _)| *device),
            ),
            Base::Kept(store) => {
                let tag = *b"peerfectly full members, base v1";
                let held = store.derived_holders(&tag, FULL).unwrap_or_else(|| {
                    let rows: Vec<([u8; 4], DeviceId)> = self
                        .base_iter()
                        .filter(|(_, leaf)| leaf.settings.mode == Mode::Full)
                        .map(|(device, _)| (FULL, device))
                        .collect();
                    store.put_derived(&tag, &rows);
                    rows.into_iter().map(|(_, device)| device).collect()
                });
                found.extend(held);
            }
        }
        for laid in self.layers.iter().filter(|laid| laid.layer.mode == Mode::Full) {
            found.extend(laid.iter().map(|(device, _)| device));
        }
        found.extend(
            self.leaves.iter().filter(|(_, changed)| changed.is_some()).map(|(device, _)| *device),
        );
        found
            .into_iter()
            .filter(|device| self.get(device).is_some_and(|leaf| leaf.settings.mode == Mode::Full))
            .collect()
    }

    /// The admins, by id: few in any network, and found without reading every
    /// member. A batch admits members only, so the layers hold none; the
    /// base's are asked of an index of its admins, built once the first time;
    /// the changes are looked at. Every one is held to its leaf saying admin.
    #[must_use]
    pub fn admins(&self) -> Vec<DeviceId> {
        const ADMIN: [u8; 4] = [1, 0, 0, 0];
        let mut found: BTreeSet<DeviceId> = BTreeSet::new();
        match &self.base {
            Base::Memory(shared) => found.extend(
                shared
                    .leaves
                    .iter()
                    .filter(|(_, leaf)| leaf.record.role == Role::Admin)
                    .map(|(device, _)| *device),
            ),
            Base::Kept(store) => {
                let tag = *b"peerfectly admin members, base 1";
                let held = store.derived_holders(&tag, ADMIN).unwrap_or_else(|| {
                    let rows: Vec<([u8; 4], DeviceId)> = self
                        .base_iter()
                        .filter(|(_, leaf)| leaf.record.role == Role::Admin)
                        .map(|(device, _)| (ADMIN, device))
                        .collect();
                    store.put_derived(&tag, &rows);
                    rows.into_iter().map(|(_, device)| device).collect()
                });
                found.extend(held);
            }
        }
        found.extend(
            self.leaves.iter().filter(|(_, changed)| changed.is_some()).map(|(device, _)| *device),
        );
        found
            .into_iter()
            .filter(|device| self.get(device).is_some_and(|leaf| leaf.record.role == Role::Admin))
            .collect()
    }

    /// The members answering to `name`, ASCII case aside, by id. Names are
    /// unique in a network a person keeps; two answering is a question the
    /// caller asks the person.
    #[must_use]
    pub fn named(&self, name: &str) -> Vec<Arc<DeviceLeaf>> {
        let lower = name.to_ascii_lowercase();
        let from = (lower.clone(), DeviceId::from_bytes([0; 32]));
        let mut holders: BTreeMap<DeviceId, bool> = BTreeMap::new();
        match &self.base {
            Base::Memory(shared) => {
                for (_, device) in
                    shared.names.range(from.clone()..).take_while(|(held, _)| *held == lower)
                {
                    holders.insert(*device, false);
                }
            }
            Base::Kept(store) => {
                for device in store.name_holders(&lower) {
                    holders.insert(device, true);
                }
            }
        }
        for laid in &self.layers {
            for device in laid.layer.named(&lower) {
                if !laid.left_out.contains(&device) {
                    holders.insert(device, false);
                }
            }
        }
        for ((_, device), holds) in
            self.names.range(from..).take_while(|((held, _), _)| *held == lower)
        {
            if *holds {
                holders.insert(*device, false);
            } else {
                holders.remove(device);
            }
        }
        holders
            .into_iter()
            .filter_map(|(device, from_store)| {
                let leaf = self.get(&device)?;
                let holds = leaf.record.name.eq_ignore_ascii_case(name);
                if from_store && !holds {
                    self.told_tampered();
                }
                holds.then_some(leaf)
            })
            .collect()
    }

    /// Tells the store, if there is one, that it answered what is not so.
    fn told_tampered(&self) {
        if let Base::Kept(store) = &self.base {
            store.tampered();
        }
    }

    /// The root of the tree over the members.
    #[must_use]
    pub fn root(&self) -> merkle::Hash {
        self.tree.root()
    }

    /// The tree over the members.
    #[must_use]
    pub const fn tree(&self) -> &merkle::Tree {
        &self.tree
    }

    /// The devices whose leaf differs between these members and `other`, or
    /// that only one of them holds, in order; `None` where the two do not rest
    /// on the same base, and only walking both can say.
    ///
    /// What follows a roster's changes without walking every device: two
    /// states derived over one base differ only where their changes do.
    #[must_use]
    pub fn differing(&self, other: &Self) -> Option<Vec<DeviceId>> {
        let same_base = match (&self.base, &other.base) {
            (Base::Memory(one), Base::Memory(two)) => Arc::ptr_eq(one, two),
            (Base::Kept(one), Base::Kept(two)) => {
                core::ptr::eq(Arc::as_ptr(one).cast::<()>(), Arc::as_ptr(two).cast::<()>())
                    && self.tree.stored_root() == other.tree.stored_root()
            }
            _ => false,
        };
        if !same_base {
            return None;
        }
        let same_layer = |one: &Laid, two: &Laid| {
            Arc::ptr_eq(&one.layer, &two.layer) && one.left_out == two.left_out
        };
        let shared = self.layers.len().min(other.layers.len());
        if !self.layers.iter().zip(&other.layers).all(|(one, two)| same_layer(one, two)) {
            return None;
        }
        // The layers one has and the other not differ in every device they
        // admit; a batch's arrival is the one time that walks its devices.
        let extra = self
            .layers
            .get(shared..)
            .unwrap_or_default()
            .iter()
            .chain(other.layers.get(shared..).unwrap_or_default());
        let touched: BTreeSet<DeviceId> = self
            .leaves
            .keys()
            .chain(other.leaves.keys())
            .copied()
            .chain(extra.flat_map(|laid| laid.iter().map(|(device, _)| device)))
            .collect();
        Some(
            touched
                .into_iter()
                .filter(|device| match (self.get(device), other.get(device)) {
                    (None, None) => false,
                    (Some(one), Some(two)) => !Arc::ptr_eq(&one, &two) && one != two,
                    _ => true,
                })
                .collect(),
        )
    }

    /// What changed on top of the base, by id: each device's new leaf, or
    /// `None` where it was removed. With [`merkle::Tree::dropped`] and
    /// [`merkle::Tree::fresh`], what a store writes to become these members.
    pub fn changes(&self) -> impl Iterator<Item = (DeviceId, Option<Arc<DeviceLeaf>>)> + '_ {
        let laid = self
            .layers
            .iter()
            .flat_map(Laid::iter)
            .filter(|(device, _)| !self.leaves.contains_key(device))
            .map(|(device, leaf)| (device, Some(leaf)));
        self.leaves.iter().map(|(device, changed)| (*device, changed.clone())).chain(laid)
    }

    /// Folds the changes into a new shared base, so that copies made from here
    /// share all of it: what a state becomes when it is the base others are
    /// derived from. A base in a store is folded by writing the store.
    pub fn flatten(&mut self) {
        let Base::Memory(shared) = &self.base else { return };
        if self.leaves.is_empty() && self.layers.is_empty() {
            return;
        }
        let mut merged = Shared {
            leaves: shared.leaves.clone(),
            keys: shared.keys.clone(),
            addresses: shared.addresses.clone(),
            names: shared.names.clone(),
            derived: Mutex::new(Vec::new()),
        };
        for (device, leaf) in self.layers.iter().flat_map(Laid::iter) {
            for entry in &leaf.record.keys {
                merged.keys.insert((entry.key_id(), device), entry.purpose);
            }
            if let Some(address) = leaf.settings.ipv4 {
                merged.addresses.insert((address, device));
            }
            merged.names.insert((leaf.record.name.to_ascii_lowercase(), device));
            merged.leaves.insert(device, leaf);
        }
        for (device, changed) in &self.leaves {
            match changed {
                Some(leaf) => merged.leaves.insert(*device, Arc::clone(leaf)),
                None => merged.leaves.remove(device),
            };
        }
        for (entry, purpose) in &self.keys {
            match purpose {
                Some(purpose) => merged.keys.insert(*entry, *purpose),
                None => merged.keys.remove(entry),
            };
        }
        for (entry, holds) in &self.addresses {
            if *holds {
                merged.addresses.insert(*entry);
            } else {
                merged.addresses.remove(entry);
            }
        }
        for (entry, holds) in &self.names {
            if *holds {
                merged.names.insert(entry.clone());
            } else {
                merged.names.remove(entry);
            }
        }
        self.base = Base::Memory(Arc::new(merged));
        self.layers.clear();
        self.leaves.clear();
        self.keys.clear();
        self.addresses.clear();
        self.names.clear();
    }

    fn put(&mut self, device: DeviceId, leaf: DeviceLeaf) -> Option<Arc<DeviceLeaf>> {
        let hash = leaf.value_hash();
        let previous = self.get(&device);
        if let Some(previous) = &previous {
            self.unindex(&device, previous);
        } else {
            self.len = self.len.saturating_add(1);
        }
        for entry in &leaf.record.keys {
            self.keys.insert((entry.key_id(), device), Some(entry.purpose));
        }
        if let Some(address) = leaf.settings.ipv4 {
            self.addresses.insert((address, device), true);
        }
        self.names.insert((leaf.record.name.to_ascii_lowercase(), device), true);
        self.leaves.insert(device, Some(Arc::new(leaf)));
        self.tree.insert(DeviceLeaf::position(&device), hash);
        previous
    }

    /// Takes what `leaf` put in the indexes out of them.
    fn unindex(&mut self, device: &DeviceId, leaf: &DeviceLeaf) {
        for entry in &leaf.record.keys {
            self.keys.insert((entry.key_id(), *device), None);
        }
        if let Some(address) = leaf.settings.ipv4 {
            self.addresses.insert((address, *device), false);
        }
        self.names.insert((leaf.record.name.to_ascii_lowercase(), *device), false);
    }
}

impl FromIterator<DeviceLeaf> for Members {
    fn from_iter<I: IntoIterator<Item = DeviceLeaf>>(leaves: I) -> Self {
        let mut members = Self::new();
        for leaf in leaves {
            members.put(leaf.record.id, leaf);
        }
        members.flatten();
        members
    }
}

/// What a set of members needs of a list of leaves for tests and fixtures.
impl Members {
    /// The members' leaves, by id, as plain values.
    #[must_use]
    pub fn leaves(&self) -> Vec<DeviceLeaf> {
        self.values().map(|leaf| (*leaf).clone()).collect()
    }
}
