//! A full member's log replayed, timed a phase at a time: the operations, the
//! batches' pieces, the root, with the layers on disk and in memory.
//!
//! Run on purpose, in release, over a network's directory holding `roster.log`
//! and `pieces.log` (never its `identity`):
//! `PEERFECTLY_REPLAY=<dir> cargo test -p member-store --release --test replay -- --ignored --nocapture`.
//!
//! Found in the testbed (`light-streaming`, 2026-12-06): a device joining a
//! network that had admitted nine lots of a thousand took 47 s to take it on,
//! and wrote 35 MB of layers. Laying a lot walked its entries tree on disk
//! for every device it left out, at every derivation: 57 million nodes read,
//! 79 s here where memory took one. Counted with the tree it lays, 2 s.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "a measurement run by hand, which reports failure by panicking"
)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use roster::batch::BatchEntry;
use roster::id::{DeviceId, KeyId, OperationId};
use roster::members::LayerStore;
use roster::merkle::{Hash, NodeSink, NodeSource, Stored};
use roster::roster::Roster;

/// The records of one of the daemon's logs: each a big-endian `u32` length,
/// then that many bytes.
fn records(path: &Path) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).unwrap_or_default();
    let mut records = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        records.push(bytes[at + 4..at + 4 + len].to_vec());
        at += 4 + len;
    }
    records
}

/// Every call to the layers, counted and timed by method.
struct Counted {
    inner: Arc<member_store::Layers>,
    calls: Mutex<BTreeMap<&'static str, (usize, f64, usize)>>,
}

impl Counted {
    fn time<T>(&self, method: &'static str, rows: usize, call: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = call();
        let took = started.elapsed().as_secs_f64();
        let mut calls = self.calls.lock().unwrap();
        let entry = calls.entry(method).or_insert((0, 0.0, 0));
        entry.0 += 1;
        entry.1 += took;
        entry.2 += rows;
        out
    }

    fn report(&self) {
        for (method, (count, seconds, rows)) in self.calls.lock().unwrap().iter() {
            println!("    {method:20} {count:7} calls {rows:9} rows {seconds:8.2} s");
        }
    }
}

impl NodeSource for Counted {
    fn node(&self, hash: &Hash) -> Option<Stored> {
        self.time("node", 1, || self.inner.node(hash))
    }
    fn tampered(&self) {
        NodeSource::tampered(&*self.inner);
    }
}

impl NodeSink for Counted {
    fn put_nodes(&self, nodes: &[(Hash, Stored)]) {
        self.time("put_nodes", nodes.len(), || self.inner.put_nodes(nodes));
    }
}

impl LayerStore for Counted {
    fn put(&self, batch: &OperationId, entries: &[BatchEntry]) -> roster::Result<()> {
        self.time("put", entries.len(), || self.inner.put(batch, entries))
    }
    fn entry(&self, batch: &OperationId, device: &DeviceId) -> Option<BatchEntry> {
        self.time("entry", 1, || self.inner.entry(batch, device))
    }
    fn entries_after(
        &self,
        batch: &OperationId,
        after: Option<&DeviceId>,
        count: usize,
    ) -> Vec<(DeviceId, BatchEntry)> {
        self.time("entries_after", count, || self.inner.entries_after(batch, after, count))
    }
    fn key_holders(&self, batch: &OperationId, key: &KeyId) -> Vec<DeviceId> {
        self.time("key_holders", 1, || self.inner.key_holders(batch, key))
    }
    fn address_holders(&self, batch: &OperationId, address: [u8; 4]) -> Vec<DeviceId> {
        self.time("address_holders", 1, || self.inner.address_holders(batch, address))
    }
    fn addresses(&self, batch: &OperationId) -> Vec<[u8; 4]> {
        self.time("addresses", 1, || self.inner.addresses(batch))
    }
    fn address_claims_from(
        &self,
        batch: &OperationId,
        from: ([u8; 4], DeviceId),
        count: usize,
    ) -> Vec<([u8; 4], DeviceId)> {
        self.time("address_claims_from", count, || {
            self.inner.address_claims_from(batch, from, count)
        })
    }
    fn name_holders(&self, batch: &OperationId, name: &str) -> Vec<DeviceId> {
        self.time("name_holders", 1, || self.inner.name_holders(batch, name))
    }
    fn forget(&self, batch: &OperationId) {
        self.time("forget", 1, || self.inner.forget(batch));
    }
    fn derived_holders(
        &self,
        batch: &OperationId,
        tag: &[u8; 32],
        value: [u8; 4],
    ) -> Option<Vec<DeviceId>> {
        self.time("derived_holders", 1, || self.inner.derived_holders(batch, tag, value))
    }
    fn put_derived(&self, batch: &OperationId, tag: &[u8; 32], rows: &[([u8; 4], DeviceId)]) {
        self.time("put_derived", rows.len(), || self.inner.put_derived(batch, tag, rows));
    }
}

fn replay(dir: &Path, layers: Option<Arc<dyn LayerStore>>) {
    let operations = records(&dir.join("roster.log"));
    let pieces = records(&dir.join("pieces.log"));
    let mut roster = Roster::new();
    if let Some(layers) = layers {
        roster.keep_layers_in(layers);
    }

    let started = Instant::now();
    let refused = operations.iter().filter(|op| roster.offer_bytes(op).refusal().is_some()).count();
    println!(
        "  {} operations ({refused} refused): {:.2} s",
        operations.len(),
        started.elapsed().as_secs_f64()
    );

    let started = Instant::now();
    let mut slowest = (0.0_f64, 0_usize);
    for (n, piece) in pieces.iter().enumerate() {
        let one = Instant::now();
        let _taken = roster.offer_piece(piece);
        let took = one.elapsed().as_secs_f64();
        if took > slowest.0 {
            slowest = (took, n);
        }
    }
    println!(
        "  {} pieces, {} bytes: {:.2} s, the slowest {:.3} s (piece {})",
        pieces.len(),
        pieces.iter().map(Vec::len).sum::<usize>(),
        started.elapsed().as_secs_f64(),
        slowest.0,
        slowest.1
    );

    let started = Instant::now();
    if let Ok(snapshot) = std::fs::read(dir.join("snapshot")) {
        let _restored = roster.offer_snapshot(&snapshot);
    }
    let devices = roster.state().map(|state| state.devices.len()).unwrap_or(0);
    println!(
        "  the root and the state, {devices} devices: {:.2} s",
        started.elapsed().as_secs_f64()
    );
}

#[test]
#[ignore = "a measurement over a network's directory, run by hand in release"]
fn a_log_replayed_phase_by_phase() {
    let Some(dir) = std::env::var_os("PEERFECTLY_REPLAY") else {
        panic!("PEERFECTLY_REPLAY names the directory to replay");
    };
    let dir = Path::new(&dir);

    println!("in memory:");
    let started = Instant::now();
    replay(dir, None);
    println!("  in all {:.2} s", started.elapsed().as_secs_f64());

    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("layers.redb");
    let layers = member_store::Layers::open(&path, 16 << 20).unwrap();
    layers.clear().unwrap();
    println!("layers on disk:");
    let started = Instant::now();
    let counted =
        Arc::new(Counted { inner: Arc::clone(&layers), calls: Mutex::new(BTreeMap::new()) });
    replay(dir, Some(Arc::clone(&counted) as Arc<dyn LayerStore>));
    counted.report();
    println!(
        "  in all {:.2} s, the file {} bytes",
        started.elapsed().as_secs_f64(),
        std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0)
    );
    drop(counted);
    drop(layers);

    // As the daemon does at every start: the same file cleared and laid
    // again, which must reuse its pages rather than grow.
    for start in 2..=3 {
        let layers = member_store::Layers::open(&path, 16 << 20).unwrap();
        layers.clear().unwrap();
        let started = Instant::now();
        replay_quietly(dir, Arc::clone(&layers) as Arc<dyn LayerStore>);
        println!(
            "start {start}: {:.2} s, the file {} bytes",
            started.elapsed().as_secs_f64(),
            std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0)
        );
    }
}

fn replay_quietly(dir: &Path, layers: Arc<dyn LayerStore>) {
    let mut roster = Roster::new();
    roster.keep_layers_in(layers);
    for op in records(&dir.join("roster.log")) {
        let _offered = roster.offer_bytes(&op);
    }
    for piece in records(&dir.join("pieces.log")) {
        let _taken = roster.offer_piece(&piece);
    }
}
