//! A root read as a stream, in pieces (`light-streaming` D1): what a light
//! member reads of every root, from a member it does not trust.
//!
//! Two kinds of input, by the first byte's lowest bit. Heads and pieces as the
//! input spells them, cut where it says, for the head's decoding and the
//! reader's refusals; and the stream of a real root, signed, with the input's
//! bytes xored into it and cut where it says, which reaches the signature's
//! check over the entries. Either way, a root read is exactly the real root,
//! its delta kept for the devices asked, from exactly its stream: every byte of
//! a stream is the signature or signed.
#![no_main]

use std::sync::LazyLock;

use roster::id::DeviceId;
use roster::sign::{Ed25519Signer, Signer as _};
use roster::snapshot::{Covering, RawSnapshot, RootSigner, Snapshot};
use roster::stream::{ReadRoot, RootReader, RootStream};
use roster::types::{
    Algorithm, DeviceSpec, FounderKeys, KeyEntry, KeyPurpose, NetworkParams, OperationBody,
    OperationCore, Role,
};

/// How many devices the real root's delta names.
const CHANGED: u32 = 120;

/// A board's room for a head.
const HEAD_ROOM: usize = 6 * 1_024;

struct Fixture {
    /// The real root's stream.
    stream: Vec<u8>,
    /// Its id.
    id: [u8; 32],
    /// The devices kept of its delta.
    keep: Vec<DeviceId>,
    /// The real root, its delta kept for those.
    read: ReadRoot,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(fixture);

fn changed(n: u32) -> DeviceId {
    let mut id = [0_u8; 32];
    id[..4].copy_from_slice(&n.to_be_bytes());
    DeviceId::from_bytes(id)
}

fn fixture() -> Fixture {
    let admin = Ed25519Signer::from_seed([1; 32]);
    let entry = |seed: u8, purpose| {
        let key = Ed25519Signer::from_seed([seed; 32]).public_key();
        KeyEntry::new(Algorithm::Ed25519, purpose, key.as_bytes().to_vec()).expect("a key")
    };
    let mut keys = vec![
        entry(1, KeyPurpose::Signing),
        entry(2, KeyPurpose::Transport),
        entry(3, KeyPurpose::Attestation),
    ];
    keys.sort_by_key(KeyEntry::order_key);
    let device = DeviceSpec::new(keys, "admin", Role::Admin, Vec::new()).expect("a device");
    let params = NetworkParams::new(
        FounderKeys::held_by_nobody(),
        vec![0xfd, 0, 0, 0, 0, 0, 0, 0],
        "example.internal",
        2_592_000,
    )
    .expect("parameters");
    let genesis = OperationCore::new(
        1,
        Algorithm::Ed25519,
        OperationBody::CreateNetwork { device, params },
        Vec::new(),
        admin.key_id(),
        roster::id::NetworkId::from_bytes([0; 32]),
    )
    .expect("a genesis");
    let mut roster = roster::roster::Roster::new();
    let signed = roster::sign::sign_operation(&genesis, &admin).expect("signs");
    assert!(roster.offer_bytes(&signed).is_accepted());
    let state = roster.state().expect("a state");
    let signer = state.device_holding(&admin.key_id()).expect("the admin");
    let head = genesis.id();
    let depth = roster.dag().depth(roster.dag().position(&head).expect("held"));
    let body = Snapshot::new(
        2,
        vec![[7; 32]],
        state.root(),
        Covering { heads: vec![head], depths: vec![depth] },
        (0..CHANGED).map(changed).collect(),
        RootSigner::Device {
            leaf: state.leaf(&signer).expect("a leaf"),
            proof: roster::membership::MembershipProof::of(&state, &signer).expect("a proof"),
        },
        admin.key_id(),
        state.network,
    )
    .expect("a root");
    let bytes = roster::snapshot::sign_snapshot(&body, &admin).expect("signs");
    let stream = RootStream::of(&bytes).expect("a stream");
    let keep = vec![changed(3), changed(64), changed(CHANGED + 5)];
    let mut kept = RawSnapshot::decode(&bytes).expect("decodes").body().clone();
    kept.delta.retain(|device| keep.contains(device));
    let mut covered = keep.clone();
    covered.sort_unstable();
    let read = ReadRoot { root: kept, covered: Some(covered), stream: stream.id() };
    Fixture { stream: stream.as_bytes().to_vec(), id: stream.id(), keep, read }
}

/// Reads `stream` cut at `cuts`, as a light member asking for the stream of
/// `expected` does: the root read, if it was.
fn read(stream: &[u8], cuts: &[usize], expected: Option<[u8; 32]>, keep: &[DeviceId]) -> Option<ReadRoot> {
    let mut reader = RootReader::new(expected, keep.to_vec(), HEAD_ROOM);
    let mut at = 0;
    for cut in cuts.iter().copied().chain([stream.len()]) {
        let cut = cut.clamp(at, stream.len());
        reader.take(stream.get(at..cut)?).ok()?;
        at = cut;
    }
    reader.finish()
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let fixture = &*FIXTURE;
    let Some((&kind, data)) = data.split_first() else { return };
    if kind & 1 == 0 {
        // A stream as the input spells it, cut every few bytes it says, read
        // as asked for the real root's stream and as asked for none.
        let cuts: Vec<usize> =
            data.iter().take(8).scan(0_usize, |at, step| {
                *at += usize::from(*step);
                Some(*at)
            }).collect();
        for expected in [Some(fixture.id), None] {
            if let Some(read) = read(data, &cuts, expected, &fixture.keep) {
                // Nothing but a root signed by the key it names reads; the real
                // one is the only such root here, under its own id.
                assert_eq!(read.stream, fixture.id, "a stream read is the real one");
                assert_eq!(read, fixture.read);
            }
        }
        return;
    }
    // The real stream, each edit a place in it and a byte xored in there, and
    // cut where the input's last bytes say.
    let mut stream = fixture.stream.clone();
    let (edits, cuts) = data.split_at(data.len() - data.len() % 3);
    for edit in edits.chunks_exact(3) {
        let at = usize::from(u16::from_be_bytes([edit[0], edit[1]])) % stream.len();
        stream[at] ^= edit[2];
    }
    let cuts: Vec<usize> = cuts.iter().map(|cut| usize::from(*cut) * 97).collect();
    for expected in [Some(fixture.id), None] {
        if let Some(read) = read(&stream, &cuts, expected, &fixture.keep) {
            assert_eq!(stream, fixture.stream, "only the stream as signed reads");
            assert_eq!(read, fixture.read, "and it reads as the real root");
        }
    }
});
