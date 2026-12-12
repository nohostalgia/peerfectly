//! The pieces of policy leaves a light member is handed by a member
//! (`access-control` D16): each answer decoded and taken as the light engine
//! takes it, into a store with a board's room.
//!
//! Two kinds of input, by the first byte's lowest bit. Answers as the input
//! spells them, for the decoders and the verifier's refusals; and the answers of
//! a real policy with the input's bytes xored into them, which reach the
//! verifier's checks of entries and proofs. Either way, whatever a store ends up
//! holding is exactly what the policy's root proves, or nothing.
#![no_main]

use std::collections::BTreeMap;
use std::sync::LazyLock;

use light_node::lookup::PolicyAnswer;
use roster::leaf::Group;
use roster::policy::{
    Entry, MemoryStore, Piece, Policy, PolicyLeaf, Source, StoreKey, Taken, Taking,
};

/// A board's room, as the C3 declared it.
const ROOM: usize = 32_672;

/// What a member answers in, at most, in these pieces: small, so that a leaf
/// takes several.
const PIECE: usize = 200;

struct Fixture {
    key: StoreKey,
    own: Vec<Group>,
    destinations: Vec<Group>,
    /// The real answers, encoded, in the order a light member asks for them.
    answers: Vec<Vec<u8>>,
    /// What a store holds once it took them.
    held: Vec<u8>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(fixture);

fn group(name: &str) -> Group {
    Group::new(name).expect("a group")
}

fn entry(from: &str, same: &[&str], ports: &[&str]) -> Entry {
    Entry::new(
        Source::parse(from).expect("a source"),
        same.iter().map(|key| (*key).to_owned()).collect(),
        ports.iter().map(|range| range.parse().expect("a range")).collect(),
    )
    .expect("an entry")
}

fn fixture() -> Fixture {
    let mut led: Vec<Entry> =
        (0..40).map(|n| entry(&format!("prova:{n:03}"), &["site"], &[])).collect();
    led.push(entry("role:pc", &[], &["tcp 80"]));
    let mut leaves = BTreeMap::new();
    leaves.insert(group("role:led"), PolicyLeaf::new(led).expect("a leaf"));
    leaves.insert(
        Group::everyone(),
        PolicyLeaf::new(vec![entry("role:pc", &["site"], &["tcp 22", "udp 5353"])])
            .expect("a leaf"),
    );
    let policy = Policy::of(leaves).expect("a policy");
    let own = vec![group("role:led"), group("site:casa")];
    let destinations = roster::policy::governing(&own);
    let key = StoreKey::new(policy.root(), &destinations);

    let mut store = MemoryStore::new(ROOM);
    let mut taking = Taking::new(&mut store, key, destinations.clone()).expect("begins");
    let mut answers = Vec::new();
    while let Some((destination, from)) = taking.next_ask() {
        let answer = match (policy.leaf(&destination), from) {
            (None, _) => PolicyAnswer::NoLeaf(roster::policy::leaf_absence(
                &policy.prove_absent(&destination).expect("absent"),
            )),
            (Some(leaf), None) => PolicyAnswer::Head(roster::policy::leaf_head(
                leaf,
                &policy.prove(&destination).expect("proved"),
            )),
            (Some(leaf), Some(from)) => {
                PolicyAnswer::Entries(roster::policy::leaf_entries(leaf, usize::from(from), PIECE))
            }
        };
        let encoded = answer.encode();
        assert!(take(&mut taking, &mut store, &encoded), "the real answers are taken");
        answers.push(encoded);
    }
    assert!(matches!(taking.finish(&mut store), Taken::Held { .. }), "and held");
    let held = contents(&store, &key).expect("held under its key");
    Fixture { key, own, destinations, answers, held }
}

/// Takes one answer as the light engine does (`engine::Engine::take_piece`):
/// whether the taking goes on.
fn take(taking: &mut Taking, store: &mut MemoryStore, bytes: &[u8]) -> bool {
    let Some(answer) = PolicyAnswer::decode(bytes) else { return false };
    let asked = taking.next_ask().map(|(group, _)| group);
    let piece = match (&answer, &asked) {
        (PolicyAnswer::OtherRoot, _) | (_, None) => return false,
        (PolicyAnswer::NoLeaf(absence), Some(group)) => Piece::NoLeaf(group, absence),
        (PolicyAnswer::Head(head), Some(group)) => Piece::Head(group, head),
        (PolicyAnswer::Entries(entries), _) => Piece::Entries(entries),
    };
    taking.take(store, piece).is_ok()
}

/// The set a store holds under `key`, if it holds one.
fn contents(store: &MemoryStore, key: &StoreKey) -> Option<Vec<u8>> {
    store.in_use().filter(|(held, _)| *held == key).map(|(_, bytes)| bytes.to_vec())
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    // A set as a store holds it, read whatever its bytes.
    let _ = roster::policy::held::well_formed(data);

    let fixture = &*FIXTURE;
    let Some((&kind, data)) = data.split_first() else { return };
    let answers: Vec<Vec<u8>> = if kind & 1 == 0 {
        // Each answer its length in two bytes, then its bytes.
        let mut answers = Vec::new();
        let mut rest = data;
        while let Some((length, tail)) = rest.split_first_chunk::<2>() {
            let length = usize::from(u16::from_be_bytes(*length)).min(tail.len());
            let (answer, tail) = tail.split_at(length);
            answers.push(answer.to_vec());
            rest = tail;
        }
        answers
    } else {
        // Each edit an answer, a place in it, and a byte xored in there.
        let mut answers = fixture.answers.clone();
        let count = answers.len();
        for edit in data.chunks_exact(4) {
            let Some(answer) = answers.get_mut(usize::from(edit[0]) % count) else { continue };
            if answer.is_empty() {
                continue;
            }
            let at = usize::from(u16::from_be_bytes([edit[1], edit[2]])) % answer.len();
            answer[at] ^= edit[3];
        }
        answers
    };

    let mut store = MemoryStore::new(ROOM);
    let Ok(mut taking) = Taking::new(&mut store, fixture.key, fixture.destinations.clone()) else {
        return;
    };
    for answer in &answers {
        if !take(&mut taking, &mut store, answer) {
            return;
        }
    }
    if let Taken::Held { .. } = taking.finish(&mut store) {
        assert_eq!(
            contents(&store, &fixture.key).as_deref(),
            Some(fixture.held.as_slice()),
            "a store holds leaves its root does not prove"
        );
        let _ = roster::policy::allowance_from(&mut store, &[group("role:pc")], &fixture.own);
    }
});
