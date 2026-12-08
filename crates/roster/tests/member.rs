//! A light member: what it holds, what it learns, and what it forgets.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a test reports failure by panicking"
)]

mod support;

use roster::member::{DEFAULT_BUDGET, LightMember};
use roster::roster::Roster;
use roster::sign::Signer as _;
use roster::snapshot::{Covering, Snapshot, sign_snapshot};
use roster::state::RosterState;
use roster::types::{OperationBody, Role};
use support::{History, device, device_id, signer};

/// A network of the founder and three members.
fn history() -> History {
    let mut history = History::new();
    history.genesis("g", 1);
    history.op("two", 1, &["g"], OperationBody::AddDevice(device(2, "laptop", Role::Member)));
    history.op("three", 1, &["two"], OperationBody::AddDevice(device(3, "phone", Role::Member)));
    history.op("four", 1, &["three"], OperationBody::AddDevice(device(4, "sensor", Role::Member)));
    history
}

fn loaded(history: &History) -> Roster {
    let mut roster = Roster::new();
    for entry in history.entries() {
        let _ = roster.offer_bytes(&entry.bytes);
    }
    roster
}

/// A root over what `roster` holds, signed by the founder, following
/// `previous` where given.
fn root_of(roster: &Roster, previous: Option<(&Snapshot, &RosterState)>) -> (Vec<u8>, Snapshot) {
    let state = roster.state().unwrap();
    let heads = roster.heads();
    let depths =
        heads.iter().map(|head| roster.dag().depth(roster.dag().position(head).unwrap())).collect();
    let body =
        Snapshot::over(&state, Covering { heads, depths }, signer(1).key_id(), previous).unwrap();
    (sign_snapshot(&body, &signer(1)).unwrap(), body)
}

/// The full member's roster holding the first root, and that root.
fn rooted(history: &History) -> (Roster, Vec<u8>, Snapshot) {
    let mut roster = loaded(history);
    let (bytes, body) = root_of(&roster, None);
    assert!(roster.offer_snapshot(&bytes).is_accepted());
    (roster, bytes, body)
}

#[test]
fn a_light_member_knows_itself_and_the_peers_it_checked_and_keeps_them() {
    let history = history();
    let (full, _, _) = rooted(&history);
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        full.state().unwrap().params,
        DEFAULT_BUDGET,
    )
    .unwrap();
    assert_eq!(member.contact(), device_id(1), "the admin whose root it holds");
    assert_eq!(member.state().devices.len(), 2, "itself and its contact, nobody else yet");
    assert!(!member.needs_renewal());

    let peer = full.evidence_for(&device_id(3)).unwrap().to_bytes();
    assert_eq!(member.learn(&peer).unwrap(), device_id(3));
    let state = member.state();
    assert!(state.devices.contains_key(&device_id(3)));
    assert!(!state.devices.contains_key(&device_id(4)), "only what it checked");

    let kept = LightMember::from_bytes(&member.to_bytes()).unwrap();
    assert_eq!(kept, member, "it reads back as it was");
}

#[test]
fn a_root_revoking_a_peer_makes_the_member_forget_it() {
    let mut history = history();
    let (full, first, first_body) = rooted(&history);
    let first_state = full.state().unwrap();
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        first_state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    member.learn(&full.evidence_for(&device_id(3)).unwrap().to_bytes()).unwrap();
    let _ = first;

    history.op(
        "revoke",
        1,
        &["four"],
        OperationBody::RevokeDevice { device: device_id(3), reason: "stolen".into() },
    );
    let later = loaded(&history);
    let (second, _) = root_of(&later, Some((&first_body, &first_state)));

    assert_eq!(member.offer_root(&second).unwrap(), roster::light::RootOutcome::Adopted);
    assert!(!member.state().devices.contains_key(&device_id(3)), "the revoked peer is forgotten");
    assert!(!member.needs_renewal(), "its own proof still stands: the delta does not name it");

    // And its old evidence is not taken again.
    assert!(member.learn(&full.evidence_for(&device_id(3)).unwrap().to_bytes()).is_err());
}

/// A member is written in pieces none of which grows with what it holds: a
/// board keeps itself so on its flash, never holding its bytes in one block
/// (`light-streaming`, C3 run of 2026-12-05). Put back together they are its
/// bytes.
#[test]
fn a_member_is_written_in_pieces_none_of_them_a_delta() {
    let mut history = History::new();
    history.genesis("g", 1);
    let mut last = String::from("g");
    for n in 2_u8..44 {
        let name = format!("add{n}");
        history.op(&name, 1, &[&last], OperationBody::AddDevice(device(n, "d", Role::Member)));
        last = name;
    }
    let (full, _, first_body) = rooted(&history);
    let first_state = full.state().unwrap();
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        first_state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    for n in 4_u8..44 {
        let name = format!("revoke{n}");
        let body = OperationBody::RevokeDevice { device: device_id(n), reason: "gone".into() };
        history.op(&name, 1, &[&last], body);
        last = name;
    }
    let later = loaded(&history);
    let (second, _) = root_of(&later, Some((&first_body, &first_state)));
    assert_eq!(member.offer_root(&second).unwrap(), roster::light::RootOutcome::Adopted);

    let mut pieces: Vec<Vec<u8>> = Vec::new();
    member.write_pieces(&mut |piece| pieces.push(piece.to_vec()));
    let entries = pieces.iter().filter(|piece| piece.len() == 2 + 32).count();
    assert!(entries >= 40, "the delta held whole, a device a piece: {entries}");
    let largest = pieces.iter().map(Vec::len).max().unwrap();
    assert!(largest < 40 * 32, "the delta of forty is not one piece: {largest} bytes");
    let bytes = member.to_bytes();
    assert_eq!(pieces.concat(), bytes);
    assert_eq!(LightMember::from_bytes(&bytes).unwrap(), member, "it reads back as it was");
}

#[test]
fn a_member_named_in_a_delta_must_renew() {
    let mut history = history();
    let (full, _, first_body) = rooted(&history);
    let first_state = full.state().unwrap();
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        first_state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    history.op(
        "rename",
        1,
        &["four"],
        OperationBody::Rename { device: device_id(2), name: "renamed".into() },
    );
    let mut later = loaded(&history);
    let (second, _) = root_of(&later, Some((&first_body, &first_state)));
    member.offer_root(&second).unwrap();
    assert!(member.needs_renewal(), "a delta names it");

    assert!(later.offer_snapshot(&second).is_accepted());
    member.renew(later.evidence_for(&device_id(2)).unwrap()).unwrap();
    assert!(!member.needs_renewal());
    assert_eq!(member.state().devices.get(&device_id(2)).unwrap().name, "renamed");
}

#[test]
fn a_member_that_missed_roots_takes_the_chain_and_then_the_root() {
    let mut history = history();
    let (mut full, _, first_body) = rooted(&history);
    let first_state = full.state().unwrap();
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        first_state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();

    // Two roots the member does not see, the full member takes both.
    history.op(
        "r1",
        1,
        &["four"],
        OperationBody::Rename { device: device_id(4), name: "a".into() },
    );
    let second_roster = loaded(&history);
    let second_state = second_roster.state().unwrap();
    let (second, second_body) = root_of(&second_roster, Some((&first_body, &first_state)));
    history.op("r2", 1, &["r1"], OperationBody::Rename { device: device_id(4), name: "b".into() });
    let third_roster = loaded(&history);
    let (third, _) = root_of(&third_roster, Some((&second_body, &second_state)));
    let mut full_later = loaded(&history);
    assert!(full_later.offer_snapshot(&full.snapshot().unwrap().to_bytes()).is_accepted());
    assert!(full_later.offer_snapshot(&second).is_accepted());
    assert!(full_later.offer_snapshot(&third).is_accepted());
    let _ = &mut full;

    assert_eq!(member.offer_root(&third).unwrap(), roster::light::RootOutcome::NeedsChain);
    let chain = full_later.roots_after(&member.current().unwrap());
    assert_eq!(chain.len(), 2, "what it missed, and the current one");
    for root in &chain {
        let _ = member.offer_root(root).unwrap();
    }
    assert_eq!(
        member.current(),
        Some(roster::snapshot::RawSnapshot::decode(&third).unwrap().body().root)
    );
}

/// The bytes of `member` with its own part written as 0.7 wrote it: the
/// evidence, the root's bytes in it. The view after it is as it is now.
fn as_saved_by_0_7(member: &LightMember, evidence: &roster::membership::Evidence) -> Vec<u8> {
    let bytes = member.to_bytes();
    // map(6), "own", then the own part as a byte string.
    let mut reader = roster::cbor::Reader::new(&bytes[1 + 4..]);
    let own = reader.bytes(usize::MAX, "own").unwrap();
    let after = &bytes[bytes.len() - reader.remaining()..];
    assert!(!own.is_empty());
    let mut writer = roster::cbor::Writer::new();
    writer.bytes(&evidence.to_bytes());
    let mut old = bytes[..1 + 4].to_vec();
    old.extend_from_slice(&writer.finish());
    old.extend_from_slice(after);
    old
}

/// **A member saved by 0.7 reads back and keeps working** (`light-streaming`
/// D5): the evidence it kept, the root's bytes in it, is read once, and kept
/// from then on as the root's hash.
#[test]
fn a_member_saved_by_0_7_reads_back_and_is_kept_by_its_root_hash() {
    let mut history = history();
    let (full, _, first_body) = rooted(&history);
    let first_state = full.state().unwrap();
    let evidence = full.evidence_for(&device_id(2)).unwrap();
    let member =
        LightMember::new(evidence.clone(), first_state.params.clone(), DEFAULT_BUDGET).unwrap();
    let old = as_saved_by_0_7(&member, &evidence);

    let mut read = LightMember::from_bytes(&old).unwrap();
    assert_eq!(read, member, "the same member");
    assert_eq!(read.shown(), evidence.shown().unwrap().to_bytes(), "shown by the root's hash");
    assert!(!read.needs_renewal());
    let rewritten = read.to_bytes();
    assert!(rewritten.len() < old.len(), "the root's bytes are gone");
    assert_eq!(LightMember::from_bytes(&rewritten).unwrap(), read);

    // And it goes on as any member.
    history.op(
        "rename",
        1,
        &["four"],
        OperationBody::Rename { device: device_id(2), name: "renamed".into() },
    );
    let mut later = loaded(&history);
    let (second, _) = root_of(&later, Some((&first_body, &first_state)));
    read.offer_root(&second).unwrap();
    assert!(read.needs_renewal());
    assert!(later.offer_snapshot(&second).is_accepted());
    read.renew_shown(later.evidence_for(&device_id(2)).unwrap().shown().unwrap()).unwrap();
    assert!(!read.needs_renewal());
}

/// **A renewal taken as `Shown`**: the leaf, its proof and the root's hash,
/// no root; another device's refused.
#[test]
fn a_renewal_is_taken_as_shown() {
    let history = history();
    let (full, _, _) = rooted(&history);
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        full.state().unwrap().params,
        DEFAULT_BUDGET,
    )
    .unwrap();
    let shown = full.evidence_for(&device_id(2)).unwrap().shown().unwrap();
    member.renew_shown(shown.clone()).unwrap();
    assert_eq!(member.shown(), shown.to_bytes());
    let another = full.evidence_for(&device_id(3)).unwrap().shown().unwrap();
    assert!(member.renew_shown(another).is_err(), "another device's");
    assert_eq!(member.own_leaf().map(|leaf| leaf.record.id), Some(device_id(2)));
    let keeping = member.keeping();
    assert!(keeping.contains(&device_id(2)) && keeping.contains(&device_id(1)));
}

/// **A member read back holds itself to the budget it is given now.** A board
/// provisioned to remember 64 roots, once given 8, forgets the oldest at once
/// and keeps 8 from then on (`light-streaming` 7.1: a C3 with 58 roots
/// remembered was left 24 KB of heap). A proof against a root forgotten is
/// asked to be renewed, as a proof older than its memory always is.
#[test]
fn a_member_read_back_with_a_shorter_budget_forgets_the_oldest_roots() {
    let mut history = history();
    let (full, _, first_body) = rooted(&history);
    let first_state = full.state().unwrap();
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        first_state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    let peer = full.evidence_for(&device_id(3)).unwrap().to_bytes();

    let mut previous = (first_body, first_state);
    let mut parent = String::from("four");
    for step in 0..12 {
        let label = format!("r{step}");
        let body = OperationBody::Rename { device: device_id(4), name: format!("n{step}") };
        history.op(&label, 1, &[&parent], body);
        let later = loaded(&history);
        let state = later.state().unwrap();
        let (bytes, body) = root_of(&later, Some((&previous.0, &previous.1)));
        assert_eq!(member.offer_root(&bytes).unwrap(), roster::light::RootOutcome::Adopted);
        previous = (body, state);
        parent = label;
    }
    assert_eq!(member.remembered(), 13);
    assert!(member.clone().learn(&peer).is_ok(), "the first root is still remembered");

    let kept = LightMember::from_bytes(&member.to_bytes()).unwrap().with_budget(8);
    assert_eq!(kept.remembered(), 8);
    assert_eq!(kept.current(), member.current(), "the current root is kept");
    assert!(
        matches!(kept.clone().learn(&peer), Err(roster::error::Error::SnapshotUnverified)),
        "a proof against a root forgotten is to be renewed, not believed"
    );
    let again = LightMember::from_bytes(&kept.to_bytes()).unwrap();
    assert_eq!(again, kept, "it is kept with the budget it was given");
}

/// **A member keeps the peers it learned most recently, as many as it is
/// told.** A board keeps 8: every peer costs it some 0.5 to 0.9 KB, and
/// nothing else bounded them. The one learned least recently goes first; one
/// learned again is the most recent; read back, they are in the same order.
#[test]
fn a_member_keeps_the_peers_learned_most_recently() {
    let mut history = History::new();
    history.genesis("g", 1);
    let mut last = String::from("g");
    for n in 2_u8..14 {
        let name = format!("add{n}");
        history.op(&name, 1, &[&last], OperationBody::AddDevice(device(n, "d", Role::Member)));
        last = name;
    }
    let (full, _, _) = rooted(&history);
    let mut member = LightMember::new(
        full.evidence_for(&device_id(2)).unwrap(),
        full.state().unwrap().params,
        DEFAULT_BUDGET,
    )
    .unwrap()
    .with_peers(8);
    let learn = |member: &mut LightMember, n: u8| {
        member.learn(&full.evidence_for(&device_id(n)).unwrap().to_bytes()).unwrap();
    };
    for n in 3_u8..13 {
        learn(&mut member, n);
    }
    assert_eq!(member.peers(), 8);
    let known = |member: &LightMember, n: u8| member.state().devices.contains_key(&device_id(n));
    assert!(!known(&member, 3) && !known(&member, 4), "the two learned first are forgotten");
    assert!((5..13).all(|n| known(&member, n)));

    // Learned again, 5 is the most recent: 6 goes next.
    learn(&mut member, 5);
    learn(&mut member, 13);
    assert!(known(&member, 5) && !known(&member, 6) && known(&member, 13));

    let kept = LightMember::from_bytes(&member.to_bytes()).unwrap().with_peers(8);
    assert_eq!(kept, member, "read back in the order learned");
    let fewer = kept.with_peers(2);
    assert_eq!(fewer.peers(), 2);
    assert!(known(&fewer, 5) && known(&fewer, 13), "the two learned last are kept");
}
