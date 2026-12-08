//! Roots that join: where two admins acted at once, the next root a full
//! member signs follows both siblings, its delta naming what either branch
//! changed, so that a member which set one aside lets its invalidations go
//! (`membership-roots`, "A single current root, and the heavier of two
//! siblings": the next published root that follows both branches joins them).

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test reports failure by panicking"
)]

mod support;

use roster::light::{LightView, ProofVerdict, RootOutcome};
use roster::membership::MembershipProof;
use roster::roster::{Roster, SnapshotAdmission};
use roster::sign::Signer as _;
use roster::snapshot::{Covering, RawSnapshot, Snapshot, sign_snapshot};
use roster::state::{RosterState, derive};
use roster::types::{OperationBody, Role};
use support::{History, device, device_id, signer};

/// A network with two admins (1 and 9) and two members (2 and 3), then admin
/// 1 revoking device 2 while admin 9, at once, renames device 3.
fn two_admins_at_once() -> History {
    let mut history = History::new();
    history.genesis("g", 1);
    history.founder_op("admin9", &["g"], OperationBody::AddDevice(device(9, "pc", Role::Admin)));
    history.op("m2", 1, &["admin9"], OperationBody::AddDevice(device(2, "sensor", Role::Member)));
    history.op("m3", 1, &["m2"], OperationBody::AddDevice(device(3, "camera", Role::Member)));
    history.op(
        "revoke2",
        1,
        &["m3"],
        OperationBody::RevokeDevice { device: device_id(2), reason: "stolen".into() },
    );
    history.op(
        "rename3",
        9,
        &["m3"],
        OperationBody::Rename { device: device_id(3), name: "cam".into() },
    );
    history
}

/// What `labels` cover: the state and the covering.
fn covering(history: &History, labels: &[&str]) -> (RosterState, Covering) {
    let covered = history.covered_dag(labels);
    let state = derive(&covered).unwrap();
    let heads: Vec<_> = labels.iter().map(|label| history.id(label)).collect();
    let depths = heads.iter().map(|id| covered.depth(covered.position(id).unwrap())).collect();
    (state, Covering { heads, depths })
}

/// The root of what `label` covers, signed by `seed`, following `previous`.
fn root_at(
    history: &History,
    label: &str,
    seed: u8,
    previous: Option<(&Snapshot, &RosterState)>,
) -> (Snapshot, RosterState, Vec<u8>) {
    let (state, covering) = covering(history, &[label]);
    let root = Snapshot::over(&state, covering, signer(seed).key_id(), previous).unwrap();
    let bytes = sign_snapshot(&root, &signer(seed)).unwrap();
    (root, state, bytes)
}

/// A roster holding every operation of `history`, offered `roots` in order.
fn holding(history: &History, roots: &[&[u8]]) -> Roster {
    let mut roster = Roster::new();
    for entry in history.entries() {
        assert!(roster.offer_bytes(&entry.bytes).is_accepted());
    }
    for root in roots {
        let _ = roster.offer_snapshot(root);
    }
    roster
}

#[test]
fn a_full_member_keeps_the_sibling_it_does_not_hold_in_either_order() {
    let history = two_admins_at_once();
    let (base, base_state, base_bytes) = root_at(&history, "m3", 1, None);
    let (one, _, one_bytes) = root_at(&history, "revoke2", 1, Some((&base, &base_state)));
    let (other, _, other_bytes) = root_at(&history, "rename3", 9, Some((&base, &base_state)));

    let forward = holding(&history, &[&base_bytes, &one_bytes, &other_bytes]);
    let backward = holding(&history, &[&base_bytes, &other_bytes, &one_bytes]);
    for roster in [&forward, &backward] {
        let held = roster.snapshot().unwrap().body().root;
        let siblings: Vec<_> = roster.siblings().map(|sibling| sibling.body().root).collect();
        assert_eq!(siblings.len(), 1, "the one not held");
        assert_ne!(siblings[0], held);
        assert!([one.root, other.root].contains(&siblings[0]));
        assert_eq!(roster.siblings_with_states().len(), 1, "its state is derived here");
    }
    // An older root of its own chain is not a sibling.
    let mut roster = forward;
    assert!(matches!(roster.offer_snapshot(&base_bytes), SnapshotAdmission::Lighter { .. }));
    assert_eq!(roster.siblings().count(), 1);
}

#[test]
fn the_next_root_follows_both_siblings_and_names_what_either_changed() {
    let history = two_admins_at_once();
    let (base, base_state, base_bytes) = root_at(&history, "m3", 1, None);
    let (one, one_state, one_bytes) = root_at(&history, "revoke2", 1, Some((&base, &base_state)));
    let (other, other_state, other_bytes) =
        root_at(&history, "rename3", 9, Some((&base, &base_state)));
    let roster = holding(&history, &[&base_bytes, &one_bytes, &other_bytes]);

    // Admin 1 signs the next root over everything it holds.
    let (state, covering) = covering(&history, &["revoke2", "rename3"]);
    let held = roster.snapshot().unwrap().body().clone();
    let held_state = if held.root == one.root { &one_state } else { &other_state };
    let siblings = roster.siblings_with_states();
    let siblings: Vec<(&Snapshot, &RosterState)> =
        siblings.iter().map(|(root, state)| (root.body(), state)).collect();
    let joined = Snapshot::following_all(
        &state,
        &covering,
        signer(1).key_id(),
        (&held, held_state),
        &siblings,
    )
    .unwrap();
    let mut both = vec![one.root, other.root];
    both.sort_unstable();
    assert_eq!(joined.previous, both, "it follows both, in root order");
    assert_eq!(joined.generation, 3);
    assert_eq!(joined.delta, {
        let mut changed = vec![device_id(2), device_id(3)];
        changed.sort_unstable();
        changed
    });

    // Any full member takes it, a 0.7 one included: a root is checked by
    // deriving what it covers, whatever it follows.
    let joined_bytes = sign_snapshot(&joined, &signer(1)).unwrap();
    let mut other_member = holding(&history, &[&base_bytes, &other_bytes]);
    assert!(matches!(
        other_member.offer_snapshot(&joined_bytes),
        SnapshotAdmission::Accepted { .. }
    ));
    assert_eq!(other_member.siblings().count(), 0, "joined: nothing left to join");
    let mut roster = roster;
    assert!(roster.offer_snapshot(&joined_bytes).is_accepted());
    assert_eq!(roster.siblings().count(), 0);
}

#[test]
fn the_chain_served_carries_the_siblings_a_join_needs() {
    let history = two_admins_at_once();
    let (base, base_state, base_bytes) = root_at(&history, "m3", 1, None);
    let (_, _, one_bytes) = root_at(&history, "revoke2", 1, Some((&base, &base_state)));
    let (_, _, other_bytes) = root_at(&history, "rename3", 9, Some((&base, &base_state)));
    let roster = holding(&history, &[&base_bytes, &one_bytes, &other_bytes]);
    let served = |roster: &Roster, since| -> Vec<_> {
        roster
            .roots_after(since)
            .iter()
            .map(|bytes| RawSnapshot::decode(bytes).unwrap().body().root)
            .collect()
    };
    let sibling = roster.siblings().next().unwrap().body().root;
    let held = roster.snapshot().unwrap().body().root;
    let after_base = served(&roster, &base.root);
    assert_eq!(after_base.len(), 2, "each once");
    assert!(after_base.contains(&sibling) && after_base.last() == Some(&held));
    assert_eq!(served(&roster, &held), vec![sibling], "past the chain, the sibling still");
}

/// A light member that set the lighter sibling aside, its delta kept only in
/// part, refuses what it did not know until the join; then lets it in, and
/// still refuses the device revoked on either branch.
#[test]
fn a_light_member_kept_in_part_is_joined_by_the_next_root() {
    let history = two_admins_at_once();
    let (base, base_state, _) = root_at(&history, "m3", 1, None);
    let (one, one_state, _) = root_at(&history, "revoke2", 1, Some((&base, &base_state)));
    let (other, other_state, _) = root_at(&history, "rename3", 9, Some((&base, &base_state)));
    let ((heavier, heavier_state), (lighter, lighter_state)) =
        if (one.generation, one.root) > (other.generation, other.root) {
            ((&one, &one_state), (&other, &other_state))
        } else {
            ((&other, &other_state), (&one, &one_state))
        };

    let mut view = LightView::starting_from(&base, 16);
    assert_eq!(view.offer(heavier), RootOutcome::Adopted);
    let mut kept = lighter.clone();
    kept.delta.clear();
    let read =
        roster::stream::ReadRoot { root: kept, covered: Some(vec![device_id(1)]), stream: [0; 32] };
    assert_eq!(view.offer_read(&read), RootOutcome::KeptAside);

    let judge = |view: &LightView, state: &RosterState, seed: u8| {
        let device = device_id(seed);
        let leaf = state.leaf(&device).unwrap();
        let proof = MembershipProof::of(state, &device).unwrap();
        view.judge(&leaf, &proof, &state.root())
    };
    assert_eq!(judge(&view, heavier_state, 3), ProofVerdict::Refused, "waits for the join");

    let (state, covering) = covering(&history, &["revoke2", "rename3"]);
    let joined = Snapshot::following_all(
        &state,
        &covering,
        signer(1).key_id(),
        (heavier, heavier_state),
        &[(lighter, lighter_state)],
    )
    .unwrap();
    assert_eq!(view.offer(&joined), RootOutcome::Adopted);
    assert_eq!(judge(&view, &state, 3), ProofVerdict::Accepted, "joined: let in");
    assert_eq!(view.standing(&device_id(2), &base.root), ProofVerdict::Refused);
    assert_eq!(view.standing(&device_id(2), &heavier.root), ProofVerdict::Refused);
}

/// A sibling the signer cannot be proved in, first in root order, is left
/// out: the root follows what it can.
#[test]
fn a_sibling_the_signer_is_not_proved_in_is_left_out() {
    let mut history = History::new();
    history.genesis("g", 1);
    history.founder_op("admin9", &["g"], OperationBody::AddDevice(device(9, "pc", Role::Admin)));
    history.op("m3", 1, &["admin9"], OperationBody::AddDevice(device(3, "camera", Role::Member)));
    // The founder demotes admin 1 while admin 1, at once, renames device 3.
    history.founder_op("demote1", &["m3"], OperationBody::Demote { device: device_id(1) });
    history.op(
        "rename3",
        1,
        &["m3"],
        OperationBody::Rename { device: device_id(3), name: "cam".into() },
    );
    let (base, base_state, _) = root_at(&history, "m3", 1, None);
    let (demoting, demoting_state, _) = root_at(&history, "demote1", 9, Some((&base, &base_state)));
    let (renaming, renaming_state, _) = root_at(&history, "rename3", 1, Some((&base, &base_state)));
    // Admin 1 signs on from its own branch, over its own state.
    let (state, covering) = covering(&history, &["rename3"]);
    let root = Snapshot::following_all(
        &state,
        &covering,
        signer(1).key_id(),
        (&renaming, &renaming_state),
        &[(&demoting, &demoting_state)],
    )
    .unwrap();
    if demoting.root < renaming.root {
        assert_eq!(root.previous, vec![renaming.root], "not provable in the demoting sibling");
    } else {
        assert_eq!(root.previous.len(), 2, "proved in its own root, first in order");
    }
}

/// A sibling that cannot be joined — here one whose state held so many devices
/// the root no longer holds that the delta would pass a root's bound — is left
/// out alone: the others are still joined.
#[test]
fn a_sibling_that_cannot_be_joined_leaves_the_others_joined() {
    let history = two_admins_at_once();
    let (base, base_state, _) = root_at(&history, "m3", 1, None);
    let (held, held_state, _) = root_at(&history, "revoke2", 1, Some((&base, &base_state)));
    let (other, other_state, _) = root_at(&history, "rename3", 9, Some((&base, &base_state)));

    // A root whose state named more devices than a delta may: every one of
    // them changed by a root following it.
    let mut too_many = other.clone();
    too_many.root = [0xee; 32];
    let mut too_many_state = other_state.clone();
    let record = other_state.devices.get(&device_id(3)).unwrap().record.clone();
    for n in 0..=u32::try_from(roster::limits::MAX_OPERATIONS).unwrap() {
        let mut extra = record.clone();
        let mut id = [0_u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id[31] = 0x5a;
        extra.id = roster::id::DeviceId::from_bytes(id);
        too_many_state.devices.insert(extra.id, extra);
    }

    let (state, covering) = covering(&history, &["revoke2", "rename3"]);
    let joined = Snapshot::following_all(
        &state,
        &covering,
        signer(1).key_id(),
        (&held, &held_state),
        &[(&too_many, &too_many_state), (&other, &other_state)],
    )
    .unwrap();
    let mut both = vec![held.root, other.root];
    both.sort_unstable();
    assert_eq!(joined.previous, both, "the sibling that fits is joined, the other left out");
}
