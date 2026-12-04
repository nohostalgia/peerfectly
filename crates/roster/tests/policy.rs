//! The access policy in the roster: `set_policy`, one destination's leaf at a
//! time, and a policy that only `set_policy` changes (`access-control`).

#![allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]

mod support;

use roster::leaf::Group;
use roster::policy::{Entry, PolicyLeaf, Source};
use roster::roster::Roster;
use roster::sign::{Ed25519Signer, Signer};
use roster::types::{Algorithm, NetworkParams, OperationBody, OperationCore, Role};
use support::{History, device, params};

fn group(name: &str) -> Group {
    Group::new(name).unwrap()
}

fn leaf(from: &str, port: &str) -> PolicyLeaf {
    PolicyLeaf::new(vec![
        Entry::new(Source::parse(from).unwrap(), vec![], vec![port.parse().unwrap()]).unwrap(),
    ])
    .unwrap()
}

fn set(destination: &str, leaf: Option<PolicyLeaf>) -> OperationBody {
    OperationBody::SetPolicy(roster::policy::PolicyChange::one(group(destination), leaf))
}

/// `body` written into a core and read back, as a node reads what it is sent.
fn through_a_core(body: OperationBody) -> roster::Result<OperationBody> {
    let signer = Ed25519Signer::from_seed([7; 32]);
    let core = OperationCore::new(
        1_735_689_600_000,
        Algorithm::Ed25519,
        body,
        vec![],
        signer.key_id(),
        roster::id::NetworkId::from_bytes([0x11; 32]),
    )?;
    OperationCore::decode(&core.encode()).map(|core| core.body)
}

/// A network with two admins, the founding one and `admin2`.
fn two_admins() -> History {
    let mut history = History::new();
    history.genesis("g", 1);
    history.founder_op("admin2", &["g"], OperationBody::AddDevice(device(2, "pc", Role::Admin)));
    history.op("member3", 1, &["admin2"], OperationBody::AddDevice(device(3, "tel", Role::Member)));
    history
}

/// Every order of arrival a test cares about: as written and reversed.
fn derived(history: &History) -> [roster::state::RosterState; 2] {
    let mut forward = Roster::new();
    for entry in history.entries() {
        let admission = forward.offer_bytes(&entry.bytes);
        assert!(admission.is_accepted(), "{} refused: {admission:?}", entry.label);
    }
    let mut reversed = Roster::new();
    for entry in history.entries().iter().rev() {
        let _ = reversed.offer_bytes(&entry.bytes);
    }
    [forward.state().unwrap(), reversed.state().unwrap()]
}

fn leaves(state: &roster::state::RosterState) -> Vec<(String, PolicyLeaf)> {
    state
        .params
        .policy
        .as_ref()
        .and_then(|policy| policy.leaves())
        .map(|leaves| {
            leaves.iter().map(|(group, leaf)| (group.as_str().to_owned(), leaf.clone())).collect()
        })
        .unwrap_or_default()
}

#[test]
fn concurrent_changes_to_two_destinations_both_stand() {
    let mut history = two_admins();
    history.op("controller", 1, &["member3"], set("role:controller", Some(leaf("*", "tcp 1883"))));
    history.op("printer", 2, &["member3"], set("role:stampante", Some(leaf("*", "tcp 9100"))));
    let [forward, reversed] = derived(&history);
    assert_eq!(
        leaves(&forward),
        vec![
            ("role:controller".to_owned(), leaf("*", "tcp 1883")),
            ("role:stampante".to_owned(), leaf("*", "tcp 9100")),
        ]
    );
    assert_eq!(forward.root(), reversed.root());
}

#[test]
fn concurrent_changes_to_one_destination_resolve_the_same_everywhere() {
    let mut history = two_admins();
    history.op("first", 1, &["member3"], set("role:controller", Some(leaf("*", "tcp 1883"))));
    history.op("second", 2, &["member3"], set("role:controller", Some(leaf("*", "tcp 22"))));
    let [forward, reversed] = derived(&history);
    assert_eq!(leaves(&forward).len(), 1);
    assert_eq!(leaves(&forward), leaves(&reversed));
    assert_eq!(forward.root(), reversed.root());
}

#[test]
fn a_later_set_policy_with_no_entries_removes_the_leaf() {
    let mut history = two_admins();
    history.op("set", 1, &["member3"], set("role:stampante", Some(leaf("*", "tcp 9100"))));
    history.op("printer", 1, &["set"], set("role:controller", Some(leaf("*", "tcp 1883"))));
    history.op("removed", 2, &["printer"], set("role:stampante", None));
    let [state, _] = derived(&history);
    assert_eq!(leaves(&state), vec![("role:controller".to_owned(), leaf("*", "tcp 1883"))]);
    history.op("last", 1, &["removed"], set("role:controller", None));
    let [state, _] = derived(&history);
    assert!(state.params.policy.is_none(), "no leaf left is no policy");
}

#[test]
fn a_member_cannot_change_the_policy() {
    let mut history = two_admins();
    history.op("tried", 3, &["member3"], set("role:controller", Some(leaf("*", "tcp 1"))));
    let mut roster = Roster::new();
    for entry in history.entries() {
        let _ = roster.offer_bytes(&entry.bytes);
    }
    assert!(roster.state().unwrap().params.policy.is_none());
}

#[test]
fn a_set_network_neither_carries_nor_changes_the_policy() {
    let mut history = two_admins();
    history.op("policy", 1, &["member3"], set("role:controller", Some(leaf("*", "tcp 1883"))));
    let [with_policy, _] = derived(&history);
    let root = with_policy.root();
    // An admin changes the window from the state it holds, policy included:
    // the operation carries no policy, and the policy stands.
    let mut changed = with_policy.params.clone();
    changed.snapshot_window = 86_400;
    let body = OperationBody::SetNetwork(changed);
    let decoded = through_a_core(body.clone());
    assert!(
        matches!(&decoded, Ok(OperationBody::SetNetwork(params)) if params.policy.is_none()),
        "{decoded:?}"
    );
    history.op("window", 2, &["policy"], body);
    let [state, _] = derived(&history);
    assert_eq!(state.params.snapshot_window, 86_400);
    assert_eq!(state.params.policy, with_policy.params.policy, "the policy stands");
    assert_ne!(state.root(), root, "the window changed the root");
}

#[test]
fn parameters_carry_the_policy_whole_or_by_its_root() {
    let mut history = two_admins();
    history.op("policy", 1, &["member3"], set("role:controller", Some(leaf("*", "tcp 1883"))));
    let [state, _] = derived(&history);
    let full = state.params.clone();
    let read = NetworkParams::from_bytes(&full.to_bytes()).unwrap();
    assert!(read.policy.as_ref().unwrap().leaves().is_some(), "whole, as a full member holds it");
    let mut pruned = full.clone();
    pruned.policy = full.policy.as_ref().map(roster::policy::Policy::pruned);
    let read = NetworkParams::from_bytes(&pruned.to_bytes()).unwrap();
    assert!(read.policy.as_ref().unwrap().leaves().is_none(), "by its root, as a board holds it");
    assert_eq!(read, full, "one policy either way");
    assert_eq!(read.tree().root(), full.tree().root(), "and one parameters root");
}

#[test]
fn a_network_without_a_policy_keeps_its_parameters_bytes() {
    // Nothing set a policy before this change, so the parameters of every
    // network then encode, and make their leaves, exactly as they did.
    let plain = params();
    assert!(plain.policy.is_none());
    assert!(!plain.leaves().iter().any(|leaf| leaf.name() == "policy"));
    let through = through_a_core(OperationBody::SetNetwork(plain.clone())).unwrap();
    assert_eq!(through, OperationBody::SetNetwork(plain));
}

#[test]
fn a_set_policy_round_trips_as_an_operation() {
    let body = set("role:controller", Some(leaf("role:sensore", "tcp 1883")));
    assert_eq!(through_a_core(body.clone()).unwrap(), body);
    let removal = set("role:controller", None);
    assert_eq!(through_a_core(removal.clone()).unwrap(), removal);
}

#[test]
fn a_state_with_a_policy_survives_its_bytes() {
    let mut history = two_admins();
    history.op("policy", 1, &["member3"], set("role:controller", Some(leaf("*", "tcp 1883"))));
    let [state, _] = derived(&history);
    let read = roster::state::RosterState::from_bytes(&state.to_bytes()).unwrap();
    assert_eq!(read.root(), state.root());
    assert_eq!(leaves(&read), leaves(&state), "the leaves, not only their root");
}
