#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "tests")]

use std::collections::{BTreeMap, BTreeSet};

use roster::id::{NetworkId, OperationId};
use roster::leaf::DeviceSettings;
use roster::types::{NetworkParams, Role};

use super::*;

fn group(name: &str) -> Group {
    Group::new(name).unwrap()
}

/// A state of devices named and grouped as given, light where asked.
fn state(devices: &[(&str, &[&str], bool)]) -> RosterState {
    let params = NetworkParams::new(
        roster::types::FounderKeys::held_by_nobody(),
        vec![0xfd, 0, 0, 0, 0, 0, 0, 0],
        "example.internal",
        0,
    )
    .unwrap();
    let mut state = RosterState::from_parts(
        NetworkId::from_bytes([7; 32]),
        params,
        BTreeMap::new(),
        BTreeSet::new(),
        BTreeMap::new(),
    );
    for (name, groups, light) in devices {
        let identity = identity::NodeIdentity::generate().unwrap();
        let record = identity
            .device_spec(*name, Role::Member, vec![])
            .unwrap()
            .into_record(OperationId::from_bytes([1; 32]))
            .unwrap();
        let id = record.id;
        state.devices.insert(id, record);
        let mode = if *light { Mode::Light } else { Mode::Full };
        let groups = groups.iter().map(|name| group(name)).collect();
        state.set_settings(id, DeviceSettings::new(mode, groups, None, None).unwrap());
    }
    state
}

fn text(from: &str, same: &[&str], ports: &[&str]) -> EntryText {
    EntryText {
        from: from.to_owned(),
        same: same.iter().map(|key| (*key).to_owned()).collect(),
        ports: ports.iter().map(|port| (*port).to_owned()).collect(),
    }
}

fn leaf(entries: &[EntryText]) -> PolicyLeaf {
    PolicyLeaf::new(entries.iter().map(|entry| entry.entry().unwrap()).collect()).unwrap()
}

fn with(state: &RosterState, leaves: &[(&str, PolicyLeaf)]) -> RosterState {
    let changes: Vec<(Group, Option<PolicyLeaf>)> =
        leaves.iter().map(|(name, leaf)| (group(name), Some(leaf.clone()))).collect();
    after_policy(state, &changes).unwrap()
}

fn plant() -> RosterState {
    state(&[
        ("ctl-mi", &["role:controller", "site:milano"], false),
        ("s1-mi", &["role:sensore", "site:milano"], true),
        ("s2-mi", &["role:sensore", "site:milano"], true),
        ("pc-luca", &["role:dipendente"], false),
    ])
}

#[test]
fn removing_an_entry_lists_exactly_the_classes_that_lose() {
    let base = plant();
    let sensors = leaf(&[text("role:controller", &["site"], &["tcp 80"])]);
    let before = with(
        &base,
        &[
            ("role:controller", leaf(&[text("role:sensore", &["site"], &["tcp 1883"])])),
            ("role:sensore", sensors.clone()),
        ],
    );
    let after = with(&base, &[("role:sensore", sensors)]);
    let lines = preview(&before, &after);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert_eq!(line.from.groups, ["role:sensore", "site:milano"]);
    assert_eq!(line.from.count, 2);
    assert_eq!(line.to.names, ["ctl-mi"]);
    assert_eq!((line.before.as_str(), line.after.as_str()), ("tcp 1883", "nothing"));
}

#[test]
fn an_unchanged_policy_reports_nothing() {
    let before = with(&plant(), &[("role:controller", leaf(&[text("*", &[], &["tcp 22"])]))]);
    assert!(preview(&before, &before.clone()).is_empty());
}

#[test]
fn a_first_policy_shows_what_everyone_loses() {
    let base = plant();
    let after =
        with(&base, &[("role:controller", leaf(&[text("role:dipendente", &[], &["tcp 443"])]))]);
    let lines = preview(&base, &after);
    assert!(lines.iter().all(|line| line.before == "everything"));
    assert!(
        lines.iter().any(|line| line.to.names == ["ctl-mi"] && line.after == "tcp 443"),
        "{lines:?}"
    );
}

#[test]
fn export_and_read_round_trip_to_no_change() {
    let policy = with(
        &plant(),
        &[
            (
                "role:controller",
                leaf(&[text("role:sensore", &["site"], &["tcp 1883", "udp 5000-5010"])]),
            ),
            ("role:stampante", leaf(&[text("*", &[], &["tcp 631", "tcp 9100"])])),
        ],
    );
    let file = export(policy.params.policy.as_ref());
    assert_eq!(export(policy.params.policy.as_ref()), file, "one file");
    let read = read(&file).unwrap();
    assert!(changes(policy.params.policy.as_ref(), &read).is_empty(), "{file}");
}

#[test]
fn a_bad_entry_refuses_the_whole_file() {
    let file = "[[to.\"role:x\"]]\nfrom = \"*\"\nports = [\"tcp 22\"]\n\n\
                [[to.\"role:y\"]]\nfrom = \"*\"\nports = [\"tcp 0\"]\n";
    let refused = read(file).unwrap_err();
    assert!(refused.contains("role:y") && refused.contains("tcp 0"), "{refused}");
    let refused = read("[[to.\"x\"]]\nfrom = \"*\"\ndst = [\"10.0.0.0/8\"]\n").unwrap_err();
    assert!(refused.contains("dst"), "{refused}");
    assert!(read("[[to.\"Bad Group\"]]\nfrom = \"*\"\n").is_err());
}

#[test]
fn a_change_yields_exactly_the_leaves_that_differ() {
    let held = with(
        &plant(),
        &[
            ("role:a", leaf(&[text("*", &[], &["tcp 1"])])),
            ("role:b", leaf(&[text("*", &[], &["tcp 2"])])),
        ],
    );
    let wanted = BTreeMap::from([
        (group("role:b"), leaf(&[text("*", &[], &["tcp 2"])])),
        (group("role:c"), leaf(&[text("*", &[], &["tcp 3"])])),
    ]);
    let diff = changes(held.params.policy.as_ref(), &wanted);
    let names: Vec<(&str, bool)> =
        diff.iter().map(|(group, leaf)| (group.as_str(), leaf.is_some())).collect();
    assert_eq!(names, [("role:a", false), ("role:c", true)]);
    assert_eq!(acts(diff).unwrap().len(), 1, "one act");
}

#[test]
fn a_change_too_large_for_one_act_is_split() {
    let many: Vec<(Group, Option<PolicyLeaf>)> = (0..40)
        .map(|index| {
            let entries: Vec<EntryText> = (0..30_u16)
                .map(|port| {
                    text(
                        &format!("role:source-{port}"),
                        &["site"],
                        &[&format!("tcp {}", 1000 + port)],
                    )
                })
                .collect();
            (group(&format!("role:dest-{index}")), Some(leaf(&entries)))
        })
        .collect();
    let acts = acts(many).unwrap();
    assert!(acts.len() > 1, "{}", acts.len());
    for act in &acts {
        assert!(act.encode().len() <= roster::limits::MAX_OPERATION_SIZE);
    }
}

#[test]
fn a_light_member_past_its_budget_is_named() {
    let base = plant();
    let entries: Vec<EntryText> = (0..200_u16)
        .map(|port| text(&format!("role:x{port}"), &["site"], &[&format!("tcp {}", 1 + port)]))
        .collect();
    let after = after_policy(&base, &[(group("role:sensore"), Some(leaf(&entries)))]).unwrap();
    let over = over_budget(&after);
    let names: Vec<&str> = over.iter().map(|member| member.name.as_str()).collect();
    assert_eq!(names.len(), 2, "both sensors");
    assert!(names.contains(&"s1-mi") && names.contains(&"s2-mi"));
    assert!(budget_refusal(&over).unwrap().contains("Nothing was signed"));
    assert!(over_budget(&base).is_empty());
}

#[test]
fn an_allowance_reads_as_words() {
    assert_eq!(describe(&Allowance::everything()), "everything");
    assert_eq!(describe(&Allowance::default()), "nothing");
    let allowance =
        Allowance { all: false, any: true, tcp: vec![(22, 22), (8000, 8080)], udp: vec![(53, 53)] };
    assert_eq!(describe(&allowance), "tcp 22, tcp 8000-8080, udp 53");
}
