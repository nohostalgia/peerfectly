#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::*;
use crate::cbor::is_canonical_schema;

fn group(name: &str) -> Group {
    Group::new(name).unwrap()
}

fn groups(names: &[&str]) -> Vec<Group> {
    names.iter().map(|name| group(name)).collect()
}

fn range(text: &str) -> PortRange {
    text.parse().unwrap()
}

fn entry(from: &str, same: &[&str], ports: &[&str]) -> Entry {
    Entry::new(
        Source::parse(from).unwrap(),
        same.iter().map(|key| String::from(*key)).collect(),
        ports.iter().map(|text| range(text)).collect(),
    )
    .unwrap()
}

fn leaf(entries: Vec<Entry>) -> PolicyLeaf {
    PolicyLeaf::new(entries).unwrap()
}

/// The two-site example of the design: controllers, sensors, a printer.
fn example() -> Policy {
    let mut leaves = BTreeMap::new();
    leaves.insert(
        group("role:controller"),
        leaf(vec![
            entry("role:sensore", &["site"], &["tcp 1883"]),
            entry("role:admin", &[], &["tcp 22", "tcp 443", "tcp 8123"]),
        ]),
    );
    leaves.insert(
        group("role:sensore"),
        leaf(vec![entry("role:controller", &["site"], &["tcp 80"]), entry("role:admin", &[], &[])]),
    );
    leaves.insert(group("role:stampante"), leaf(vec![entry("*", &[], &["tcp 631", "tcp 9100"])]));
    Policy::of(leaves).unwrap()
}

/// What `opener` may open towards `receiver`, from the receiver's own leaves.
fn allowance(policy: &Policy, opener: &[&str], receiver: &[&str]) -> Allowance {
    let opener = groups(opener);
    let receiver = groups(receiver);
    Allowance::compile(receiver.iter().filter_map(|group| policy.leaf(group)), &opener, &receiver)
}

#[test]
fn the_schemas_are_canonical() {
    assert!(is_canonical_schema(ENTRY_SCHEMA));
    assert!(is_canonical_schema(RANGE_SCHEMA));
    assert!(is_canonical_schema(LEAF_ITEM_SCHEMA));
    assert!(is_canonical_schema(POLICY_SCHEMA));
}

#[test]
fn same_site_is_allowed() {
    let allowed = allowance(
        &example(),
        &["role:sensore", "site:milano"],
        &["role:controller", "site:milano"],
    );
    assert!(allowed.tcp(1883));
}

#[test]
fn another_site_is_refused() {
    let allowed =
        allowance(&example(), &["role:sensore", "site:milano"], &["role:controller", "site:roma"]);
    assert!(!allowed.tcp(1883));
    assert!(allowed.is_nothing(), "no entry matched");
    assert!(!allowed.echo());
}

#[test]
fn another_port_is_refused() {
    let allowed = allowance(
        &example(),
        &["role:sensore", "site:milano"],
        &["role:controller", "site:milano"],
    );
    assert!(!allowed.tcp(22));
    assert!(!allowed.udp(1883), "a tcp entry allows no udp");
    assert!(allowed.echo(), "an entry matched, so ping passes");
    assert!(!allowed.other(), "only an entry with no ports allows other protocols");
}

#[test]
fn a_device_lacking_the_key_is_not_matched() {
    let allowed = allowance(&example(), &["role:sensore"], &["role:controller", "site:milano"]);
    assert!(allowed.is_nothing());
}

#[test]
fn everyone_towards_a_printer() {
    let allowed = allowance(&example(), &["cucina"], &["role:stampante"]);
    assert!(allowed.tcp(9100) && allowed.tcp(631));
    assert!(!allowed.tcp(445));
    let anyone = allowance(&example(), &[], &["role:stampante"]);
    assert!(anyone.tcp(9100), "a device in no group is still everyone");
}

#[test]
fn a_printer_cannot_open_towards_a_pc() {
    let allowed = allowance(&example(), &["role:stampante"], &["role:dipendente"]);
    assert!(allowed.is_nothing());
}

#[test]
fn an_entry_with_no_ports_allows_everything() {
    let allowed = allowance(&example(), &["role:admin"], &["role:sensore", "site:roma"]);
    assert!(allowed.all && allowed.tcp(22) && allowed.udp(53) && allowed.other());
}

#[test]
fn a_device_in_no_group_receives_nothing() {
    let allowed = allowance(&example(), &["role:admin"], &[]);
    assert!(allowed.is_nothing(), "no leaf names it");
}

#[test]
fn ranges_merge_and_are_found() {
    let leaf = leaf(vec![
        entry("a", &[], &["tcp 10-20", "tcp 21-30", "any 100", "udp 5"]),
        entry("b", &[], &["tcp 15-40"]),
    ]);
    let allowed = Allowance::compile([&leaf], &groups(&["a", "b"]), &[]);
    assert_eq!(allowed.tcp, vec![(10, 40), (100, 100)]);
    assert_eq!(allowed.udp, vec![(5, 5), (100, 100)]);
    assert!(allowed.tcp(10) && allowed.tcp(40) && !allowed.tcp(41) && !allowed.tcp(9));
    assert!(allowed.udp(100) && !allowed.udp(6));
}

#[test]
fn a_port_range_reads_and_prints() {
    assert_eq!(range("tcp 1883"), PortRange::new(Proto::Tcp, 1883, 1883).unwrap());
    assert_eq!(range("udp 5000-5010").to_string(), "udp 5000-5010");
    assert!("tcp 0".parse::<PortRange>().is_err());
    assert!("tcp 20-10".parse::<PortRange>().is_err());
    assert!("sctp 1".parse::<PortRange>().is_err());
    assert!("tcp 70000".parse::<PortRange>().is_err());
}

#[test]
fn a_leaf_round_trips_and_has_one_spelling() {
    let original = example();
    for leaf in original.leaves().unwrap().values() {
        let bytes = leaf.to_bytes();
        let decoded = PolicyLeaf::from_bytes(&bytes).unwrap();
        assert_eq!(&decoded, leaf);
        assert_eq!(decoded.to_bytes(), bytes);
    }
    let reversed = PolicyLeaf::new(vec![entry("b", &[], &[]), entry("a", &[], &[])]).unwrap();
    assert_eq!(reversed.entries()[0].from, Source::parse("a").unwrap(), "sorted");
}

#[test]
fn a_repeated_entry_and_excess_are_refused() {
    assert!(PolicyLeaf::new(vec![entry("a", &[], &[]), entry("a", &[], &[])]).is_err());
    assert!(PolicyLeaf::new(Vec::new()).is_err(), "no entry is no leaf");
    let many = (0..=limits::MAX_POLICY_ENTRIES)
        .map(|n| entry(&alloc::format!("g{n}"), &[], &[]))
        .collect();
    assert_eq!(PolicyLeaf::new(many), Err(Error::LimitExceeded("policy entries")));
    let keys: Vec<String> =
        ["a", "b", "c", "d", "e"].iter().map(|key| String::from(*key)).collect();
    assert_eq!(
        Entry::new(Source::Everyone, keys, Vec::new()),
        Err(Error::LimitExceeded("same keys"))
    );
    assert!(Entry::new(Source::Everyone, vec![String::from("a:b")], Vec::new()).is_err());
    let ranges = (1..=17_u16).map(|port| PortRange::new(Proto::Tcp, port, port).unwrap()).collect();
    assert_eq!(
        Entry::new(Source::Everyone, Vec::new(), ranges),
        Err(Error::LimitExceeded("port ranges"))
    );
}

#[test]
fn a_destination_range_is_refused() {
    let mut writer = Writer::new();
    writer.array(1).map(4);
    writer.key("dst").array(0);
    writer.key("from").str("*");
    writer.key("same").array(0);
    writer.key("ports").array(0);
    assert_eq!(
        PolicyLeaf::from_bytes(&writer.finish()),
        Err(Error::InvalidValue("destination ranges are not supported yet"))
    );
}

#[test]
fn entries_out_of_order_on_the_wire_are_refused() {
    let mut writer = Writer::new();
    writer.array(2);
    for from in ["b", "a"] {
        writer.map(3);
        writer.key("from").str(from);
        writer.key("same").array(0);
        writer.key("ports").array(0);
    }
    assert_eq!(PolicyLeaf::from_bytes(&writer.finish()), Err(Error::NonCanonical));
}

#[test]
fn a_leaf_is_proved_against_the_root() {
    let policy = example();
    let sensore = group("role:sensore");
    let leaf = policy.leaf(&sensore).unwrap().clone();
    let proof = policy.prove(&sensore).unwrap();
    assert!(policy.pruned().verifies(&sensore, &leaf, &proof));
    let other = policy.leaf(&group("role:stampante")).unwrap();
    assert!(!policy.verifies(&sensore, other, &proof), "another leaf at that position");
    assert!(!policy.verifies(&group("role:stampante"), &leaf, &proof), "another position");
    assert!(policy.prove(&group("nessuno")).is_none());
    assert!(policy.pruned().prove(&sensore).is_none(), "a pruned policy proves nothing");
}

#[test]
fn both_forms_round_trip_and_compare_equal() {
    let full = example();
    let pruned = full.pruned();
    assert_eq!(full, pruned);
    for policy in [&full, &pruned] {
        let mut writer = Writer::new();
        policy.encode(&mut writer);
        let bytes = writer.finish();
        let mut reader = Reader::new(&bytes);
        let decoded = Policy::decode(&mut reader).unwrap();
        reader.finish().unwrap();
        assert_eq!(decoded.root(), full.root());
        assert_eq!(decoded.leaves().is_some(), policy.leaves().is_some());
    }
}

#[test]
fn changing_one_leaf_keeps_the_others() {
    let before = example();
    let after = Policy::with(
        Some(&before),
        group("role:stampante"),
        Some(leaf(vec![entry("*", &[], &["tcp 9100"])])),
    )
    .unwrap()
    .unwrap();
    assert_ne!(before.root(), after.root());
    assert_eq!(before.leaf(&group("role:sensore")), after.leaf(&group("role:sensore")));
    let removed = Policy::with(Some(&after), group("role:stampante"), None).unwrap().unwrap();
    assert!(removed.leaf(&group("role:stampante")).is_none());
    assert!(Policy::with(Some(&before.pruned()), group("x"), None).is_err());
    let only = Policy::of(BTreeMap::from([(group("x"), leaf(vec![entry("*", &[], &[])]))]));
    assert_eq!(Policy::with(only.as_ref(), group("x"), None).unwrap(), None, "none left");
}

#[test]
fn the_compact_form_allows_what_the_leaf_allows() {
    let policy = example();
    let cases: &[(&[&str], &[&str])] = &[
        (&["role:sensore", "site:milano"], &["role:controller", "site:milano"]),
        (&["role:sensore", "site:milano"], &["role:controller", "site:roma"]),
        (&["role:sensore"], &["role:controller", "site:milano"]),
        (&["role:admin"], &["role:sensore", "site:roma"]),
        (&["cucina"], &["role:stampante"]),
        (&["role:controller", "site:roma"], &["role:sensore", "site:roma"]),
    ];
    for (opener, receiver) in cases {
        let full = allowance(&policy, opener, receiver);
        let opener = groups(opener);
        let receiver = groups(receiver);
        let mut compact = Allowance::default();
        for leaf in receiver.iter().filter_map(|group| policy.leaf(group)) {
            CompactLeaf::of(leaf).allow(&mut compact, &opener, &receiver);
        }
        assert_eq!(compact, full, "{opener:?} -> {receiver:?}");
    }
}

#[test]
fn the_light_size_counts_only_the_members_own_leaves() {
    let policy = example();
    let controller = CompactLeaf::of(policy.leaf(&group("role:controller")).unwrap()).size();
    assert_eq!(controller, 10 + 2 * 12 + 8 + 4 * 5, "a head, two entries, one key, four ranges");
    assert_eq!(light_size(&policy, &groups(&["role:controller", "site:milano"])), controller);
    assert_eq!(light_size(&policy, &[]), 0);
}

#[test]
fn a_change_is_sorted_and_names_each_group_once() {
    let change = PolicyChange::new(vec![
        (group("role:z"), None),
        (group("role:a"), Some(leaf(vec![entry("*", &[], &[])]))),
    ])
    .unwrap();
    let groups: Vec<&str> = change.leaves().iter().map(|(group, _)| group.as_str()).collect();
    assert_eq!(groups, ["role:a", "role:z"]);
    assert!(PolicyChange::new(Vec::new()).is_err(), "a change of nothing");
    assert!(PolicyChange::new(vec![(group("x"), None), (group("x"), None)]).is_err());
    let mut writer = Writer::new();
    change.encode(&mut writer);
    let bytes = writer.finish();
    let mut reader = Reader::new(&bytes);
    assert_eq!(PolicyChange::decode(&mut reader).unwrap(), change);
}

/// What a light member does with `policy`'s leaves of `destinations`, handed
/// as a full member hands them, entries in answers of `piece` bytes: taken
/// into `store` and committed where every one proves. The bytes held, or what
/// became of them.
fn take_in_pieces(
    store: &mut dyn PolicyStore,
    policy: &Policy,
    destinations: &[Group],
    piece: usize,
) -> core::result::Result<usize, Taken> {
    let key = StoreKey::new(policy.root(), destinations);
    let mut taking = Taking::new(store, key, destinations.to_vec())?;
    while let Some((group, from)) = taking.next_ask() {
        match (policy.leaf(&group), from) {
            (None, _) => {
                let absence = leaf_absence(&policy.prove_absent(&group).unwrap());
                taking.take(store, Piece::NoLeaf(&group, &absence))?;
            }
            (Some(full), None) => {
                let head = leaf_head(full, &policy.prove(&group).unwrap());
                taking.take(store, Piece::Head(&group, &head))?;
            }
            (Some(full), Some(from)) => {
                let entries = leaf_entries(full, usize::from(from), piece);
                taking.take(store, Piece::Entries(&entries))?;
            }
        }
    }
    match taking.finish(store) {
        Taken::Held { size, .. } => Ok(size),
        other => Err(other),
    }
}

#[test]
fn a_leaf_taken_in_pieces_proves_and_allows_what_the_leaf_allows() {
    let policy = example();
    let own = groups(&["role:controller", "site:milano"]);
    let destinations = governing(&own);
    for piece in [1, 60, 200, 1_500] {
        let mut store = MemoryStore::new(4_096);
        let size = take_in_pieces(&mut store, &policy, &destinations, piece).unwrap();
        assert_eq!(size, light_size(&policy, &own), "the admin's count is the member's");
        assert_eq!(store.len(), size);
        assert_eq!(store.held(), Some(StoreKey::new(policy.root(), &destinations)));
        for opener in [
            &["role:sensore", "site:milano"][..],
            &["role:sensore", "site:roma"],
            &["role:pc"],
            &[],
        ] {
            let opener = groups(opener);
            let leaves = destinations.iter().filter_map(|group| policy.leaf(group));
            let whole = Allowance::compile(leaves, &opener, &own);
            assert_eq!(allowance_from(&mut store, &opener, &own), Some(whole), "{opener:?}");
        }
    }
}

/// The fuzzer's find (`policy_piece`, 2026-12-11): every destination
/// answered as having no leaf, though two have one. Believed, the store held an
/// empty set under the policy's root, and the board refused every opening the
/// policy allows it until the policy changed.
#[test]
fn a_destination_said_to_have_no_leaf_needs_the_proof_of_it() {
    let policy = example();
    let own = groups(&["role:controller", "site:milano"]);
    let destinations = governing(&own);
    let key = StoreKey::new(policy.root(), &destinations);
    let held = group("role:controller");
    assert!(policy.leaf(&held).is_some() && policy.prove_absent(&held).is_none());
    let unheld = destinations.iter().find(|group| policy.leaf(group).is_none()).unwrap().clone();
    let absence = leaf_absence(&policy.prove_absent(&unheld).unwrap());

    // No proof, or one that is not one.
    for bytes in [&[][..], &[0xa0], &absence[..absence.len() - 1]] {
        let mut store = MemoryStore::new(4_096);
        let mut taking = Taking::new(&mut store, key, vec![held.clone()]).unwrap();
        assert_eq!(taking.take(&mut store, Piece::NoLeaf(&held, bytes)), Err(Taken::Unproved));
    }
    // Another destination's absence, for one that has a leaf.
    let mut store = MemoryStore::new(4_096);
    let mut taking = Taking::new(&mut store, key, vec![held.clone()]).unwrap();
    assert_eq!(taking.take(&mut store, Piece::NoLeaf(&held, &absence)), Err(Taken::Unproved));
    // The real absence, under another root.
    let other = StoreKey::new([7; 32], &destinations);
    let mut taking = Taking::new(&mut store, other, vec![unheld.clone()]).unwrap();
    assert_eq!(taking.take(&mut store, Piece::NoLeaf(&unheld, &absence)), Err(Taken::Unproved));
    // And under its own, it is taken.
    let mut taking = Taking::new(&mut store, key, vec![unheld.clone()]).unwrap();
    assert_eq!(taking.take(&mut store, Piece::NoLeaf(&unheld, &absence)), Ok(()));
    assert!(matches!(taking.finish(&mut store), Taken::Held { size: 0, .. }));
}

#[test]
fn a_leaf_altered_or_cut_short_does_not_prove() {
    let policy = example();
    let destination = group("role:controller");
    let full = policy.leaf(&destination).unwrap();
    let head = leaf_head(full, &policy.prove(&destination).unwrap());
    let answer = leaf_entries(full, 0, usize::MAX);
    let entries: Vec<Vec<u8>> =
        split_entries(&answer).unwrap().into_iter().map(<[u8]>::to_vec).collect();
    let root = policy.root();

    // Whole, it proves.
    let mut verifier = LeafVerifier::new(destination.clone(), &head).unwrap();
    for bytes in &entries {
        verifier.entry(bytes).unwrap();
    }
    assert!(verifier.proves(&root));

    // One entry short: it does not, and one too many is refused.
    let mut verifier = LeafVerifier::new(destination.clone(), &head).unwrap();
    verifier.entry(&entries[0]).unwrap();
    assert!(!verifier.proves(&root));
    verifier.entry(&entries[1]).unwrap();
    assert!(verifier.entry(&entries[1]).is_err(), "past its count");

    // Out of order, or another entry in its place.
    let mut verifier = LeafVerifier::new(destination.clone(), &head).unwrap();
    verifier.entry(&entries[1]).unwrap();
    assert!(verifier.entry(&entries[0]).is_err(), "not after the one before");
    let mut verifier = LeafVerifier::new(destination.clone(), &head).unwrap();
    verifier.entry(&entries[0]).unwrap();
    verifier.entry(&entry_bytes(&entry("role:zzz", &[], &["tcp 1-65535"]))).unwrap();
    assert!(!verifier.proves(&root), "another entry makes another leaf");

    // Another destination's proof, or another root.
    let verifier = LeafVerifier::new(group("role:sensore"), &head).unwrap();
    assert!(!verifier.proves(&root));
    let mut verifier = LeafVerifier::new(destination, &head).unwrap();
    for bytes in &entries {
        verifier.entry(bytes).unwrap();
    }
    assert!(!verifier.proves(&[7; 32]));
}

#[test]
fn a_store_past_its_room_takes_nothing_and_keeps_what_it_held() {
    let policy = example();
    let own = groups(&["role:controller"]);
    let destinations = governing(&own);
    let size = light_size(&policy, &own);
    let mut store = MemoryStore::new(size);
    assert_eq!(take_in_pieces(&mut store, &policy, &destinations, 100), Ok(size), "just fits");
    let held = store.held();

    let mut small = MemoryStore::new(size - 1);
    assert_eq!(
        take_in_pieces(&mut small, &policy, &destinations, 100),
        Err(Taken::OverRoom { room: size - 1 })
    );
    assert_eq!(small.held(), None, "nothing in use");

    // A set begun and dropped leaves the one in use.
    assert!(store.begin() && store.append(&[1, 2, 3]));
    assert_eq!(store.held(), held);
    assert!(store.begin());
    assert_eq!(store.len(), size);
}

#[test]
fn a_set_kept_reads_back_and_a_damaged_one_does_not() {
    let policy = example();
    let destinations = governing(&groups(&["role:controller"]));
    let mut store = MemoryStore::new(4_096);
    take_in_pieces(&mut store, &policy, &destinations, 100).unwrap();
    let (key, bytes) = store.in_use().unwrap();
    let kept = MemoryStore::holding(4_096, *key, bytes.to_vec()).unwrap();
    assert_eq!(kept, store);
    assert!(MemoryStore::holding(4_096, *key, bytes[..bytes.len() - 1].to_vec()).is_none());
    assert!(MemoryStore::holding(bytes.len() - 1, *key, bytes.to_vec()).is_none());
    assert_eq!(StoreKey::from_bytes(&key.to_bytes()), *key);
}

#[test]
fn the_store_key_names_the_root_and_the_destinations_in_any_order() {
    let one = StoreKey::new([1; 32], &groups(&["role:a", "site:b"]));
    assert_eq!(one, StoreKey::new([1; 32], &groups(&["site:b", "role:a", "role:a"])));
    assert_ne!(one, StoreKey::new([2; 32], &groups(&["role:a", "site:b"])));
    assert_ne!(one, StoreKey::new([1; 32], &groups(&["role:a"])));
}

#[test]
fn the_room_is_read_from_the_capabilities() {
    use crate::types::Capability;
    assert_eq!(policy_room(&[]), 0, "none declared is none");
    let declared = [Capability::new("serves").unwrap(), room_capability(32_768).unwrap()];
    assert_eq!(policy_room(&declared), 32_768);
    assert_eq!(policy_room(&[Capability::new("policy_room:lots").unwrap()]), 0);
}

#[test]
fn a_light_member_says_why_it_refuses() {
    let over = Taken::OverRoom { room: 2_048 }.to_string();
    assert!(over.contains("room of 2048 bytes"), "{over}");
    assert!(over.contains("nothing they govern may open"), "{over}");
    assert!(Taken::Unproved.to_string().contains("does not prove"));
    assert!(Taken::Held { size: 120, room: 32_768 }.to_string().contains("120 of 32768 bytes"));
    let all = [Taken::Fetching, Taken::Unkept, Taken::NoPolicy].map(|taken| taken.to_string());
    for said in all.into_iter().chain([over, Taken::Unproved.to_string()]) {
        assert!(!said.contains("  "), "one line, single spaces: {said}");
    }
}

/// A policy whose leaf of `*` lets the admins open anything towards every
/// device, beside the leaf of one group.
fn admins_everywhere() -> Policy {
    Policy::of(BTreeMap::from([
        (Group::everyone(), leaf(vec![entry("admin", &[], &[])])),
        (group("role:sensore"), leaf(vec![entry("role:controller", &[], &["tcp 80"])])),
    ]))
    .unwrap()
}

/// What `opener` may open towards `receiver`, both judged as the roster
/// judges them, from every leaf governing the receiver.
fn judged_allowance(
    policy: &Policy,
    opener: &[&str],
    opener_role: crate::types::Role,
    receiver: &[&str],
) -> Allowance {
    let opener = crate::leaf::judged_groups(&groups(opener), opener_role);
    let receiver = crate::leaf::judged_groups(&groups(receiver), crate::types::Role::Member);
    Allowance::compile(
        governing(&receiver).iter().filter_map(|group| policy.leaf(group)),
        &opener,
        &receiver,
    )
}

#[test]
fn every_admin_is_in_admin_and_nobody_else() {
    use crate::types::Role;
    let policy = admins_everywhere();
    // Towards a device in no group, and towards a sensor: an admin opens
    // anything, a member nothing.
    assert!(judged_allowance(&policy, &[], Role::Admin, &[]).all);
    assert!(judged_allowance(&policy, &["role:controller"], Role::Admin, &["role:sensore"]).all);
    assert!(judged_allowance(&policy, &[], Role::Member, &[]).is_nothing());
    // A member that a leaf somehow says is in `admin` is not.
    assert!(judged_allowance(&policy, &["admin"], Role::Member, &[]).is_nothing());
    // The sensor's own leaf still counts, beside `*`'s.
    let controller =
        judged_allowance(&policy, &["role:controller"], Role::Member, &["role:sensore"]);
    assert!(controller.tcp(80) && !controller.tcp(22), "{controller:?}");
}

#[test]
fn nobody_gives_the_group_admin() {
    use crate::leaf::{DeviceSettings, Mode};
    let refused = DeviceSettings::new(Mode::Full, groups(&["admin", "site:milano"]), None, None);
    assert!(refused.is_err(), "{refused:?}");
    assert!(Group::new("*").is_err(), "`*` is never a device's group");
    assert!(Group::destination("*").unwrap().is_everyone());
    assert_eq!(Group::destination("role:x").unwrap(), group("role:x"));
    assert_eq!(
        crate::leaf::judged_groups(&groups(&["site:a"]), crate::types::Role::Admin),
        groups(&["admin", "site:a"]),
    );
}

#[test]
fn the_leaf_of_everyone_travels_and_counts_for_a_light_member() {
    let policy = admins_everywhere();
    let everyone = Group::everyone();
    let star = policy.leaf(&everyone).unwrap();
    // Its name is read back, alone, in a change and in the whole policy.
    assert_eq!(
        item_from_bytes(&item_bytes(&everyone, star)).unwrap(),
        (everyone.clone(), star.clone())
    );
    let change = PolicyChange::one(everyone.clone(), Some(star.clone()));
    let mut writer = Writer::new();
    change.encode(&mut writer);
    let bytes = writer.finish();
    assert_eq!(PolicyChange::decode(&mut Reader::new(&bytes)).unwrap(), change);
    let mut writer = Writer::new();
    policy.encode(&mut writer);
    let bytes = writer.finish();
    assert_eq!(Policy::decode(&mut Reader::new(&bytes)).unwrap().leaf(&everyone), Some(star));
    // A light member in no group holds it, and counts it.
    assert_eq!(light_size(&policy, &[]), CompactLeaf::of(star).size());
    let mut store = MemoryStore::new(4_096);
    let size = take_in_pieces(&mut store, &policy, &governing(&[]), 100).unwrap();
    assert_eq!(size, CompactLeaf::of(star).size());
    let admin = crate::leaf::judged_groups(&[], crate::types::Role::Admin);
    assert!(allowance_from(&mut store, &admin, &[]).unwrap().all);
    assert!(allowance_from(&mut store, &groups(&["role:controller"]), &[]).unwrap().is_nothing());
}

/// A store that counts the reads made of it.
#[derive(Debug)]
struct Counted<'s> {
    store: &'s mut MemoryStore,
    reads: usize,
}

impl PolicyStore for Counted<'_> {
    fn room(&self) -> usize {
        self.store.room()
    }
    fn held(&self) -> Option<StoreKey> {
        self.store.held()
    }
    fn len(&self) -> usize {
        self.store.len()
    }
    fn read(&mut self, offset: usize, out: &mut [u8]) -> bool {
        self.reads += 1;
        self.store.read(offset, out)
    }
    fn begin(&mut self) -> bool {
        self.store.begin()
    }
    fn append(&mut self, bytes: &[u8]) -> bool {
        self.store.append(bytes)
    }
    fn commit(&mut self, key: StoreKey) -> bool {
        self.store.commit(key)
    }
}

#[test]
fn a_large_set_is_read_in_blocks_and_allows_what_its_leaves_allow() {
    // The C3's test policy: entries from groups nobody has, sharing four
    // keys, among a few that match.
    let mut entries: Vec<Entry> = (0..200)
        .map(|n| entry(&alloc::format!("prova:{n:03}"), &["a", "b", "c", "d"], &[]))
        .collect();
    entries.push(entry("role:pc", &["site"], &["tcp 80"]));
    entries.push(entry("*", &[], &["tcp 8080"]));
    entries.push(entry("prova:007", &["site"], &["tcp 9000"]));
    let mut leaves = BTreeMap::new();
    leaves.insert(group("role:led"), leaf(entries));
    let policy = Policy::of(leaves).unwrap();
    let own = groups(&["role:led", "site:a", "a:1", "b:2", "c:3", "d:4"]);
    let destinations = governing(&own);
    let mut store = MemoryStore::new(32_768);
    let size = take_in_pieces(&mut store, &policy, &destinations, 1_500).unwrap();
    assert!(size > 8 * READ_BLOCK, "a set over many blocks: {size}");
    for opener in [
        &["role:pc", "site:a"][..],
        // The first group of a key is the one matched.
        &["role:pc", "site:b", "site:a"],
        &["prova:007", "site:a"],
        &["prova:010", "a:1", "b:2", "c:3", "d:4"],
        &["prova:010", "a:1", "b:2", "c:3"],
        &["prova:010", "a:1", "b:2", "c:3", "d:5"],
        &[],
    ] {
        let opener = groups(opener);
        let leaves = destinations.iter().filter_map(|group| policy.leaf(group));
        let whole = Allowance::compile(leaves, &opener, &own);
        let mut counted = Counted { store: &mut store, reads: 0 };
        assert_eq!(allowance_from(&mut counted, &opener, &own), Some(whole), "{opener:?}");
        // A block a read, each beginning where a field did not fit the last.
        let most = size / (READ_BLOCK - COMPACT_ENTRY_BYTES) + 1;
        assert!(counted.reads <= most, "{} reads of {size} bytes, at most {most}", counted.reads);
    }
}
