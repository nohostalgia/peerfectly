//! A full member's half of lookups: whom its state names, and what it hands a
//! light member that asks what it stands on. The messages, and what the asker
//! believes of an answer, are `light_node::lookup`'s.
//!
//! A light member on a session of version 5 is handed nothing it must hold
//! whole: members as `Shown` (a leaf, its proof, the root's hash), roots by
//! their names and in pieces, a footing cut to its frame (`light-streaming`).
//! One on version 4 is answered as that version was.

pub use light_node::lookup::*;

use roster::id::DeviceId;
use roster::state::RosterState;

/// The member a full member's state names for `query`, if any.
#[must_use]
pub fn resolve(state: &RosterState, query: &Query) -> Option<DeviceId> {
    match query {
        // Asked of the state's indexes, not of every device: a lookup is
        // answered for whoever asks, and a fleet has a million of them.
        Query::Name(name) => state.devices.named(name).first().map(|leaf| leaf.record.id),
        Query::Ipv6(address) => {
            let prefix = tunnel::Prefix::from_parameter(&state.params.ula).ok()?;
            let mut router = crate::router::Router::new(prefix);
            router.follow_state(state, &DeviceId::from_bytes([0; 32]));
            router.member_at(*address)
        }
        Query::Ipv4(address) => tunnel::Ipv4Holdings::of_state(state).holder(*address),
        Query::RootsAfter(_) | Query::Footing(..) | Query::Policy { .. } | Query::Root { .. } => {
            None
        }
    }
}

/// A signed root, by its name: its state root and the id of its stream.
#[must_use]
pub fn named_of(signed: &[u8]) -> Option<Named> {
    let raw = roster::snapshot::RawSnapshot::decode(signed).ok()?;
    let body = raw.body();
    let stream = roster::stream::stream_id(&body.network, raw.body_bytes());
    Some(Named { root: body.root, stream })
}

/// What a full member holding `roster` pushes `device`, a light member, with
/// the root `named`: its own leaf and proof against that root, as `Shown`
/// bytes, where that is the root held and its state is kept here; empty
/// otherwise (`light-streaming` D8). Never a copy of the state: it is made for
/// every light member after every act.
#[must_use]
pub fn pushed_shown(roster: &roster::roster::Roster, device: &DeviceId, named: &Named) -> Vec<u8> {
    roster
        .held_shown_for(device)
        .filter(|shown| shown.against == named.root)
        .map_or_else(Vec::new, |shown| shown.to_bytes())
}

/// The roots `roster` took after `since`, by their names, as many from the
/// oldest as fit `room` (version 5).
#[must_use]
pub fn named_after(roster: &roster::roster::Roster, since: &[u8; 32], room: usize) -> Vec<u8> {
    let names: Vec<Named> = roster
        .roots_named_after(since)
        .into_iter()
        .map(|(root, stream)| Named { root, stream })
        .collect();
    encode_named(&names, room)
}

/// A piece of the stream `stream` of a root `roster` holds, from `at` on, in
/// at most `room` bytes; empty where it holds no such root, or `at` is past
/// its end.
#[must_use]
pub fn root_piece(
    roster: &roster::roster::Roster,
    stream: &[u8; 32],
    at: u32,
    room: usize,
) -> Vec<u8> {
    let Ok(at) = usize::try_from(at) else { return Vec::new() };
    roster.root_piece(stream, at, room).unwrap_or_default()
}

/// A piece of the policy leaf of `group` a full member holding `roster` hands
/// a light member, under the policy `root` it asked under (`access-control`
/// D16): its head where `from` is `None`, else its entries from that one, as
/// many as one answer carries ([`PIECE_ROOM`]).
#[must_use]
pub fn policy_piece(
    roster: &roster::roster::Roster,
    root: &[u8; 32],
    group: &str,
    from: Option<u16>,
) -> Vec<u8> {
    // Nothing where nothing can be proved: a destination that is not one, or
    // entries past the leaf's end. An asker takes no answer as none.
    let piece = |state: &RosterState| {
        let Some(policy) = &state.params.policy else { return Some(PolicyAnswer::OtherRoot) };
        if policy.root() != *root {
            return Some(PolicyAnswer::OtherRoot);
        }
        let group = roster::leaf::Group::destination(group).ok()?;
        let (Some(leaf), Some(proof)) = (policy.leaf(&group), policy.prove(&group)) else {
            let absence = policy.prove_absent(&group)?;
            return (from.is_none())
                .then(|| PolicyAnswer::NoLeaf(roster::policy::leaf_absence(&absence)));
        };
        match from {
            None => Some(PolicyAnswer::Head(roster::policy::leaf_head(leaf, &proof))),
            Some(from) => {
                let entries = roster::policy::leaf_entries(leaf, usize::from(from), PIECE_ROOM);
                (!entries.is_empty()).then_some(PolicyAnswer::Entries(entries))
            }
        }
    };
    let encoded =
        |state: &RosterState| piece(state).map(|answer| answer.encode()).unwrap_or_default();
    // Read where it is kept, as the footing is.
    if let Some(state) = roster.held_state() {
        return encoded(state);
    }
    roster
        .snapshot()
        .and_then(|held| roster.state_for_root(&held.body().root))
        .map_or_else(Vec::new, |(_, state)| encoded(&state))
}

/// The evidence of the full members a full member holding `roster` hands the
/// light member `asker`, as `seeking::handed` chooses them: its anchors that
/// are full members, where the network names any; otherwise the full members
/// `recent` ranks first. Each against the root `roster` holds.
#[must_use]
pub fn handed_evidence(
    roster: &roster::roster::Roster,
    asker: &DeviceId,
    recent: &dyn Fn(&DeviceId) -> bool,
) -> Vec<Vec<u8>> {
    handed(roster, asker, recent, false)
}

/// [`handed_evidence`], each as `Shown` where `compact`: what a light member
/// on a session of version 5 is handed.
#[must_use]
pub fn handed(
    roster: &roster::roster::Roster,
    asker: &DeviceId,
    recent: &dyn Fn(&DeviceId) -> bool,
    compact: bool,
) -> Vec<Vec<u8>> {
    let copied;
    let state = match roster.held_state() {
        Some(state) => state,
        None => match roster.snapshot().and_then(|held| roster.state_for_root(&held.body().root)) {
            Some((_, state)) => {
                copied = state;
                &copied
            }
            None => return Vec::new(),
        },
    };
    let full = |device: &DeviceId| {
        state.devices.get(device).is_some_and(|leaf| leaf.settings.mode == roster::leaf::Mode::Full)
    };
    let anchors: Vec<DeviceId> =
        state.params.anchors.iter().filter(|anchor| full(anchor)).copied().collect();
    // Only where there are no anchors is every full member a candidate: a
    // network that names anchors is the large one, where nobody walks them all.
    let fulls: Vec<DeviceId> = if anchors.is_empty() {
        state
            .devices
            .iter()
            .filter(|(_, leaf)| leaf.settings.mode == roster::leaf::Mode::Full)
            .map(|(device, _)| device)
            .collect()
    } else {
        Vec::new()
    };
    crate::seeking::handed(asker, &anchors, &fulls, recent)
        .iter()
        .map(|device| {
            if compact {
                crate::snapshots::shown_of(roster, device)
            } else {
                crate::snapshots::evidence_of(roster, device)
            }
        })
        .filter(|evidence| !evidence.is_empty())
        .collect()
}

/// What a full member holding `roster` answers the light member `asker` that
/// asks what it stands on: the parameters and the devices' root under the
/// root held, and [`handed_evidence`]; or the digest alone, where it is
/// `held`, the digest of the footing the light member last took. Empty where
/// it holds no root.
///
/// Asked by every light member that takes a root, after every act: answered
/// whole, it was some 9 KB a light member per act at a hundred thousand of
/// them, for parameters and full members that had not changed
/// (`daemon::simulator`).
#[must_use]
pub fn footing_of(
    roster: &roster::roster::Roster,
    asker: &DeviceId,
    held: Option<&[u8; 32]>,
    recent: &dyn Fn(&DeviceId) -> bool,
) -> Vec<u8> {
    footing_for(roster, asker, held, recent, false, usize::MAX)
}

/// [`footing_of`], its full members as `Shown` where `compact`, in at most
/// `room` bytes: the full members cut to what fits (version 5).
#[must_use]
pub fn footing_for(
    roster: &roster::roster::Roster,
    asker: &DeviceId,
    held: Option<&[u8; 32]>,
    recent: &dyn Fn(&DeviceId) -> bool,
    compact: bool,
    room: usize,
) -> Vec<u8> {
    let answer = |footing: Footing| {
        let digest = footing.digest();
        if held == Some(&digest) { digest.to_vec() } else { footing.encode_within(room) }
    };
    let footing = |state: &RosterState| {
        // The policy by its root: a light member keeps 32 bytes of it, and
        // asks the leaves governing it apart, in pieces (`access-control`
        // D16).
        let mut params = state.params.clone();
        params.policy = params.policy.as_ref().map(roster::policy::Policy::pruned);
        Footing {
            devices_root: state.devices.root(),
            params: params.to_bytes(),
            fulls: handed(roster, asker, recent, compact),
        }
    };
    // Read where it is kept: asked of a full member by every light member
    // that takes a root, so a copy of the state each time was a copy per light
    // member per act (`roster::roster::Roster::held_state`).
    if let Some(state) = roster.held_state() {
        return answer(footing(state));
    }
    roster
        .snapshot()
        .and_then(|held| roster.state_for_root(&held.body().root))
        .map_or_else(Vec::new, |(_, state)| answer(footing(&state)))
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use identity::NodeIdentity;
    use roster::id::NetworkId;
    use roster::member::{DEFAULT_BUDGET, LightMember};
    use roster::roster::Roster;
    use roster::sign::sign_operation;
    use roster::types::{NetworkParams, OperationBody, OperationCore, Role};

    use super::*;

    /// A founder's roster of three members, with a root over it, and the three.
    fn rooted() -> (Roster, Vec<NodeIdentity>) {
        let founder = NodeIdentity::generate().unwrap();
        let params = NetworkParams::new(
            roster::types::FounderKeys::held_by_nobody(),
            vec![0xfd, 0, 0, 0, 0, 0, 0, 0],
            "example.internal",
            2_592_000,
        )
        .unwrap();
        let mut roster = Roster::new();
        let mut parents = Vec::new();
        let mut network = NetworkId::from_bytes([0; 32]);
        let members: Vec<NodeIdentity> =
            (0..3).map(|_| NodeIdentity::generate().unwrap()).collect();
        let bodies = std::iter::once(OperationBody::CreateNetwork {
            device: founder.device_spec("nas", Role::Admin, vec![]).unwrap(),
            params,
        })
        .chain(members.iter().zip(["laptop", "phone", "sensor"]).map(|(member, name)| {
            OperationBody::AddDevice(member.device_spec(name, Role::Member, vec![]).unwrap())
        }))
        // The phone given the block's first host.
        .chain(std::iter::once(OperationBody::SetDevice {
            device: members.get(1).unwrap().device_id(),
            change: roster::leaf::SettingsChange {
                ipv4: Some(Some(1_u32.to_be_bytes())),
                ..roster::leaf::SettingsChange::default()
            },
        }));
        for (index, body) in bodies.enumerate() {
            let core = OperationCore::new(
                u64::try_from(index).unwrap().saturating_add(1),
                founder.signing_key().algorithm(),
                body,
                parents.clone(),
                founder.signing_key().key_id(),
                network,
            )
            .unwrap();
            if index == 0 {
                network = NetworkId::from_bytes(*core.id().as_bytes());
            }
            parents = vec![core.id()];
            assert!(
                roster.offer_bytes(&sign_operation(&core, founder.signer()).unwrap()).is_accepted()
            );
        }
        let root = crate::snapshots::sign_over_heads(&roster, &founder).unwrap();
        assert!(roster.offer_snapshot(&root).is_accepted());
        (roster, members)
    }

    /// The footing a full member hands a light member on a session of
    /// version 5: its full members as `Shown`, the form a light member takes.
    fn footing_of(
        roster: &Roster,
        asker: &DeviceId,
        held: Option<&[u8; 32]>,
        recent: &dyn Fn(&DeviceId) -> bool,
    ) -> Vec<u8> {
        super::footing_for(roster, asker, held, recent, true, usize::MAX)
    }

    fn light_for(roster: &Roster, device: &DeviceId) -> LightMember {
        LightMember::new(
            roster.evidence_for(device).unwrap(),
            roster.state().unwrap().params,
            DEFAULT_BUDGET,
        )
        .unwrap()
    }

    #[test]
    fn a_full_member_resolves_by_name_ipv6_and_ipv4_and_a_light_one_believes_it() {
        let (roster, members) = rooted();
        let state = roster.state().unwrap();
        let phone = members.get(1).unwrap().device_id();
        let prefix = tunnel::Prefix::from_parameter(&state.params.ula).unwrap();
        let ipv4 = tunnel::Ipv4Holdings::of_state(&state).of(&phone).unwrap();
        for query in [
            Query::Name("PHONE".into()),
            Query::Ipv6(tunnel::address_of(&phone, &prefix)),
            Query::Ipv4(ipv4),
        ] {
            assert_eq!(resolve(&state, &query), Some(phone), "{query:?}");
            let mut light = light_for(&roster, &members.first().unwrap().device_id());
            let shown = roster.evidence_for(&phone).unwrap().shown().unwrap().to_bytes();
            assert_eq!(take_answer(&mut light, &query, &shown), Ok(phone));
            assert!(light.state().devices.contains_key(&phone), "and learns it");
        }
    }

    #[test]
    fn a_false_answer_is_refused_and_the_peer_stays_unknown() {
        let (roster, members) = rooted();
        let phone = members.get(1).unwrap().device_id();
        let sensor = members.get(2).unwrap().device_id();
        let mut light = light_for(&roster, &members.first().unwrap().device_id());

        // Asked for the phone, answered with the sensor's evidence: genuine, and
        // not what was asked.
        let wrong = roster.evidence_for(&sensor).unwrap().shown().unwrap().to_bytes();
        assert_eq!(
            take_answer(&mut light, &Query::Name("phone".into()), &wrong),
            Err(Refusal::NotAsked)
        );
        assert!(!light.state().devices.contains_key(&phone));
        assert!(!light.state().devices.contains_key(&sensor), "nor is the other learned");

        // And nothing known is said as such.
        assert_eq!(
            take_answer(&mut light, &Query::Name("phone".into()), &[]),
            Err(Refusal::Unknown)
        );
    }

    /// **A root served in pieces reads back to the signed root** (`light-streaming`
    /// 4.1): named among the roots after one, its stream asked piece by piece
    /// within a board's room, and read and verified as a light member reads it;
    /// a root no longer held is said so, by nothing.
    #[test]
    fn a_root_served_in_pieces_reads_back_to_the_signed_root() {
        let (roster, _) = rooted();
        let held = roster.snapshot().unwrap().to_bytes();
        let names = decode_named(&named_after(&roster, &[0; 32], 4_000)).unwrap();
        let named = *names.last().unwrap();
        assert_eq!(Some(named), named_of(&held), "the root held, last");

        let room = 300;
        let mut reader =
            roster::stream::RootReader::new(Some(named.stream), Vec::new(), usize::MAX);
        let mut whole = Vec::new();
        loop {
            let at = u32::try_from(reader.taken()).unwrap();
            let piece = root_piece(&roster, &named.stream, at, room);
            if piece.is_empty() {
                break;
            }
            assert!(piece.len() <= room);
            whole.extend_from_slice(&piece);
            reader.take(&piece).unwrap();
        }
        let read = reader.finish().expect("read whole, and verified");
        assert_eq!(read.root.root, named.root);
        assert_eq!(roster::stream::signed_of(&whole).unwrap(), held, "the signed root");
        assert!(root_piece(&roster, &[9; 32], 0, room).is_empty(), "not held: nothing");
    }

    #[test]
    fn roots_read_back_as_written() {
        let roots = vec![vec![1, 2, 3], Vec::new(), vec![9; 300]];
        assert_eq!(decode_roots(&encode_roots(&roots)), Some(roots));
        assert_eq!(decode_roots(&[0, 0, 0, 5, 1]), None, "a root cut short");
    }

    #[test]
    fn a_footing_reads_back_as_written() {
        let footing = Footing {
            devices_root: [7; 32],
            params: vec![1, 2, 3],
            fulls: vec![vec![4; 40], vec![5; 2]],
        };
        assert_eq!(Footing::decode(&footing.encode()), Some(footing.clone()));
        // The bytes a footing always was: the policy's leaves are asked apart.
        let mut before = Vec::new();
        before.extend_from_slice(&footing.devices_root);
        before.extend_from_slice(&3_u32.to_be_bytes());
        before.extend_from_slice(&footing.params);
        before.extend_from_slice(&encode_roots(&footing.fulls));
        assert_eq!(footing.encode(), before);
        let cut = footing.encode().get(..20).map(<[u8]>::to_vec).unwrap();
        assert_eq!(Footing::decode(&cut), None, "cut short");
        let asked =
            Message::Request { id: 3, query: Query::Footing(DeviceId::from_bytes([2; 32]), None) };
        assert_eq!(Message::decode(&asked.encode()), Some(asked));
        let holding = Message::Request {
            id: 3,
            query: Query::Footing(DeviceId::from_bytes([2; 32]), Some([8; 32])),
        };
        assert_eq!(Message::decode(&holding.encode()), Some(holding));
        let after = Message::Request { id: 4, query: Query::RootsAfter([9; 32]) };
        assert_eq!(Message::decode(&after.encode()), Some(after.clone()));
        let cut = after.encode().get(..20).map(<[u8]>::to_vec).unwrap();
        assert_eq!(Message::decode(&cut), None, "a root cut short");
        for from in [None, Some(0), Some(7)] {
            let piece = Message::Request {
                id: 5,
                query: Query::Policy { root: [3; 32], group: "role:led".to_owned(), from },
            };
            assert_eq!(Message::decode(&piece.encode()), Some(piece));
        }
        for answer in [
            PolicyAnswer::OtherRoot,
            PolicyAnswer::NoLeaf(vec![0xa2]),
            PolicyAnswer::Head(vec![0, 1, 2]),
            PolicyAnswer::Entries(vec![0, 1, 9]),
        ] {
            assert_eq!(PolicyAnswer::decode(&answer.encode()), Some(answer));
        }
        assert_eq!(PolicyAnswer::decode(&[]), None);
        assert_eq!(PolicyAnswer::decode(&[3]), None, "entries, none");
        assert_eq!(PolicyAnswer::decode(&[1]), None, "no leaf, with no proof of it");
    }

    /// What a light member's engine does with a full member's pieces,
    /// written out: each leaf governing it asked, head then entries, verified
    /// and written to a store committed once every leaf proves. The answers
    /// are `policy_piece`'s, so the two halves are held to each other.
    fn fetched(
        roster: &Roster,
        light: &LightMember,
        store: &mut roster::policy::MemoryStore,
    ) -> Result<(), roster::policy::Taken> {
        use roster::policy::{Piece, Taken, Taking};
        let key = light.policy_key().unwrap();
        let mut taking = Taking::new(store, key, light.destinations())?;
        while let Some((group, from)) = taking.next_ask() {
            let answer = policy_piece(roster, &key.root, group.as_str(), from);
            match PolicyAnswer::decode(&answer).unwrap() {
                PolicyAnswer::NoLeaf(absence) => {
                    taking.take(store, Piece::NoLeaf(&group, &absence))?;
                }
                PolicyAnswer::Head(head) => taking.take(store, Piece::Head(&group, &head))?,
                PolicyAnswer::Entries(bytes) => taking.take(store, Piece::Entries(&bytes))?,
                PolicyAnswer::OtherRoot => panic!("asked under the root it holds"),
            }
        }
        match taking.finish(store) {
            Taken::Held { .. } => Ok(()),
            other => Err(other),
        }
    }

    /// A founder signs a change, and a root over it.
    fn signed_on(roster: &mut Roster, founder: &NodeIdentity, body: OperationBody) -> Vec<u8> {
        let state = roster.state().unwrap();
        let core = OperationCore::new(
            100,
            founder.signing_key().algorithm(),
            body,
            roster.heads(),
            founder.signing_key().key_id(),
            state.network,
        )
        .unwrap();
        assert!(roster.offer_bytes(&founder.sign_operation(&core).unwrap()).is_accepted());
        let root = crate::snapshots::sign_over_heads(roster, founder).unwrap();
        assert!(roster.offer_snapshot(&root).is_accepted());
        root
    }

    /// A light member fetches the leaves of its own groups in pieces, from the
    /// root its footing stands on, and judges by them alone (`access-control`
    /// D16).
    #[test]
    fn a_light_member_fetches_its_own_policy_leaves_in_pieces() {
        use roster::leaf::{Group, SettingsChange};
        use roster::policy::{Entry, MemoryStore, PolicyChange, PolicyLeaf, PolicyStore, Source};

        let (mut roster, members, founder) = rooted_with_founder();
        let sensor = members.get(2).unwrap().device_id();
        let mut light = light_for(&roster, &sensor);
        let group = |name: &str| Group::new(name).unwrap();
        let leaf = |from: &str, port: &str| {
            PolicyLeaf::new(vec![
                Entry::new(Source::parse(from).unwrap(), vec![], vec![port.parse().unwrap()])
                    .unwrap(),
            ])
            .unwrap()
        };
        let groups = OperationBody::SetDevice {
            device: sensor,
            change: SettingsChange {
                groups: Some(vec![group("role:sensore")]),
                ..SettingsChange::default()
            },
        };
        let root = signed_on(&mut roster, &founder, groups);
        light.offer_root(&root).unwrap();
        // Many entries, so the leaf comes in several pieces.
        let many: Vec<Entry> = (1..=120_u16)
            .map(|port| {
                let from = Source::parse(&format!("role:x{port}")).unwrap();
                Entry::new(
                    from,
                    vec!["site".to_owned()],
                    vec![format!("tcp {port}").parse().unwrap()],
                )
                .unwrap()
            })
            .chain([Entry::new(
                Source::parse("role:controller").unwrap(),
                vec![],
                vec!["tcp 80".parse().unwrap()],
            )
            .unwrap()])
            .collect();
        let policy = PolicyChange::new(vec![
            (group("role:sensore"), Some(PolicyLeaf::new(many).unwrap())),
            (group("role:altro"), Some(leaf("*", "tcp 1"))),
        ])
        .unwrap();
        let root = signed_on(&mut roster, &founder, OperationBody::SetPolicy(policy));
        light.offer_root(&root).unwrap();

        let footing = Footing::decode(&footing_of(&roster, &sensor, None, &|_| false)).unwrap();
        let params = roster::types::NetworkParams::from_bytes(&footing.params).unwrap();
        assert!(params.policy.unwrap().leaves().is_none(), "the policy by its root alone");
        assert!(take_footing(&mut light, &footing).is_ok());

        // Its own leaf renewed, as it is once a root names it: its groups count.
        let state = roster.state().unwrap();
        let renewed = roster::membership::Evidence {
            leaf: state.devices.get(&sensor).unwrap().as_ref().clone(),
            root: root.clone(),
            proof: roster::membership::MembershipProof::of(&state, &sensor).unwrap(),
        };
        light.renew(renewed).unwrap();
        let mut store = MemoryStore::new(roster::policy::COMPUTER_ROOM);
        assert!(light.allowance_for(&mut store, &[group("role:controller")]).is_nothing());
        fetched(&roster, &light, &mut store).unwrap();
        let held = store.len();
        assert_eq!(
            held,
            roster::policy::light_size(state.params.policy.as_ref().unwrap(), &light.own_groups())
        );
        assert!(held > PIECE_ROOM, "more than one piece: {held}");
        let allowed = light.allowance_for(&mut store, &[group("role:controller")]);
        assert!(allowed.tcp(80) && !allowed.tcp(22), "{allowed:?}");
        assert!(light.allowance_for(&mut store, &[group("role:altro")]).is_nothing());

        // Asked under another root, a full member says so; a group with no
        // leaf is answered with the proof of it, which the light member checks.
        let other = policy_piece(&roster, &[9; 32], "role:sensore", None);
        assert_eq!(PolicyAnswer::decode(&other), Some(PolicyAnswer::OtherRoot));
        let key = light.policy_key().unwrap();
        let none = policy_piece(&roster, &key.root, "role:nessuno", None);
        let Some(PolicyAnswer::NoLeaf(absence)) = PolicyAnswer::decode(&none) else {
            panic!("no leaf, proved")
        };
        let nessuno = group("role:nessuno");
        let mut taking = roster::policy::Taking::new(
            &mut store,
            roster::policy::StoreKey::new(key.root, core::slice::from_ref(&nessuno)),
            vec![nessuno.clone()],
        )
        .unwrap();
        taking.take(&mut store, roster::policy::Piece::NoLeaf(&nessuno, &absence)).unwrap();
        // Entries past a leaf's end, or of a leaf that is not there: nothing.
        assert!(policy_piece(&roster, &key.root, "role:nessuno", Some(0)).is_empty());
    }

    /// The leaf of `*` governs every device: a light member in no group
    /// fetches it, and an admin, judged by `admin`, matches it
    /// (`access-control`).
    #[test]
    fn a_light_member_fetches_the_leaf_of_everyone() {
        use roster::leaf::Group;
        use roster::policy::{Entry, MemoryStore, PolicyChange, PolicyLeaf, Source};

        let (mut roster, members, founder) = rooted_with_founder();
        let sensor = members.get(2).unwrap().device_id();
        let mut light = light_for(&roster, &sensor);
        let entry = Entry::new(Source::parse("admin").unwrap(), vec![], vec![]).unwrap();
        let policy =
            PolicyChange::one(Group::everyone(), Some(PolicyLeaf::new(vec![entry]).unwrap()));
        let root = signed_on(&mut roster, &founder, OperationBody::SetPolicy(policy));
        light.offer_root(&root).unwrap();
        let footing = Footing::decode(&footing_of(&roster, &sensor, None, &|_| false)).unwrap();
        assert!(take_footing(&mut light, &footing).is_ok());

        let mut store = MemoryStore::new(roster::policy::COMPUTER_ROOM);
        fetched(&roster, &light, &mut store).unwrap();
        let admin = roster::leaf::judged_groups(&[], roster::types::Role::Admin);
        assert!(light.allowance_for(&mut store, &admin).all, "an admin opens anything");
        assert!(light.allowance_for(&mut store, &[Group::new("role:x").unwrap()]).is_nothing());
    }

    #[test]
    fn a_light_member_is_handed_full_members_and_follows_the_parameters() {
        let (mut roster, members, founder) = rooted_with_founder();
        let laptop = members.first().unwrap().device_id();
        let sensor = members.get(2).unwrap().device_id();
        let mut light = light_for(&roster, &sensor);

        // A home network: full members to turn to besides its contact.
        let answer = footing_of(&roster, &sensor, None, &|_| false);
        let footing = Footing::decode(&answer).unwrap();
        assert_eq!(take_footing(&mut light, &footing), Ok(true), "it keeps what it was handed");
        let kept = light.known_fulls();
        assert!(!kept.is_empty(), "something besides the admin that admitted it");
        assert!(!kept.contains(&sensor) && !kept.contains(&light.contact()));

        // The laptop named an anchor, with a root over it: the parameters follow
        // that root, and the anchor's evidence comes with them.
        let params = roster.state().unwrap().params.with_anchors(vec![laptop]).unwrap();
        let root = signed_on(&mut roster, &founder, OperationBody::SetNetwork(params));
        light.offer_root(&root).unwrap();
        let footing = Footing::decode(&footing_of(&roster, &sensor, None, &|_| false)).unwrap();
        assert_eq!(take_footing(&mut light, &footing), Ok(true));
        assert_eq!(light.params().anchors, vec![laptop], "the anchor list reached it");
        assert!(light.known_fulls().contains(&laptop), "with the anchor's leaf");

        // Asked again with the digest of what it took: nothing it keeps changed
        // — a device that is not its anchor was renamed — so the digest alone
        // comes back, though a root has been published since.
        let held = footing.digest();
        let other = members.get(1).unwrap().device_id();
        let renamed = OperationBody::Rename { device: other, name: "studio".to_owned() };
        let root = signed_on(&mut roster, &founder, renamed);
        light.offer_root(&root).unwrap();
        assert_eq!(footing_of(&roster, &sensor, Some(&held), &|_| false), held.to_vec());

        // The parameters changed: the footing comes back whole.
        let params = roster.state().unwrap().params.with_anchors(Vec::new()).unwrap();
        let root = signed_on(&mut roster, &founder, OperationBody::SetNetwork(params));
        light.offer_root(&root).unwrap();
        let answer = footing_of(&roster, &sensor, Some(&held), &|_| false);
        let whole = Footing::decode(&answer).expect("the footing, whole");
        assert_ne!(whole.digest(), held);
    }

    #[test]
    fn a_forged_footing_is_not_believed() {
        let (roster, members, _founder) = rooted_with_founder();
        let sensor = members.get(2).unwrap().device_id();
        let mut light = light_for(&roster, &sensor);
        let before = light.params().clone();
        let mut footing = Footing::decode(&footing_of(&roster, &sensor, None, &|_| false)).unwrap();

        // Parameters that do not make the root held, and a leaf altered.
        let mut changed = before.clone();
        changed.suffix = "elsewhere.internal".into();
        footing.params = changed.to_bytes();
        for evidence in &mut footing.fulls {
            let mut shown = roster::membership::Shown::from_bytes(evidence).unwrap();
            shown.leaf.record.name = "intruder".into();
            *evidence = shown.to_bytes();
        }
        assert_eq!(take_footing(&mut light, &footing), Err(OtherRoot), "nothing taken");
        assert_eq!(light.params(), &before);
        assert!(light.known_fulls().is_empty());
    }

    /// The fixture of `rooted`, with the founder that signs for it.
    fn rooted_with_founder() -> (Roster, Vec<NodeIdentity>, NodeIdentity) {
        let founder = NodeIdentity::generate().unwrap();
        let params = NetworkParams::new(
            roster::types::FounderKeys::held_by_nobody(),
            vec![0xfd, 0, 0, 0, 0, 0, 0, 0],
            "example.internal",
            2_592_000,
        )
        .unwrap();
        let mut roster = Roster::new();
        let mut parents = Vec::new();
        let mut network = NetworkId::from_bytes([0; 32]);
        let members: Vec<NodeIdentity> =
            (0..3).map(|_| NodeIdentity::generate().unwrap()).collect();
        let bodies = std::iter::once(OperationBody::CreateNetwork {
            device: founder.device_spec("nas", Role::Admin, vec![]).unwrap(),
            params,
        })
        .chain(members.iter().zip(["laptop", "phone", "sensor"]).map(|(member, name)| {
            OperationBody::AddDevice(member.device_spec(name, Role::Member, vec![]).unwrap())
        }));
        for (index, body) in bodies.enumerate() {
            let core = OperationCore::new(
                u64::try_from(index).unwrap().saturating_add(1),
                founder.signing_key().algorithm(),
                body,
                parents.clone(),
                founder.signing_key().key_id(),
                network,
            )
            .unwrap();
            if index == 0 {
                network = NetworkId::from_bytes(*core.id().as_bytes());
            }
            parents = vec![core.id()];
            assert!(
                roster.offer_bytes(&sign_operation(&core, founder.signer()).unwrap()).is_accepted()
            );
        }
        let root = crate::snapshots::sign_over_heads(&roster, &founder).unwrap();
        assert!(roster.offer_snapshot(&root).is_accepted());
        (roster, members, founder)
    }
}
