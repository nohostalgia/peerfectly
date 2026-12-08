//! The light member's engine, against a full member's real answers.
//!
//! `light_node::engine` decides what a light member asks and believes, with no
//! input or output of its own. These drive it with roots this daemon signs and
//! answers its full member gives (`daemon::lookup`), so the two halves are held
//! to each other: what the engine asks is what a full member answers.
//!
//! The answers are those of a session of version 5, to a board taking
//! messages of [`BOARD_MESSAGE`] bytes: members as `Shown`, roots by their
//! names and in pieces, and no answer larger than one message, read where it
//! lands, never put back together from parts (`light-streaming` D6).

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test reports failure by panicking"
)]

use identity::NodeIdentity;
use light_node::channel::Channel;
use light_node::engine::{Engine, LOOKUP_PATIENCE_MS, Output};
use light_node::lookup::{Message, Named, Query};
use roster::id::{DeviceId, NetworkId, OperationId};
use roster::member::{DEFAULT_BUDGET, LightMember};
use roster::roster::Roster;
use roster::sign::sign_operation;
use roster::types::{NetworkParams, OperationBody, OperationCore, Role};

/// The message a board takes, in bytes: no answer the engine is given is
/// larger, read where it lands (`light-streaming` D6).
const BOARD_MESSAGE: usize = transport_wire::frame::Limits::LEAST.message as usize;

/// The room an answer to a board has, beside the frame's, the channel's and the
/// answer's own headers.
const ROOM: usize = light_node::lookup::answer_room(BOARD_MESSAGE);

/// A signed root, by its name, as a full member pushes it.
fn named(root: &[u8]) -> Named {
    daemon::lookup::named_of(root).unwrap()
}

/// A founder's network: its roster, the founder, and the members it admitted.
struct Network {
    roster: Roster,
    founder: NodeIdentity,
    id: NetworkId,
    parents: Vec<OperationId>,
    seq: u64,
}

impl Network {
    /// A network of the founder (full) and `names` (light), with a root.
    fn founded(names: &[&str]) -> (Self, Vec<NodeIdentity>) {
        let founder = NodeIdentity::generate().unwrap();
        let params = NetworkParams::new(
            roster::types::FounderKeys::held_by_nobody(),
            vec![0xfd, 0, 0, 0, 0, 0, 0, 0],
            "example.internal",
            2_592_000,
        )
        .unwrap();
        let mut network = Self {
            roster: Roster::new(),
            founder,
            id: NetworkId::from_bytes([0; 32]),
            parents: Vec::new(),
            seq: 0,
        };
        let device = network.founder.device_spec("nas", Role::Admin, vec![]).unwrap();
        network.act(OperationBody::CreateNetwork { device, params });
        let members: Vec<NodeIdentity> =
            names.iter().map(|_| NodeIdentity::generate().unwrap()).collect();
        for (member, name) in members.iter().zip(names) {
            network.act(OperationBody::AddDevice(
                member.device_spec(*name, Role::Member, vec![]).unwrap(),
            ));
        }
        network.root();
        (network, members)
    }

    /// Signs and takes one operation.
    fn act(&mut self, body: OperationBody) {
        self.seq = self.seq.saturating_add(1);
        let core = OperationCore::new(
            self.seq,
            self.founder.signing_key().algorithm(),
            body,
            self.parents.clone(),
            self.founder.signing_key().key_id(),
            self.id,
        )
        .unwrap();
        if self.seq == 1 {
            self.id = NetworkId::from_bytes(*core.id().as_bytes());
        }
        self.parents = vec![core.id()];
        let bytes = sign_operation(&core, self.founder.signer()).unwrap();
        assert!(self.roster.offer_bytes(&bytes).is_accepted());
    }

    /// Signs a root over what it holds, takes it, and gives its bytes.
    fn root(&mut self) -> Vec<u8> {
        let root = daemon::snapshots::sign_over_heads(&self.roster, &self.founder).unwrap();
        assert!(self.roster.offer_snapshot(&root).is_accepted());
        root
    }

    /// Admits one more device, and signs a root over it.
    fn admit_another(&mut self, name: &str) -> Vec<u8> {
        let other = NodeIdentity::generate().unwrap();
        self.act(OperationBody::AddDevice(other.device_spec(name, Role::Member, vec![]).unwrap()));
        self.root()
    }

    /// The founder's device id: the full member answering.
    fn full(&self) -> DeviceId {
        self.founder.device_id()
    }

    /// What the founder answers a lookup question, as `Node::answer_lookup`
    /// does on a session of version 5 with a board.
    fn answer(&self, body: &[u8]) -> Vec<u8> {
        let Some(Message::Request { id, query }) = Message::decode(body) else {
            panic!("not a question: {body:?}")
        };
        let evidence = match &query {
            Query::Footing(asker, held) => daemon::lookup::footing_for(
                &self.roster,
                asker,
                held.as_ref(),
                &|_| true,
                true,
                ROOM,
            ),
            Query::RootsAfter(since) => daemon::lookup::named_after(&self.roster, since, ROOM),
            Query::Root { stream, at } => {
                daemon::lookup::root_piece(&self.roster, stream, *at, ROOM)
            }
            Query::Policy { root, group, from } => {
                daemon::lookup::policy_piece(&self.roster, root, group, *from)
            }
            other => {
                let state = self.roster.state().unwrap();
                daemon::lookup::resolve(&state, other)
                    .and_then(|device| self.roster.evidence_for(&device))
                    .map_or_else(Vec::new, |evidence| evidence.shown().unwrap().to_bytes())
            }
        };
        let answer = Message::Answer { id, evidence }.encode();
        let frame =
            transport_wire::frame::PAYLOAD_HEADER.saturating_add(1).saturating_add(answer.len());
        assert!(frame <= BOARD_MESSAGE, "an answer in parts, {frame} bytes: {query:?}");
        answer
    }

    /// A light member for `member`, against the root held now.
    fn light(&self, member: &NodeIdentity) -> LightMember {
        LightMember::new(
            self.roster.evidence_for(&member.device_id()).unwrap(),
            self.roster.state().unwrap().params,
            DEFAULT_BUDGET,
        )
        .unwrap()
    }
}

/// Every output waiting, in order.
fn drained(engine: &mut Engine) -> Vec<Output> {
    std::iter::from_fn(|| engine.poll_output()).collect()
}

/// The questions among `outputs`, by whom they were sent to.
fn questions(outputs: &[Output]) -> Vec<(DeviceId, Query)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            Output::Send { peer, channel: Channel::Lookup, body } => match Message::decode(body) {
                Some(Message::Request { query, .. }) => Some((*peer, query)),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Answers every question the engine asks, and those its answers make it ask,
/// until it asks none. How many it asked.
fn answered_until_quiet(engine: &mut Engine, network: &Network, mut now: u64) -> usize {
    let mut asked = 0;
    loop {
        let outputs = drained(engine);
        let count = questions(&outputs).len();
        if count == 0 {
            return asked;
        }
        asked = asked.saturating_add(count);
        answer_all(engine, network, &outputs, now);
        now = now.saturating_add(1);
    }
}

/// Answers every question among `outputs` as the network's full member does.
fn answer_all(engine: &mut Engine, network: &Network, outputs: &[Output], now: u64) {
    for output in outputs {
        if let Output::Send { peer, channel: Channel::Lookup, body } = output {
            engine.lookup(*peer, &network.answer(body), now);
        }
    }
}

/// Whether every question among `outputs` asks for a piece of a root, and
/// there is one.
fn only_pieces(outputs: &[Output]) -> bool {
    let asked = questions(outputs);
    !asked.is_empty() && asked.iter().all(|(_, query)| matches!(query, Query::Root { .. }))
}

/// Answers the pieces of the roots the engine reads, from `outputs` on, until
/// it asks something else or nothing: what it did then. Every output on the
/// way is kept, in order, so what reading the roots led to is seen whole.
fn read_roots(
    engine: &mut Engine,
    network: &Network,
    outputs: Vec<Output>,
    now: u64,
) -> Vec<Output> {
    let mut outputs = outputs;
    let mut seen = Vec::new();
    while only_pieces(&outputs) {
        answer_all(engine, network, &outputs, now);
        // The asking itself, and the waits for it, are not what it led to.
        seen.extend(
            outputs
                .into_iter()
                .filter(|output| !matches!(output, Output::Send { .. } | Output::WakeAt(_))),
        );
        outputs = drained(engine);
    }
    seen.extend(outputs);
    seen
}

/// Pushes `root` to the engine by its name, with the member's own proof
/// against it, as the daemon pushes it, and reads it: what it did then.
fn pushed(engine: &mut Engine, network: &Network, root: &[u8], now: u64) -> Vec<Output> {
    let name = named(root);
    let shown = daemon::lookup::pushed_shown(&network.roster, &engine.member().device(), &name);
    engine.root_pushed_with(network.full(), name, &shown, now);
    let outputs = drained(engine);
    read_roots(engine, network, outputs, now)
}

#[test]
fn a_root_adopted_is_kept_and_what_it_stands_on_is_asked_of_who_pushed_it() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let newer = network.admit_another("lamp");

    let outputs = pushed(&mut engine, &network, &newer, 0);
    assert_eq!(
        outputs.first(),
        Some(&Output::Keep),
        "kept before anything acts on it: {outputs:?}"
    );
    assert!(outputs.contains(&Output::Reconsider), "sessions judged again under it");
    assert!(outputs.contains(&Output::StateChanged));
    let asked = questions(&outputs);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].0, network.full());
    assert!(matches!(asked[0].1, Query::Footing(device, None) if device == members[0].device_id()));

    // Answered whole the first time, then by its digest alone.
    answer_all(&mut engine, &network, &outputs, 1);
    assert!(!engine.is_busy(), "nothing more owed");
    // An act that hands the light member no other full member.
    network.act(OperationBody::SetDevice {
        device: members[0].device_id(),
        change: roster::leaf::SettingsChange {
            ipv4: Some(Some(9_u32.to_be_bytes())),
            ..roster::leaf::SettingsChange::default()
        },
    });
    let newest = network.root();
    let outputs = pushed(&mut engine, &network, &newest, 2);
    // The root named this member: its new leaf came with it, asked of nobody.
    assert!(outputs.contains(&Output::Renewed), "{outputs:?}");
    let asked = questions(&outputs);
    assert!(matches!(asked.as_slice(), [(_, Query::Footing(_, Some(_)))]), "{asked:?}");
    let Some(Output::Send { body, .. }) =
        outputs.iter().find(|output| matches!(output, Output::Send { .. }))
    else {
        panic!("{outputs:?}")
    };
    let Some(Message::Answer { evidence, .. }) = Message::decode(&network.answer(body)) else {
        panic!()
    };
    assert_eq!(evidence.len(), 32, "a footing unchanged comes back as its digest");
    answer_all(&mut engine, &network, &outputs, 3);
    assert!(questions(&drained(&mut engine)).is_empty(), "nothing more asked");
    assert!(!engine.is_busy(), "nothing more owed");

    // A root naming it pushed with no proof, by a full member that does not
    // keep its state: the proof is renewed next, of its contact.
    network.act(OperationBody::SetDevice {
        device: members[0].device_id(),
        change: roster::leaf::SettingsChange {
            ipv4: Some(Some(10_u32.to_be_bytes())),
            ..roster::leaf::SettingsChange::default()
        },
    });
    let bare = network.root();
    engine.root_pushed(network.full(), named(&bare), 4);
    let outputs = drained(&mut engine);
    let outputs = read_roots(&mut engine, &network, outputs, 4);
    assert!(!outputs.contains(&Output::Renewed), "no proof came with it");
    answer_all(&mut engine, &network, &outputs, 5);
    let outputs = drained(&mut engine);
    let asked = questions(&outputs);
    assert!(matches!(asked.as_slice(), [(_, Query::Ipv6(_))]), "{asked:?}");
    answer_all(&mut engine, &network, &outputs, 6);
    assert!(drained(&mut engine).contains(&Output::Renewed));
    assert!(!engine.is_busy(), "nothing more owed");
}

#[test]
fn a_footing_unanswered_is_asked_of_the_next_member_met() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    // The first session asks it at once.
    let other = DeviceId::from_bytes([9; 32]);
    engine.session_opened(other, 0);
    let asked = questions(&drained(&mut engine));
    assert!(
        matches!(asked.as_slice(), [(peer, Query::Footing(..))] if *peer == other),
        "{asked:?}"
    );

    // Nobody answers.
    engine.tick(LOOKUP_PATIENCE_MS);
    let outputs = drained(&mut engine);
    assert!(questions(&outputs).is_empty(), "{outputs:?}");
    assert!(!engine.is_busy());

    // The next member met is asked, and answers.
    engine.session_opened(network.full(), LOOKUP_PATIENCE_MS + 1);
    let outputs = drained(&mut engine);
    let asked = questions(&outputs);
    assert!(matches!(asked.as_slice(), [(peer, Query::Footing(..))] if *peer == network.full()));
    answer_all(&mut engine, &network, &outputs, LOOKUP_PATIENCE_MS + 2);

    // And once taken, a session opening asks nothing.
    engine.session_opened(DeviceId::from_bytes([8; 32]), LOOKUP_PATIENCE_MS + 3);
    assert!(questions(&drained(&mut engine)).is_empty());
    let _ = network.root();
}

#[test]
fn a_root_that_skips_some_has_the_chain_asked_and_every_root_taken() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let held = engine.member().current().unwrap();
    let _missed = network.admit_another("lamp");
    let latest = network.admit_another("door");

    // Its head says it follows a root not held: the chain is asked, by name.
    let outputs = pushed(&mut engine, &network, &latest, 0);
    let asked = questions(&outputs);
    assert_eq!(asked, vec![(network.full(), Query::RootsAfter(held))], "{outputs:?}");

    answer_all(&mut engine, &network, &outputs, 1);
    let outputs = drained(&mut engine);
    let outputs = read_roots(&mut engine, &network, outputs, 1);
    assert_ne!(engine.member().current(), Some(held), "caught up");
    assert!(outputs.contains(&Output::Keep) && outputs.contains(&Output::Reconsider));
    // Then what it stands on, of the same peer.
    let asked = questions(&outputs);
    assert!(matches!(asked.as_slice(), [(peer, Query::Footing(..))] if *peer == network.full()));
}

#[test]
fn a_proof_is_renewed_from_the_contact_first_and_an_answer_from_anyone_else_is_ignored() {
    let (network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let contact = engine.member().contact();
    let stranger = DeviceId::from_bytes([7; 32]);
    engine.session_opened(stranger, 0);
    let _ = drained(&mut engine);
    engine.tick(LOOKUP_PATIENCE_MS);
    let _ = drained(&mut engine);

    engine.refused_as_a_stranger(LOOKUP_PATIENCE_MS + 1);
    let outputs = drained(&mut engine);
    let asked = questions(&outputs);
    assert!(matches!(asked.as_slice(), [(peer, Query::Ipv6(_))] if *peer == contact), "{asked:?}");

    // The same answer, from a member that was not asked, is not taken.
    let Output::Send { body, .. } =
        outputs.iter().find(|output| matches!(output, Output::Send { .. })).unwrap()
    else {
        panic!()
    };
    let answer = network.answer(body);
    engine.lookup(stranger, &answer, LOOKUP_PATIENCE_MS + 2);
    assert!(!drained(&mut engine).contains(&Output::Renewed));

    engine.lookup(contact, &answer, LOOKUP_PATIENCE_MS + 3);
    let outputs = drained(&mut engine);
    assert!(outputs.contains(&Output::Renewed), "{outputs:?}");
    assert_eq!(outputs.first(), Some(&Output::Keep));
}

#[test]
fn a_question_from_a_peer_is_answered_with_nothing() {
    let (network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let asking = Message::Request { id: 4, query: Query::Name("nas".into()) }.encode();
    engine.lookup(network.full(), &asking, 0);
    assert_eq!(
        drained(&mut engine),
        vec![Output::Send {
            peer: network.full(),
            channel: Channel::Lookup,
            body: Message::Answer { id: 4, evidence: Vec::new() }.encode(),
        }]
    );
}

#[test]
fn a_member_is_found_by_asking_the_members_in_session() {
    let (network, members) = Network::founded(&["sensor", "lamp"]);
    let mut engine = Engine::new(network.light(&members[0]));
    engine.session_opened(network.full(), 0);
    let outputs = drained(&mut engine);
    answer_all(&mut engine, &network, &outputs, 1);
    let _ = drained(&mut engine);

    let query = Query::Name("lamp".into());
    engine.find(query.clone(), 2);
    let outputs = drained(&mut engine);
    answer_all(&mut engine, &network, &outputs, 3);
    let outputs = drained(&mut engine);
    assert!(
        outputs.contains(&Output::Found { query, device: Some(members[1].device_id()) }),
        "{outputs:?}"
    );
    assert!(engine.member().state().devices.contains_key(&members[1].device_id()), "learned");
}

/// A board's keys, as it makes them: its signing, transport and attestation
/// keys, public halves.
fn keys_of(board: &NodeIdentity) -> Vec<roster::types::KeyEntry> {
    board.device_spec("board", Role::Member, vec![]).unwrap().keys
}

/// A board provisioned before it is admitted: it starts from the network's
/// root, asks for its proof and is not given one; once admitted, it takes the
/// newer roots, is given its proof, and is a member.
#[test]
fn a_board_provisioned_before_its_admission_joins_once_admitted() {
    let (mut network, _members) = Network::founded(&["sensor"]);
    let board = NodeIdentity::generate().unwrap();
    let state = network.roster.state().unwrap();
    let held = network.roster.snapshot().unwrap().to_bytes();
    let member = LightMember::awaiting(
        keys_of(&board),
        &held,
        &state.devices.root(),
        state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    assert!(!member.is_admitted());
    assert!(member.shown().is_empty(), "it shows nothing");
    let mut engine = Engine::new(member);

    // Not yet admitted: asked, the full member knows nothing of it.
    engine.session_opened(network.full(), 0);
    let mut outputs = drained(&mut engine);
    for _ in 0..4 {
        answer_all(&mut engine, &network, &outputs, 1);
        outputs = drained(&mut engine);
    }
    assert!(!engine.member().is_admitted());

    // Admitted, in a batch of one; the root after it pushed.
    network
        .act(OperationBody::AddDevice(board.device_spec("board", Role::Member, vec![]).unwrap()));
    let newer = network.root();
    engine.root_pushed(network.full(), named(&newer), 2);
    let mut renewed = false;
    for at in 3..40 {
        let outputs = drained(&mut engine);
        renewed |= outputs.contains(&Output::Renewed);
        if outputs.is_empty() {
            engine.session_opened(network.full(), at);
            continue;
        }
        answer_all(&mut engine, &network, &outputs, at);
    }
    renewed |= drained(&mut engine).contains(&Output::Renewed);
    assert!(renewed, "given its proof");
    assert!(engine.member().is_admitted());
    assert_eq!(engine.member().device(), board.device_id());
    assert!(!engine.member().shown().is_empty(), "and shows it from now on");
}

/// A board whose first renewals go unanswered asks again by itself, within
/// seconds, with no new session to prompt it: until its proof names one, it
/// holds no IPv4 address. Found in the testbed (2026-11-09): asked once, too
/// soon, the renewal was given up, and a board just admitted stayed without
/// its IPv4 address for a minute or two.
#[test]
fn a_renewal_nobody_answered_is_asked_again_by_itself() {
    let (mut network, _members) = Network::founded(&["sensor"]);
    let board = NodeIdentity::generate().unwrap();
    let state = network.roster.state().unwrap();
    let held = network.roster.snapshot().unwrap().to_bytes();
    let member = LightMember::awaiting(
        keys_of(&board),
        &held,
        &state.devices.root(),
        state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    let mut engine = Engine::new(member);
    network
        .act(OperationBody::AddDevice(board.device_spec("board", Role::Member, vec![]).unwrap()));
    let newer = network.root();

    // The root is read, pushed with no proof; then every question goes
    // unanswered until each one runs out.
    engine.root_pushed(network.full(), named(&newer), 0);
    let outputs = drained(&mut engine);
    let _ = read_roots(&mut engine, &network, outputs, 0);
    let mut now = 0;
    for _ in 0..8 {
        let outputs = drained(&mut engine);
        assert!(!outputs.contains(&Output::Renewed), "nobody answered: {outputs:?}");
        now += LOOKUP_PATIENCE_MS + 1;
        engine.tick(now);
    }
    let _ = drained(&mut engine);
    assert!(!engine.member().is_admitted());
    let again = engine.next_deadline().expect("a renewal is asked again");
    assert!(
        again <= now + light_node::engine::RENEWAL_AGAIN_LONGEST_MS,
        "within seconds: at {again}, now {now}"
    );

    // Asked again at that time, by itself, and answered this time.
    let mut renewed = false;
    for _ in 0..8 {
        let Some(due) = engine.next_deadline() else { break };
        now = now.max(due);
        engine.tick(now);
        let outputs = drained(&mut engine);
        renewed |= outputs.contains(&Output::Renewed);
        if renewed {
            break;
        }
        answer_all(&mut engine, &network, &outputs, now);
        renewed |= drained(&mut engine).contains(&Output::Renewed);
        if renewed {
            break;
        }
    }
    assert!(renewed, "given its proof, with no session opened again");
    assert!(engine.member().is_admitted());
}

/// A leaf naming the board's device but other keys than it made is not taken
/// as its own: its transport key would be someone else's.
#[test]
fn a_board_takes_no_leaf_naming_other_keys_than_it_made() {
    let (mut network, _members) = Network::founded(&["sensor"]);
    let board = NodeIdentity::generate().unwrap();
    let other = NodeIdentity::generate().unwrap();
    let state = network.roster.state().unwrap();
    let held = network.roster.snapshot().unwrap().to_bytes();
    // Its signing key, and another device's transport key.
    let mut keys = keys_of(&board);
    let foreign = keys_of(&other);
    for entry in &mut keys {
        if entry.purpose == roster::types::KeyPurpose::Transport {
            *entry = foreign.iter().find(|key| key.purpose == entry.purpose).unwrap().clone();
        }
    }
    let mut member = LightMember::awaiting(
        keys,
        &held,
        &state.devices.root(),
        state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    network
        .act(OperationBody::AddDevice(board.device_spec("board", Role::Member, vec![]).unwrap()));
    let newer = network.root();
    assert!(member.offer_root(&newer).is_ok());
    let evidence = network.roster.evidence_for(&board.device_id()).unwrap();
    assert!(member.renew(evidence).is_err(), "the leaf names a transport key it did not make");
    assert!(!member.is_admitted());
}

/// Found on a C3 (`access-control` D17): restarted while a root was signed, a
/// board held the root before it, and the footing of a member on the new one
/// was taken as unproved, and held. It catches up instead, with no new act.
#[test]
fn a_root_missed_while_restarting_is_caught_up_at_the_next_footing() {
    use roster::leaf::Group;
    use roster::policy::{Entry, PolicyChange, PolicyLeaf, Source, Taken};

    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let held = engine.member().current().unwrap();
    // Signed while the board was restarting: never pushed to it.
    let entry = Entry::new(Source::parse("admin").unwrap(), vec![], vec![]).unwrap();
    let leaf = PolicyLeaf::new(vec![entry]).unwrap();
    network.act(OperationBody::SetPolicy(PolicyChange::one(Group::everyone(), Some(leaf))));
    let _missed = network.root();

    // Its first session asks the footing, which stands on the new root.
    engine.session_opened(network.full(), 0);
    let outputs = drained(&mut engine);
    assert!(matches!(questions(&outputs).as_slice(), [(_, Query::Footing(_, None))]));
    answer_all(&mut engine, &network, &outputs, 1);
    let outputs = drained(&mut engine);
    assert_eq!(
        questions(&outputs),
        vec![(network.full(), Query::RootsAfter(held))],
        "the roots after its own, of the one that answered: {outputs:?}"
    );
    assert_eq!(
        engine.member().policy_taken(),
        Some(Taken::NoPolicy),
        "the root before the policy, nothing of the new one taken"
    );

    // Caught up, it asks the footing again, whole, and takes it.
    answer_all(&mut engine, &network, &outputs, 2);
    let outputs = drained(&mut engine);
    let outputs = read_roots(&mut engine, &network, outputs, 2);
    assert_ne!(engine.member().current(), Some(held), "caught up");
    assert!(matches!(questions(&outputs).as_slice(), [(_, Query::Footing(_, None))]));
    answer_all(&mut engine, &network, &outputs, 3);
    // Then the leaves governing it, in pieces.
    let pieces = answered_until_quiet(&mut engine, &network, 4);
    assert!(pieces > 0, "the leaf of `*` asked");
    assert!(matches!(engine.member().policy_taken(), Some(Taken::Held { .. })));
    assert!(!engine.is_busy(), "nothing more owed");
}

/// A board behind by more roots than one message names catches up with all of
/// them: each round of names that took roots is followed by the names after
/// them (`light-streaming` D6, C3 run of 2026-12-05).
#[test]
fn a_board_behind_by_more_roots_than_one_message_names_takes_them_all() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let mut newest = Vec::new();
    for n in 0..100 {
        newest = network.admit_another(&format!("lamp{n}"));
    }
    let named_now =
        daemon::lookup::named_after(&network.roster, &engine.member().current().unwrap(), ROOM);
    let in_one = light_node::lookup::decode_named(&named_now).unwrap().len();
    assert!(in_one < 100, "one message names {in_one} of the hundred");

    engine.session_opened(network.full(), 0);
    let mut rounds = 0;
    let mut now = 1;
    loop {
        let outputs = drained(&mut engine);
        let asked = questions(&outputs);
        if asked.is_empty() {
            break;
        }
        let chains = asked.iter().filter(|(_, query)| matches!(query, Query::RootsAfter(_)));
        rounds = chains.count().saturating_add(rounds);
        answer_all(&mut engine, &network, &outputs, now);
        now = now.saturating_add(1);
    }
    assert_eq!(engine.member().current(), Some(named(&newest).root), "caught up whole");
    assert!(rounds >= 100_usize.div_ceil(in_one), "{rounds} rounds of {in_one} names");
}

/// A member behind this one has no roots to give: its footing is tried once
/// more after asking, then the next member met is asked.
#[test]
fn a_footing_from_a_member_behind_is_tried_once_then_left_to_the_next() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let sensor = members[0].device_id();
    let behind = daemon::lookup::footing_for(&network.roster, &sensor, None, &|_| true, true, ROOM);
    let _newer = network.admit_another("lamp");
    let mut engine = Engine::new(network.light(&members[0]));
    let answer_behind = |engine: &mut Engine, outputs: &[Output], now| {
        for output in outputs {
            if let Output::Send { peer, channel: Channel::Lookup, body } = output
                && let Some(Message::Request { id, query: Query::Footing(..) }) =
                    Message::decode(body)
            {
                engine.lookup(
                    *peer,
                    &Message::Answer { id, evidence: behind.clone() }.encode(),
                    now,
                );
            }
        }
    };

    engine.session_opened(network.full(), 0);
    let outputs = drained(&mut engine);
    answer_behind(&mut engine, &outputs, 1);
    let outputs = drained(&mut engine);
    assert!(matches!(questions(&outputs).as_slice(), [(_, Query::RootsAfter(_))]));
    answer_all(&mut engine, &network, &outputs, 2);
    let outputs = drained(&mut engine);
    let outputs = read_roots(&mut engine, &network, outputs, 2);
    assert!(matches!(questions(&outputs).as_slice(), [(_, Query::Footing(..))]));
    answer_behind(&mut engine, &outputs, 3);
    let outputs = drained(&mut engine);
    assert!(questions(&outputs).is_empty(), "no third try: {outputs:?}");
    assert!(!engine.is_busy());

    // The next member met is asked.
    engine.session_opened(DeviceId::from_bytes([7; 32]), 4);
    assert!(matches!(questions(&drained(&mut engine)).as_slice(), [(_, Query::Footing(..))]));
}

/// A computer's light member keeps its leaves in a file, as the pieces they
/// came as, and takes them again at start only where they still prove
/// (`access-control` D16).
#[test]
fn a_computer_keeps_its_leaves_and_proves_them_again_at_start() {
    use daemon::policy_store::FileStore;
    use roster::leaf::Group;
    use roster::policy::{Entry, PolicyChange, PolicyLeaf, PolicyStore, Source, Taken};

    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("light.policy");
    let (mut network, members) = Network::founded(&["laptop"]);
    let entry = Entry::new(Source::parse("admin").unwrap(), vec![], vec![]).unwrap();
    let leaf = PolicyLeaf::new(vec![entry]).unwrap();
    network.act(OperationBody::SetPolicy(PolicyChange::one(Group::everyone(), Some(leaf))));
    let _root = network.root();
    let member = network.light(&members[0]);
    let store = FileStore::open(&path, &member);
    assert_eq!(store.held(), None, "nothing kept yet");
    let mut engine = Engine::with_store(member.clone(), Box::new(store));
    engine.session_opened(network.full(), 0);
    answered_until_quiet(&mut engine, &network, 1);
    assert!(matches!(engine.member().policy_taken(), Some(Taken::Held { .. })));

    // Started again: the file's pieces prove, and are used at once.
    let again = FileStore::open(&path, &member);
    assert_eq!(again.held(), member.policy_key());
    let engine = Engine::with_store(member.clone(), Box::new(again));
    assert!(matches!(engine.member().policy_taken(), Some(Taken::Held { .. })));

    // Altered, they are not.
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(FileStore::open(&path, &member).held(), None, "an altered file gives nothing");
}

/// A policy changed while the light member holds the leaves of the one before:
/// the root pushed brings its footing, and the leaves are fetched again
/// (`access-control` D16).
#[test]
fn a_policy_changed_is_fetched_again_once_its_root_is_pushed() {
    use roster::leaf::Group;
    use roster::policy::{Entry, PolicyChange, PolicyLeaf, Source, Taken};

    let (mut network, members) = Network::founded(&["sensor"]);
    let entry = |port: &str| {
        Entry::new(Source::parse("admin").unwrap(), vec![], vec![port.parse().unwrap()]).unwrap()
    };
    let leaf = PolicyLeaf::new(vec![entry("tcp 80")]).unwrap();
    network.act(OperationBody::SetPolicy(PolicyChange::one(Group::everyone(), Some(leaf))));
    let _root = network.root();
    let mut engine = Engine::new(network.light(&members[0]));
    engine.session_opened(network.full(), 0);
    answered_until_quiet(&mut engine, &network, 1);
    let Some(Taken::Held { size: before, .. }) = engine.member().policy_taken() else { panic!() };

    let leaf = PolicyLeaf::new(vec![entry("tcp 80"), entry("tcp 22")]).unwrap();
    network.act(OperationBody::SetPolicy(PolicyChange::one(Group::everyone(), Some(leaf))));
    let root = network.root();
    engine.root_pushed(network.full(), named(&root), 100);
    let asked = answered_until_quiet(&mut engine, &network, 101);
    assert!(asked >= 3, "the footing, then the leaf's head and entries: {asked}");
    let Some(Taken::Held { size: after, .. }) = engine.member().policy_taken() else { panic!() };
    assert!(after > before, "{before} -> {after}");
}

/// Found on a C3: a rule taken out and put back brings the network back to a
/// state it held before. The root that says so is newer than the one the
/// board stands on, and is adopted, not taken as one already known: the board
/// follows the network back, and fetches the leaves again.
#[test]
fn a_state_the_network_comes_back_to_is_followed() {
    use roster::leaf::Group;
    use roster::policy::{Entry, PolicyChange, PolicyLeaf, Source, Taken};

    let (mut network, members) = Network::founded(&["sensor"]);
    let entry = |port: &str| {
        Entry::new(Source::parse("admin").unwrap(), vec![], vec![port.parse().unwrap()]).unwrap()
    };
    let narrow = || PolicyLeaf::new(vec![entry("tcp 80")]).unwrap();
    let wide = || PolicyLeaf::new(vec![entry("tcp 80"), entry("tcp 22")]).unwrap();
    let set = |network: &mut Network, leaf: PolicyLeaf| {
        network.act(OperationBody::SetPolicy(PolicyChange::one(Group::everyone(), Some(leaf))));
        network.root()
    };
    let _first = set(&mut network, narrow());
    let mut engine = Engine::new(network.light(&members[0]));
    engine.session_opened(network.full(), 0);
    answered_until_quiet(&mut engine, &network, 1);
    let held = |engine: &Engine| match engine.member().policy_taken() {
        Some(Taken::Held { size, .. }) => size,
        other => panic!("{other:?}"),
    };
    let narrow_size = held(&engine);
    let at_first = engine.member().current();

    // Widened, then narrowed back: the state, and its root's hash, as at first.
    let widened = set(&mut network, wide());
    engine.root_pushed(network.full(), named(&widened), 10);
    answered_until_quiet(&mut engine, &network, 11);
    assert!(held(&engine) > narrow_size, "the wider leaf");
    let back = set(&mut network, narrow());
    engine.root_pushed(network.full(), named(&back), 20);
    answered_until_quiet(&mut engine, &network, 21);
    assert_eq!(engine.member().current(), at_first, "the same state as at first");
    assert_eq!(held(&engine), narrow_size, "and the narrower leaf held again");
}

// ---------------------------------------------------------------------------
// Roots in pieces (`light-streaming` 3.1, 3.3)
// ---------------------------------------------------------------------------

/// **A root of a thousand changes is taken through frames of at most 4 KB**:
/// its head, then its delta in pieces, verified as they come; the member
/// keeps of the delta only itself and those it knows. Every answer is held to
/// the board's frame by [`Network::answer`].
#[test]
fn a_root_of_a_thousand_changes_is_adopted_through_frames_of_at_most_4_kb() {
    let names: Vec<String> = (0..1_000).map(|n| format!("board-{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let (mut network, members) = Network::founded(&names);
    let mut engine = Engine::new(network.light(&members[0])).with_head_room(6 * 1_024);
    // One act's worth: every board renamed, under one root.
    for (n, member) in members.iter().enumerate() {
        network.act(OperationBody::Rename { device: member.device_id(), name: format!("b{n}") });
    }
    let root = network.root();
    assert!(root.len() > 30 * 1_024, "a root of {} bytes", root.len());

    let outputs = pushed(&mut engine, &network, &root, 0);
    assert_eq!(
        engine.member().current(),
        Some(roster::snapshot::RawSnapshot::decode(&root).unwrap().body().root),
        "adopted"
    );
    assert!(outputs.contains(&Output::Keep) && outputs.contains(&Output::Reconsider));
    // Its own entry kept: named, its new leaf taken from the push.
    assert!(outputs.contains(&Output::Renewed), "its proof came with the root");
    assert!(!engine.member().needs_renewal());
    assert_eq!(
        roster::membership::Shown::from_bytes(&engine.member().shown()).unwrap().leaf.record.name,
        "b0"
    );
}

/// A member back after missing roots catches up by the chain, which carries
/// no proof of its own: it asks its renewal once, so that its proof follows
/// the root it now holds and a member that never met it believes it
/// (`light-streaming` D8).
#[test]
fn a_member_caught_up_by_the_chain_renews_its_proof_once() {
    let (mut network, members) = Network::founded(&["sensor", "lamp"]);
    // Boards, as light members: no footing hands one to the other.
    for member in &members {
        network.act(OperationBody::SetDevice {
            device: member.device_id(),
            change: roster::leaf::SettingsChange {
                mode: Some(roster::leaf::Mode::Light),
                ..roster::leaf::SettingsChange::default()
            },
        });
    }
    network.root();
    let mut engine = Engine::new(network.light(&members[0]));
    let mut stranger = Engine::new(network.light(&members[1]));
    // Two acts while the sensor is away, neither changing it: a camera
    // admitted, then renamed. The lamp, there, has both pushed, and keeps the
    // second's delta in part, knowing neither the camera nor the sensor.
    let camera = NodeIdentity::generate().unwrap();
    network
        .act(OperationBody::AddDevice(camera.device_spec("camera", Role::Member, vec![]).unwrap()));
    // A light member, so that no footing hands it to the lamp as a full one.
    network.act(OperationBody::SetDevice {
        device: camera.device_id(),
        change: roster::leaf::SettingsChange {
            mode: Some(roster::leaf::Mode::Light),
            ..roster::leaf::SettingsChange::default()
        },
    });
    let first = network.root();
    let outputs = pushed(&mut stranger, &network, &first, 0);
    answer_all(&mut stranger, &network, &outputs, 0);
    let _ = asked_until_quiet(&mut stranger, &network, 1);
    network.act(OperationBody::Rename { device: camera.device_id(), name: "cam".into() });
    let second = network.root();
    let outputs = pushed(&mut stranger, &network, &second, 2);
    answer_all(&mut stranger, &network, &outputs, 2);
    let _ = asked_until_quiet(&mut stranger, &network, 3);

    let before = roster::membership::Shown::from_bytes(&engine.member().shown()).unwrap();
    assert!(!stranger.judge(&before), "its proof from before, the lamp would have renewed");

    // Back, the sensor is pushed the newest, whose chain it reads first.
    engine.root_pushed(network.full(), named(&second), 10);
    let asked = asked_until_quiet(&mut engine, &network, 10);
    assert_eq!(engine.member().current(), stranger.member().current(), "caught up");
    let renewals = asked.iter().filter(|query| matches!(query, Query::Ipv6(_))).count();
    assert_eq!(renewals, 1, "its proof renewed, once: {asked:?}");
    let shown = roster::membership::Shown::from_bytes(&engine.member().shown()).unwrap();
    assert_eq!(Some(shown.against), engine.member().current());
    assert!(stranger.judge(&shown), "believed by a member that never met it");
}

/// **A root already held is not asked for**: pushed by its name, nothing more
/// of it is asked or sent.
#[test]
fn a_root_already_held_is_not_asked_for() {
    let (network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let held = network.roster.snapshot().unwrap().to_bytes();
    engine.root_pushed(network.full(), named(&held), 0);
    assert!(questions(&drained(&mut engine)).is_empty(), "nothing asked");
    assert!(!engine.is_busy());
}

/// **An altered piece adopts nothing**: one byte of one piece differs from
/// what was signed, and the root is not adopted, nothing of it kept.
#[test]
fn an_altered_piece_adopts_nothing() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let held = engine.member().current();
    let newer = network.admit_another("lamp");
    engine.root_pushed(network.full(), named(&newer), 0);
    let mut outputs = drained(&mut engine);
    let mut altered = false;
    while only_pieces(&outputs) {
        for output in &outputs {
            if let Output::Send { peer, channel: Channel::Lookup, body } = output {
                let mut answer = network.answer(body);
                if !altered && answer.len() > 40 {
                    let last = answer.len() - 1;
                    answer[last] ^= 0x01;
                    altered = true;
                }
                engine.lookup(*peer, &answer, 1);
            }
        }
        outputs = drained(&mut engine);
    }
    assert!(altered);
    assert_eq!(engine.member().current(), held, "not adopted");
    assert!(!outputs.contains(&Output::Keep), "{outputs:?}");
}

/// **A stream the full member no longer holds starts again from the newest
/// name**: told so, the member asks the roots after its own again.
#[test]
fn a_stream_no_longer_held_starts_again_from_the_newest_name() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let held = engine.member().current().unwrap();
    let newer = network.admit_another("lamp");
    engine.root_pushed(network.full(), named(&newer), 0);
    let outputs = drained(&mut engine);
    let Some(Output::Send { peer, body, .. }) =
        outputs.iter().find(|output| matches!(output, Output::Send { .. }))
    else {
        panic!("{outputs:?}")
    };
    let Some(Message::Request { id, query: Query::Root { .. } }) = Message::decode(body) else {
        panic!()
    };
    // The full member says it holds that root no longer.
    engine.lookup(*peer, &Message::Answer { id, evidence: Vec::new() }.encode(), 1);
    let outputs = drained(&mut engine);
    assert_eq!(questions(&outputs), vec![(network.full(), Query::RootsAfter(held))]);
    answer_all(&mut engine, &network, &outputs, 2);
    let outputs = drained(&mut engine);
    let _ = read_roots(&mut engine, &network, outputs, 2);
    assert_ne!(engine.member().current(), Some(held), "caught up from the names");
}

/// **A lookup answered against a newer root is accepted after catching up**:
/// the root it rests on is caught up to first, of the one that answered, and
/// the member asked again.
#[test]
fn a_lookup_answered_against_a_newer_root_is_accepted_after_catching_up() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    engine.session_opened(network.full(), 0);
    let _ = answered_until_quiet(&mut engine, &network, 1);
    let held = engine.member().current();
    // A lamp admitted, and a root over it never pushed to this member.
    let _newer = network.admit_another("lamp");

    let query = Query::Name("lamp".into());
    engine.find(query.clone(), 2);
    let mut found = None;
    for at in 3..40 {
        let outputs = drained(&mut engine);
        if let Some(Output::Found { device, .. }) =
            outputs.iter().find(|output| matches!(output, Output::Found { .. }))
        {
            found = Some(*device);
            break;
        }
        if outputs.is_empty() {
            break;
        }
        answer_all(&mut engine, &network, &outputs, at);
    }
    assert_ne!(engine.member().current(), held, "caught up to the root the answer rests on");
    assert!(matches!(found, Some(Some(_))), "found once caught up: {found:?}");
}

/// **A footing's full members are taken without roots**: each as `Shown`, and
/// the member keeps the full ones among them.
#[test]
fn a_footing_hands_its_full_members_without_roots() {
    let (network, members) = Network::founded(&["sensor"]);
    let footing = daemon::lookup::footing_for(
        &network.roster,
        &members[0].device_id(),
        None,
        &|_| true,
        true,
        ROOM,
    );
    let footing = light_node::lookup::Footing::decode(&footing).unwrap();
    assert!(!footing.fulls.is_empty());
    for full in &footing.fulls {
        assert!(roster::membership::Shown::from_bytes(full).is_ok(), "a leaf, a proof, a hash");
        assert!(roster::membership::Evidence::from_bytes(full).is_err(), "no root");
    }
    let mut engine = Engine::new(network.light(&members[0]));
    engine.session_opened(network.full(), 0);
    let _ = answered_until_quiet(&mut engine, &network, 1);
    assert!(
        engine.member().state().devices.contains_key(&network.full()),
        "the full member handed over is known"
    );
}

/// **A light member saved by 0.7 goes on** (`light-streaming` 4.4): the
/// evidence it kept, its root's bytes in it, is read, kept by the root's hash
/// from then on, and the member follows a root read in pieces.
#[test]
fn a_member_saved_by_0_7_reads_back_and_follows_roots_in_pieces() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let member = network.light(&members[0]);
    let evidence = network.roster.evidence_for(&members[0].device_id()).unwrap();
    // Its bytes, its own part written as 0.7 wrote it: map(6), "own", then the
    // evidence as a byte string, and the rest as it is.
    let bytes = member.to_bytes();
    let mut reader = roster::cbor::Reader::new(&bytes[5..]);
    let _own = reader.bytes(usize::MAX, "own").unwrap();
    let rest = &bytes[bytes.len() - reader.remaining()..];
    let mut writer = roster::cbor::Writer::new();
    writer.bytes(&evidence.to_bytes());
    let mut old = bytes[..5].to_vec();
    old.extend_from_slice(&writer.finish());
    old.extend_from_slice(rest);

    let read = LightMember::from_bytes(&old).unwrap();
    assert_eq!(read, member, "the same member");
    let mut engine = Engine::new(read);
    let newer = network.admit_another("lamp");
    let outputs = pushed(&mut engine, &network, &newer, 0);
    assert_eq!(
        engine.member().current(),
        Some(roster::snapshot::RawSnapshot::decode(&newer).unwrap().body().root)
    );
    assert!(outputs.contains(&Output::Keep));
    assert!(engine.member().to_bytes().len() < old.len(), "kept without the root's bytes");
}

/// Answers every question the engine asks, and those its answers make it ask,
/// until it asks none: every question asked.
fn asked_until_quiet(engine: &mut Engine, network: &Network, mut now: u64) -> Vec<Query> {
    let mut asked = Vec::new();
    loop {
        let outputs = drained(engine);
        let these = questions(&outputs);
        if these.is_empty() {
            return asked;
        }
        asked.extend(these.into_iter().map(|(_, query)| query));
        answer_all(engine, network, &outputs, now);
        now = now.saturating_add(1);
    }
}

/// A member's own leaf and proof come with the root pushed (`light-streaming`
/// D8). The one an act renamed takes its new leaf from the push, and the one
/// it left alone its proof against the new root, neither asking a renewal. A
/// member that knew neither reads that root in part: the proof from before the
/// act of a device it did not change, it would ask to be renewed; the one
/// pushed with the root, it believes.
#[test]
fn a_member_takes_its_own_proof_pushed_with_the_root_and_a_stranger_believes_it() {
    let (mut network, members) = Network::founded(&["sensor", "camera", "lamp"]);
    let (sensor, camera) = (members[0].device_id(), members[1].device_id());
    let mut engines: Vec<Engine> =
        members.iter().map(|member| Engine::new(network.light(member))).collect();
    let shown_of =
        |engine: &Engine| roster::membership::Shown::from_bytes(&engine.member().shown()).unwrap();
    let camera_before = shown_of(&engines[1]);
    network.act(OperationBody::Rename { device: sensor, name: "sensore".to_owned() });
    let root = network.root();
    let name = named(&root);

    for (member, engine) in members.iter().zip(&mut engines) {
        let shown = daemon::lookup::pushed_shown(&network.roster, &member.device_id(), &name);
        assert!(!shown.is_empty(), "the full member holds the root's state");
        engine.root_pushed_with(network.full(), name, &shown, 0);
        let outputs = drained(engine);
        let outputs = read_roots(engine, &network, outputs, 0);
        assert!(outputs.contains(&Output::Renewed), "its proof taken from the push: {outputs:?}");
        answer_all(engine, &network, &outputs, 1);
        let asked = asked_until_quiet(engine, &network, 2);
        assert!(
            !asked.iter().any(|query| matches!(query, Query::Ipv6(_))),
            "no renewal asked: {asked:?}"
        );
        assert_eq!(engine.member().current(), Some(name.root));
        assert_eq!(shown_of(engine).against, name.root, "its proof follows the latest root");
    }
    assert_eq!(shown_of(&engines[0]).leaf.record.name, "sensore", "the leaf the act gave it");
    let camera_after = shown_of(&engines[1]);
    assert_eq!(camera_after.leaf, camera_before.leaf, "a leaf the act left alone");
    assert_eq!(camera_after.leaf.record.id, camera);

    // The lamp knew neither: the root's delta, naming the sensor, it kept in
    // part.
    let lamp = &engines[2];
    assert!(!lamp.judge(&camera_before), "a proof from before a delta read in part");
    assert!(lamp.judge(&camera_after), "the proof pushed with the root it holds");
}

/// A peer is its transport key, as no platform's convesso needs here.
struct Bare;

impl light_node::sessions::Keys for Bare {
    type Peer = [u8; 32];

    fn peer_of(&self, key: &[u8; 32]) -> Option<[u8; 32]> {
        Some(*key)
    }
}

/// The Ed25519 transport key a proof's leaf names.
fn transport_key_of(shown: &roster::membership::Shown) -> [u8; 32] {
    shown
        .leaf
        .record
        .keys
        .iter()
        .find(|entry| {
            entry.purpose == roster::types::KeyPurpose::Transport
                && entry.alg == roster::types::Algorithm::Ed25519
        })
        .and_then(|entry| <[u8; 32]>::try_from(entry.value.as_slice()).ok())
        .unwrap()
}

/// **A board reads one root at a time, however many sessions catch up at
/// once.** Found on a C3 (`light-streaming` 7.1, 2026-12-06): back after the
/// network moved on by a root of a thousand changes, the board's dial to the
/// admin and the admin's open to it crossed, each behind, and each read the
/// same chain at once, a reader each: its heap fell to 468 bytes. The second
/// waits for the first, and is then believed, reading nothing.
#[test]
fn a_board_reads_one_root_at_a_time_when_two_sessions_catch_up_at_once() {
    use light_node::sessions::{Output as SessionOutput, Sessions};
    use transport_wire::frame::{Frame, Limits, VERSION};

    let (mut network, members) = Network::founded(&["sensor"]);
    let mut engine = Engine::new(network.light(&members[0]));
    let own = engine.member().shown();
    let held = engine.member().current().unwrap();
    for n in 0..3 {
        let _ = network.admit_another(&format!("lamp{n}"));
    }
    // The admin's proof, against a root the board does not hold.
    let admin = network.roster.shown_for(&network.full()).unwrap();
    let peer = transport_key_of(&admin);
    let evidence = admin.to_bytes();
    let mut sessions = Sessions::new(Bare, Limits::LEAST, own);

    // The admin opens towards the board, and the board dials the admin.
    let open =
        Frame::Open { version: VERSION, id: 1, limits: Limits::LEAST, evidence: evidence.clone() };
    sessions.on_message(&mut engine, peer, &open.encode(), 0);
    sessions.dial(2, peer);
    let accept = Frame::Accept { id: 2, limits: Limits::LEAST, evidence };
    sessions.on_message(&mut engine, peer, &accept.encode(), 0);

    // The admin answers every frame the board sends it, as a full member does,
    // until the board sends nothing more. Each ASK counted where another
    // session's reading was under way.
    let mut reading: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut most = 0_usize;
    let mut opened = Vec::new();
    let mut now = 1;
    loop {
        let outputs: Vec<_> = std::iter::from_fn(|| sessions.poll_output()).collect();
        let mut answered = false;
        for output in outputs {
            match output {
                SessionOutput::Message { bytes, .. } => match Frame::decode(&bytes) {
                    Some(Frame::Behind { id, root }) => {
                        assert_eq!(root, held);
                        let roots = daemon::lookup::named_after(&network.roster, &root, ROOM);
                        let frame = Frame::Roots { id, roots }.encode();
                        sessions.on_message(&mut engine, peer, &frame, now);
                        answered = true;
                    }
                    Some(Frame::Ask { id, stream, at }) => {
                        reading.insert(id);
                        most = most.max(reading.len());
                        let bytes = daemon::lookup::root_piece(&network.roster, &stream, at, ROOM);
                        let frame = Frame::Piece { id, bytes }.encode();
                        sessions.on_message(&mut engine, peer, &frame, now);
                        answered = true;
                    }
                    _ => {}
                },
                SessionOutput::Opened { id, .. } => {
                    reading.remove(&id);
                    opened.push(id);
                }
                _ => {}
            }
        }
        if !answered {
            break;
        }
        now = now.saturating_add(1);
    }
    assert_ne!(engine.member().current(), Some(held), "caught up");
    opened.sort_unstable();
    assert_eq!(opened, vec![1, 2], "both sessions open");
    assert_eq!(most, 1, "one root read at a time, not {most}");
}

/// One more device admitted, kept to show its proof, and a root signed over
/// it.
fn admit_kept(network: &mut Network, name: &str) -> NodeIdentity {
    let other = NodeIdentity::generate().unwrap();
    network.act(OperationBody::AddDevice(other.device_spec(name, Role::Member, vec![]).unwrap()));
    network.root();
    other
}

/// A board's sessions, its peers named by their transport keys, and the
/// frames it sent that nobody answered yet.
struct Board {
    engine: Engine,
    sessions: light_node::sessions::Sessions<Bare>,
    held: roster::merkle::Hash,
    unanswered: Vec<([u8; 32], transport_wire::frame::Frame)>,
    opened: Vec<u64>,
}

impl Board {
    fn on(network: &Network, member: &NodeIdentity) -> Self {
        let engine = Engine::new(network.light(member));
        let own = engine.member().shown();
        let held = engine.member().current().unwrap();
        let sessions =
            light_node::sessions::Sessions::new(Bare, transport_wire::frame::Limits::LEAST, own);
        Self { engine, sessions, held, unanswered: Vec::new(), opened: Vec::new() }
    }

    /// `frame` from `peer`, and what the board sends in turn kept.
    fn hear(&mut self, peer: [u8; 32], frame: &transport_wire::frame::Frame) {
        use light_node::sessions::{Output as SessionOutput, To};
        self.sessions.on_message(&mut self.engine, peer, &frame.encode(), 1);
        while let Some(output) = self.sessions.poll_output() {
            match output {
                SessionOutput::Message { to: To::Key(to) | To::Peer(to), bytes } => {
                    if let Some(frame) = transport_wire::frame::Frame::decode(&bytes) {
                        self.unanswered.push((to, frame));
                    }
                }
                SessionOutput::Opened { id, .. } => self.opened.push(id),
                _ => {}
            }
        }
    }

    /// `peer` opens session `id` showing `shown`.
    fn opens(&mut self, peer: [u8; 32], id: u64, shown: &roster::membership::Shown) {
        use transport_wire::frame::{Frame, Limits, VERSION};
        let evidence = shown.to_bytes();
        self.hear(peer, &Frame::Open { version: VERSION, id, limits: Limits::LEAST, evidence });
    }

    /// Answers, as a full member holding the network's roots, the first frame
    /// the board sent `peer` that nobody answered. Whether there was one.
    fn served_once_by(&mut self, network: &Network, peer: [u8; 32]) -> bool {
        use transport_wire::frame::Frame;
        let Some(at) = self.unanswered.iter().position(|(to, frame)| {
            *to == peer && matches!(frame, Frame::Behind { .. } | Frame::Ask { .. })
        }) else {
            return false;
        };
        match self.unanswered.remove(at).1 {
            Frame::Behind { id, root } => {
                let roots = daemon::lookup::named_after(&network.roster, &root, ROOM);
                self.hear(peer, &Frame::Roots { id, roots });
            }
            Frame::Ask { id, stream, at } => {
                let bytes = daemon::lookup::root_piece(&network.roster, &stream, at, ROOM);
                self.hear(peer, &Frame::Piece { id, bytes });
            }
            _ => {}
        }
        true
    }

    /// Answers every question the board sends `peer`, until it sends it none.
    /// How many it answered.
    fn served_by(&mut self, network: &Network, peer: [u8; 32]) -> usize {
        let mut answered = 0_usize;
        while self.served_once_by(network, peer) {
            answered = answered.saturating_add(1);
        }
        answered
    }

    /// How many pieces the board asked of `peer` that nobody answered.
    fn asks_waiting_on(&self, peer: [u8; 32]) -> usize {
        self.unanswered
            .iter()
            .filter(|(to, frame)| {
                *to == peer && matches!(frame, transport_wire::frame::Frame::Ask { .. })
            })
            .count()
    }
}

/// **A peer that stops answering holds the board's reading only until another
/// peer needs it, with no clock** (`light-streaming` 11). A lamp the board has
/// yet to judge answers its names and one piece, then nothing more; a plug's
/// names then come: the lamp's reading is put aside, its head let go, and the
/// plug's read to its end. The lamp is then judged again under the roots the
/// plug's reading brought, and believed with nothing more read of it.
#[test]
fn a_peer_that_stops_answering_holds_the_reading_only_until_another_needs_it() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut board = Board::on(&network, &members[0]);
    let lamp = admit_kept(&mut network, "lamp");
    let plug = admit_kept(&mut network, "plug");
    for n in 0..3 {
        let _ = network.admit_another(&format!("light{n}"));
    }
    let lamp = network.roster.shown_for(&lamp.device_id()).unwrap();
    let plug = network.roster.shown_for(&plug.device_id()).unwrap();
    let (lamp_key, plug_key) = (transport_key_of(&lamp), transport_key_of(&plug));

    board.opens(lamp_key, 1, &lamp);
    assert!(board.served_once_by(&network, lamp_key), "its names");
    assert!(board.served_once_by(&network, lamp_key), "its first piece");
    assert_eq!(board.asks_waiting_on(lamp_key), 1, "the lamp asked on, and silent");

    board.opens(plug_key, 2, &plug);
    let answered = board.served_by(&network, plug_key);
    assert!(answered > 2, "the plug's roots read: {answered} answers");
    assert_ne!(board.engine.member().current(), Some(board.held), "caught up");
    board.opened.sort_unstable();
    assert_eq!(board.opened, vec![1, 2], "both opened, the lamp judged again");
    assert_eq!(board.asks_waiting_on(lamp_key), 1, "nothing more asked of the lamp");
}

/// **A full member the board knows is not put aside for a peer it has yet to
/// judge.** The admin whose root the board holds reads first; a lamp's names
/// come meanwhile: the admin's reading goes on to its end, and the lamp is
/// believed after it, no piece asked of it.
#[test]
fn a_full_members_reading_is_not_put_aside_for_a_stranger() {
    let (mut network, members) = Network::founded(&["sensor"]);
    let mut board = Board::on(&network, &members[0]);
    let lamp = admit_kept(&mut network, "lamp");
    for n in 0..3 {
        let _ = network.admit_another(&format!("light{n}"));
    }
    let lamp = network.roster.shown_for(&lamp.device_id()).unwrap();
    let admin = network.roster.shown_for(&network.full()).unwrap();
    let (lamp_key, admin_key) = (transport_key_of(&lamp), transport_key_of(&admin));

    board.opens(admin_key, 1, &admin);
    assert!(board.served_once_by(&network, admin_key), "the admin's names");
    board.opens(lamp_key, 2, &lamp);
    assert!(board.served_once_by(&network, lamp_key), "the lamp's names");
    assert_eq!(board.asks_waiting_on(lamp_key), 0, "the lamp waits its turn");

    board.served_by(&network, admin_key);
    assert_ne!(board.engine.member().current(), Some(board.held), "caught up");
    board.opened.sort_unstable();
    assert_eq!(board.opened, vec![1, 2], "both opened");
    assert_eq!(board.asks_waiting_on(lamp_key), 0, "no piece ever asked of the lamp");
}

/// **A board answers at once what it cannot serve**: a `BEHIND` with no names,
/// an `ASK` with an empty piece, so nobody waits on it for roots it does not
/// hold; and a frame of a session it does not hold with a close.
#[test]
fn a_board_answers_at_once_what_it_cannot_serve() {
    use transport_wire::frame::{Frame, Reason};

    let (network, members) = Network::founded(&["sensor"]);
    let mut board = Board::on(&network, &members[0]);
    let admin = network.roster.shown_for(&network.full()).unwrap();
    let admin_key = transport_key_of(&admin);
    board.opens(admin_key, 5, &admin);
    assert_eq!(board.opened, vec![5], "believed at once, on the root the board holds");
    board.unanswered.clear();

    board.hear(admin_key, &Frame::Behind { id: 5, root: [3; 32] });
    board.hear(admin_key, &Frame::Ask { id: 5, stream: [4; 32], at: 0 });
    board.hear(admin_key, &Frame::Behind { id: 9, root: [3; 32] });
    let answers: Vec<Frame> = board.unanswered.drain(..).map(|(_, frame)| frame).collect();
    assert_eq!(
        answers,
        vec![
            Frame::Roots { id: 5, roots: Vec::new() },
            Frame::Piece { id: 5, bytes: Vec::new() },
            Frame::Close { id: 9, reason: Reason::Ordinary },
        ]
    );
}

/// **The oldest open held gives its place to the newest**, refused in the
/// ordinary way, so a peer that never answers its `BEHIND` holds a place only
/// until another needs it; never the admin's to a peer the board has yet to
/// judge.
#[test]
fn the_oldest_open_held_gives_its_place_but_never_a_full_members_to_a_stranger() {
    use transport_wire::frame::{Frame, Reason};

    fn refused(board: &mut Board) -> Vec<([u8; 32], u64)> {
        let refused = board
            .unanswered
            .iter()
            .filter_map(|(to, frame)| match frame {
                Frame::Refuse { id, reason: Reason::Ordinary } => Some((*to, *id)),
                _ => None,
            })
            .collect();
        board.unanswered.retain(|(_, frame)| !matches!(frame, Frame::Refuse { .. }));
        refused
    }

    let (mut network, members) = Network::founded(&["sensor"]);
    let mut board = Board::on(&network, &members[0]);
    let lamps: Vec<NodeIdentity> =
        (0..4).map(|n| admit_kept(&mut network, &format!("lamp{n}"))).collect();
    let lamps: Vec<roster::membership::Shown> =
        lamps.iter().map(|lamp| network.roster.shown_for(&lamp.device_id()).unwrap()).collect();
    let keys: Vec<[u8; 32]> = lamps.iter().map(transport_key_of).collect();
    let admin = network.roster.shown_for(&network.full()).unwrap();
    let admin_key = transport_key_of(&admin);

    board.opens(keys[0], 1, &lamps[0]);
    board.opens(keys[1], 2, &lamps[1]);
    assert!(refused(&mut board).is_empty(), "two held");
    board.opens(keys[2], 3, &lamps[2]);
    assert_eq!(refused(&mut board), vec![(keys[0], 1)], "the oldest gives its place");
    board.opens(admin_key, 4, &admin);
    assert_eq!(refused(&mut board), vec![(keys[1], 2)], "the next oldest, for the admin");
    board.opens(keys[3], 5, &lamps[3]);
    assert_eq!(refused(&mut board), vec![(keys[2], 3)], "a lamp's, never the admin's");
}
