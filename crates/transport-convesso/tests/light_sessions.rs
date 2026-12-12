//! A light member's sessions as a microcontroller opens them
//! (`light_node::sessions`), against this binding as a computer runs it.
//!
//! The microcontroller's side is driven here from a bare convesso node, as its
//! firmware drives it from convesso-embassy's events: what it sends and what it
//! believes are the machine's alone. It says it takes 2 KB messages, so what the
//! computer sends it comes in parts.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test reports failure by panicking"
)]

use std::time::Duration;

use convesso_core::identity::{Address, Identity, PeerId};
use convesso_tokio::{
    Config, Context, ContextEvent, ContextEvents, ContextOptions, Node, RelayLocation,
};
use light_node::engine::Engine;
use light_node::sessions::{DialFailure, Keys, Output, Sessions, To};
use roster::member::{DEFAULT_BUDGET, LightMember};
use roster::membership::{Evidence, Shown};
use transport::session::Transport;
use transport_convesso::ConvessoTransport;
use transport_convesso::fixture::{Network, TestRelay};
use transport_convesso::frame::Limits;

const PATIENCE: Duration = Duration::from_secs(20);

/// convesso's peer id of a transport key, as the firmware reads it.
struct ConvessoKeys;

impl Keys for ConvessoKeys {
    type Peer = PeerId;

    fn peer_of(&self, key: &[u8; 32]) -> Option<PeerId> {
        Address::parse(*key).ok().map(|address| address.peer_id())
    }
}

/// The joiner, as a microcontroller member: its bare convesso node, its engine
/// and its sessions.
struct Board {
    _node: Node,
    context: Context,
    events: ContextEvents,
    engine: Engine,
    sessions: Sessions<ConvessoKeys>,
    seen: Vec<Output<PeerId>>,
    /// The frames that came in parts, put back together to look at.
    parts: transport_wire::parts::Joiner,
}

impl Board {
    async fn on(network: &Network, relay: &TestRelay) -> Self {
        let seed = network.joiner.transport_key().material().expose();
        let identity = Identity::from_ed25519_seed(seed).unwrap();
        let (node, _events) =
            convesso_tokio::start_with_stream::<transport_convesso::frame::Stream, _>(
                identity,
                Config {
                    relay: Some(RelayLocation {
                        address: Address::parse(relay.key).unwrap(),
                        host: relay.host.clone(),
                        tls: false,
                    }),
                    ..Config::default()
                },
                convesso_tokio::entropy::OsEntropy,
            )
            .await
            .unwrap();
        node.set_reachable(true).await.unwrap();
        let (context, events) = node
            .context(transport_convesso::node::CONTEXT, ContextOptions::default())
            .await
            .unwrap();
        let own = network.evidence.get(&network.joiner.device_id()).unwrap().clone();
        let shown = Shown::from_bytes(&own).unwrap();
        let member = LightMember::new(
            Evidence { leaf: shown.leaf, proof: shown.proof, root: network.root.clone() },
            network.state.params.clone(),
            DEFAULT_BUDGET,
        )
        .unwrap();
        Self {
            _node: node,
            context,
            events,
            engine: Engine::new(member),
            sessions: Sessions::new(ConvessoKeys, Limits::LEAST, own),
            seen: Vec::new(),
            parts: transport_wire::parts::Joiner::new(),
        }
    }

    /// Sends what the sessions queued, keeping the rest to look at.
    async fn flush(&mut self) {
        while let Some(output) = self.sessions.poll_output() {
            match output {
                Output::Message { to: To::Key(key), bytes } => {
                    let _ = self.context.send_message(Address::parse(key).unwrap(), bytes).await;
                }
                Output::Message { to: To::Peer(peer), bytes } => {
                    let _ = self.context.send_message_to_peer(peer, bytes).await;
                }
                Output::Datagram { key, bytes, .. } => {
                    let _ = self.context.send(Address::parse(key).unwrap(), bytes).await;
                }
                other => self.seen.push(other),
            }
        }
    }

    /// Runs the board until `done` holds of what it saw, and gives that.
    async fn until(&mut self, done: impl Fn(&Output<PeerId>) -> bool) -> Output<PeerId> {
        self.flush().await;
        tokio::time::timeout(PATIENCE, async {
            loop {
                if let Some(at) = self.seen.iter().position(&done) {
                    return self.seen.remove(at);
                }
                let Some(event) = self.events.next().await else { panic!("the context ended") };
                match event {
                    ContextEvent::Message { peer, data } => {
                        // Within the message it said it takes, every one.
                        assert!(data.len() <= Limits::LEAST.message_len(), "{} bytes", data.len());
                        // And a piece of a root in one: never parts the board
                        // would hold put back together beside the head.
                        if let Some(std::borrow::Cow::Owned(frame)) =
                            self.parts.take(&data, usize::MAX)
                        {
                            assert!(
                                !matches!(
                                    transport_convesso::frame::Frame::decode(&frame),
                                    Some(transport_convesso::frame::Frame::Piece { .. })
                                ),
                                "a piece of {} bytes sent in parts",
                                frame.len()
                            );
                        }
                        self.sessions.on_message(&mut self.engine, peer, &data, 0);
                    }
                    ContextEvent::Datagram { peer, data, .. } => {
                        self.sessions.on_datagram(peer, &data, 0);
                    }
                    _ => {}
                }
                self.flush().await;
            }
        })
        .await
        .expect("the board saw it")
    }
}

/// A full member that shows its evidence, as a daemon holding a root does.
async fn full_showing(network: &Network) -> ConvessoTransport {
    let node = ConvessoTransport::bind(&network.founder, network.state.clone()).await.unwrap();
    node.update_evidence(network.evidence.get(&network.founder.device_id()).unwrap().clone());
    node
}

fn key_of(transport: &ConvessoTransport) -> [u8; 32] {
    transport.transport_key().as_bytes().try_into().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_board_dials_a_full_member_and_payloads_cross_both_ways_in_parts() {
    let relay = TestRelay::start().await;
    let network = Network::on(&relay);
    let full = full_showing(&network).await;
    tokio::time::timeout(PATIENCE, full.online()).await.unwrap();
    let mut board = Board::on(&network, &relay).await;

    board.sessions.dial(41, key_of(&full));
    let (opened, accepted) = tokio::join!(
        board.until(|output| matches!(output, Output::Opened { .. })),
        tokio::time::timeout(PATIENCE, full.accept()),
    );
    let accepted = accepted.unwrap().unwrap();
    assert_eq!(opened, Output::Opened { id: 41, device: network.founder.device_id() });
    assert_eq!(
        accepted.peer(),
        network.joiner.device_id(),
        "the full member knows it by its state"
    );

    // Larger than the board's messages, within its frame: it comes in parts,
    // whole.
    let large = vec![9u8; 6_000];
    accepted.send(&large).await.unwrap();
    let arrived = board.until(|output| matches!(output, Output::Payload { .. })).await;
    assert_eq!(
        arrived,
        Output::Payload { id: 41, device: network.founder.device_id(), bytes: large.clone() }
    );

    assert!(board.sessions.send_payload(41, b"from the board"));
    board.flush().await;
    let received = tokio::time::timeout(PATIENCE, accepted.recv()).await.unwrap().unwrap();
    assert_eq!(received, b"from the board".to_vec());

    // Closed by the full member, closed on the board.
    accepted.close().await.unwrap();
    let closed = board.until(|output| matches!(output, Output::Closed { .. })).await;
    assert_eq!(closed, Output::Closed { id: 41, device: network.founder.device_id() });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_member_dials_a_board_and_is_known_by_its_evidence() {
    let relay = TestRelay::start().await;
    let network = Network::on(&relay);
    let full = full_showing(&network).await;
    tokio::time::timeout(PATIENCE, full.online()).await.unwrap();
    let mut board = Board::on(&network, &relay).await;
    // The relay knows the board once it has spoken there.
    board.sessions.dial(1, key_of(&full));
    let _ = board.until(|output| matches!(output, Output::Opened { .. })).await;

    let joiner_key = network.joiner.transport_key().public_key();
    let (dialled, opened) = tokio::join!(
        tokio::time::timeout(PATIENCE, full.connect(&joiner_key)),
        board.until(|output| matches!(output, Output::Opened { id, .. } if *id != 1)),
    );
    let dialled = dialled.unwrap().unwrap();
    assert_eq!(dialled.peer(), network.joiner.device_id());
    let Output::Opened { device, .. } = opened else { panic!() };
    assert_eq!(device, network.founder.device_id(), "known by its evidence");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_board_refuses_a_peer_showing_another_devices_evidence() {
    let relay = TestRelay::start().await;
    let network = Network::on(&relay);
    // The third device shows the founder's evidence: valid, and not its own.
    let impostor = ConvessoTransport::bind(&network.third, network.state.clone()).await.unwrap();
    impostor.update_evidence(network.evidence.get(&network.founder.device_id()).unwrap().clone());
    tokio::time::timeout(PATIENCE, impostor.online()).await.unwrap();
    let mut board = Board::on(&network, &relay).await;

    let key = key_of(&impostor);
    board.sessions.dial(7, key);
    let failed = board.until(|output| matches!(output, Output::DialFailed { .. })).await;
    assert_eq!(failed, Output::DialFailed { key, failure: DialFailure::NotBelieved });
    assert!(board.sessions.devices().next().is_none());
}

/// The member whole, as a board runs it: on starting it dials, of its own
/// accord, the admin whose root it holds, and keeps the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_board_member_keeps_in_touch_with_the_admin_whose_root_it_holds() {
    use light_node::member::{Action, Member};

    let relay = TestRelay::start().await;
    let network = Network::on(&relay);
    let full = full_showing(&network).await;
    tokio::time::timeout(PATIENCE, full.online()).await.unwrap();
    let Board { _node: node, context, mut events, engine, .. } = Board::on(&network, &relay).await;
    let mut member = Member::new(engine.into_member(), ConvessoKeys, Limits::LEAST);
    let mut next_id = 100_u64;
    let mut ids = || {
        next_id += 1;
        next_id
    };
    member.start(0, &mut ids);

    let founder = network.founder.device_id();
    let (kept, accepted) = tokio::join!(
        tokio::time::timeout(PATIENCE, async {
            loop {
                while let Some(action) = member.poll_action() {
                    if let Action::Message { to, bytes } = action {
                        match to {
                            To::Key(key) => {
                                let _ =
                                    context.send_message(Address::parse(key).unwrap(), bytes).await;
                            }
                            To::Peer(peer) => {
                                let _ = context.send_message_to_peer(peer, bytes).await;
                            }
                        }
                    }
                }
                if member.in_session().any(|device| device == founder) {
                    return;
                }
                if let Some(ContextEvent::Message { peer, data }) = events.next().await {
                    member.on_message(peer, &data, 0, &mut ids);
                }
            }
        }),
        tokio::time::timeout(PATIENCE, full.accept()),
    );
    kept.expect("the member reaches the admin");
    assert_eq!(accepted.unwrap().unwrap().peer(), network.joiner.device_id());
    drop(node);
}

/// A board that reaches nobody calls the admin again after each rest, never
/// woken for the rest it has served: a rest left past was a deadline always
/// due, and on a C3 started with no full member up its loop woke at once round
/// after round, starving the relay link and the tunnel (2026-11-15). A call is
/// given up as convesso tells it failed (`ReopenFailed`), not by a clock of the
/// board's own (`light-streaming` 11).
#[tokio::test]
async fn a_board_reaching_nobody_is_never_woken_for_a_time_already_past() {
    use light_node::member::{Action, Member};

    let relay = TestRelay::start().await;
    let network = Network::on(&relay);
    let own = network.evidence.get(&network.joiner.device_id()).unwrap().clone();
    let shown = Shown::from_bytes(&own).unwrap();
    let joiner = LightMember::new(
        Evidence { leaf: shown.leaf, proof: shown.proof, root: network.root.clone() },
        network.state.params.clone(),
        DEFAULT_BUDGET,
    )
    .unwrap();
    let mut member = Member::new(joiner, ConvessoKeys, Limits::LEAST);
    let mut next_id = 0_u64;
    let mut ids = || {
        next_id += 1;
        next_id
    };
    let mut now = 0_u64;
    member.start(now, &mut ids);
    // Nothing is answered: convesso tells each call failed, rest after rest.
    for _ in 0..20 {
        let mut called = Vec::new();
        while let Some(action) = member.poll_action() {
            if let Action::Message { to: To::Key(key), .. } = action {
                called.push(Address::parse(key).unwrap().peer_id());
            }
        }
        for peer in called {
            member.lost(&peer, now, &mut ids);
        }
        while member.poll_action().is_some() {}
        let at = member.next_deadline().expect("a board reaching nobody keeps calling");
        assert!(at > now, "woken at {now} for {at}, a time already past");
        now = at;
        member.tick(now, &mut ids);
    }
    assert!(now > 5 * 60_000, "the calls went on, a minute apart at most: {now}");
}

/// A tunnel packet crosses a board's session both ways, larger than one
/// datagram on the way in, so in two fragments put back together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_packet_crosses_a_boards_session_both_ways() {
    let relay = TestRelay::start().await;
    let network = Network::on(&relay);
    let full = full_showing(&network).await;
    tokio::time::timeout(PATIENCE, full.online()).await.unwrap();
    let mut board = Board::on(&network, &relay).await;

    board.sessions.dial(41, key_of(&full));
    let (_, accepted) = tokio::join!(
        board.until(|output| matches!(output, Output::Opened { .. })),
        tokio::time::timeout(PATIENCE, full.accept()),
    );
    let accepted = accepted.unwrap().unwrap();

    let large: Vec<u8> = (0..1_400_u32).map(|at| u8::try_from(at % 251).unwrap()).collect();
    accepted.send_packet(&large).await.unwrap();
    let arrived = board.until(|output| matches!(output, Output::Packet { .. })).await;
    assert_eq!(
        arrived,
        Output::Packet { id: 41, device: network.founder.device_id(), bytes: large.clone() }
    );

    assert!(board.sessions.send_packet(41, b"a small packet from the board"));
    board.flush().await;
    let received = tokio::time::timeout(PATIENCE, accepted.recv_packet()).await.unwrap().unwrap();
    assert_eq!(received, b"a small packet from the board".to_vec());
}

/// The access policy on a board (`access-control`): holding the proved leaves
/// of its own group in its store, taken in pieces, the member allows a
/// controller what the leaf says, and a device in no group nothing.
#[test]
fn a_board_allows_what_its_own_policy_leaves_say() {
    use light_node::member::Member;
    use roster::leaf::{Group, SettingsChange};
    use roster::policy::{
        Entry, MemoryStore, Piece, PolicyChange, PolicyLeaf, Source, Taken, Taking,
    };
    use roster::types::OperationBody;

    let group = |name: &str| Group::new(name).unwrap();
    let grouped = |device, name: &str| OperationBody::SetDevice {
        device,
        change: SettingsChange { groups: Some(vec![group(name)]), ..SettingsChange::default() },
    };
    let network = Network::found_with(None, &|joiner, third| {
        let entry = Entry::new(
            Source::Group(group("role:controller")),
            vec![],
            vec!["tcp 80".parse().unwrap()],
        )
        .unwrap();
        let leaf = PolicyLeaf::new(vec![entry]).unwrap();
        // And towards every device, the admins on SSH.
        let admins =
            Entry::new(Source::Group(Group::admins()), vec![], vec!["tcp 22".parse().unwrap()])
                .unwrap();
        let everyone = PolicyLeaf::new(vec![admins]).unwrap();
        vec![
            grouped(joiner.device_id(), "role:sensore"),
            grouped(third.device_id(), "role:controller"),
            OperationBody::SetPolicy(
                PolicyChange::new(vec![
                    (Group::everyone(), Some(everyone)),
                    (group("role:sensore"), Some(leaf)),
                ])
                .unwrap(),
            ),
        ]
    });
    let own = network.evidence.get(&network.joiner.device_id()).unwrap().clone();
    let shown = Shown::from_bytes(&own).unwrap();
    let mut params = network.state.params.clone();
    let policy = params.policy.clone().unwrap();
    params.policy = Some(policy.pruned());
    let mut board = LightMember::new(
        Evidence { leaf: shown.leaf, proof: shown.proof, root: network.root.clone() },
        params,
        DEFAULT_BUDGET,
    )
    .unwrap();
    board.learn_shown(network.evidence.get(&network.third.device_id()).unwrap()).unwrap();
    // Its leaves, taken in pieces as a full member hands them, into a board's
    // room.
    let mut store = MemoryStore::new(32_744);
    let key = board.policy_key().unwrap();
    let mut taking = Taking::new(&mut store, key, board.destinations()).unwrap();
    while let Some((destination, from)) = taking.next_ask() {
        match (policy.leaf(&destination), from) {
            (None, _) => {
                let absence = policy.prove_absent(&destination).unwrap();
                let absence = roster::policy::leaf_absence(&absence);
                taking.take(&mut store, Piece::NoLeaf(&destination, &absence)).unwrap();
            }
            (Some(leaf), None) => {
                let head = roster::policy::leaf_head(leaf, &policy.prove(&destination).unwrap());
                taking.take(&mut store, Piece::Head(&destination, &head)).unwrap();
            }
            (Some(leaf), Some(from)) => {
                let entries = roster::policy::leaf_entries(leaf, usize::from(from), 1_536);
                taking.take(&mut store, Piece::Entries(&entries)).unwrap();
            }
        }
    }
    assert!(matches!(taking.finish(&mut store), Taken::Held { .. }));

    let walks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let store = Walked { store, walks: walks.clone() };
    let member = Member::with_store(board, Box::new(store), ConvessoKeys, Limits::LEAST);
    let controller = member.allowance_of(&network.third.device_id());
    assert!(controller.tcp(80) && !controller.tcp(22), "{controller:?}");
    // The founder, in no group, is an admin: the leaf of `*` lets it in on SSH.
    let founder = member.allowance_of(&network.founder.device_id());
    assert!(founder.tcp(22) && !founder.tcp(80), "{founder:?}");
    // One walk of the store for each set of groups the peers are in: the
    // controller's and the admins'.
    assert_eq!(walks.load(std::sync::atomic::Ordering::Relaxed), 2);
}

/// A board's store that counts the walks made of it: each begins by reading
/// the first leaf's head.
#[derive(Debug)]
struct Walked {
    store: roster::policy::MemoryStore,
    walks: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl roster::policy::PolicyStore for Walked {
    fn room(&self) -> usize {
        self.store.room()
    }
    fn held(&self) -> Option<roster::policy::StoreKey> {
        self.store.held()
    }
    fn len(&self) -> usize {
        self.store.len()
    }
    fn read(&mut self, offset: usize, out: &mut [u8]) -> bool {
        if offset == 0 {
            self.walks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.store.read(offset, out)
    }
    fn begin(&mut self) -> bool {
        self.store.begin()
    }
    fn append(&mut self, bytes: &[u8]) -> bool {
        self.store.append(bytes)
    }
    fn commit(&mut self, key: roster::policy::StoreKey) -> bool {
        self.store.commit(key)
    }
}

/// The founder's next root over what `roster` holds, following the one it
/// holds: signed, and taken.
fn next_root(roster: &mut roster::roster::Roster, founder: &identity::NodeIdentity) -> Vec<u8> {
    let state = roster.state().unwrap();
    let heads = roster.heads();
    let depths =
        heads.iter().map(|head| roster.dag().depth(roster.dag().position(head).unwrap())).collect();
    let held = roster.snapshot().unwrap().body().clone();
    let held_state = roster.held_root_state().unwrap();
    let body = roster::snapshot::Snapshot::over(
        &state,
        roster::snapshot::Covering { heads, depths },
        founder.signing_key().key_id(),
        Some((&held, &held_state)),
    )
    .unwrap();
    let root = roster::snapshot::sign_snapshot(&body, founder.signer()).unwrap();
    assert!(roster.offer_snapshot(&root).is_accepted());
    root
}

/// **A peer whose proof rests on a root three roots ahead, each of 860
/// changes (some 29 KB), is accepted once the board caught up in pieces**
/// (`light-streaming` 3.2): `BEHIND`, the roots named in `ROOTS`, each read
/// with `ASK` and `PIECE`, and no message to the board larger than it said it
/// takes. 860: three acts on every board fit a roster's 3,584 operations
/// without compacting, which costs a debug build minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_board_catches_up_three_roots_of_hundreds_of_changes_in_pieces() {
    let relay = TestRelay::start().await;
    let boards: Vec<identity::NodeIdentity> =
        (0..860).map(|_| identity::NodeIdentity::generate().unwrap()).collect();
    let specs: Vec<roster::types::OperationBody> = boards
        .iter()
        .enumerate()
        .map(|(n, board)| {
            let spec = board.device_spec(format!("board-{n}"), roster::types::Role::Member, vec![]);
            roster::types::OperationBody::AddDevice(spec.unwrap())
        })
        .collect();
    let (network, mut roster) = Network::keeping(Some(&relay.written()), &|_, _| specs.clone());
    let network_id = network.state.network;

    // Three acts, each renaming every board, each followed by its root.
    let mut seq = 10_000_u64;
    let mut latest = Vec::new();
    for act in 0..3 {
        for (n, board) in boards.iter().enumerate() {
            seq += 1;
            let core = roster::types::OperationCore::new(
                seq,
                network.founder.signing_key().algorithm(),
                roster::types::OperationBody::Rename {
                    device: board.device_id(),
                    name: format!("b{act}-{n}"),
                },
                roster.heads(),
                network.founder.signing_key().key_id(),
                network_id,
            )
            .unwrap();
            let bytes = roster::sign::sign_operation(&core, network.founder.signer()).unwrap();
            let admission = roster.offer_bytes(&bytes);
            assert!(admission.is_accepted(), "{admission:?}");
        }
        latest = next_root(&mut roster, &network.founder);
    }
    assert!(latest.len() > 28 * 1_024, "a root of {} bytes", latest.len());

    // The full member, on the newest root, serving the roots by name and in
    // pieces, as the daemon does.
    let full = ConvessoTransport::bind(&network.founder, roster.state().unwrap()).await.unwrap();
    let shown = roster.evidence_for(&network.founder.device_id()).unwrap().shown().unwrap();
    full.update_evidence(shown.to_bytes());
    let roster = std::sync::Arc::new(roster);
    let (after, pieces) = (std::sync::Arc::clone(&roster), std::sync::Arc::clone(&roster));
    full.serve_roots(transport::session::RootsServed {
        after: std::sync::Arc::new(move |since: [u8; 32], room: usize, _version: u8| {
            let names: Vec<light_node::lookup::Named> = after
                .roots_named_after(&since)
                .into_iter()
                .map(|(root, stream)| light_node::lookup::Named { root, stream })
                .collect();
            let answer = light_node::lookup::encode_named(&names, room);
            Box::pin(async move { answer })
        }),
        piece: std::sync::Arc::new(move |stream: [u8; 32], at: u32, room: usize| {
            let piece = pieces.root_piece(&stream, at as usize, room).unwrap_or_default();
            Box::pin(async move { piece })
        }),
    });
    tokio::time::timeout(PATIENCE, full.online()).await.unwrap();

    let mut board = Board::on(&network, &relay).await;
    board.engine = Engine::new(board.engine.into_member()).with_head_room(6 * 1_024);
    board.sessions.dial(43, key_of(&full));
    let (opened, accepted) = tokio::join!(
        board.until(|output| matches!(output, Output::Opened { .. })),
        tokio::time::timeout(PATIENCE, full.accept()),
    );
    accepted.unwrap().unwrap();
    assert_eq!(opened, Output::Opened { id: 43, device: network.founder.device_id() });
    assert_eq!(
        board.engine.member().current(),
        Some(shown.against),
        "caught up to the root the peer's proof rests on"
    );
}
