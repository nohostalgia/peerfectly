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

    board.sessions.dial(41, key_of(&full), 0);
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

    // Larger than the board's messages: it comes in parts, whole.
    let large = vec![9u8; 10_000];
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
    board.sessions.dial(1, key_of(&full), 0);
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
    board.sessions.dial(7, key, 0);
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

/// A board that reaches nobody calls the admin again after each rest, and while
/// a call waits it is woken for that call's deadline, never for the rest it
/// has served: a rest left past was a deadline always due, and on a C3 started
/// with no full member up its loop woke at once round after round, starving
/// the relay link and the tunnel (2026-11-15).
#[tokio::test]
async fn a_board_reaching_nobody_is_never_woken_for_a_time_already_past() {
    use light_node::member::Member;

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
    // Nothing is answered: every call runs to its deadline, rest after rest.
    for _ in 0..20 {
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

    board.sessions.dial(41, key_of(&full), 0);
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
            (None, _) => taking.take(&mut store, Piece::NoLeaf(&destination)).unwrap(),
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
