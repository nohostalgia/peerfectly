//! The access policy reaching the gateway, driven through the daemon
//! (`access-control`): what each peer may open towards this device follows the
//! roster, and only what the policy depends on changes it.

#![allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]

mod common;

use std::sync::Arc;

use common::{a_network, node_on, the_founders_words, within};
use daemon::node::Node;
use roster::leaf::{Group, SettingsChange};
use roster::policy::{Entry, PolicyLeaf, Source};
use roster::sign::{Signer, sign_operation};
use roster::types::{OperationBody, OperationCore};
use transport::memory::MemoryFabric;

/// Signs `body` with `author`, after everything `node` holds, and admits it there.
async fn act(node: &Arc<Node>, author: &dyn Signer, body: OperationBody) {
    let state = node.state().await.unwrap();
    let core = OperationCore::new(
        1_800_000_000_000,
        author.algorithm(),
        body,
        node.heads().await,
        author.key_id(),
        state.network,
    )
    .unwrap();
    let bytes = sign_operation(&core, author).unwrap();
    node.admit_without_activating(&bytes).await.unwrap();
}

fn groups(device: roster::id::DeviceId, names: &[&str]) -> OperationBody {
    OperationBody::SetDevice {
        device,
        change: SettingsChange {
            groups: Some(names.iter().map(|name| Group::new(*name).unwrap()).collect()),
            ..SettingsChange::default()
        },
    }
}

fn policy(destination: &str, from: &str, port: &str) -> OperationBody {
    let entry = Entry::new(Source::parse(from).unwrap(), vec![], vec![port.parse().unwrap()]);
    OperationBody::SetPolicy(roster::policy::PolicyChange::one(
        Group::new(destination).unwrap(),
        Some(PolicyLeaf::new(vec![entry.unwrap()]).unwrap()),
    ))
}

#[tokio::test]
async fn what_a_peer_may_open_follows_the_roster_and_nothing_else() {
    let network = a_network();
    let fabric = MemoryFabric::new();
    let founder_scratch = tempfile::tempdir().unwrap();
    let joiner_scratch = tempfile::tempdir().unwrap();
    let both = network.two_devices();
    let founder = node_on(&network.founder, &both, &fabric, &founder_scratch).await;
    let joiner = node_on(&network.joiner, &both, &fabric, &joiner_scratch).await;
    tokio::spawn(Arc::clone(&joiner).accept_forever());
    founder.connect(&network.joiner.transport_key().public_key()).await.unwrap();
    let joiner_device = network.joiner.device_id();
    within("a session", async || founder.has_session(&joiner_device).await).await;

    assert!(founder.allowance_of(&joiner_device).all, "no policy: everything");

    // An admin's settings are the founder's to change (model A).
    let words = the_founders_words();
    act(&founder, words.signer(), groups(network.founder.device_id(), &["role:controller"])).await;
    act(&founder, network.founder.signer(), groups(joiner_device, &["role:sensore"])).await;
    act(&founder, network.founder.signer(), policy("role:controller", "role:sensore", "tcp 1883"))
        .await;
    within("the sensor may open the controller's MQTT port and nothing else", async || {
        let allowed = founder.allowance_of(&joiner_device);
        !allowed.all && allowed.tcp(1883) && !allowed.tcp(22)
    })
    .await;
    let before = founder.allowance_of(&joiner_device);

    // An act the policy does not depend on changes nothing.
    act(
        &founder,
        network.founder.signer(),
        OperationBody::AddDevice(
            network.third.device_spec("c", roster::types::Role::Member, vec![]).unwrap(),
        ),
    )
    .await;
    assert_eq!(founder.allowance_of(&joiner_device), before);

    // The leaf of the founder's group changing does.
    act(&founder, network.founder.signer(), policy("role:controller", "role:sensore", "tcp 8883"))
        .await;
    within("the allowance follows the new leaf", async || {
        let allowed = founder.allowance_of(&joiner_device);
        allowed.tcp(8883) && !allowed.tcp(1883)
    })
    .await;

    // And so does the peer's group.
    act(&founder, network.founder.signer(), groups(joiner_device, &["role:ospite"])).await;
    within("a peer in another group may open nothing", async || {
        founder.allowance_of(&joiner_device).is_nothing()
    })
    .await;
    assert!(founder.has_session(&joiner_device).await, "and the session stays");
}

/// The leaf of `*` letting the admins open anything towards every device.
fn admins_everywhere() -> OperationBody {
    let entry = Entry::new(Source::parse("admin").unwrap(), vec![], vec![]).unwrap();
    OperationBody::SetPolicy(roster::policy::PolicyChange::one(
        Group::everyone(),
        Some(PolicyLeaf::new(vec![entry]).unwrap()),
    ))
}

#[tokio::test]
async fn the_admins_group_follows_the_role_towards_every_device() {
    let network = a_network();
    let fabric = MemoryFabric::new();
    let founder_scratch = tempfile::tempdir().unwrap();
    let joiner_scratch = tempfile::tempdir().unwrap();
    let both = network.two_devices();
    let founder = node_on(&network.founder, &both, &fabric, &founder_scratch).await;
    let joiner = node_on(&network.joiner, &both, &fabric, &joiner_scratch).await;
    tokio::spawn(Arc::clone(&joiner).accept_forever());
    founder.connect(&network.joiner.transport_key().public_key()).await.unwrap();
    let joiner_device = network.joiner.device_id();
    within("a session", async || founder.has_session(&joiner_device).await).await;

    // The founder's device, in no group, is reached only through `*`.
    act(&founder, network.founder.signer(), admins_everywhere()).await;
    within("a member may open nothing towards a device in no group", async || {
        founder.allowance_of(&joiner_device).is_nothing()
    })
    .await;

    // Promoted, the joiner is in `admin` though no act gave it the group.
    let words = the_founders_words();
    act(&founder, words.signer(), OperationBody::Promote { device: joiner_device }).await;
    within("an admin may open everything", async || founder.allowance_of(&joiner_device).all).await;

    // Demoted, it is out again: what only `admin` allowed is gone.
    act(&founder, words.signer(), OperationBody::Demote { device: joiner_device }).await;
    within("a demoted admin may open nothing", async || {
        founder.allowance_of(&joiner_device).is_nothing()
    })
    .await;
    assert!(founder.has_session(&joiner_device).await, "and the session stays");
}
