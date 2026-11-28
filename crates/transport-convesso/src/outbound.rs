//! What waits to be sent, one queue per peer.
//!
//! The readers and the transport hand frames over here rather than send them:
//! a reader never waits on the node to send, since the node may be waiting on
//! it to read (`Out`). Each peer's frames go out in the order they were handed
//! over, by a task of that peer's own.
//!
//! # Why one per peer
//!
//! A reliable message waits while the channel to its peer carries nothing. With
//! one queue for every peer, a peer that stopped answering held up what was
//! owed to every other: a PC whose channel to Home Assistant had stalled
//! (2026-11-27) held back the roster it owed the phone behind it. Each peer's
//! wait is now its own.

use std::collections::HashMap;
use std::sync::Arc;

use convesso_core::identity::{Address, PeerId};
use convesso_tokio::Context;
use tokio::sync::mpsc;

use crate::wire::Wire;

/// Something to send, in order, from a task that may wait.
pub(crate) enum Out {
    /// A frame, as a reliable message.
    Message(Address, Vec<u8>),
    /// A frame back to a peer the node holds keys for.
    Reply(PeerId, Vec<u8>),
    /// The session with a peer, closed.
    Close(PeerId, u16),
}

impl Out {
    /// The peer it is for: whose queue it waits in.
    fn peer(&self) -> PeerId {
        match self {
            Self::Message(address, _) => address.peer_id(),
            Self::Reply(peer, _) | Self::Close(peer, _) => *peer,
        }
    }
}

/// The queues, one per peer written to, each drained by a task of its own.
///
/// A peer's queue lives as long as the transport does: there is one per device
/// of the network this node has sent to, which is as many as there are, and an
/// idle one is a task waiting on an empty channel.
pub(crate) struct Outbound {
    context: Context,
    wire: Arc<Wire>,
    runtime: tokio::runtime::Handle,
    queues: std::sync::Mutex<HashMap<PeerId, mpsc::UnboundedSender<Out>>>,
}

impl Outbound {
    /// Queues for `context`, cutting frames as `wire` says; their tasks run on
    /// the runtime this is made on.
    pub(crate) fn new(context: Context, wire: Arc<Wire>) -> Self {
        Self {
            context,
            wire,
            runtime: tokio::runtime::Handle::current(),
            queues: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Queues `out` behind what waits for its peer, and nothing else.
    pub(crate) fn send(&self, out: Out) {
        let peer = out.peer();
        let Ok(mut queues) = self.queues.lock() else { return };
        let out = match queues.get(&peer) {
            Some(queue) => match queue.send(out) {
                Ok(()) => return,
                // Its task has ended: a new one takes this and what follows.
                Err(mpsc::error::SendError(out)) => out,
            },
            None => out,
        };
        let (queue, queued) = mpsc::unbounded_channel();
        if queue.send(out).is_err() {
            return;
        }
        queues.insert(peer, queue);
        self.runtime.spawn(send_queued(self.context.clone(), Arc::clone(&self.wire), queued));
    }
}

/// Sends what was queued for one peer, in order: each frame cut to what the
/// peer takes.
async fn send_queued(context: Context, wire: Arc<Wire>, mut queued: mpsc::UnboundedReceiver<Out>) {
    while let Some(out) = queued.recv().await {
        match out {
            Out::Message(address, bytes) => {
                let _sending = wire.sending(&address.peer_id()).await;
                for piece in wire.messages(&address.peer_id(), bytes) {
                    if context.send_message(address, piece).await.is_err() {
                        break;
                    }
                }
            }
            Out::Reply(peer, bytes) => {
                let _sending = wire.sending(&peer).await;
                for piece in wire.messages(&peer, bytes) {
                    if context.send_message_to_peer(peer, piece).await.is_err() {
                        break;
                    }
                }
            }
            Out::Close(peer, code) => {
                let _ = context.close(peer, code).await;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use std::time::Duration;

    use convesso_core::identity::Identity;
    use convesso_tokio::{
        Config, ContextEvent, ContextEvents, ContextOptions, Delivery, Node, RelayLocation,
    };
    use identity::NodeIdentity;

    use super::*;
    use crate::fixture::{Network, TestRelay};

    const PATIENCE: Duration = Duration::from_secs(20);

    /// A bare convesso node holding `identity`'s transport key, on `relay`,
    /// reachable there as the transport makes its node.
    async fn node(
        identity: &NodeIdentity,
        relay: &TestRelay,
        options: ContextOptions,
    ) -> (Node, Context, ContextEvents) {
        let seed = identity.transport_key().material().expose();
        let (node, _events) = convesso_tokio::start_with_stream::<crate::frame::Stream, _>(
            Identity::from_ed25519_seed(seed).unwrap(),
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
        let (context, events) = node.context(crate::node::CONTEXT, options).await.unwrap();
        node.set_reachable(true).await.unwrap();
        (node, context, events)
    }

    fn address_of(identity: &NodeIdentity) -> Address {
        let key: [u8; 32] = identity.transport_key().public_key().as_bytes().try_into().unwrap();
        Address::parse(key).unwrap()
    }

    /// The next reliable message `events` delivers, within `within`.
    async fn message(events: &mut ContextEvents, within: Duration) -> Option<Vec<u8>> {
        tokio::time::timeout(within, async {
            while let Some(event) = events.next().await {
                if let ContextEvent::Message { data, .. } = event {
                    return Some(data);
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
    }

    /// **A peer that stops taking what it is sent holds up nobody else**
    /// (2026-11-27): with the channel to it full, what is queued for another
    /// peer still goes, at once. With one queue for every peer it waited
    /// behind, as the roster a PC owed a phone waited behind a stalled channel
    /// to Home Assistant.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_that_stops_taking_holds_up_nobody_else() {
        let relay = TestRelay::start().await;
        let network = Network::on(&relay);
        let (_a_node, a, _a_events) =
            node(&network.founder, &relay, ContextOptions::default()).await;
        // B takes messages into a receiver nobody reads: its channel is granted
        // only the room left there, so A's sends to it come to wait.
        let budget = 16 * 1_024;
        let (_b_node, b, _b_events) = node(
            &network.joiner,
            &relay,
            ContextOptions {
                delivery: Delivery::PerPeer { messages: budget, datagrams: budget },
                max_message: Some(2_048),
                ..ContextOptions::default()
            },
        )
        .await;
        let (_c_node, _c, mut c_events) =
            node(&network.third, &relay, ContextOptions::default()).await;
        let (to_b, to_c) = (address_of(&network.joiner), address_of(&network.third));
        let _unread = b.receiver(address_of(&network.founder).peer_id()).await.unwrap();
        let outbound = Outbound::new(a.clone(), Arc::default());

        // C's channel carrying, once the relay has everyone.
        let opened = tokio::time::timeout(PATIENCE, async {
            loop {
                outbound.send(Out::Message(to_c, b"hello".to_vec()));
                if message(&mut c_events, Duration::from_secs(1)).await.is_some() {
                    return;
                }
            }
        })
        .await;
        assert!(opened.is_ok(), "C's channel opens");
        while message(&mut c_events, Duration::from_millis(300)).await.is_some() {}

        // The channel to B filled, until a send to it waits; then one more for
        // B queued, which the queue's task waits on.
        let full = tokio::time::timeout(PATIENCE, async {
            while tokio::time::timeout(Duration::from_secs(1), a.send_message(to_b, vec![7; 1_000]))
                .await
                .is_ok()
            {}
        })
        .await;
        assert!(full.is_ok(), "the channel to B is full: a send to it waits");
        outbound.send(Out::Message(to_b, vec![7; 1_000]));
        tokio::time::sleep(Duration::from_millis(300)).await;

        outbound.send(Out::Message(to_c, b"through".to_vec()));
        assert_eq!(
            message(&mut c_events, Duration::from_secs(5)).await.as_deref(),
            Some(&b"through"[..]),
            "what is queued for C goes, B full or not"
        );
    }
}
