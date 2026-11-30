//! Proving that one device holds the keys it presented.
//!
//! The channel of an invite proves only the rendezvous key the invite's secret
//! derives: it proves nothing about the **signing** or **transport** key the
//! device presents in its introduction.
//!
//! That gap matters because a device's identity is derived from its signing key.
//! An introduction pairing one device's signing key with an attacker's transport key
//! would have an admin sign an operation binding that identity — and that
//! overlay address — to the attacker. Worse, a roster keeps the **first**
//! admission of a device id and ignores later ones, so the real holder of that
//! signing key could never afterwards be admitted under its own identity. The
//! damage would not be repairable.
//!
//! So the joining device proves each key it presents, and the admitting side
//! verifies those proofs against the keys the introduction carries:
//!
//! - its **transport** key signs the exchange's channel material, so that proof
//!   cannot be gathered on one channel and presented on another;
//! - its **signing** key signs the join's **request**: the invite it answers and
//!   the other two keys it brings ([`request_material`]). That proof is made
//!   once, when the person runs the join, because the key may be one only a
//!   person can unlock, and the exchanges of an asynchronous join happen when
//!   the daemons meet, with nobody there. A copy of it is worth nothing to
//!   anybody else: it names keys whose private halves they do not hold, for one
//!   invite only.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;

use roster::cbor::{Reader, Writer};
use roster::sign::{PublicKey, Signer};

use crate::error::{Error, Result};
use crate::limits;

/// The derivation context for a proof of possession.
///
/// Domain separation, and here it does real work: without it a signature made
/// for some other purpose in this system might serve as this proof, or this
/// proof might serve somewhere else. The joining device is signing bytes chosen
/// by whoever it is talking to, which is exactly the situation domain separation
/// exists for.
pub const DOMAIN_POSSESSION: &str = "peerfectly enrolment possession v1";

/// The derivation context for a join's request, which the signing key proves.
pub const DOMAIN_REQUEST: &str = "peerfectly join request v1";

/// What a joining device's signing key signs: the invite it answers — the
/// network and the rendezvous it waits at — and the transport and attestation
/// keys it brings, so the three keys of one device cannot be paired with
/// another's.
#[must_use]
pub fn request_material(
    network: &roster::id::NetworkId,
    rendezvous: &PublicKey,
    transport: &PublicKey,
    attestation: &PublicKey,
) -> Vec<u8> {
    let mut material = Vec::with_capacity(32 * 4);
    material.extend_from_slice(network.as_bytes());
    material.extend_from_slice(rendezvous.as_bytes());
    material.extend_from_slice(transport.as_bytes());
    material.extend_from_slice(attestation.as_bytes());
    blake3::derive_key(DOMAIN_REQUEST, &material).to_vec()
}

/// A joining device's proof that it holds a key it presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Possession {
    /// The signature over this exchange's derived challenge.
    signature: Vec<u8>,
}

impl Possession {
    /// Signs the challenge `material` derives — a channel's material, or a
    /// request's.
    ///
    /// # Errors
    ///
    /// When the material is empty, or the signer refuses.
    pub fn prove(signer: &dyn Signer, channel: &[u8]) -> Result<Self> {
        let challenge = challenge(channel)?;
        Ok(Self { signature: signer.sign(&challenge)? })
    }

    /// The request a custodian signs to prove possession of `signing`.
    ///
    /// Its bytes are exactly the challenge [`Self::prove`] signs, so a proof made
    /// through it verifies exactly as one signed directly.
    ///
    /// # Errors
    ///
    /// When the channel material is empty.
    #[cfg(feature = "std")]
    pub fn request(
        signing: &PublicKey,
        channel: &[u8],
    ) -> Result<identity::detached::SigningRequest> {
        let challenge = challenge(channel)?;
        Ok(identity::detached::prepare_possession(&challenge, signing))
    }

    /// Proves possession through whichever path the identity's signing key takes.
    ///
    /// A key held in this process signs as [`Self::prove`] does. A key held by a
    /// custodian — a phone's keystore — signs through the detached path, so its
    /// private material never enters this process, and a person declining the
    /// prompt comes back as the custodian's own refusal.
    ///
    /// # Errors
    ///
    /// When the channel material is empty, or the identity's key does not sign.
    #[cfg(feature = "std")]
    pub fn prove_detached(identity: &identity::NodeIdentity, channel: &[u8]) -> Result<Self> {
        let request = Self::request(&identity.signing_key().public_key(), channel)?;
        let signature = identity.sign_request(&request).map_err(Error::NotProved)?;
        Ok(Self { signature })
    }

    /// Checks the proof against the key an introduction named.
    ///
    /// # Errors
    ///
    /// [`Error::PossessionUnproved`] when the signature does not verify, which
    /// is the same answer for a forged proof, a proof for another channel, and a
    /// introduction whose keys belong to two different devices. A caller learns
    /// only that this device must not be admitted, which is all it needs.
    pub fn verify(&self, signing: &PublicKey, channel: &[u8]) -> Result<()> {
        let challenge = challenge(channel)?;
        signing.verify(&challenge, &self.signature).map_err(|_| Error::PossessionUnproved)
    }

    /// The signature, for putting on the wire.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.signature
    }

    /// Takes a proof from the wire.
    ///
    /// Nothing is checked here: a signature is bytes until it is verified
    /// against a key and a channel, and pretending otherwise would invite a
    /// caller to believe this constructor had decided something.
    #[must_use]
    pub fn from_bytes(signature: Vec<u8>) -> Self {
        Self { signature }
    }
}

/// What a joining device signs: this channel, and nothing else.
fn challenge(channel: &[u8]) -> Result<[u8; 32]> {
    if channel.is_empty() {
        return Err(Error::Malformed("a proof of possession needs channel material"));
    }
    Ok(blake3::derive_key(DOMAIN_POSSESSION, channel))
}

/// Field names of the envelope every message travels in, in canonical order.
pub const ENVELOPE_SCHEMA: &[&str] = &["body", "kind"];

/// Field names of the admitting side's delivery.
pub const ADMISSION_SCHEMA: &[&str] = &["kind", "roster", "snapshot"];

/// Field names of the root the invite's anchor signed, sent first.
pub const ANCHOR_SCHEMA: &[&str] = &["kind", "root"];

/// Field names of a part of the base state, in canonical order.
pub const BASE_SCHEMA: &[&str] = &["kind", "root", "pieces"];

/// How many state pieces one [`Message::Base`] carries at most: as many as fit
/// a message, with room for the root beside them.
pub const BASE_PIECES_PER_MESSAGE: usize = 14;

/// Field names of a part of the batches' pieces, in canonical order.
pub const BATCH_SCHEMA: &[&str] = &["kind", "pieces"];

/// How many batch pieces one [`Message::Batch`] carries at most: as many as
/// fit a message, each as large as an operation may be.
pub const BATCH_PIECES_PER_MESSAGE: usize = 120;

/// Field names of the admitting side's statement that the request was received.
pub const RECEIVED_SCHEMA: &[&str] = &["kind"];

/// Field names of the joining device's answer.
pub const OUTCOME_SCHEMA: &[&str] = &["kind", "taken"];

/// The fields of an introduction, in canonical order: a member's and an
/// admin's alike, which differ only in their kind.
pub const INTRODUCE_SCHEMA: &[&str] =
    &["alg", "kind", "name", "sign", "proof", "trans", "attest", "tproof", "conflicts"];

/// Field names of the admitting side's refusal of a request's role.
pub const REFUSED_SCHEMA: &[&str] = &["kind", "word"];

/// Which role an invite makes, said when a request asked for the other one.
///
/// A fixed word, not text: the joining device shows its own sentence for it,
/// so nothing the other side chose is shown to a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mismatch {
    /// The invite makes an admin, and the request was a member's.
    InviteMakesAdmin,
    /// The invite makes a member, and the request was an admin's.
    InviteMakesMember,
}

impl Mismatch {
    /// The word on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InviteMakesAdmin => "invite-makes-admin",
            Self::InviteMakesMember => "invite-makes-member",
        }
    }

    /// The mismatch a word names.
    ///
    /// # Errors
    ///
    /// When it names none: an unknown word is refused, never read as the
    /// nearest one.
    pub fn parse(word: &str) -> Result<Self> {
        match word {
            "invite-makes-admin" => Ok(Self::InviteMakesAdmin),
            "invite-makes-member" => Ok(Self::InviteMakesMember),
            _ => Err(Error::Malformed("a refusal naming a role this version does not know")),
        }
    }
}

/// What an invited device says of itself as the exchange opens: the keys it
/// minted for this network, the name it proposes, and proof that it holds the
/// keys it presents.
///
/// In an invite's exchange the channel authenticates only the rendezvous key,
/// which proves nothing about the device's own keys. So both the signing key,
/// which its identity comes from, and the transport key, which its sessions
/// will be authenticated by, prove themselves over the channel's material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Introduction {
    /// Its signing key: its identity.
    pub signing: PublicKey,
    /// Its transport key: what its sessions are authenticated by.
    pub transport: PublicKey,
    /// Its attestation key.
    pub attestation: PublicKey,
    /// The name it proposes. The inviting admin's record decides.
    pub name: String,
    /// Proof over the channel's material that it holds the signing key.
    pub possession: Possession,
    /// The same, for the transport key.
    pub transport_possession: Possession,
    /// Where the network's IPv4 block, as its invite said it, coincides with
    /// the device's other networks or the subnets it is on, in its own words:
    /// for the admin approving to see, and perhaps move the network. Nothing
    /// proves them, and nothing is decided by them.
    pub conflicts: Vec<String>,
}

impl Introduction {
    /// Checks both proofs: the signing key's over the join's request — the
    /// invite answered, through `network` and `rendezvous` — and the transport
    /// key's over this channel's `material`.
    ///
    /// # Errors
    ///
    /// When either proof does not hold.
    pub fn verify(
        &self,
        material: &[u8],
        network: &roster::id::NetworkId,
        rendezvous: &PublicKey,
    ) -> Result<()> {
        let request = request_material(network, rendezvous, &self.transport, &self.attestation);
        self.possession.verify(&self.signing, &request)?;
        self.transport_possession.verify(&self.transport, material)
    }
}

/// What one side says to the other.
///
/// Four messages, in one order, and each side knows which it expects. A message
/// arriving out of turn is refused rather than acted on: an exchange with no
/// fixed shape is one where an attacker chooses the shape.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// Invited joiner to admitting side: what it is, and proof of it. A device
    /// joining as a member, which keeps no signing key.
    Introduce(Introduction),

    /// The same, from a device joining as an admin, which keeps its signing key
    /// in the custody its platform gives an admin's.
    ///
    /// Its own kind rather than a field in [`Self::Introduce`], so that a
    /// member's request stays what it always was and an admitting side that does
    /// not know this kind refuses it, as it refuses any kind it does not speak,
    /// rather than admit it without checking the role.
    IntroduceAdmin(Introduction),

    /// Admitting side to joiner: the request asked for a role the invite does
    /// not make, and was not kept. The exchange ends here.
    ///
    /// Proves nothing, like [`Self::Received`]: whoever holds the invite can say
    /// it, so a joining device shows it and goes on waiting.
    Refused(Mismatch),

    /// Admitting side to joiner: the request was received and is kept, pending
    /// a person's approval. The exchange ends here; nothing has been signed.
    ///
    /// It carries nothing, and proves nothing: whoever holds the invite can say
    /// it. It only tells the joining device that waiting on is the next thing.
    Received,

    /// Admitting side to joiner, before anything else it delivers: the root the
    /// invite's anchor signed over a state admitting the joiner (F-25).
    ///
    /// **First, so that nothing is taken before something is proved.** A
    /// joining device has no roster to recognise anybody by, and answers
    /// whoever reaches its rendezvous: the relay's operator, anyone who read
    /// the invite. The parts of a base and of batches can only be checked once
    /// they are all in, so taken first they cost a joiner memory for every
    /// stranger who dials it. A root the anchor signed, checked against the
    /// key the invite names, can be checked alone, and before the admission no
    /// such root exists. The same root ends the delivery in
    /// [`Self::Admission`], where it is held against the state it arrives at.
    Anchor {
        /// The signed root, as the anchor signed it.
        root: Vec<u8>,
    },

    /// Admitting side to joiner, before the admission: part of the state the
    /// admitting side's roster rests on, with the root that commits to it.
    ///
    /// Sent only where that roster was compacted, so that its operations no
    /// longer reach back to the genesis, and as many times as the pieces need:
    /// a large network's state does not fit one message. Every part carries the
    /// same root. Nothing in it is believed until the last piece is in and the
    /// state makes the root, and the root's signature checks against its
    /// author in that state.
    Base {
        /// The signed root, as its author signed it.
        root: Vec<u8>,
        /// Pieces of the state, as `roster::transfer::pieces_of` cuts them.
        pieces: Vec<Vec<u8>>,
    },

    /// Admitting side to joiner, before the admission: pieces of the batches
    /// among the operations to come, as many times as they need.
    ///
    /// A batch's operation is only its header; the roster takes it into the
    /// graph once its pieces are in, and whatever follows it — an admission
    /// signed after a batch among them — waits until then. Each piece names its
    /// batch and proves against that batch's header, so nothing here is
    /// believed for having been sent.
    Batch {
        /// Pieces, as `roster::batch::pieces_of` cuts them.
        pieces: Vec<Vec<u8>>,
    },

    /// Admitting side to joiner: the network, after a person confirmed.
    ///
    /// Signed operations, so what they are worth does not depend on this being
    /// the side that sent them.
    Admission {
        /// The operations the joiner must verify before believing any of them.
        operations: Vec<Vec<u8>>,
        /// The network's current snapshot, where the admitting side holds one.
        ///
        /// Optional, and absent has one meaning: the admitting side had none to
        /// send. A joiner that received none is a member with nothing to measure
        /// freshness from — which is the same state a device reaches when it has
        /// been out of touch too long, so the two must not be confused by a
        /// device that simply arrived.
        ///
        /// It is not evidence of anything. Like the operations beside it, it is
        /// signed, and what it is worth is decided by checking it rather than by
        /// who sent it.
        snapshot: Option<Vec<u8>>,
    },

    /// Joiner to admitting side: whether it adopted what arrived.
    ///
    /// A courtesy, so the admitting side can tell a person what happened. It is
    /// not evidence of anything: the admitting side has already signed, and it
    /// must not treat this as the confirmation its own person gave.
    Outcome {
        /// Whether the network was adopted.
        taken: bool,
    },
}

impl Message {
    /// The wire name of this message's kind.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Introduce(_) => "introduce",
            Self::IntroduceAdmin(_) => "introduce-admin",
            Self::Refused(_) => "refused",
            Self::Received => "received",
            Self::Anchor { .. } => "anchor",
            Self::Base { .. } => "base",
            Self::Batch { .. } => "batch",
            Self::Admission { .. } => "admit",
            Self::Outcome { .. } => "outcome",
        }
    }

    /// Writes the canonical bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let body = match self {
            Self::Introduce(introduction) | Self::IntroduceAdmin(introduction) => {
                let mut writer = Writer::new();
                writer.map(9);
                writer.key("alg").str(introduction.signing.algorithm().as_str());
                writer.key("kind").str(self.kind());
                writer.key("name").str(&introduction.name);
                writer.key("sign").bytes(introduction.signing.as_bytes());
                writer.key("proof").bytes(introduction.possession.as_bytes());
                writer.key("trans").bytes(introduction.transport.as_bytes());
                writer.key("attest").bytes(introduction.attestation.as_bytes());
                writer.key("tproof").bytes(introduction.transport_possession.as_bytes());
                writer.key("conflicts").array(introduction.conflicts.len() as u64);
                for conflict in &introduction.conflicts {
                    writer.str(conflict);
                }
                writer.finish()
            }
            Self::Refused(mismatch) => {
                let mut writer = Writer::new();
                writer.map(2);
                writer.key("kind").str("refused");
                writer.key("word").str(mismatch.as_str());
                writer.finish()
            }
            Self::Received => {
                let mut writer = Writer::new();
                writer.map(1);
                writer.key("kind").str("received");
                writer.finish()
            }
            Self::Anchor { root } => {
                let mut writer = Writer::new();
                writer.map(2);
                writer.key("kind").str("anchor");
                writer.key("root").bytes(root);
                writer.finish()
            }
            Self::Base { root, pieces } => {
                let mut writer = Writer::new();
                writer.map(3);
                writer.key("kind").str("base");
                writer.key("root").bytes(root);
                writer.key("pieces").array(pieces.len() as u64);
                for piece in pieces {
                    writer.bytes(piece);
                }
                writer.finish()
            }
            Self::Batch { pieces } => {
                let mut writer = Writer::new();
                writer.map(2);
                writer.key("kind").str("batch");
                writer.key("pieces").array(pieces.len() as u64);
                for piece in pieces {
                    writer.bytes(piece);
                }
                writer.finish()
            }
            Self::Admission { operations, snapshot } => {
                let mut writer = Writer::new();
                // Absence has one spelling: the key is not written. A null would
                // be a second way to say the same thing, and two spellings of one
                // fact are two things for implementations to disagree about.
                writer.map(if snapshot.is_some() { 3 } else { 2 });
                writer.key("kind").str("admit");
                writer.key("roster").array(operations.len() as u64);
                for operation in operations {
                    writer.bytes(operation);
                }
                if let Some(snapshot) = snapshot {
                    writer.key("snapshot").bytes(snapshot);
                }
                writer.finish()
            }
            Self::Outcome { taken } => {
                let mut writer = Writer::new();
                writer.map(2);
                writer.key("kind").str("outcome");
                writer.key("taken").bool(*taken);
                writer.finish()
            }
        };

        let mut writer = Writer::new();
        writer.map(2);
        writer.key("body").bytes(&body);
        writer.key("kind").str(self.kind());
        writer.finish()
    }

    /// Reads canonical bytes, refusing anything else.
    ///
    /// # Errors
    ///
    /// When the bytes are not exactly one message, when a length exceeds its
    /// bound, or when the envelope's kind does not match the body's — which
    /// would be a message claiming to be one thing and carrying another.
    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() > limits::MAX_EXCHANGE_MESSAGE_SIZE {
            return Err(Error::TooLong {
                field: "exchange message",
                len: input.len(),
                limit: limits::MAX_EXCHANGE_MESSAGE_SIZE,
            });
        }

        let mut reader = Reader::new(input);
        let mut envelope = reader.map(ENVELOPE_SCHEMA)?;
        let body = envelope
            .key("body")?
            .bytes(limits::MAX_EXCHANGE_MESSAGE_SIZE, "message body")?
            .to_vec();
        let stated = envelope.key("kind")?.str(16, "message kind")?.to_owned();
        envelope.finish()?;
        reader.finish()?;

        let message = Self::decode_body(&stated, &body, input.len())?;
        if message.kind() != stated {
            return Err(Error::Malformed("the envelope names a different message than it carries"));
        }
        Ok(message)
    }

    /// Reads one message body, given what the envelope claims it is.
    fn decode_body(kind: &str, body: &[u8], available: usize) -> Result<Self> {
        let mut reader = Reader::new(body);
        match kind {
            "introduce" | "introduce-admin" => {
                let mut map = reader.map(INTRODUCE_SCHEMA)?;
                let algorithm =
                    roster::types::Algorithm::parse(map.key("alg")?.str(16, "algorithm")?)?;
                if map.key("kind")?.str(16, "message kind")? != kind {
                    return Err(Error::Malformed("the body names a different message"));
                }
                let name = map
                    .key("name")?
                    .str(limits::MAX_PROPOSED_NAME_LEN, "proposed name")?
                    .to_owned();
                if name.is_empty() {
                    return Err(Error::Empty("proposed name"));
                }
                let signing = PublicKey::new(
                    algorithm,
                    map.key("sign")?.bytes(algorithm.public_key_len(), "signing key")?.to_vec(),
                )?;
                let proof =
                    map.key("proof")?.bytes(roster::limits::SIGNATURE_LEN, "proof")?.to_vec();
                let ed25519 = roster::types::Algorithm::Ed25519;
                let transport = PublicKey::new(
                    ed25519,
                    map.key("trans")?.bytes(ed25519.public_key_len(), "transport key")?.to_vec(),
                )?;
                let attestation = PublicKey::new(
                    ed25519,
                    map.key("attest")?.bytes(ed25519.public_key_len(), "attestation key")?.to_vec(),
                )?;
                let transport_proof =
                    map.key("tproof")?.bytes(roster::limits::SIGNATURE_LEN, "proof")?.to_vec();
                let reading = map.key("conflicts")?;
                let count = reading.array(limits::MAX_CONFLICTS, "conflicts")?;
                let mut conflicts = Vec::with_capacity(count);
                for _ in 0..count {
                    conflicts.push(reading.str(limits::MAX_CONFLICT_LEN, "conflict")?.to_owned());
                }
                map.finish()?;
                reader.finish()?;
                let introduction = Introduction {
                    signing,
                    transport,
                    attestation,
                    name,
                    possession: Possession::from_bytes(proof),
                    transport_possession: Possession::from_bytes(transport_proof),
                    conflicts,
                };
                Ok(if kind == "introduce" {
                    Self::Introduce(introduction)
                } else {
                    Self::IntroduceAdmin(introduction)
                })
            }
            "refused" => {
                let mut map = reader.map(REFUSED_SCHEMA)?;
                if map.key("kind")?.str(16, "message kind")? != "refused" {
                    return Err(Error::Malformed("the body names a different message"));
                }
                let mismatch = Mismatch::parse(map.key("word")?.str(32, "refusal word")?)?;
                map.finish()?;
                reader.finish()?;
                Ok(Self::Refused(mismatch))
            }
            "received" => {
                let mut map = reader.map(RECEIVED_SCHEMA)?;
                if map.key("kind")?.str(16, "message kind")? != "received" {
                    return Err(Error::Malformed("the body names a different message"));
                }
                map.finish()?;
                reader.finish()?;
                Ok(Self::Received)
            }
            "anchor" => {
                let mut map = reader.map(ANCHOR_SCHEMA)?;
                if map.key("kind")?.str(16, "message kind")? != "anchor" {
                    return Err(Error::Malformed("the body names a different message"));
                }
                let root =
                    map.key("root")?.bytes(roster::limits::MAX_SNAPSHOT_SIZE, "root")?.to_vec();
                map.finish()?;
                reader.finish()?;
                Ok(Self::Anchor { root })
            }
            "base" => {
                let mut map = reader.map(BASE_SCHEMA)?;
                if map.key("kind")?.str(16, "message kind")? != "base" {
                    return Err(Error::Malformed("the body names a different message"));
                }
                let root =
                    map.key("root")?.bytes(roster::limits::MAX_SNAPSHOT_SIZE, "root")?.to_vec();
                let value = map.key("pieces")?;
                let declared = value.array(BASE_PIECES_PER_MESSAGE, "state pieces")?;
                let mut pieces = Vec::new();
                for _ in 0..declared {
                    pieces.push(
                        value.bytes(roster::limits::MAX_STATE_PIECE_SIZE, "state piece")?.to_vec(),
                    );
                }
                map.finish()?;
                reader.finish()?;
                Ok(Self::Base { root, pieces })
            }
            "batch" => {
                let mut map = reader.map(BATCH_SCHEMA)?;
                if map.key("kind")?.str(16, "message kind")? != "batch" {
                    return Err(Error::Malformed("the body names a different message"));
                }
                let value = map.key("pieces")?;
                let declared = value.array(BATCH_PIECES_PER_MESSAGE, "batch pieces")?;
                let mut pieces = Vec::new();
                for _ in 0..declared {
                    pieces.push(
                        value.bytes(roster::limits::MAX_OPERATION_SIZE, "batch piece")?.to_vec(),
                    );
                }
                map.finish()?;
                reader.finish()?;
                Ok(Self::Batch { pieces })
            }
            "admit" => {
                let mut map = reader.map_with_optional(ADMISSION_SCHEMA, &["snapshot"])?;
                if map.key("kind")?.str(16, "message kind")? != "admit" {
                    return Err(Error::Malformed("the body names a different message"));
                }
                let value = map.key("roster")?;
                let declared = value.array(roster::limits::MAX_OPERATIONS, "operations")?;
                // Every operation costs at least one byte, so a count larger
                // than the whole message cannot be honest. Checked before
                // anything is reserved, and nothing is reserved to it anyway.
                if declared > available {
                    return Err(Error::Malformed("more operations declared than could be carried"));
                }
                let mut operations = Vec::new();
                for _ in 0..declared {
                    operations.push(
                        value.bytes(roster::limits::MAX_OPERATION_SIZE, "operation")?.to_vec(),
                    );
                }
                let snapshot = match map.optional_key("snapshot")? {
                    Some(value) => {
                        Some(value.bytes(roster::limits::MAX_OPERATION_SIZE, "snapshot")?.to_vec())
                    }
                    None => None,
                };
                map.finish()?;
                reader.finish()?;
                Ok(Self::Admission { operations, snapshot })
            }
            "outcome" => {
                let mut map = reader.map(OUTCOME_SCHEMA)?;
                if map.key("kind")?.str(16, "message kind")? != "outcome" {
                    return Err(Error::Malformed("the body names a different message"));
                }
                let taken = map.key("taken")?.bool()?;
                map.finish()?;
                reader.finish()?;
                Ok(Self::Outcome { taken })
            }
            _ => Err(Error::Malformed("an exchange message of a kind this version does not speak")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use identity::NodeIdentity;

    use super::*;

    #[test]
    fn a_device_proves_the_key_it_holds() {
        let device = NodeIdentity::generate().expect("generates");
        let channel = b"one exchange";

        let proof = Possession::prove(device.signing_key().signer(), channel).expect("signs");
        proof
            .verify(&device.signing_key().public_key(), channel)
            .expect("the holder's own key verifies");
    }

    /// The attack this exists for: an introduction naming one device's signing
    /// key beside the presenter's own keys.
    #[test]
    fn an_introduction_borrowing_another_devices_key_is_refused() {
        let victim = NodeIdentity::generate().expect("generates");
        let attacker = NodeIdentity::generate().expect("generates");
        let channel = b"the attacker's exchange";

        // The attacker holds its own keys and can sign with them, but the
        // introduction it sends names the victim's signing key.
        let proof = Possession::prove(attacker.signing_key().signer(), channel).expect("signs");

        assert!(matches!(
            proof.verify(&victim.signing_key().public_key(), channel),
            Err(Error::PossessionUnproved)
        ));
    }

    /// A proof is bound to the channel it was made on, so one gathered
    /// elsewhere — or replayed from an earlier exchange — is worthless.
    #[test]
    fn a_proof_does_not_transfer_to_another_exchange() {
        let device = NodeIdentity::generate().expect("generates");
        let proof = Possession::prove(device.signing_key().signer(), b"one").expect("signs");

        assert!(matches!(
            proof.verify(&device.signing_key().public_key(), b"another"),
            Err(Error::PossessionUnproved)
        ));
    }

    /// The transport key is what the channel proves. It must not be able to
    /// stand in for the signing key here.
    #[test]
    fn the_transport_key_does_not_prove_the_signing_key() {
        let device = NodeIdentity::generate().expect("generates");
        let channel = b"one exchange";

        let proof = Possession::prove(device.transport_key().signer(), channel).expect("signs");

        assert!(matches!(
            proof.verify(&device.signing_key().public_key(), channel),
            Err(Error::PossessionUnproved)
        ));
    }

    #[test]
    fn a_forged_proof_is_refused() {
        let device = NodeIdentity::generate().expect("generates");
        let channel = b"one exchange";
        let proof = Possession::from_bytes(vec![0u8; 64]);

        assert!(matches!(
            proof.verify(&device.signing_key().public_key(), channel),
            Err(Error::PossessionUnproved)
        ));
    }

    #[test]
    fn a_proof_needs_channel_material() {
        let device = NodeIdentity::generate().expect("generates");
        assert!(Possession::prove(device.signing_key().signer(), &[]).is_err());
    }

    fn introduce() -> Message {
        let device = NodeIdentity::generate().expect("generates");
        let material = b"one exchange";
        Message::Introduce(Introduction {
            signing: device.signing_key().public_key(),
            transport: device.transport_key().public_key(),
            attestation: device.attestation_key().public_key(),
            name: "laptop".to_owned(),
            possession: Possession::prove(device.signing_key().signer(), material).expect("signs"),
            transport_possession: Possession::prove(device.transport_key().signer(), material)
                .expect("signs"),
            conflicts: vec!["the Wi-Fi here is on 100.83.4.0/24".to_owned()],
        })
    }

    fn messages() -> Vec<Message> {
        vec![
            introduce(),
            Message::Anchor { root: vec![7, 7, 7] },
            Message::Base { root: vec![1], pieces: vec![vec![2, 3]] },
            Message::Batch { pieces: vec![vec![2, 3], Vec::new()] },
            Message::Admission { operations: vec![vec![1, 2, 3], vec![4, 5]], snapshot: None },
            Message::Admission { operations: Vec::new(), snapshot: None },
            // Both spellings of the snapshot field, because absence is a
            // spelling: the key is simply not written.
            Message::Admission {
                operations: vec![vec![1, 2, 3]],
                snapshot: Some(vec![9, 8, 7, 6]),
            },
            Message::Admission { operations: Vec::new(), snapshot: Some(Vec::new()) },
            Message::IntroduceAdmin(fixed_introduction()),
            Message::Refused(Mismatch::InviteMakesAdmin),
            Message::Refused(Mismatch::InviteMakesMember),
            Message::Received,
            Message::Outcome { taken: true },
            Message::Outcome { taken: false },
        ]
    }

    /// An introduction made from fixed keys, so its bytes are the same on every
    /// run: what a member's request is on the wire.
    fn fixed_introduction() -> Introduction {
        let key = |seed| {
            identity::PrivateKey::from_material(roster::types::Algorithm::Ed25519, [seed; 32])
                .expect("valid")
        };
        let device = NodeIdentity::assemble(key(1), key(2), key(3)).expect("three keys");
        let material = b"one exchange";
        Introduction {
            signing: device.signing_key().public_key(),
            transport: device.transport_key().public_key(),
            attestation: device.attestation_key().public_key(),
            name: "laptop".to_owned(),
            possession: Possession::prove(device.signing_key().signer(), material).expect("signs"),
            transport_possession: Possession::prove(device.transport_key().signer(), material)
                .expect("signs"),
            conflicts: vec!["the Wi-Fi here is on 100.83.4.0/24".to_owned()],
        }
    }

    /// A member's `introduce` as it was before admins had a kind of their own,
    /// from [`fixed_introduction`]'s keys.
    const INTRODUCE_BEFORE: &str = "a264626f6479590160a963616c676765643235353139646b696e6469696e74726f64756365646e616d65666c6170746f70647369676e58208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c6570726f6f665840c88078c8847e5dfde3c068f02ba94fbe109cc227bcbc49b5a1fea6d9f5b6a9206439df10ca99c2664e8860869629006cda584d98d98782ed9a17a85039fec709657472616e7358208139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394666174746573745820ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1667470726f6f665840a2c0dfb90b612eee22d7e2d6110cce9694e4b0160062e6899626432425a527aa6c83b5632b19ff74e669d7498ee7a14c53623d25e309c31ba5904525b3574d0269636f6e666c696374738178227468652057692d46692068657265206973206f6e203130302e38332e342e302f3234646b696e6469696e74726f64756365";

    /// **A member's request is what it always was, byte for byte**, so an
    /// admin's daemon from before this change admits new members.
    #[test]
    fn a_members_introduction_is_unchanged_on_the_wire() {
        let bytes = Message::Introduce(fixed_introduction()).encode();
        assert_eq!(INTRODUCE_BEFORE, roster::hex::encode(&bytes));
        let before = roster::hex::decode(INTRODUCE_BEFORE).expect("hex");
        assert_eq!(
            Message::decode(&before).expect("decodes"),
            Message::Introduce(fixed_introduction())
        );
    }

    /// An admin's request is its own kind, with the same fields, and is not
    /// read as a member's.
    #[test]
    fn an_admins_introduction_is_its_own_kind() {
        let admin = Message::IntroduceAdmin(fixed_introduction());
        let bytes = admin.encode();
        assert_ne!(bytes, Message::Introduce(fixed_introduction()).encode());
        assert_eq!(Message::decode(&bytes).expect("decodes"), admin);
    }

    /// A refusal carries one of two fixed words, and nothing else is read.
    #[test]
    fn a_refusal_is_one_of_two_words() {
        for mismatch in [Mismatch::InviteMakesAdmin, Mismatch::InviteMakesMember] {
            assert_eq!(Mismatch::parse(mismatch.as_str()), Ok(mismatch));
        }
        let unknown = {
            let mut body = Writer::new();
            body.map(2);
            body.key("kind").str("refused");
            body.key("word").str("invite-makes-king");
            let body = body.finish();
            let mut writer = Writer::new();
            writer.map(2);
            writer.key("body").bytes(&body);
            writer.key("kind").str("refused");
            writer.finish()
        };
        assert!(Message::decode(&unknown).is_err(), "an unknown word is refused");
    }

    #[test]
    fn every_message_round_trips() {
        for message in messages() {
            let bytes = message.encode();
            let recovered = Message::decode(&bytes).expect("decodes");
            assert_eq!(recovered, message);
            assert_eq!(recovered.encode(), bytes, "one message, one byte sequence");
        }
    }

    /// It says one thing and carries nothing, which is the whole of it: the
    /// admitting side learns that a person compared, and learns it at a moment
    /// rather than by being told a value it already has.
    #[test]
    fn the_acceptance_carries_nothing_but_its_kind() {
        let bytes = Message::Received.encode();
        assert_eq!(Message::decode(&bytes).expect("decodes"), Message::Received);

        // One key in the body, and it is the kind. A field here would be a
        // second source for a value both sides already computed.
        let mut reader = roster::cbor::Reader::new(&bytes);
        let mut envelope = reader.map(ENVELOPE_SCHEMA).expect("an envelope");
        let body =
            envelope.key("body").expect("a body").bytes(256, "body").expect("bytes").to_vec();
        let mut inner = roster::cbor::Reader::new(&body);
        let mut map = inner.map(RECEIVED_SCHEMA).expect("the body's map");
        assert_eq!(map.key("kind").expect("kind").str(16, "kind").expect("text"), "received");
        map.finish().expect("nothing else in it");
    }

    #[test]
    fn the_schemas_are_in_canonical_key_order() {
        for schema in [
            ENVELOPE_SCHEMA,
            ANCHOR_SCHEMA,
            INTRODUCE_SCHEMA,
            RECEIVED_SCHEMA,
            ADMISSION_SCHEMA,
            OUTCOME_SCHEMA,
            BASE_SCHEMA,
            REFUSED_SCHEMA,
        ] {
            assert!(roster::cbor::is_canonical_schema(schema), "{schema:?}");
        }
    }

    /// A message that says it is one thing and carries another is refused. The
    /// alternative is a reader that trusts the label over the contents, which is
    /// how a parser is talked into the wrong branch.
    #[test]
    fn an_envelope_that_lies_about_its_body_is_refused() {
        let mut writer = Writer::new();
        writer.map(2);
        writer.key("body").bytes(&{
            let mut body = Writer::new();
            body.map(2);
            body.key("kind").str("outcome");
            body.key("taken").bool(true);
            body.finish()
        });
        writer.key("kind").str("introduce");
        let lying = writer.finish();

        assert!(Message::decode(&lying).is_err(), "a lie is refused");
    }

    /// The acceptance has one field and no room for another. A body carrying
    /// more is refused rather than read for the part that was expected: a
    /// message with optional extras is a message whose meaning depends on who
    /// wrote it.
    #[test]
    fn an_acceptance_carrying_anything_else_is_refused() {
        let mut body = Writer::new();
        body.map(2);
        body.key("kind").str("received");
        body.key("taken").bool(true);
        let body = body.finish();

        let mut writer = Writer::new();
        writer.map(2);
        writer.key("body").bytes(&body);
        writer.key("kind").str("received");

        assert!(Message::decode(&writer.finish()).is_err());
    }

    /// And an acceptance's body under another kind's envelope, which is the
    /// same lie the test above tells in the other direction.
    #[test]
    fn an_envelope_claiming_an_acceptance_it_does_not_carry_is_refused() {
        let mut writer = Writer::new();
        writer.map(2);
        writer.key("body").bytes(&{
            let mut body = Writer::new();
            body.map(1);
            body.key("kind").str("received");
            body.finish()
        });
        writer.key("kind").str("introduce");

        // Refused on the body, which does not have the shape an introduction needs,
        // rather than on the mismatch that would have been found after it.
        // Either way it never decodes.
        Message::decode(&writer.finish()).expect_err("a lie is refused");
    }

    #[test]
    fn a_message_kind_this_version_does_not_speak_is_refused() {
        let mut writer = Writer::new();
        writer.map(2);
        writer.key("body").bytes(&[0xa0]);
        writer.key("kind").str("negotiate");
        let unknown = writer.finish();

        assert!(matches!(Message::decode(&unknown), Err(Error::Malformed(_))));
    }

    #[test]
    fn trailing_bytes_and_truncation_are_both_refused() {
        let bytes = Message::Outcome { taken: true }.encode();

        let mut extra = bytes.clone();
        extra.push(0x00);
        assert!(Message::decode(&extra).is_err(), "trailing bytes must be refused");

        for cut in 0..bytes.len() {
            let Some(short) = bytes.get(..cut) else { continue };
            assert!(Message::decode(short).is_err(), "a message cut at {cut} was accepted");
        }
    }

    /// A count is checked against what could possibly be carried before
    /// anything is reserved for it, so a peer cannot make this allocate by
    /// claiming a large number.
    #[test]
    fn an_operation_count_larger_than_the_message_is_refused() {
        let mut body = Writer::new();
        body.map(2);
        body.key("kind").str("admit");
        body.key("roster").array(4000);
        let body = body.finish();

        let mut writer = Writer::new();
        writer.map(2);
        writer.key("body").bytes(&body);
        writer.key("kind").str("admit");

        assert!(Message::decode(&writer.finish()).is_err());
    }

    /// The challenge is domain-separated, so what a device signs here cannot be
    /// mistaken for anything it signs elsewhere.
    #[test]
    fn the_challenge_is_not_the_channel_material() {
        let channel = b"one exchange";
        let derived = challenge(channel).expect("derives");
        assert_ne!(derived.as_slice(), channel.as_slice());
        assert_ne!(derived, blake3::derive_key("some other context", channel));
    }

    #[test]
    fn an_introduction_round_trips_and_proves_both_keys() {
        let identity = identity::NodeIdentity::generate().unwrap();
        let material = [5u8; 32];
        let network = roster::id::NetworkId::from_bytes([7; 32]);
        let rendezvous = identity::NodeIdentity::generate().unwrap().transport_key().public_key();
        let request = request_material(
            &network,
            &rendezvous,
            &identity.transport_key().public_key(),
            &identity.attestation_key().public_key(),
        );
        let introduction = Introduction {
            signing: identity.signing_key().public_key(),
            transport: identity.transport_key().public_key(),
            attestation: identity.attestation_key().public_key(),
            name: "sensor".to_owned(),
            possession: Possession::prove(identity.signer(), &request).unwrap(),
            transport_possession: Possession::prove(identity.transport_key().signer(), &material)
                .unwrap(),
            conflicts: Vec::new(),
        };
        let message = Message::Introduce(introduction.clone());
        assert_eq!(Message::decode(&message.encode()).unwrap(), message);
        assert!(introduction.verify(&material, &network, &rendezvous).is_ok());
        assert!(
            introduction.verify(&[6u8; 32], &network, &rendezvous).is_err(),
            "the transport proof over another channel proves nothing"
        );
        let elsewhere = roster::id::NetworkId::from_bytes([8; 32]);
        assert!(
            introduction.verify(&material, &elsewhere, &rendezvous).is_err(),
            "nor does the request, for another invite"
        );

        // A transport key whose holder did not sign is refused, and so is a
        // transport key the signing key's request did not name.
        let other = identity::NodeIdentity::generate().unwrap();
        let borrowed =
            Introduction { transport: other.transport_key().public_key(), ..introduction };
        assert!(borrowed.verify(&material, &network, &rendezvous).is_err());
        assert!(roster::cbor::is_canonical_schema(INTRODUCE_SCHEMA));
    }

    #[test]
    fn a_part_of_the_base_round_trips_and_is_bounded() {
        let message =
            Message::Base { root: vec![1, 2, 3], pieces: vec![vec![4; 10], Vec::new(), vec![5]] };
        assert_eq!(Message::decode(&message.encode()).unwrap(), message);

        let full = Message::Base {
            root: Vec::new(),
            pieces: vec![vec![0; 4]; BASE_PIECES_PER_MESSAGE + 1],
        };
        assert!(Message::decode(&full.encode()).is_err(), "more pieces than a part carries");

        // As many as a part may carry, each as large as a piece may be, fit a
        // message with room for a root.
        let largest = Message::Base {
            root: vec![0; roster::limits::MAX_SNAPSHOT_SIZE],
            pieces: vec![vec![0; roster::limits::MAX_STATE_PIECE_SIZE]; BASE_PIECES_PER_MESSAGE],
        };
        assert!(largest.encode().len() <= limits::MAX_EXCHANGE_MESSAGE_SIZE);
    }

    #[test]
    fn a_part_of_the_batches_is_bounded() {
        let full = Message::Batch { pieces: vec![vec![0; 4]; BATCH_PIECES_PER_MESSAGE + 1] };
        assert!(Message::decode(&full.encode()).is_err(), "more pieces than a part carries");

        let largest = Message::Batch {
            pieces: vec![vec![0; roster::limits::MAX_OPERATION_SIZE]; BATCH_PIECES_PER_MESSAGE],
        };
        assert!(largest.encode().len() <= limits::MAX_EXCHANGE_MESSAGE_SIZE);
    }
}
