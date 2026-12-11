//! A root read as a stream (`light-streaming` D1): what a reader takes in
//! pieces is what the whole root, decoded and verified, says, its delta kept
//! for the devices asked; and a stream that is anything else leaves nothing.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test reports failure by panicking"
)]

mod support;

use proptest::prelude::*;
use roster::Error;
use roster::id::{DeviceId, KeyId, NetworkId, OperationId};
use roster::leaf::{DeviceLeaf, DeviceSettings, Group, Mode};
use roster::limits::MAX_ROOT_HEAD;
use roster::membership::MembershipProof;
use roster::merkle::Proof;
use roster::sign::{P256Signer, PublicKey, Signer as _};
use roster::snapshot::{
    Covering, FounderProof, RawSnapshot, RootSigner, Snapshot, sign_snapshot,
    snapshot_signing_input,
};
use roster::state::derive;
use roster::stream::{HEAD_FRONT, ReadRoot, RootReader, RootStream, StreamId, stream_id};
use roster::types::{Algorithm, Capability, DeviceRecord, FounderKeys, KeyEntry, KeyPurpose, Role};
use support::{History, signer};

/// The `n`th device a delta names: spread over the space of ids.
fn changed(n: u32) -> DeviceId {
    DeviceId::from_bytes(*blake3::hash(&n.to_be_bytes()).as_bytes())
}

/// A root signed by admin 1 whose delta names `count` devices, as its wire
/// bytes, or why it could not be signed.
fn root_naming(count: u32) -> roster::Result<Vec<u8>> {
    let mut history = History::new();
    history.genesis("g", 1);
    let dag = history.dag_of(&["g"]);
    let state = derive(&dag).unwrap();
    let head = history.id("g");
    let depth = dag.depth(dag.position(&head).unwrap());
    let admin = state.device_holding(&signer(1).key_id()).unwrap();
    let mut delta: Vec<DeviceId> = (0..count).map(changed).collect();
    delta.sort_unstable();
    let body = Snapshot::new(
        2,
        vec![[7; 32]],
        state.root(),
        Covering { heads: vec![head], depths: vec![depth] },
        delta,
        RootSigner::Device {
            leaf: state.leaf(&admin).unwrap(),
            proof: MembershipProof::of(&state, &admin).unwrap(),
        },
        signer(1).key_id(),
        history.network(),
    )?;
    sign_snapshot(&body, &signer(1))
}

/// The root decoded and verified whole, under the key it names.
fn whole(bytes: &[u8]) -> roster::Result<Snapshot> {
    let raw = RawSnapshot::decode(bytes)?;
    let key = raw.body().named_key()?;
    Ok(raw.verify(&key)?.body().clone())
}

/// What a reader keeping `keep` makes of `stream` in pieces of `piece`.
fn read(
    stream: &[u8],
    expected: Option<StreamId>,
    keep: &[DeviceId],
    piece: usize,
) -> roster::Result<ReadRoot> {
    let mut reader = RootReader::new(expected, keep.to_vec(), MAX_ROOT_HEAD);
    let mut at = 0;
    for chunk in stream.chunks(piece.max(1)) {
        assert_eq!(reader.taken(), at, "the reader says where the next piece starts");
        reader.take(chunk)?;
        at = at.saturating_add(chunk.len());
    }
    reader.finish().ok_or(Error::UnexpectedEof)
}

/// What reading should give: the whole root, its delta kept for `keep`.
fn filtered(root: &Snapshot, keep: &[DeviceId]) -> (Snapshot, Option<Vec<DeviceId>>) {
    let mut kept = root.clone();
    kept.delta.retain(|device| keep.contains(device));
    let covered = (kept.delta.len() < root.delta.len()).then(|| {
        let mut covered = keep.to_vec();
        covered.sort_unstable();
        covered.dedup();
        covered
    });
    (kept, covered)
}

/// The devices kept: every 97th the delta names, one it does not, and
/// admin 1.
fn keep_for(count: u32) -> Vec<DeviceId> {
    let mut keep: Vec<DeviceId> = (0..count).step_by(97).map(changed).collect();
    keep.push(changed(999_999));
    keep.push(support::device_id(1));
    keep
}

/// The most changes a root signed by admin 1 holds: the largest count it is
/// read whole for.
fn most_changes() -> u32 {
    let mut count: u32 = 1_800;
    while root_naming(count.saturating_add(1))
        .is_ok_and(|bytes| RawSnapshot::decode(&bytes).is_ok())
    {
        count = count.saturating_add(1);
    }
    count
}

// ---------------------------------------------------------------------------
// 1.1 The stream
// ---------------------------------------------------------------------------

#[test]
fn the_stream_carries_exactly_the_signed_bytes() {
    for count in [0, 1, 34, 1_000, most_changes()] {
        let bytes = root_naming(count).unwrap();
        let raw = RawSnapshot::decode(&bytes).unwrap();
        let stream = RootStream::of(&bytes).unwrap();
        let s = stream.as_bytes();

        assert_eq!(&s[..64], raw.signature(), "the signature first");
        let head_len = usize::from(u16::from_be_bytes([s[64], s[65]]));
        let head = &s[HEAD_FRONT..HEAD_FRONT + head_len];
        let entries = &s[HEAD_FRONT + head_len..];
        let (_, left_out) = Snapshot::decode_head(head).unwrap();
        assert_eq!(left_out.count, count as usize);
        assert_eq!(entries.len(), left_out.count * 34);

        let mut body = head[..left_out.at].to_vec();
        body.extend_from_slice(entries);
        body.extend_from_slice(&head[left_out.at..]);
        assert_eq!(body, raw.body_bytes(), "{count} changes: the body, put back together");

        let network = raw.body().network;
        let signed = snapshot_signing_input(&network, raw.body_bytes());
        assert_eq!(stream.id(), *blake3::hash(&signed).as_bytes());
        assert_eq!(stream.id(), stream_id(&network, raw.body_bytes()));
        assert_eq!(stream.root(), raw.body().root);
        assert_eq!(stream.piece(0, usize::MAX), s);
        assert_eq!(stream.piece(s.len(), 10), &[] as &[u8]);
        assert_eq!(stream.piece(10, 5), &s[10..15]);
    }
}

/// A full member serves pieces cut from the root it verified, never building
/// the stream: every piece, at every place and of every size, is the same
/// bytes the stream holds there, and its id the stream's.
#[test]
fn a_verified_root_serves_the_pieces_of_its_stream() {
    for count in [0, 1, 34, 1_000] {
        let bytes = root_naming(count).unwrap();
        let raw = RawSnapshot::decode(&bytes).unwrap();
        let signed = raw.verify(&raw.body().named_key().unwrap()).unwrap();
        let stream = RootStream::of(&bytes).unwrap();
        assert_eq!(signed.stream_id(), stream.id(), "{count} changes: the id");
        assert_eq!(signed.stream_len(), stream.len());
        for room in [1, 7, 33, 64, 66, 500, 1_400, 8_192, usize::MAX] {
            let mut at = 0;
            let mut put = Vec::new();
            loop {
                let piece = signed.stream_piece(at, room);
                assert_eq!(piece, stream.piece(at, room), "{count} changes, at {at} by {room}");
                if piece.is_empty() {
                    break;
                }
                at += piece.len();
                put.extend_from_slice(&piece);
            }
            assert_eq!(put, stream.as_bytes(), "{count} changes by {room}: the whole stream");
        }
        assert!(signed.stream_piece(stream.len() + 5, 10).is_empty(), "past its end");
    }
}

#[test]
fn a_whole_stream_gives_back_the_signed_root() {
    for count in [0, 1, 1_000] {
        let bytes = root_naming(count).unwrap();
        let stream = RootStream::of(&bytes).unwrap();
        assert_eq!(roster::stream::signed_of(stream.as_bytes()).unwrap(), bytes, "{count} changes");
        let cut = &stream.as_bytes()[..stream.len() - 1];
        assert!(roster::stream::signed_of(cut).is_err(), "a stream cut short");
    }
}

#[test]
fn a_root_with_every_field_at_its_limit_has_a_head_within_the_bound() {
    let key = |n: u8| KeyEntry {
        alg: Algorithm::P256,
        value: vec![n; 64],
        purpose: KeyPurpose::Attestation,
    };
    let record = DeviceRecord {
        id: DeviceId::from_bytes([1; 32]),
        keys: (0..8).map(key).collect(),
        name: "n".repeat(64),
        role: Role::Admin,
        added_by: OperationId::from_bytes([2; 32]),
        capabilities: (0..16).map(|n| Capability::new(format!("{n:0>128}")).unwrap()).collect(),
    };
    let settings = DeviceSettings {
        mode: Mode::Light,
        groups: (0..16).map(|n| Group::new(format!("{n:0>32}")).unwrap()).collect(),
        ipv4: Some([1, 2, 3, 4]),
        relay: Some([3; 32]),
    };
    let full_proof = || Proof { siblings: vec![Some([4; 32]); 256] };
    let signers = [
        RootSigner::Device {
            leaf: DeviceLeaf { record, settings },
            proof: MembershipProof { devices: full_proof(), parameters: [5; 32] },
        },
        RootSigner::Founder {
            keys: FounderKeys::new([9; 32], [10; 32]).unwrap(),
            proof: FounderProof { devices: [11; 32], parameters: full_proof() },
        },
    ];
    for signer in signers {
        let body = Snapshot {
            generation: u64::MAX,
            previous: (0..32).map(|n| [n; 32]).collect(),
            root: [6; 32],
            depths: vec![u64::MAX; 32],
            heads: (0..32).map(|n| OperationId::from_bytes([n; 32])).collect(),
            delta: Vec::new(),
            signer,
            author: KeyId::from_bytes([7; 32]),
            network: NetworkId::from_bytes([8; 32]),
        };
        let head = HEAD_FRONT + body.encode().len();
        assert!(head <= MAX_ROOT_HEAD, "a head of {head} bytes, over {MAX_ROOT_HEAD}");
    }
}

// ---------------------------------------------------------------------------
// 1.2 The signature, checked as a stream
// ---------------------------------------------------------------------------

/// RFC 8032 §7.1, tests 1 to 3: public key, message, signature.
const RFC_8032: [(&str, &str, &str); 3] = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

/// What the stream check says of `signature` over `message` given in pieces
/// of `piece`.
fn streamed(
    key: &PublicKey,
    signature: &[u8; 64],
    message: &[u8],
    piece: usize,
) -> roster::Result<()> {
    let mut check = key.verify_stream(signature)?;
    for chunk in message.chunks(piece.max(1)) {
        check.update(chunk);
    }
    check.finish()
}

/// The stream check and the whole check agree on `signature` over `message`,
/// whatever the pieces; what they say.
fn agree(key: &PublicKey, signature: &[u8; 64], message: &[u8]) -> roster::Result<()> {
    let said = key.verify(message, signature);
    for piece in [1, 2, 7, 64, usize::MAX] {
        assert_eq!(streamed(key, signature, message, piece), said, "in pieces of {piece}");
    }
    said
}

#[test]
fn the_rfc_8032_vectors_verify_as_a_stream_and_altered_they_do_not() {
    for (public, message, signature) in RFC_8032 {
        let key = PublicKey::new(Algorithm::Ed25519, hex::decode(public).unwrap()).unwrap();
        let message = hex::decode(message).unwrap();
        let signature: [u8; 64] = hex::decode(signature).unwrap().try_into().unwrap();
        assert_eq!(agree(&key, &signature, &message), Ok(()));
        for at in 0..64 {
            let mut altered = signature;
            altered[at] ^= 0x01;
            assert!(agree(&key, &altered, &message).is_err(), "signature byte {at}");
        }
        for at in 0..message.len() {
            let mut altered = message.clone();
            altered[at] ^= 0x01;
            assert!(agree(&key, &signature, &altered).is_err(), "message byte {at}");
        }
        let mut longer = message.clone();
        longer.push(0);
        assert!(agree(&key, &signature, &longer).is_err(), "a byte more");
    }
}

/// A signature whose `R` is the identity, of small order, made by the key's
/// own holder so that the group equation holds: `S = k·a`. Ed25519's stream
/// verifier alone takes it; `verify_strict` does not, and neither does the
/// stream check.
#[test]
fn a_small_order_r_is_refused_as_verify_strict_refuses_it() {
    use curve25519_dalek::scalar::Scalar;
    use sha2::Digest as _;

    let secret = [9_u8; 32];
    let public = ed25519_dalek::SigningKey::from_bytes(&secret).verifying_key();
    let expanded = ed25519_dalek::hazmat::ExpandedSecretKey::from(&secret);
    let message = b"a root";
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    let k = Scalar::from_hash(
        sha2::Sha512::new()
            .chain_update(identity)
            .chain_update(public.to_bytes())
            .chain_update(message),
    );
    let mut signature = [0_u8; 64];
    signature[..32].copy_from_slice(&identity);
    signature[32..].copy_from_slice(&(k * expanded.scalar).to_bytes());

    let mut bare = public.verify_stream(&ed25519_dalek::Signature::from_bytes(&signature)).unwrap();
    bare.update(message);
    assert!(bare.finalize_and_verify().is_ok(), "the bare stream verifier takes it");

    let key = PublicKey::new(Algorithm::Ed25519, public.to_bytes().to_vec()).unwrap();
    assert_eq!(agree(&key, &signature, message), Err(Error::SignatureInvalid));
}

#[test]
fn a_small_order_key_never_becomes_a_key() {
    let mut identity = vec![0_u8; 32];
    identity[0] = 1;
    assert_eq!(PublicKey::new(Algorithm::Ed25519, identity), Err(Error::InvalidKey));
}

/// `S + ℓ` is the same scalar, not reduced: refused both ways.
#[test]
fn a_non_canonical_s_is_refused() {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let (public, message, signature) = RFC_8032[1];
    let key = PublicKey::new(Algorithm::Ed25519, hex::decode(public).unwrap()).unwrap();
    let message = hex::decode(message).unwrap();
    let mut signature: [u8; 64] = hex::decode(signature).unwrap().try_into().unwrap();
    let mut carry = 0_u16;
    for (byte, order) in signature[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + ℓ still fits");
    assert_eq!(agree(&key, &signature, &message), Err(Error::SignatureInvalid));
}

/// P-256: verified as a stream as whole, and its high `s` refused both ways.
#[test]
fn a_p256_signature_verifies_as_a_stream_and_its_high_s_does_not() {
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let signing = P256Signer::from_scalar([0x22; 32]).unwrap();
    let key = signing.public_key();
    let message = b"a root signed by a phone".repeat(40);
    let signature: [u8; 64] = signing.sign(&message).unwrap().try_into().unwrap();
    assert_eq!(agree(&key, &signature, &message), Ok(()));

    let mut high = signature;
    let mut borrow = 0_i16;
    for (byte, order) in high[32..].iter_mut().zip(ORDER).rev() {
        let difference = i16::from(order) - i16::from(*byte) - borrow;
        borrow = i16::from(difference < 0);
        *byte = (difference + 256 * borrow) as u8;
    }
    assert_eq!(agree(&key, &high, &message), Err(Error::SignatureEncoding));

    let mut altered = message.clone();
    altered[500] ^= 0x80;
    assert_eq!(agree(&key, &signature, &altered), Err(Error::SignatureInvalid));
}

// ---------------------------------------------------------------------------
// 1.3 The reader
// ---------------------------------------------------------------------------

#[test]
fn pieces_of_any_size_give_what_the_whole_root_gives_kept_for_the_devices_asked() {
    for count in [0, 1, 2, 33, 1_000, most_changes()] {
        let bytes = root_naming(count).unwrap();
        let root = whole(&bytes).unwrap();
        let stream = RootStream::of(&bytes).unwrap();
        let keep = keep_for(count);
        let (expected, covered) = filtered(&root, &keep);
        for piece in [1, 2, 33, 34, 35, 100, 1_536, usize::MAX] {
            let read = read(stream.as_bytes(), Some(stream.id()), &keep, piece).unwrap();
            assert_eq!(read.root, expected, "{count} changes in pieces of {piece}");
            assert_eq!(read.covered, covered, "{count} changes in pieces of {piece}");
            assert_eq!(read.stream, stream.id());
        }
        // Kept for every device it names: whole.
        let read = read(stream.as_bytes(), None, &root.delta, 512).unwrap();
        assert_eq!((read.root, read.covered), (root.clone(), None));
    }
}

#[test]
fn the_head_is_told_before_the_entries_are_taken() {
    let bytes = root_naming(1_000).unwrap();
    let root = whole(&bytes).unwrap();
    let stream = RootStream::of(&bytes).unwrap();
    let head_len = usize::from(u16::from_be_bytes([stream.as_bytes()[64], stream.as_bytes()[65]]));
    let mut reader = RootReader::new(Some(stream.id()), Vec::new(), MAX_ROOT_HEAD);
    assert_eq!(
        reader.take(&stream.as_bytes()[..HEAD_FRONT + head_len - 1]),
        Ok(roster::stream::Step::More)
    );
    assert!(reader.head().is_none());
    assert_eq!(
        reader.take(&stream.as_bytes()[HEAD_FRONT + head_len - 1..][..1]),
        Ok(roster::stream::Step::More)
    );
    let mut told = root.clone();
    told.delta.clear();
    assert_eq!(reader.head(), Some(&told));
    assert!(!reader.is_done());
}

#[test]
fn the_largest_root_reads_as_decoding_says() {
    let most = most_changes();
    for count in most - 2..=most + 2 {
        let Ok(bytes) = root_naming(count) else { continue };
        let decoded = RawSnapshot::decode(&bytes);
        // The stream of a root too large to decode cannot be made from it:
        // made by hand, it is refused as decoding refuses the root.
        let stream = match RootStream::of(&bytes) {
            Ok(stream) => stream.as_bytes().to_vec(),
            Err(_) => {
                assert!(decoded.is_err());
                continue;
            }
        };
        assert_eq!(read(&stream, None, &[], 1_000).is_ok(), decoded.is_ok(), "{count} changes");
    }
}

#[test]
fn an_altered_byte_in_any_part_of_the_stream_adopts_nothing() {
    let bytes = root_naming(1_000).unwrap();
    let stream = RootStream::of(&bytes).unwrap();
    let s = stream.as_bytes();
    let head_len = usize::from(u16::from_be_bytes([s[64], s[65]]));
    let parts = [
        ("the signature", 3),
        ("the head's length", 65),
        ("the body before the entries", HEAD_FRONT + 2),
        ("delta's header", HEAD_FRONT + 20),
        ("the body after the entries", HEAD_FRONT + head_len - 1),
        ("an entry's header", HEAD_FRONT + head_len + 34 * 7),
        ("an entry's id", HEAD_FRONT + head_len + 34 * 500 + 9),
        ("the last entry", s.len() - 1),
    ];
    for (part, at) in parts {
        for bit in [0x01, 0x80] {
            let mut altered = s.to_vec();
            altered[at] ^= bit;
            assert!(read(&altered, Some(stream.id()), &[], 300).is_err(), "{part}, byte {at}");
            assert!(read(&altered, None, &[], 300).is_err(), "{part}, byte {at}, unnamed");
        }
    }
    // Every byte of a smaller root.
    let small = RootStream::of(&root_naming(3).unwrap()).unwrap();
    for at in 0..small.len() {
        let mut altered = small.as_bytes().to_vec();
        altered[at] ^= 0x04;
        assert!(read(&altered, None, &[], 50).is_err(), "byte {at}");
    }
}

#[test]
fn a_missing_repeated_or_reordered_piece_adopts_nothing() {
    let bytes = root_naming(1_000).unwrap();
    let stream = RootStream::of(&bytes).unwrap();
    let pieces: Vec<&[u8]> = stream.as_bytes().chunks(700).collect();
    let rejoined = |order: &[usize]| -> Vec<u8> {
        order.iter().flat_map(|index| pieces[*index].iter().copied()).collect()
    };
    let every: Vec<usize> = (0..pieces.len()).collect();
    assert!(read(&rejoined(&every), Some(stream.id()), &[], 700).is_ok());
    for index in 0..pieces.len() {
        let mut missing = every.clone();
        missing.remove(index);
        assert!(
            read(&rejoined(&missing), Some(stream.id()), &[], 700).is_err(),
            "piece {index} missing"
        );
        let mut repeated = every.clone();
        repeated.insert(index, index);
        assert!(
            read(&rejoined(&repeated), Some(stream.id()), &[], 700).is_err(),
            "piece {index} twice"
        );
        if index + 1 < pieces.len() {
            let mut swapped = every.clone();
            swapped.swap(index, index + 1);
            assert!(
                read(&rejoined(&swapped), Some(stream.id()), &[], 700).is_err(),
                "pieces {index} swapped"
            );
        }
    }
}

#[test]
fn a_stream_asked_as_another_is_refused() {
    let bytes = root_naming(40).unwrap();
    let stream = RootStream::of(&bytes).unwrap();
    assert_eq!(
        read(stream.as_bytes(), Some([0; 32]), &[], 100).map(|_| ()),
        Err(Error::IdMismatch)
    );
}

#[test]
fn a_head_over_its_bound_is_refused() {
    // A front announcing more head than a reader takes.
    let mut front = vec![0_u8; HEAD_FRONT];
    front[64..66].copy_from_slice(&u16::MAX.to_be_bytes());
    let mut reader = RootReader::new(None, Vec::new(), MAX_ROOT_HEAD);
    assert_eq!(reader.take(&front), Err(Error::LimitExceeded("root head")));
    assert_eq!(reader.take(&[0]), Err(Error::SignatureInvalid), "and nothing more is taken");

    // A real head, over the room a board gives one.
    let stream = RootStream::of(&root_naming(10).unwrap()).unwrap();
    let mut reader = RootReader::new(None, Vec::new(), 200);
    assert_eq!(reader.take(stream.as_bytes()), Err(Error::LimitExceeded("root head")));
    assert!(reader.finish().is_none());
}

#[test]
fn bytes_past_the_stream_are_refused() {
    let stream = RootStream::of(&root_naming(5).unwrap()).unwrap();
    let mut longer = stream.as_bytes().to_vec();
    longer.push(0);
    assert_eq!(read(&longer, None, &[], 1_000).map(|_| ()), Err(Error::TrailingData));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Cut anywhere, a stream reads as it reads whole.
    #[test]
    fn cut_anywhere_a_stream_reads_the_same(cuts in proptest::collection::vec(0_usize..12_000, 0..40)) {
        let bytes = root_naming(300).unwrap();
        let stream = RootStream::of(&bytes).unwrap();
        let keep = keep_for(300);
        let mut cuts: Vec<usize> = cuts.into_iter().filter(|cut| *cut <= stream.len()).collect();
        cuts.sort_unstable();
        let mut reader = RootReader::new(Some(stream.id()), keep.clone(), MAX_ROOT_HEAD);
        let mut at = 0;
        for cut in cuts.into_iter().chain([stream.len()]) {
            reader.take(&stream.as_bytes()[at..cut]).unwrap();
            at = cut;
        }
        let read = reader.finish().unwrap();
        let (expected, covered) = filtered(&whole(&bytes).unwrap(), &keep);
        prop_assert_eq!(read.root, expected);
        prop_assert_eq!(read.covered, covered);
    }
}
