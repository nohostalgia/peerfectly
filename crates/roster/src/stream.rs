//! A root as a stream: the bytes of a signed root in an order a member can read
//! and verify as they come, so that a member holding little memory never holds
//! a root whole (`light-streaming` D1).
//!
//! ```text
//! stream  = signature (64) | head length: u16 BE | head | entries
//! head    = the root's body with the entries of `delta` left out
//! entries = the entries of `delta`, in order, 34 bytes each:
//!           a byte string's header (0x58 0x20) and a device id
//! ```
//!
//! The body that was signed is the head up to `delta`'s array header, then the
//! entries, then the rest of the head: the stream carries exactly the signed
//! bytes, in another order. Nothing signed changes, and a full member makes
//! the stream of any root it holds.
//!
//! # Reading
//!
//! The signing key is inside `signer`, after `delta` in the body, so a reader
//! going through the body in order would meet the entries before knowing whose
//! signature to check. The head comes first instead:
//! 1. the head is decoded with every bound and check [`Snapshot::decode`]
//!    makes, and the signature check opened with the key it names
//!    ([`crate::sign::PublicKey::verify_stream`]);
//! 2. the signing input up to the entries is taken: the framed tag and
//!    network, the body's length, the head up to `delta`'s header;
//! 3. each entry, as it comes: checked to be an id, strictly after the one
//!    before, and kept only where it names a device the reader was told to
//!    keep;
//! 4. the rest of the head, then the signature is checked over everything
//!    taken, and the stream's id compared with the one asked for.
//!
//! What a reader holds at once: the head, the piece in hand, and what it keeps.
//! Nothing is adopted before the end, and a stream that fails anywhere leaves
//! nothing behind.
//!
//! # The stream's id
//!
//! A state root may be signed twice, by two admins, so a state root does not
//! name one stream. A stream is named by the BLAKE3 hash of the bytes the
//! signature covers ([`crate::snapshot::snapshot_signing_input`]), which a
//! reader takes anyway: pieces asked under one id cannot make another root.
//!
//! Uses `core` and `alloc` only, so it runs on a microcontroller.

use crate::error::{Error, Result};
use crate::id::{DeviceId, NetworkId};
use crate::limits;
use crate::merkle::Hash;
use crate::prelude::*;
use crate::sign::StreamCheck;
use crate::snapshot::{RawSnapshot, SNAPSHOT_DOMAIN_TAG, Snapshot};

/// The id of a root's stream: the BLAKE3 hash of the bytes its signature
/// covers.
pub type StreamId = [u8; 32];

/// The bytes of one entry of `delta`: a byte string's header and a device id.
pub const ENTRY_LEN: usize = 2 + limits::ID_LEN;

/// The header every entry starts with: a byte string of 32 bytes, canonical.
const ENTRY_HEADER: [u8; 2] = [0x58, 0x20];

/// The bytes in front of the head: the signature and the head's length.
pub const HEAD_FRONT: usize = limits::SIGNATURE_LEN + 2;

/// The bytes a signed root's wire form takes beside its body: the map's
/// header, the two keys, and the signature with its header.
const WIRE_BESIDE_BODY: usize = 1 + 4 + 2 + limits::SIGNATURE_LEN + 5;

/// The bytes a CBOR byte string's header takes for a string of `len` bytes.
const fn string_header(len: usize) -> usize {
    if len < 24 {
        1
    } else if len < 256 {
        2
    } else if len < 65_536 {
        3
    } else {
        5
    }
}

/// How long the wire form of a signed root with a body of `body` bytes is.
const fn wire_len(body: usize) -> usize {
    WIRE_BESIDE_BODY.saturating_add(string_header(body)).saturating_add(body)
}

/// The signing input of a root of `network` with a body of `body_len` bytes,
/// up to the body: the framed tag, the framed network, and the body's length.
fn signing_front(network: &NetworkId, body_len: usize) -> Vec<u8> {
    let tag = SNAPSHOT_DOMAIN_TAG.as_bytes();
    let mut out = Vec::with_capacity(tag.len().saturating_add(limits::ID_LEN).saturating_add(6));
    for component in [tag, network.as_bytes().as_slice()] {
        let len = u16::try_from(component.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(component);
    }
    out.extend_from_slice(&u16::try_from(body_len).unwrap_or(u16::MAX).to_be_bytes());
    out
}

/// The id of the stream of a root of `network` whose body is `body_bytes`.
#[must_use]
pub fn stream_id(network: &NetworkId, body_bytes: &[u8]) -> StreamId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&signing_front(network, body_bytes.len()));
    hasher.update(body_bytes);
    *hasher.finalize().as_bytes()
}

/// A signed root as a stream, for a full member to serve in pieces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootStream {
    /// Its id.
    id: StreamId,
    /// The state root it signs.
    root: Hash,
    /// The stream's bytes.
    bytes: Vec<u8>,
}

impl RootStream {
    /// The stream of a signed root, given as its wire bytes. The signature is
    /// not checked: a full member serves the roots it took, checked then.
    ///
    /// # Errors
    ///
    /// When the bytes are not a signed root.
    pub fn of(signed: &[u8]) -> Result<Self> {
        let raw = RawSnapshot::decode(signed)?;
        let body_bytes = raw.body_bytes();
        let (body, left_out) = Snapshot::decode_parts(body_bytes, true)?;
        let entries_len = left_out.count.saturating_mul(ENTRY_LEN);
        let entries_end = left_out.at.saturating_add(entries_len);
        let (before, rest) =
            body_bytes.split_at_checked(left_out.at).ok_or(Error::UnexpectedEof)?;
        let (entries, after) = rest.split_at_checked(entries_len).ok_or(Error::UnexpectedEof)?;
        debug_assert_eq!(entries_end.saturating_add(after.len()), body_bytes.len());
        let head_len = before.len().saturating_add(after.len());
        let head_len_bytes =
            u16::try_from(head_len).map_err(|_| Error::LimitExceeded("root head"))?.to_be_bytes();
        let mut bytes = Vec::with_capacity(HEAD_FRONT.saturating_add(body_bytes.len()));
        bytes.extend_from_slice(raw.signature());
        bytes.extend_from_slice(&head_len_bytes);
        bytes.extend_from_slice(before);
        bytes.extend_from_slice(after);
        bytes.extend_from_slice(entries);
        Ok(Self { id: stream_id(&body.network, body_bytes), root: body.root, bytes })
    }

    /// Its id.
    #[must_use]
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// The state root the root signs.
    #[must_use]
    pub const fn root(&self) -> Hash {
        self.root
    }

    /// The stream's bytes, whole.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How long the stream is.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether it is empty: never, for a stream made by [`Self::of`].
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// At most `room` bytes of the stream from `at` on: empty from its end on.
    #[must_use]
    pub fn piece(&self, at: usize, room: usize) -> &[u8] {
        let rest = self.bytes.get(at..).unwrap_or(&[]);
        rest.get(..room.min(rest.len())).unwrap_or(rest)
    }
}

/// The signed root a whole stream carries, as the wire bytes a root travels
/// in between full members: the body put back together from the head and the
/// entries, beside the signature. Nothing is verified here: the bytes are
/// those that were signed, and whoever takes them checks them as any root.
///
/// For a computer that read a root whole and needs the root itself (a light
/// member becoming full); a board never holds a root so.
///
/// # Errors
///
/// When the bytes are not a whole stream.
pub fn signed_of(stream: &[u8]) -> Result<Vec<u8>> {
    let (signature, rest) =
        stream.split_first_chunk::<{ limits::SIGNATURE_LEN }>().ok_or(Error::UnexpectedEof)?;
    let (length, rest) = rest.split_first_chunk::<2>().ok_or(Error::UnexpectedEof)?;
    let (head, entries) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(Error::UnexpectedEof)?;
    let (_, left_out) = Snapshot::decode_head(head)?;
    if Some(entries.len()) != left_out.count.checked_mul(ENTRY_LEN) {
        return Err(Error::TrailingData);
    }
    let (before, after) = head.split_at_checked(left_out.at).ok_or(Error::UnexpectedEof)?;
    let mut body = Vec::with_capacity(head.len().saturating_add(entries.len()));
    body.extend_from_slice(before);
    body.extend_from_slice(entries);
    body.extend_from_slice(after);
    Ok(crate::snapshot::assemble_snapshot(&body, signature))
}

/// A root read from its stream: the signature verified over every byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRoot {
    /// The root, its `delta` holding only the entries of the devices kept.
    pub root: Snapshot,
    /// The devices its `delta` was kept for, where it left any entry out;
    /// `None` where it is whole.
    pub covered: Option<Vec<DeviceId>>,
    /// The stream's id.
    pub stream: StreamId,
}

/// How far a reader got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// More of the stream is needed, from [`RootReader::taken`] on.
    More,
    /// The stream is read and its signature verified: [`RootReader::finish`].
    Done,
}

/// Reads a root's stream in pieces of any size, holding no more than its
/// head, the piece in hand, and the entries it keeps.
#[derive(Debug)]
pub struct RootReader {
    /// The stream asked for, where it was asked by its id.
    expected: Option<StreamId>,
    /// The devices whose entries are kept: sorted, without repeats.
    keep: Vec<DeviceId>,
    /// The most bytes a head may take, its front included.
    room: usize,
    /// How many bytes of the stream were taken.
    taken: usize,
    /// Where it stands.
    phase: Phase,
}

/// Where a reader stands.
#[derive(Debug)]
enum Phase {
    /// The head's bytes so far, its front included.
    Head(Vec<u8>),
    /// The head read: the entries coming.
    Entries(Box<Reading>),
    /// Read and verified.
    Done(Box<ReadRoot>),
    /// Refused: nothing more is taken.
    Refused,
}

/// A root whose head is read, its entries coming.
#[derive(Debug)]
struct Reading {
    /// The root, its `delta` empty.
    head: Snapshot,
    /// The body's bytes after the entries.
    after: Vec<u8>,
    /// The signature's check, over everything taken.
    check: StreamCheck,
    /// The stream's id, over the same.
    hasher: blake3::Hasher,
    /// How many entries the body says there are.
    count: usize,
    /// How many came.
    seen: usize,
    /// The entry being put together, and how much of it came.
    entry: [u8; ENTRY_LEN],
    filled: usize,
    /// The last entry, which the next must follow.
    last: Option<DeviceId>,
    /// The entries kept.
    kept: Vec<DeviceId>,
    /// Whether any entry was left out.
    left_out: bool,
}

impl RootReader {
    /// A reader of the stream `expected`, where it is asked by its id,
    /// keeping the entries that name one of `keep`, and taking a head of at
    /// most `room` bytes, its front included ([`limits::MAX_ROOT_HEAD`] at
    /// most).
    #[must_use]
    pub fn new(expected: Option<StreamId>, mut keep: Vec<DeviceId>, room: usize) -> Self {
        keep.sort_unstable();
        keep.dedup();
        Self {
            expected,
            keep,
            room: room.min(limits::MAX_ROOT_HEAD),
            taken: 0,
            phase: Phase::Head(Vec::new()),
        }
    }

    /// How many bytes of the stream were taken: where the next piece starts.
    #[must_use]
    pub const fn taken(&self) -> usize {
        self.taken
    }

    /// The stream asked for, where it was asked by its id.
    #[must_use]
    pub const fn expected(&self) -> Option<StreamId> {
        self.expected
    }

    /// The root its head states, once read: its `delta` empty, nothing of it
    /// verified yet. For a member to tell, before taking the entries, whether
    /// it wants the root at all.
    #[must_use]
    pub fn head(&self) -> Option<&Snapshot> {
        match &self.phase {
            Phase::Entries(reading) => Some(&reading.head),
            Phase::Done(read) => Some(&read.root),
            Phase::Head(_) | Phase::Refused => None,
        }
    }

    /// Whether the stream was read and verified.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.phase, Phase::Done(_))
    }

    /// Takes the next piece of the stream: the bytes from [`Self::taken`] on.
    ///
    /// # Errors
    ///
    /// When the stream is not one of a root signed by the key it names, or
    /// not the one asked for, or longer than it says; or a head or what it
    /// keeps cannot be held. The reader then takes nothing more.
    pub fn take(&mut self, piece: &[u8]) -> Result<Step> {
        match self.take_inner(piece) {
            Ok(step) => {
                self.taken = self.taken.saturating_add(piece.len());
                Ok(step)
            }
            Err(error) => {
                self.phase = Phase::Refused;
                Err(error)
            }
        }
    }

    /// The root read, once [`Step::Done`].
    #[must_use]
    pub fn finish(self) -> Option<ReadRoot> {
        match self.phase {
            Phase::Done(read) => Some(*read),
            Phase::Head(_) | Phase::Entries(_) | Phase::Refused => None,
        }
    }

    fn take_inner(&mut self, mut piece: &[u8]) -> Result<Step> {
        loop {
            match &mut self.phase {
                Phase::Refused => return Err(Error::SignatureInvalid),
                Phase::Done(_) => {
                    return if piece.is_empty() {
                        Ok(Step::Done)
                    } else {
                        Err(Error::TrailingData)
                    };
                }
                Phase::Head(buffer) => {
                    // The front first, then as much head as it announces.
                    let wanted = wanted_of(buffer);
                    if wanted > self.room {
                        return Err(Error::LimitExceeded("root head"));
                    }
                    let missing = wanted.saturating_sub(buffer.len());
                    let (now, rest) = piece.split_at(missing.min(piece.len()));
                    buffer
                        .try_reserve_exact(now.len())
                        .map_err(|_| Error::LimitExceeded("memory"))?;
                    buffer.extend_from_slice(now);
                    piece = rest;
                    if buffer.len() < wanted {
                        return Ok(Step::More);
                    }
                    if wanted_of(buffer) > wanted {
                        // The front just came whole: the head it announces next.
                        continue;
                    }
                    let head = core::mem::take(buffer);
                    self.phase = self.start(&head)?;
                }
                Phase::Entries(reading) => {
                    piece = reading.take(piece, &self.keep)?;
                    if reading.seen == reading.count && reading.filled == 0 {
                        let Phase::Entries(reading) =
                            core::mem::replace(&mut self.phase, Phase::Refused)
                        else {
                            return Err(Error::SignatureInvalid);
                        };
                        self.phase = Phase::Done(Box::new(reading.end(self.expected, &self.keep)?));
                        continue;
                    }
                    return Ok(Step::More);
                }
            }
        }
    }

    /// The head is whole: decoded, and the signature's check opened.
    fn start(&self, head: &[u8]) -> Result<Phase> {
        let (signature, rest) =
            head.split_first_chunk::<{ limits::SIGNATURE_LEN }>().ok_or(Error::UnexpectedEof)?;
        let body = rest.get(2..).ok_or(Error::UnexpectedEof)?;
        let (root, left_out) = Snapshot::decode_head(body)?;
        let entries_len =
            left_out.count.checked_mul(ENTRY_LEN).ok_or(Error::LimitExceeded("snapshot size"))?;
        let body_len = body.len().saturating_add(entries_len);
        // What the whole root's wire form would be: refused past what a root
        // may be, as `RawSnapshot::decode` refuses it.
        if wire_len(body_len) > limits::MAX_SNAPSHOT_SIZE {
            return Err(Error::LimitExceeded("snapshot size"));
        }
        let (before, after) = body.split_at_checked(left_out.at).ok_or(Error::UnexpectedEof)?;
        let key = root.named_key()?;
        let mut check = key.verify_stream(signature)?;
        let mut hasher = blake3::Hasher::new();
        let front = signing_front(&root.network, body_len);
        for bytes in [front.as_slice(), before] {
            check.update(bytes);
            hasher.update(bytes);
        }
        let mut kept = Vec::new();
        kept.try_reserve_exact(self.keep.len().min(left_out.count))
            .map_err(|_| Error::LimitExceeded("memory"))?;
        let mut rest_of_body = Vec::new();
        rest_of_body.try_reserve_exact(after.len()).map_err(|_| Error::LimitExceeded("memory"))?;
        rest_of_body.extend_from_slice(after);
        Ok(Phase::Entries(Box::new(Reading {
            head: root,
            after: rest_of_body,
            check,
            hasher,
            count: left_out.count,
            seen: 0,
            entry: [0; ENTRY_LEN],
            filled: 0,
            last: None,
            kept,
            left_out: false,
        })))
    }
}

/// How long the head being put together is, its front included: the front
/// alone until the front is whole, then what its length announces.
fn wanted_of(front: &[u8]) -> usize {
    match front.get(limits::SIGNATURE_LEN..HEAD_FRONT) {
        Some(&[high, low]) => {
            HEAD_FRONT.saturating_add(usize::from(u16::from_be_bytes([high, low])))
        }
        _ => HEAD_FRONT,
    }
}

impl Reading {
    /// Takes entries from `piece`, as many as it holds and the body says
    /// there are; what is left of it after the last.
    fn take<'a>(&mut self, mut piece: &'a [u8], keep: &[DeviceId]) -> Result<&'a [u8]> {
        while self.seen < self.count && !piece.is_empty() {
            let slot = self.entry.get_mut(self.filled..).ok_or(Error::UnexpectedEof)?;
            let (now, rest) = piece.split_at(slot.len().min(piece.len()));
            slot.get_mut(..now.len()).ok_or(Error::UnexpectedEof)?.copy_from_slice(now);
            self.filled = self.filled.saturating_add(now.len());
            piece = rest;
            if self.filled < ENTRY_LEN {
                break;
            }
            self.filled = 0;
            self.seen = self.seen.saturating_add(1);
            let (header, id) = self.entry.split_first_chunk::<2>().ok_or(Error::UnexpectedEof)?;
            if *header != ENTRY_HEADER {
                return Err(Error::NonCanonical);
            }
            let device = DeviceId::from_bytes(id.try_into().map_err(|_| Error::IdentifierLength)?);
            if self.last.is_some_and(|last| last >= device) {
                return Err(Error::NonCanonical);
            }
            self.last = Some(device);
            self.check.update(&self.entry);
            self.hasher.update(&self.entry);
            if keep.binary_search(&device).is_ok() {
                self.kept.try_reserve(1).map_err(|_| Error::LimitExceeded("memory"))?;
                self.kept.push(device);
            } else {
                self.left_out = true;
            }
        }
        Ok(piece)
    }

    /// Every entry came: the rest of the body taken, the stream's id compared
    /// with the one asked for, and the signature checked.
    fn end(self, expected: Option<StreamId>, keep: &[DeviceId]) -> Result<ReadRoot> {
        let Self { mut head, after, mut check, mut hasher, kept, left_out, .. } = self;
        check.update(&after);
        hasher.update(&after);
        let stream = *hasher.finalize().as_bytes();
        if expected.is_some_and(|expected| expected != stream) {
            return Err(Error::IdMismatch);
        }
        check.finish()?;
        head.delta = kept;
        let covered = if left_out {
            let mut covered = Vec::new();
            covered.try_reserve_exact(keep.len()).map_err(|_| Error::LimitExceeded("memory"))?;
            covered.extend_from_slice(keep);
            Some(covered)
        } else {
            None
        };
        Ok(ReadRoot { root: head, covered, stream })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_form_beside_a_body_is_counted_right() {
        for body in [0_usize, 23, 24, 255, 256, 65_000] {
            let signature = [0_u8; limits::SIGNATURE_LEN];
            let bytes = alloc::vec![0_u8; body];
            let wire = crate::snapshot::assemble_snapshot(&bytes, &signature);
            assert_eq!(wire.len(), wire_len(body), "a body of {body} bytes");
        }
    }
}
