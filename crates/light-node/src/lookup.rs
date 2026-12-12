//! Finding a member by name or address, for a device holding no roster.
//!
//! A light member asks; any full member answers with the device's leaf, the
//! proof of it and the hash of the root they rest on (`Shown`), or with
//! nothing. The asker believes the answer only if it holds up on its own: the
//! proof leads to a root it believes, and the leaf is the one the question
//! named. So any member may answer, and none can answer falsely. A root it
//! does not hold yet it catches up to first, from the roots themselves.
//!
//! # On the wire
//!
//! On the session's lookup channel:
//!
//! ```text
//! REQUEST  1 | id: u32 BE | query
//! ANSWER   2 | id: u32 BE | answer         (empty: nothing known)
//! ROOT     3 | state root: 32 | stream: 32 | own (a root published, by its name)
//!
//! own = the receiver's `Shown` against that root, or nothing
//!
//! query = 1 | name (UTF-8)  /  2 | IPv6 (16 bytes)  /  3 | IPv4 (4 bytes)
//!       / 4 | root (32 bytes)  /  5 | device id (32 bytes)
//!       / 6 | policy piece (below)  /  7 | stream (32 bytes) | at: u32 BE
//! ```
//!
//! The fourth asks for the roots taken after one: the chain a light member
//! that missed some needs. Its answer names them, oldest first, each by its
//! state root and the id of its stream (`roster::stream`), 64 bytes each
//! ([`Named`]); the seventh asks for a root's stream from `at` on, and is
//! answered with as much of it as fits the asker's frame, or nothing where the
//! root is no longer held. A root a light member reads is never carried whole
//! (`light-streaming`).
//!
//! The fifth asks what the light member with that id stands on: the network's
//! parameters, with the root of the devices' tree beside them — the two make
//! the state root, which the asker holds signed — and the full members it may
//! turn to, as `seeking::handed` chooses them, each as `Shown`. Its answer is
//! the devices' root (32 bytes), the parameters preceded by their length as a
//! big-endian `u32`, then each full member preceded by its length as a
//! big-endian `u32`, as many as fit the asker's frame.
//!
//! A peer of the session protocol's version 4 is answered as that version was:
//! roots whole, and evidence carrying its root. That is the full member's
//! choice, by the version the session was opened in.
//!
//! Decoding never panics: anything that is not one of these is refused whole.

use alloc::borrow::ToOwned;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use roster::id::DeviceId;
use roster::leaf::DeviceLeaf;

/// What is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// The member going by this name.
    Name(String),
    /// The member holding this overlay IPv6 address.
    Ipv6(Ipv6Addr),
    /// The member holding this IPv4 address.
    Ipv4(Ipv4Addr),
    /// The roots taken after this one, for a member that missed them.
    RootsAfter([u8; 32]),
    /// What the light member with this id stands on: the parameters, and the
    /// full members it may turn to. With the [`Footing::digest`] of the
    /// footing it last took, where it holds one: a footing that has not
    /// changed is answered with that digest alone.
    Footing(DeviceId, Option<[u8; 32]>),
    /// A piece of the policy leaf of `group`, under the policy `root`: its
    /// head where `from` is `None`, else its entries from that one on
    /// (`access-control` D16). Answered as a [`PolicyAnswer`].
    Policy {
        /// The policy root the light member holds.
        root: [u8; 32],
        /// The destination whose leaf is asked.
        group: String,
        /// The first entry asked, or `None` for the head.
        from: Option<u16>,
    },
    /// The stream of the root it names, from `at` on (`roster::stream`):
    /// answered with as much as fits, or nothing where the root is not held.
    Root {
        /// The stream's id.
        stream: [u8; 32],
        /// The first byte asked for.
        at: u32,
    },
}

/// A root by its name: its state root, and the id of its stream, which its
/// pieces are asked under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// The state root it signs.
    pub root: [u8; 32],
    /// The id of its stream.
    pub stream: [u8; 32],
}

/// The bytes one [`Named`] takes.
pub const NAMED_LEN: usize = 64;

/// Roots by their names, as many from the oldest as fit in `room` bytes:
/// what `ROOTS` and an answer to [`Query::RootsAfter`] carry in version 5.
#[must_use]
pub fn encode_named(roots: &[Named], room: usize) -> Vec<u8> {
    let many = roots.len().min(room / NAMED_LEN);
    let mut out = Vec::with_capacity(many.saturating_mul(NAMED_LEN));
    for named in roots.iter().take(many) {
        out.extend_from_slice(&named.root);
        out.extend_from_slice(&named.stream);
    }
    out
}

/// Roots by their names, read back; `None` for anything else.
#[must_use]
pub fn decode_named(bytes: &[u8]) -> Option<Vec<Named>> {
    if !bytes.len().is_multiple_of(NAMED_LEN) {
        return None;
    }
    let mut roots = Vec::with_capacity(bytes.len() / NAMED_LEN);
    for chunk in bytes.chunks_exact(NAMED_LEN) {
        let (root, stream) = chunk.split_first_chunk::<32>()?;
        roots.push(Named { root: *root, stream: stream.try_into().ok()? });
    }
    Some(roots)
}

/// A lookup message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A question, with the id its answer will carry.
    Request {
        /// The id.
        id: u32,
        /// What is asked.
        query: Query,
    },
    /// An answer: what was asked for, or nothing.
    Answer {
        /// The id of the question.
        id: u32,
        /// `roster::membership::Shown` bytes for a member, or what else was
        /// asked; empty for nothing.
        evidence: Vec<u8>,
    },
    /// A root a full member took, pushed to a light member by its name: the
    /// light member asks for it in pieces only where it does not hold it.
    Root {
        /// The root's name.
        named: Named,
        /// The light member's own `roster::membership::Shown` against that
        /// root, where the full member holds its state; empty for none
        /// (`light-streaming` D8).
        shown: Vec<u8>,
    },
}

const REQUEST: u8 = 1;
const ANSWER: u8 = 2;
const ROOT: u8 = 3;
const BY_NAME: u8 = 1;
const BY_IPV6: u8 = 2;
const BY_IPV4: u8 = 3;
const ROOTS_AFTER: u8 = 4;
const FOOTING: u8 = 5;
const POLICY: u8 = 6;
const ROOT_PIECE: u8 = 7;

/// `from` in a [`Query::Policy`] asking for the head.
const HEAD: u16 = u16::MAX;

impl Message {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Request { id, query } => {
                out.push(REQUEST);
                out.extend_from_slice(&id.to_be_bytes());
                match query {
                    Query::Name(name) => {
                        out.push(BY_NAME);
                        out.extend_from_slice(name.as_bytes());
                    }
                    Query::Ipv6(address) => {
                        out.push(BY_IPV6);
                        out.extend_from_slice(&address.octets());
                    }
                    Query::Ipv4(address) => {
                        out.push(BY_IPV4);
                        out.extend_from_slice(&address.octets());
                    }
                    Query::RootsAfter(root) => {
                        out.push(ROOTS_AFTER);
                        out.extend_from_slice(root);
                    }
                    Query::Footing(device, held) => {
                        out.push(FOOTING);
                        out.extend_from_slice(device.as_bytes());
                        if let Some(held) = held {
                            out.extend_from_slice(held);
                        }
                    }
                    Query::Policy { root, group, from } => {
                        out.push(POLICY);
                        out.extend_from_slice(root);
                        out.extend_from_slice(&from.unwrap_or(HEAD).to_be_bytes());
                        out.extend_from_slice(group.as_bytes());
                    }
                    Query::Root { stream, at } => {
                        out.push(ROOT_PIECE);
                        out.extend_from_slice(stream);
                        out.extend_from_slice(&at.to_be_bytes());
                    }
                }
            }
            Self::Root { named, shown } => {
                out.push(ROOT);
                out.extend_from_slice(&named.root);
                out.extend_from_slice(&named.stream);
                out.extend_from_slice(shown);
            }
            Self::Answer { id, evidence } => {
                out.push(ANSWER);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(evidence);
            }
        }
        out
    }

    /// Reads a message, or `None` for anything that is not one.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, rest) = bytes.split_first()?;
        if kind == ROOT {
            let (named, shown) = rest.split_at_checked(NAMED_LEN)?;
            let [named] = decode_named(named)?.try_into().ok()?;
            return Some(Self::Root { named, shown: shown.to_vec() });
        }
        let (id, rest) = rest.split_at_checked(4)?;
        let id = u32::from_be_bytes(id.try_into().ok()?);
        match kind {
            REQUEST => {
                let (&by, value) = rest.split_first()?;
                let query = match by {
                    BY_NAME => {
                        let name = core::str::from_utf8(value).ok()?;
                        if name.is_empty() || name.len() > roster::limits::MAX_NAME_LEN {
                            return None;
                        }
                        Query::Name(name.to_owned())
                    }
                    BY_IPV6 => Query::Ipv6(Ipv6Addr::from(<[u8; 16]>::try_from(value).ok()?)),
                    BY_IPV4 => Query::Ipv4(Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?)),
                    ROOTS_AFTER => Query::RootsAfter(<[u8; 32]>::try_from(value).ok()?),
                    FOOTING => {
                        let (device, held) = value.split_at_checked(32)?;
                        let device = DeviceId::from_bytes(<[u8; 32]>::try_from(device).ok()?);
                        let held = match held.len() {
                            0 => None,
                            _ => Some(<[u8; 32]>::try_from(held).ok()?),
                        };
                        Query::Footing(device, held)
                    }
                    POLICY => {
                        let (root, rest) = value.split_first_chunk::<32>()?;
                        let (from, group) = rest.split_first_chunk::<2>()?;
                        let group = core::str::from_utf8(group).ok()?;
                        if group.is_empty() || group.len() > roster::limits::MAX_GROUP_LEN {
                            return None;
                        }
                        let from = match u16::from_be_bytes(*from) {
                            HEAD => None,
                            from => Some(from),
                        };
                        Query::Policy { root: *root, group: group.to_owned(), from }
                    }
                    ROOT_PIECE => {
                        let (stream, at) = value.split_first_chunk::<32>()?;
                        let at: [u8; 4] = at.try_into().ok()?;
                        Query::Root { stream: *stream, at: u32::from_be_bytes(at) }
                    }
                    _ => return None,
                };
                Some(Self::Request { id, query })
            }
            ANSWER => Some(Self::Answer { id, evidence: rest.to_vec() }),
            _ => None,
        }
    }
}

/// The most bytes of whole roots a lookup answer carries, to a peer of the
/// session protocol's version 4: within the least frame that version assumed
/// every end takes (72 KiB) with the frame's, the channel's and the answer's
/// headers beside them, and room for a root of the largest size. A member that
/// missed more takes what came, and asks again from there.
pub const MAX_ROOTS_ANSWER: usize = 70 * 1_024;

/// The bytes in front of an answer's own bytes on a session: the payload
/// frame's header, the channel, and the answer's kind and id.
pub const ANSWER_HEADER: usize = transport_wire::frame::PAYLOAD_HEADER + 1 + 5;

/// The most bytes an answer to a peer taking frames of `frame` bytes carries.
#[must_use]
pub const fn answer_room(frame: usize) -> usize {
    frame.saturating_sub(ANSWER_HEADER)
}

const _: () = assert!(
    MAX_ROOTS_ANSWER >= roster::limits::MAX_SNAPSHOT_SIZE + 4,
    "a root of the largest size fits one answer"
);

/// Roots, as an answer carries them.
#[must_use]
pub fn encode_roots(roots: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for root in roots {
        out.extend_from_slice(&u32::try_from(root.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(root);
    }
    out
}

/// [`encode_roots`], of as many roots from the oldest as fit in `room` bytes,
/// whole: a light member takes what came, and asks again from there.
#[must_use]
pub fn encode_roots_within(roots: &[Vec<u8>], room: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for root in roots {
        if out.len().saturating_add(4).saturating_add(root.len()) > room {
            break;
        }
        out.extend_from_slice(&u32::try_from(root.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(root);
    }
    out
}

/// Roots, read back from an answer; `None` for anything that is not a list of
/// them.
#[must_use]
pub fn decode_roots(mut bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut roots = Vec::new();
    while !bytes.is_empty() {
        let (length, rest) = bytes.split_at_checked(4)?;
        let length = usize::try_from(u32::from_be_bytes(length.try_into().ok()?)).ok()?;
        if length > roster::limits::MAX_SNAPSHOT_SIZE {
            return None;
        }
        let (root, rest) = rest.split_at_checked(length)?;
        roots.push(root.to_vec());
        bytes = rest;
    }
    Some(roots)
}

/// Whether `leaf` is the member `query` asks for, in a network with these
/// parameters: checked by the asker, from the leaf alone.
#[must_use]
pub fn answers(query: &Query, leaf: &DeviceLeaf, params: &roster::types::NetworkParams) -> bool {
    let device = leaf.record.id;
    match query {
        Query::Name(name) => leaf.record.name.eq_ignore_ascii_case(name),
        Query::Ipv6(address) => tunnel::Prefix::from_parameter(&params.ula)
            .is_ok_and(|prefix| tunnel::address_of(&device, &prefix) == *address),
        // The address its offset names in the network's block; a device given
        // none answers for no IPv4 address.
        Query::Ipv4(address) => leaf
            .settings
            .ipv4
            .and_then(|offset| params.ipv4_range().address_at(offset))
            .is_some_and(|held| Ipv4Addr::from(held) == *address),
        Query::RootsAfter(_) | Query::Footing(..) | Query::Policy { .. } | Query::Root { .. } => {
            false
        }
    }
}

/// What a light member stands on, as a footing answer carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Footing {
    /// The root of the devices' tree under the root the answer rests on.
    pub devices_root: [u8; 32],
    /// The network's parameters under it, as bytes.
    pub params: Vec<u8>,
    /// Each full member handed over: `Shown`, or, to a peer of version 4,
    /// `Evidence`.
    pub fulls: Vec<Vec<u8>>,
}

/// The bytes of entries a [`PolicyAnswer::Entries`] carries at most: with the
/// answer's, the channel's and the frame's headers, within the least message
/// every end takes (`transport_wire::frame::Limits::LEAST`, 2 KiB), so a piece
/// is never put back together from parts.
pub const PIECE_ROOM: usize = 1_536;

/// What a full member answers a [`Query::Policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAnswer {
    /// It stands on another policy root than the one asked under.
    OtherRoot,
    /// The destination has no leaf: nothing opens towards it by it. With the
    /// proof of it (`roster::policy::leaf_absence`), which the asker checks
    /// against the root before believing it.
    NoLeaf(Vec<u8>),
    /// The leaf's head (`roster::policy::leaf_head`).
    Head(Vec<u8>),
    /// Entries from the one asked on (`roster::policy::leaf_entries`).
    Entries(Vec<u8>),
}

const OTHER_ROOT: u8 = 0;
const NO_LEAF: u8 = 1;
const LEAF_HEAD: u8 = 2;
const LEAF_ENTRIES: u8 = 3;

impl PolicyAnswer {
    /// Its bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::OtherRoot => Vec::from([OTHER_ROOT]),
            Self::NoLeaf(bytes) | Self::Head(bytes) | Self::Entries(bytes) => {
                let mut out = Vec::with_capacity(bytes.len().saturating_add(1));
                out.push(match self {
                    Self::NoLeaf(_) => NO_LEAF,
                    Self::Head(_) => LEAF_HEAD,
                    _ => LEAF_ENTRIES,
                });
                out.extend_from_slice(bytes);
                out
            }
        }
    }

    /// Reads one back; `None` for anything else.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, rest) = bytes.split_first()?;
        match kind {
            OTHER_ROOT if rest.is_empty() => Some(Self::OtherRoot),
            // Without its proof, as before 0.8.0, it is no answer.
            NO_LEAF if !rest.is_empty() => Some(Self::NoLeaf(rest.to_vec())),
            LEAF_HEAD => Some(Self::Head(rest.to_vec())),
            LEAF_ENTRIES if !rest.is_empty() => Some(Self::Entries(rest.to_vec())),
            _ => None,
        }
    }
}

/// The context a footing's digest is derived under.
const FOOTING_DIGEST_CONTEXT: &str = "peerfectly footing digest v1";

impl Footing {
    /// What a light member keeps of it, as one hash: the parameters, and the
    /// leaf of each full member handed over. Not the devices' root nor the
    /// proofs, which change with every root: a footing whose digest is the one
    /// a light member last took holds nothing it lacks.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(FOOTING_DIGEST_CONTEXT);
        hasher.update(&u64::try_from(self.params.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(&self.params);
        // By the leaf, whichever form carries it: the same footing has the
        // same digest in either version.
        for full in &self.fulls {
            let leaf =
                roster::membership::Shown::from_bytes(full).map(|shown| shown.leaf).or_else(|_| {
                    roster::membership::Evidence::from_bytes(full).map(|shown| shown.leaf)
                });
            match leaf {
                Ok(leaf) => hasher.update(&leaf.value_hash()),
                Err(_) => hasher.update(&blake3::hash(full).as_bytes()[..]),
            };
        }
        *hasher.finalize().as_bytes()
    }

    /// Its bytes, as an answer carries them.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_within(usize::MAX)
    }

    /// Its bytes in at most `room`, the full members cut to what fits after
    /// the parameters: a light member takes those that came. Empty where the
    /// parameters alone do not fit.
    #[must_use]
    pub fn encode_within(&self, room: usize) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.devices_root);
        out.extend_from_slice(&u32::try_from(self.params.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(&self.params);
        if out.len() > room {
            return Vec::new();
        }
        out.extend_from_slice(&encode_roots_within(&self.fulls, room.saturating_sub(out.len())));
        out
    }

    /// Reads one back; `None` for anything that is not one.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (devices_root, rest) = bytes.split_at_checked(32)?;
        let (length, rest) = rest.split_at_checked(4)?;
        let length = usize::try_from(u32::from_be_bytes(length.try_into().ok()?)).ok()?;
        if length > roster::limits::MAX_SNAPSHOT_SIZE {
            return None;
        }
        let (params, rest) = rest.split_at_checked(length)?;
        let fulls = decode_roots(rest)?;
        Some(Self { devices_root: devices_root.try_into().ok()?, params: params.to_vec(), fulls })
    }
}

/// A footing that stands on another root than the one this member holds: its
/// parameters do not make it. Nothing of it was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtherRoot;

/// Takes what a full member handed over as `footing`: the parameters, and
/// each full member whose leaf and proof hold against the root this member
/// holds. Whether anything this member keeps changed. The policy leaves are
/// asked apart, in pieces ([`Query::Policy`]).
///
/// Nothing is believed on the word of whoever sent it, and nothing is taken
/// of a footing whose parameters do not make the root this member holds
/// (`access-control` D17): the member catches up with the roots first.
///
/// # Errors
///
/// [`OtherRoot`] where the parameters do not make the root this member holds.
pub fn take_footing(
    member: &mut roster::member::LightMember,
    footing: &Footing,
) -> Result<bool, OtherRoot> {
    let params =
        roster::types::NetworkParams::from_bytes(&footing.params).map_err(|_| OtherRoot)?;
    let mut changed = member.take_params(&footing.devices_root, params).map_err(|_| OtherRoot)?;
    for full in &footing.fulls {
        let Ok(shown) = roster::membership::Shown::from_bytes(full) else { continue };
        if shown.leaf.settings.mode != roster::leaf::Mode::Full {
            continue;
        }
        changed |= member.learn_shown(full).is_ok();
    }
    Ok(changed)
}

/// Why an answer was not believed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Nothing was known.
    Unknown,
    /// The leaf is not the member asked for.
    NotAsked,
    /// It rests on a root this member does not hold, which it catches up to
    /// first: the root it holds, to ask the roots after.
    Behind([u8; 32]),
    /// The leaf and proof do not hold.
    NotProved(String),
}

/// Checks an answer to `query` — a leaf, its proof and the hash of the root
/// they rest on — and, where it holds, learns the member.
///
/// # Errors
///
/// When nothing was answered, the leaf is not the one asked for, it rests on a
/// root this member must catch up to first, or it does not hold.
pub fn take_answer(
    member: &mut roster::member::LightMember,
    query: &Query,
    answer: &[u8],
) -> Result<DeviceId, Refusal> {
    if answer.is_empty() {
        return Err(Refusal::Unknown);
    }
    let shown = roster::membership::Shown::from_bytes(answer)
        .map_err(|cause| Refusal::NotProved(cause.to_string()))?;
    if !answers(query, &shown.leaf, member.params()) {
        return Err(Refusal::NotAsked);
    }
    if let Some(current) = member.behind(&shown.against) {
        return Err(Refusal::Behind(current));
    }
    member.learn_shown(answer).map_err(|cause| Refusal::NotProved(cause.to_string()))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn messages_read_back_as_written() {
        for message in [
            Message::Request { id: 7, query: Query::Name("phone".into()) },
            Message::Request { id: 8, query: Query::Ipv6(Ipv6Addr::LOCALHOST) },
            Message::Request { id: 9, query: Query::Ipv4(Ipv4Addr::new(100, 64, 0, 1)) },
            Message::Answer { id: 10, evidence: vec![1, 2, 3] },
            Message::Answer { id: 11, evidence: Vec::new() },
            Message::Request { id: 12, query: Query::RootsAfter([3; 32]) },
            Message::Request { id: 13, query: Query::Root { stream: [4; 32], at: 70_000 } },
            Message::Root { named: Named { root: [5; 32], stream: [6; 32] }, shown: Vec::new() },
            Message::Root { named: Named { root: [7; 32], stream: [8; 32] }, shown: vec![9; 300] },
        ] {
            assert_eq!(Message::decode(&message.encode()), Some(message));
        }
        assert_eq!(Message::decode(&[REQUEST, 0, 0, 0, 1, BY_IPV4, 1, 2]), None);
        assert_eq!(Message::decode(&[ROOT, 1, 2]), None, "a root's name is 64 bytes");
    }

    #[test]
    fn names_read_back_as_written_and_are_cut_to_the_room() {
        let names: Vec<Named> =
            (0..10_u8).map(|n| Named { root: [n; 32], stream: [n ^ 0xff; 32] }).collect();
        assert_eq!(decode_named(&encode_named(&names, usize::MAX)), Some(names.clone()));
        let cut = encode_named(&names, NAMED_LEN * 3 + 10);
        assert_eq!(decode_named(&cut), names.get(..3).map(<[Named]>::to_vec), "the oldest three");
        assert_eq!(decode_named(&[0; 63]), None);
    }

    #[test]
    fn a_footing_is_cut_to_the_room_its_full_members_and_all() {
        let footing =
            Footing { devices_root: [1; 32], params: vec![2; 100], fulls: vec![vec![3; 500]; 4] };
        let whole = footing.encode();
        assert_eq!(Footing::decode(&whole), Some(footing.clone()));
        let cut = footing.encode_within(32 + 4 + 100 + 2 * 504 + 10);
        assert_eq!(Footing::decode(&cut).map(|cut| cut.fulls.len()), Some(2));
        assert!(footing.encode_within(50).is_empty(), "the parameters do not fit");
    }
}
