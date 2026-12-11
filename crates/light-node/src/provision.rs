//! What a board is given over its cable, and the lines it is given in
//! (`scalable-membership` 15.4): shared by the board, the production station
//! and `peerfectly board`, so that both ends read one format.
//!
//! The lines, ASCII, one each way at a time:
//!
//! ```text
//! board    peerfectly-board 2 keys <signing> <transport> <attestation> serial <serial>
//! station  peerfectly-provision 2 <given>
//! station  peerfectly-root 2 <at> <piece>        (as many as the root's stream takes)
//! board    peerfectly-board 2 taken <digest>
//! board    peerfectly-board 2 refused <why, in words>
//! station  peerfectly-forget 2
//! ```
//!
//! Every value is hex. The board's keys are made on the board and never cross
//! the cable; only their public halves do.
//!
//! Version 2: the root the board starts from comes as its stream
//! (`roster::stream`), in pieces of at most [`ROOT_PIECE`] bytes after the
//! provisioning names it, and the board reads it as it would any root, never
//! holding it whole (`light-streaming`). The anchors come as `Shown`. In version
//! 1 the root and every anchor's root came inside one line. A board of version
//! 1 is told apart by its keys line ([`Line::Older`]), and given nothing.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use roster::hex;

/// The version of these lines.
pub const VERSION: &str = "2";

/// The longest line a board reads: what a station gives, in hex, with room.
pub const MAX_LINE: usize = 48 * 1024;

/// The most bytes of the root's stream one line carries.
pub const ROOT_PIECE: usize = 1_024;

/// How many anchors' evidence a station gives a board: as many as a member
/// keeps.
pub const ANCHORS_GIVEN: usize = crate::seeking::ANCHORS_PER_MEMBER;

/// What a station gives a board: everything public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// The relay's convesso address.
    pub relay_key: [u8; 32],
    /// Where the relay is reached: an address, the board resolves no name.
    pub relay: SocketAddr,
    /// The link the board reaches the network over: a WiFi network's name,
    /// empty for a board on a wire.
    pub link: String,
    /// Its passphrase.
    pub passphrase: String,
    /// The id of the stream of the network's root, signed, that the board
    /// starts from: what its lines must make.
    pub stream: [u8; 32],
    /// How long that stream is.
    pub length: u32,
    /// The root of the devices' tree under it.
    pub devices_root: [u8; 32],
    /// The network's parameters under it.
    pub params: Vec<u8>,
    /// The anchors the board will turn to, each its leaf, its proof and the
    /// hash of the root it rests on (`roster::membership::Shown`).
    pub anchors: Vec<Vec<u8>>,
}

/// Writes `bytes` preceded by their length.
fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Reads bytes preceded by their length, and what follows.
fn take(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_at_checked(4)?;
    let length = usize::try_from(u32::from_be_bytes(length.try_into().ok()?)).ok()?;
    rest.split_at_checked(length)
}

impl Given {
    /// Its bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.relay_key);
        match self.relay.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&self.relay.port().to_be_bytes());
        put(&mut out, self.link.as_bytes());
        put(&mut out, self.passphrase.as_bytes());
        out.extend_from_slice(&self.stream);
        out.extend_from_slice(&self.length.to_be_bytes());
        out.extend_from_slice(&self.devices_root);
        put(&mut out, &self.params);
        out.extend_from_slice(&u32::try_from(self.anchors.len()).unwrap_or(u32::MAX).to_be_bytes());
        for anchor in &self.anchors {
            put(&mut out, anchor);
        }
        out
    }

    /// Read back; `None` for anything that is not one. What a board kept of a
    /// provisioning of version 1 reads too, its root dropped: once
    /// provisioned, a board uses its relay, its link and its parameters,
    /// never the root it started from, which it holds by now as its member.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read(bytes, false).or_else(|| Self::read(bytes, true))
    }

    /// Reads one, of version 2, or of version 1 where `first`.
    fn read(bytes: &[u8], first: bool) -> Option<Self> {
        let (relay_key, rest) = bytes.split_at_checked(32)?;
        let (&family, rest) = rest.split_first()?;
        let (ip, rest): (IpAddr, &[u8]) = match family {
            4 => {
                let (ip, rest) = rest.split_at_checked(4)?;
                (Ipv4Addr::from(<[u8; 4]>::try_from(ip).ok()?).into(), rest)
            }
            6 => {
                let (ip, rest) = rest.split_at_checked(16)?;
                (Ipv6Addr::from(<[u8; 16]>::try_from(ip).ok()?).into(), rest)
            }
            _ => return None,
        };
        let (port, rest) = rest.split_at_checked(2)?;
        let port = u16::from_be_bytes(port.try_into().ok()?);
        let (link, rest) = take(rest)?;
        let (passphrase, rest) = take(rest)?;
        let (stream, length, rest) = if first {
            let (_root, rest) = take(rest)?;
            ([0; 32], 0, rest)
        } else {
            let (stream, rest) = rest.split_first_chunk::<32>()?;
            let (length, rest) = rest.split_first_chunk::<4>()?;
            (*stream, u32::from_be_bytes(*length), rest)
        };
        let (devices_root, rest) = rest.split_at_checked(32)?;
        let (params, rest) = take(rest)?;
        let (count, mut rest) = rest.split_at_checked(4)?;
        let count = u32::from_be_bytes(count.try_into().ok()?);
        if usize::try_from(count).ok()? > ANCHORS_GIVEN {
            return None;
        }
        let mut anchors = Vec::new();
        for _ in 0..count {
            let (anchor, after) = take(rest)?;
            anchors.push(anchor.to_vec());
            rest = after;
        }
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            relay_key: relay_key.try_into().ok()?,
            relay: SocketAddr::new(ip, port),
            link: String::from(core::str::from_utf8(link).ok()?),
            passphrase: String::from(core::str::from_utf8(passphrase).ok()?),
            stream,
            length,
            devices_root: devices_root.try_into().ok()?,
            params: params.to_vec(),
            anchors,
        })
    }

    /// The digest a board answers with: what the station checks it took.
    #[must_use]
    pub fn digest(&self) -> [u8; 16] {
        let hash = blake3::hash(&self.to_bytes());
        let mut out = [0_u8; 16];
        if let Some(first) = hash.as_bytes().get(..16) {
            out.copy_from_slice(first);
        }
        out
    }
}

/// A line on the cable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A board's public keys and serial.
    Keys {
        /// Its signing key.
        signing: [u8; 32],
        /// Its transport key.
        transport: [u8; 32],
        /// Its attestation key.
        attestation: [u8; 32],
        /// Its serial.
        serial: Vec<u8>,
        /// The bytes of policy leaves it keeps, where it says (`access-control`
        /// D16): a board from before says nothing, and is taken as keeping
        /// none.
        room: Option<u32>,
    },
    /// What a station gives.
    Provision(Given),
    /// A piece of the root's stream, from byte `at`.
    Root {
        /// Where in the stream it starts.
        at: u32,
        /// Its bytes.
        piece: Vec<u8>,
    },
    /// A board's line of another version: its firmware speaks another cable.
    Older(String),
    /// A board took it: its digest.
    Taken([u8; 16]),
    /// A board refused it, and why.
    Refused(String),
    /// A station tells a board to forget its keys and what it was given.
    Forget,
}

/// A 32-byte value in hex.
fn key(text: &str) -> Option<[u8; 32]> {
    hex::decode(text)?.try_into().ok()
}

impl Line {
    /// Reads a line; `None` for anything that is not one of these.
    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        let mut words = line.split_ascii_whitespace();
        match (words.next()?, words.next()?) {
            ("peerfectly-board", VERSION) => match words.next()? {
                "keys" => {
                    let signing = key(words.next()?)?;
                    let transport = key(words.next()?)?;
                    let attestation = key(words.next()?)?;
                    if words.next()? != "serial" {
                        return None;
                    }
                    let serial = hex::decode(words.next()?)?;
                    let room = match words.next() {
                        None => None,
                        Some("room") => Some(words.next()?.parse::<u32>().ok()?),
                        Some(_) => return None,
                    };
                    if words.next().is_some() {
                        return None;
                    }
                    Some(Self::Keys { signing, transport, attestation, serial, room })
                }
                "taken" => Some(Self::Taken(hex::decode(words.next()?)?.try_into().ok()?)),
                "refused" => {
                    let why: Vec<&str> = words.collect();
                    Some(Self::Refused(why.join(" ")))
                }
                _ => None,
            },
            ("peerfectly-board", other) => Some(Self::Older(String::from(other))),
            ("peerfectly-provision", VERSION) => {
                Some(Self::Provision(Given::from_bytes(&hex::decode(words.next()?)?)?))
            }
            ("peerfectly-root", VERSION) => {
                let at = words.next()?.parse::<u32>().ok()?;
                let piece = hex::decode(words.next()?)?;
                if piece.is_empty() || piece.len() > ROOT_PIECE || words.next().is_some() {
                    return None;
                }
                Some(Self::Root { at, piece })
            }
            ("peerfectly-forget", VERSION) => Some(Self::Forget),
            _ => None,
        }
    }

    /// The line's text, without its end.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Keys { signing, transport, attestation, serial, room } => {
                let mut line = alloc::format!(
                    "peerfectly-board {VERSION} keys {} {} {} serial {}",
                    hex::encode(signing),
                    hex::encode(transport),
                    hex::encode(attestation),
                    hex::encode(serial)
                );
                if let Some(room) = room {
                    line.push_str(&alloc::format!(" room {room}"));
                }
                line
            }
            Self::Provision(given) => {
                alloc::format!("peerfectly-provision {VERSION} {}", hex::encode(&given.to_bytes()))
            }
            Self::Root { at, piece } => {
                alloc::format!("peerfectly-root {VERSION} {at} {}", hex::encode(piece))
            }
            Self::Older(version) => alloc::format!("peerfectly-board {version}"),
            Self::Taken(digest) => {
                alloc::format!("peerfectly-board {VERSION} taken {}", hex::encode(digest))
            }
            Self::Refused(why) => alloc::format!("peerfectly-board {VERSION} refused {why}"),
            Self::Forget => alloc::format!("peerfectly-forget {VERSION}"),
        }
    }
}

/// The lines a station gives a board after the provisioning: the stream of
/// the root, `stream`'s bytes, in pieces of [`ROOT_PIECE`].
#[must_use]
pub fn root_lines(stream: &[u8]) -> Vec<Line> {
    let mut at = 0_u32;
    stream
        .chunks(ROOT_PIECE)
        .map(|piece| {
            let line = Line::Root { at, piece: piece.to_vec() };
            at = at.saturating_add(u32::try_from(piece.len()).unwrap_or(u32::MAX));
            line
        })
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a test reports failure by panicking"
)]
mod tests {
    use super::*;

    fn given() -> Given {
        Given {
            relay_key: [1; 32],
            relay: "192.0.2.1:8443".parse().unwrap(),
            link: String::from("home"),
            passphrase: String::from("secret"),
            stream: [5; 32],
            length: 3_000,
            devices_root: [6; 32],
            params: alloc::vec![7; 40],
            anchors: alloc::vec![alloc::vec![8; 300]],
        }
    }

    #[test]
    fn a_provisioning_and_its_root_lines_read_back_as_written() {
        let given = given();
        let line = Line::Provision(given.clone());
        assert_eq!(Line::parse(&line.text()), Some(line));
        let stream: Vec<u8> = (0..2_500_u32).map(|n| n as u8).collect();
        let lines = root_lines(&stream);
        assert_eq!(lines.len(), 3);
        let mut whole = Vec::new();
        for line in &lines {
            let Some(Line::Root { at, piece }) = Line::parse(&line.text()) else { panic!() };
            assert_eq!(at as usize, whole.len());
            whole.extend_from_slice(&piece);
        }
        assert_eq!(whole, stream);
    }

    /// What a board kept of a provisioning of version 1 reads, its root
    /// dropped: a board brought up to date keeps its relay and its link.
    #[test]
    fn a_provisioning_kept_by_version_1_reads_without_its_root() {
        let given = given();
        let mut first = Vec::new();
        first.extend_from_slice(&given.relay_key);
        first.push(4);
        first.extend_from_slice(&[192, 0, 2, 1]);
        first.extend_from_slice(&8443_u16.to_be_bytes());
        put(&mut first, b"home");
        put(&mut first, b"secret");
        put(&mut first, &[9; 700]);
        first.extend_from_slice(&given.devices_root);
        put(&mut first, &given.params);
        first.extend_from_slice(&1_u32.to_be_bytes());
        put(&mut first, &given.anchors[0]);
        let read = Given::from_bytes(&first).unwrap();
        assert_eq!(
            (read.relay, read.link.as_str(), read.passphrase.as_str()),
            (given.relay, "home", "secret")
        );
        assert_eq!((read.stream, read.length), ([0; 32], 0), "its root's name not kept");
        assert_eq!(Given::from_bytes(&given.to_bytes()), Some(given), "version 2 reads as itself");
    }

    #[test]
    fn a_board_of_another_version_is_told_apart() {
        let older = "peerfectly-board 1 keys 00 00 00 serial 00";
        assert_eq!(Line::parse(older), Some(Line::Older(String::from("1"))));
        assert_eq!(Line::parse("peerfectly-root 2 0 "), None, "a piece is never empty");
    }

    /// A board says the room it keeps for policy leaves at the end of its keys
    /// line; a board from before says nothing, and reads as keeping none
    /// (`access-control` D16).
    #[test]
    fn a_keys_line_says_its_room_or_nothing() {
        let keys = |room| Line::Keys {
            signing: [1; 32],
            transport: [2; 32],
            attestation: [3; 32],
            serial: alloc::vec![9, 9],
            room,
        };
        for room in [None, Some(32_744)] {
            let line = keys(room).text();
            assert_eq!(Line::parse(&line), Some(keys(room)), "{line}");
        }
        let before = keys(None).text();
        assert!(!before.contains("room"), "the line a board always said: {before}");
        assert_eq!(Line::parse(&alloc::format!("{before} room lots")), None);
        assert_eq!(Line::parse(&alloc::format!("{before} room 5 more")), None);
        assert_eq!(Line::parse(&alloc::format!("{before} other 5")), None);
    }
}
