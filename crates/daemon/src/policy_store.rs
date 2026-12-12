//! A computer light member's policy store (`access-control` D16): its compact
//! leaves in memory, and the pieces they came as kept in a file.
//!
//! The file is not believed: at start its pieces are taken again, as from a
//! full member, and used only where every leaf proves against the policy root
//! of the parameters the light member keeps. A file altered, cut short or
//! left by another root gives nothing, and the leaves are fetched again.

use std::path::{Path, PathBuf};

use roster::leaf::Group;
use roster::member::LightMember;
use roster::policy::{COMPUTER_ROOM, MemoryStore, Piece, PolicyStore, StoreKey, Taken, Taking};

/// A piece's kind in the file.
const NO_LEAF: u8 = 0;
const HEAD: u8 = 1;
const ENTRIES: u8 = 2;

/// The store of a light member running on a computer.
#[derive(Debug)]
pub struct FileStore {
    path: PathBuf,
    memory: MemoryStore,
    /// The pieces of the set being written, as the file will hold them.
    pieces: Vec<u8>,
}

impl FileStore {
    /// The store kept at `path` for `member`: the leaves its file holds,
    /// where they prove under the member's parameters; none otherwise.
    #[must_use]
    pub fn open(path: &Path, member: &LightMember) -> Self {
        let mut store = Self {
            path: path.to_path_buf(),
            memory: MemoryStore::new(COMPUTER_ROOM),
            pieces: Vec::new(),
        };
        let Some(key) = member.policy_key() else { return store };
        let Ok(bytes) = std::fs::read(path) else { return store };
        if store.taken_again(key, member.destinations(), &bytes).is_err() {
            store.memory = MemoryStore::new(COMPUTER_ROOM);
            store.pieces.clear();
        }
        store
    }

    /// Takes the file's pieces again, under `key`.
    fn taken_again(
        &mut self,
        key: StoreKey,
        destinations: Vec<Group>,
        bytes: &[u8],
    ) -> Result<(), Taken> {
        let (held, mut rest) = bytes.split_first_chunk::<64>().ok_or(Taken::Unproved)?;
        if StoreKey::from_bytes(held) != key {
            return Err(Taken::Unproved);
        }
        let mut taking = Taking::new(self, key, destinations)?;
        while taking.next_ask().is_some() {
            let (&kind, after) = rest.split_first().ok_or(Taken::Unproved)?;
            let (length, after) = after.split_first_chunk::<4>().ok_or(Taken::Unproved)?;
            let length =
                usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Taken::Unproved)?;
            let (payload, after) = after.split_at_checked(length).ok_or(Taken::Unproved)?;
            rest = after;
            match kind {
                ENTRIES => taking.take(self, Piece::Entries(payload))?,
                NO_LEAF | HEAD => {
                    let (name, head) = payload.split_first_chunk::<2>().ok_or(Taken::Unproved)?;
                    let (name, head) = head
                        .split_at_checked(usize::from(u16::from_be_bytes(*name)))
                        .ok_or(Taken::Unproved)?;
                    let name = std::str::from_utf8(name).map_err(|_| Taken::Unproved)?;
                    let group = Group::destination(name).map_err(|_| Taken::Unproved)?;
                    let piece = if kind == HEAD {
                        Piece::Head(&group, head)
                    } else {
                        Piece::NoLeaf(&group, head)
                    };
                    taking.take(self, piece)?;
                }
                _ => return Err(Taken::Unproved),
            }
        }
        if !rest.is_empty() {
            return Err(Taken::Unproved);
        }
        match taking.finish(self) {
            Taken::Held { .. } => Ok(()),
            other => Err(other),
        }
    }

    /// Appends one piece to the file's bytes being written.
    fn record(&mut self, kind: u8, group: Option<&Group>, bytes: &[u8]) {
        let mut payload = Vec::new();
        if let Some(group) = group {
            let name = group.as_str().as_bytes();
            payload.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_be_bytes());
            payload.extend_from_slice(name);
        }
        payload.extend_from_slice(bytes);
        self.pieces.push(kind);
        self.pieces
            .extend_from_slice(&u32::try_from(payload.len()).unwrap_or(u32::MAX).to_be_bytes());
        self.pieces.extend_from_slice(&payload);
    }
}

impl PolicyStore for FileStore {
    fn room(&self) -> usize {
        self.memory.room()
    }

    fn held(&self) -> Option<StoreKey> {
        self.memory.held()
    }

    fn len(&self) -> usize {
        self.memory.len()
    }

    fn read(&mut self, offset: usize, out: &mut [u8]) -> bool {
        self.memory.read(offset, out)
    }

    fn begin(&mut self) -> bool {
        self.pieces.clear();
        self.memory.begin()
    }

    fn append(&mut self, bytes: &[u8]) -> bool {
        self.memory.append(bytes)
    }

    fn commit(&mut self, key: StoreKey) -> bool {
        if !self.memory.commit(key) {
            return false;
        }
        let mut file = Vec::with_capacity(self.pieces.len().saturating_add(64));
        file.extend_from_slice(&key.to_bytes());
        file.extend_from_slice(&self.pieces);
        // Held in memory either way; a file not written is fetched again at
        // the next start.
        let _written = crate::state::replace_file(&self.path, &file);
        true
    }

    fn received(&mut self, piece: Piece<'_>) {
        match piece {
            Piece::NoLeaf(group, absence) => self.record(NO_LEAF, Some(group), absence),
            Piece::Head(group, head) => self.record(HEAD, Some(group), head),
            Piece::Entries(bytes) => self.record(ENTRIES, None, bytes),
        }
    }
}
