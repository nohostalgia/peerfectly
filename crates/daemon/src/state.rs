//! What survives a restart, and where it lives.
//!
//! Three things: the device's identity, the operations that make up the roster,
//! and the endpoints last known to work. The first is sealed by `identity`, which
//! seals with whatever its platform offers. The other two are written here.
//!
//! # The roster is stored as the bytes that arrived
//!
//! Not as a derived state, and not as re-encoded operations. `DESIGN.md` §0 says to
//! sign and verify over the exact received bytes and never over a re-serialized
//! structure; a store that decoded and re-encoded on the way to disk would break
//! that quietly, on restart, in a way no test of the encoder would catch.
//!
//! So this is an append-only log of the operation bytes exactly as they were
//! admitted, replayed into a fresh roster on start. Replay runs the same
//! validation the network path runs, which means a tampered file is refused
//! rather than trusted for having been on the local disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use identity::NodeIdentity;

use crate::error::{Error, Result};

/// The identity this machine holds, creating one only when it has none.
///
/// **The distinction is the whole point.** "There is no identity here" and "there
/// is one and it will not open" are different events, and treating them alike is
/// how a machine silently becomes a different device: the caller generates a
/// fresh identity, writes it over the old one, and comes up with new keys. The
/// roster is not sealed, so it loads regardless — and the machine then holds a
/// network it is no longer a member of, refusing every peer and refused by all of
/// them. That is the symptom `membership-freshness` spent a day chasing, from a
/// different cause, and it would be indistinguishable from the outside.
///
/// So the decision is made on whether the file is there, not on how a read
/// failed. A sealed identity that will not unseal — the account changed, the
/// profile was restored, the platform's sealing refused — is a reason to stop and say
/// so, never a reason to mint new keys.
///
/// # Errors
///
/// When an identity exists and cannot be read, when one cannot be generated, or
/// when a fresh one cannot be written.
pub fn identity_of(paths: &Paths) -> Result<NodeIdentity> {
    let path = paths.identity();

    if path.exists() {
        return identity::store::load(&path).map_err(|cause| Error::State {
            path: path.clone(),
            cause: format!(
                "this device has an identity and it could not be read ({cause}). Refusing to replace it: a new identity would make this a different device, and the roster would still load, so nothing would look wrong until every peer refused it."
            ),
        });
    }

    let fresh = NodeIdentity::generate()
        .map_err(|cause| Error::State { path: path.clone(), cause: cause.to_string() })?;
    identity::store::save(&fresh, &path)
        .map_err(|cause| Error::State { path, cause: cause.to_string() })?;
    Ok(fresh)
}

/// The largest operation the log will read back.
///
/// A frame claiming more than the roster would ever accept is a corrupt or
/// hostile file, and reading it would mean allocating whatever it asked for.
const MAX_FRAME: usize = 1 << 20;

/// Where the daemon keeps what it needs to start again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// The directory everything sits under.
    root: PathBuf,
}

impl Paths {
    /// State under a given directory.
    ///
    /// Used by tests and by anything that needs a second instance on one machine.
    pub fn under(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The directory everything sits under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The sealed identity.
    #[must_use]
    pub fn identity(&self) -> PathBuf {
        self.root.join("identity")
    }

    /// Where this network's state stood the last time this daemon changed it,
    /// signed by this machine (`crate::checkpoint`).
    #[must_use]
    pub fn checkpoint(&self) -> PathBuf {
        self.root.join("checkpoint")
    }

    /// The operation log the roster is rebuilt from.
    #[must_use]
    pub fn roster(&self) -> PathBuf {
        self.root.join("roster.log")
    }

    /// What a light member holds, in place of a roster: its own evidence, its
    /// view of the roots, the parameters it uses and the peers it checked.
    #[must_use]
    pub fn light(&self) -> PathBuf {
        self.root.join("light.member")
    }

    /// The policy leaves a light member holds, as the pieces a full member
    /// handed them: proved again at every start (`policy_store`).
    #[must_use]
    pub fn light_policy(&self) -> PathBuf {
        self.root.join("light.policy")
    }

    /// The pieces of the batches the roster holds, beside its log.
    ///
    /// Not in the log itself: a piece is not an operation, and the log is
    /// replayed one operation at a time. Replayed after it, since a piece is
    /// taken only once its header is held.
    #[must_use]
    pub fn pieces(&self) -> PathBuf {
        self.root.join("pieces.log")
    }

    /// Present once this daemon has seen this device an admin of the network
    /// while holding its signing key: what tells a device that was demoted —
    /// whose key goes once the demotion is settled — from a member that joined
    /// keeping one before members stopped keeping one, whose key stays.
    #[must_use]
    pub fn was_admin(&self) -> PathBuf {
        self.root.join("was-admin")
    }

    /// The name of the signing key being destroyed after a demotion, written
    /// before the identity stops naming it, and removed once the key is gone:
    /// a stop in between is finished by the next pass.
    #[must_use]
    pub fn settling_key(&self) -> PathBuf {
        self.root.join("settling-key")
    }

    /// The endpoints last known to work.
    #[must_use]
    pub fn endpoints(&self) -> PathBuf {
        self.root.join("endpoints.json")
    }

    /// What this directory says about which network it holds.
    #[must_use]
    pub fn record(&self) -> PathBuf {
        self.root.join("network.json")
    }

    /// The snapshot this network last accepted.
    ///
    /// Beside the log rather than in it, because a snapshot is not an operation:
    /// it is never named as a parent and takes no part in merge, so replaying the
    /// log neither produces one nor has anywhere to put one.
    #[must_use]
    pub fn snapshot(&self) -> PathBuf {
        self.root.join("snapshot")
    }

    /// The siblings of the root held: valid roots lighter than it that it
    /// does not follow, which the next root this node signs joins. Kept so a
    /// restart before that root does not forget them.
    #[must_use]
    pub fn siblings(&self) -> PathBuf {
        self.root.join("siblings")
    }

    /// The root the log rests on once it has been compacted.
    ///
    /// Not the root held: the one beneath the window, whose covered
    /// operations the log no longer carries.
    #[must_use]
    pub fn base_snapshot(&self) -> PathBuf {
        self.root.join("base.snapshot")
    }

    /// The state that root commits to: a store of its devices, their indexes
    /// and their tree (`member_store`), believed through that root.
    #[must_use]
    pub fn base_store(&self) -> PathBuf {
        self.root.join("base.redb")
    }

    /// The layers of the batches the roster holds: each batch's entries, their
    /// indexes and the trees laid over them (`member_store::Layers`), so that a
    /// fleet's boards are not held in memory. Emptied as the node starts, and
    /// filled again as the log is replayed.
    #[must_use]
    pub fn layers(&self) -> PathBuf {
        self.root.join("layers.redb")
    }

    /// When that snapshot was accepted, on this device's wall clock.
    ///
    /// Kept because freshness is measured from local receipt, and a receipt time
    /// measured from process start means nothing after the process ends. Without
    /// it a restart would re-date the snapshot to the restart — which would make
    /// turning a device off and on a way out of a stale roster.
    #[must_use]
    pub fn snapshot_at(&self) -> PathBuf {
        self.root.join("snapshot_at")
    }

    /// The attestation this network last accepted.
    ///
    /// Beside the snapshot rather than replacing it: the two answer different
    /// questions, and only this one is what freshness is measured from.
    pub fn attestation(&self) -> PathBuf {
        self.root.join("attestation")
    }

    /// When that attestation was accepted, on this device's wall clock.
    ///
    /// The whole of what makes freshness outlive a process. Without it a node
    /// that restarted would hold no attestation at all, and one that re-accepted
    /// its own would date it from the restart — which would make turning a
    /// device off and on the way out of a stale roster.
    pub fn attestation_at(&self) -> PathBuf {
        self.root.join("attestation_at")
    }

    /// The last attestation that dated this device's roster, where it is not
    /// the one above.
    ///
    /// They differ on an admin of a network with other admins, whose own
    /// attestation is held — it is relayed, and its sequence is what the next one
    /// follows — but does not keep its own roster fresh. Without this a restart
    /// would forget the other admin's word that did.
    pub fn attestation_dating(&self) -> PathBuf {
        self.root.join("attestation_dating")
    }

    /// When that one counts as having arrived, as [`Self::attestation_at`].
    pub fn attestation_dating_at(&self) -> PathBuf {
        self.root.join("attestation_dating_at")
    }

    /// The members that chose this device as a neighbour, one id a line.
    ///
    /// Kept so that a restart still pushes to them: they are learned only when
    /// they make contact, and a device that forgot them would leave out of every
    /// push the devices nobody else chose.
    pub fn neighbours_in(&self) -> PathBuf {
        self.root.join("neighbours_in")
    }

    /// Who this network is for, as the platform names a person.
    ///
    /// Absent where the platform draws no distinction between people — a phone
    /// has one person and no second account — and absent on a network made
    /// before a machine could hold networks for more than one. Absent is not
    /// *anybody*: see `control::Caller::is`.
    #[must_use]
    pub fn owner(&self) -> PathBuf {
        self.root.join("owner")
    }

    /// Present where this network was taken from somebody rather than always
    /// having been this person's.
    #[must_use]
    pub fn owner_taken(&self) -> PathBuf {
        self.root.join("owner_taken")
    }

    /// Whether the person last left the tunnel up or down.
    #[must_use]
    pub fn choice(&self) -> PathBuf {
        self.root.join("choice")
    }

    /// When this network last knew anything for certain: the moment its tunnel
    /// last came up or went down.
    #[must_use]
    pub fn known(&self) -> PathBuf {
        self.root.join("known_at")
    }

    /// The relay moves this device has seen and the relay it stays on while
    /// one lasts (`roster::moves`), and who signed the move it is on.
    ///
    /// Local, and outside the checkpoint on purpose: whoever can rewrite it
    /// can already rewrite everything else here on a machine with no TPM, and
    /// the most it can do is take away the floor this keeps, which a device
    /// that lost the file also does, counting it again from the next move.
    #[must_use]
    pub fn held_move(&self) -> PathBuf {
        self.root.join("relay-held")
    }

    /// Who signed the move the relay is on, beside [`Self::held_move`].
    #[must_use]
    pub fn relay_moved(&self) -> PathBuf {
        self.root.join("relay-moved.json")
    }

    /// Creates the directory if it is not there.
    ///
    /// # What this half requires of the place, and what it does not do
    ///
    /// The keys and the roster kept here must be readable **only by whoever owns
    /// the device**. This crate does not obtain that and does not check it: it
    /// creates a directory and takes the access its parent gives.
    ///
    /// That is a **requirement placed on whoever chooses the parent**, and it is
    /// deliberately stated as one rather than as an argument. The argument is
    /// necessarily about a platform — a profile directory, a keystore, an app's
    /// private storage — and an argument that travels with code it was not
    /// written about is worse than no argument, because it reads as though
    /// somebody had checked. Each edge states how its own platform satisfies
    /// this, and what that protection does and does not defend against.
    ///
    /// `identity` is the model: it carries a table saying, per platform, what the
    /// protection holds against and where it does not.
    ///
    /// # Errors
    ///
    /// When the directory cannot be created.
    pub fn create(&self) -> Result<()> {
        fs::create_dir_all(&self.root)
            .map_err(|cause| Error::State { path: self.root.clone(), cause: cause.to_string() })
    }
}

/// The append-only log of operation bytes.
///
/// Deliberately not a database. The roster is a DAG that tolerates any order and
/// refuses anything it cannot verify, so the only thing a store must do is not
/// lose bytes and not change them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    /// The file it appends to.
    path: PathBuf,
}

impl Log {
    /// A log at a path.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Where it is kept.
    ///
    /// Read by whatever keeps a record beside the log, so that the daemon's own
    /// paths and a node assembled over a temporary directory agree on one
    /// location without either having to be told it twice.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one operation exactly as it arrived.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn append(&self, operation: &[u8]) -> Result<()> {
        let len = u32::try_from(operation.len()).map_err(|_| Error::State {
            path: self.path.clone(),
            cause: "an operation larger than the log frames".to_owned(),
        })?;

        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|cause| self.failure(&cause))?;

        file.write_all(&len.to_be_bytes()).map_err(|cause| self.failure(&cause))?;
        file.write_all(operation).map_err(|cause| self.failure(&cause))?;
        file.flush().map_err(|cause| self.failure(&cause))
    }

    /// Replaces the whole log with `operations`, all at once.
    ///
    /// Written beside the log and moved over it, so a process stopped half way
    /// leaves the old log or the new one and never a mixture. For compaction,
    /// which is the one time the log loses operations: those beneath the base
    /// it now rests on.
    ///
    /// # Errors
    ///
    /// When either file cannot be written.
    pub fn rewrite(&self, operations: &[Vec<u8>]) -> Result<()> {
        let mut bytes = Vec::new();
        for operation in operations {
            let len = u32::try_from(operation.len()).map_err(|_| Error::State {
                path: self.path.clone(),
                cause: "an operation larger than the log frames".to_owned(),
            })?;
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(operation);
        }
        replace_file(&self.path, &bytes)
    }

    /// Every operation in the log, in the order it was written.
    ///
    /// A missing file is an empty log: a daemon starting for the first time has
    /// nothing, and that is not an error.
    ///
    /// # Errors
    ///
    /// When the file exists and cannot be read, or is not a log.
    pub fn read(&self) -> Result<Vec<Vec<u8>>> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(cause) => return Err(self.failure(&cause)),
        };

        let mut out = Vec::new();
        let mut rest: &[u8] = &bytes;
        while !rest.is_empty() {
            let (header, body) = rest.split_at_checked(4).ok_or_else(|| Error::State {
                path: self.path.clone(),
                cause: "the log ends inside a frame header".to_owned(),
            })?;
            let len: [u8; 4] = header.try_into().map_err(|_| Error::State {
                path: self.path.clone(),
                cause: "unreadable frame header".to_owned(),
            })?;
            let len = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);

            if len > MAX_FRAME {
                return Err(Error::State {
                    path: self.path.clone(),
                    cause: format!("a frame claims {len} bytes, past anything the roster accepts"),
                });
            }
            let (operation, tail) = body.split_at_checked(len).ok_or_else(|| Error::State {
                path: self.path.clone(),
                cause: "the log ends inside an operation".to_owned(),
            })?;

            out.push(operation.to_vec());
            rest = tail;
        }
        Ok(out)
    }
}

impl Log {
    /// Wraps a filesystem error with the path it concerns.
    fn failure(&self, cause: &std::io::Error) -> Error {
        Error::State { path: self.path.clone(), cause: cause.to_string() }
    }
}

/// Whether the person left the tunnel up or down.
///
/// Restored on start rather than defaulting. A daemon that comes back down after
/// a reboot when the person left it up has quietly overruled them, and one that
/// comes back up when they left it down has done something worse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// They left it up.
    Up,
    /// They left it down.
    Down,
}

impl Choice {
    /// Reads what was last chosen.
    ///
    /// Nothing recorded means down: a daemon that has never been told to come up
    /// has not been told to come up.
    #[must_use]
    pub fn read(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(text) if text.trim() == "up" => Self::Up,
            _ => Self::Down,
        }
    }

    /// Records a choice.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn write(self, path: &Path) -> Result<()> {
        let text = match self {
            Self::Up => "up",
            Self::Down => "down",
        };
        fs::write(path, text)
            .map_err(|cause| Error::State { path: path.to_path_buf(), cause: cause.to_string() })
    }
}

/// When a network last knew anything, as recorded, or the epoch when nothing is.
///
/// Kept on disk because "last known" is what a network that is off shows, and a
/// process that starts again — a phone ends apps as a matter of course — would
/// otherwise show every network as never known, which is false. The epoch is the
/// report's "nothing known yet", never a date to draw.
#[must_use]
pub fn read_known(path: &Path) -> std::time::SystemTime {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .and_then(|seconds| {
            std::time::UNIX_EPOCH.checked_add(core::time::Duration::from_secs(seconds))
        })
        .unwrap_or(std::time::UNIX_EPOCH)
}

/// Records when a network last knew anything.
///
/// # Errors
///
/// When the file cannot be written.
pub fn write_known(path: &Path, at: std::time::SystemTime) -> Result<()> {
    let seconds = at.duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs());
    fs::write(path, seconds.to_string())
        .map_err(|cause| Error::State { path: path.to_path_buf(), cause: cause.to_string() })
}

/// The snapshot a network last accepted and when, if both are there.
///
/// Both or neither: a snapshot with no time cannot be dated, and dating it now
/// is the mistake this exists to prevent.
#[must_use]
pub fn read_snapshot(paths: &Paths) -> Option<(Vec<u8>, u64)> {
    let bytes = fs::read(paths.snapshot()).ok()?;
    let at = fs::read_to_string(paths.snapshot_at()).ok()?.trim().parse::<u64>().ok()?;
    (!bytes.is_empty()).then_some((bytes, at))
}

/// The siblings of the root held, as signed, where any are kept: each
/// preceded by its length as a big-endian `u32`. What does not read is left
/// out: each is checked again as any root is when it is offered.
#[must_use]
pub fn read_siblings(paths: &Paths) -> Vec<Vec<u8>> {
    let Ok(bytes) = fs::read(paths.siblings()) else { return Vec::new() };
    let mut roots = Vec::new();
    let mut rest = bytes.as_slice();
    while let Some((length, after)) = rest.split_first_chunk::<4>() {
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        let Some((root, after)) = after.split_at_checked(length) else { break };
        roots.push(root.to_vec());
        rest = after;
    }
    roots
}

/// Records the siblings of the root held, as signed.
///
/// # Errors
///
/// When the file cannot be written.
pub fn write_siblings(paths: &Paths, roots: &[Vec<u8>]) -> Result<()> {
    let mut bytes = Vec::new();
    for root in roots {
        bytes.extend_from_slice(&u32::try_from(root.len()).unwrap_or(u32::MAX).to_be_bytes());
        bytes.extend_from_slice(root);
    }
    replace_file(&paths.siblings(), &bytes)
}

/// Writes `bytes` beside `path` and moves them over it.
pub(crate) fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut beside = path.as_os_str().to_owned();
    beside.push(".new");
    let beside = PathBuf::from(beside);
    fs::write(&beside, bytes)
        .map_err(|cause| Error::State { path: beside.clone(), cause: cause.to_string() })?;
    fs::rename(&beside, path)
        .map_err(|cause| Error::State { path: path.to_path_buf(), cause: cause.to_string() })
}

/// How much of a base store redb may keep in memory: the bound a member of a
/// million devices runs within is 64 MB in all.
const BASE_CACHE: usize = 16 << 20;

/// The base stores open in this process, by path.
///
/// A store is a database one owner opens at a time, and a network may be put
/// together again — vouched for, carried again — while what held it before
/// is still letting go. Every one of them is given the same store.
static OPEN_STORES: std::sync::Mutex<BTreeMap<PathBuf, std::sync::Weak<member_store::Store>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Opens the store a network's base is kept in, creating an empty one where
/// there is none; the one already open, where this process holds it.
///
/// # Errors
///
/// When the store cannot be opened.
pub fn open_base_store(paths: &Paths) -> Result<std::sync::Arc<member_store::Store>> {
    let path = paths.base_store();
    let mut open = OPEN_STORES.lock().map_err(|_| Error::State {
        path: path.clone(),
        cause: "the open stores are not readable".to_owned(),
    })?;
    open.retain(|_, store| store.strong_count() > 0);
    if let Some(store) = open.get(&path).and_then(std::sync::Weak::upgrade) {
        return Ok(store);
    }
    let store = member_store::Store::open(&path, BASE_CACHE)
        .map_err(|cause| Error::State { path: path.clone(), cause: cause.to_string() })?;
    open.insert(path, std::sync::Arc::downgrade(&store));
    Ok(store)
}

/// What this device excludes from a network's IPv4 route, kept beside its log
/// (`route exclude`, `scalable-membership` 19.7): one block per line,
/// `a.b.c.d/len`. Unsigned and local: it only ever takes routes away.
pub const EXCLUDED_FILE: &str = "ipv4-excluded";

/// The blocks this device excludes from the network kept under `root`. A
/// missing or unreadable file excludes nothing; a line that does not read is
/// left out.
#[must_use]
pub fn excluded_here(root: &std::path::Path) -> Vec<roster::types::Excluded> {
    std::fs::read_to_string(root.join(EXCLUDED_FILE))
        .map(|text| text.lines().filter_map(|line| line.trim().parse().ok()).collect())
        .unwrap_or_default()
}

/// Keeps the blocks this device excludes from the network kept under `root`.
///
/// # Errors
///
/// When the file cannot be written.
pub fn keep_excluded_here(
    root: &std::path::Path,
    excluded: &[roster::types::Excluded],
) -> std::io::Result<()> {
    let path = root.join(EXCLUDED_FILE);
    if excluded.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(cause) if cause.kind() != std::io::ErrorKind::NotFound => Err(cause),
            _ => Ok(()),
        };
    }
    let text: String = excluded.iter().map(|block| format!("{block}\n")).collect();
    std::fs::write(path, text)
}

/// How much of a layers file redb may keep in memory: with the base's, inside
/// the 64 MB a member of a million devices runs within.
const LAYERS_CACHE: usize = 16 << 20;

/// The layers files open in this process, by path: one owner at a time, as
/// for the base stores.
static OPEN_LAYERS: std::sync::Mutex<BTreeMap<PathBuf, std::sync::Weak<member_store::Layers>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Opens the file a network's batch layers are kept in, creating an empty one
/// where there is none; the one already open, where this process holds it.
///
/// # Errors
///
/// When the file cannot be opened.
pub fn open_layers(paths: &Paths) -> Result<std::sync::Arc<member_store::Layers>> {
    let path = paths.layers();
    let mut open = OPEN_LAYERS.lock().map_err(|_| Error::State {
        path: path.clone(),
        cause: "the open layers are not readable".to_owned(),
    })?;
    open.retain(|_, layers| layers.strong_count() > 0);
    if let Some(layers) = open.get(&path).and_then(std::sync::Weak::upgrade) {
        return Ok(layers);
    }
    let layers = member_store::Layers::open(&path, LAYERS_CACHE)
        .map_err(|cause| Error::State { path: path.clone(), cause: cause.to_string() })?;
    open.insert(path, std::sync::Arc::downgrade(&layers));
    Ok(layers)
}

/// Closes the base store and the layers file this process holds open for the
/// network at `paths`, whoever still holds them: the files are let go at once,
/// and the next to ask opens them afresh (`recovery-repairs` design §1).
/// Blocks until writes under way have ended.
pub fn close_stores(paths: &Paths) {
    let store = OPEN_STORES
        .lock()
        .ok()
        .and_then(|mut open| open.remove(&paths.base_store()))
        .and_then(|held| held.upgrade());
    if let Some(store) = store {
        store.close();
    }
    let layers = OPEN_LAYERS
        .lock()
        .ok()
        .and_then(|mut open| open.remove(&paths.layers()))
        .and_then(|held| held.upgrade());
    if let Some(layers) = layers {
        layers.close();
    }
}

/// Keeps the base a compacted log rests on: its root and that root's state.
///
/// Written before the log is rewritten, so that a log which no longer carries
/// the operations beneath the base is never left without the base.
///
/// The root is written as the bytes it was signed over, which is what its
/// encoding reproduces. The state is not signed at all: it is derived, written
/// to `store` — as the changes since the base it rests on, where it rests on
/// this store — and believed on reading only because its root is the one the
/// signed root names.
///
/// # Errors
///
/// When either cannot be written.
pub fn write_base(
    paths: &Paths,
    store: &member_store::Store,
    snapshot: &roster::snapshot::SignedSnapshot,
    state: &roster::state::RosterState,
) -> Result<()> {
    store
        .write(state)
        .map_err(|cause| Error::State { path: paths.base_store(), cause: cause.to_string() })?;
    replace_file(&paths.base_snapshot(), &snapshot.to_bytes())
}

/// The base a compacted log rests on, where both halves are there: the root's
/// bytes, and the state `store` holds, its devices read as they are needed.
#[must_use]
pub fn read_base(
    paths: &Paths,
    store: &std::sync::Arc<member_store::Store>,
) -> Option<(Vec<u8>, roster::state::RosterState)> {
    let snapshot = fs::read(paths.base_snapshot()).ok()?;
    let state = store.state().ok()??;
    (!snapshot.is_empty()).then_some((snapshot, state))
}

/// Records the snapshot a network has accepted, and when.
///
/// Each file is written beside itself and moved over the old one, so a reader
/// finds the old snapshot or the new one, whole, and never none: written in
/// place, a file is empty for a moment, and an admin delivering the network
/// while its node kept a new root once read none and signed the device a root
/// following nothing. The time is moved in **after** the bytes: in between, or
/// after a write cut in half, the new snapshot carries the old time, which
/// dates it earlier than it arrived and never later.
///
/// # Errors
///
/// When either file cannot be written.
pub fn write_snapshot(paths: &Paths, bytes: &[u8], at: u64) -> Result<()> {
    write_dated(paths.snapshot(), paths.snapshot_at(), bytes, at)
}

/// The attestation a network has accepted, and when, where both are readable.
///
/// `None` where either is missing or unreadable: a receipt time without an
/// attestation dates nothing, and an attestation without one would have to be
/// dated from now, which is the restart hole this exists to close.
#[must_use]
pub fn read_attestation(paths: &Paths) -> Option<(Vec<u8>, u64)> {
    read_dated(&paths.attestation(), &paths.attestation_at())
}

/// The last attestation that dated this roster, where it differs from the one
/// held, as [`Paths::attestation_dating`] describes.
#[must_use]
pub fn read_dating_attestation(paths: &Paths) -> Option<(Vec<u8>, u64)> {
    read_dated(&paths.attestation_dating(), &paths.attestation_dating_at())
}

/// Bytes and the time they are dated by, where both are readable.
fn read_dated(bytes: &std::path::Path, at: &std::path::Path) -> Option<(Vec<u8>, u64)> {
    let bytes = fs::read(bytes).ok()?;
    let at = fs::read_to_string(at).ok()?.trim().parse::<u64>().ok()?;
    (!bytes.is_empty()).then_some((bytes, at))
}

/// The members that chose this device as a neighbour, where the record is
/// readable. A missing or unreadable record is an empty one: those members are
/// learned again the next time they make contact.
#[must_use]
pub fn read_in_neighbours(paths: &Paths) -> BTreeSet<roster::id::DeviceId> {
    fs::read_to_string(paths.neighbours_in())
        .map(|text| {
            text.lines().filter_map(|line| roster::id::DeviceId::from_hex(line.trim())).collect()
        })
        .unwrap_or_default()
}

/// The relay moves kept beside a network ([`Paths::held_move`]), and who moved
/// it: nothing held where the files are missing or unreadable.
#[must_use]
pub fn read_held_move(
    paths: &Paths,
) -> (roster::moves::HeldMove, Option<crate::control::RelayMoved>) {
    let held = fs::read(paths.held_move())
        .map(|bytes| roster::moves::HeldMove::decode(&bytes))
        .unwrap_or_default();
    let moved =
        fs::read(paths.relay_moved()).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok());
    (held, moved)
}

/// Keeps the relay moves seen beside a network.
///
/// # Errors
///
/// When a file cannot be written.
pub fn write_held_move(
    paths: &Paths,
    held: &roster::moves::HeldMove,
    moved: Option<&crate::control::RelayMoved>,
) -> Result<()> {
    let path = paths.held_move();
    fs::write(&path, held.encode())
        .map_err(|cause| Error::State { path, cause: cause.to_string() })?;
    let path = paths.relay_moved();
    match moved {
        Some(moved) => {
            let bytes = serde_json::to_vec(moved)
                .map_err(|cause| Error::State { path: path.clone(), cause: cause.to_string() })?;
            fs::write(&path, bytes).map_err(|cause| Error::State { path, cause: cause.to_string() })
        }
        None => match fs::remove_file(&path) {
            Err(cause) if cause.kind() != std::io::ErrorKind::NotFound => {
                Err(Error::State { path, cause: cause.to_string() })
            }
            _ => Ok(()),
        },
    }
}

/// Records the members that chose this device as a neighbour.
///
/// # Errors
///
/// When the file cannot be written.
pub fn write_in_neighbours(paths: &Paths, members: &BTreeSet<roster::id::DeviceId>) -> Result<()> {
    let path = paths.neighbours_in();
    let text: String = members
        .iter()
        .map(|id| {
            format!(
                "{}
",
                id.to_hex()
            )
        })
        .collect();
    fs::write(&path, text).map_err(|cause| Error::State { path, cause: cause.to_string() })
}

/// Who a network is for, if it says.
///
/// Trimmed, because it is compared: a trailing newline is not a different
/// person, and a file that grew one would silently make a network nobody's.
#[must_use]
pub fn read_owner(paths: &Paths) -> Option<String> {
    let text = fs::read_to_string(paths.owner()).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Records who a network is for.
///
/// Written **before the network is usable**, so that a directory holding a
/// roster always says whose it is. Written afterwards it would leave a window in
/// which the network exists and belongs to nobody, which is a window in which
/// somebody else could be given it.
///
/// # Errors
///
/// When it cannot be written. Nothing else should be written after a failure
/// here.
pub fn write_owner(paths: &Paths, owner: &str) -> Result<()> {
    let path = paths.owner();
    fs::write(&path, owner).map_err(|cause| Error::State { path, cause: cause.to_string() })
}

/// Whether this network was taken from somebody.
#[must_use]
pub fn was_taken(paths: &Paths) -> bool {
    paths.owner_taken().exists()
}

/// Hands a network to somebody else, and records that it was handed over.
///
/// The marker is written **first**. A hand-over recorded as an ordinary owner
/// would be a network that changed hands quietly, and the order is what keeps
/// that from being the outcome of a write cut in half.
///
/// # Errors
///
/// When either file cannot be written.
pub fn take_ownership(paths: &Paths, owner: &str) -> Result<()> {
    let path = paths.owner_taken();
    fs::write(&path, owner).map_err(|cause| Error::State { path, cause: cause.to_string() })?;
    write_owner(paths, owner)
}

/// Records the attestation a network has accepted, and when.
///
/// Written as `write_snapshot` writes: each file moved over the old one whole,
/// and the time **after** the bytes, so a reader never finds none, and a new
/// attestation caught beside the old time is dated earlier, never later.
///
/// # Errors
///
/// When either file cannot be written.
pub fn write_attestation(paths: &Paths, bytes: &[u8], at: u64) -> Result<()> {
    write_dated(paths.attestation(), paths.attestation_at(), bytes, at)
}

/// Keeps the attestation that dated this roster, as [`read_dating_attestation`]
/// reads it back.
///
/// # Errors
///
/// When either file cannot be written.
pub fn write_dating_attestation(paths: &Paths, bytes: &[u8], at: u64) -> Result<()> {
    write_dated(paths.attestation_dating(), paths.attestation_dating_at(), bytes, at)
}

/// Writes bytes and the time they are dated by, each moved over the old one
/// whole, as [`write_snapshot`] says why.
fn write_dated(bytes_path: PathBuf, at_path: PathBuf, bytes: &[u8], at: u64) -> Result<()> {
    replace_file(&bytes_path, bytes)?;
    replace_file(&at_path, at.to_string().as_bytes())
}

/// This device's wall clock in whole seconds, which is the frame a stored
/// receipt time is read in.
#[must_use]
pub fn wall_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The clock a daemon's roster measures freshness on.
///
/// The roster's own default counts seconds since the process started, which is
/// monotonic and therefore the better answer for anything inside one run — and
/// worthless across runs, which is where the measurement has to survive. A
/// snapshot accepted yesterday must still read as a day old after a restart.
///
/// The cost is a clock that can move. That is not swept up: a receipt time later
/// than the clock's own reading is reported by the roster as the anomaly it is,
/// rather than read as no time having passed.
///
/// Nothing derived depends on this. The roster's own rules forbid a timestamp
/// influencing ordering, conflict resolution or validity, and freshness
/// influences none of them: it decides only what this device is willing to act
/// on, never what the roster says.
#[derive(Debug, Clone, Copy, Default)]
pub struct WallClock;

impl roster::roster::Clock for WallClock {
    fn now_seconds(&self) -> u64 {
        wall_seconds()
    }

    /// The same reading: this clock is the wall clock, so it is also what an
    /// attestation signed here is dated with, and what one received is aged by.
    fn unix_seconds(&self) -> Option<u64> {
        Some(wall_seconds())
    }
}

/// The light member kept beside an identity, if this device is one here.
#[must_use]
pub fn read_light(paths: &Paths) -> Option<roster::member::LightMember> {
    let bytes = fs::read(paths.light()).ok()?;
    roster::member::LightMember::from_bytes(&bytes).ok()
}

/// Keeps a light member, whole, in place of what was kept before.
///
/// # Errors
///
/// When the file cannot be written.
pub fn write_light(paths: &Paths, member: &roster::member::LightMember) -> Result<()> {
    replace_file(&paths.light(), &member.to_bytes())
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    /// A device with no identity is given one.
    #[test]
    fn a_device_with_no_identity_is_given_one() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(scratch.path());
        paths.create().expect("creates");

        let made = identity_of(&paths).expect("an identity is created");
        assert!(paths.identity().exists(), "and written down");

        let again = identity_of(&paths).expect("loads the one just written");
        assert_eq!(made.device_id(), again.device_id(), "the same device, not a second one");
    }

    /// An identity that exists and will not open stops the caller, and is left
    /// exactly as it was.
    ///
    /// The old behaviour generated a fresh one and wrote it over the top. That
    /// turns "I cannot read your identity" into "you are now a different device",
    /// silently: the roster is not sealed, so it loads regardless, and the
    /// machine comes up holding a network it is no longer a member of. Every peer
    /// refuses it and it refuses every peer, with nothing anywhere saying why.
    #[test]
    fn an_identity_that_will_not_open_is_not_replaced() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(scratch.path());
        paths.create().expect("creates");

        let rubbish = b"this is not a sealed identity";
        fs::write(paths.identity(), rubbish).expect("writes");

        let refusal = identity_of(&paths).expect_err("an unreadable identity must stop this");
        let said = refusal.to_string();
        assert!(said.contains("could not be read"), "{said}");
        assert!(said.contains("different device"), "and say what replacing it would cost: {said}");

        assert_eq!(
            fs::read(paths.identity()).expect("still there"),
            rubbish,
            "the stored identity must be left exactly as it was"
        );
    }

    /// The decision is made on whether the file is there, not on how a read
    /// failed — so no future error variant can be mistaken for "absent".
    #[test]
    fn the_decision_is_made_on_the_file_existing() {
        let code = crate::code_of(include_str!("state.rs"));
        let deciding = code
            .split_once("pub fn identity_of")
            .map(|(_, rest)| rest.split("pub fn ").next().unwrap_or(rest))
            .expect("the function exists");
        assert!(
            deciding.contains("path.exists()"),
            "existence is what decides whether to create one"
        );
        assert!(
            !deciding.contains("if let Ok("),
            "a read that failed must never be read as a device having no identity"
        );
    }

    use super::*;

    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().expect("a scratch directory")
    }

    #[test]
    fn every_path_sits_under_one_root() {
        let paths = Paths::under("C:/somewhere");
        for path in [paths.identity(), paths.roster(), paths.endpoints(), paths.choice()] {
            assert!(path.starts_with(paths.root()), "{path:?} escaped the state directory");
        }
    }

    #[test]
    fn the_directory_is_created_once_and_again() {
        let dir = scratch();
        let paths = Paths::under(dir.path().join("state"));
        paths.create().expect("creates");
        paths.create().expect("creating twice is not an error");
        assert!(paths.root().is_dir());
    }

    /// The property the store exists for: what went in comes out unchanged.
    #[test]
    fn the_log_returns_the_bytes_that_went_in() {
        let dir = scratch();
        let log = Log::at(dir.path().join("roster.log"));

        let operations: Vec<Vec<u8>> = vec![b"first".to_vec(), Vec::new(), vec![0xff; 300]];
        for operation in &operations {
            log.append(operation).expect("appends");
        }

        assert_eq!(log.read().expect("reads"), operations, "byte for byte, in order");
    }

    #[test]
    fn a_log_that_was_never_written_is_empty() {
        let dir = scratch();
        let log = Log::at(dir.path().join("absent.log"));
        assert!(log.read().expect("a missing log is an empty one").is_empty());
    }

    /// A truncated file is refused rather than half-read. Half a roster is a
    /// roster missing revocations.
    #[test]
    fn a_truncated_log_is_refused() {
        let dir = scratch();
        let path = dir.path().join("roster.log");
        let log = Log::at(&path);
        log.append(b"an operation").expect("appends");

        let bytes = fs::read(&path).expect("reads");
        let cut = bytes.len().saturating_sub(3);
        fs::write(&path, bytes.get(..cut).expect("shorter")).expect("writes");

        match log.read() {
            Err(Error::State { cause, .. }) => {
                assert!(cause.contains("inside"), "the refusal says where it ran out: {cause}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A frame header claiming more than the roster would ever accept is a
    /// corrupt or hostile file, and honouring it means allocating what it asked.
    #[test]
    fn an_absurd_frame_is_refused_without_allocating_it() {
        let dir = scratch();
        let path = dir.path().join("roster.log");
        fs::write(&path, [0xff, 0xff, 0xff, 0xff]).expect("writes");

        match Log::at(&path).read() {
            Err(Error::State { cause, .. }) => assert!(cause.contains("past anything"), "{cause}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_choice_survives_a_restart() {
        let dir = scratch();
        let path = dir.path().join("choice");

        Choice::Up.write(&path).expect("writes");
        assert_eq!(Choice::read(&path), Choice::Up);

        Choice::Down.write(&path).expect("writes");
        assert_eq!(Choice::read(&path), Choice::Down);
    }

    /// A daemon that has never been told to come up has not been told to.
    #[test]
    fn nothing_recorded_means_down() {
        let dir = scratch();
        assert_eq!(Choice::read(&dir.path().join("never-written")), Choice::Down);
    }

    #[test]
    fn an_unreadable_choice_does_not_bring_the_tunnel_up() {
        let dir = scratch();
        let path = dir.path().join("choice");
        fs::write(&path, "garbage").expect("writes");
        assert_eq!(Choice::read(&path), Choice::Down, "an unreadable choice is not consent");
    }

    /// A snapshot being replaced is read whole, the old one or the new one, and
    /// never as none: an admin delivering the network while its node keeps a
    /// new root read none once, and signed the device a root following nothing.
    #[test]
    fn a_snapshot_being_replaced_is_read_whole() {
        let dir = scratch();
        let paths = Paths::under(dir.path());
        paths.create().expect("creates");
        let (old, new) = (vec![1_u8; 4096], vec![2_u8; 4096]);
        write_snapshot(&paths, &old, 1).expect("writes");

        let writer = {
            let paths = paths.clone();
            let (old, new) = (old.clone(), new.clone());
            std::thread::spawn(move || {
                for round in 0..500_u64 {
                    let bytes = if round % 2 == 0 { &new } else { &old };
                    write_snapshot(&paths, bytes, round.saturating_add(2)).expect("writes");
                }
            })
        };
        let mut reads = 0_u32;
        while !writer.is_finished() {
            let (bytes, _at) = read_snapshot(&paths).expect("a snapshot, whole, at every moment");
            assert!(bytes == old || bytes == new, "one of the two, never a part of one");
            reads = reads.saturating_add(1);
        }
        writer.join().expect("the writer finished");
        assert!(reads > 0, "read while it was being replaced");
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod identity_tests {
    use super::*;

    /// The identity survives a restart, and what is written is not the key.
    ///
    /// `identity` seals with what its platform offers and its own tests cover that. What
    /// is checked here is the thing a *daemon* gets wrong: writing to the path it
    /// will read back, and writing the sealed form rather than the raw one.
    #[test]
    fn the_identity_round_trips_and_nothing_unsealed_is_written() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(dir.path());
        paths.create().expect("creates");

        let identity = identity::NodeIdentity::generate().expect("generates");
        let signing = identity.signing_key().material().expect("held").expose().to_vec();
        let transport = identity.transport_key().material().expose().to_vec();

        identity::store::save(&identity, &paths.identity()).expect("saves");
        let back = identity::store::load(&paths.identity()).expect("loads");

        assert_eq!(back.device_id(), identity.device_id(), "the same device came back");

        // What protects it differs, and asserting one platform's answer
        // everywhere is how a portable crate acquires an assumption. `identity`
        // says so in its own table: sealed where the platform seals, and the
        // file mode alone where it does not. This checks whichever holds here.
        let written = fs::read(paths.identity()).expect("reads");

        #[cfg(windows)]
        {
            assert!(
                !contains(&written, &signing),
                "the platform seals here, so the signing key must not be on disk in the clear"
            );
            assert!(!contains(&written, &transport), "nor the transport key");
        }

        #[cfg(unix)]
        {
            // Deliberately not asserted as absent: `identity` records that on
            // Unix the material is stored in the clear and the mode is the whole
            // control. Asserting otherwise would be asserting a defence that is
            // documented as not existing.
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(paths.identity()).expect("reads").permissions().mode();
            assert_eq!(
                mode & 0o077,
                0,
                "the mode is the whole control here, so nobody but the owner may read it"
            );
            let _ = (&signing, &transport, &written);
        }
    }

    /// A missing identity is a device that has not been enrolled, not a failure
    /// to diagnose.
    #[test]
    fn an_absent_identity_is_reported_rather_than_invented() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(dir.path());
        assert!(identity::store::load(&paths.identity()).is_err());
    }

    /// Whether a run of bytes appears in another.
    ///
    /// Only the Windows branch asks: on Unix the material is stored in the clear,
    /// by design, and that test checks the file mode instead.
    #[cfg(windows)]
    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || haystack.len() < needle.len() {
            return false;
        }
        haystack.windows(needle.len()).any(|window| window == needle)
    }

    /// What is written is what comes back, and an empty file is not a person.
    #[test]
    fn an_owner_round_trips_and_emptiness_is_nobody() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(scratch.path());
        paths.create().expect("makes it");

        assert_eq!(None, read_owner(&paths), "nothing is recorded yet");

        write_owner(&paths, "S-1-5-21-alice").expect("writes");
        assert_eq!(Some("S-1-5-21-alice".to_owned()), read_owner(&paths));

        // A file that exists and says nothing is nobody, not somebody named "".
        std::fs::write(paths.owner(), "   \n").expect("writes");
        assert_eq!(None, read_owner(&paths), "whitespace names nobody");
    }

    /// Trimmed, because it is compared.
    ///
    /// A file that grew a trailing newline — an editor, a shell redirect — would
    /// otherwise make a network belong to a person who does not exist, and its
    /// real owner would be locked out of their own network.
    #[test]
    fn a_trailing_newline_is_not_a_different_person() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let paths = Paths::under(scratch.path());
        paths.create().expect("makes it");

        std::fs::write(paths.owner(), "S-1-5-21-alice\r\n").expect("writes");
        assert_eq!(Some("S-1-5-21-alice".to_owned()), read_owner(&paths));
    }
}
