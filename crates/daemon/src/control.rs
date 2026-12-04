//! What a person can ask the daemon, and what it answers.
//!
//! # Known and last known are different things
//!
//! §2.6c says the daemon reaches no infrastructure while the tunnel is down. A
//! consequence nobody would think to ask for: while it is down, everything the
//! daemon knows about other devices is **old**, and it has no way to find out
//! otherwise without breaking the property.
//!
//! So every answer carries whether it is current or remembered, and a remembered
//! one carries when it was true. A status display that shows a peer as reachable
//! because it was reachable last night is not a small inaccuracy — it is the
//! failure mode §2.6c's own consequences call the most dangerous in the system,
//! where a person believes a revocation has taken effect and it is sitting in a
//! queue.

use core::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;

use roster::id::DeviceId;
use serde::{Deserialize, Serialize};

pub mod framing;

/// Whether an answer is true now or was true once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Standing {
    /// The network is up and this was true when asked.
    Current,
    /// The network is down; this is the last thing that was known, and when.
    LastKnown {
        /// When it was last true.
        at: SystemTime,
    },
}

impl Standing {
    /// Whether this is a live answer.
    #[must_use]
    pub const fn is_current(&self) -> bool {
        matches!(self, Self::Current)
    }
}

impl fmt::Display for Standing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Current => f.write_str("now"),
            // **The epoch is nothing known**, not a date: a network founded or
            // joined and never up here has recorded no moment, and "1970-01-01
            // (20726 days ago)" is the zero it was stored as. The phone already
            // reads it so (`Times.kt`); this is the same rule, in the same words.
            Self::LastKnown { at } if crate::drawing::nothing_known(*at) => {
                f.write_str("last known: nothing seen yet")
            }
            Self::LastKnown { at } => write!(f, "last known at {}", crate::drawing::when(*at)),
        }
    }
}

/// Whether the tunnel is carrying traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tunnel {
    /// Up, and the person put it there.
    Up,
    /// Down.
    Down,
}

impl fmt::Display for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Up => "up",
            Self::Down => "down",
        })
    }
}

/// What the tray should show next, or `None` if it already shows it.
///
/// Pure, and separate from the icon, so "it changes on up and on down" is a
/// thing a test can assert. The icon itself needs a desktop session; deciding
/// when it must be redrawn does not, and that is the half that can be wrong in a
/// way a person notices — an icon that says the network is off while it is on is
/// worse than no icon at all.
#[must_use]
pub const fn redraw(shown: Tunnel, current: Tunnel) -> Option<Tunnel> {
    if matches!((shown, current), (Tunnel::Up, Tunnel::Up) | (Tunnel::Down, Tunnel::Down)) {
        None
    } else {
        Some(current)
    }
}

/// A short form of a device's id, the same wherever the device appears.
///
/// A name is not an identity. The roster bounds a name's length and nothing
/// else, so two admins admitting a `phone` while apart give a network two
/// devices called `phone`, and a revoked device's name can be taken by one
/// admitted later. This is what tells them apart.
///
/// The first 8 bytes, as `xxxx-xxxx-xxxx-xxxx`. Sixty-four bits because the
/// length that matters is how hard it is to produce a device matching a
/// *particular* one: an accomplice who could grind a twin of the laptop somebody
/// is about to revoke would have its name and its identifier both. Four bytes
/// fall to a laptop in minutes; eight do not.
#[must_use]
pub fn short_id(device: &DeviceId) -> String {
    let hex = device.to_hex();
    let digits = hex.get(..SHORT_ID_DIGITS).unwrap_or(&hex);
    digits
        .as_bytes()
        .chunks(4)
        .map(|group| core::str::from_utf8(group).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

/// How many hex digits a short id carries.
const SHORT_ID_DIGITS: usize = 16;

/// A short id as a person typed it, if it is one.
///
/// All sixteen digits, dashes optional and case ignored. Anything shorter is not
/// an id: revoking is irreversible, and a prefix that happened to match one
/// device today is a typo that matches another tomorrow.
#[must_use]
pub fn read_short_id(typed: &str) -> Option<String> {
    let digits: String = typed.chars().filter(|ch| *ch != '-').collect();
    if digits.len() != SHORT_ID_DIGITS || !digits.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let lower = digits.to_ascii_lowercase();
    Some(
        lower
            .as_bytes()
            .chunks(4)
            .map(|group| core::str::from_utf8(group).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("-"),
    )
}

/// Text another device wrote, rendered so that it is seen and not obeyed.
///
/// Names, revocation reasons, relay addresses: every one of them was signed by a
/// device other than the one showing it. An escape sequence in a name repaints a
/// terminal; a right-to-left override makes one name display as another; a
/// zero-width space makes two names that differ look identical. Each of those is
/// an attack carried by a field this report exists to show.
///
/// So those characters are written as `\u{…}`, and a backslash as `\\` so that a
/// name cannot pretend to contain an escape. Everything else — `città`, `東京` —
/// is written as itself: a neutraliser that mangled legitimate names would be
/// removed by the first person whose name it mangled.
///
/// What this does not catch is a lookalike letter. A Cyrillic `а` in `lаptop` is
/// an ordinary letter. The short id beside every name is the defence there.
///
/// The report itself carries the text exactly as signed; this is only how the
/// command line draws it. Any other surface that renders a report owes the same.
#[must_use]
pub const fn shown(text: &str) -> Shown<'_> {
    Shown(text)
}

/// See [`shown`].
#[derive(Debug, Clone, Copy)]
pub struct Shown<'a>(&'a str);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for ch in self.0.chars() {
            if ch == '\\' {
                f.write_str("\\\\")?;
            } else if disguises(ch) {
                write!(f, "\\u{{{:04x}}}", u32::from(ch))?;
            } else {
                fmt::Write::write_char(f, ch)?;
            }
        }
        Ok(())
    }
}

/// Whether a character changes how the text around it is drawn, or is invisible.
///
/// A fixed list in code rather than Unicode tables: these are the classes that
/// act on a terminal or on the direction and visibility of text, and a list that
/// can be read is a list that can be checked.
fn disguises(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            // Arabic letter mark, and the left-to-right and right-to-left marks.
            '\u{061C}' | '\u{200E}' | '\u{200F}'
            // Embeddings, overrides and their terminator.
            | '\u{202A}'..='\u{202E}'
            // Isolates.
            | '\u{2066}'..='\u{2069}'
            // Zero-width space, non-joiner and joiner; word joiner and the
            // invisible operators beside it; the byte-order mark.
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            // Line and paragraph separators.
            | '\u{2028}' | '\u{2029}'
        )
}

/// A device, as the report names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    /// The name it answers to, or was admitted under.
    ///
    /// `None` when nothing this roster still holds names the device — a revoked
    /// device whose admission a snapshot discarded. Listed anyway, by id: a list
    /// that dropped it would say it was never expelled.
    pub name: Option<String>,
    /// Its short id.
    pub id: String,
}

impl Named {
    /// A device with the name it goes by.
    #[must_use]
    pub fn new(device: &DeviceId, name: Option<String>) -> Self {
        Self { name, id: short_id(device) }
    }
}

impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{} [{}]", shown(name), self.id),
            None => write!(f, "[{}] (no name held here)", self.id),
        }
    }
}

/// When this device was last in contact with another.
///
/// A variant rather than an `Option`, so that nothing renders the absence as
/// "never". A device in contact before this record existed has none recorded,
/// and "never" would be false.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Contact {
    /// A session with it last spoke in the minute starting at this time.
    Recorded {
        /// The start of that minute, on this device's clock.
        at: SystemTime,
    },
    /// No contact with it is recorded on this device.
    NoneRecorded,
}

impl fmt::Display for Contact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Recorded { at } => {
                write!(f, "last contact with this device at {}", crate::drawing::when(*at))
            }
            Self::NoneRecorded => f.write_str("no contact with this device recorded"),
        }
    }
}

/// The time an operation carries, if it carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Signed {
    /// The clock of whoever signed it said this.
    At {
        /// The time, floored to the minute by any daemon that signs with one.
        time: SystemTime,
    },
    /// It carries no plausible time — every operation this daemon signed before
    /// it put one there carries a counter instead.
    NotRecorded,
}

impl Signed {
    /// Reads an operation's time field.
    #[must_use]
    pub fn from_ts(ts: u64) -> Self {
        crate::clock::operation_time(ts).map_or(Self::NotRecorded, |time| Self::At { time })
    }
}

/// What an operation does, and to whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Act {
    /// Creates the network.
    Founds,
    /// Admits a device.
    Admits(Named),
    /// Revokes a device.
    Revokes(Named),
    /// Makes a device an admin.
    Promotes(Named),
    /// Makes an admin a member.
    Demotes(Named),
    /// Gives a device a new name.
    Renames(Named, String),
    /// Replaces the network's parameters.
    SetsParameters,
    /// Changes a device's settings: its mode, groups, address or relay.
    ChangesSettings(Named),
    /// Admits a batch of devices, with how many and the label it carries.
    AdmitsBatch {
        /// How many devices the batch admits.
        count: u64,
        /// The label the batch carries, as written by whoever signed it.
        label: String,
    },
    /// Changes who may open towards the members of these groups.
    SetsPolicy(Vec<String>),
}

impl Act {
    /// Whether this is a revocation — the act whose non-arrival leaves a device
    /// admitted somewhere.
    #[must_use]
    pub const fn is_revocation(&self) -> bool {
        matches!(self, Self::Revokes(_))
    }
}

impl fmt::Display for Act {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Founds => f.write_str("the founding of this network"),
            Self::Admits(device) => write!(f, "admission of {device}"),
            Self::Revokes(device) => write!(f, "revocation of {device}"),
            Self::Promotes(device) => write!(f, "promotion of {device} to admin"),
            Self::Demotes(device) => write!(f, "demotion of {device} to member"),
            // Once the rename is in force here, the name the device goes by
            // is the new one: by id alone then, not "renaming of studio to
            // studio".
            Self::Renames(device, to) if device.name.as_ref() == Some(to) => {
                write!(f, "renaming of [{}] to {}", device.id, shown(to))
            }
            Self::Renames(device, to) => write!(f, "renaming of {device} to {}", shown(to)),
            Self::SetsParameters => f.write_str("a change to the network's parameters"),
            Self::ChangesSettings(device) => write!(f, "a change to the settings of {device}"),
            Self::AdmitsBatch { count, label } => {
                write!(f, "admission of a batch of {count} devices ({})", shown(label))
            }
            Self::SetsPolicy(groups) => {
                let groups: Vec<String> =
                    groups.iter().map(|group| shown(group).to_string()).collect();
                write!(f, "a change to who may open towards {}", groups.join(", "))
            }
        }
    }
}

/// A device's IPv4 address in a network, or why it is not usable here.
///
/// An address that silently is not there looks like the network being broken.
/// Saying why tells a person whether to use the name, the IPv6 address, or move
/// the network to another block. A device the network gives no address at all —
/// one admitted without an offset — has none to report, and is reached by IPv6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ipv4State {
    /// It holds this address, and it is usable on this device.
    Held(Ipv4Addr),
    /// It holds this address, and this device withholds it.
    Withheld {
        /// The address it holds in the network.
        address: Ipv4Addr,
        /// What it conflicts with on this device, in words.
        with: String,
    },
}

impl fmt::Display for Ipv4State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Held(address) => write!(f, "{address}"),
            Self::Withheld { address, with } => {
                write!(f, "IPv4 {address} withheld here: it conflicts with {}", shown(with))
            }
        }
    }
}

/// How a peer's session travels, as the transport said when the report was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Path {
    /// Straight to the peer.
    Direct,
    /// Through the network's relay: slower, for reasons that have nothing to do
    /// with the network's configuration.
    Relay,
}

impl From<transport::Path> for Path {
    fn from(path: transport::Path) -> Self {
        match path {
            transport::Path::Direct => Self::Direct,
            transport::Path::Relay => Self::Relay,
        }
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("direct"),
            Self::Relay => f.write_str("via relay"),
        }
    }
}

/// What a report from before [`Peer::name_resolves`] is read as.
const fn name_resolves_by_default() -> bool {
    true
}

/// One other device, as the daemon can describe it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    /// Its name under the network's suffix.
    pub name: String,
    /// Whether that name can be looked up. A name admitted before names were
    /// held to a DNS label may hold a space, an apostrophe or a dot, and then
    /// nobody reaches the device by it until an admin renames it. Absent from an
    /// older daemon's report, where it reads as `true`.
    #[serde(default = "name_resolves_by_default")]
    pub name_resolves: bool,
    /// Its short id.
    pub id: String,
    /// Its overlay address.
    pub address: Ipv6Addr,
    /// Its IPv4 address, or why it has none here.
    pub ipv4: Option<Ipv4State>,
    /// Whether a session to it exists now, or existed once.
    pub reachable: bool,
    /// How its session travels, while one is open and the transport can tell.
    pub path: Option<Path>,
    /// Whether the line above is current or remembered.
    pub standing: Standing,
    /// When this device last had a session with it that spoke.
    pub last_contact: Contact,
    /// Whether the roster makes it an admin: what an admin is offered to
    /// demote. Written only when it is one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub admin: bool,
    /// The access groups it carries (`access-control`). Written only when it
    /// carries any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// For a light member, the bytes of policy leaves it declared it keeps,
    /// 0 for none (`access-control` D16). Written only for a light member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_room: Option<u64>,
}

/// A network's access policy as [`Outcome::PolicyShown`] carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyShown {
    /// What this device calls the network.
    pub network: String,
    /// Each destination group's entries, by group.
    pub leaves: Vec<PolicyLeafShown>,
    /// The same as a file, to export or edit and apply.
    pub file: String,
}

/// One destination group's entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLeafShown {
    /// The destination group.
    pub group: String,
    /// Who may open towards it.
    pub entries: Vec<crate::policing::EntryText>,
}

/// What a change would do, as [`Outcome::PolicyPreview`] carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPreview {
    /// What this device calls the network.
    pub network: String,
    /// The change, in words.
    pub change: String,
    /// Every pair of classes whose allowance changes.
    pub lines: Vec<crate::policing::PreviewLine>,
    /// How many acts it signs: one, unless the change is larger than an
    /// operation carries.
    pub acts: usize,
    /// Whether it is the network's first policy: a device that has not been
    /// updated then stops receiving the roster until it is.
    pub first: bool,
    /// The root of the state the preview was made against, hex: sent back to
    /// confirm, so what is signed is what the person saw, or nothing.
    pub against: String,
}

/// A device this device holds as revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoked {
    /// The device, by the name it was admitted under.
    ///
    /// Admitted, not current: a revoked device has no current name, and
    /// reconstructing the one it had when it was revoked would be a second
    /// derivation of the roster to get wrong.
    pub device: Named,
    /// Every revocation of it held here. Two admins can each revoke it.
    pub revocations: Vec<Revocation>,
    /// When this device last had a session with it that spoke.
    pub last_contact: Contact,
}

/// One signed revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    /// The admin that signed it, or `None` for the founder.
    pub by: Option<Named>,
    /// Why, as that admin wrote it.
    pub reason: String,
    /// What the revoking device's clock said. A claim, not a fact about when.
    pub signer_clock: Signed,
}

/// A device the roster has evidence against, and the evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accused {
    /// The device that signed both histories.
    pub device: Named,
    /// How many conflicting pairs from it are held. One is shown.
    ///
    /// A device can produce evidence against itself without limit, and every pair
    /// of its concurrent operations counts, so the pairs are counted rather than
    /// listed.
    pub pairs: usize,
    /// One of the two operations.
    pub first: Branch,
    /// The other.
    pub second: Branch,
}

/// One branch of an equivocation.
///
/// Deliberately without a time. Both operations were signed by the accused, so
/// their times are its own account of when it acted, and a person comparing two
/// branches by time would be comparing claims made by the party under suspicion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Branch {
    /// What the operation does.
    pub does: Act,
    /// Its causal depth, while the roster still holds its place in the history.
    pub depth: Option<u64>,
}

/// Where a network's signing key is kept, on **this** device.
///
/// A fact about this device alone. It is never said about a peer: this device
/// cannot observe how somebody else holds their key, and stating it would be
/// presenting an assumption as an observation — the thing §2.5 is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Custody {
    /// In a key store that will not give it up, and asks before it signs.
    KeyStore,
    /// In a file this device holds, protected as the platform protects a local
    /// secret.
    ///
    /// On a machine with no key store that could do better this is the honest
    /// answer and the only one; on a machine that has one it is a network that
    /// predates this and is refused rather than carried.
    HeldHere,
    /// In a file this device holds, sealed with a passphrase a person chose.
    ///
    /// Its own kind, and **never** reported as a key store: whoever obtains the
    /// file can try passphrases away from this machine for as long as they
    /// like, so the passphrase is the whole of the protection. A person reading
    /// the report must be able to tell that from a key that never leaves the
    /// hardware.
    Passphrase,
    /// Nowhere: this device is a member of the network, and keeps only the
    /// public half of its signing key, from which its id derives. The private
    /// half signed the join's proof and was cleared.
    None,
}

impl fmt::Display for Custody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyStore => f.write_str("in this machine's key store"),
            Self::HeldHere => f.write_str("in a file on this device"),
            Self::Passphrase => f.write_str("in a file sealed with a passphrase"),
            Self::None => f.write_str("none: this device is a member, and holds no signing key"),
        }
    }
}

/// A relay a network is moving away from, and when it stops being used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLeaving {
    /// The relay being left.
    pub relay: String,
    /// When everybody moves off it.
    pub until: SystemTime,
}

/// Who moved a network's relay to the one it is on, and when (F-24).
///
/// Said on every device because an unannounced move is the clearest sign that
/// something is wrong: an admin's relay can see who talks to whom, and drop the
/// founder's sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayMoved {
    /// The relay moved to: what this says is about that relay alone.
    pub relay: String,
    /// The device that signed the move, as it is named; `None` for the
    /// founder's words.
    pub by: Option<String>,
    /// When the move was signed, as the operation says, in milliseconds since
    /// the epoch.
    pub at: u64,
}

/// One network this device holds, as the report describes it.
///
/// Everything here belongs to one network and is true of no other. A report that
/// gathered faults, peers or outstanding operations across networks would be
/// attributing one network's trouble to another, which is worse than saying
/// less.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    /// What this device calls it.
    pub label: String,
    /// Whether its tunnel is up.
    pub tunnel: Tunnel,
    /// Whether the lines below are current or remembered.
    pub standing: Standing,
    /// This device's own overlay address in it, once the parameters are known.
    pub address: Option<Ipv6Addr>,
    /// This device's own IPv4 address in it, or why it has none, once the roster
    /// holds this device.
    pub ipv4: Option<Ipv4State>,
    /// This device's own name in it, under the network's suffix, once the roster
    /// holds it.
    ///
    /// Reported so that a surface showing "this device, here" shows the name the
    /// other devices see, and not the local label, which nobody else sees.
    pub name: Option<String>,
    /// This device's own short id in it. Each network gives the device a different
    /// identity, so this is true of this network only.
    pub id: String,
    /// Whether this device is an admin of it, and so may admit and revoke.
    ///
    /// A surface offers those acts only where this holds. Offering them elsewhere
    /// would be offering something the roster refuses after the lock was asked for.
    pub admin: bool,
    /// Where this device keeps this network's signing key.
    pub custody: Custody,
    /// Whether that key is one this device keeps only until its demotion is
    /// settled: it was an admin, is a member now, and destroys the key once the
    /// demotion is beneath the roster's base, where nothing can void it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key_until_settled: bool,
    /// Who revoked this device from it, where it holds its own revocation:
    /// "the founder", or an admin by name and short id (offline-founder design
    /// §16). It issues no invite and signs nothing as an admin there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    /// The names more than one device of it answers to, each with those
    /// devices. Such a name resolves for neither; an admin renames one
    /// (`recovery-repairs` design §6). Two admins admitting one name apart
    /// meet in it when their branches merge.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_names: Vec<SharedName>,
    /// Whether this network was taken from somebody rather than always this
    /// person's.
    ///
    /// Said rather than left to look as though it had always been so. A network
    /// changing hands is a thing that happened, and a report that showed only
    /// the result would make a quiet act of a deliberate one.
    pub owner_taken: bool,
    /// The relay it uses, as its roster names it.
    ///
    /// Reported because the daemon and the person looking at it can be reading
    /// two different rosters: the daemon elevated and writing to one profile, a
    /// command run as the person and writing to another. Nothing else in this
    /// report would show it, and it cost a day of two-machine testing once.
    pub relay: Option<String>,
    /// The relay this network is moving away from, while the move lasts.
    ///
    /// **Shown because whoever runs the old relay needs to know it is still
    /// needed.** Switched off before the end, it strands every device that has
    /// not come back yet. `None` after the end, whatever the parameters still say.
    #[serde(default)]
    pub relay_leaving: Option<RelayLeaving>,
    /// Who moved the relay to the one it is on, and when, where it was moved
    /// at all: on every device, until the next move.
    #[serde(default)]
    pub relay_moved: Option<RelayMoved>,
    /// Why the network's names are not answered on this machine, where they
    /// are not: the domain this machine already sends elsewhere that the
    /// suffix would take, and where it goes (F-26).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names_withheld: Option<String>,
    /// Whether the network has no freshness window: a revocation then does
    /// not bind on a device cut off from the network (F-27).
    #[serde(default)]
    pub windowless: bool,
    /// Whether the network has an access policy: who may open towards whom is
    /// then limited (`access-control`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub policy: bool,
    /// This device's own access groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// The network's IPv4 block, `a.b.c.d/len`, once the parameters are known:
    /// every device's address is its base plus the device's offset.
    #[serde(default)]
    pub ipv4_block: Option<String>,
    /// Devices in it the roster has evidence of having signed two histories.
    ///
    /// Its own field rather than a fault, because only the latest fault is
    /// shown and a detection would vanish behind a dial failure that repeats
    /// every minute.
    pub accused: Vec<Accused>,
    /// The other devices in it: the first page of them, by id, at most
    /// [`PEERS_PAGE`]. The rest are asked a page at a time
    /// ([`Command::Peers`] with `after`): a network of a million boards is not
    /// put into every answer.
    pub peers: Vec<Peer>,
    /// How many other devices it holds, listed here or not. Zero from a
    /// daemon before pages, whose `peers` were all of them.
    #[serde(default)]
    pub peer_count: usize,
    /// How many of them this device has a session with now.
    #[serde(default)]
    pub reachable_count: usize,
    /// Where the next page of `peers` begins, while more remain.
    #[serde(default)]
    pub peers_after: Option<String>,
    /// Its full members other than this device: the devices its light members
    /// turn to, and those an anchor is chosen from. Few in any network.
    #[serde(default)]
    pub full_members: Vec<Named>,
    /// How many devices this device holds as revoked from it.
    ///
    /// What this device knows, not an account of the network: a revocation signed
    /// elsewhere that has not arrived is not counted. The devices themselves are
    /// asked a page at a time ([`Command::Revoked`]): they only grow, and a
    /// network's history is not put into every answer.
    #[serde(default)]
    pub revoked_count: usize,
    /// What is wrong in it now: the latest fault, if recent.
    ///
    /// One, and no history. The history is the service's log; a surface needs
    /// to say whether something is wrong now, and a list of the last handful
    /// kept showing failures long since over.
    #[serde(default)]
    pub problem: Option<crate::node::Fault>,
    /// Why this device cannot confirm this network's roster, if it cannot.
    ///
    /// `None` is a roster confirmed within the time the network allows. Anything
    /// else means this device is refusing peers that are not administrators, and
    /// a surface that did not show it would leave a person watching their devices
    /// stop answering with nothing anywhere saying why.
    pub confirmation: Option<Unconfirmed>,
    /// A request one of this network's invites brought, waiting for a person
    /// to approve or reject it: the name it was invited under.
    ///
    /// So that a phone can notify, and offer the pending list: the command that
    /// issued the invite may have ended hours ago. `None` when nothing waits.
    #[serde(default)]
    pub arrived: Option<String>,
    /// The network's anchors: the full members its light members turn to
    /// first. Empty where it has none, which is a normal state.
    #[serde(default)]
    pub anchors: Vec<Named>,
}

/// Why a device cannot confirm a network's roster.
///
/// Three states, because what a person does about them differs. Collapsing them
/// into one flag would leave the commonest of them — a network whose admins have
/// not signed anything — indistinguishable from a clock that is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Unconfirmed {
    /// The network's window passed with nothing fresher accepted.
    Stale,
    /// No snapshot has ever been accepted for this network.
    NeverAttested,
    /// This device's clock moved, so elapsed time cannot be read from it.
    ClockMoved,
}

impl fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stale => "not confirmed within the time this network allows",
            Self::NeverAttested => "never confirmed: no snapshot has been accepted for it",
            Self::ClockMoved => "cannot be dated: this device's clock moved backwards",
        })
    }
}

impl Unconfirmed {
    /// What a person can do about it, in one sentence.
    ///
    /// **Reachability, not an errand.** It used to say *reach an administrator*,
    /// because only a person present at an admin device could make it sign the
    /// thing this one is waiting for. An admin's daemon now attests on its own,
    /// every few hours and whenever its heads move, so what is missing is not
    /// somebody's attention — it is a path between the two devices.
    #[must_use]
    pub const fn remedy(self) -> &'static str {
        match self {
            Self::Stale | Self::NeverAttested => {
                "an administrator's device has to become reachable from here — one attests on its own every few hours, and this device is waiting for the next. Until then it carries no traffic to devices that are not administrators."
            }
            Self::ClockMoved => {
                "check this device's clock, then let an administrator's device become reachable from here. Until then it carries no traffic to devices that are not administrators."
            }
        }
    }
}

/// A network directory this device could not carry, as the report describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unusable {
    /// The directory it was found under.
    pub label: String,
    /// Why it could not be carried.
    pub cause: Trouble,
}

/// What stopped a network directory from being carried.
///
/// # Why this is a value and not a sentence
///
/// A sentence written here is a sentence in the daemon's language, and every
/// surface that draws it shows it in that language whatever the person reads. It
/// arrived on an Italian phone as an English paragraph in the middle of an
/// Italian screen. A value lets each surface say it in its own words, which is
/// what every other thing in this report already does.
///
/// # Why each one names a part and not a guess
///
/// The first version of this worked out what to say from **which files were
/// present** — identity there, roster there, therefore the roster must be the
/// trouble. It was wrong on the first real failure: the roster read and derived
/// perfectly, and what would not open was the identity, which a phone keeps in
/// its keystore and which exists as a file either way. A person was told their
/// network's history was damaged when it was intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trouble {
    /// No identity for this device is there. Nothing can prove membership.
    NoIdentity,
    /// The identity is there and will not open.
    ///
    /// On a phone it is sealed by the keystore, so this is what a lost or
    /// replaced keystore entry looks like. The roster may be perfectly good.
    IdentityWillNotOpen,
    /// An identity and no roster: nothing arrived, or what arrived was lost.
    NoRoster,
    /// The roster is there and this build will not load it.
    RosterRefused,
    /// The roster loads and describes no network this device belongs to.
    RosterProvesNothing,
    /// A folder under the networks directory that this daemon did not make.
    NotOurs,
    /// It holds a network and does not say who it is for.
    ///
    /// Reported rather than handed to whoever asks. A machine may hold networks
    /// for more than one person, so *whose* is not a question a daemon may
    /// answer by default.
    NoOwner,
    /// It is somebody else's.
    ///
    /// **Not** a fault, and named separately so that it never reads as one: the
    /// network is perfectly good and this person may not use it.
    SomebodyElses,
    /// Its directory was changed by something other than this daemon, or holds
    /// no checkpoint this machine signed: what it says is not believed.
    ChangedOutside,
}

impl Trouble {
    /// Whether joining again is what fixes it.
    #[must_use]
    pub const fn rejoining_fixes_it(self) -> bool {
        matches!(
            self,
            Self::NoIdentity | Self::NoRoster | Self::IdentityWillNotOpen | Self::ChangedOutside
        )
    }
}

impl fmt::Display for Trouble {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoIdentity => {
                "there is no identity for this device here, so nothing can prove membership of that network. Joining again is what gives this device a new one."
            }
            Self::IdentityWillNotOpen => {
                "this device's identity for that network is here and will not open. The roster may be perfectly good; what is lost is the key that proves this device is in it. Joining again is what gives this device a new one."
            }
            Self::NoRoster => {
                "this device has an identity for that network and no roster. Nothing arrived, or what arrived was lost. Joining again is what fixes it."
            }
            Self::RosterRefused => {
                "that network's roster is here and this version will not load it. It was written by a build whose rules differ — a network made before this build is founded again — or the file has been damaged. Nothing has been removed."
            }
            Self::RosterProvesNothing => {
                "that network's roster is here and describes no network this device belongs to. Nothing has been removed."
            }
            Self::NotOurs => {
                "this folder is not one this daemon made. Nothing has been removed, and no network was lost."
            }
            Self::NoOwner => {
                "that network does not say who it is for. This machine can hold networks for more than one person, so it is not given to whoever asks first. Founding or joining it again records who it belongs to."
            }
            Self::SomebodyElses => {
                "that network belongs to somebody else on this machine. Nothing is wrong with it, and it is not yours to use."
            }
            Self::ChangedOutside => {
                "that network's folder was changed by something other than this program, or this machine never vouched for it, so what it holds is not believed. Nothing has been removed. Remove it, or be invited into the network again."
            }
        })
    }
}

/// How many devices a page of a network's peers holds at most.
pub const PEERS_PAGE: usize = 100;

/// A page of a network's other devices, by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersPage {
    /// The network.
    pub network: String,
    /// The devices, at most [`PEERS_PAGE`].
    pub peers: Vec<Peer>,
    /// Where the next page begins, while more remain.
    pub after: Option<String>,
}

/// A page of the devices a network holds as revoked, by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedPage {
    /// The network.
    pub network: String,
    /// The devices, at most [`PEERS_PAGE`].
    pub revoked: Vec<Revoked>,
    /// Where the next page begins, while more remain.
    pub after: Option<String>,
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Whether the person this was answered for may stop the daemon.
    ///
    /// **So that a surface can offer only what would be allowed.** A tray that
    /// offered *Stop* to somebody who would be refused is a tray that teaches
    /// people to ignore it, and a surface guessing at the answer from its own
    /// token would be a second decision beside the one that counts. The daemon
    /// already identified whoever asked; this is that answer, handed back.
    ///
    /// True on a platform that draws no distinction between people: a phone has
    /// one person, and what they may do with their own daemon is everything.
    #[serde(default)]
    pub may_stop_the_daemon: bool,

    /// Whether they could stop it after confirming at the platform's own
    /// prompt: an administrator at an unelevated console.
    ///
    /// **For offering, never for deciding.** A tray runs unelevated, so without
    /// this it would never offer stopping to anybody. The stop it offers is
    /// asked again by an elevated process, and that is what the daemon decides.
    #[serde(default)]
    pub could_stop_the_daemon: bool,

    /// How many networks on this machine belong to somebody else.
    ///
    /// **A count, and nothing else about them.** A person who owns none must
    /// still be able to tell *«this machine holds nothing»* from *«this machine
    /// holds two networks and neither is yours»*, because the first is something
    /// to do and the second is somebody to ask. Their labels, addresses and
    /// devices are not this person's to read, and a label is often the most
    /// telling thing about a network there is.
    ///
    /// Always zero where the platform draws no distinction between people.
    #[serde(default)]
    pub elsewhere: usize,
    /// The networks this device holds, in the order it keeps them.
    ///
    /// Empty means this device holds none, which is a state and not a failure.
    /// It looks identical to a network that is down — no address, no peers,
    /// nothing installed — and the remedies are opposites: one is `up`, the
    /// other is founding or joining. A report that conflated them would send a
    /// person to the wrong command and tell them nothing about why it failed.
    pub networks: Vec<Network>,
    /// Network directories that are on disk and could not be carried.
    ///
    /// Reported rather than omitted. A daemon that silently held one fewer
    /// network than its owner believed would be the same class of quiet as one
    /// that replaced an identity it could not read.
    pub unusable: Vec<Unusable>,

    /// Something that just happened, when a command has news of its own.
    ///
    /// `None` for the ordinary reports, which describe a state rather than an
    /// event.
    pub note: Option<String>,

    /// Why this machine cannot hold an admin's key, if it cannot.
    ///
    /// A fact about the machine rather than about any one network, which is why
    /// it sits here and not beside each of them. A person reading a device that
    /// holds no network at all still needs it: it is the answer to why founding
    /// was refused.
    pub admin_refusal: Option<String>,

    /// Where the daemon keeps its state, when it was told to keep it somewhere
    /// other than its platform's default. `None` at the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_directory: Option<String>,

    /// What this daemon holds waiting on this person, in words: a founding or a
    /// move stopped on a relay's key, a join, an admission at the code. `None`
    /// when nothing waits, or when what waits is somebody else's.
    ///
    /// It is what refuses the next founding, join or invite, so a person who
    /// was refused can read here what it is, and cancel it.
    #[serde(default)]
    pub waiting_on: Option<String>,
}

/// How a refusal says an invite for the same name is still open: a surface
/// that finds it there can offer to come back to it, or to withdraw it.
pub const INVITE_STILL_OPEN: &str = "is still open or waiting for approval";

/// How a refusal ends when something already waits on a person: a surface
/// that finds it there can offer the way to cancel it.
pub const ALREADY_WAITING: &str = "nothing else starts until it is finished or cancelled";

impl Report {
    /// The same report, with a line about what just happened.
    ///
    /// Used after an enrolment, where the interesting thing is not the state but
    /// what the other machine said about the network it was given.
    #[must_use]
    pub fn with_note(mut self, note: &str) -> Self {
        self.note = Some(note.to_owned());
        self
    }

    /// Whether this device holds a network at all.
    #[must_use]
    pub const fn holds_a_network(&self) -> bool {
        !self.networks.is_empty()
    }

    /// The one network this device holds, where it holds exactly one.
    ///
    /// For callers that predate a device being able to hold several and read the
    /// same either way.
    #[must_use]
    pub fn only(&self) -> Option<&Network> {
        match self.networks.as_slice() {
            [one] => Some(one),
            _ => None,
        }
    }
}

/// A signing key the daemon needs and cannot make.
///
/// Inert, like [`SignaturesWanted`]: it names a key that does not exist yet and
/// grants nothing. `network` is here because the key store's own prompt names
/// it — that prompt is fixed when the key is made and cannot name an act, which
/// is why there is one key per network and not one per act.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyWanted {
    /// What the answer must carry back, so one answer completes one act.
    pub id: String,
    /// What to call the key in the key store.
    pub name: String,
    /// The network it is for, which is what a person will be shown — empty
    /// while it is being joined, when it has no name here yet.
    pub network: String,

    /// Where the key is to be kept, where the platform keeps keys in a
    /// directory of the daemon's: the command line uses this one and no other,
    /// after judging it. `None` is the platform's default place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,
}

/// Everything one act needs signed by a key held outside this process.
///
/// Carried to whichever component can reach that key — on Windows and Linux the
/// command line, running as the person, because the key store (or the TPM, or
/// the passphrase) will only answer there.
///
/// **A batch.** An act can need several signatures — an operation, and the
/// snapshot over the roster once it is in; a revocation, and the admission that
/// replaces it — and none depends on another's signature. So all of them are
/// prepared before any is made, shown to the person together, authorised once,
/// and answered in one [`Command::Signed`]. The daemon applies them together or
/// not at all.
///
/// It is inert. Holding one grants nothing: the bytes are public, the key is
/// named and not given, and answering with a signature over anything else is
/// refused by the side that made the request. What it is *for* is the person:
/// each item's [`ToSign::payload`] is the act itself, so the component that asks
/// them can read what is about to happen out of the bytes that will happen,
/// rather than out of a description sent beside them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturesWanted {
    /// Which pending batch this is, so the answer can be matched to it.
    ///
    /// Single use. An answer to an id that has been answered, or that was never
    /// issued, is refused.
    pub id: String,
    /// The name the key store knows the signing key by. One key signs the whole
    /// batch.
    pub key: String,
    /// What this machine calls the network whose key this is.
    ///
    /// **Empty while the network is being joined**: it has no name here until it
    /// arrives, and a surface says *the network being joined* instead.
    ///
    /// **Whose key, not what act.** It is here so a person holding several
    /// networks knows which passphrase is being asked for; it says nothing about
    /// what is being signed, which is read from the items. A daemon that lied
    /// about it could at most have a person type another network's passphrase,
    /// which unlocks nothing and signs nothing. Where the person named the
    /// network on the command line, the command line checks this against that.
    pub network: String,
    /// What is to be signed, in the order it takes effect.
    pub items: Vec<ToSign>,

    /// Where the key is kept, as in [`KeyWanted::keys`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,

    /// The founder's keys, when this batch is the founder's to sign: the
    /// surface asks for the words, checks the key they make is this one, and
    /// signs with it. `None` for a batch this device's own key signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub founder: Option<FounderPublic>,
}

/// The most items one batch may hold.
///
/// The largest act there is — a revocation, the admission replacing it, the
/// settings its invite chose, and the snapshot over them — is four. A batch is
/// shown to a person whole, and a list nobody reads is not consent.
pub const MOST_IN_A_BATCH: usize = 4;

/// One thing in a batch to be signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToSign {
    /// What the signature will become.
    pub kind: SigningKind,
    /// The exact bytes to sign — no more, and nothing derived from them.
    pub message: Vec<u8>,
    /// The artifact those bytes commit to, for a person to be shown.
    ///
    /// Empty for a proof of possession, whose signature is the whole artifact and
    /// which is not an administrative act a person authorises separately.
    pub payload: Vec<u8>,
}

impl ToSign {
    /// The item a prepared request becomes on the wire.
    #[must_use]
    pub fn from_request(request: &identity::detached::SigningRequest) -> Self {
        Self {
            kind: request.kind().into(),
            message: request.message().to_vec(),
            payload: request.payload().to_vec(),
        }
    }
}

/// What a pending signature will become once it is made.
///
/// A separate type from `identity`'s, deliberately: this one crosses a process
/// boundary and has to encode, and `identity` has no business gaining a
/// serialisation format because Windows needed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SigningKind {
    /// A roster operation — the administrative acts.
    Operation,
    /// A roster snapshot.
    Snapshot,
    /// A joining device's proof that it holds the key it presented.
    Possession,
}

impl From<identity::detached::RequestKind> for SigningKind {
    fn from(kind: identity::detached::RequestKind) -> Self {
        match kind {
            identity::detached::RequestKind::Operation => Self::Operation,
            identity::detached::RequestKind::Snapshot => Self::Snapshot,
            identity::detached::RequestKind::Possession => Self::Possession,
        }
    }
}

/// Who asked, as far as the platform can tell.
///
/// The portable half **never interprets one of these**. It stores what the
/// platform gave it and asks the platform whether two are the same person. A
/// security identifier on Windows means nothing on a phone, and a portable half
/// that understood one would be a portable half with a Windows assumption in it.
///
/// It is also never taken from anything a client sent. A caller that could say
/// who it is, is a caller that can say it is somebody else — the platform reads
/// it from the channel and hands it over, and nothing on the wire carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Caller {
    /// A platform that does not distinguish between people, and says so.
    ///
    /// A phone is one: the device is the person's, there is no second account,
    /// and inventing an identifier would be inventing a distinction that does
    /// not exist there.
    Unattributed,
    /// Somebody the platform identified, by a name only it reads.
    Identified {
        /// What the platform calls them. Compared, never interpreted.
        name: String,
        /// Whether they may act on the **machine** and not only on their own
        /// things.
        ///
        /// Deliberately not called *administrator*: that is one platform's word
        /// for it, and the portable half asking whether somebody is a Windows
        /// administrator would be the portable half knowing about Windows. What
        /// it needs is the distinction, and the platform draws it.
        privileged: bool,
        /// Whether they are not privileged now and could be, by confirming it —
        /// an administrator at an unelevated console, who is one prompt away.
        ///
        /// **Decides nothing.** A surface uses it to offer an act that it will
        /// then ask for again, from a process that did confirm; this caller is
        /// still refused anything [`Self::may_act_on_the_machine`] would refuse.
        could_be_privileged: bool,
    },
}

impl Caller {
    /// Whether this caller could act on the machine after confirming it at the
    /// platform's own prompt. For offering, never for deciding.
    #[must_use]
    pub const fn could_act_on_the_machine(&self) -> bool {
        matches!(self, Self::Identified { could_be_privileged: true, .. })
    }

    /// Whether this caller may act on the machine rather than on their own
    /// things only.
    ///
    /// False where the platform draws no distinction: a phone has one person,
    /// and a *privileged* one there would be a distinction with nothing on the
    /// other side of it.
    #[must_use]
    pub const fn may_act_on_the_machine(&self) -> bool {
        matches!(self, Self::Identified { privileged: true, .. })
    }

    /// The name this caller is known by, where the platform gives one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Unattributed => None,
            Self::Identified { name, .. } => Some(name),
        }
    }

    /// Whether this caller is the one a network was recorded for.
    ///
    /// A network with no owner recorded belongs to nobody, and answering *yes*
    /// for it would hand it to whoever asked first. That is why it is a refusal
    /// and not a default.
    #[must_use]
    pub fn is(&self, owner: Option<&str>) -> bool {
        match (self, owner) {
            // Where the platform draws no distinction, there is nobody for a
            // network to belong to and nothing to check.
            (Self::Unattributed, None) => true,
            (Self::Identified { name, .. }, Some(owner)) => name == owner,
            // An owned network on a platform that cannot say who is asking, and
            // an unowned one where it can: both are a state nothing produces,
            // and guessing which way to resolve them is how a network ends up
            // belonging to whoever asked.
            _ => false,
        }
    }
}

/// The word every refusal for want of authority carries.
///
/// **So that the two refusals cannot be confused.** A person told *«that is not
/// allowed»* with no more has to guess whether they are being told about this
/// machine or about the network, and the two have entirely different remedies:
/// one is an account, the other is an admin. A refusal from here says
/// authorisation and never says membership.
pub const AUTHORISATION: &str = "not authorised";

/// What a command needs of whoever asks it.
///
/// **The whole table, in one place and as a value.** Scattered through the
/// handler, each arm would be a decision somebody could forget to make — and the
/// arm that forgot would be the one that let anybody through, because doing
/// nothing is doing nothing. Here, a command with no entry does not compile.
///
/// It says nothing about *what comes back*. Reading is allowed to everybody
/// because what a person is shown is bounded by what is theirs, which is a
/// property of the report and not of this.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Needs {
    /// Anybody the channel could identify.
    ///
    /// Founding and joining make a network that has no owner yet, so there is
    /// nobody for them to need; reading is bounded by what the reader may see.
    Nobody,
    /// The person the named network belongs to.
    ///
    /// `None` is *the only one there is*, resolved where the command is
    /// answered, because a device holding one network should not have to name it.
    TheOwnerOf(Option<String>),
    /// The person whose act is in flight.
    ///
    /// Confirming, abandoning and signing act on something already begun, and it
    /// is begun by somebody. A second person completing another's enrolment is
    /// the hole this closes, and it is the same hole as the one
    /// `Pending::Founding` carries an owner to close.
    WhoeverBeganTheAct,
    /// Somebody who may act on the machine.
    TheMachine,
    /// The person the named network belongs to, acting as an administrator.
    ///
    /// Both, and each checked: an act on a network's behalf that changes the
    /// machine itself — its firewall — is neither the owner's alone nor the
    /// administrator's alone.
    TheOwnerOfAsAdministrator(Option<String>),
}

impl Command {
    /// Who may ask this.
    ///
    /// Exhaustive by construction: this matches on every variant with no
    /// wildcard, so a command added without an entry here is a build failure
    /// rather than a command anybody may ask.
    #[must_use]
    pub fn needs(&self) -> Needs {
        match self {
            // Whoever the act inside needs: signing as the founder changes who
            // signs, not who may ask.
            Self::AsFounder(inner) => inner.needs(),
            Self::Recover { network, .. }
            | Self::ReplaceFounder { network, .. }
            | Self::FounderSession { network, .. } => Needs::TheOwnerOf(network.clone()),
            Self::History { network, .. } => Needs::TheOwnerOf(network.clone()),
            // Reading. What comes back is bounded by what the reader may see.
            Self::Status | Self::Waiting => Needs::Nobody,
            // Opening a session with a member, as `peers` does with each.
            Self::Reach { network, .. } => Needs::TheOwnerOf(Some(network.clone())),
            Self::Peers { network, .. }
            | Self::Revoked { network, .. }
            | Self::Address { network }
            | Self::Pending { network } => {
                match network {
                    // Naming none is asking about everything this person holds,
                    // which is the same question as `Status`.
                    None => Needs::Nobody,
                    Some(_) => Needs::TheOwnerOf(network.clone()),
                }
            }

            // Making a network. There is nobody for it to belong to yet: the
            // owner is recorded as it comes into being, by whoever asked.
            Self::Found { .. } | Self::Join { .. } => Needs::Nobody,

            // Changing a tunnel, or acting on a roster.
            Self::Up { network }
            | Self::Down { network }
            | Self::Invite { network, .. }
            | Self::Withdraw { network, .. }
            | Self::Approve { network, .. }
            | Self::Provisioning { network }
            | Self::Reject { network, .. }
            | Self::Revoke { network, .. }
            | Self::RevokeVoiding { network, .. }
            | Self::RevokeFrom { network, .. }
            | Self::StageBatch { network, .. }
            | Self::AdmitBatch { network, .. }
            | Self::Rename { network, .. }
            | Self::Demote { network, .. }
            | Self::SetAnchors { network, .. }
            | Self::SetIpv4Block { network, .. }
            | Self::GiveIpv4 { network, .. }
            | Self::Route { network, .. }
            | Self::Groups { network, .. }
            | Self::Policy { network, .. }
            | Self::ChangeRelay { network, .. } => Needs::TheOwnerOf(network.clone()),
            Self::Expose { network, .. } | Self::Unexpose { network, .. } => {
                Needs::TheOwnerOfAsAdministrator(network.clone())
            }
            Self::Exposed { network } => match network {
                // All of this person's: answered from what they own, as `Status` is.
                None => Needs::Nobody,
                Some(_) => Needs::TheOwnerOf(network.clone()),
            },
            Self::Forget { label, .. } => Needs::TheOwnerOf(Some(label.clone())),

            // Finishing something already begun.
            Self::Confirm
            | Self::CancelJoin { .. }
            | Self::Abandon
            | Self::Signed { .. }
            | Self::KeyMade { .. }
            | Self::NotSigned { .. } => Needs::WhoeverBeganTheAct,

            // The machine's.
            Self::Stop | Self::TakeOwnership { .. } => Needs::TheMachine,
        }
    }
}

/// A network's history, as `history` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    /// What this machine calls the network.
    pub network: String,
    /// The operations held, newest first.
    pub entries: Vec<HistoryEntry>,
    /// When the list is complete from, in milliseconds since the epoch as the
    /// oldest operation held says: earlier acts are in the state and no longer
    /// listed.
    pub complete_from: u64,
    /// Whether anything was compacted away, so that `complete_from` is not the
    /// founding.
    pub compacted: bool,
}

/// One operation of a history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// When its author said it was written, in milliseconds since the epoch:
    /// the author's claim, not a fact.
    pub at: u64,
    /// The device that signed it, or `None` for the founder.
    pub by: Option<Named>,
    /// What it does.
    pub does: Act,
    /// `None` where it took effect; otherwise the roster's reason it took none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_effect: Option<String>,
    /// The operation's id, in hex: what a founder revocation names as the
    /// first act it voids ([`Command::RevokeFrom`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
}

/// The founder's two public keys, as the control protocol carries them: hex,
/// 32 bytes each.
///
/// Public halves only. The words, and the private keys they make, stay in the
/// process that asked a person for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FounderPublic {
    /// The signing key.
    pub signing: String,
    /// The transport key.
    pub transport: String,
}

impl FounderPublic {
    /// The keys, as hex.
    #[must_use]
    pub fn of(keys: &roster::types::FounderKeys) -> Self {
        Self {
            signing: roster::hex::encode(keys.signing()),
            transport: roster::hex::encode(keys.transport()),
        }
    }

    /// The keys these are.
    ///
    /// # Errors
    ///
    /// When either is not 32 bytes of hex, or the two are the same key.
    pub fn keys(&self) -> Result<roster::types::FounderKeys, String> {
        let read = |text: &str| -> Result<[u8; 32], String> {
            roster::hex::decode(text)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| "the founder's key is not 32 bytes of hex".to_owned())
        };
        roster::types::FounderKeys::new(read(&self.signing)?, read(&self.transport)?)
            .map_err(|_| "the founder's two keys are the same key".to_owned())
    }
}

/// What a person asked for.
///
/// Not `Copy` any more: enrolment carries an invite, and a command that had to
/// be cheap to copy would have to keep it somewhere else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Command {
    /// Report the state of every network this device holds.
    Status,
    /// Bring a network's tunnel up.
    Up {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
    },
    /// Take a network's tunnel down.
    Down {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
    },
    /// List the other devices in a network.
    Peers {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The page after this one, as [`Network::peers_after`] or
        /// [`PeersPage::after`] gave it; `None` asks for the report, whose
        /// networks carry the first.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
    },
    /// List the devices a network holds as revoked, with every revocation of
    /// each.
    Revoked {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The page after this one, as [`RevokedPage::after`] gave it; `None`
        /// asks for the first.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
    },
    /// Opens a session with the member whose transport key is `transport`,
    /// now: a board just admitted learns it at once rather than at its next
    /// attempt.
    Reach {
        /// Which network, by name.
        network: String,
        /// The member's transport key, hex.
        transport: String,
    },
    /// Show this device's own overlay address in a network.
    Address {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
    },
    /// Stop the daemon, taking every network down.
    Stop,

    /// Invite a device into a network.
    ///
    /// Issues an invite — the network's relay, its id and a secret — and keeps,
    /// on this device only, what the device it brings will be: its name, role,
    /// mode, groups and address. From then on the daemon dials the rendezvous
    /// the invite implies, on its own, until a request arrives or the invite
    /// expires or is withdrawn. So the flow outlives the command: the request is
    /// kept, asking nobody, and listed by [`Command::Pending`] until a person
    /// answers it with [`Command::Approve`] or [`Command::Reject`].
    Invite {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The name the device is admitted under.
        name: String,
        /// Whether it is admitted as an admin.
        admin: bool,
        /// Whether it is admitted light. An admin cannot be.
        light: bool,
        /// The groups it joins.
        groups: Vec<String>,
        /// The IPv4 address it is assigned, inside the network's range.
        ipv4: Option<String>,
        /// How long the invite waits for its device's request, in minutes, or
        /// `None` for a day.
        minutes: Option<u32>,
    },

    /// Withdraw the invite for the device to be called `name`, while nothing has
    /// been signed through it.
    ///
    /// It takes no request from then on, and a request it brought that was
    /// waiting for a person is dropped.
    Withdraw {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The name the invite was issued for.
        name: String,
    },

    /// What a board provisioned for a network starts from, before it is
    /// admitted: what a production station writes into it
    /// (`scalable-membership` 15.4). Read only, and an administrator's.
    Provisioning {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
    },

    /// Everything waiting: the invites this device issued and the requests
    /// they brought, this device's own joins, and an act stopped on a person.
    Pending {
        /// Which network's invites, or `None` for every network this person
        /// holds.
        network: Option<String>,
    },

    /// Approve the request that arrived through the invite for `name`.
    ///
    /// Signs the admission, and the settings the invite chose, as any
    /// administrative act; the device is then given the network when it
    /// answers, by this device or by any full member the admission reaches.
    Approve {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The name the invite was issued for.
        name: String,
        /// Whether to take the name over from the device already holding it,
        /// **revoking that device** in the same act. A surface asks first, and
        /// shows the identifier it falls on.
        replace: bool,
    },

    /// Reject the request that arrived through the invite for `name`. Nothing
    /// is signed, and the invite takes no other.
    Reject {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The name the invite was issued for.
        name: String,
    },

    /// Join a network from an invite one of its admins issued.
    ///
    /// Through the daemon for the same reason founding is: the roster that
    /// arrives has to be the one the daemon is using. The device makes fresh
    /// keys, proves it holds them, and waits — at the rendezvous the invite
    /// implies and under its own transport key — until it is admitted or the
    /// join is cancelled. The command returns at once with the fingerprint a
    /// person may compare with the admin's; the join is listed by
    /// [`Command::Pending`] while it waits.
    Join {
        /// The invite, as text.
        invite: String,
        /// The name this device proposes for itself. The admin's record decides.
        name: String,
        /// Whether the person joins this device as an admin. Without it the
        /// device joins as a member: it makes its signing key in memory, proves
        /// it, and clears it, and asks nobody for anything. With it the key is
        /// made in the custody this platform gives an admin's. The invite must
        /// make the same role, or the admin's daemon refuses the request.
        ///
        /// Written only when set, so that a member's join reads as it always did.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        admin: bool,
    },

    /// Confirm whatever is waiting on this device's own person: a **founding**
    /// or a **relay change**, after a person has checked the key a relay's host
    /// said it serves. It carries no value, because the person is answering a
    /// question about something already on screen.
    Confirm,

    /// Drop the act that is waiting on a person, leaving the machine as it was.
    Abandon,

    /// Cancel a join in progress: it stops waiting, and its directory and keys
    /// go. An admission signed for it meanwhile stays in the network, for an
    /// admin to revoke.
    CancelJoin {
        /// The join, by the name the pending list gives it.
        label: String,
    },

    /// Remove a network from this device, carried or not.
    ///
    /// It discards the network's directory and **every key this device keeps
    /// for it, wherever it is kept**. A device cannot rejoin a network under an
    /// identity it has thrown away, so a surface asks first. It is local: the
    /// network is told nothing, and the other devices go on listing this one
    /// until an administrator revokes it.
    ///
    /// Refused while an enrolment for that network is waiting for a person, and
    /// refused with [`Outcome::OnlyAdmin`] when this device is the network's only
    /// admin and `last_admin` is not set.
    Forget {
        /// The network, by the name it is reported under.
        label: String,
        /// That the person was told this device is the network's only admin,
        /// and that nobody will be able to admit or revoke anything in it
        /// afterwards — and said yes. Absent reads as `false`.
        #[serde(default)]
        last_admin: bool,
    },

    /// Ask what the act waiting on a person has got to.
    ///
    /// It answers the question a surface has: **is anything held at all**. The daemon keeps one pending, and it is what refuses the next
    /// enrolment, so a surface whose own screens have ended needs to know whether
    /// the daemon still holds something before it offers to start another.
    /// [`Outcome::Done`] means nothing is held; every other answer names what is.
    /// A failure that is still held answers [`Outcome::Failed`] — which is why
    /// "nothing" cannot answer that too, however it is worded.
    Waiting,

    /// Create a network on this device.
    ///
    /// Through the daemon rather than in the process that typed it: the daemon
    /// holds the roster, and an operation appended to the log by another process
    /// is invisible to it until it restarts. That restart is what this exists to
    /// remove.
    Found {
        /// The founder's two public keys, derived from the words the person was
        /// shown and checked before this was sent.
        ///
        /// Required, with no default: a surface that does not make the words
        /// cannot found a network, rather than found one nobody can repair.
        founder: FounderPublic,
        /// What this device will call the network it is about to create.
        ///
        /// Local to this machine: it names the folder the network is kept in and
        /// nothing the network itself agrees on. It is supplied up front because
        /// the network's own id is the id of the operation that founds it, which
        /// cannot be known before the keys that sign it exist — and those keys
        /// need somewhere to be written.
        label: String,
        /// The name this device takes in its own network.
        name: String,
        /// The DNS suffix every name in the network sits under.
        suffix: String,
        /// The relay, if the network has one: `key@host:port`, or a host whose
        /// relay container is asked for its key (`crate::relay::Given`).
        relay: Option<String>,
        /// The network's IPv4 block, as `a.b.c.d/len`, or `None` for one the
        /// daemon proposes (`devices`).
        ///
        /// Text rather than a parsed range so a surface can hand over what a
        /// person typed and have the refusal come back in the daemon's words,
        /// before anything is signed.
        ipv4_range: Option<String>,
        /// How many devices the network is expected to hold, where no block is
        /// named: the daemon proposes one four times that, drawn at random
        /// among those free of this device's other networks and of the
        /// subnets it is on. `None` for `founding::DEFAULT_EXPECTED`.
        #[serde(default)]
        devices: Option<u32>,
        /// The freshness window, in days, or `None` for none: devices that
        /// hear nothing signed by an admin for that long turn cautious. It
        /// buys a bound on how long a cut-off island keeps talking to a device
        /// revoked elsewhere, at the cost of the island stopping; a network
        /// with an admin of its own wants none, which is the default.
        #[serde(default)]
        window_days: Option<u32>,
    },

    /// Replace the founder's keys with the ones made from new words: signed by
    /// the founder's current words, after the new ones were shown and checked.
    ReplaceFounder {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The new founder's public keys.
        founder: FounderPublic,
    },

    /// The operations this device holds, newest first, by who signed them and
    /// with what effect. A reading command: it signs nothing.
    History {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// Only those one author signed: a device by name or short id, or
        /// `founder`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<String>,
    },

    /// Open a founder session for the act that follows, where this device has
    /// no session with a full member: with the founder's transport key, to a
    /// member, syncing the roster first so the act is built on what the
    /// network holds now.
    ///
    /// The transport key alone, as hex: it opens a session and signs nothing.
    /// Held only until the founder's act ends, or a few minutes, then dropped.
    FounderSession {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The founder's transport key's seed, hex.
        transport: String,
    },

    /// Make this device an admin of the network with the founder's words,
    /// revoking the admins named.
    ///
    /// On a device that is already an admin, only the revocations. On a member,
    /// or a device the network revoked, a fresh admin identity for this device,
    /// admitted by the founder, the old one revoked in the same batch.
    Recover {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The admins to revoke, by name or short id. At most two.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        revoke: Vec<Target>,
        /// The person's answer where another device answers to this device's
        /// name: admit the new identity under a name no device answers to
        /// ([`Outcome::NameHeld`]). Absent, a recovery stops to ask.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        another_name: bool,
    },

    /// The act inside, signed with the founder's words instead of this device's
    /// key: an admin's act on a device that holds no admin key, or one whose
    /// admins are gone.
    ///
    /// Everything about the act is as it would be: what it does, what it is
    /// refused for, the batch shown. Only who signs changes, and with it the
    /// checks that are about this device's own key.
    AsFounder(Box<Command>),

    /// Expel a device from the network.
    ///
    /// Named exactly as the roster names it, and with a reason, because the log
    /// is append-only: a revocation made by mistake cannot be withdrawn, only
    /// followed by admitting the device afresh under a new identity.
    Revoke {
        /// Which network to expel the device from, or `None` when only one could
        /// be meant.
        network: Option<String>,
        /// The device, by the name it answers to or by its id.
        target: Target,
        /// Why, as the person wrote it.
        reason: String,
    },

    /// Add devices to the batch being put together for a network, before it is
    /// admitted: a batch file travels in parts, each well within what one
    /// command may carry. A batch for another network, or one admitted or
    /// abandoned, starts again.
    StageBatch {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The devices, in the file's order.
        devices: Vec<BatchDevice>,
    },

    /// Admit the batch put together with [`Command::StageBatch`], as one.
    ///
    /// Asked first without `reviewed`: the daemon answers with what the batch
    /// would do ([`Outcome::BatchReview`]) and signs nothing. Asked again with
    /// the names of the entries the person was shown would be skipped, it signs
    /// — unless the network moved since, and those are no longer the ones.
    AdmitBatch {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// A line a person reads: which lot this is.
        label: String,
        /// Whether its devices are admitted light.
        light: bool,
        /// The groups every device joins.
        groups: Vec<String>,
        /// Whether they are admitted IPv6 only. Otherwise each is given an
        /// offset from the lowest run of the network's block free and long
        /// enough for them all.
        #[serde(default)]
        ipv6_only: bool,
        /// The entries shown as skipped, once the person has reviewed it.
        reviewed: Option<Vec<String>>,
    },

    /// A revocation whose person was told what it voids, and said go ahead.
    ///
    /// What a surface sends after [`Outcome::WouldVoid`]: the same revocation,
    /// with the acknowledgement. Its own command rather than a flag on
    /// [`Command::Revoke`], so that what every surface already sends keeps
    /// asking first.
    RevokeVoiding {
        /// As [`Command::Revoke`]'s.
        network: Option<String>,
        /// As [`Command::Revoke`]'s.
        target: Target,
        /// As [`Command::Revoke`]'s.
        reason: String,
    },

    /// The founder's revocation of an admin that voids its acts from one the
    /// person chose (offline-founder design §15): that act, every act of the
    /// admin it does not rest on, and what rests on them. Sent only as the
    /// founder's ([`Command::AsFounder`]), after the person saw which acts.
    RevokeFrom {
        /// As [`Command::Revoke`]'s.
        network: Option<String>,
        /// As [`Command::Revoke`]'s.
        target: Target,
        /// As [`Command::Revoke`]'s.
        reason: String,
        /// The first act voided, by its id in hex, as `history` lists it.
        from: String,
        /// Devices the voiding brings back that the founder revokes again in
        /// the same act, each by the short id `history` names it with: the
        /// devices the voided acts revoked (offline-founder design §22).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        again: Vec<String>,
    },

    /// Make an admin of the network a member.
    ///
    /// Named as [`Command::Revoke`] names it, exactly, by name or by id. Nothing
    /// is signed for a device that is already a member, or for the network's
    /// only admin, this device included; whether this admin may demote that one
    /// (a founder) is the roster's, and refused in its words. The device keeps
    /// its signing key until the demotion is settled beneath the roster's base,
    /// and then destroys it.
    Demote {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The admin, by the name it answers to or by its id.
        target: Target,
    },

    /// Give a device a new name.
    ///
    /// Named as [`Command::Revoke`] names it, exactly, by name or by id. The new
    /// name is checked by the daemon, which lowers it and refuses one a resolver
    /// could not answer.
    Rename {
        /// Which network the device is in, or `None` when only one could be meant.
        network: Option<String>,
        /// The device, by the name it answers to or by its id.
        target: Target,
        /// The name it is to answer to, as the person typed it.
        name: String,
    },

    /// Set the network's anchor list: the full members light members turn to
    /// when the one that admitted them is off.
    ///
    /// The list given replaces the one held; none clears it. Signed like every
    /// administrative act. An anchor is a full member and nothing else, so the
    /// daemon refuses a device that is not one before anything is signed.
    SetAnchors {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The devices, by the names they answer to. Empty clears the list.
        anchors: Vec<Target>,
    },

    /// Show a device's access groups, or set them as an admin
    /// (`access-control`).
    ///
    /// Setting them answers [`Outcome::PolicyPreview`] first, with nothing
    /// signed: who would gain or lose what. Sent again with `confirm`, it signs.
    Groups {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The device, by the name it answers to.
        device: Target,
        /// The groups to give it; `None` shows them. Empty takes them all.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        set: Option<Vec<String>>,
        /// The root the preview a person confirmed was made against
        /// ([`PolicyPreview::against`]); `None` asks for the preview.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm: Option<String>,
    },

    /// The network's access policy: shown, changed, or replaced from a file
    /// (`access-control`).
    ///
    /// A change answers [`Outcome::PolicyPreview`] first, with nothing signed.
    /// Sent again with `confirm`, it signs.
    Policy {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// What to do.
        action: PolicyAction,
        /// The root the preview a person confirmed was made against
        /// ([`PolicyPreview::against`]); `None` asks for the preview.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm: Option<String>,
    },

    /// Move or resize a network's IPv4 block, as its admin.
    ///
    /// One change of its parameters: every device keeps its offset and holds
    /// the address it names in the new block, so every device moves at once
    /// and nothing is reconnected by hand. A block too small for an offset a
    /// member holds is refused before anything is signed.
    SetIpv4Block {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The block, `a.b.c.d/len`, `/10` to `/28`.
        block: String,
    },

    /// Exclude a block from a network's IPv4 route, or include it again.
    ///
    /// A hole, as a local interface makes one: the peers in it are reached by
    /// IPv6 only. On this device alone, or, `everywhere`, for every device as
    /// a signed act of the network's admins.
    Route {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The block, `a.b.c.d/len` or one address, inside the network's.
        block: String,
        /// Whether to include it again rather than exclude it.
        #[serde(default)]
        include: bool,
        /// Whether for every device, as the network's admins.
        #[serde(default)]
        everywhere: bool,
    },

    /// Give a device the lowest IPv4 offset no member holds, as an admin.
    ///
    /// For a device that lost its own to another given it at the same time,
    /// or one admitted with none. A device holding one already is refused.
    GiveIpv4 {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The device, by the name it answers to.
        device: Target,
    },

    /// The signature a previous answer asked for.
    ///
    /// Not a command a person types. It continues an act the daemon began and
    /// could not finish, in the same way [`Command::Confirm`] continues an
    /// admission: the daemon holds what it prepared, and this brings back the one
    /// thing it cannot produce.
    Signed {
        /// The pending batch being answered, from [`SignaturesWanted::id`].
        id: String,
        /// One signature per item, in the items' order, each over that item's
        /// message in the key store's own encoding.
        signatures: Vec<Vec<u8>>,
    },

    /// Take a network that belongs to somebody else on this machine.
    ///
    /// A privileged act, and a visible one. It is how a network survives the
    /// account that made it being deleted — and because it is also how one
    /// person takes another's network, what it did is recorded rather than left
    /// to look as though it had always been theirs.
    TakeOwnership {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
    },

    /// Move a network to another relay.
    ///
    /// Signed like every administrative act, and changes every device in the
    /// network. By default a transition: everybody stays on the old relay until
    /// one freshness window has passed, so a device switched off now can still
    /// find the network when it comes back. `immediately` moves everybody at once
    /// and loses whoever is switched off — a surface asks a person to confirm that
    /// cost before sending it.
    ChangeRelay {
        /// Which network, or `None` when only one could be meant.
        network: Option<String>,
        /// The relay to move to, as `Found`'s is given.
        relay: String,
        /// Whether to move at once, with no transition.
        immediately: bool,
    },

    /// Open a port on this machine to one network, and to nothing else (F-11).
    ///
    /// The machine's firewall, so it is an administrator's act as well as the
    /// network's owner's: a person who is not an administrator must not be able
    /// to open the machine's own services to their devices.
    Expose {
        /// Which network. Always named: a port opened to the wrong network is a
        /// worse mistake than a word typed twice.
        network: Option<String>,
        /// The protocol.
        protocol: crate::exposing::Protocol,
        /// The port.
        port: u16,
    },

    /// Close a port [`Command::Expose`] opened.
    Unexpose {
        /// Which network.
        network: Option<String>,
        /// The protocol.
        protocol: crate::exposing::Protocol,
        /// The port.
        port: u16,
    },

    /// What is open, to one network or to every network this person holds.
    Exposed {
        /// Which network, or `None` for all of this person's.
        network: Option<String>,
    },

    /// The signing key asked for by [`Outcome::NeedsKey`] now exists.
    ///
    /// It carries the key's public half only as a cross-check: the daemon knows
    /// the name it asked for and reads the key itself, because a public key
    /// arriving over the channel is a claim, and building an identity around a
    /// claim would let whoever answered choose the key a network is founded on.
    KeyMade {
        /// The act being answered, from [`KeyWanted::id`].
        id: String,
        /// The key's public half, as the roster spells one.
        public: Vec<u8>,
    },

    /// The signature a previous answer asked for will not be coming.
    ///
    /// A person declined, or the prompt timed out. Sent so the daemon can drop
    /// what it was holding at once rather than keeping a half-finished act alive
    /// until it expires.
    NotSigned {
        /// The pending request being abandoned.
        id: String,
    },
}

/// What a [`Command::Policy`] does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAction {
    /// The policy, and the same as a file.
    Show,
    /// Adds an entry to a destination group's leaf.
    Add {
        /// The destination group.
        group: String,
        /// The entry.
        entry: crate::policing::EntryText,
    },
    /// Removes an entry from a destination group's leaf.
    Remove {
        /// The destination group.
        group: String,
        /// The entry, as written when it was added.
        entry: crate::policing::EntryText,
    },
    /// Replaces the whole policy with a file's.
    Apply {
        /// The file's text.
        file: String,
    },
    /// What a device may open towards this one.
    Allowed {
        /// The device, by the name it answers to.
        device: Target,
    },
}

/// How a person named the device to revoke.
///
/// Two variants rather than one string that might look like an id, because a
/// device may be *named* `0a1b-2c3d-4e5f-6a7b`. Which one a person meant is said
/// by the flag they typed, not guessed from the shape of the word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    /// Exactly the name the roster gives it.
    Name(String),
    /// Its short id, as the report shows it.
    Id(String),
}

impl Command {
    /// Every command that exists.
    ///
    /// Enrolment is not among them. `enrollment-flow` defines the invite token
    /// and the QR payload, and a `join` here that accepted something and failed
    /// would teach a person a workflow that is not the one they will end up
    /// using.
    pub const ALL: &'static [(&'static str, bool)] = &[
        ("status", false),
        ("up", true),
        ("down", true),
        ("peers", true),
        ("revoked", true),
        ("address", true),
        ("stop", false),
        // How a network survives the account that made it being deleted. A
        // command nothing could ask for would be a recovery path that exists
        // only in the tests — found by writing the verification step for it and
        // discovering the word did not work.
        ("takeownership", true),
        // Everything waiting: invites and their requests, joins, a stopped act.
        ("pending", true),
    ];

    /// The usage line for forgetting a network this device cannot carry.
    ///
    /// Listed apart from `ALL` for the same reason revoking is: it names
    /// something, and `ALL` is the commands that are a single word.
    pub const FORGET_USAGE: &'static str = "peerfectly forget <the name it is reported under>";

    /// The usage line for revoking, listed with the commands rather than among
    /// them: it takes arguments, and `ALL` is the ones that are a single word.
    pub const REVOKE_USAGE: &'static str = "peerfectly revoke <name> <reason...> [--network N]\n       \
                                             peerfectly revoke --id <id> <reason...> [--network N]";

    /// The usage line for renaming, listed with the commands for the same reason
    /// as revoking: it takes arguments.
    pub const RENAME_USAGE: &'static str = "peerfectly rename <name> <new name> [--network N]\n       \
                                             peerfectly rename --id <id> <new name> [--network N]";

    /// The usage line for demoting, listed with the commands for the same
    /// reason as revoking: it takes arguments.
    pub const DEMOTE_USAGE: &'static str = "peerfectly demote <name> [--network N]\n       \
                                             peerfectly demote --id <id> [--network N]";

    /// The usage line for withdrawing an invite.
    pub const WITHDRAW_USAGE: &'static str = "peerfectly withdraw <name> [--network N]";

    /// Reads a withdrawal from the words after `withdraw`: the name the invite
    /// was issued for.
    ///
    /// # Errors
    ///
    /// When no name is given, or more than one.
    pub fn withdrawal(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::WITHDRAW_USAGE);
        let mut name = None;
        let mut network = None;
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            match word.as_str() {
                "--network" => network = Some(rest.next().ok_or_else(usage)?.clone()),
                flag if flag.starts_with("--") => return Err(usage()),
                given if name.is_none() && !given.is_empty() => name = Some(given.to_owned()),
                _ => return Err(usage()),
            }
        }
        Ok(Self::Withdraw { network, name: name.ok_or_else(usage)? })
    }

    /// The usage line for approving a request.
    pub const APPROVE_USAGE: &'static str = "peerfectly approve <name> [--replace] [--network N]";

    /// The usage line for rejecting a request.
    pub const REJECT_USAGE: &'static str = "peerfectly reject <name> [--network N]";

    /// Reads an approval from the words after `approve`: the name the invite
    /// was issued for, and whether to take that name over from the device
    /// already holding it.
    ///
    /// # Errors
    ///
    /// When no name is given, or more than one, or an option it does not take.
    pub fn approval(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::APPROVE_USAGE);
        let mut name = None;
        let mut network = None;
        let mut replace = false;
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            match word.as_str() {
                "--network" => network = Some(rest.next().ok_or_else(usage)?.clone()),
                "--replace" => replace = true,
                flag if flag.starts_with("--") => return Err(usage()),
                given if name.is_none() && !given.is_empty() => name = Some(given.to_owned()),
                _ => return Err(usage()),
            }
        }
        Ok(Self::Approve { network, name: name.ok_or_else(usage)?, replace })
    }

    /// Reads a rejection from the words after `reject`.
    ///
    /// # Errors
    ///
    /// When no name is given, or more than one, or an option it does not take.
    pub fn rejection(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::REJECT_USAGE);
        match Self::withdrawal(words) {
            Ok(Self::Withdraw { network, name }) => Ok(Self::Reject { network, name }),
            _ => Err(usage()),
        }
    }

    /// Reads how long an invite waits for its request: a number with `m`, `h`
    /// or `d` — `30m`, `24h`, `7d` — in minutes.
    ///
    /// # Errors
    ///
    /// When it is none of those, or is zero.
    pub fn expiry(text: &str) -> core::result::Result<u32, String> {
        let refused =
            || format!("`{text}` is not how long an invite stays open: say it as 30m, 24h or 7d");
        let Some(unit) = text.chars().last() else { return Err(refused()) };
        let number = text.strip_suffix(unit).unwrap_or_default();
        let per: u32 = match unit {
            'm' => 1,
            'h' => 60,
            'd' => 24 * 60,
            _ => return Err(refused()),
        };
        number
            .parse::<u32>()
            .ok()
            .filter(|count| *count > 0)
            .and_then(|count| count.checked_mul(per))
            .ok_or_else(refused)
    }

    /// The usage lines for setting a network's anchors, and clearing them.
    pub const SET_ANCHORS_USAGE: &'static str = "peerfectly set-anchors <name>... [--network N]\n       \
                                                  peerfectly set-anchors --none [--network N]";

    /// Reads an anchor list from the words after `set-anchors`.
    ///
    /// Here rather than in the command line, as revoking's is: what reaches
    /// the daemon is signed.
    ///
    /// # Errors
    ///
    /// When nothing is named and `--none` is not given, when both are, or when
    /// a flag is not one this knows.
    pub fn anchors_setting(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::SET_ANCHORS_USAGE);
        let mut anchors = Vec::new();
        let mut network = None;
        let mut none = false;
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            match word.as_str() {
                "--network" => network = Some(rest.next().ok_or_else(usage)?.clone()),
                "--none" => none = true,
                flag if flag.starts_with("--") => return Err(usage()),
                "" => return Err(usage()),
                name => anchors.push(Target::Name(name.to_owned())),
            }
        }
        // Clearing is said, never implied: a list typed empty by mistake would
        // leave every light member with no anchor to turn to.
        if none == anchors.is_empty() {
            Ok(Self::SetAnchors { network, anchors })
        } else {
            Err(usage())
        }
    }

    /// The usage lines for a network's IPv4 block and a device's offset in it.
    pub const IPV4_USAGE: &'static str = "peerfectly ipv4 block <A.B.C.D/N> [--network N]\n       \
                                           peerfectly ipv4 give <name> [--network N]";

    /// Reads `ipv4 block` or `ipv4 give` from the words after `ipv4`.
    ///
    /// # Errors
    ///
    /// When the act is neither, its one argument is missing or doubled, or a
    /// flag is not one this knows.
    pub fn ipv4_act(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::IPV4_USAGE);
        let mut rest = words.iter();
        let act = rest.next().ok_or_else(usage)?;
        let mut network = None;
        let mut argument = None;
        while let Some(word) = rest.next() {
            match word.as_str() {
                "--network" => network = Some(rest.next().ok_or_else(usage)?.clone()),
                flag if flag.starts_with("--") => return Err(usage()),
                "" => return Err(usage()),
                given if argument.is_none() => argument = Some(given.to_owned()),
                _ => return Err(usage()),
            }
        }
        let argument = argument.ok_or_else(usage)?;
        match act.as_str() {
            "block" => Ok(Self::SetIpv4Block { network, block: argument }),
            "give" => Ok(Self::GiveIpv4 { network, device: Target::Name(argument) }),
            _ => Err(usage()),
        }
    }

    /// The usage lines for excluding a block from a network's route, and
    /// including it again.
    pub const ROUTE_USAGE: &'static str = "peerfectly route exclude <A.B.C.D[/N]> [--network N] [--everywhere]\n       \
         peerfectly route include <A.B.C.D[/N]> [--network N] [--everywhere]";

    /// Reads `route exclude` or `route include` from the words after `route`.
    ///
    /// # Errors
    ///
    /// When the act is neither, its block is missing or doubled, or a flag is
    /// not one this knows.
    pub fn route_act(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::ROUTE_USAGE);
        let mut rest = words.iter();
        let include = match rest.next().map(String::as_str) {
            Some("exclude") => false,
            Some("include") => true,
            _ => return Err(usage()),
        };
        let mut network = None;
        let mut block = None;
        let mut everywhere = false;
        while let Some(word) = rest.next() {
            match word.as_str() {
                "--network" => network = Some(rest.next().ok_or_else(usage)?.clone()),
                "--everywhere" => everywhere = true,
                flag if flag.starts_with("--") => return Err(usage()),
                "" => return Err(usage()),
                given if block.is_none() => block = Some(given.to_owned()),
                _ => return Err(usage()),
            }
        }
        let block = block.ok_or_else(usage)?;
        Ok(Self::Route { network, block, include, everywhere })
    }

    /// The usage line for moving a network to another relay.
    pub const RELAY_USAGE: &'static str = "peerfectly relay <HOST | https://HOST:PORT | KEY@HOST:PORT> [--network N] [--now --founder]";

    /// The usage lines for exposing a service to one network.
    pub const EXPOSE_USAGE: &'static str = "peerfectly expose <network> tcp|udp <port>\n       \
                                             peerfectly unexpose <network> tcp|udp <port>\n       \
                                             peerfectly exposed [network]";

    /// Reads `expose` or `unexpose` and the words after it.
    ///
    /// The network is always named, never inferred: a port opened to the wrong
    /// network is a worse mistake than typing a name.
    ///
    /// # Errors
    ///
    /// When a word is missing, the protocol is not `tcp` or `udp`, or the port
    /// is not a number from 1 to 65535.
    pub fn exposure(verb: &str, words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::EXPOSE_USAGE);
        let [network, protocol, port] = words else { return Err(usage()) };
        if network.is_empty() || network.starts_with("--") {
            return Err(usage());
        }
        let protocol = crate::exposing::Protocol::parse(protocol).ok_or_else(|| {
            format!("`{}` is not a protocol: tcp or udp. {}", shown(protocol), usage())
        })?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("`{}` is not a port from 1 to 65535.", shown(port)))?;
        let network = Some(network.clone());
        match verb {
            "expose" => Ok(Self::Expose { network, protocol, port }),
            "unexpose" => Ok(Self::Unexpose { network, protocol, port }),
            _ => Err(usage()),
        }
    }

    /// Reads a relay change from the words after `relay`.
    ///
    /// Here rather than in the command line, for the reason revoking's is: it
    /// decides what reaches the daemon, and what reaches it is signed.
    ///
    /// # Errors
    ///
    /// When no address is given, or a flag is not one this knows.
    pub fn relay_change(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::RELAY_USAGE);
        let mut relay = None;
        let mut network = None;
        let mut immediately = false;
        let mut rest = words.iter();
        while let Some(word) = rest.next() {
            match word.as_str() {
                "--network" => network = Some(rest.next().ok_or_else(usage)?.clone()),
                "--now" => immediately = true,
                flag if flag.starts_with("--") => return Err(usage()),
                // An empty word is not an address: taken as one, it would be a
                // move to nowhere, found out only once a host had been asked.
                address if relay.is_none() && !address.is_empty() => {
                    relay = Some(address.to_owned());
                }
                _ => return Err(usage()),
            }
        }
        let relay = relay.ok_or_else(usage)?;
        // Read here as the daemon will read it, so a form it would refuse is
        // refused before anything is sent.
        crate::relay::Given::read(&relay)?;
        Ok(Self::ChangeRelay { network, relay, immediately })
    }

    /// Reads a revocation from the words after `revoke`.
    ///
    /// Here rather than in the command line, which is a binary with no tests: this
    /// is the half that decides what reaches the daemon, and what reaches it is
    /// signed into an append-only log.
    ///
    /// # Errors
    ///
    /// When no device is named, when `--id` is given nothing, or when there is no
    /// reason.
    pub fn revocation(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::REVOKE_USAGE);
        let (target, after) = match words.first().map(String::as_str) {
            Some("--id") => {
                let id = words.get(1).ok_or_else(usage)?;
                (Target::Id(id.clone()), 2)
            }
            Some(name) => (Target::Name(name.to_owned()), 1),
            None => return Err(usage()),
        };

        // Everything after the device and before the first option. The reason is
        // signed into the roster and kept for whoever reads it later, so
        // `--network casa` landing inside it would be a permanent record of a
        // typed flag — in an append-only log, where it cannot be tidied afterwards.
        let reason = words
            .get(after..)
            .unwrap_or(&[])
            .iter()
            .take_while(|word| !word.starts_with("--"))
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        if reason.trim().is_empty() {
            return Err(format!(
                "a revocation needs a reason: the roster keeps it for whoever reads it later.\n{}",
                usage()
            ));
        }

        let network = words
            .iter()
            .position(|word| word == "--network")
            .and_then(|at| words.get(at.checked_add(1)?))
            .cloned();
        Ok(Self::Revoke { network, target, reason })
    }

    /// Reads a renaming from the words after `rename`.
    ///
    /// The new name is passed on as typed: whether it can be a device's name is
    /// the daemon's to say, so the phone hears the same answer.
    ///
    /// # Errors
    ///
    /// When no device is named, when `--id` is given nothing, or when there is no
    /// new name, or more than one word for it.
    pub fn renaming(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::RENAME_USAGE);
        let (target, after) = match words.first().map(String::as_str) {
            Some("--id") => {
                let id = words.get(1).ok_or_else(usage)?;
                (Target::Id(id.clone()), 2)
            }
            Some(name) => (Target::Name(name.to_owned()), 1),
            None => return Err(usage()),
        };
        let given: Vec<&String> = words
            .get(after..)
            .unwrap_or(&[])
            .iter()
            .take_while(|word| !word.starts_with("--"))
            .collect();
        let [name] = given.as_slice() else {
            return Err(format!(
                "a device's new name is one word: letters, digits and hyphens.\n{}",
                usage()
            ));
        };
        let network = words
            .iter()
            .position(|word| word == "--network")
            .and_then(|at| words.get(at.checked_add(1)?))
            .cloned();
        Ok(Self::Rename { network, target, name: (*name).clone() })
    }

    /// Reads a demotion from the words after `demote`.
    ///
    /// # Errors
    ///
    /// When no device is named, when `--id` is given nothing, or when anything
    /// else is said beside the device and the network.
    pub fn demotion(words: &[String]) -> core::result::Result<Self, String> {
        let usage = || format!("usage: {}", Self::DEMOTE_USAGE);
        let (target, after) = match words.first().map(String::as_str) {
            Some("--id") => {
                let id = words.get(1).ok_or_else(usage)?;
                (Target::Id(id.clone()), 2)
            }
            Some(name) if !name.starts_with("--") => (Target::Name(name.to_owned()), 1),
            _ => return Err(usage()),
        };
        let network = match words.get(after..).unwrap_or(&[]) {
            [] => None,
            [flag, network] if flag == "--network" => Some(network.clone()),
            _ => return Err(usage()),
        };
        Ok(Self::Demote { network, target })
    }

    /// Reads a command name.
    ///
    /// # Errors
    ///
    /// When no such command exists.
    pub fn parse(name: &str, network: Option<String>) -> core::result::Result<Self, Unknown> {
        match name {
            "status" => Ok(Self::Status),
            "up" => Ok(Self::Up { network }),
            "down" => Ok(Self::Down { network }),
            "peers" => Ok(Self::Peers { network, after: None }),
            "revoked" => Ok(Self::Revoked { network, after: None }),
            "address" => Ok(Self::Address { network }),
            "stop" => Ok(Self::Stop),
            "takeownership" => Ok(Self::TakeOwnership { network }),
            "pending" => Ok(Self::Pending { network }),
            _ => Err(Unknown { name: name.to_owned() }),
        }
    }

    /// Whether a word names a command that acts on one network.
    ///
    /// Used by the command line to know whether a second word is a network's
    /// name or a mistake.
    #[must_use]
    pub fn takes_a_network(name: &str) -> bool {
        Self::ALL.iter().any(|(word, takes)| *word == name && *takes)
    }

    /// Whether this command needs an administrator: an elevated console on
    /// Windows, `sudo` on Linux, the phone's lock on a phone.
    ///
    /// **One rule, decided by the daemon and shown by every surface.** Reading,
    /// and turning one's own networks on and off, need none: `status`, `peers`,
    /// `address`, `exposed`, the pending list, `up` and `down`, and the question
    /// of what waits. Everything else does — founding, joining, inviting,
    /// approving, revoking, forgetting a network, moving a relay, exposing a
    /// port, stopping the service — because it changes a roster, the machine,
    /// or what this device is a member of. The daemon refuses anybody else
    /// before the act starts ([`Self::needs`] says whose network it must be
    /// besides), a command line refuses before it asks, and the usage marks the
    /// same words.
    ///
    /// Exhaustive, with no wildcard: a command added without deciding is a
    /// build failure.
    #[must_use]
    pub const fn needs_an_administrator(&self) -> bool {
        match self {
            Self::Status
            | Self::Peers { .. }
            | Self::Revoked { .. }
            | Self::Reach { .. }
            | Self::Address { .. }
            | Self::Exposed { .. }
            | Self::Pending { .. }
            | Self::History { .. }
            | Self::Waiting
            | Self::Up { .. }
            | Self::Down { .. }
            // Reading a device's groups, or the policy, as reading `peers`.
            | Self::Groups { set: None, .. }
            | Self::Policy { action: PolicyAction::Show | PolicyAction::Allowed { .. }, .. } => false,
            Self::Stop
            | Self::Groups { .. }
            | Self::Policy { .. }
            | Self::Invite { .. }
            | Self::Withdraw { .. }
            | Self::Approve { .. }
            | Self::Provisioning { .. }
            | Self::Reject { .. }
            | Self::Join { .. }
            | Self::Confirm
            | Self::Abandon
            | Self::CancelJoin { .. }
            | Self::Forget { .. }
            | Self::Found { .. }
            | Self::Revoke { .. }
            | Self::StageBatch { .. }
            | Self::AdmitBatch { .. }
            | Self::RevokeVoiding { .. }
            | Self::RevokeFrom { .. }
            | Self::Rename { .. }
            | Self::Demote { .. }
            | Self::SetAnchors { .. }
            | Self::SetIpv4Block { .. }
            | Self::GiveIpv4 { .. }
            | Self::Route { .. }
            | Self::Signed { .. }
            | Self::TakeOwnership { .. }
            | Self::ChangeRelay { .. }
            | Self::Expose { .. }
            | Self::Unexpose { .. }
            | Self::KeyMade { .. }
            | Self::AsFounder(_)
            | Self::Recover { .. }
            | Self::ReplaceFounder { .. }
            | Self::FounderSession { .. }
            | Self::NotSigned { .. } => true,
        }
    }

    /// Whether the word a person types needs an administrator, by the rule
    /// [`Self::needs_an_administrator`] states: for a word that is a command on
    /// its own, asked of that command; every word that takes more acts, except
    /// `exposed`, which reads.
    #[must_use]
    pub fn word_needs_an_administrator(word: &str) -> bool {
        match Self::parse(word, None) {
            Ok(command) => command.needs_an_administrator(),
            Err(_) if word == "exposed" => Self::Exposed { network: None }.needs_an_administrator(),
            Err(_) if word == "history" => {
                Self::History { network: None, by: None }.needs_an_administrator()
            }
            // Reading groups or the policy needs nobody; a change is refused by
            // the command it reads as, once its words are read.
            Err(_) if word == "groups" || word == "policy" => false,
            Err(_) => true,
        }
    }

    /// Whether this command is part of enrolling a device.
    ///
    /// These are not in [`Self::ALL`]: some are meaningless typed on their own,
    /// and the others carry an invite or its details, so a person reaches them
    /// through `peerfectly invite` and `peerfectly join` rather than by naming
    /// them.
    #[must_use]
    pub const fn is_enrolment(&self) -> bool {
        matches!(
            self,
            Self::Invite { .. }
                | Self::Approve { .. }
                | Self::Reject { .. }
                | Self::CancelJoin { .. }
                | Self::Confirm
                | Self::Abandon
                | Self::Join { .. }
                | Self::Waiting
        )
    }

    /// The word that invokes it.
    ///
    /// The empty string for a command a person does not reach by typing one
    /// word: the enrolment ones carry an invite, and founding and joining carry
    /// more than a person would type as a single token.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Up { .. } => "up",
            Self::Down { .. } => "down",
            Self::Peers { .. } => "peers",
            Self::Revoked { .. } => "revoked",
            Self::Address { .. } => "address",
            Self::Stop => "stop",
            Self::TakeOwnership { .. } => "takeownership",
            Self::Pending { .. } => "pending",
            _ => "",
        }
    }

    /// What the service's log records of this command: a word, and the network
    /// it names. `None` for a read, which changes nothing and which a tray asks
    /// every two seconds.
    ///
    /// **Chosen fields, never the command.** Several carry an invite,
    /// a confirmation code, a signature or a public key, and none of those
    /// belongs in a log every administrator of the machine can read. Written out
    /// arm by arm so that a new command has to decide.
    #[must_use]
    pub fn logged(&self) -> Option<(&'static str, Option<&str>)> {
        if let Self::AsFounder(inner) = self {
            return inner.logged();
        }
        let (word, network) = match self {
            Self::AsFounder(_) => return None,
            Self::Recover { network, .. } => ("recover", network.as_deref()),
            Self::ReplaceFounder { network, .. } => ("founder replace", network.as_deref()),
            Self::History { .. } => return None,
            Self::FounderSession { network, .. } => ("founder session", network.as_deref()),
            Self::Status
            | Self::Peers { .. }
            | Self::Revoked { .. }
            | Self::Reach { .. }
            | Self::Address { .. }
            | Self::Waiting
            | Self::Pending { .. }
            | Self::Exposed { .. } => return None,
            Self::Up { network } => ("up", network.as_deref()),
            Self::Down { network } => ("down", network.as_deref()),
            // A read, and still logged: a station took what boards start from.
            Self::Provisioning { network } => ("provisioning", network.as_deref()),
            Self::Stop => ("stop", None),
            Self::Invite { network, .. } => ("invite", network.as_deref()),
            Self::Withdraw { network, .. } => ("withdraw", network.as_deref()),
            Self::Approve { network, .. } => ("approve", network.as_deref()),
            Self::Reject { network, .. } => ("reject", network.as_deref()),
            Self::Confirm => ("confirm", None),
            Self::Abandon => ("abandon", None),
            Self::CancelJoin { .. } => ("cancel join", None),
            Self::Join { .. } => ("join", None),
            Self::Forget { label, .. } => ("forget", Some(label.as_str())),
            Self::Found { label, .. } => ("found", Some(label.as_str())),
            Self::Revoke { network, .. }
            | Self::RevokeVoiding { network, .. }
            | Self::RevokeFrom { network, .. } => ("revoke", network.as_deref()),
            Self::StageBatch { network, .. } => ("stage batch", network.as_deref()),
            Self::AdmitBatch { network, .. } => ("admit batch", network.as_deref()),
            Self::Rename { network, .. } => ("rename", network.as_deref()),
            Self::Demote { network, .. } => ("demote", network.as_deref()),
            Self::SetAnchors { network, .. } => ("set-anchors", network.as_deref()),
            Self::Groups { set: None, .. }
            | Self::Policy { action: PolicyAction::Show | PolicyAction::Allowed { .. }, .. } => {
                return None;
            }
            Self::Groups { network, .. } => ("groups", network.as_deref()),
            Self::Policy { network, .. } => ("policy", network.as_deref()),
            Self::SetIpv4Block { network, .. } => ("ipv4 block", network.as_deref()),
            Self::GiveIpv4 { network, .. } => ("ipv4 give", network.as_deref()),
            Self::Route { network, include: false, .. } => ("route exclude", network.as_deref()),
            Self::Route { network, include: true, .. } => ("route include", network.as_deref()),
            Self::Signed { .. } => ("signed", None),
            Self::TakeOwnership { network } => ("takeownership", network.as_deref()),
            Self::ChangeRelay { network, .. } => ("relay", network.as_deref()),
            Self::Expose { network, .. } => ("expose", network.as_deref()),
            Self::Unexpose { network, .. } => ("unexpose", network.as_deref()),
            Self::KeyMade { .. } => ("key made", None),
            Self::NotSigned { .. } => ("not signed", None),
        };
        Some((word, network))
    }
}

impl Outcome {
    /// What kind of answer this is, for the service's log. The kind only: a
    /// report, a code or a payload is not the log's.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Reported(_) => "reported",
            Self::History(_) => "history",
            Self::Done => "done",
            Self::Provisioning(_) => "provisioning",
            Self::Peers(_) => "peers",
            Self::Revoked(_) => "revoked",
            Self::Invited { .. } => "invited",
            Self::JoinStarted { .. } => "joining",
            Self::Pending(_) => "pending",
            Self::ConfirmingRelay { .. } => "confirming a relay",
            Self::NeedsSignatures(_) => "needs signatures",
            Self::Declined { .. } => "declined",
            Self::NeedsKey(_) => "needs a key",
            Self::NotAllowed { .. } => "not allowed",
            Self::OnlyAdmin { .. } => "only admin",
            Self::NameHeld(_) => "name held",
            Self::WouldVoid { .. } => "would void",
            Self::BatchReview { .. } => "batch review",
            Self::Staged { .. } => "staged",
            Self::Exposed { .. } => "exposed",
            Self::PolicyShown(_) => "policy",
            Self::PolicyPreview(_) => "policy preview",
            Self::GroupsShown { .. } => "groups",
            Self::AllowedShown { .. } => "allowed",
            Self::Failed { .. } => "failed",
        }
    }

    /// A refusal for want of authority.
    ///
    /// Its own answer rather than a failure: nothing went wrong, and nothing
    /// about the network was consulted.
    #[must_use]
    pub fn not_allowed(message: String) -> Self {
        Self::NotAllowed { message }
    }

    /// The outcome for a refusal that came back as words.
    ///
    /// Founding, admitting, joining and revoking report their refusals as text,
    /// and one of those refusals is not a failure at all: a person declining the
    /// lock prompt. [`declined`] writes that one in a form this recognises, so it
    /// arrives as [`Outcome::Declined`] and never as a failure.
    #[must_use]
    pub fn refused(message: String) -> Self {
        if message.contains(DECLINED) {
            Self::Declined { message }
        } else {
            Self::Failed { message, left_behind: Vec::new() }
        }
    }
}

/// How a declined signature is written into a refusal.
const DECLINED: &str = "nothing was signed: signing was declined";

/// A refusal's words for a custody failure, keeping a decline recognisable.
#[must_use]
pub fn declined(cause: &identity::Error) -> String {
    if cause.is_declined() { DECLINED.to_owned() } else { cause.to_string() }
}

/// A command that does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown {
    /// What was asked for.
    pub name: String,
}

impl fmt::Display for Unknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "there is no `{}` command; there is: ", self.name)?;
        let mut first = true;
        for (word, _) in Command::ALL {
            if !first {
                f.write_str(", ")?;
            }
            f.write_str(word)?;
            first = false;
        }
        Ok(())
    }
}

impl core::error::Error for Unknown {}

/// A device already answering to the name a joining device proposes.
///
/// The identifier is here as well as the name because a name is not an identity.
/// The device asking to join carries different keys and will have a different
/// identifier whatever it is called, so a person choosing to replace is deciding
/// about a name — and is shown the identity that decision falls on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakenName {
    /// The name, as the roster holds it.
    pub name: String,
    /// The short id of the device holding it.
    pub id: String,
}

/// A name more than one device of a network answers to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedName {
    /// The name, in lower case, as the resolver reads it.
    pub name: String,
    /// The devices answering to it, each with its short id.
    pub holders: Vec<Named>,
}

/// The device already answering to the name a recovery would give this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameHeld {
    /// The network, by the name it is reported under.
    pub network: String,
    /// The name this device would be admitted under.
    pub name: String,
    /// The device answering to it now, with its short id.
    pub holder: TakenName,
    /// Whether that device is an admin, which a recovery can revoke.
    pub admin: bool,
    /// The name this device is admitted under instead, where the person says
    /// so.
    pub instead: String,
}

/// One device of a batch file, as the command line read it: what its board
/// gave the production station. Keys are Ed25519 public keys, in hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchDevice {
    /// The name it is admitted under.
    pub name: String,
    /// Its serial, as printed on it; empty for none.
    #[serde(default)]
    pub serial: String,
    /// Its signing key.
    pub signing: String,
    /// Its transport key.
    pub transport: String,
    /// Its attestation key: every member holds one.
    pub attestation: String,
    /// The bytes of policy leaves it keeps, as it said on its cable; none
    /// where it said nothing (`access-control` D16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_room: Option<u64>,
}

/// What a board provisioned before its admission starts from: all of it public,
/// and checked by the board as it is taken (`roster::member::LightMember::
/// awaiting`), every byte hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provisioning {
    /// The root this node holds, signed.
    pub root: String,
    /// The root of the devices' tree under it.
    pub devices_root: String,
    /// The network's parameters under it.
    pub params: String,
    /// The network's relay, as written in its parameters.
    pub relay: String,
    /// The evidence, against that root, of the full members a board turns to:
    /// the network's anchors, or where it names none, a few of its full
    /// members, admins first.
    pub anchors: Vec<String>,
}

/// The name of the one format of a batch file this build reads.
pub const BATCH_FORMAT: &str = "peerfectly-batch-v1";

/// A batch file: what a production station wrote of a lot of boards, for an
/// admin to admit. JSON, so that whatever runs the station can write it, and
/// a person can read it:
///
/// ```json
/// { "format": "peerfectly-batch-v1", "label": "lot 2026-10 A",
///   "devices": [ { "name": "sensor-001", "serial": "SN0001",
///                  "signing": "…", "transport": "…", "attestation": "…" } ] }
/// ```
///
/// It carries public keys only: whoever copies it learns which keys will be
/// members, and can be none of them. What the admin decides — the mode, the
/// groups, the address block — is not in it, but given when it is admitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchFile {
    /// [`BATCH_FORMAT`].
    pub format: String,
    /// Which lot this is.
    pub label: String,
    /// Its devices.
    pub devices: Vec<BatchDevice>,
}

impl BatchFile {
    /// Reads a batch file's text.
    ///
    /// # Errors
    ///
    /// In words, when it is not JSON of this shape, or another format.
    pub fn read(text: &str) -> core::result::Result<Self, String> {
        let file: Self = serde_json::from_str(text)
            .map_err(|cause| format!("that is not a batch file: {cause}"))?;
        if file.format != BATCH_FORMAT {
            return Err(format!(
                "that batch file is `{}`, and this build reads `{BATCH_FORMAT}`",
                shown(&file.format)
            ));
        }
        if file.devices.is_empty() {
            return Err("that batch file names no device".to_owned());
        }
        Ok(file)
    }
}

/// An entry of a batch that would have no effect, and why, as reviewed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedLine {
    /// The name it would have been admitted under.
    pub name: String,
    /// Why it would be skipped.
    pub why: String,
}

/// One invite, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteLine {
    /// The network it admits into, by the name it is reported under.
    pub network: String,
    /// The name the device is admitted under.
    pub name: String,
    /// `open`, `requested`, `approved`, `used`, `rejected`, `expired` or
    /// `withdrawn`.
    pub standing: String,
    /// Approved, and not given to its device until the founder's root over the
    /// admission is kept: approving it again with the founder's words signs
    /// that root alone (`recovery-repairs` 4.3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaiting_root: bool,
    /// When it stops taking a request, in seconds since the epoch.
    pub expires_at: u64,
    /// The request that arrived through it, if one has.
    #[serde(default)]
    pub request: Option<RequestLine>,
    /// Requests that arrived asking the role this invite does not make, and
    /// were refused without using it: each device was told which role the
    /// invite makes. Newest last, and only the last few.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<RefusedLine>,
}

/// A request an invite refused for asking the other role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedLine {
    /// The fingerprint of the signing key it presented, which its screen shows.
    pub fingerprint: String,
    /// What the device was told: `invite-makes-admin` or `invite-makes-member`.
    pub word: String,
    /// When it was last refused, in seconds since the epoch.
    pub at: u64,
}

/// A request that arrived through an invite: what a person reviews before
/// approving it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLine {
    /// The name the device proposed for itself. The invite's decides.
    pub proposed_name: String,
    /// The fingerprint of its signing key, which its own screen shows too.
    pub fingerprint: String,
    /// When it arrived, in seconds since the epoch.
    pub arrived_at: u64,
    /// The device already answering to the name it would be admitted under,
    /// if one does: approving then either admits it under another name, or
    /// replaces that device, revoking it.
    #[serde(default)]
    pub taken: Option<TakenName>,
    /// Where the network's IPv4 block coincides with the device's other
    /// networks or the subnets it is on, as it said: for the person approving,
    /// who may move the network first. Unproved, and deciding nothing.
    #[serde(default)]
    pub conflicts: Vec<String>,
    /// Whether the invite admits it as an admin, which only the founder's
    /// words approve (offline-founder design §14).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub admin: bool,
}

/// One of this device's own joins, waiting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinLine {
    /// The name the join is known by here until its network arrives.
    pub label: String,
    /// The fingerprint of this device's new signing key, for a person to
    /// compare with the admin's list.
    pub fingerprint: String,
    /// `registering`, `waiting`, `requested`, or `failed`.
    pub standing: String,
    /// When it began, in seconds since the epoch.
    pub since: u64,
    /// When the admin's daemon said it has the request, once it has.
    #[serde(default)]
    pub requested_at: Option<u64>,
    /// What last went wrong, if anything: an exchange refused, or why the join
    /// cannot go on.
    #[serde(default)]
    pub problem: Option<String>,
}

/// Everything waiting on this device, for the pending list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingList {
    /// The invites this device issued, open or ended a short while ago, with
    /// the requests they brought.
    pub invites: Vec<InviteLine>,
    /// This device's own joins.
    pub joins: Vec<JoinLine>,
    /// An act stopped on a person — a founding or a relay move waiting on a
    /// relay's key, a signature — described, if there is one.
    #[serde(default)]
    pub stopped: Option<String>,
}

/// What the daemon sends back over the control channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Outcome {
    /// The command succeeded, with a report.
    Reported(Report),

    /// A network's history: the operations held, newest first.
    History(History),
    /// The command succeeded and there is nothing to say.
    Done,

    /// What a board provisioned for the network starts from.
    Provisioning(Provisioning),

    /// A page of a network's other devices, after the one asked.
    Peers(PeersPage),

    /// A page of the devices a network holds as revoked.
    Revoked(RevokedPage),

    /// A join has begun, and waits until it is admitted or cancelled.
    ///
    /// Nothing has been signed and this device is a member of nothing yet.
    JoinStarted {
        /// The name the join is listed under until its network arrives: what
        /// cancelling it names.
        label: String,
        /// The fingerprint of this device's new signing key, which the admin
        /// reviewing the request is shown too.
        fingerprint: String,
        /// Where the network's IPv4 block coincides with this device's other
        /// networks or the subnets it is on; the request carries them to the
        /// admin.
        #[serde(default)]
        conflicts: Vec<String>,
        /// The network's IPv4 block and DNS suffix, as the invite says them:
        /// shown before anything else happens, since they decide what of this
        /// device's addresses and names the network will claim (F-26). Empty
        /// from a daemon before them.
        #[serde(default)]
        block: String,
        /// The network's DNS suffix, as the invite says it; empty where it
        /// does not.
        #[serde(default)]
        suffix: String,
    },

    /// An invite was issued, and the daemon dials the device it brings.
    Invited {
        /// The invite as text, to send or paste.
        invite: String,
        /// The same invite, drawn.
        scannable: String,
        /// The name the device will be admitted under.
        name: String,
        /// When it stops taking a request, in seconds since the epoch, unless
        /// withdrawn first.
        expires_at: u64,
    },

    /// Everything waiting on this device.
    Pending(PendingList),

    /// A relay's key, asked of its host, is waiting to be confirmed before it is
    /// signed.
    ///
    /// Nothing has been signed. Nothing has vouched for this key either: anyone
    /// in the path could have answered, which is why a person is asked to compare
    /// it with the key the relay printed on its host before it becomes part of a
    /// signed network.
    ConfirmingRelay {
        /// The relay as it will be signed: `key@host:port`.
        relay: String,
        /// Its key, in groups of four hexadecimal digits, for a person to compare.
        key: String,
        /// The network being moved to this relay, or `None` for a founding.
        /// A screen resumed from `Waiting` must still say which act it confirms.
        #[serde(default)]
        moving: Option<String>,
    },

    /// A network's access policy, entry by entry and as a file.
    PolicyShown(PolicyShown),

    /// What a change of groups or of the policy would do, with nothing signed:
    /// sent again with `confirm`, it is signed.
    PolicyPreview(PolicyPreview),

    /// A device's access groups.
    GroupsShown {
        /// The device.
        device: Named,
        /// Its groups.
        groups: Vec<String>,
    },

    /// What a device may open towards this one, in words.
    AllowedShown {
        /// The device.
        device: Named,
        /// What it may open: `everything`, `nothing`, or the ports.
        allowed: String,
    },

    /// The act is prepared and needs signatures this process cannot make.
    ///
    /// **Nothing has been signed and nothing has changed.** The daemon holds what
    /// it prepared and is waiting for [`Command::Signed`] carrying the same id —
    /// or for [`Command::NotSigned`], or for the request to expire.
    NeedsSignatures(SignaturesWanted),

    /// A person declined to sign, and nothing was signed.
    ///
    /// Not a failure. The key that would have signed asks for the phone's lock,
    /// and a person said no or let the prompt time out. The interface says so as
    /// what it is, and nothing about the network changed.
    Declined {
        /// What was not signed, in words.
        message: String,
    },

    /// A signing key must be made where a person can be asked about it.
    ///
    /// **Nothing has been signed and nothing has changed**, and the act is held
    /// exactly as [`Self::NeedsSignatures`] holds one — waiting for
    /// [`Command::KeyMade`] carrying the same id, or expiring.
    ///
    /// It arrives one step earlier than a signature and for the same reason: the
    /// key store asks a person before it will protect a key, the asking needs a
    /// desktop, and a daemon running as the machine has none. Everything that
    /// could refuse this act has refused already, so a person is only shown a
    /// prompt for something that is going to happen.
    NeedsKey(KeyWanted),

    /// The person asking may not ask this.
    ///
    /// **Not a failure, and not the roster refusing.** Nothing about the network
    /// was consulted and nothing about it changed: what was decided is that this
    /// person, on this machine, is not the one it belongs to. Reported as its own
    /// answer so that a surface can say *«that is somebody else's»* rather than
    /// *«something went wrong»*, which sends a person looking for a fault that is
    /// not there.
    NotAllowed {
        /// Why not, naming authority and never membership.
        message: String,
    },

    /// A recovery would admit this device's new identity under a name another
    /// live device answers to, and the person has not said what to do.
    ///
    /// **Nothing was signed or made.** A surface asks, and sends the recovery
    /// again: naming the holder among the admins to revoke, where it is an
    /// admin, so the name passes to this device; or with
    /// `another_name`, so this device is admitted as [`NameHeld::instead`].
    /// Two devices answering to one name resolve for neither, so a recovery
    /// never admits a second one (`recovery-repairs` design §5).
    NameHeld(NameHeld),

    /// Removing this network would leave it with no admin, and the person has
    /// not said they know that.
    ///
    /// **Nothing was touched.** Its own answer rather than a failure, so that a
    /// surface can put the question — *nobody will be able to admit or revoke
    /// anything in it afterwards, a stolen device included; remove it anyway?* —
    /// and send the removal again with the acknowledgement. Without it, a
    /// network nobody can administer is one that cannot expel a stolen device.
    OnlyAdmin {
        /// The network, by the name it is reported under.
        network: String,
    },

    /// A revocation of an admin would void acts of that admin's which this
    /// device cannot keep: batches it holds only by their header, and acts
    /// resting on another's batch too recent to wait for.
    ///
    /// **Nothing was signed.** A surface shows what is voided and, on yes,
    /// sends [`Command::RevokeVoiding`].
    WouldVoid {
        /// The network, by the name it is reported under.
        network: String,
        /// What the revocation voids, in words.
        voids: String,
    },

    /// What a batch would do, for a person to review. **Nothing was signed.**
    BatchReview {
        /// The network, by the name it is reported under.
        network: String,
        /// How many devices it holds.
        count: u64,
        /// Its label.
        label: String,
        /// The mode its devices are admitted in.
        mode: String,
        /// The groups they join.
        groups: Vec<String>,
        /// The IPv4 addresses they are given, first to last, if any.
        block: Option<String>,
        /// The entries that would have no effect, and why.
        skipped: Vec<SkippedLine>,
    },

    /// How many devices the batch being put together holds now.
    Staged {
        /// How many.
        count: u64,
    },

    /// What is open, each port to the one network it was opened to.
    ///
    /// **Never produced on a phone**, which has no firewall rules to write.
    Exposed {
        /// One per rule, as the firewall holds it.
        rules: Vec<crate::exposing::Exposure>,
    },

    /// The command failed.
    ///
    /// Carries the step and what is still on the machine, in words, because the
    /// useful question after a failed bring-up is what the machine looks like.
    Failed {
        /// What happened.
        message: String,
        /// What the daemon installed and has not removed.
        left_behind: Vec<String>,
    },
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod exposure_words {
    use super::*;
    use crate::exposing::Protocol;

    fn words(all: &[&str]) -> Vec<String> {
        all.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn an_exposure_is_read_from_its_words() {
        assert_eq!(
            Command::Expose {
                network: Some("casa".to_owned()),
                protocol: Protocol::Tcp,
                port: 8000
            },
            Command::exposure("expose", &words(&["casa", "tcp", "8000"])).unwrap()
        );
        assert_eq!(
            Command::Unexpose {
                network: Some("casa".to_owned()),
                protocol: Protocol::Udp,
                port: 53
            },
            Command::exposure("unexpose", &words(&["casa", "UDP", "53"])).unwrap()
        );
    }

    #[test]
    fn a_missing_word_a_wrong_protocol_or_a_port_out_of_range_is_refused() {
        for wrong in [
            &["casa", "tcp"][..],
            &["tcp", "8000"][..],
            &["casa", "icmp", "8000"][..],
            &["casa", "tcp", "0"][..],
            &["casa", "tcp", "65536"][..],
            &["casa", "tcp", "http"][..],
            &["--network", "tcp", "80"][..],
            &["casa", "tcp", "80", "extra"][..],
        ] {
            assert!(Command::exposure("expose", &words(wrong)).is_err(), "{wrong:?}");
        }
    }

    /// The owner, as an administrator: a firewall rule is the machine's.
    #[test]
    fn exposing_is_the_owners_as_an_administrator_and_listing_the_owners() {
        let casa = Some("casa".to_owned());
        let expose = Command::Expose { network: casa.clone(), protocol: Protocol::Tcp, port: 1 };
        let unexpose =
            Command::Unexpose { network: casa.clone(), protocol: Protocol::Tcp, port: 1 };
        assert_eq!(Needs::TheOwnerOfAsAdministrator(casa.clone()), expose.needs());
        assert_eq!(Needs::TheOwnerOfAsAdministrator(casa.clone()), unexpose.needs());
        assert!(expose.needs_an_administrator() && unexpose.needs_an_administrator());
        assert_eq!(Needs::TheOwnerOf(casa.clone()), Command::Exposed { network: casa }.needs());
        assert_eq!(Needs::Nobody, Command::Exposed { network: None }.needs());
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use core::time::Duration;

    use super::*;

    /// A drawn report as one line, for asserting on what it says rather than on
    /// where it breaks.
    ///
    /// The drawing wraps at a margin and marks every line with the rule of the
    /// block it belongs to, so a sentence can arrive split across two lines. What
    /// these tests are about is the sentence.
    fn said(drawn: &str) -> String {
        let mut out = String::new();
        for line in drawn.lines() {
            let text = line.trim_start_matches(['▌', '│']).trim();
            if !out.is_empty() && !text.is_empty() {
                out.push(' ');
            }
            out.push_str(text);
        }
        out
    }

    fn report(standing: Standing) -> Report {
        Report {
            networks: vec![network(standing)],
            unusable: Vec::new(),
            note: None,
            admin_refusal: None,
            state_directory: None,
            waiting_on: None,
            elsewhere: 0,
            may_stop_the_daemon: true,
            could_stop_the_daemon: false,
        }
    }

    fn network(standing: Standing) -> Network {
        Network {
            policy: false,
            groups: Vec::new(),
            label: "test".to_owned(),
            tunnel: Tunnel::Down,
            standing,
            address: Some(Ipv6Addr::LOCALHOST),
            ipv4: Some(Ipv4State::Held(Ipv4Addr::new(100, 64, 0, 1))),
            name: Some("this.example.internal".to_owned()),
            id: "0b0b-0b0b-0b0b-0b0b".to_owned(),
            admin: true,
            custody: Custody::HeldHere,
            key_until_settled: false,
            revoked_by: None,
            shared_names: Vec::new(),
            owner_taken: false,
            confirmation: None,
            arrived: None,
            anchors: Vec::new(),
            relay: Some("https://relay.example:443".to_owned()),
            relay_leaving: None,
            relay_moved: None,
            names_withheld: None,
            windowless: false,
            ipv4_block: Some("100.64.0.0/10".to_owned()),
            accused: Vec::new(),
            peers: vec![Peer {
                groups: Vec::new(),
                name: "nas.example.internal".to_owned(),
                name_resolves: true,
                id: "0a0a-0a0a-0a0a-0a0a".to_owned(),
                address: Ipv6Addr::LOCALHOST,
                ipv4: Some(Ipv4State::Held(Ipv4Addr::new(100, 64, 0, 2))),
                reachable: true,
                path: Some(Path::Relay),
                standing,
                last_contact: Contact::NoneRecorded,
                admin: false,
                policy_room: None,
            }],
            peer_count: 0,
            reachable_count: 0,
            peers_after: None,
            full_members: Vec::new(),
            revoked_count: 0,
            problem: None,
        }
    }

    /// Each IPv4 state reads as what it is: the address, or the conflict that
    /// withholds it.
    #[test]
    fn each_ipv4_state_says_what_is_true() {
        let held = Ipv4State::Held(Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(held.to_string(), "100.64.0.2");

        let withheld = Ipv4State::Withheld {
            address: Ipv4Addr::new(192, 168, 1, 9),
            with: "the local subnet 192.168.1.0/24".to_owned(),
        };
        let said = withheld.to_string();
        assert!(said.contains("192.168.1.9") && said.contains("withheld"), "{said}");
        assert!(said.contains("192.168.1.0/24"), "and names the conflict: {said}");

        let mut report = report(Standing::Current);
        the_one(&mut report).peers.first_mut().unwrap().ipv4 = Some(withheld);
        let status = report.to_string();
        assert!(
            status.contains("ipv4") && status.contains("100.64.0.1"),
            "this device's own: {status}"
        );
        let peers = report.peers(None).to_string();
        assert!(peers.contains("withheld here"), "a peer's, where peers are: {peers}");
    }

    #[test]
    fn a_peers_path_is_said_beside_its_reachability() {
        let mut report = report(Standing::Current);
        assert!(
            report.peers(None).to_string().contains("yes, via relay"),
            "{}",
            report.peers(None)
        );

        the_one(&mut report).peers.first_mut().unwrap().path = Some(Path::Direct);
        assert!(report.peers(None).to_string().contains("yes, direct"), "{}", report.peers(None));

        the_one(&mut report).peers.first_mut().unwrap().path = None;
        let shown = report.peers(None).to_string();
        assert!(!shown.contains("direct") && !shown.contains("via relay"), "no guess: {shown}");
    }

    #[test]
    fn every_path_round_trips() {
        for path in [Path::Direct, Path::Relay] {
            let text = serde_json::to_string(&path).unwrap();
            assert_eq!(serde_json::from_str::<Path>(&text).unwrap(), path, "{text}");
        }
    }

    #[test]
    fn every_ipv4_state_round_trips() {
        for state in [
            Ipv4State::Held(Ipv4Addr::new(100, 64, 0, 2)),
            Ipv4State::Withheld {
                address: Ipv4Addr::new(10, 0, 0, 1),
                with: "the relay".to_owned(),
            },
        ] {
            let text = serde_json::to_string(&state).unwrap();
            assert_eq!(serde_json::from_str::<Ipv4State>(&text).unwrap(), state, "{text}");
        }
    }

    /// A device by name, with an id derived from a tag.
    fn named(name: &str, tag: u8) -> Named {
        Named::new(&DeviceId::from_bytes([tag; 32]), Some(name.to_owned()))
    }

    /// An accusation against a device, with two ordinary branches.
    fn accused(name: &str) -> Accused {
        Accused {
            device: named(name, 7),
            pairs: 1,
            first: Branch { does: Act::Admits(named("tablet", 8)), depth: Some(4) },
            second: Branch { does: Act::Revokes(named("phone", 9)), depth: Some(4) },
        }
    }

    /// The one network in a report built by the helper above.
    fn the_one(report: &mut Report) -> &mut Network {
        report.networks.first_mut().expect("the helper builds one")
    }

    /// An equivocation is reported as itself, not as a fault.
    ///
    /// Only the latest fault is shown, so a detection placed there would vanish
    /// behind a dial failure that repeats every minute — and this is the most
    /// serious thing the roster can say.
    #[test]
    fn an_equivocation_is_reported_beside_a_problem() {
        let mut report = report(Standing::Current);
        the_one(&mut report).accused = vec![accused("laptop")];
        the_one(&mut report).problem = Some(crate::node::Fault {
            subsystem: "transport".to_owned(),
            cause: "the peer could not be reached".to_owned(),
            at: SystemTime::UNIX_EPOCH,
        });

        let shown = report.to_string();
        assert!(shown.contains("EQUIVOCATION"), "it must be said: {shown}");
        assert!(shown.contains("laptop"), "and name the device: {shown}");
    }

    /// A detection says what has and has not happened. Nothing is revoked, and
    /// revoking is a person's act — with the command they would use.
    #[test]
    fn a_detection_says_nothing_was_revoked_and_names_the_command() {
        let mut report = report(Standing::Current);
        the_one(&mut report).accused = vec![accused("laptop")];

        let shown = report.to_string();
        assert!(shown.contains("Nothing has been revoked"), "{shown}");
        assert!(shown.contains("peerfectly revoke"), "and name what a person would type: {shown}");
    }

    /// A device restored from a backup produces exactly this evidence, because it
    /// is exactly this situation: one identity in two places, signing on its own.
    /// Saying so is what stops the first reading being that somebody is certainly
    /// an attacker.
    #[test]
    fn a_detection_says_a_restored_backup_looks_the_same() {
        let mut report = report(Standing::Current);
        the_one(&mut report).accused = vec![accused("laptop")];

        let shown = report.to_string();
        assert!(shown.contains("backup"), "the innocent reading must be offered too: {shown}");
    }

    /// Nothing is said when there is nothing to say.
    #[test]
    fn an_ordinary_report_says_nothing_about_equivocation() {
        let shown = report(Standing::Current).to_string();
        assert!(!shown.contains("EQUIVOCATION"), "{shown}");
    }

    /// The daemon and the person can be reading two different rosters, so what
    /// the daemon loaded has to be visible rather than inferred from behaviour.
    #[test]
    fn the_relay_is_reported_as_trusted_by_its_key() {
        let mut reported = report(Standing::Current);
        let key = convesso_core::identity::Identity::from_ed25519_seed(&[5; 32]).unwrap();
        the_one(&mut reported).relay = Some(transport_convesso::relay::written(
            key.address().as_bytes(),
            "relay.example:7400",
            false,
        ));
        assert!(reported.to_string().contains("(trusted by its key)"), "{reported}");

        let mut none = report(Standing::Current);
        the_one(&mut none).relay = None;
        assert!(none.to_string().contains("no relay"), "{none}");
    }

    /// A failure a person can act on has to be a failure they can see.
    #[test]
    fn what_went_wrong_is_shown() {
        let mut reported = report(Standing::Current);
        the_one(&mut reported).problem = Some(crate::node::Fault {
            subsystem: "transport".to_owned(),
            cause: "laptop: the peer could not be reached".to_owned(),
            at: SystemTime::UNIX_EPOCH,
        });

        let shown = reported.to_string();
        let lines = shown.lines().filter(|line| line.contains("problem:")).collect::<Vec<_>>();
        let [line] = lines.as_slice() else { panic!("one line: {shown}") };
        assert!(line.contains("[transport]"), "{shown}");
        assert!(line.contains("could not be reached"), "{shown}");
        assert!(!shown.contains("recently"), "and no history: {shown}");
    }

    /// Nothing wrong, nothing said.
    #[test]
    fn a_healthy_report_says_nothing_about_faults() {
        let shown = report(Standing::Current).to_string();
        assert!(!shown.contains("problem"), "{shown}");
        assert!(!shown.contains("recently"), "{shown}");
    }

    /// A network never up here has nothing known, and says that rather than a
    /// date in 1970.
    #[test]
    fn a_network_never_up_says_nothing_is_known() {
        let never = report(Standing::LastKnown { at: SystemTime::UNIX_EPOCH });
        let shown = never.to_string();
        assert!(shown.contains("last known: nothing seen yet"), "{shown}");
        assert!(!shown.contains("1970") && !shown.contains("days ago"), "{shown}");
    }

    /// The distinction the whole module exists for.
    #[test]
    fn a_remembered_answer_says_when_it_was_true() {
        let then =
            SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(1_000)).expect("representable");
        let remembered = report(Standing::LastKnown { at: then });

        assert!(!remembered.only().expect("one").standing.is_current());
        let shown = remembered.to_string();
        // A date and how long ago, never the seconds: which day depends on the
        // zone the test runs in, so only the shape is asserted.
        assert!(shown.contains("last known at 19"), "{shown}");
        assert!(shown.contains("days ago)"), "{shown}");
        assert!(!shown.contains("at 1000"), "{shown}");
        assert!(!shown.contains("(now)"), "a remembered answer must not read as current");
    }

    #[test]
    fn a_current_answer_says_so() {
        let live = report(Standing::Current);
        assert!(live.only().expect("one").standing.is_current());
        assert!(live.to_string().contains("(now)"));
    }

    /// The reason is signed into the roster and kept for whoever reads it. A
    /// typed flag landing inside it would be a permanent record of a typed flag,
    /// in a log that is append-only and cannot be tidied afterwards.
    ///
    /// Tested here rather than in the command line because that is a binary with
    /// no test module, and this is the half that matters: what reaches the
    /// daemon.
    #[test]
    fn a_revocation_carries_a_reason_and_not_the_options_after_it() {
        let command = Command::Revoke {
            network: Some("casa".to_owned()),
            target: Target::Name("laptop".to_owned()),
            reason: "the machine was lost".to_owned(),
        };

        let Command::Revoke { reason, network, .. } = &command else {
            panic!("built as a revocation");
        };
        assert_eq!(reason, "the machine was lost");
        assert!(!reason.contains("--"), "no option ever belongs in a signed reason");
        assert_eq!(network.as_deref(), Some("casa"), "and the network is its own field");
    }

    #[test]
    fn every_command_round_trips_through_its_word() {
        for (word, _) in Command::ALL {
            let command = Command::parse(word, None).expect("a listed word parses");
            assert_eq!(command.word(), *word);
        }
    }

    /// A placeholder that appears to work teaches a person a workflow that is not
    /// the one `enrollment-flow` will give them.
    #[test]
    fn enrolment_commands_do_not_exist() {
        for absent in ["join", "show-qr", "enroll", "invite", "pair"] {
            match Command::parse(absent, None) {
                Err(unknown) => {
                    assert_eq!(unknown.name, absent);
                    assert!(
                        unknown.to_string().contains("there is no"),
                        "an absent command must read as absent, not as a failure"
                    );
                }
                Ok(command) => panic!("`{absent}` must not exist, got {command:?}"),
            }
        }
    }

    #[test]
    fn an_unknown_command_says_what_does_exist() {
        let unknown = Command::parse("frobnicate", None).expect_err("no such command");
        let message = unknown.to_string();
        for (word, _) in Command::ALL {
            assert!(message.contains(word), "the list must name `{word}`: {message}");
        }
    }

    /// If reading status needed Administrator, a person would run everything
    /// elevated — worse than the problem elevation solves. And a member may turn
    /// its own networks on and off; everything that changes a roster, the
    /// machine or a membership needs one, forgetting a network included.
    #[test]
    fn reading_and_up_and_down_need_no_administrator_and_everything_else_does() {
        for reading in [
            Command::Status,
            Command::Peers { network: None, after: None },
            Command::Address { network: None },
            Command::Exposed { network: None },
            Command::Pending { network: None },
            Command::Waiting,
            Command::Up { network: None },
            Command::Down { network: None },
        ] {
            assert!(!reading.needs_an_administrator(), "{reading:?}");
        }
        for acting in [
            Command::Stop,
            Command::TakeOwnership { network: None },
            Command::Forget { label: "casa".to_owned(), last_admin: false },
            Command::Join { invite: String::new(), name: "laptop".to_owned(), admin: false },
            Command::Approve { network: None, name: "laptop".to_owned(), replace: false },
            Command::Reject { network: None, name: "laptop".to_owned() },
            Command::Withdraw { network: None, name: "laptop".to_owned() },
            Command::CancelJoin { label: "joining".to_owned() },
            Command::Abandon,
        ] {
            assert!(acting.needs_an_administrator(), "{acting:?}");
        }
    }

    /// An approval, a rejection and an expiry read what was typed and refuse
    /// what was not meant.
    #[test]
    fn approving_rejecting_and_expiring_read_what_was_typed() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            Command::approval(&words("laptop --replace --network casa")),
            Ok(Command::Approve {
                network: Some("casa".to_owned()),
                name: "laptop".to_owned(),
                replace: true
            })
        );
        assert_eq!(
            Command::approval(&words("laptop")),
            Ok(Command::Approve { network: None, name: "laptop".to_owned(), replace: false })
        );
        assert!(Command::approval(&[]).is_err());
        assert!(Command::approval(&words("laptop desk")).is_err());
        assert_eq!(
            Command::rejection(&words("laptop")),
            Ok(Command::Reject { network: None, name: "laptop".to_owned() })
        );
        assert!(Command::rejection(&words("laptop --replace")).is_err());

        assert_eq!(Command::expiry("30m"), Ok(30));
        assert_eq!(Command::expiry("24h"), Ok(24 * 60));
        assert_eq!(Command::expiry("7d"), Ok(7 * 24 * 60));
        for refused in ["0h", "h", "", "3", "1w", "-1d", "1.5h", "3é"] {
            assert!(Command::expiry(refused).is_err(), "{refused}");
        }
    }

    /// The words a person types follow the same rule as the commands they send,
    /// so the usage and the command line's own refusal say what the daemon does.
    #[test]
    fn the_words_follow_the_commands() {
        for word in ["status", "peers", "address", "exposed", "pending", "up", "down"] {
            assert!(!Command::word_needs_an_administrator(word), "{word}");
        }
        for word in [
            "found",
            "join",
            "invite",
            "approve",
            "reject",
            "withdraw",
            "cancel",
            "revoke",
            "rename",
            "forget",
            "relay",
            "set-anchors",
            "ipv4",
            "route",
            "expose",
            "unexpose",
            "admit",
            "stop",
            "takeownership",
        ] {
            assert!(Command::word_needs_an_administrator(word), "{word}");
        }
    }

    /// **Taking a network is reachable by typing it.**
    ///
    /// It is how a network survives the account that made it being deleted, and
    /// it was implemented with nothing able to ask for it — found by writing the
    /// verification step and discovering the word did not work. A recovery path
    /// that exists only in the tests is not a recovery path.
    #[test]
    fn taking_a_network_is_a_word_a_person_can_type() {
        assert_eq!(
            Ok(Command::TakeOwnership { network: Some("casa".to_owned()) }),
            Command::parse("takeownership", Some("casa".to_owned()))
        );
        assert!(
            Command::ALL.iter().any(|(word, takes)| *word == "takeownership" && *takes),
            "listed, and it names a network"
        );
    }

    #[test]
    fn a_failure_carries_what_is_left_on_the_machine() {
        let outcome = Outcome::Failed {
            message: "failed while installing the resolution rule".to_owned(),
            left_behind: vec!["a route for fd00::/32".to_owned()],
        };
        match outcome {
            Outcome::Failed { message, left_behind } => {
                assert!(message.contains("installing"));
                assert_eq!(left_behind.len(), 1);
            }
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[test]
    fn the_control_protocol_round_trips() {
        let sent = Outcome::Reported(report(Standing::Current));
        let bytes = serde_json::to_vec(&sent).expect("encodes");
        let back: Outcome = serde_json::from_slice(&bytes).expect("decodes");
        assert_eq!(back, sent);
    }

    /// Every command survives the pipe, the enrolment ones included.
    ///
    /// Those carry an invite or its details, and they are the only ones a
    /// person does not type by name — so nothing else would notice if they
    /// stopped encoding.
    #[test]
    fn every_command_round_trips() {
        let all = [
            Command::Status,
            Command::Up { network: None },
            Command::Down { network: None },
            Command::Peers { network: None, after: None },
            Command::Address { network: None },
            Command::Stop,
            Command::Invite {
                network: None,
                name: "sensor".to_owned(),
                admin: false,
                light: true,
                groups: vec!["sensori".to_owned()],
                ipv4: Some("100.64.0.9".to_owned()),
                minutes: Some(120),
            },
            Command::Withdraw { network: None, name: "sensor".to_owned() },
            Command::Pending { network: None },
            Command::Approve { network: None, name: "sensor".to_owned(), replace: true },
            Command::Reject { network: None, name: "sensor".to_owned() },
            Command::CancelJoin { label: "network".to_owned() },
            Command::Join {
                invite: "peerfectly-invite-v1:abcdef".to_owned(),
                name: "board".to_owned(),
                admin: false,
            },
            Command::Confirm,
            Command::Abandon,
            Command::Forget { label: "casa".to_owned(), last_admin: true },
            // Neither of these is typed by a person: they continue an act the
            // daemon began and could not finish, so nothing else would notice if
            // they stopped encoding.
            Command::Signed {
                id: "18f3a-2".to_owned(),
                signatures: vec![vec![0x30, 0x45, 0x02], vec![0x30, 0x44]],
            },
            Command::NotSigned { id: "18f3a-2".to_owned() },
        ];

        for sent in all {
            let bytes = serde_json::to_vec(&sent).expect("encodes");
            let back: Command = serde_json::from_slice(&bytes).expect("decodes");
            assert_eq!(back, sent, "{sent:?} did not survive the pipe");
        }
    }

    /// **A removal sent without the acknowledgement reads as not given**: an
    /// older command line, or one that never asked, cannot remove a network's
    /// last admin by omission.
    #[test]
    fn a_forget_without_the_acknowledgement_is_not_one() {
        let back: Command =
            serde_json::from_str(r#"{"Forget":{"label":"casa"}}"#).expect("decodes");
        assert_eq!(Command::Forget { label: "casa".to_owned(), last_admin: false }, back);
    }

    /// The answer that asks the question survives the pipe, naming the network.
    #[test]
    fn the_only_admin_answer_round_trips() {
        let sent = Outcome::OnlyAdmin { network: "casa".to_owned() };
        let bytes = serde_json::to_vec(&sent).expect("encodes");
        let back: Outcome = serde_json::from_slice(&bytes).expect("decodes");
        assert_eq!(sent, back);
        assert_eq!("only admin", back.kind());
    }

    /// What a person reviews before approving survives the pipe: the names, the
    /// fingerprint, when it arrived, and the device holding the name.
    #[test]
    fn a_pending_list_round_trips() {
        let sent = Outcome::Pending(PendingList {
            invites: vec![InviteLine {
                network: "casa".to_owned(),
                name: "laptop".to_owned(),
                standing: "requested".to_owned(),
                awaiting_root: false,
                expires_at: 1_800_000_000,
                request: Some(RequestLine {
                    proposed_name: "Mario's laptop".to_owned(),
                    fingerprint: "AB12-CD34-EF56-7890-1234".to_owned(),
                    arrived_at: 1_799_990_000,
                    taken: Some(TakenName {
                        name: "laptop".to_owned(),
                        id: "0b0b-0b0b-0b0b-0b0b".to_owned(),
                    }),
                    conflicts: Vec::new(),
                    admin: false,
                }),
                refused: vec![RefusedLine {
                    fingerprint: "9F00-1E2D-3C4B-5A69-7887".to_owned(),
                    word: "invite-makes-admin".to_owned(),
                    at: 1_799_985_000,
                }],
            }],
            joins: vec![JoinLine {
                label: "network".to_owned(),
                fingerprint: "AB12-CD34-EF56-7890-1234".to_owned(),
                standing: "requested".to_owned(),
                since: 1_799_980_000,
                requested_at: Some(1_799_990_000),
                problem: None,
            }],
            stopped: None,
        });
        let bytes = serde_json::to_vec(&sent).expect("encodes");
        let back: Outcome = serde_json::from_slice(&bytes).expect("decodes");
        assert_eq!(back, sent);
        assert_eq!("pending", back.kind());
    }

    /// The request a person is asked to authorise has to survive the pipe with
    /// its bytes intact: a message that changed on the way would be signed, would
    /// verify against nothing, and the refusal would be about a signature rather
    /// than about the channel.
    #[test]
    fn a_wanted_batch_round_trips() {
        let sent = Outcome::NeedsSignatures(SignaturesWanted {
            id: "18f3a-2".to_owned(),
            key: "peerfectly.home.signing".to_owned(),
            network: "home".to_owned(),
            items: vec![
                ToSign {
                    kind: SigningKind::Operation,
                    message: vec![0x00, 0x7f, 0x80, 0xff],
                    payload: vec![0xa1, 0x02, 0x03],
                },
                ToSign { kind: SigningKind::Snapshot, message: vec![0x01], payload: vec![0xa2] },
            ],
            keys: None,
            founder: None,
        });

        let bytes = serde_json::to_vec(&sent).expect("encodes");
        let back: Outcome = serde_json::from_slice(&bytes).expect("decodes");
        assert_eq!(back, sent, "byte for byte, including the high ones");

        let Outcome::NeedsSignatures(wanted) = back else { panic!("the shape must survive") };
        assert_eq!(
            vec![0x00, 0x7f, 0x80, 0xff],
            wanted.items.first().expect("one").message,
            "what will be signed"
        );
        assert_eq!(
            vec![0xa1, 0x02, 0x03],
            wanted.items.first().expect("one").payload,
            "and what will be shown"
        );
        assert_eq!(
            SigningKind::Snapshot,
            wanted.items.get(1).expect("two").kind,
            "in the order they take effect"
        );
    }

    /// **Where the keys are travels with every request for one, and a request
    /// from a daemon that never said is the default place**: a command line and
    /// a daemon from releases either side of the field still agree.
    #[test]
    fn where_the_keys_are_travels_and_its_absence_is_the_default() {
        let wanted = KeyWanted {
            id: "7".to_owned(),
            name: "peerfectly.home.signing".to_owned(),
            network: String::new(),
            keys: Some("/data/peerfectly/keys".to_owned()),
        };
        let bytes = serde_json::to_vec(&Outcome::NeedsKey(wanted.clone())).expect("encodes");
        let back: Outcome = serde_json::from_slice(&bytes).expect("decodes");
        assert_eq!(Outcome::NeedsKey(wanted), back);

        let older = KeyWanted {
            id: "8".to_owned(),
            name: "peerfectly.home.signing".to_owned(),
            network: String::new(),
            keys: None,
        };
        let written = serde_json::to_string(&Outcome::NeedsKey(older)).expect("encodes");
        assert!(!written.contains("keys"), "absent, as an older daemon writes it: {written}");
        let Outcome::NeedsKey(read) = serde_json::from_str(&written).expect("decodes") else {
            panic!("the shape must survive")
        };
        assert_eq!(None, read.keys);
    }

    /// The fields a struct in this file declares, in order.
    fn fields_of(name: &str) -> Vec<String> {
        let source = include_str!("control.rs");
        let declared = source
            .split(&format!("pub struct {name} {{"))
            .nth(1)
            .and_then(|rest| rest.split("\n}").next())
            .expect("the struct is declared");
        declared
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("pub "))
            .map(str::to_owned)
            .collect()
    }

    /// **A request to sign carries no description of itself.**
    ///
    /// This is structural rather than a rule somebody keeps. What a person is
    /// told they are authorising is read from [`ToSign::payload`] — the bytes
    /// that will be signed — and a component that supplied both the bytes and
    /// their label could label them as anything. The daemon is the component
    /// this design stopped trusting with the key, so it is not given the words
    /// either.
    ///
    /// Adding a `description`, `says`, `title` or `act` field here would undo
    /// that quietly: nothing would fail, and a surface would start showing text
    /// the daemon chose. So the field lists are asserted.
    ///
    /// **`network` is the one word the daemon supplies, and it is not about the
    /// act.** It names *whose* key — so a person holding two networks knows which
    /// passphrase is wanted — and says nothing of what is being signed. A daemon
    /// lying about it can make a person type another network's passphrase, which
    /// unlocks nothing; it cannot make an act look like another act.
    ///
    /// **`keys` is not shown to anybody.** It is where the key is kept, which the
    /// command line judges as a directory before it uses it (`linux-daemon`'s
    /// `judge_existing_state`): a daemon lying about it can point at a directory
    /// that is root's alone or at nothing, and either way signs nothing it was
    /// not asked to.
    #[test]
    fn a_wanted_batch_describes_itself_only_by_its_bytes() {
        assert_eq!(
            vec!["pub kind: SigningKind,", "pub message: Vec<u8>,", "pub payload: Vec<u8>,"],
            fields_of("ToSign"),
            "an item carries what is to be signed and nothing that says what it means. \
             Whoever supplies the bytes must not also supply the words."
        );
        assert_eq!(
            vec![
                "pub id: String,",
                "pub key: String,",
                "pub network: String,",
                "pub items: Vec<ToSign>,",
                "pub keys: Option<String>,",
                "pub founder: Option<FounderPublic>,",
            ],
            fields_of("SignaturesWanted"),
            "a batch carries its items, whose key, and which network that key is for — \
             and nothing that describes the act"
        );
    }

    /// The same, from the other side: the outcome carries a request and nothing
    /// beside it.
    #[test]
    fn asking_for_a_signature_carries_only_the_request() {
        let source = include_str!("control.rs");
        let outcome = source
            .split("pub enum Outcome {")
            .nth(1)
            .and_then(|rest| rest.split("\n}").next())
            .expect("the enum is declared");
        assert!(
            outcome.contains("NeedsSignatures(SignaturesWanted),"),
            "one field, unnamed, and no second one for a description"
        );
    }

    /// Whose a network is, in the four combinations that can arise.
    ///
    /// The two that look like they need a default are the two that matter: a
    /// network with no owner, asked for by somebody the platform can name, and
    /// an owned network on a platform that cannot name anybody. Both are
    /// refusals, because either default hands a network to whoever asked.
    #[test]
    fn a_network_belongs_to_somebody_or_to_nobody_and_never_to_whoever_asks() {
        let alice = Caller::Identified {
            name: "S-1-5-21-alice".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };
        let bob = Caller::Identified {
            name: "S-1-5-21-bob".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };

        assert!(alice.is(Some("S-1-5-21-alice")), "hers");
        assert!(!bob.is(Some("S-1-5-21-alice")), "and not his");

        assert!(
            Caller::Unattributed.is(None),
            "where the platform draws no distinction there is nobody to keep out"
        );

        assert!(
            !alice.is(None),
            "a network that says nothing about whose it is does not become hers by her asking"
        );
        assert!(
            !Caller::Unattributed.is(Some("S-1-5-21-alice")),
            "and one that is somebody's is not opened by a caller with no name"
        );
    }

    /// A name is compared whole. Two people whose identifiers share a prefix are
    /// two people.
    #[test]
    fn one_name_is_not_another_because_it_starts_the_same() {
        let alice = Caller::Identified {
            name: "S-1-5-21-100".to_owned(),
            privileged: false,
            could_be_privileged: false,
        };
        assert!(!alice.is(Some("S-1-5-21-1000")), "a longer one is a different person");
        assert!(!alice.is(Some("S-1-5-21-10")), "and so is a shorter one");
    }

    /// The three kinds are told apart on the wire, because a proof of possession
    /// is not an administrative act and must not be presented as one.
    #[test]
    fn every_signing_kind_round_trips() {
        for sent in [SigningKind::Operation, SigningKind::Snapshot, SigningKind::Possession] {
            let bytes = serde_json::to_vec(&sent).expect("encodes");
            let back: SigningKind = serde_json::from_slice(&bytes).expect("decodes");
            assert_eq!(back, sent, "{sent:?} did not survive the pipe");
        }
    }

    /// And `identity`'s kinds map onto them one for one, so a kind added there
    /// cannot quietly arrive here as something else.
    #[test]
    fn identitys_kinds_map_onto_the_wires() {
        use identity::detached::RequestKind;
        assert_eq!(SigningKind::Operation, SigningKind::from(RequestKind::Operation));
        assert_eq!(SigningKind::Snapshot, SigningKind::from(RequestKind::Snapshot));
        assert_eq!(SigningKind::Possession, SigningKind::from(RequestKind::Possession));
    }

    /// The enrolment commands that carry an invite or its details are not among
    /// the single words a person types, and they need an administrator, as
    /// every act does.
    #[test]
    fn the_enrolment_commands_are_not_typed_by_name() {
        for command in [
            Command::Invite {
                network: None,
                name: String::new(),
                admin: false,
                light: false,
                groups: Vec::new(),
                ipv4: None,
                minutes: None,
            },
            Command::Confirm,
            Command::Abandon,
        ] {
            assert!(command.is_enrolment());
            assert!(command.needs_an_administrator());
            assert!(
                !Command::ALL
                    .iter()
                    .any(|(word, _)| Command::parse(word, None).as_ref() == Ok(&command)),
                "{command:?} must not be reachable by typing a word"
            );
        }
    }

    // ---- membership-report ---------------------------------------------------

    #[test]
    fn a_short_id_is_sixteen_lowercase_digits_in_fours() {
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap().wrapping_mul(0x1b);
        }
        let id = short_id(&DeviceId::from_bytes(bytes));
        assert_eq!(id, "001b-3651-6c87-a2bd");
        assert!(
            id.chars().all(|ch| ch == '-' || ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
        );
    }

    /// Only the first eight bytes, so a collision can be built for the test that
    /// proves `revoke` refuses one.
    #[test]
    fn a_short_id_depends_on_the_first_eight_bytes_only() {
        let mut one = [0x11u8; 32];
        let mut other = [0x11u8; 32];
        if let Some(byte) = one.get_mut(9) {
            *byte = 0xaa;
        }
        if let Some(byte) = other.get_mut(9) {
            *byte = 0xbb;
        }
        assert_eq!(short_id(&DeviceId::from_bytes(one)), short_id(&DeviceId::from_bytes(other)));
    }

    #[test]
    fn a_typed_id_must_be_all_of_it() {
        assert_eq!(read_short_id("001B36516C87A2BD").as_deref(), Some("001b-3651-6c87-a2bd"));
        assert_eq!(read_short_id("001b-3651-6c87-a2bd").as_deref(), Some("001b-3651-6c87-a2bd"));
        assert_eq!(read_short_id("001b-3651-6c87-a2b"), None, "fifteen digits is part of one");
        assert_eq!(read_short_id("001b-3651-6c87-a2bdx"), None);
        assert_eq!(read_short_id("laptop"), None);
    }

    /// Every class, and that ordinary names are left alone.
    #[test]
    fn text_from_another_device_is_seen_and_not_obeyed() {
        for (hostile, class) in [
            ("lap\u{1b}[2Jtop", "a terminal escape"),
            ("lap\u{7}top", "a control character"),
            ("\u{202e}pot\u{202c}pal", "a right-to-left override"),
            ("lap\u{2066}top", "an isolate"),
            ("lap\u{200b}top", "a zero-width space"),
            ("lap\u{feff}top", "a byte-order mark"),
            ("lap\u{2028}top", "a line separator"),
        ] {
            let drawn = shown(hostile).to_string();
            assert!(
                drawn.chars().all(|ch| !disguises(ch)),
                "{class} reached the output: {drawn:?}"
            );
            assert!(drawn.contains("\\u{"), "{class} is shown as an escape: {drawn:?}");
        }

        for ordinary in ["laptop", "città", "東京", "müller-pc", "phone 2"] {
            assert_eq!(
                shown(ordinary).to_string(),
                ordinary,
                "an ordinary name is its own drawing"
            );
        }
        assert_eq!(shown("a\\u{202e}b").to_string(), "a\\\\u{202e}b", "an escape cannot be faked");
    }

    /// Every roster-sourced string in the rendering, at once.
    #[test]
    fn nothing_in_a_rendered_report_obeys_what_another_device_wrote() {
        let hostile = "x\u{1b}[31m\u{202e}y";
        let mut report = report(Standing::Current);
        let network = the_one(&mut report);
        network.relay = Some(hostile.to_owned());
        if let Some(peer) = network.peers.first_mut() {
            peer.name = hostile.to_owned();
        }
        network.accused = vec![Accused {
            device: named(hostile, 1),
            pairs: 2,
            first: Branch {
                does: Act::Renames(named(hostile, 2), hostile.to_owned()),
                depth: None,
            },
            second: Branch { does: Act::Admits(named(hostile, 3)), depth: None },
        }];
        let revoked = vec![Revoked {
            device: named(hostile, 4),
            revocations: vec![Revocation {
                by: Some(named(hostile, 5)),
                reason: hostile.to_owned(),
                signer_clock: Signed::NotRecorded,
            }],
            last_contact: Contact::NoneRecorded,
        }];
        network.problem = Some(crate::node::Fault {
            subsystem: "transport".to_owned(),
            cause: hostile.to_owned(),
            at: SystemTime::UNIX_EPOCH,
        });

        let drawn = format!("{report}{}", crate::views::RevokedRows(&revoked));
        assert!(!drawn.contains('\u{1b}'), "an escape reached the terminal: {drawn:?}");
        assert!(!drawn.contains('\u{202e}'), "an override reached the terminal: {drawn:?}");
    }

    /// Carried exactly as signed: neutralising is how it is drawn, not what is sent.
    #[test]
    fn what_was_signed_is_what_is_carried() {
        let hostile = "x\u{1b}[31m\u{202e}y";
        let mut report = report(Standing::Current);
        if let Some(peer) = the_one(&mut report).peers.first_mut() {
            peer.name = hostile.to_owned();
        }
        let sent = Outcome::Reported(report);
        let back: Outcome = serde_json::from_slice(&serde_json::to_vec(&sent).unwrap()).unwrap();
        let Outcome::Reported(back) = back else { panic!("the shape must survive") };
        let name = back
            .networks
            .first()
            .and_then(|network| network.peers.first())
            .map(|peer| peer.name.clone());
        assert_eq!(name.as_deref(), Some(hostile));
    }

    #[test]
    fn a_revoked_device_is_listed_as_held_here_with_the_signers_clock() {
        let then = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(1_757_000_000)).unwrap();
        let revoked = vec![
            Revoked {
                device: named("laptop", 4),
                revocations: vec![
                    Revocation {
                        by: Some(named("nas", 5)),
                        reason: "left on a train".to_owned(),
                        signer_clock: Signed::At { time: then },
                    },
                    Revocation {
                        by: None,
                        reason: "lost device".to_owned(),
                        signer_clock: Signed::At { time: then },
                    },
                ],
                last_contact: Contact::NoneRecorded,
            },
            Revoked {
                device: Named::new(&DeviceId::from_bytes([6; 32]), None),
                revocations: Vec::new(),
                last_contact: Contact::NoneRecorded,
            },
        ];

        let drawn = crate::views::RevokedRows(&revoked).to_string();
        let said = said(&drawn);
        assert!(said.contains("laptop"), "{drawn}");
        // 2025-09-04 15:33 UTC: the 4th or the 5th in any zone, never the seconds.
        assert!(said.contains("the revoking device's clock said 2025-09-0"), "{drawn}");
        assert!(!said.contains("1757000000"), "{drawn}");
        assert!(said.contains("left on a train"), "{drawn}");
        assert!(said.contains("by the founder: \"lost device\""), "the founder, named: {drawn}");
        assert!(said.contains("0606-0606-0606-0606] (no name held here)"), "{drawn}");
        assert!(
            !drawn.contains("revoked at"),
            "the time is a claim, not when it happened: {drawn}"
        );
    }

    #[test]
    fn no_recorded_contact_is_not_never() {
        assert_eq!(Contact::NoneRecorded.to_string(), "no contact with this device recorded");

        let at = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(1_757_000_040)).unwrap();
        let mut recorded = report(Standing::Current);
        if let Some(peer) = the_one(&mut recorded).peers.first_mut() {
            peer.last_contact = Contact::Recorded { at };
        }
        // A peer's last contact is a peer's business, so it is `peers` that says
        // it — beside the label, rather than in a sentence of its own.
        let drawn = recorded.peers(None).to_string();
        assert!(drawn.contains("contact") && drawn.contains("2025-09-0"), "{drawn}");
        assert!(drawn.contains("ago)") && !drawn.contains("1757000040"), "{drawn}");
    }

    #[test]
    fn an_equivocation_shows_its_branches_and_no_time() {
        let mut report = report(Standing::Current);
        let mut detail = accused("laptop");
        detail.pairs = 6;
        the_one(&mut report).accused = vec![detail];

        let drawn = report.to_string();
        assert!(drawn.contains("branch a: admission of tablet"), "{drawn}");
        assert!(drawn.contains("branch b: revocation of phone"), "{drawn}");
        assert!(drawn.contains("6 conflicting pairs"), "{drawn}");
        assert!(drawn.contains("Nothing has been revoked"), "{drawn}");
        assert!(drawn.contains("backup"), "{drawn}");
        assert!(drawn.contains("peerfectly revoke"), "{drawn}");
        for offer in ["keep", "choose", "discard", "pick", "signed at", "clock"] {
            assert!(
                !drawn.contains(offer),
                "`{offer}` offers a way to settle it or dates it: {drawn}"
            );
        }
    }

    #[test]
    fn a_time_the_operation_does_not_carry_is_not_dated() {
        assert_eq!(Signed::from_ts(3), Signed::NotRecorded);
        assert!(matches!(Signed::from_ts(1_757_000_040_000), Signed::At { .. }));
    }

    /// A relay change is a transition, unless it is told otherwise, to a relay
    /// in a form the daemon reads.
    #[test]
    fn a_relay_change_is_read_from_its_words() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();

        assert_eq!(
            Ok(Command::ChangeRelay {
                network: None,
                relay: "https://b.example".to_owned(),
                immediately: false,
            }),
            Command::relay_change(&words("https://b.example")),
            "by default: a transition"
        );
        assert_eq!(
            Ok(Command::ChangeRelay {
                network: Some("casa".to_owned()),
                relay: "b.example".to_owned(),
                immediately: true,
            }),
            Command::relay_change(&words("--now b.example --network casa"))
        );
        for wrong in [
            "",
            "--now",
            "https://a https://b",
            "https://a --frobnicate",
            "b.example --colour",
            "b.example:8443",
        ] {
            assert!(Command::relay_change(&words(wrong)).is_err(), "`{wrong}` is not a change");
        }
    }

    #[test]
    fn a_batch_file_is_read_and_its_format_held_to() {
        let device = r#"{ "name": "s1", "serial": "SN1", "signing": "aa", "transport": "bb", "attestation": "cc" }"#;
        let file = format!(
            r#"{{ "format": "peerfectly-batch-v1", "label": "lot", "devices": [{device}] }}"#
        );
        let read = BatchFile::read(&file).unwrap();
        assert_eq!((read.label.as_str(), read.devices.len()), ("lot", 1));

        let other = file.replace("peerfectly-batch-v1", "peerfectly-batch-v9");
        assert!(BatchFile::read(&other).unwrap_err().contains("peerfectly-batch-v1"));
        let empty = r#"{ "format": "peerfectly-batch-v1", "label": "lot", "devices": [] }"#;
        assert!(BatchFile::read(empty).unwrap_err().contains("no device"));
        assert!(BatchFile::read("not json").is_err());
    }

    #[test]
    fn a_withdrawal_names_one_invite() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            Command::withdrawal(&words("sensor --network casa")).unwrap(),
            Command::Withdraw { network: Some("casa".to_owned()), name: "sensor".to_owned() }
        );
        assert!(Command::withdrawal(&[]).is_err(), "no name");
        assert!(Command::withdrawal(&words("sensor laptop")).is_err(), "two names");
        assert!(Command::withdrawal(&words("sensor --all")).is_err(), "a flag it does not know");
    }

    #[test]
    fn an_anchor_list_is_read_by_name_and_cleared_only_when_said() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();

        assert_eq!(
            Command::anchors_setting(&words("nas server --network casa")).unwrap(),
            Command::SetAnchors {
                network: Some("casa".to_owned()),
                anchors: vec![Target::Name("nas".to_owned()), Target::Name("server".to_owned())],
            }
        );
        assert_eq!(
            Command::anchors_setting(&words("--none")).unwrap(),
            Command::SetAnchors { network: None, anchors: Vec::new() }
        );

        assert!(Command::anchors_setting(&[]).is_err(), "an empty list is not a clearing");
        assert!(Command::anchors_setting(&words("--network casa")).is_err(), "nor is a network");
        assert!(Command::anchors_setting(&words("nas --none")).is_err(), "not both");
        assert!(Command::anchors_setting(&words("--id 0a1b")).is_err(), "by name only");
        assert!(Command::anchors_setting(&words("nas --network")).is_err(), "a network flag alone");
    }

    /// `route exclude` and `route include`, here or everywhere.
    #[test]
    fn the_route_acts_read_as_typed() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            Command::route_act(&words("exclude 100.64.9.0/24 --network casa --everywhere")),
            Ok(Command::Route {
                network: Some("casa".to_owned()),
                block: "100.64.9.0/24".to_owned(),
                include: false,
                everywhere: true,
            })
        );
        assert_eq!(
            Command::route_act(&words("include 100.64.9.7")),
            Ok(Command::Route {
                network: None,
                block: "100.64.9.7".to_owned(),
                include: true,
                everywhere: false,
            })
        );
        for wrong in ["exclude", "drop 10.0.0.0/16", "exclude a b", "include 10.0.0.1 --now"] {
            assert!(Command::route_act(&words(wrong)).is_err(), "{wrong}");
        }
        assert!(Command::word_needs_an_administrator("route"));
    }

    /// `ipv4 block` and `ipv4 give`, each with its one argument.
    #[test]
    fn the_ipv4_acts_read_as_typed() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            Command::ipv4_act(&words("block 10.9.0.0/16 --network casa")),
            Ok(Command::SetIpv4Block {
                network: Some("casa".to_owned()),
                block: "10.9.0.0/16".to_owned()
            })
        );
        assert_eq!(
            Command::ipv4_act(&words("give laptop")),
            Ok(Command::GiveIpv4 { network: None, device: Target::Name("laptop".to_owned()) })
        );
        for wrong in ["block", "give a b", "move 10.0.0.0/16", "block 10.0.0.0/16 --now"] {
            assert!(Command::ipv4_act(&words(wrong)).is_err(), "{wrong}");
        }
        assert!(Command::word_needs_an_administrator("ipv4"));
    }

    #[test]
    fn a_renaming_is_read_by_name_or_by_id() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();

        assert_eq!(
            Command::renaming(&words("desktop-rjuubb3 studio --network casa")).unwrap(),
            Command::Rename {
                network: Some("casa".to_owned()),
                target: Target::Name("desktop-rjuubb3".to_owned()),
                name: "studio".to_owned(),
            }
        );
        assert_eq!(
            Command::renaming(&words("--id 0a1b-2c3d-4e5f-6a7b Studio")).unwrap(),
            Command::Rename {
                network: None,
                target: Target::Id("0a1b-2c3d-4e5f-6a7b".to_owned()),
                name: "Studio".to_owned(),
            },
            "the name is passed on as typed, for the daemon to check"
        );

        assert!(Command::renaming(&words("laptop")).is_err(), "no new name");
        assert!(Command::renaming(&words("laptop my laptop")).is_err(), "a name of two words");
        assert!(Command::renaming(&words("--id")).is_err(), "an id flag with nothing after it");
        assert!(Command::renaming(&[]).is_err());
    }

    #[test]
    fn a_demotion_is_read_by_name_or_by_id_and_nothing_else() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();

        assert_eq!(
            Command::demotion(&words("desk --network casa")).unwrap(),
            Command::Demote {
                network: Some("casa".to_owned()),
                target: Target::Name("desk".to_owned()),
            }
        );
        assert_eq!(
            Command::demotion(&words("--id 0a1b-2c3d-4e5f-6a7b")).unwrap(),
            Command::Demote { network: None, target: Target::Id("0a1b-2c3d-4e5f-6a7b".to_owned()) }
        );
        assert!(Command::demotion(&words("desk now")).is_err(), "nothing beside the device");
        assert!(Command::demotion(&words("--id")).is_err(), "an id flag with nothing after it");
        assert!(Command::demotion(&words("--network casa")).is_err(), "no device");
        assert!(Command::demotion(&[]).is_err());
        assert!(Command::word_needs_an_administrator("demote"), "an act that signs");
    }

    /// A rename waiting to reach every device is listed after it is in force
    /// here, when the device already goes by the new name: by id then, not
    /// "renaming of studio to studio".
    #[test]
    fn a_rename_in_force_names_its_device_once() {
        let pending = Act::Renames(named("laptop", 1), "studio".to_owned());
        assert!(pending.to_string().starts_with("renaming of laptop ["), "{pending}");
        let in_force = Act::Renames(named("studio", 1), "studio".to_owned());
        assert!(in_force.to_string().starts_with("renaming of ["), "{in_force}");
        assert!(in_force.to_string().ends_with("to studio"), "{in_force}");
    }

    /// Renaming acts on a roster, so it is the network owner's, and it signs, so
    /// it is asked from an elevated console as revoking is.
    #[test]
    fn renaming_needs_what_revoking_needs() {
        let rename = Command::Rename {
            network: Some("casa".to_owned()),
            target: Target::Name("laptop".to_owned()),
            name: "studio".to_owned(),
        };
        let revoke = Command::Revoke {
            network: Some("casa".to_owned()),
            target: Target::Name("laptop".to_owned()),
            reason: "lost".to_owned(),
        };
        assert_eq!(rename.needs(), revoke.needs());
        assert_eq!(rename.needs_an_administrator(), revoke.needs_an_administrator());
    }

    #[test]
    fn a_revocation_is_read_by_name_or_by_id_and_never_guessed() {
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();

        let by_name = Command::revocation(&words("laptop left on a train --network casa")).unwrap();
        assert_eq!(
            by_name,
            Command::Revoke {
                network: Some("casa".to_owned()),
                target: Target::Name("laptop".to_owned()),
                reason: "left on a train".to_owned(),
            }
        );

        let by_id = Command::revocation(&words("--id 0a1b-2c3d-4e5f-6a7b lost")).unwrap();
        assert_eq!(
            by_id,
            Command::Revoke {
                network: None,
                target: Target::Id("0a1b-2c3d-4e5f-6a7b".to_owned()),
                reason: "lost".to_owned(),
            }
        );

        // A device may be named like an id. Without the flag it is a name.
        let named_like_an_id = Command::revocation(&words("0a1b-2c3d-4e5f-6a7b lost")).unwrap();
        assert!(matches!(named_like_an_id, Command::Revoke { target: Target::Name(_), .. }));

        assert!(Command::revocation(&words("--id")).is_err(), "an id flag with nothing after it");
        assert!(Command::revocation(&words("laptop")).is_err(), "no reason");
        assert!(Command::revocation(&[]).is_err());
    }
}

#[cfg(test)]
mod tray_tests {
    use super::*;

    /// The icon changes on up and on down, and not otherwise.
    #[test]
    fn the_icon_is_redrawn_exactly_when_the_state_changes() {
        assert_eq!(redraw(Tunnel::Down, Tunnel::Up), Some(Tunnel::Up), "coming up redraws");
        assert_eq!(redraw(Tunnel::Up, Tunnel::Down), Some(Tunnel::Down), "going down redraws");

        assert_eq!(redraw(Tunnel::Up, Tunnel::Up), None, "no change, no redraw");
        assert_eq!(redraw(Tunnel::Down, Tunnel::Down), None);
    }

    /// A full cycle leaves the icon showing the truth at every point.
    #[test]
    fn the_icon_follows_a_whole_cycle() {
        let mut shown = Tunnel::Down;

        for state in [Tunnel::Up, Tunnel::Up, Tunnel::Down, Tunnel::Up] {
            if let Some(next) = redraw(shown, state) {
                shown = next;
            }
            assert_eq!(shown, state, "the icon must never lag behind the tunnel");
        }
    }
}
