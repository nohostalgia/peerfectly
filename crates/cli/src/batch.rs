//! A batch of signatures, read off its bytes: whether it holds together, and
//! what it says.
//!
//! An act can need several signatures — an operation and the snapshot over the
//! roster once it is in; a revocation and the admission that replaces it — and
//! the daemon prepares all of them before any is made. This is where the command
//! line decides whether to put that batch in front of a person at all, and what
//! to tell them it is.
//!
//! # Nothing here believes the daemon about what an act is
//!
//! The daemon is the component this design stopped trusting with the key, so it
//! is not trusted with the words either. Every sentence below is read from the
//! bytes that will be signed, or from what the person typed. The one word the
//! daemon supplies beside them is the network's label, which says *whose key*
//! and nothing about *what act* — and where the person typed a label, the two
//! must agree.
//!
//! # A batch that does not hold together is not signed
//!
//! Before anything is shown, the batch must be one act: a single operation, or a
//! revocation followed by the admission built on it, each after the first naming
//! the one before as a parent; at most one snapshot, last, covering them; all of
//! it for one network. Anything else is refused whole, and the daemon is told
//! nothing was signed. The checks are here, in the one portable copy, because a
//! check written once per platform is a check one platform forgets.

use daemon::control::{Command, MOST_IN_A_BATCH, SignaturesWanted, SigningKind, ToSign};
use roster::id::NetworkId;
use roster::snapshot::Snapshot;
use roster::types::{NetworkParams, OperationBody, OperationCore};

/// One item of a batch, read.
#[derive(Debug, Clone)]
pub(crate) enum Read {
    /// A roster operation.
    Operation(Box<OperationCore>),
    /// A roster snapshot.
    Snapshot(Box<Snapshot>),
    /// A joining device's proof that it holds the key it presented.
    Possession,
}

/// What a person is told about one item: the act, and what it will mean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Described {
    /// What the item does, in a line.
    pub act: String,
    /// What follows from it — which acts cannot be undone, who will reach whom.
    pub consequence: String,
}

/// Reads one item off its bytes, or nothing where they are not what the item
/// claims to be.
pub(crate) fn read(item: &ToSign) -> Option<Read> {
    match item.kind {
        SigningKind::Operation => {
            OperationCore::decode(&item.payload).ok().map(|core| Read::Operation(Box::new(core)))
        }
        SigningKind::Snapshot => {
            Snapshot::decode(&item.payload).ok().map(|body| Read::Snapshot(Box::new(body)))
        }
        // A proof of possession carries no artifact: its signature is the whole
        // of it. One that carries something is not one.
        SigningKind::Possession => item.payload.is_empty().then_some(Read::Possession),
        _ => None,
    }
}

/// The network an operation belongs to.
///
/// A founding names none, because it is what creates one: the network's id is
/// the founding operation's own.
fn network_of(core: &OperationCore) -> NetworkId {
    if matches!(core.body, OperationBody::CreateNetwork { .. }) {
        NetworkId::from_bytes(*core.id().as_bytes())
    } else {
        core.network
    }
}

/// The network label the person typed, if they typed one.
pub(crate) fn typed_label(asked: &Command) -> Option<&str> {
    match asked {
        Command::AsFounder(inner) => typed_label(inner),
        Command::Recover { network, .. } | Command::ReplaceFounder { network, .. } => {
            network.as_deref()
        }
        Command::Found { label, .. } => Some(label.as_str()),
        Command::Revoke { network, .. }
        | Command::RevokeVoiding { network, .. }
        | Command::RevokeFrom { network, .. }
        | Command::ChangeRelay { network, .. }
        | Command::SetAnchors { network, .. }
        | Command::AdmitBatch { network, .. }
        | Command::Rename { network, .. }
        | Command::Approve { network, .. }
        | Command::Invite { network, .. } => network.as_deref(),
        _ => None,
    }
}

/// Whether an operation is the act a person's command asks for.
///
/// The second half of not trusting the daemon with the words. Reading the act
/// off the bytes stops a description from lying; this stops the *bytes* from
/// being about something else. A person who typed `revoke laptop` and is handed
/// a promotion has been handed somebody else's act, and the only component that
/// knows what they typed is this one.
///
/// **Down to the values typed**, where the bytes carry them: the reason a
/// revocation gives, the name a founding gives this device or a rename gives a
/// device, the relay a settings change moves to. A daemon that kept the act and
/// changed the address would otherwise have it signed. A name
/// is compared as the daemon keeps it, in lower case: `Laptop` typed is
/// `laptop` signed, and a name that is no name matches nothing.
///
/// A command that is not one of the acts below imposes no expectation.
pub(crate) fn matches_what_was_asked(command: &Command, core: &OperationCore) -> bool {
    match command {
        Command::Revoke { reason, .. }
        | Command::RevokeVoiding { reason, .. }
        | Command::RevokeFrom { reason, .. } => matches!(
            &core.body,
            OperationBody::RevokeDevice { reason: signed, .. } if signed == reason.trim()
        ),
        // And the founder's keys are the ones made from the words this terminal
        // showed: a daemon that named others would found a network the person's
        // words cannot repair.
        Command::Found { name, founder, .. } => matches!(
            &core.body,
            OperationBody::CreateNetwork { device, params }
                if is_named(&device.name, name)
                    && daemon::control::FounderPublic::of(&params.founder) == *founder
        ),
        Command::Rename { name, .. } => matches!(
            &core.body,
            OperationBody::Rename { name: signed, .. } if is_named(signed, name)
        ),
        // A relay given as its host is signed as the key and port that host
        // answered with: on that host, and confirmed by the person.
        Command::ChangeRelay { relay, .. } => matches!(
            &core.body,
            OperationBody::SetNetwork(params)
                if params.relay.as_deref().is_some_and(|signed| daemon::relay::answers_given(signed, relay))
        ),
        // The batch signed is the lot the file named, in the mode asked for.
        Command::AdmitBatch { label, light, .. } => matches!(
            &core.body,
            OperationBody::AdmitBatch(header)
                if header.label == label.trim()
                    && (header.mode == roster::leaf::Mode::Light) == *light
        ),
        // The list signed holds one anchor for each name typed: which devices
        // they are is the daemon's to resolve, from the roster, and the count is
        // what this side can hold it to.
        Command::SetAnchors { anchors, .. } => matches!(
            &core.body,
            OperationBody::SetNetwork(params) if anchors_named(anchors, &params.anchors)
        ),
        // An approval admits a device, under the name its invite gave or one
        // made from it where that name is held; where it replaces, the
        // revocation of the device holding the name comes first.
        Command::Approve { name, replace, .. } => match &core.body {
            OperationBody::AddDevice(spec) => {
                is_named(&spec.name, name)
                    || spec.name.strip_prefix(name.as_str()).is_some_and(|rest| {
                        rest.strip_prefix('-').is_some_and(|n| n.parse::<u32>().is_ok())
                    })
                    || !*replace
            }
            OperationBody::RevokeDevice { .. } => *replace,
            _ => false,
        },
        _ => true,
    }
}

/// Whether `signed` is the anchor list `named` asks for, as far as this side
/// can tell: one anchor for each name typed, case aside.
fn anchors_named(named: &[daemon::control::Target], signed: &[roster::id::DeviceId]) -> bool {
    let mut distinct: Vec<String> = named
        .iter()
        .map(|target| match target {
            daemon::control::Target::Name(name) | daemon::control::Target::Id(name) => {
                name.to_ascii_lowercase()
            }
        })
        .collect();
    distinct.sort();
    distinct.dedup();
    distinct.len() == signed.len()
}

/// Whether `settings` sets the device `admission` admits, and nothing beyond
/// what an invite chooses: its mode, groups and address.
fn settles(admission: &OperationCore, settings: &OperationCore) -> bool {
    let (OperationBody::AddDevice(spec), OperationBody::SetDevice { device, change }) =
        (&admission.body, &settings.body)
    else {
        return false;
    };
    change.relay.is_none() && spec.device_id().is_ok_and(|admitted| admitted == *device)
}

/// Whether a signed name is the one typed, as the daemon keeps names.
fn is_named(signed: &str, typed: &str) -> bool {
    daemon::usable(typed).is_ok_and(|kept| kept == signed)
}

/// Whether the batch is one act this command signs, and the items read.
///
/// # Errors
///
/// Why it is not, in words for the person — and nothing is signed.
pub(crate) fn holds_together(
    asked: &Command,
    wanted: &SignaturesWanted,
) -> Result<Vec<Read>, String> {
    if let Command::AsFounder(inner) = asked {
        return holds_together_as_founder(inner, wanted);
    }
    if matches!(asked, Command::Recover { .. } | Command::ReplaceFounder { .. }) {
        return holds_together_as_founder(asked, wanted);
    }
    if wanted.founder.is_some() {
        return Err("the daemon asked for the founder's signature on an act you did not ask the \
                    founder to sign"
            .to_owned());
    }
    holds_together_as_asked(asked, wanted)
}

/// The same, for an act the person asked the founder's words to sign: the act
/// as it would be, every operation in it authored by the founder's key, or — the
/// second batch of such an act — the founder's root over it, alone.
fn holds_together_as_founder(
    asked: &Command,
    wanted: &SignaturesWanted,
) -> Result<Vec<Read>, String> {
    let founder = wanted
        .founder
        .as_ref()
        .ok_or_else(|| "the daemon asked for this device's key, not the founder's".to_owned())?
        .keys()?;
    let author = founder.signing_id();
    if let [item] = wanted.items.as_slice()
        && let Some(Read::Snapshot(body)) = read(item)
    {
        return if body.author == author {
            Ok(vec![Read::Snapshot(body)])
        } else {
            Err("the root to sign does not name the founder as its signer".to_owned())
        };
    }
    let read = match asked {
        Command::Recover { revoke, .. } => recovery_holds_together(revoke.len(), wanted)?,
        _ => holds_together_as_asked(asked, wanted)?,
    };
    let all_founders = read.iter().all(|item| match item {
        Read::Operation(core) => core.author == author,
        Read::Snapshot(body) => body.author == author,
        Read::Possession => false,
    });
    if !all_founders {
        return Err("an act to sign does not name the founder as its author".to_owned());
    }
    Ok(read)
}

/// A recovery's batch: the revocations of the admins named, then, on a device
/// that was not an admin, the admission of its new identity as an admin, its
/// IPv4 address where the batch had room, and the revocation of its old
/// identity, last, where it still counted — a chain, nothing else.
fn recovery_holds_together(named: usize, wanted: &SignaturesWanted) -> Result<Vec<Read>, String> {
    let read: Vec<Read> =
        wanted.items.iter().map(read).collect::<Option<_>>().ok_or_else(|| {
            "the daemon asked for a signature over something this command could not read".to_owned()
        })?;
    let operations: Vec<&OperationCore> = read
        .iter()
        .filter_map(|item| match item {
            Read::Operation(core) => Some(core.as_ref()),
            _ => None,
        })
        .collect();
    if operations.len() != read.len() || operations.is_empty() {
        return Err("a recovery is operations only".to_owned());
    }
    for pair in operations.windows(2) {
        if let [before, after] = pair
            && !after.parents.contains(&before.id())
        {
            return Err("the acts of the recovery do not follow one another".to_owned());
        }
    }
    let revocations = operations
        .iter()
        .take_while(|core| matches!(core.body, OperationBody::RevokeDevice { .. }))
        .count();
    let rest = operations.get(revocations..).unwrap_or_default();
    let admits_an_admin = |core: &&OperationCore| matches!(&core.body, OperationBody::AddDevice(spec) if spec.role == roster::types::Role::Admin);
    // The address the new identity is given, where the batch had room: an
    // IPv4 address set on the device just admitted, nothing else changed.
    let addresses_it = |admission: &&OperationCore, settings: &&OperationCore| {
        matches!(
            (&admission.body, &settings.body),
            (OperationBody::AddDevice(spec), OperationBody::SetDevice { device, change })
                if spec.device_id().ok() == Some(*device)
                    && matches!(change.ipv4, Some(Some(_)))
                    && change.mode.is_none()
                    && change.groups.is_none()
                    && change.relay.is_none()
        )
    };
    // The address the old identity held, given to the new one once the old is
    // revoked, comes last of all (offline-founder design §20).
    let (rest, kept_address) = match rest.split_last() {
        Some((last, before))
            if matches!(last.body, OperationBody::SetDevice { .. })
                && before.last().is_some_and(|core| {
                    matches!(core.body, OperationBody::RevokeDevice { .. })
                }) =>
        {
            (before, Some(last))
        }
        _ => (rest, None),
    };
    // The old identity's revocation, last, of a device other than the one
    // admitted.
    let (admitting, replaced) = match rest.split_last() {
        Some((last, before)) if matches!(last.body, OperationBody::RevokeDevice { .. }) => {
            (before, Some(last))
        }
        _ => (rest, None),
    };
    let admitted = admitting.first().and_then(|core| match &core.body {
        OperationBody::AddDevice(spec) => spec.device_id().ok(),
        _ => None,
    });
    let replaced_is_another = replaced.is_none_or(|core| {
        !admitting.is_empty()
            && matches!(&core.body, OperationBody::RevokeDevice { device, .. } if Some(*device) != admitted)
    });
    let shape = revocations == named
        && replaced_is_another
        && match (admitting, kept_address) {
            ([], None) => true,
            ([only], None) => admits_an_admin(only),
            ([admission, settings], None) => {
                admits_an_admin(admission) && addresses_it(admission, settings)
            }
            ([admission], Some(kept)) => {
                replaced.is_some() && admits_an_admin(admission) && addresses_it(admission, kept)
            }
            _ => false,
        };
    if !shape {
        return Err("the recovery holds acts that are not the revocations asked for and this \
                    device's admission as an admin"
            .to_owned());
    }
    Ok(read)
}

fn holds_together_as_asked(
    asked: &Command,
    wanted: &SignaturesWanted,
) -> Result<Vec<Read>, String> {
    let count = wanted.items.len();
    if count == 0 || count > MOST_IN_A_BATCH {
        return Err(format!(
            "the daemon asked for {count} signatures at once, which is not an act this command \
             signs"
        ));
    }
    if let Some(typed) = typed_label(asked)
        && typed != wanted.network
    {
        return Err(format!(
            "the daemon asked for a signature with the key of `{}`, and you named `{typed}`",
            daemon::control::shown(&wanted.network)
        ));
    }

    let read: Vec<Read> =
        wanted.items.iter().map(read).collect::<Option<_>>().ok_or_else(|| {
            "the daemon asked for a signature over something this command could not read".to_owned()
        })?;

    // A proof of possession is a batch of its own.
    if read.iter().any(|item| matches!(item, Read::Possession)) {
        return if count == 1 {
            Ok(read)
        } else {
            Err("a proof of possession came with other things to sign".to_owned())
        };
    }

    let operations: Vec<&OperationCore> = read
        .iter()
        .filter_map(|item| match item {
            Read::Operation(core) => Some(core.as_ref()),
            _ => None,
        })
        .collect();
    let snapshots: Vec<&Snapshot> = read
        .iter()
        .filter_map(|item| match item {
            Read::Snapshot(body) => Some(body.as_ref()),
            _ => None,
        })
        .collect();

    let Some(first) = operations.first() else {
        return Err(
            "the daemon asked for a snapshot on its own, with no act for it to follow".to_owned()
        );
    };
    if snapshots.len() > 1 {
        return Err("the daemon asked for more than one snapshot at once".to_owned());
    }
    if !snapshots.is_empty() && !matches!(read.last(), Some(Read::Snapshot(_))) {
        return Err("the snapshot does not come last, after the acts it covers".to_owned());
    }

    // One network.
    let network = network_of(first);
    if operations.iter().any(|core| network_of(core) != network)
        || snapshots.iter().any(|body| body.network != network)
    {
        return Err("the things to sign belong to more than one network".to_owned());
    }

    // One act: a chain, each after the first built on the one before.
    for pair in operations.windows(2) {
        if let [before, after] = pair
            && !after.parents.contains(&before.id())
        {
            return Err("the acts to sign do not follow one another".to_owned());
        }
    }
    // The settings an invite chose follow its admission, for the device it
    // admits: part of the same act.
    let acts = match operations.as_slice() {
        [acts @ .., admission, settings]
            if matches!(asked, Command::Approve { .. }) && settles(admission, settings) =>
        {
            let mut acts = acts.to_vec();
            acts.push(admission);
            acts
        }
        all => all.to_vec(),
    };
    match acts.as_slice() {
        [_] => {}
        [before, after] => {
            let replacing = matches!(before.body, OperationBody::RevokeDevice { .. })
                && matches!(after.body, OperationBody::AddDevice(_))
                && matches!(asked, Command::Approve { replace: true, .. });
            if !replacing {
                return Err("two acts were asked for where this command signs one".to_owned());
            }
        }
        _ => return Err("more acts were asked for than this command signs".to_owned()),
    }
    if !matches_what_was_asked(asked, first) {
        return Err("the act to be signed is not the act that was asked for".to_owned());
    }

    if let (Some(body), Some(last)) = (snapshots.first(), operations.last())
        && !body.heads.contains(&last.id())
    {
        return Err("the snapshot does not cover the act it comes with".to_owned());
    }

    Ok(read)
}

/// What one item says, in plain words, with what follows from it.
///
/// `network` is this machine's label for the network; `asked` is what the person
/// typed, for the one thing the bytes do not carry: the name they called a
/// device they are revoking.
pub(crate) fn describe(item: &Read, network: &str, asked: &Command) -> Described {
    let network = named(network);
    match item {
        Read::Possession => Described {
            act: "prove to the admitting device that this device holds the key it presented"
                .to_owned(),
            consequence: "no roster changes".to_owned(),
        },
        Read::Snapshot(body) => Described {
            act: format!("record {network}'s current membership (snapshot {})", body.generation),
            consequence: "routine: the other devices confirm the roster against it; nobody's \
                          access changes"
                .to_owned(),
        },
        Read::Operation(core) => operation(core, &network, asked),
    }
}

/// What an operation says.
fn operation(core: &OperationCore, network: &str, asked: &Command) -> Described {
    let short = |id: &roster::id::DeviceId| daemon::control::short_id(id);
    match &core.body {
        OperationBody::CreateNetwork { device, .. } => Described {
            act: format!(
                "found {network}, with this device named `{}` as its first admin",
                daemon::control::shown(&device.name)
            ),
            consequence: "this key signs every admin act for it from now on".to_owned(),
        },
        OperationBody::AddDevice(spec) => {
            let id = spec.device_id().map(|device| short(&device)).unwrap_or_default();
            let role =
                if spec.role == roster::types::Role::Admin { "an admin" } else { "a member" };
            Described {
                act: format!("admit `{}` ({id}) as {role}", daemon::control::shown(&spec.name)),
                consequence: format!(
                    "it will reach the devices in {network}, and they will reach it"
                ),
            }
        }
        OperationBody::RevokeDevice { device, reason } => {
            // The name the person typed, where they typed one: the bytes carry
            // the device's id and the reason, not what it was called.
            let named = match asked {
                Command::Revoke { target: daemon::control::Target::Name(name), .. } => {
                    format!("`{}` ", daemon::control::shown(name))
                }
                _ => String::new(),
            };
            Described {
                act: format!(
                    "revoke {named}({}): {}",
                    short(device),
                    daemon::control::shown(reason)
                ),
                consequence: "it leaves the network; it can come back only if invited again, \
                              with new keys"
                    .to_owned(),
            }
        }
        OperationBody::Promote { device } => Described {
            act: format!("make {} an admin", short(device)),
            consequence: "it will be able to admit and revoke devices".to_owned(),
        },
        OperationBody::Demote { device } => {
            // The name the person typed, as with a revocation: the bytes carry
            // the device's id only.
            let named = match asked {
                Command::Demote { target: daemon::control::Target::Name(name), .. } => {
                    format!("`{}` ", daemon::control::shown(name))
                }
                _ => String::new(),
            };
            Described {
                act: format!("make {named}({}) a member", short(device)),
                consequence: "it will no longer be able to admit or revoke devices; it destroys \
                              its signing key once the demotion is settled"
                    .to_owned(),
            }
        }
        OperationBody::Rename { device, name } => {
            // The name the person typed, as with a revocation: the bytes carry
            // the device's id and the new name, not the old one.
            let named = match asked {
                Command::Rename { target: daemon::control::Target::Name(old), .. } => {
                    format!("`{}` ", daemon::control::shown(old))
                }
                _ => String::new(),
            };
            Described {
                act: format!(
                    "rename {named}({}) to `{}`",
                    short(device),
                    daemon::control::shown(name)
                ),
                consequence: "the name every device uses for it changes".to_owned(),
            }
        }
        OperationBody::SetNetwork(params) => Described {
            act: format!("change {network}'s settings to: {}", settings(params)),
            consequence: format!("every device in {network} follows this"),
        },
        OperationBody::SetDevice { device, change } => Described {
            act: format!(
                "change the settings of {}({}): {}",
                // The name the person typed, as with a revocation.
                match asked {
                    Command::GiveIpv4 { device: daemon::control::Target::Name(name), .. } => {
                        format!("`{}` ", daemon::control::shown(name))
                    }
                    _ => String::new(),
                },
                short(device),
                changes(change)
            ),
            consequence: "every device in the network follows this from the next root".to_owned(),
        },
        OperationBody::AdmitBatch(header) => Described {
            act: format!(
                "admit a batch of {} devices, `{}`, as {}",
                header.count,
                daemon::control::shown(&header.label),
                header.mode.as_str()
            ),
            consequence: format!(
                "each will reach the devices in {network}, and those devices will reach it"
            ),
        },
        // Read off the bytes, each group with every entry, so what is signed
        // is what is said.
        OperationBody::SetPolicy(change) => {
            let leaves: Vec<String> = change
                .leaves()
                .iter()
                .map(|(group, leaf)| match leaf {
                    None => format!("nobody may open towards `{}`", group.as_str()),
                    Some(leaf) => {
                        let entries: Vec<String> = leaf
                            .entries()
                            .iter()
                            .map(|entry| {
                                let text = daemon::policing::EntryText::of(entry);
                                let same = if text.same.is_empty() {
                                    String::new()
                                } else {
                                    format!(" with the same {}", text.same.join(","))
                                };
                                let ports = if text.ports.is_empty() {
                                    "everything".to_owned()
                                } else {
                                    text.ports.join(", ")
                                };
                                format!("{}{same}: {ports}", text.from)
                            })
                            .collect();
                        format!("towards `{}`, {}", group.as_str(), entries.join("; "))
                    }
                })
                .collect();
            Described {
                act: format!("set who may open what in {network}: {}", leaves.join(" | ")),
                consequence: "each device applies it to what is opened towards it, and cuts what \
                              it no longer allows"
                    .to_owned(),
            }
        }
    }
}

/// What a settings change sets, as a person would read it.
fn changes(change: &roster::leaf::SettingsChange) -> String {
    let mut said = Vec::new();
    if let Some(mode) = change.mode {
        said.push(format!("mode {}", mode.as_str()));
    }
    if let Some(groups) = &change.groups {
        let names: Vec<&str> = groups.iter().map(roster::leaf::Group::as_str).collect();
        said.push(format!("groups [{}]", names.join(", ")));
    }
    if let Some(ipv4) = change.ipv4 {
        // An offset in the network's block: the address it names depends on
        // the block, so the offset is what is signed and what is said.
        said.push(ipv4.map_or_else(
            || "no IPv4 address".to_owned(),
            |offset| format!("IPv4 offset {} in the network's block", u32::from_be_bytes(offset)),
        ));
    }
    if let Some(relay) = change.relay {
        said.push(if relay.is_some() {
            "a relay of its own".to_owned()
        } else {
            "the network's relay".to_owned()
        });
    }
    said.join(", ")
}

/// A network's settings, as a person would want them read out.
fn settings(params: &NetworkParams) -> String {
    let relay = params.relay.as_deref().map_or_else(
        || "no relay".to_owned(),
        |relay| format!("relay {}", daemon::control::shown(relay)),
    );
    let mut said = format!("{relay}, IPv4 block {}", params.ipv4_range());
    if !params.excluded.is_empty() {
        let excluded: Vec<String> = params.excluded.iter().map(ToString::to_string).collect();
        said.push_str(&format!(", excluded from its route {}", excluded.join(" ")));
    }
    if params.anchors.is_empty() {
        said.push_str(", no anchors");
    } else {
        let anchors: Vec<String> = params.anchors.iter().map(daemon::control::short_id).collect();
        said.push_str(&format!(", anchors {}", anchors.join(" ")));
    }
    if let Some(leaving) = &params.leaving {
        let until = std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_millis(leaving.until))
            .map_or_else(String::new, |at| format!(" until {}", daemon::drawing::when(at)));
        said.push_str(&format!(
            "; devices keep using {} too{until}, so the ones switched off can still find the \
             network",
            daemon::control::shown(&leaving.relay)
        ));
    }
    said
}

/// The one-line summary of a batch, for a platform prompt that can carry a line.
pub(crate) fn summary(read: &[Read], network: &str, asked: &Command) -> String {
    let acts: Vec<String> = read.iter().map(|item| describe(item, network, asked).act).collect();
    format!("peerfectly · {}: {}", named(network), acts.join("; "))
}

/// How a network is named to a person: as this machine names it, or — while it
/// is being joined and has no name here yet — as the one being joined.
pub(crate) fn named(network: &str) -> String {
    if network.is_empty() {
        "the network being joined".to_owned()
    } else {
        daemon::control::shown(network).to_string()
    }
}

/// What is printed before anything is asked: whose key, and every act with its
/// consequence.
pub(crate) fn listed(read: &[Read], network: &str, asked: &Command) -> String {
    let shown = named(network);
    let mut out = if matches!(read, [Read::Possession]) {
        format!("{shown}: a proof to sign with this device's own signing key\n\n")
    } else {
        let acts = read.len();
        format!(
            "{shown}: {acts} act{} to sign with this network's admin key\n\n",
            if acts == 1 { "" } else { "s" }
        )
    };
    for (number, item) in read.iter().enumerate() {
        let described = describe(item, network, asked);
        out.push_str(&format!(
            "  {}. {}\n     {}\n",
            number.saturating_add(1),
            described.act,
            described.consequence
        ));
    }
    out
}

#[cfg(test)]
mod tests;
