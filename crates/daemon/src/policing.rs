//! Changing a network's access policy as its admin (`access-control`): what a
//! change would do, whether the boards can hold it, and the policy as a file.
//!
//! Everything here judges two states, the one held and the one a change would
//! make, and signs nothing: the service shows the result to a person and signs
//! only once they confirm.
//!
//! # A dry run by classes
//!
//! Comparing every pair of devices does not scale to a million. Devices that
//! carry the same groups — before and after the change — are allowed the same
//! by any policy, so they are one **class**, and the dry run compares the
//! allowance between every two classes. There are as many classes as distinct
//! sets of groups in use, whatever the device count.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use roster::id::DeviceId;
use roster::leaf::{Group, Mode};
use roster::policy::{Allowance, Entry, Policy, PolicyChange, PolicyLeaf, PortRange, Source};
use roster::state::RosterState;
use roster::types::OperationBody;
use serde::{Deserialize, Serialize};

/// How many devices of a class a dry run names; the rest are counted.
pub const NAMED_PER_CLASS: usize = 3;

/// Room kept in an operation for everything around a `set_policy` body: the
/// core's other fields and the signature.
const OPERATION_HEADROOM: usize = 1024;

/// A light member a change would put past the room it declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverBudget {
    /// The member, by name.
    pub name: String,
    /// Its id.
    pub device: DeviceId,
    /// The bytes it would hold.
    pub size: usize,
    /// The room it declared at admission; 0 for none.
    pub room: usize,
    /// The destinations whose leaves it would hold.
    pub leaves: Vec<String>,
}

/// Every light member of `state` whose own policy leaves, as its store would
/// hold them, exceed the room it declared (`access-control` D9): none
/// declared is none.
#[must_use]
pub fn over_budget(state: &RosterState) -> Vec<OverBudget> {
    let Some(policy) = &state.params.policy else { return Vec::new() };
    state
        .devices
        .values()
        .filter(|leaf| leaf.settings.mode == Mode::Light)
        .filter_map(|leaf| {
            let groups = leaf.judged_groups();
            let size = roster::policy::light_size(policy, &groups);
            let room = roster::policy::policy_room(&leaf.record.capabilities);
            (size > room).then(|| OverBudget {
                name: leaf.record.name.clone(),
                device: leaf.record.id,
                size,
                room,
                leaves: roster::policy::governing(&groups)
                    .iter()
                    .filter(|group| policy.leaf(group).is_some())
                    .map(|group| group.as_str().to_owned())
                    .collect(),
            })
        })
        .collect()
}

/// The refusal for members past their room, in words; `None` when none is.
#[must_use]
pub fn budget_refusal(over: &[OverBudget]) -> Option<String> {
    if over.is_empty() {
        return None;
    }
    let named: Vec<String> = over
        .iter()
        .map(|member| {
            let who = crate::control::Named::new(&member.device, Some(member.name.clone()));
            let leaves = member.leaves.join(", ");
            if member.room == 0 {
                format!(
                    "{who} would hold {} bytes, from the leaves of {leaves}, and declared no room \
                     for any: admit it again so it declares its room",
                    member.size
                )
            } else {
                format!(
                    "{who} would hold {} bytes of its {}, from the leaves of {leaves}",
                    member.size, member.room
                )
            }
        })
        .collect();
    Some(format!(
        "this change gives light members more of the policy than they keep: {}. Simplify the \
         entries of those groups, or take a group from them. Nothing was signed.",
        named.join("; ")
    ))
}

/// One line of a dry run: what the devices of one class may open towards those
/// of another, before the change and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewLine {
    /// The openers: their groups, how many they are, a few of their names.
    pub from: ClassView,
    /// The receivers.
    pub to: ClassView,
    /// What the openers may open towards the receivers before, in words.
    pub before: String,
    /// And after.
    pub after: String,
}

/// A class of devices as a dry run shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassView {
    /// The groups its devices carry, after the change.
    pub groups: Vec<String>,
    /// How many devices it holds.
    pub count: usize,
    /// The first few, by name.
    pub names: Vec<String>,
}

/// A class's key: the groups before the change and after, as the roster judges
/// a device by them (`admin` for an admin).
type Class = (Vec<Group>, Vec<Group>);

/// What a change from `before` to `after` does to who may open towards whom,
/// by class: only the pairs whose allowance changes.
#[must_use]
pub fn preview(before: &RosterState, after: &RosterState) -> Vec<PreviewLine> {
    let mut classes: BTreeMap<Class, Vec<String>> = BTreeMap::new();
    for leaf in after.devices.values() {
        let earlier = before.judged_groups(&leaf.record.id);
        classes.entry((earlier, leaf.judged_groups())).or_default().push(leaf.record.name.clone());
    }
    let mut lines = Vec::new();
    for (opener, openers) in &classes {
        for (receiver, receivers) in &classes {
            // A class of one towards itself is one device towards itself.
            if opener == receiver && openers.len() < 2 {
                continue;
            }
            let was = allowance(before.params.policy.as_ref(), &opener.0, &receiver.0);
            let will = allowance(after.params.policy.as_ref(), &opener.1, &receiver.1);
            if was != will {
                lines.push(PreviewLine {
                    from: class_view(&opener.1, openers),
                    to: class_view(&receiver.1, receivers),
                    before: describe(&was),
                    after: describe(&will),
                });
            }
        }
    }
    lines
}

fn class_view(groups: &[Group], names: &[String]) -> ClassView {
    ClassView {
        groups: groups.iter().map(|group| group.as_str().to_owned()).collect(),
        count: names.len(),
        names: names.iter().take(NAMED_PER_CLASS).cloned().collect(),
    }
}

/// What a device judged by `opener` may open towards one judged by
/// `receiver` under `policy`: the leaves of the receiver's groups and of `*`.
#[must_use]
pub fn allowance(policy: Option<&Policy>, opener: &[Group], receiver: &[Group]) -> Allowance {
    let Some(policy) = policy else { return Allowance::everything() };
    Allowance::compile(
        roster::policy::governing(receiver).iter().filter_map(|group| policy.leaf(group)),
        opener,
        receiver,
    )
}

/// An allowance in words: `everything`, `nothing`, or the ports.
#[must_use]
pub fn describe(allowance: &Allowance) -> String {
    if allowance.all {
        return "everything".to_owned();
    }
    let mut parts = Vec::new();
    let ranges = |protocol: &str, ranges: &[(u16, u16)], parts: &mut Vec<String>| {
        for (first, last) in ranges {
            parts.push(if first == last {
                format!("{protocol} {first}")
            } else {
                format!("{protocol} {first}-{last}")
            });
        }
    };
    ranges("tcp", &allowance.tcp, &mut parts);
    ranges("udp", &allowance.udp, &mut parts);
    if parts.is_empty() {
        return if allowance.any { "ping only".to_owned() } else { "nothing".to_owned() };
    }
    parts.join(", ")
}

/// The policy leaves a change from `current` to `wanted` sets: each group
/// whose leaf differs, to its new leaf or, gone, to none.
#[must_use]
pub fn changes(
    current: Option<&Policy>,
    wanted: &BTreeMap<Group, PolicyLeaf>,
) -> Vec<(Group, Option<PolicyLeaf>)> {
    let held = current.and_then(Policy::leaves);
    let mut out = Vec::new();
    if let Some(held) = held {
        for group in held.keys().filter(|group| !wanted.contains_key(*group)) {
            out.push((group.clone(), None));
        }
    }
    for (group, leaf) in wanted {
        if held.and_then(|held| held.get(group)) != Some(leaf) {
            out.push((group.clone(), Some(leaf.clone())));
        }
    }
    out.sort_by(|(first, _), (second, _)| first.cmp(second));
    out
}

/// `changes` as acts: as few `set_policy` bodies as an operation's size
/// allows, in group order.
///
/// # Errors
///
/// When one group's leaf alone is too large for an operation.
pub fn acts(changes: Vec<(Group, Option<PolicyLeaf>)>) -> Result<Vec<OperationBody>, String> {
    let room = roster::limits::MAX_OPERATION_SIZE.saturating_sub(OPERATION_HEADROOM);
    let size = |leaves: &[(Group, Option<PolicyLeaf>)]| {
        PolicyChange::new(leaves.to_vec())
            .map(|change| OperationBody::SetPolicy(change).encode().len())
            .unwrap_or(usize::MAX)
    };
    let mut acts = Vec::new();
    let mut current: Vec<(Group, Option<PolicyLeaf>)> = Vec::new();
    for change in changes {
        let mut tried = current.clone();
        tried.push(change.clone());
        if size(&tried) <= room {
            current = tried;
            continue;
        }
        if current.is_empty() {
            return Err(format!(
                "the leaf of {} is too large for one act: split its entries across groups",
                crate::control::shown(change.0.as_str())
            ));
        }
        acts.push(std::mem::replace(&mut current, vec![change.clone()]));
        if size(&current) > room {
            return Err(format!(
                "the leaf of {} is too large for one act: split its entries across groups",
                crate::control::shown(change.0.as_str())
            ));
        }
    }
    if !current.is_empty() {
        acts.push(current);
    }
    acts.into_iter()
        .map(|leaves| {
            PolicyChange::new(leaves)
                .map(OperationBody::SetPolicy)
                .map_err(|cause| cause.to_string())
        })
        .collect()
}

/// An entry as a person writes it, in a file or on the command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryText {
    /// `*` or a group.
    pub from: String,
    /// Keys both ends share.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub same: Vec<String>,
    /// Ranges such as `tcp 1883` or `udp 5000-5010`; none is every port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
}

impl EntryText {
    /// The entry it describes.
    ///
    /// # Errors
    ///
    /// When a field is not one an entry can carry, in words.
    pub fn entry(&self) -> Result<Entry, String> {
        let from = Source::parse(&self.from)
            .map_err(|_| format!("{} is not `*` or a group", crate::control::shown(&self.from)))?;
        let ports = self
            .ports
            .iter()
            .map(|text| {
                text.parse::<PortRange>().map_err(|_| {
                    format!(
                        "{} is not a range: write `tcp 22`, `udp 5000-5010` or `any 53`",
                        crate::control::shown(text)
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Entry::new(from, self.same.clone(), ports).map_err(|cause| cause.to_string())
    }

    /// How a person writes `entry`.
    #[must_use]
    pub fn of(entry: &Entry) -> Self {
        Self {
            from: entry.from.as_str().to_owned(),
            same: entry.same.clone(),
            ports: entry.ports.iter().map(ToString::to_string).collect(),
        }
    }
}

/// The policy file: for each destination group, who may open towards it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Entries by destination group.
    #[serde(default)]
    pub to: BTreeMap<String, Vec<EntryText>>,
}

/// The first lines of an exported file.
const FILE_HEADER: &str = "\
# A peerfectly access policy: for each destination group, who may open
# connections towards its members. Apply it with `peerfectly policy apply`.
#
#   [[to.\"role:controller\"]]
#   from = \"role:sensore\"     # `*` for every member
#   same = [\"site\"]           # keys both ends must share
#   ports = [\"tcp 1883\"]      # none: every protocol and port
";

/// `policy` as a file, in canonical order: exporting twice gives one file.
#[must_use]
pub fn export(policy: Option<&Policy>) -> String {
    let mut file = PolicyFile::default();
    if let Some(leaves) = policy.and_then(Policy::leaves) {
        for (group, leaf) in leaves {
            file.to.insert(
                group.as_str().to_owned(),
                leaf.entries().iter().map(EntryText::of).collect(),
            );
        }
    }
    let mut out = String::from(FILE_HEADER);
    let body = toml::to_string(&file).unwrap_or_default();
    if !body.trim().is_empty() {
        let _ = write!(out, "\n{body}");
    }
    out
}

/// The leaves a file describes, refused whole at its first fault.
///
/// # Errors
///
/// In words, naming the group and what is wrong.
pub fn read(text: &str) -> Result<BTreeMap<Group, PolicyLeaf>, String> {
    let file: PolicyFile =
        toml::from_str(text).map_err(|cause| format!("the file does not read: {cause}"))?;
    let mut leaves = BTreeMap::new();
    for (name, entries) in file.to {
        let group = Group::destination(name.as_str())
            .map_err(|_| format!("{} is not a group, nor `*`", crate::control::shown(&name)))?;
        let entries = entries
            .iter()
            .map(EntryText::entry)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|cause| format!("in {}: {cause}", crate::control::shown(&name)))?;
        if entries.is_empty() {
            continue;
        }
        let leaf = PolicyLeaf::new(entries)
            .map_err(|cause| format!("in {}: {cause}", crate::control::shown(&name)))?;
        leaves.insert(group, leaf);
    }
    Ok(leaves)
}

/// `state` with `changes` applied to its policy: what a change would make.
///
/// # Errors
///
/// When the state holds its policy by its root alone, which no admin does.
pub fn after_policy(
    state: &RosterState,
    changes: &[(Group, Option<PolicyLeaf>)],
) -> Result<RosterState, String> {
    let mut after = state.clone();
    for (group, leaf) in changes {
        after.params.policy =
            Policy::with(after.params.policy.as_ref(), group.clone(), leaf.clone())
                .map_err(|cause| cause.to_string())?;
    }
    Ok(after)
}

#[cfg(test)]
mod tests;
