//! `peerfectly groups` and `peerfectly policy`: a network's access groups and
//! policy (`access-control`), read from the words a person typed and shown
//! back in words.
//!
//! The file a policy is exported to and applied from is read and written here,
//! as the person: the daemon runs as the machine and is handed the text.

use daemon::control::{Command, PolicyAction, PolicyPreview, PolicyShown, Target};
use daemon::policing::EntryText;

/// How `groups` is spelled.
pub const GROUPS_USAGE: &str = "peerfectly groups <device> [<group> ... | --none] [--network N] \
                                [--yes]\n       peerfectly groups ls [--network N]";

/// How many devices of a group `groups ls` names; the rest are counted.
const NAMED_PER_GROUP: usize = 3;

/// How `policy` is spelled.
pub const POLICY_USAGE: &str = "peerfectly policy show | allowed <device> | export [<file>] \
                                | apply <file> | add|remove <group|*> --from <group|*> \
                                [--same <key>,...] [--ports \"tcp 22, udp 53\"] \
                                [--network N] [--yes]";

/// What a person asked of `groups` or `policy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A command the daemon answers as it is: a showing.
    Show(Command),
    /// The policy as a file, written to this path, or printed with none.
    Export {
        /// What asks the daemon for the policy.
        command: Command,
        /// Where to write it.
        file: Option<String>,
    },
    /// Every device with its groups, and every group with its devices: in one
    /// network, or in each this device holds.
    List {
        /// The network named, if one was.
        network: Option<String>,
    },
    /// A change: previewed, confirmed by the person, then signed.
    Change {
        /// The change, with no confirmation yet.
        command: Command,
        /// Whether `--yes` confirms it where there is no terminal to ask at.
        yes: bool,
    },
}

/// `--network N` and `--yes` taken out of `words`, and the words left.
fn options(words: &[String]) -> Result<(Option<String>, bool, Vec<String>), String> {
    let mut network = None;
    let mut yes = false;
    let mut rest = Vec::new();
    let mut words = words.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--network" => network = Some(words.next().ok_or("--network names a network")?.clone()),
            "--yes" => yes = true,
            _ => rest.push(word.clone()),
        }
    }
    Ok((network, yes, rest))
}

/// A device as typed: `--id <id>` or a name.
fn target(words: &[String]) -> Option<(Target, usize)> {
    match words.first().map(String::as_str) {
        Some("--id") => words.get(1).map(|id| (Target::Id(id.clone()), 2)),
        Some(name) if !name.starts_with("--") => Some((Target::Name(name.to_owned()), 1)),
        _ => None,
    }
}

/// Reads `groups` from the words after it.
///
/// # Errors
///
/// The usage, when the words are not a `groups` command.
pub fn groups_from(words: &[String]) -> Result<Asked, String> {
    let usage = || format!("usage: {GROUPS_USAGE}");
    let (network, yes, rest) = options(words).map_err(|_| usage())?;
    // A device called `ls` is still reached by its id: `groups --id <id>`.
    if rest.first().map(String::as_str) == Some("ls") {
        return if rest.len() == 1 && !yes { Ok(Asked::List { network }) } else { Err(usage()) };
    }
    let (device, used) = target(&rest).ok_or_else(usage)?;
    let groups: Vec<String> = rest.get(used..).unwrap_or_default().to_vec();
    let none = groups.iter().any(|word| word == "--none");
    if groups.iter().any(|word| word.starts_with("--") && word != "--none") {
        return Err(usage());
    }
    if groups.is_empty() {
        return Ok(Asked::Show(Command::Groups { network, device, set: None, confirm: None }));
    }
    // Taking every group is said, never implied by a list typed empty.
    if none && groups.len() > 1 {
        return Err(usage());
    }
    let set = if none { Vec::new() } else { groups };
    Ok(Asked::Change {
        command: Command::Groups { network, device, set: Some(set), confirm: None },
        yes,
    })
}

/// Reads an entry's options: `--from`, `--same`, `--ports`.
fn entry_from(words: &[String]) -> Result<EntryText, String> {
    let mut from = None;
    let mut same = Vec::new();
    let mut ports = Vec::new();
    let mut words = words.iter();
    let split = |text: &str| -> Vec<String> {
        text.split(',').map(str::trim).filter(|part| !part.is_empty()).map(str::to_owned).collect()
    };
    while let Some(word) = words.next() {
        let value = || words.clone().next().cloned().ok_or_else(|| format!("{word} takes a value"));
        match word.as_str() {
            "--from" => from = Some(value()?),
            "--same" => same.extend(split(&value()?)),
            "--ports" => ports.extend(split(&value()?)),
            other => return Err(format!("{other} is not an option of an entry")),
        }
        let _ = words.next();
    }
    let from = from.ok_or("an entry says who may open: --from <group> or --from '*'")?;
    let entry = EntryText { from, same, ports };
    // Checked here too, so a mistyped range is said before the daemon is asked.
    entry.entry()?;
    Ok(entry)
}

/// Reads `policy` from the words after it; `read` reads a file to apply.
///
/// # Errors
///
/// The usage, or what is wrong with an entry or a file.
pub fn policy_from(
    words: &[String],
    read: &dyn Fn(&str) -> std::io::Result<String>,
) -> Result<Asked, String> {
    let usage = || format!("usage: {POLICY_USAGE}");
    let (network, yes, rest) = options(words).map_err(|_| usage())?;
    let show = |action| Command::Policy { network: network.clone(), action, confirm: None };
    match rest.first().map(String::as_str) {
        Some("show") if rest.len() == 1 => Ok(Asked::Show(show(PolicyAction::Show))),
        Some("export") if rest.len() <= 2 => {
            Ok(Asked::Export { command: show(PolicyAction::Show), file: rest.get(1).cloned() })
        }
        Some("allowed") => {
            let (device, used) = target(rest.get(1..).unwrap_or_default()).ok_or_else(usage)?;
            if rest.len() != used.saturating_add(1) {
                return Err(usage());
            }
            Ok(Asked::Show(show(PolicyAction::Allowed { device })))
        }
        Some("apply") if rest.len() == 2 => {
            let path = rest.get(1).ok_or_else(usage)?;
            let file = read(path).map_err(|cause| format!("{path} does not read: {cause}"))?;
            Ok(Asked::Change { command: show(PolicyAction::Apply { file }), yes })
        }
        Some(verb @ ("add" | "remove")) => {
            let group = rest.get(1).filter(|word| !word.starts_with("--")).ok_or_else(usage)?;
            let entry = entry_from(rest.get(2..).unwrap_or_default())?;
            let action = if verb == "add" {
                PolicyAction::Add { group: group.clone(), entry }
            } else {
                PolicyAction::Remove { group: group.clone(), entry }
            };
            Ok(Asked::Change { command: show(action), yes })
        }
        _ => Err(usage()),
    }
}

/// The same command, confirming the preview made against `against`.
#[must_use]
pub fn confirmed(command: &Command, against: &str) -> Command {
    let mut command = command.clone();
    match &mut command {
        Command::Groups { confirm, .. } | Command::Policy { confirm, .. } => {
            *confirm = Some(against.to_owned());
        }
        _ => {}
    }
    command
}

/// A preview, in words.
#[must_use]
pub fn preview_shown(preview: &PolicyPreview) -> String {
    let mut out =
        format!("this {} in {}.\n", preview.change, daemon::control::shown(&preview.network));
    if preview.lines.is_empty() {
        out.push_str("nobody gains or loses anything they may open.\n");
    }
    for line in &preview.lines {
        let class = |class: &daemon::policing::ClassView| {
            let groups = if class.groups.is_empty() {
                "no group".to_owned()
            } else {
                class.groups.join(" ")
            };
            let more = class.count.saturating_sub(class.names.len());
            let names = if more > 0 {
                format!("{} and {more} more", class.names.join(", "))
            } else {
                class.names.join(", ")
            };
            format!("[{groups}] {names}")
        };
        out.push_str(&format!(
            "  {} -> {}\n      may open: {}  ->  {}\n",
            class(&line.from),
            class(&line.to),
            line.before,
            line.after
        ));
    }
    if preview.acts > 1 {
        out.push_str(&format!("it is signed as {} acts.\n", preview.acts));
    }
    if preview.first {
        out.push_str(
            "this is the network's first policy: every device must run this version or later, and \
             an older one stops receiving the roster until it is updated.\n",
        );
    }
    out
}

/// `groups ls` for one network: each device's row as it is read, a page at a
/// time, and each group's count and first names, kept as they go, for the end.
#[derive(Debug, Default)]
pub struct Listing {
    /// Each group: how many devices carry it, and the first few.
    groups: std::collections::BTreeMap<String, (usize, Vec<String>)>,
}

impl Listing {
    /// Takes one device, judged by its `groups` and, for an admin, `admin`.
    /// Its row.
    pub fn row(&mut self, name: &str, admin: bool, groups: &[String]) -> String {
        let mut judged: Vec<&str> = groups.iter().map(String::as_str).collect();
        if admin {
            judged.insert(0, "admin");
        }
        for group in &judged {
            let (count, names) = self.groups.entry((*group).to_owned()).or_default();
            *count = count.saturating_add(1);
            if names.len() < NAMED_PER_GROUP {
                names.push(name.to_owned());
            }
        }
        let shown = if judged.is_empty() { "no group".to_owned() } else { judged.join("  ") };
        format!("  {name:<24}  {shown}\n")
    }

    /// Each group with its devices, once every row is taken.
    #[must_use]
    pub fn by_group(&self) -> String {
        if self.groups.is_empty() {
            return String::new();
        }
        let mut out = String::from("\n");
        for (group, (count, names)) in &self.groups {
            let more = count.saturating_sub(names.len());
            let named = if more == 0 {
                names.join(", ")
            } else {
                format!("{} and {more} more", names.join(", "))
            };
            out.push_str(&format!("  {group:<24}  {named}\n"));
        }
        out
    }
}

/// A policy, entry by entry.
#[must_use]
pub fn policy_shown(policy: &PolicyShown) -> String {
    if policy.leaves.is_empty() {
        return format!(
            "{} has no access policy: every member may open towards every member.\n",
            daemon::control::shown(&policy.network)
        );
    }
    let mut out = String::new();
    for leaf in &policy.leaves {
        if leaf.group == roster::policy::EVERYONE {
            out.push_str("towards every device (*):\n");
        } else {
            out.push_str(&format!("towards {}:\n", leaf.group));
        }
        for entry in &leaf.entries {
            let same = if entry.same.is_empty() {
                String::new()
            } else {
                format!(", same {}", entry.same.join(","))
            };
            let ports = if entry.ports.is_empty() {
                "everything".to_owned()
            } else {
                entry.ports.join(", ")
            };
            out.push_str(&format!("  from {}{same}: {ports}\n", entry.from));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "a test reports failure by panicking")]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    fn no_file(_: &str) -> std::io::Result<String> {
        Err(std::io::Error::other("no file in this test"))
    }

    #[test]
    fn groups_shows_or_sets() {
        assert_eq!(
            groups_from(&words("s1")).unwrap(),
            Asked::Show(Command::Groups {
                network: None,
                device: Target::Name("s1".into()),
                set: None,
                confirm: None
            })
        );
        match groups_from(&words("s1 role:sensore site:milano --network casa --yes")).unwrap() {
            Asked::Change { command: Command::Groups { network, set, .. }, yes } => {
                assert_eq!(network.as_deref(), Some("casa"));
                assert_eq!(set, Some(vec!["role:sensore".to_owned(), "site:milano".to_owned()]));
                assert!(yes);
            }
            other => panic!("{other:?}"),
        }
        match groups_from(&words("--id ab12 --none")).unwrap() {
            Asked::Change { command: Command::Groups { device, set, .. }, .. } => {
                assert_eq!(device, Target::Id("ab12".into()));
                assert_eq!(set, Some(Vec::new()), "taking every group is said");
            }
            other => panic!("{other:?}"),
        }
        assert!(groups_from(&words("s1 --none role:x")).is_err());
        assert!(groups_from(&words("")).is_err());
    }

    #[test]
    fn groups_ls_lists_and_takes_nothing_else() {
        assert_eq!(groups_from(&words("ls")).unwrap(), Asked::List { network: None });
        assert_eq!(
            groups_from(&words("ls --network casa")).unwrap(),
            Asked::List { network: Some("casa".into()) }
        );
        assert!(groups_from(&words("ls role:x")).is_err(), "a list sets nothing");
        assert!(groups_from(&words("ls --yes")).is_err());
        // A device called `ls` is reached by its id.
        assert!(matches!(groups_from(&words("--id ab12")).unwrap(), Asked::Show(_)));
    }

    #[test]
    fn a_listing_names_each_device_and_counts_each_group() {
        let mut listing = Listing::default();
        let groups =
            |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>();
        let first = listing.row("a (this device)", true, &[]);
        assert!(first.contains("a (this device)") && first.ends_with("admin\n"), "{first}");
        assert!(listing.row("ctl", false, &[]).ends_with("no group\n"));
        for name in ["s1", "s2", "s3", "s4"] {
            let row = listing.row(name, false, &groups(&["role:sensore", "site:milano"]));
            assert!(row.contains("role:sensore  site:milano"), "{row}");
        }
        let by_group = listing.by_group();
        let line = |group: &str, named: &str| format!("  {group:<24}  {named}\n");
        assert!(by_group.contains(&line("admin", "a (this device)")), "{by_group}");
        assert!(by_group.contains(&line("role:sensore", "s1, s2, s3 and 1 more")), "{by_group}");
        assert!(
            !by_group.contains("ctl"),
            "a device in no group is in no group's line: {by_group}"
        );
    }

    #[test]
    fn policy_reads_every_verb() {
        assert!(matches!(policy_from(&words("show"), &no_file).unwrap(), Asked::Show(_)));
        assert!(matches!(
            policy_from(&words("export out.toml"), &no_file).unwrap(),
            Asked::Export { file: Some(file), .. } if file == "out.toml"
        ));
        let asked = policy_from(
            &[
                "add".into(),
                "role:controller".into(),
                "--from".into(),
                "role:sensore".into(),
                "--same".into(),
                "site".into(),
                "--ports".into(),
                "tcp 1883, udp 5683".into(),
            ],
            &no_file,
        )
        .unwrap();
        match asked {
            Asked::Change {
                command: Command::Policy { action: PolicyAction::Add { group, entry }, .. },
                yes: false,
            } => {
                assert_eq!(group, "role:controller");
                assert_eq!(entry.from, "role:sensore");
                assert_eq!(entry.same, ["site"]);
                assert_eq!(entry.ports, ["tcp 1883", "udp 5683"]);
            }
            other => panic!("{other:?}"),
        }
        let apply = policy_from(&words("apply policy.toml"), &|path| {
            assert_eq!(path, "policy.toml");
            Ok("[[to.x]]\nfrom = \"*\"\n".to_owned())
        })
        .unwrap();
        assert!(matches!(
            apply,
            Asked::Change {
                command: Command::Policy { action: PolicyAction::Apply { .. }, .. },
                ..
            }
        ));
        assert!(matches!(
            policy_from(&words("allowed --id ab12"), &no_file).unwrap(),
            Asked::Show(Command::Policy { action: PolicyAction::Allowed { .. }, .. })
        ));
    }

    #[test]
    fn a_bad_entry_is_said_before_the_daemon_is_asked() {
        let refused = policy_from(
            &[
                "add".into(),
                "x".into(),
                "--from".into(),
                "*".into(),
                "--ports".into(),
                "tcp 0".into(),
            ],
            &no_file,
        )
        .unwrap_err();
        assert!(refused.contains("tcp 0"), "{refused}");
        assert!(policy_from(&words("add x"), &no_file).unwrap_err().contains("--from"));
        assert!(
            policy_from(&words("apply missing.toml"), &no_file).unwrap_err().contains("missing")
        );
        assert!(policy_from(&words("frobnicate"), &no_file).is_err());
    }

    #[test]
    fn a_confirmation_carries_the_root_it_saw() {
        let Asked::Change { command, .. } = groups_from(&words("s1 role:x")).unwrap() else {
            panic!()
        };
        assert!(matches!(
            confirmed(&command, "abc"),
            Command::Groups { confirm: Some(root), .. } if root == "abc"
        ));
    }

    #[test]
    fn a_preview_says_who_gains_and_loses_and_warns_of_a_first_policy() {
        let preview = PolicyPreview {
            network: "casa".into(),
            change: "adds an entry towards role:controller".into(),
            lines: vec![daemon::policing::PreviewLine {
                from: daemon::policing::ClassView {
                    groups: vec!["role:sensore".into()],
                    count: 5,
                    names: vec!["s1".into(), "s2".into(), "s3".into()],
                },
                to: daemon::policing::ClassView {
                    groups: vec!["role:controller".into()],
                    count: 1,
                    names: vec!["ctl".into()],
                },
                before: "everything".into(),
                after: "tcp 1883".into(),
            }],
            acts: 1,
            first: true,
            against: "00".into(),
        };
        let shown = preview_shown(&preview);
        assert!(shown.contains("s1, s2, s3 and 2 more"), "{shown}");
        assert!(shown.contains("everything  ->  tcp 1883"), "{shown}");
        assert!(shown.contains("first policy"), "{shown}");
    }

    #[test]
    fn the_leaf_of_everyone_reads_as_every_device() {
        let entry = |from: &str| EntryText { from: from.into(), same: vec![], ports: vec![] };
        let shown = policy_shown(&PolicyShown {
            network: "casa".into(),
            leaves: vec![
                daemon::control::PolicyLeafShown {
                    group: "*".into(),
                    entries: vec![entry("admin")],
                },
                daemon::control::PolicyLeafShown {
                    group: "role:nas".into(),
                    entries: vec![entry("*")],
                },
            ],
            file: String::new(),
        });
        assert!(shown.contains("towards every device (*):\n  from admin: everything"), "{shown}");
        assert!(shown.contains("towards role:nas:\n  from *: everything"), "{shown}");
    }
}
