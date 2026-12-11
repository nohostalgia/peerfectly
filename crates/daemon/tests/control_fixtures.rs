//! The JSON the interface decodes, written from the Rust types themselves.
//!
//! Every surface that is not Rust reads `control::Outcome` and `control::Report` as
//! JSON — the Android app mirrors them in Kotlin, and the Windows tray's tests
//! build their reports from this file — and a mirror drifts silently: a field
//! renamed here decodes as missing there, on a phone, in front of a person. So this
//! builds every variant, writes it the way the core does, and holds
//! `tests/fixtures/control.json` to it. Their contract tests decode that same file.
//!
//! When a type changes on purpose, run with `PEERFECTLY_BLESS=1` to rewrite the file,
//! and the Kotlin test then says what the mirror must learn.

#![allow(clippy::unwrap_used, clippy::panic, reason = "a test reports failure by panicking")]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, SystemTime};

use daemon::Fault;
use daemon::control::{
    Accused, Act, Branch, Contact, Ipv4State, Named, Network, Outcome, Peer, Report, Revocation,
    Revoked, Signed, Standing, Tunnel, Unusable,
};

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)).unwrap()
}

fn named(name: Option<&str>, id: &str) -> Named {
    Named { name: name.map(str::to_owned), id: id.to_owned() }
}

/// A report carrying every variant of everything it can hold.
fn report() -> Report {
    let nas = named(Some("nas"), "0a1b-2c3d-4e5f-6a7b");
    let laptop = named(Some("laptop"), "1b2c-3d4e-5f6a-7b8c");
    let on = Network {
        policy: true,
        groups: vec!["role:controller".to_owned(), "site:milano".to_owned()],
        label: "home".to_owned(),
        tunnel: Tunnel::Up,
        standing: Standing::Current,
        address: Some("fd00::4".parse::<Ipv6Addr>().unwrap()),
        ipv4: Some(Ipv4State::Held(Ipv4Addr::new(100, 64, 0, 4))),
        name: Some("pixel.home.internal".to_owned()),
        id: "3d4e-5f6a-7b8c-9d0e".to_owned(),
        admin: true,
        custody: daemon::control::Custody::KeyStore,
        key_until_settled: false,
        revoked_by: None,
        shared_names: Vec::new(),
        owner_taken: false,
        // A network confirmed within the time it allows.
        confirmation: None,
        // An invited device waiting at the code, and an anchor.
        arrived: Some("tv".to_owned()),
        anchors: vec![nas.clone()],
        relay: Some("https://relay.example:443".to_owned()),
        // A network in the middle of moving relay, so a renderer has one to draw.
        relay_leaving: Some(daemon::control::RelayLeaving {
            relay: "https://old-relay.example:443".to_owned(),
            until: at(1_758_300_000),
        }),
        // And who moved it there, as every device says until the next move.
        relay_moved: Some(daemon::control::RelayMoved {
            relay: "https://relay.example:443".to_owned(),
            by: Some("pc".to_owned()),
            at: 1_758_200_000_000,
        }),
        names_withheld: None,
        windowless: false,
        ipv4_block: Some("100.83.0.0/16".to_owned()),
        // Every act a branch can show, two to an equivocation.
        accused: vec![
            Accused {
                device: nas.clone(),
                pairs: 2,
                first: Branch { does: Act::Admits(laptop.clone()), depth: Some(41) },
                second: Branch { does: Act::Revokes(laptop.clone()), depth: None },
            },
            Accused {
                device: nas.clone(),
                pairs: 1,
                first: Branch { does: Act::Founds, depth: None },
                second: Branch { does: Act::Promotes(nas.clone()), depth: None },
            },
            Accused {
                device: nas.clone(),
                pairs: 1,
                first: Branch { does: Act::Demotes(nas.clone()), depth: None },
                second: Branch {
                    does: Act::Renames(laptop.clone(), "tablet".to_owned()),
                    depth: None,
                },
            },
            Accused {
                device: nas.clone(),
                pairs: 1,
                first: Branch { does: Act::SetsParameters, depth: None },
                second: Branch { does: Act::ChangesSettings(nas.clone()), depth: None },
            },
            Accused {
                device: nas.clone(),
                pairs: 1,
                first: Branch {
                    does: Act::AdmitsBatch { count: 3, label: "lot 2026-10 A".to_owned() },
                    depth: None,
                },
                second: Branch { does: Act::Admits(nas.clone()), depth: None },
            },
        ],
        peers: vec![
            Peer {
                groups: vec!["role:sensore".to_owned(), "site:milano".to_owned()],
                name: "nas.home.internal".to_owned(),
                name_resolves: true,
                id: nas.id.clone(),
                address: "fd00::2".parse().unwrap(),
                ipv4: Some(Ipv4State::Held(Ipv4Addr::new(100, 64, 0, 2))),
                reachable: true,
                path: Some(daemon::control::Path::Relay),
                standing: Standing::Current,
                last_contact: Contact::Recorded { at: at(1_757_700_000) },
                admin: true,
                policy_room: None,
            },
            Peer {
                groups: Vec::new(),
                name: "laptop.home.internal".to_owned(),
                name_resolves: true,
                id: laptop.id.clone(),
                address: "fd00::7".parse().unwrap(),
                ipv4: Some(Ipv4State::Withheld {
                    address: Ipv4Addr::new(192, 168, 1, 7),
                    with: "the local subnet 192.168.1.0/24".to_owned(),
                }),
                reachable: false,
                path: None,
                standing: Standing::Current,
                last_contact: Contact::NoneRecorded,
                admin: false,
                policy_room: None,
            },
        ],
        // A page of a larger network: the rest are asked after the cursor.
        peer_count: 250,
        reachable_count: 1,
        peers_after: Some("0a".repeat(32)),
        full_members: vec![nas.clone(), laptop.clone()],
        // Counted: the devices themselves are a page of their own.
        revoked_count: 1,
        problem: Some(Fault {
            subsystem: "relay".to_owned(),
            cause: "certificate not trusted".to_owned(),
            at: at(1_757_000_100),
        }),
    };
    let off = Network {
        policy: false,
        groups: Vec::new(),
        label: "work".to_owned(),
        tunnel: Tunnel::Down,
        standing: Standing::LastKnown { at: at(1_757_600_000) },
        address: None,
        ipv4: None,
        name: None,
        id: "4e5f-6a7b-8c9d-0e1f".to_owned(),
        admin: false,
        custody: daemon::control::Custody::KeyStore,
        key_until_settled: false,
        // Revoked there, so a renderer has the line to draw.
        revoked_by: Some("laptop [0a1b-2c3d-4e5f-6a7b]".to_owned()),
        // Two admins admitted one name apart, and their branches met.
        shared_names: vec![daemon::control::SharedName {
            name: "nas".to_owned(),
            holders: vec![
                daemon::control::Named {
                    name: Some("nas".to_owned()),
                    id: "1a2b-3c4d-5e6f-7a8b".to_owned(),
                },
                daemon::control::Named {
                    name: Some("NAS".to_owned()),
                    id: "9c0d-1e2f-3a4b-5c6d".to_owned(),
                },
            ],
        }],

        owner_taken: false,
        // And one this device has not been able to confirm, so a renderer of
        // the report has both to draw.
        confirmation: Some(daemon::control::Unconfirmed::Stale),
        arrived: None,
        anchors: Vec::new(),
        relay: None,
        relay_leaving: None,
        relay_moved: None,
        names_withheld: None,
        windowless: false,
        ipv4_block: None,
        accused: vec![Accused {
            device: named(Some("build-box"), "5f6a-7b8c-9d0e-1f2a"),
            pairs: 1,
            first: Branch {
                does: Act::Admits(named(Some("tablet"), "6a7b-8c9d-0e1f-2a3b")),
                depth: Some(41),
            },
            second: Branch {
                does: Act::Admits(named(Some("tablet"), "7b8c-9d0e-1f2a-3b4c")),
                depth: Some(41),
            },
        }],
        // Reachable when last known: an off network must still not draw it as now.
        peers: vec![Peer {
            groups: Vec::new(),
            name: "build-box.work.internal".to_owned(),
            name_resolves: true,
            id: "5f6a-7b8c-9d0e-1f2a".to_owned(),
            address: "fd01::2".parse().unwrap(),
            ipv4: None,
            reachable: true,
            // Direct when last known: an off network must not draw a path as now either.
            path: Some(daemon::control::Path::Direct),
            standing: Standing::LastKnown { at: at(1_757_600_000) },
            last_contact: Contact::Recorded { at: at(1_757_600_000) },
            admin: false,
            policy_room: None,
        }],
        peer_count: 1,
        reachable_count: 0,
        peers_after: None,
        full_members: Vec::new(),
        revoked_count: 0,
        problem: None,
    };
    Report {
        networks: vec![on, off],
        unusable: vec![Unusable {
            label: "old".to_owned(),
            cause: daemon::control::Trouble::IdentityWillNotOpen,
        }],
        admin_refusal: None,
        state_directory: None,
        waiting_on: None,
        note: Some("the other machine confirmed the relay".to_owned()),
        elsewhere: 0,
        may_stop_the_daemon: true,
        could_stop_the_daemon: false,
    }
}

/// One of every outcome.
fn outcomes() -> Vec<Outcome> {
    vec![
        Outcome::Reported(report()),
        Outcome::Reported(Report {
            networks: Vec::new(),
            unusable: Vec::new(),
            note: Some("one network on this machine belongs to somebody else, and none to you".to_owned()),
            admin_refusal: None,
            state_directory: None,
            waiting_on: None,
            // What the second person on a desktop is shown. Zero on a phone,
            // which has one person — and in the fixture precisely because the
            // mirror has to be able to read the case it will never produce.
            elsewhere: 1,
            // The second person on a desktop: owns nothing here and may not stop
            // it either. True on a phone, which has one person — and in the
            // fixture as false precisely because that is the case the mirror
            // will never produce and still has to read.
            may_stop_the_daemon: false,
            could_stop_the_daemon: false,
        }),
        Outcome::Done,
        // A page of a network's devices after the report's first.
        Outcome::Peers(daemon::control::PeersPage {
            network: "home".to_owned(),
            peers: report().networks.first().map(|home| home.peers.clone()).unwrap_or_default(),
            after: Some("0b".repeat(32)),
        }),
        // A page of the devices a network holds as revoked.
        Outcome::Revoked(daemon::control::RevokedPage {
            network: "home".to_owned(),
            revoked: vec![Revoked {
                device: named(None, "2c3d-4e5f-6a7b-8c9d"),
                revocations: vec![
                    Revocation {
                        by: Some(named(Some("nas"), "0a1b-2c3d-4e5f-6a7b")),
                        reason: "stolen on the train".to_owned(),
                        signer_clock: Signed::At { time: at(1_757_000_000) },
                    },
                    Revocation {
                        // The founder's, which no device signed.
                        by: None,
                        reason: "lost".to_owned(),
                        signer_clock: Signed::NotRecorded,
                    },
                ],
                last_contact: Contact::NoneRecorded,
            }],
            after: Some("0c".repeat(32)),
        }),
        // What a production station takes for the boards it provisions.
        Outcome::Provisioning(daemon::control::Provisioning {
            root: "a1".to_owned(),
            devices_root: "b2".to_owned(),
            params: "c3".to_owned(),
            relay: "ab@relay.example:8443".to_owned(),
            anchors: vec!["d4".to_owned()],
        }),
        // A join begun: the fingerprint both screens show, and nothing else.
        Outcome::JoinStarted {
            label: "joining".to_owned(),
            fingerprint: "AB12-CD34-EF56-7890-1234".to_owned(),
            conflicts: vec!["100.64.0.0/10 overlaps 100.64.0.0/10, the block of `casa` on this device".to_owned()],
            block: "10.20.0.0/16".to_owned(),
            suffix: "casa.internal".to_owned(),
        },
        // An invite issued, which the daemon goes on dialling once the command
        // that issued it has closed.
        Outcome::Invited {
            invite: "peerfectly-invite-v1:abc".to_owned(),
            scannable: "▀▄".to_owned(),
            name: "sensor".to_owned(),
            expires_at: 1_758_300_000,
        },
        // Everything waiting: an invite open, a request to review — with a
        // name already in use and the identity the decision falls on — a join
        // of this device's, and an act stopped on a person.
        Outcome::Pending(daemon::control::PendingList {
            invites: vec![
                daemon::control::InviteLine {
                    network: "casa".to_owned(),
                    name: "sensor".to_owned(),
                    standing: "open".to_owned(),
                    awaiting_root: false,
                    expires_at: 1_758_300_000,
                    request: None,
                    refused: Vec::new(),
                },
                daemon::control::InviteLine {
                    network: "casa".to_owned(),
                    name: "tablet".to_owned(),
                    standing: "requested".to_owned(),
                    awaiting_root: false,
                    expires_at: 1_758_200_000,
                    request: Some(daemon::control::RequestLine {
                        proposed_name: "Mario's tablet".to_owned(),
                        fingerprint: "AB12-CD34-EF56-7890-1234".to_owned(),
                        arrived_at: 1_758_190_000,
                        taken: Some(daemon::control::TakenName {
                            name: "tablet".to_owned(),
                            id: "0b0b-0b0b-0b0b-0b0b".to_owned(),
                        }),
                        conflicts: vec![
                            "100.64.0.0/10 overlaps 100.64.12.0/22, a subnet this device is on"
                                .to_owned(),
                        ],
                        admin: true,
                    }),
                    refused: Vec::new(),
                },
                // Approved with the founder's words, and its root not kept:
                // not given to its device until it is.
                daemon::control::InviteLine {
                    network: "casa".to_owned(),
                    name: "pc".to_owned(),
                    standing: "approved".to_owned(),
                    awaiting_root: true,
                    expires_at: 1_758_200_000,
                    request: None,
                    refused: Vec::new(),
                },
            ],
            joins: vec![daemon::control::JoinLine {
                label: "joining".to_owned(),
                fingerprint: "9F00-1E2D-3C4B-5A69-7887".to_owned(),
                standing: "requested".to_owned(),
                since: 1_758_100_000,
                requested_at: Some(1_758_100_060),
                problem: Some("the exchange took too long".to_owned()),
            }],
            stopped: Some("the founding of `casa`, waiting for its relay's key to be confirmed".to_owned()),
        }),
        Outcome::ConfirmingRelay {
            relay: "1c23b31d465a430ab24cc9e7990dd18ed67800950f7c3d035c3f6cb7747e5a89@relay.example:8443"
                .to_owned(),
            key: "1c23 b31d 465a 430a b24c c9e7 990d d18e d678 0095 0f7c 3d03 5c3f 6cb7 747e 5a89"
                .to_owned(),
            moving: Some("home".to_owned()),
        },
        Outcome::Declined { message: "nothing was signed: signing was declined".to_owned() },
        // A key the daemon cannot reach. Never produced on a phone — the
        // keystore answers on the call — but the mirror must be able to read it,
        // because a surface that met an outcome it could not decode would fail
        // on something that is not about it.
        Outcome::NeedsSignatures(daemon::control::SignaturesWanted {
            id: "18f3a-2".to_owned(),
            key: "peerfectly.casa.signing".to_owned(),
            network: "casa".to_owned(),
            items: vec![
                daemon::control::ToSign {
                    kind: daemon::control::SigningKind::Operation,
                    message: vec![0x01, 0x02, 0x03],
                    payload: vec![0xa1, 0x04],
                },
                daemon::control::ToSign {
                    kind: daemon::control::SigningKind::Snapshot,
                    message: vec![0x05],
                    payload: vec![0xa2],
                },
            ],
            keys: None,
            founder: None,
        }),
        // A key the daemon cannot make, because making it asks a person and the
        // daemon has no desktop. Never produced on a phone, and mirrored for the
        // same reason as `NeedsSignatures`.
        Outcome::NeedsKey(daemon::control::KeyWanted {
            id: "k18f3a".to_owned(),
            name: "peerfectly.casa.signing".to_owned(),
            network: "casa".to_owned(),
            keys: None,
        }),
        // Somebody else's, on a machine that holds networks for two people.
        // Never produced on a phone, and mirrored for the same reason as above.
        // Removing a network this device is the only admin of: a question for
        // a person, asked before anything is touched.
        Outcome::OnlyAdmin { network: "casa".to_owned() },
        // A recovery whose name another device answers to: a question, asked
        // before any key is made or anything signed.
        Outcome::NameHeld(daemon::control::NameHeld {
            network: "casa".to_owned(),
            name: "pc".to_owned(),
            holder: daemon::control::TakenName {
                name: "pc".to_owned(),
                id: "185e-2b1c-90aa-7f31".to_owned(),
            },
            admin: true,
            instead: "pc-2".to_owned(),
        }),
        // Revoking an admin whose acts would be voided: a question, asked
        // before anything is signed.
        Outcome::WouldVoid {
            network: "casa".to_owned(),
            voids: "this revocation voids 1 act of laptop [9f2c-1a07-3b44-d0e1] it is concurrent with: rename tv to salotto".to_owned(),
        },
        // A batch, reviewed before it is signed, and a part of it handed over.
        Outcome::BatchReview {
            network: "casa".to_owned(),
            count: 3,
            label: "lot 2026-10 A".to_owned(),
            mode: "light".to_owned(),
            groups: vec!["sensori".to_owned()],
            block: Some("100.64.0.2 to 100.64.0.4".to_owned()),
            skipped: vec![daemon::control::SkippedLine {
                name: "sensore-1".to_owned(),
                why: "already a member of the network".to_owned(),
            }],
        },
        Outcome::Staged { count: 100 },
        Outcome::NotAllowed {
            message: "`casa` belongs to somebody else on this machine, and you are not authorised. Nothing about it was changed."
                .to_owned(),
        },
        // What is open, on a desktop that exposes ports. Never produced on a phone.
        Outcome::Exposed {
            rules: vec![daemon::exposing::Exposure {
                network: "casa".to_owned(),
                protocol: daemon::exposing::Protocol::Tcp,
                port: 8000,
            }],
        },
        // A network's history: the founder's revocation, then an admin's
        // admission that took no effect.
        Outcome::History(daemon::control::History {
            network: "casa".to_owned(),
            entries: vec![
                daemon::control::HistoryEntry {
                    at: 1_768_867_200_000,
                    by: None,
                    does: Act::Revokes(named(Some("laptop"), "0a1b-2c3d-4e5f-6a7b")),
                    no_effect: None,
                    id: "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f".to_owned(),
                },
                daemon::control::HistoryEntry {
                    at: 1_768_867_150_000,
                    by: Some(named(Some("laptop"), "0a1b-2c3d-4e5f-6a7b")),
                    does: Act::SetsPolicy(vec!["role:controller".to_owned(), "role:stampante".to_owned()]),
                    no_effect: None,
                    id: "3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d".to_owned(),
                },
                daemon::control::HistoryEntry {
                    at: 1_768_867_100_000,
                    by: Some(named(Some("laptop"), "0a1b-2c3d-4e5f-6a7b")),
                    does: Act::Admits(named(Some("tv"), "1b2c-3d4e-5f6a-7b8c")),
                    no_effect: Some("concurrent with author removal".to_owned()),
                    id: "2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e".to_owned(),
                },
            ],
            complete_from: 1_768_867_000_000,
            compacted: true,
        }),
        // A batch the founder's words sign: the surface asks for them.
        Outcome::NeedsSignatures(daemon::control::SignaturesWanted {
            id: "18f3a-3".to_owned(),
            key: "founder".to_owned(),
            network: "casa".to_owned(),
            items: vec![daemon::control::ToSign {
                kind: daemon::control::SigningKind::Operation,
                message: vec![0x00, 0x7f],
                payload: vec![0xa1, 0x02],
            }],
            keys: None,
            founder: Some(daemon::control::FounderPublic {
                signing: "11".repeat(32),
                transport: "22".repeat(32),
            }),
        }),
        // The access policy, shown, previewed, and asked about.
        Outcome::PolicyShown(daemon::control::PolicyShown {
            network: "casa".to_owned(),
            leaves: vec![daemon::control::PolicyLeafShown {
                group: "role:controller".to_owned(),
                entries: vec![daemon::policing::EntryText {
                    from: "role:sensore".to_owned(),
                    same: vec!["site".to_owned()],
                    ports: vec!["tcp 1883".to_owned()],
                }],
            }],
            file: "[[to.\"role:controller\"]]\nfrom = \"role:sensore\"\n".to_owned(),
        }),
        Outcome::PolicyPreview(daemon::control::PolicyPreview {
            network: "casa".to_owned(),
            change: "adds an entry towards `role:controller`".to_owned(),
            lines: vec![daemon::policing::PreviewLine {
                from: daemon::policing::ClassView {
                    groups: vec!["role:sensore".to_owned(), "site:milano".to_owned()],
                    count: 12,
                    names: vec!["s1".to_owned(), "s2".to_owned(), "s3".to_owned()],
                },
                to: daemon::policing::ClassView {
                    groups: vec!["role:controller".to_owned()],
                    count: 1,
                    names: vec!["ctl".to_owned()],
                },
                before: "nothing".to_owned(),
                after: "tcp 1883".to_owned(),
            }],
            acts: 1,
            first: true,
            against: "ab".repeat(32),
        }),
        Outcome::GroupsShown {
            device: named(Some("s1"), "0a1b-2c3d-4e5f-6a7b"),
            groups: vec!["role:sensore".to_owned(), "site:milano".to_owned()],
        },
        Outcome::AllowedShown {
            device: named(Some("s1"), "0a1b-2c3d-4e5f-6a7b"),
            allowed: "tcp 1883".to_owned(),
        },
        Outcome::Failed { message: "the adapter would not come up".to_owned(), left_behind: vec!["a route".to_owned()] },
    ]
}

/// Text and how `control::shown` draws it: every character of every class it
/// escapes, each boundary on both sides, a backslash, and names that must pass
/// untouched. The Kotlin `shown` is held to exactly these.
fn shown_table() -> Vec<(String, String)> {
    let mut points: Vec<u32> = Vec::new();
    points.extend(0x00..=0x20);
    points.extend(0x7E..=0xA0);
    for (low, high) in [
        (0x061C_u32, 0x061C_u32),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2066, 0x2069),
        (0x2060, 0x2064),
        (0xFEFF, 0xFEFF),
        (0x2028, 0x2029),
    ] {
        points.extend(low.saturating_sub(1)..=high.saturating_add(1));
    }
    let mut table: Vec<(String, String)> = points
        .into_iter()
        .filter_map(char::from_u32)
        .map(|ch| {
            let text = format!("a{ch}b");
            let drawn = daemon::control::shown(&text).to_string();
            (text, drawn)
        })
        .collect();
    for text in [
        "laptop",
        "città",
        "東京",
        "back\\slash",
        "\\u{202e}",
        "emoji 🛰 ok",
        "l\u{0430}ptop",
        "\u{202E}pot\u{202C}",
    ] {
        table.push((text.to_owned(), daemon::control::shown(text).to_string()));
    }
    table
}

#[test]
fn the_fixture_is_what_the_types_write() {
    let written = serde_json::to_string_pretty(&serde_json::json!({
        "outcomes": outcomes(),
        "shown": shown_table(),
        "administrator": administrator_table(),
    }))
    .unwrap();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/control.json");
    if std::env::var_os("PEERFECTLY_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("{written}\n")).unwrap();
    }
    let held = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        held.trim_end().replace("\r\n", "\n"),
        written,
        "tests/fixtures/control.json is not what the control types write; rerun with PEERFECTLY_BLESS=1 and update the Kotlin mirror"
    );
}

/// Every command a phone sends, and whether it needs an administrator — on a
/// phone, the lock — by the daemon's one rule. The Kotlin mirror asks the lock
/// for exactly these.
fn administrator_table() -> Vec<(daemon::control::Command, bool)> {
    use daemon::control::Command;

    let casa = || Some("casa".to_owned());
    [
        Command::Status,
        Command::Waiting,
        Command::Up { network: casa() },
        Command::Down { network: casa() },
        Command::Pending { network: None },
        Command::Revoked { network: casa(), after: None },
        Command::Exposed { network: None },
        Command::Invite {
            network: casa(),
            name: "tv".to_owned(),
            admin: false,
            light: true,
            groups: Vec::new(),
            ipv4: None,
            minutes: Some(30),
        },
        Command::Withdraw { network: casa(), name: "tv".to_owned() },
        Command::Approve { network: casa(), name: "tv".to_owned(), replace: false },
        Command::Reject { network: casa(), name: "tv".to_owned() },
        Command::Join {
            invite: "peerfectly-invite-v1:abc".to_owned(),
            name: "phone".to_owned(),
            admin: false,
        },
        Command::CancelJoin { label: "joining".to_owned() },
        Command::Confirm,
        Command::Abandon,
        Command::Forget { label: "casa".to_owned(), last_admin: false },
        Command::Found {
            founder: daemon::control::FounderPublic::of(
                &roster::types::FounderKeys::held_by_nobody(),
            ),
            label: "casa".to_owned(),
            name: "pixel".to_owned(),
            suffix: "casa.internal".to_owned(),
            relay: None,
            ipv4_range: None,
            devices: None,
            window_days: None,
        },
        Command::Revoke {
            network: casa(),
            target: daemon::control::Target::Id("0a1b-2c3d-4e5f-6a7b".to_owned()),
            reason: "stolen".to_owned(),
        },
        Command::RevokeVoiding {
            network: casa(),
            target: daemon::control::Target::Id("0a1b-2c3d-4e5f-6a7b".to_owned()),
            reason: "stolen".to_owned(),
        },
        Command::RevokeFrom {
            network: casa(),
            target: daemon::control::Target::Name("laptop".to_owned()),
            reason: "stolen".to_owned(),
            from: "2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e".to_owned(),
            again: vec!["0a1b-2c3d-4e5f-6a7b".to_owned()],
        },
        Command::SetAnchors {
            network: casa(),
            anchors: vec![daemon::control::Target::Name("nas".to_owned())],
        },
        Command::ChangeRelay { network: casa(), relay: "r.example".to_owned(), immediately: false },
        Command::Demote {
            network: casa(),
            target: daemon::control::Target::Id("0a1b-2c3d-4e5f-6a7b".to_owned()),
        },
        Command::AsFounder(Box::new(Command::Demote {
            network: casa(),
            target: daemon::control::Target::Name("laptop".to_owned()),
        })),
        Command::Recover {
            network: casa(),
            revoke: vec![daemon::control::Target::Name("laptop".to_owned())],
            another_name: false,
        },
        Command::Recover { network: casa(), revoke: Vec::new(), another_name: true },
        Command::ReplaceFounder {
            network: casa(),
            founder: daemon::control::FounderPublic {
                signing: "11".repeat(32),
                transport: "22".repeat(32),
            },
        },
        Command::History { network: casa(), by: Some("founder".to_owned()) },
        Command::Groups {
            network: casa(),
            device: daemon::control::Target::Name("s1".to_owned()),
            set: Some(vec!["role:sensore".to_owned()]),
            confirm: None,
        },
        Command::Policy {
            network: casa(),
            action: daemon::control::PolicyAction::Show,
            confirm: None,
        },
        Command::Groups {
            network: casa(),
            device: daemon::control::Target::Name("s1".to_owned()),
            set: None,
            confirm: None,
        },
        Command::Policy {
            network: casa(),
            action: daemon::control::PolicyAction::Apply { file: String::new() },
            confirm: Some("ab".repeat(32)),
        },
    ]
    .into_iter()
    .map(|command| {
        let needs = command.needs_an_administrator();
        (command, needs)
    })
    .collect()
}

/// The variants `control::Outcome` declares, read from its source.
///
/// `Outcome` is `#[non_exhaustive]`, so a match here could not be made to fail when
/// a variant is added; reading the declaration can.
fn declared_outcomes() -> Vec<String> {
    let source = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/daemon/src/control.rs"),
    )
    .unwrap();
    let body = source
        .split("pub enum Outcome {")
        .nth(1)
        .unwrap()
        .split(
            "
}",
        )
        .next()
        .unwrap();
    body.lines()
        .filter_map(|line| line.strip_prefix("    "))
        .filter(|line| line.starts_with(|ch: char| ch.is_ascii_uppercase()))
        .map(|line| line.chars().take_while(char::is_ascii_alphanumeric).collect())
        .collect()
}

#[test]
fn every_outcome_variant_is_in_the_fixture() {
    let declared = declared_outcomes();
    assert!(declared.len() >= 8, "read the declaration: {declared:?}");
    let written: Vec<String> = outcomes()
        .iter()
        .map(|outcome| match serde_json::to_value(outcome).unwrap() {
            serde_json::Value::String(tag) => tag,
            serde_json::Value::Object(fields) => fields.keys().next().unwrap().clone(),
            other => panic!("not an outcome: {other}"),
        })
        .collect();
    for variant in &declared {
        assert!(written.contains(variant), "`Outcome::{variant}` is not in the fixture");
    }
}
