//! What a starting node makes of what it finds: whether the group is this node's, and what
//! becomes of each volume (ADR 0025, point 3). Decisions only; `Volumes` carries them out.

use super::group::{EXTENT, Report};
use super::{BINDING_TAG, Kind, Recorded, TAKE_TAG, Volume};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// Tag and state directory agree.
    Ours,
    /// Nobody's: an empty group, one whose taking was cut short, or one an operator gave.
    Take,
    /// Nothing may be changed.
    Refuse(String),
}

/// What the state directory and the kernel say, beside the group itself.
#[derive(Debug, Clone, Copy)]
pub struct Around<'a> {
    pub recorded: Option<&'a Recorded>,
    /// There is a record of a disk, of a quarantined one, or of a VM.
    pub disk_records: bool,
    /// Something has a volume of the group open.
    pub any_open: bool,
}

pub fn binding(report: &Report, around: Around<'_>) -> Binding {
    let refuse = |why: String| Binding::Refuse(format!("{why}; nothing was changed. Give the node the state directory it ran with, or take the group over as docs/operations describes"));
    if report.extent_bytes != EXTENT {
        return Binding::Refuse(format!("the group has extents of {} bytes, not of {EXTENT}: it was not made by host-prepare.sh; nothing was changed", report.extent_bytes));
    }
    let tags: Vec<&str> = report.tags.iter().filter_map(|t| t.strip_prefix(BINDING_TAG)).collect();
    match (tags.as_slice(), around.recorded) {
        ([tag], Some(recorded)) if tag.parse() == Ok(recorded.binding) && recorded.group == report.uuid => return Binding::Ours,
        ([], Some(recorded)) if recorded.group != report.uuid => return refuse(format!("the state directory is of another group ({})", recorded.group)),
        ([], _) => {}
        (_, None) => return refuse("the group belongs to a node with another state directory".into()),
        (_, Some(recorded)) => return refuse(format!("the group is not the one of this state directory (binding {})", recorded.binding)),
    }
    if around.disk_records {
        return refuse("the state directory has records of disks, and the group belongs to no node".into());
    }
    if report.tags.contains(TAKE_TAG) {
        return if around.any_open { refuse("a volume of the group to be taken over is open".into()) } else { Binding::Take };
    }
    let strange = report.lvs.iter().map(|lv| Kind::of(&lv.name)).find(|kind| !matches!(kind, Kind::Probe | Kind::Lane(_) | Kind::Trash));
    match strange {
        None if around.any_open => refuse("a volume of the group to be taken is open".into()),
        None => Binding::Take,
        Some(kind) => refuse(format!("the group belongs to no node and is not empty ({kind:?})")),
    }
}

/// What the state directory says of a disk, or of a quarantined one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    None,
    /// It names this volume, by its LVM UUID (a disk) or by its name (a quarantined one).
    ThisVolume,
    OtherVolume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Keep,
    /// To `trash_*`, wiped, removed.
    Release,
    /// The disk goes to quarantine under an id of its own; a record that names another volume
    /// goes, with its digests.
    Quarantine,
    /// The disk of a VM that runs: the record is written again, as ahead of storage.
    RebuildRecord,
    /// Renamed to its id of this binding, its record written again.
    RebuildQuarantine,
    /// Something has it open: left as it is, and reported.
    LeaveOpen,
}

/// What becomes of a volume. `vm_runs`: the Sandbox's VM survived the node's restart (it may
/// still be stopped).
pub fn action(volume: &Volume, open: bool, record: Record, vm_runs: bool, lanes: u8) -> Action {
    let change = |action| if open { Action::LeaveOpen } else { action };
    match volume.kind {
        Kind::Foreign(_) | Kind::Probe => Action::Keep,
        _ if volume.incomplete => change(Action::Release),
        Kind::Trash => change(Action::Release),
        Kind::Lane(n) if n >= lanes => change(Action::Release),
        Kind::Base(_) | Kind::Lane(_) => Action::Keep,
        Kind::Disk(_) => match record {
            // What is open and no VM of ours is used by nothing, until it is let go.
            Record::ThisVolume if open && !vm_runs => Action::LeaveOpen,
            Record::ThisVolume => Action::Keep,
            Record::None | Record::OtherVolume if vm_runs => Action::RebuildRecord,
            Record::None | Record::OtherVolume => change(Action::Quarantine),
        },
        Kind::Quarantined(_) => match record {
            Record::ThisVolume => Action::Keep,
            Record::None | Record::OtherVolume => change(Action::RebuildQuarantine),
        },
    }
}

/// The id of a volume in quarantine: one volume has one, however often it is computed.
pub fn quarantine_id(binding: Uuid, lvm_uuid: &str) -> Uuid {
    use sha2::{Digest as _, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"ortam:quarantine:v3:");
    hash.update(binding.as_bytes());
    hash.update(lvm_uuid.as_bytes());
    let digest: [u8; 32] = hash.finalize().into();
    Uuid::from_bytes(std::array::from_fn(|i| digest[i]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volumes::group::Lv;
    use std::collections::{BTreeMap, BTreeSet};

    const ID: Uuid = Uuid::from_u128(7);

    fn recorded(binding: u128, group: &str) -> Recorded {
        Recorded { binding: Uuid::from_u128(binding), group: group.into(), physical_volumes: BTreeMap::new() }
    }

    fn group(tags: &[&str], lvs: &[&str]) -> Report {
        Report {
            uuid: "vg".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            extent_bytes: EXTENT,
            pvs: vec![],
            lvs: lvs
                .iter()
                .map(|name| Lv {
                    name: name.to_string(),
                    uuid: format!("uuid-{name}"),
                    tags: BTreeSet::new(),
                    extents: 1,
                    segments: None,
                    places: Default::default(),
                })
                .collect(),
        }
    }

    /// Tag × state directory × volumes: whose group it is.
    #[test]
    fn a_group_is_this_nodes_free_or_left_alone() {
        let mine = "ortam.binding=00000000-0000-0000-0000-000000000001";
        let other = "ortam.binding=00000000-0000-0000-0000-000000000002";
        let disk = format!("sbx_{}", ID.simple());
        let quar = format!("quar_{}", ID.simple());
        let (right, wrong_group) = (recorded(1, "vg"), recorded(1, "another"));
        let decide = |tags: &[&str], lvs: &[&str], recorded: Option<&Recorded>, disk_records, any_open| {
            binding(&group(tags, lvs), Around { recorded, disk_records, any_open })
        };
        let refused = |b: Binding| matches!(b, Binding::Refuse(_));

        // Ours, whatever it holds.
        for (records, open) in [(false, false), (true, false), (true, true)] {
            assert_eq!(decide(&[mine, "another.tag"], &[&disk, "somebodys"], Some(&right), records, open), Binding::Ours);
        }
        // Taking it over was cut short after the binding was written.
        assert_eq!(decide(&[mine, TAKE_TAG], &[&disk], Some(&right), false, false), Binding::Ours);

        // Wrong or lost: another node's tag, another group's state directory, two tags, none.
        for (tags, recorded) in [
            (&[other][..], Some(&right)),
            (&[mine], Some(&wrong_group)),
            (&[mine], None),
            (&[mine, other], Some(&right)),
            (&[mine, TAKE_TAG], None),
            (&["ortam.binding=nonsense"], Some(&right)),
            (&["ortam.binding="], None),
        ] {
            for lvs in [&[][..], &[disk.as_str()]] {
                assert!(refused(decide(tags, lvs, recorded, false, false)), "{tags:?} {recorded:?}");
            }
        }

        // Nobody's: taken when there is nothing in it, also when that was cut short.
        for (lvs, recorded) in [(&[][..], None), (&["probe", "trash_0123456789abcdef", "lane_0"], None), (&["probe", "trash_0123456789abcdef"], Some(&right))] {
            assert_eq!(decide(&[], lvs, recorded, false, false), Binding::Take);
            // Not by the state directory of another group, whose disks were all gone.
            assert!(refused(decide(&[], lvs, Some(&wrong_group), false, false)));
            assert!(refused(decide(&[], lvs, recorded, true, false)), "records of disks whose group this is not");
        }
        for lvs in [&[disk.as_str()][..], &[&quar], &["base_ubuntu-24.04-0123456789ab"], &["home"], &["probe", "thinpool"], &["lane_x"], &["trash"]] {
            for recorded in [None, Some(&right)] {
                assert!(refused(decide(&[], lvs, recorded, false, false)), "{lvs:?}");
            }
        }

        // Given by an operator: with disks, but not with records or anything that is open.
        assert_eq!(decide(&[TAKE_TAG], &[&disk, &quar, "home"], None, false, false), Binding::Take);
        assert!(refused(decide(&[TAKE_TAG], &[&disk], None, true, false)));
        assert!(refused(decide(&[TAKE_TAG], &[&disk], None, false, true)));

        // Other extents: never.
        for tags in [&[][..], &[mine], &[TAKE_TAG]] {
            let large = Report { extent_bytes: 8 << 20, ..group(tags, &[]) };
            assert!(refused(binding(&large, Around { recorded: Some(&right), disk_records: false, any_open: false })));
        }
    }

    /// Tag × name × record × VM × open: what becomes of a volume, all of them.
    #[test]
    fn every_volume_a_start_finds_has_one_fate() {
        use Action::*;
        let kinds = [
            Kind::Base("b-1".into()),
            Kind::Disk(ID),
            Kind::Quarantined(ID),
            Kind::Lane(0),
            Kind::Lane(1),
            Kind::Lane(2),
            Kind::Probe,
            Kind::Trash,
            Kind::Foreign("home".into()),
        ];
        let mut seen = 0;
        for kind in kinds {
            for incomplete in [false, true] {
                for record in [Record::None, Record::ThisVolume, Record::OtherVolume] {
                    for vm_runs in [false, true] {
                        let volume = Volume {
                            kind: kind.clone(),
                            name: String::new(),
                            bytes: EXTENT,
                            incomplete,
                            base: None,
                            sandbox: None,
                            sha256: None,
                            lvm_uuid: "u".into(),
                        };
                        let closed = action(&volume, false, record, vm_runs, 2);
                        let expected = match (&kind, incomplete, record, vm_runs) {
                            (Kind::Foreign(_) | Kind::Probe, ..) => Keep,
                            (_, true, _, _) | (Kind::Trash, ..) => Release,
                            (Kind::Lane(2), ..) => Release,
                            (Kind::Disk(_), _, Record::ThisVolume, _) => Keep,
                            (Kind::Disk(_), _, _, true) => RebuildRecord,
                            (Kind::Disk(_), _, _, false) => Quarantine,
                            (Kind::Quarantined(_), _, Record::ThisVolume, _) => Keep,
                            (Kind::Quarantined(_), ..) => RebuildQuarantine,
                            _ => Keep,
                        };
                        assert_eq!(closed, expected, "{volume:?} {record:?} vm {vm_runs}");
                        // What is open is renamed by nothing and wiped by nothing.
                        let open = action(&volume, true, record, vm_runs, 2);
                        let disk_of_no_vm = matches!(kind, Kind::Disk(_)) && !vm_runs && closed == Keep;
                        let untouched = matches!(closed, Keep | RebuildRecord) && !disk_of_no_vm;
                        assert_eq!(open, if untouched { closed } else { LeaveOpen }, "{volume:?} {record:?} vm {vm_runs}");
                        // Nothing complete goes to the trash but a lane too many, and nothing
                        // because a record is missing.
                        if closed == Release {
                            assert!(incomplete || matches!(kind, Kind::Trash | Kind::Lane(2)));
                        }
                        seen += 1;
                    }
                }
            }
        }
        assert_eq!(seen, 9 * 2 * 3 * 2);
    }

    #[test]
    fn a_volume_in_quarantine_has_one_id_per_binding() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(quarantine_id(a, "x"), quarantine_id(a, "x"));
        assert_ne!(quarantine_id(a, "x"), quarantine_id(a, "y"));
        assert_ne!(quarantine_id(a, "x"), quarantine_id(b, "x"));
    }
}
