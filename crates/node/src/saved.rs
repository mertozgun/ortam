//! What the record of a disk (`record::DiskRecord`) allows: which disk a Start boots, which one a
//! save of a stopped Sandbox reads, which one an eviction gives up, and which one is removed for
//! a failed boot.

use crate::record::DiskRecord;
use crate::vm::JournalPhase;
use anyhow::Result;
use ortam_proto::EvictableDisk;
use uuid::Uuid;

/// Whether this node holds, at rest, the stopped disk Control asks it to save (ADR 0015): no VM
/// runs for the Sandbox, nothing is starting or stopping it, and the disk is the `(epoch,
/// generation)` Control names. `disk` is the pair in the record, `None` without one. The error
/// says what is in the way.
pub fn stopped_disk_at_rest(
    wanted: (i64, i64),
    vm_running: bool,
    journal_phase: Option<JournalPhase>,
    disk: Option<(i64, i64)>,
) -> Result<(), String> {
    if vm_running {
        return Err("the Sandbox is running".into());
    }
    if let Some(phase) = journal_phase.filter(|p| *p != JournalPhase::Idle) {
        return Err(format!("the Sandbox is {phase:?}"));
    }
    match disk {
        Some(held) if held == wanted => Ok(()),
        Some(held) => Err(format!("the local disk is {held:?}, not the requested {wanted:?}")),
        None => Err("no local disk".into()),
    }
}

/// Whether a heartbeat's delete still means this node's disk: a cache purge names the restore point
/// the report it answers said the disk was saved as, and a disk saved as another one since (a save
/// committed after that report) is not that cache.
pub fn purge_still_meant(cmd: &ortam_proto::SandboxDeleteCmd, record: Option<&DiskRecord>) -> bool {
    cmd.stop_vm_only || cmd.saved_as.is_none_or(|rp| record.is_none_or(|r| r.saved_as == Some(rp)))
}

/// Whether the disk holds exactly restore point `rp` and nothing newer.
pub fn holds_restore_point(record: &DiskRecord, rp: Uuid) -> bool {
    !record.doomed && record.saved_as == Some(rp)
}

/// Whether a Start boots from the local disk instead of restoring from object storage: the disk
/// is from this cluster epoch and either Control says it is the only newest copy (`must_use`), at
/// the generation Control expects, or it holds exactly the restore point the Start would
/// otherwise restore, whatever Starts were tried since. The only newest copy may also be recorded
/// above the generation Control expects and below this Start's (`generation`): a save of the
/// stopped disk whose answer was lost, or a failed Start, recorded it there (`ahead_since`).
pub fn warm_disk_usable(record: &DiskRecord, epoch: i64, expected_generation: Option<i64>, generation: i64, must_use: bool, restore_point: Option<Uuid>) -> bool {
    !record.doomed
        && record.cluster_epoch == epoch
        && match must_use {
            true => expected_generation.is_some_and(|expected| expected == record.generation || ahead_since(record.generation, expected, generation - 1)),
            false => restore_point.is_some_and(|rp| holds_restore_point(record, rp)),
        }
}

/// Whether a disk ahead of storage that Control knows at generation `known` may be recorded at
/// `at`: from `known` up to `highest`, the highest generation Control has given since (a stopped
/// save records the disk at Control's generation before its answer arrives, which may be lost; a
/// failed Start puts it back at its own, which a heartbeat may have adopted or not). No VM of
/// the Sandbox ran meanwhile but one Control gave a generation in that range.
pub fn ahead_since(at: i64, known: i64, highest: i64) -> bool {
    (known..=highest).contains(&at)
}

/// The disk a save of the stopped disk is of: the record's, when it is of this epoch and in the
/// range Control may know it at (`ahead_since`), else the one the request names.
pub fn stopped_disk_wanted(record: Option<&DiskRecord>, epoch: i64, generation: i64, authoritative: i64) -> (i64, i64) {
    match record {
        Some(r) if r.cluster_epoch == epoch && !r.doomed && ahead_since(r.generation, generation, authoritative) => r.pair(),
        _ => (epoch, generation),
    }
}

/// Whether this node agrees that the disk Control asks it to evict is only a cache: it is at
/// rest, at the `(epoch, generation)` Control names, and holds exactly the restore point
/// Control names. The error says what is in the way.
pub fn evictable_at_rest(
    named: &EvictableDisk,
    vm_running: bool,
    journal_phase: Option<JournalPhase>,
    record: Option<&DiskRecord>,
) -> Result<(), String> {
    stopped_disk_at_rest((named.cluster_epoch, named.generation), vm_running, journal_phase, record.map(DiskRecord::pair))?;
    if record.is_some_and(|record| holds_restore_point(record, named.restore_point_id)) {
        Ok(())
    } else {
        Err(format!("the local disk is not exactly restore point {}", named.restore_point_id))
    }
}

/// Whether a doomed disk is removed now: nothing runs on it, nothing is starting or stopping its
/// Sandbox, and it is not a disk from before a database restore the node has seen (that one goes
/// to quarantine, whatever it is).
pub fn doomed_disk_removable(record: &DiskRecord, vm_running: bool, journal_phase: Option<JournalPhase>, node_epoch: i64) -> bool {
    let busy = vm_running || journal_phase.is_some_and(|phase| phase != JournalPhase::Idle);
    record.doomed && !busy && record.cluster_epoch >= node_epoch
}

/// Bytes read from and written to a device since it appeared, `(read, written)`, from its
/// `/sys/block/<dev>` directory (discards are not writes). `None` when they cannot be read, or
/// the kernel is not counting I/O for the device (`queue/iostats` is not 1): they would then
/// stand still while the disk is used.
pub fn read_block_io_bytes(sys_block_dev: &std::path::Path) -> Option<(u64, u64)> {
    let counting = std::fs::read_to_string(sys_block_dev.join("queue/iostats")).ok()?;
    if counting.trim() != "1" {
        return None;
    }
    parse_block_io_bytes(&std::fs::read_to_string(sys_block_dev.join("stat")).ok()?)
}

/// Read and written sectors of a `/sys/block/<dev>/stat` line, in bytes.
pub fn parse_block_io_bytes(stat: &str) -> Option<(u64, u64)> {
    let fields: Vec<u64> = stat.split_whitespace().map(|f| f.parse().ok()).collect::<Option<_>>()?;
    Some((fields.get(2)? * 512, fields.get(6)? * 512))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Uuid = Uuid::from_u128(0xA);
    const OTHER: Uuid = Uuid::from_u128(0xC);

    fn written() -> DiskRecord {
        DiskRecord {
            sandbox_id: Uuid::from_u128(1),
            lvm_uuid: "u".into(),
            cluster_epoch: 1,
            generation: 3,
            base_version: "base".into(),
            saved_as: None,
            doomed: false,
        }
    }

    fn saved(as_: Uuid) -> DiskRecord {
        DiskRecord { saved_as: Some(as_), ..written() }
    }

    #[test]
    fn a_stopped_disk_is_saved_only_at_rest_and_at_the_generation_control_names() {
        let idle = Some(JournalPhase::Idle);
        assert_eq!(stopped_disk_at_rest((1, 3), false, idle, Some((1, 3))), Ok(()));
        assert_eq!(stopped_disk_at_rest((1, 3), false, None, Some((1, 3))), Ok(()));
        // A Start got there first, is under way, or already moved the disk on.
        assert!(stopped_disk_at_rest((1, 3), true, idle, Some((1, 3))).is_err());
        for busy in [JournalPhase::Starting, JournalPhase::Running, JournalPhase::Stopping] {
            assert!(stopped_disk_at_rest((1, 3), false, Some(busy), Some((1, 3))).is_err());
        }
        assert!(stopped_disk_at_rest((1, 3), false, idle, Some((1, 4))).is_err());
        // A request from before a database restore, or for a disk this node does not hold.
        assert!(stopped_disk_at_rest((1, 3), false, idle, Some((2, 3))).is_err());
        assert!(stopped_disk_at_rest((1, 3), false, idle, None).is_err());
    }

    #[test]
    fn a_cache_purge_takes_only_the_disk_saved_as_what_was_reported() {
        let cmd = |saved_as| ortam_proto::SandboxDeleteCmd { sandbox_id: Uuid::nil(), max_epoch: 1, max_generation: 3, stop_vm_only: false, purge_dirty: false, quarantine: false, saved_as };
        assert!(purge_still_meant(&cmd(Some(P)), Some(&saved(P))));
        assert!(!purge_still_meant(&cmd(Some(P)), Some(&saved(OTHER))), "saved as another since the report");
        assert!(!purge_still_meant(&cmd(Some(P)), Some(&written())));
        assert!(purge_still_meant(&cmd(Some(P)), None), "no disk: nothing to keep");
        assert!(purge_still_meant(&cmd(None), Some(&written())), "not a cache purge");
    }

    #[test]
    fn a_disk_holds_a_restore_point_only_when_saved_as_exactly_that_one() {
        assert!(holds_restore_point(&saved(P), P));
        assert!(!holds_restore_point(&saved(P), OTHER));
        assert!(!holds_restore_point(&written(), P));
        assert!(!holds_restore_point(&DiskRecord { doomed: true, ..saved(P) }, P));
    }

    #[test]
    fn a_start_boots_from_the_local_disk_only_when_it_is_the_disk_control_means() {
        assert!(warm_disk_usable(&saved(P), 1, Some(3), 9, false, Some(P)));
        // The restore point decides, whatever generation Control has (Starts tried since): not
        // across an epoch (a database restore).
        assert!(warm_disk_usable(&saved(P), 1, Some(4), 9, false, Some(P)));
        assert!(warm_disk_usable(&saved(P), 1, None, 9, false, Some(P)));
        assert!(!warm_disk_usable(&saved(P), 2, Some(3), 9, false, Some(P)));
        // The Sandbox's restore point is another one, or it has none.
        assert!(!warm_disk_usable(&saved(P), 1, Some(3), 9, false, Some(OTHER)));
        assert!(!warm_disk_usable(&saved(P), 1, Some(3), 9, false, None));
        // A written disk is used only when Control says it is the newest copy there is.
        assert!(!warm_disk_usable(&written(), 1, Some(3), 9, false, Some(P)));
        assert!(warm_disk_usable(&written(), 1, Some(3), 9, true, Some(P)));
        assert!(!warm_disk_usable(&written(), 1, Some(4), 9, true, Some(P)));
        // A disk above the generation Control expects and below the Start's: the only newest copy,
        // saved by a save whose answer was lost, or put back by a failed Start. Not at or above
        // the Start, and not for a Start that does not have to use it.
        assert!(warm_disk_usable(&saved(P), 1, Some(2), 9, true, None));
        assert!(warm_disk_usable(&written(), 1, Some(2), 9, true, None));
        assert!(!warm_disk_usable(&saved(P), 1, Some(2), 3, true, None));
        assert!(!warm_disk_usable(&saved(P), 1, Some(4), 9, true, None));
        assert!(!warm_disk_usable(&written(), 2, Some(3), 9, true, Some(P)));
        // A doomed disk never.
        assert!(!warm_disk_usable(&DiskRecord { doomed: true, ..written() }, 1, Some(3), 9, true, Some(P)));
    }

    #[test]
    fn a_doomed_disk_is_removed_only_at_rest_and_never_across_a_restore() {
        let idle = Some(JournalPhase::Idle);
        let doomed = DiskRecord { doomed: true, ..written() };
        assert!(doomed_disk_removable(&doomed, false, idle, 1));
        assert!(doomed_disk_removable(&doomed, false, None, 1));
        // A VM runs on it, or a Start or Stop is under way: not now.
        assert!(!doomed_disk_removable(&doomed, true, idle, 1));
        for busy in [JournalPhase::Starting, JournalPhase::Running, JournalPhase::Stopping] {
            assert!(!doomed_disk_removable(&doomed, false, Some(busy), 1));
        }
        // The node has seen a database restore since: the disk is for the quarantine.
        assert!(!doomed_disk_removable(&doomed, false, idle, 2));
        // Any other disk is none of this rule's business, written or not.
        assert!(!doomed_disk_removable(&written(), false, idle, 1));
        assert!(!doomed_disk_removable(&saved(P), false, idle, 1));
    }

    #[test]
    fn a_disk_is_evicted_only_at_rest_at_the_named_generation_and_restore_point() {
        let named = EvictableDisk { sandbox_id: Uuid::from_u128(1), cluster_epoch: 1, generation: 3, restore_point_id: P };
        let idle = Some(JournalPhase::Idle);
        assert_eq!(evictable_at_rest(&named, false, idle, Some(&saved(P))), Ok(()));
        // The Sandbox was started meanwhile, or is being started or stopped.
        assert!(evictable_at_rest(&named, true, idle, Some(&saved(P))).is_err());
        for busy in [JournalPhase::Starting, JournalPhase::Running, JournalPhase::Stopping] {
            assert!(evictable_at_rest(&named, false, Some(busy), Some(&saved(P))).is_err());
        }
        // Another generation or epoch than Control named.
        assert!(evictable_at_rest(&named, false, idle, Some(&DiskRecord { generation: 4, ..saved(P) })).is_err());
        assert!(evictable_at_rest(&named, false, idle, Some(&DiskRecord { cluster_epoch: 2, ..saved(P) })).is_err());
        // Written since the save, or saved as another restore point.
        assert!(evictable_at_rest(&named, false, idle, Some(&written())).is_err());
        assert!(evictable_at_rest(&named, false, idle, Some(&saved(OTHER))).is_err());
        assert!(evictable_at_rest(&named, false, idle, None).is_err());
    }

    #[test]
    fn block_stat_gives_read_and_written_bytes() {
        let stat = "   10 0 80 0 2 0 16 0 0 0 0 0 0 0 0";
        assert_eq!(parse_block_io_bytes(stat), Some((80 * 512, 16 * 512)));
        assert_eq!(parse_block_io_bytes("1 2"), None);
        assert_eq!(parse_block_io_bytes("a b c d e f g"), None);
    }
}
