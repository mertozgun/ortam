//! What Control does about a local disk a node reports (ADR 0025, "A node's local disks"): one
//! decision, from facts about the disk and the Sandbox, never from the Starts that were tried.
//!
//! | # | When (the first row that matches)                                                        | Outcome    |
//! |---|------------------------------------------------------------------------------------------|------------|
//! | 1 | the Sandbox is Deleted                                                                   | Delete all |
//! | 2 | a Start or Promote of it is under way, or the node reports a VM of it                    | Leave      |
//! | 3 | the Sandbox is Lost on this node, the disk is its run's (written, or saved as a restore point Control has not committed), of this epoch, and nothing may have come up after it | Adopt |
//! | 4 | the node is the Sandbox's, and the disk may be its newest copy or a Stop or save of it runs | Use        |
//! | 5 | clean, of this epoch, saved as the committed restore point, on the Sandbox's node          | Use        |
//! | 6 | clean, saved as a restore point Control has committed, and redundant: not the current one, or a copy on a node the Sandbox is not on, or from before a database restore | Delete |
//! | 7 | anything else: written and not adopted, saved as a restore point Control does not know    | Quarantine |
//!
//! "May have come up after it": an activation of the Sandbox above the disk's generation that
//! reached Running or Stopping, a Promote that succeeded, or one whose end nobody saw (a Start or
//! Promote that timed out, a node fenced under it).

use uuid::Uuid;

/// The disk as the node reports it.
#[derive(Clone, Copy, Debug)]
pub struct Reported {
    pub epoch: i64,
    pub generation: i64,
    pub written: bool,
    pub saved_as: Option<Uuid>,
}

/// What Control knows of the disk's Sandbox.
#[derive(Clone, Copy, Debug)]
pub struct Known<'a> {
    pub state: &'a str,
    pub recovery: Option<&'a str>,
    pub epoch: i64,
    /// The node that reports is the one the Sandbox is on.
    pub owned_here: bool,
    pub local_ahead: bool,
    pub local_ahead_generation: Option<i64>,
    pub committed: Option<Uuid>,
    /// `saved_as` is a restore point Control committed (of this Sandbox, or of the one whose
    /// Snapshot it was created from), as its row or, once GC collected that, its allocation's
    /// commit says; once both are pruned it is not known, and the disk is quarantined.
    pub saved_as_committed: bool,
    /// An activation of the Sandbox is open, of any phase.
    pub open_activation: bool,
    /// A Start or Promote of it is open.
    pub changing: bool,
    pub vm_reported: bool,
    /// Something newer may have come up after the disk (see above).
    pub came_up_after: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Deleted, whatever it holds, as is everything of a Deleted Sandbox.
    DeleteAll,
    /// Nothing now; the next report decides.
    Leave,
    /// The Sandbox's disk: kept as it is.
    Use,
    /// The Lost Sandbox's newest copy: Control records it as ahead of storage.
    Adopt,
    /// Redundant: its restore point is committed and something else is the Sandbox's.
    Delete,
    /// It may hold what no committed restore point holds: kept aside for the operator.
    Quarantine,
}

pub fn decide(r: &Reported, k: &Known) -> Outcome {
    let same_epoch = r.epoch == k.epoch;
    if k.state == "Deleted" {
        return Outcome::DeleteAll;
    }
    if k.changing || k.vm_reported {
        return Outcome::Leave;
    }
    let lost_recovery = match k.recovery {
        Some("rollback_to_restore_point") => true,
        Some("local_disk_intact") => k.local_ahead_generation.unwrap_or(0) < r.generation,
        _ => false,
    };
    let the_runs_own = r.written || (r.saved_as != k.committed && !k.saved_as_committed);
    if k.owned_here && k.state == "Lost" && lost_recovery && same_epoch && the_runs_own && !k.came_up_after {
        return Outcome::Adopt;
    }
    if k.owned_here && (k.local_ahead || k.open_activation) {
        return Outcome::Use;
    }
    let clean_committed = !r.written && r.saved_as.is_some() && k.saved_as_committed;
    if clean_committed && same_epoch && r.saved_as == k.committed && k.owned_here {
        return Outcome::Use;
    }
    if clean_committed && (r.saved_as != k.committed || !k.owned_here || r.epoch < k.epoch) {
        return Outcome::Delete;
    }
    Outcome::Quarantine
}

#[cfg(test)]
mod tests {
    use super::*;

    const CURRENT: Uuid = Uuid::from_u128(1);
    const OLDER: Uuid = Uuid::from_u128(2);
    const UNKNOWN: Uuid = Uuid::from_u128(3);

    /// Every combination of what matters: a disk is deleted only where it is provably redundant
    /// (or its Sandbox Deleted), adopted only as the Lost run's own, and nothing is done while a
    /// Start or Promote is under way or a VM of it runs.
    #[test]
    fn a_disk_is_deleted_only_when_provably_redundant() {
        let mut rows = 0;
        for written in [false, true] {
            for saved_as in [None, Some(CURRENT), Some(OLDER), Some(UNKNOWN)] {
                for owned_here in [false, true] {
                    for changing in [false, true] {
                        for vm_reported in [false, true] {
                            for came_up_after in [false, true] {
                                for older_epoch in [false, true] {
                                    for (state, recovery) in [("Stopped", None), ("Running", None), ("Lost", Some("rollback_to_restore_point")), ("Lost", Some("local_disk_intact")), ("Deleted", None)] {
                                        for local_ahead in [false, true] {
                                            for open_activation in [false, true] {
                                              for committed in [Some(CURRENT), None] {
                                               for local_ahead_generation in [None, Some(4), Some(5)] {
                                                rows += 1;
                                                let r = Reported { epoch: if older_epoch { 1 } else { 2 }, generation: 5, written, saved_as };
                                                let k = Known {
                                                    state,
                                                    recovery,
                                                    epoch: 2,
                                                    owned_here,
                                                    local_ahead,
                                                    local_ahead_generation,
                                                    committed,
                                                    saved_as_committed: matches!(saved_as, Some(CURRENT) | Some(OLDER)),
                                                    open_activation: open_activation || changing,
                                                    changing,
                                                    vm_reported,
                                                    came_up_after,
                                                };
                                                let outcome = decide(&r, &k);
                                                let quiet = !changing && !vm_reported;
                                                let redundant = !written
                                                    && matches!(saved_as, Some(CURRENT) | Some(OLDER))
                                                    && (saved_as != committed || !owned_here || older_epoch);
                                                let lost_recovery = recovery == Some("rollback_to_restore_point") || local_ahead_generation.unwrap_or(0) < 5;
                                                match outcome {
                                                    Outcome::DeleteAll => assert_eq!(state, "Deleted", "{r:?} {k:?}"),
                                                    Outcome::Delete => assert!(state != "Deleted" && quiet && redundant, "{r:?} {k:?}"),
                                                    Outcome::Adopt => assert!(
                                                        quiet
                                                            && owned_here
                                                            && state == "Lost"
                                                            && lost_recovery
                                                            && !came_up_after
                                                            && !older_epoch
                                                            && (written || saved_as == Some(UNKNOWN) || saved_as.is_none()),
                                                        "{r:?} {k:?}"
                                                    ),
                                                    Outcome::Quarantine => assert!(quiet && !redundant, "{r:?} {k:?}"),
                                                    Outcome::Use => assert!(
                                                        quiet && owned_here && (local_ahead || open_activation || (!written && saved_as.is_some() && saved_as == committed && !older_epoch)),
                                                        "{r:?} {k:?}"
                                                    ),
                                                    Outcome::Leave => assert!(!quiet && state != "Deleted", "{r:?} {k:?}"),
                                                }
                                                // A written disk, or one saved as a restore point Control does not know,
                                                // is never deleted but with its Sandbox.
                                                if written || saved_as == Some(UNKNOWN) || saved_as.is_none() {
                                                    assert!(outcome != Outcome::Delete, "{r:?} {k:?}");
                                                }
                                               }
                                              }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(rows, 2 * 4 * 2 * 2 * 2 * 2 * 2 * 5 * 2 * 2 * 2 * 3);
    }

    #[test]
    fn each_row_of_the_table() {
        let r = |written, saved_as| Reported { epoch: 2, generation: 5, written, saved_as };
        let k = Known {
            state: "Stopped",
            recovery: None,
            epoch: 2,
            owned_here: true,
            local_ahead: false,
            local_ahead_generation: None,
            committed: Some(CURRENT),
            saved_as_committed: true,
            open_activation: false,
            changing: false,
            vm_reported: false,
            came_up_after: false,
        };
        assert_eq!(decide(&r(true, None), &Known { state: "Deleted", ..k }), Outcome::DeleteAll);
        assert_eq!(decide(&r(false, Some(OLDER)), &Known { changing: true, ..k }), Outcome::Leave);
        assert_eq!(decide(&r(false, Some(OLDER)), &Known { vm_reported: true, ..k }), Outcome::Leave);
        assert_eq!(decide(&r(true, None), &Known { local_ahead: true, ..k }), Outcome::Use);
        assert_eq!(decide(&r(false, Some(UNKNOWN)), &Known { open_activation: true, saved_as_committed: false, ..k }), Outcome::Use);
        let lost = Known { state: "Lost", recovery: Some("rollback_to_restore_point"), ..k };
        assert_eq!(decide(&r(true, None), &lost), Outcome::Adopt);
        assert_eq!(decide(&r(false, Some(UNKNOWN)), &Known { saved_as_committed: false, ..lost }), Outcome::Adopt);
        assert_eq!(decide(&r(true, None), &Known { came_up_after: true, ..lost }), Outcome::Quarantine);
        // Saved as an older restore point Control committed: redundant, not the run's own.
        assert_eq!(decide(&r(false, Some(OLDER)), &lost), Outcome::Delete);
        assert_eq!(decide(&r(false, Some(CURRENT)), &k), Outcome::Use);
        assert_eq!(decide(&r(false, Some(OLDER)), &k), Outcome::Delete);
        assert_eq!(decide(&r(false, Some(CURRENT)), &Known { owned_here: false, ..k }), Outcome::Delete);
        assert_eq!(decide(&Reported { epoch: 1, ..r(false, Some(CURRENT)) }, &k), Outcome::Delete);
        assert_eq!(decide(&r(false, Some(UNKNOWN)), &Known { saved_as_committed: false, ..k }), Outcome::Quarantine);
        assert_eq!(decide(&r(true, None), &Known { owned_here: false, ..k }), Outcome::Quarantine);
        assert_eq!(decide(&Reported { epoch: 1, ..r(true, None) }, &k), Outcome::Quarantine);
    }
}
