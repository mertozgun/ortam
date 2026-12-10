//! The table as two processes see it: two mappings of one file.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize};

use super::*;

const A: &str = "LVM-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "LVM-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LATER: u64 = TAKE_OVER_MS;

struct File(PathBuf);
impl File {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let name = format!("ortam-guard-{}-{}", std::process::id(), N.fetch_add(1, SeqCst));
        Self(std::env::temp_dir().join(name))
    }
    fn node(&self) -> Table {
        Table::open(&self.0, "vg").unwrap()
    }
    fn helper(&self) -> Table {
        Table::serve(&self.0, "vg").unwrap()
    }
}
impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A device is held from its claim until its entry is freed, by a cut or by the helper.
#[test]
fn a_device_is_held_from_its_claim_until_its_entry_is_freed() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    assert!(!node.holds(A) && !node.holds_any());
    let claim = node.claim(A).unwrap();
    assert!(node.holds(A) && helper.holds(A) && !node.holds(B) && node.holds_any());
    assert!(node.keep(claim));
    assert!(node.holds(A), "kept, until the cut frees it");
    node.free(claim);
    assert!(!node.holds(A));
    let claim = node.claim(A).unwrap();
    assert_eq!(look(&helper, boot_ms() + LATER), [A]);
    assert!(helper.holds(A), "taken over: the helper resumes it");
    node.free(claim);
    assert!(!node.holds(A) && !node.holds_any());
}

fn state(table: &Table, claim: Claim) -> u64 {
    table.at().entries[claim.entry()].word.load(SeqCst) & STATE
}

/// Every UUID `act` was given.
fn look(table: &Table, now: u64) -> Vec<String> {
    let mut seen = Vec::new();
    assert!(table.look(now, |uuid, _| {
        seen.push(uuid.to_string());
        Ok(())
    }));
    seen
}

#[test]
fn a_hold_is_the_helpers_after_a_second_and_then_never_the_cuts() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    let claim = node.claim(A).unwrap();
    let since = node.at().entries[claim.entry()].since.load(SeqCst);
    assert!(look(&helper, since + LATER - 1).is_empty());
    assert_eq!(look(&helper, since + LATER), [A]);
    assert!(!node.keep(claim));
    assert_eq!(state(&node, claim), TAKEN);
    // Taken holds are looked at again: a suspend that still drained ends later.
    assert_eq!(look(&helper, since + LATER + 50), [A]);
    node.free(claim);
    assert_eq!(state(&node, claim), FREE);
    assert!(look(&helper, since + 10 * LATER).is_empty());
}

#[test]
fn a_hold_the_cut_kept_stays_kept_whatever_the_helper_does_later() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    let claim = node.claim(A).unwrap();
    assert!(node.keep(claim));
    assert!(!node.keep(claim));
    // The node died before its resume: the helper resumes the device.
    assert_eq!(look(&helper, boot_ms() + LATER), [A]);
    assert_eq!(state(&node, claim), TAKEN);
    node.free(claim);
    assert_eq!(state(&node, claim), FREE);
}

#[test]
fn nothing_changes_an_entry_the_helper_is_acting_on() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    let claim = node.claim(A).unwrap();
    let mut acted = 0;
    helper.look(boot_ms() + LATER, |_, _| {
        acted += 1;
        assert_eq!(state(&node, claim), BUSY);
        assert!(!node.keep(claim));
        node.free(claim);
        assert_eq!(node.claim(A).unwrap_err().kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(state(&node, claim), BUSY);
        Ok(())
    });
    assert_eq!((acted, state(&node, claim)), (1, TAKEN));
    // The next cut of the device frees what the last one left; another device's entry is not touched.
    let other = node.claim(B).unwrap();
    let next = node.claim(A).unwrap();
    assert_eq!((state(&node, claim), state(&node, other), state(&node, next)), (HELD, HELD, HELD));
    assert_eq!(next.entry(), claim.entry());
    assert_ne!(next, claim);
}

#[test]
fn a_failed_resume_takes_the_hold_too_and_is_tried_again() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    let claim = node.claim(A).unwrap();
    assert!(!helper.look(boot_ms() + LATER, |_, _| Err(io::ErrorKind::Other.into())));
    assert_eq!(state(&node, claim), TAKEN);
    assert!(!node.keep(claim));
    assert_eq!(look(&helper, boot_ms()), [A]);
    assert_eq!(state(&node, claim), TAKEN);
}

#[test]
fn a_new_helper_takes_over_what_a_dead_one_was_acting_on_and_only_one_serves() {
    let file = File::new();
    let node = file.node();
    let claim = node.claim(A).unwrap();
    let entry = &node.at().entries[claim.entry()];
    entry.word.store(claim.word(BUSY), SeqCst);
    let helper = file.helper();
    assert!(Table::serve(&file.0, "vg").is_err());
    assert_eq!(look(&helper, boot_ms()), [A]);
    assert_eq!(state(&node, claim), TAKEN);
    drop(helper);
    file.helper();
}

#[test]
fn a_node_that_starts_again_frees_what_the_dead_one_left_unless_it_is_still_suspended() {
    let file = File::new();
    let (dead, helper) = (file.node(), file.helper());
    let held = dead.claim(A).unwrap();
    let suspended = dead.claim(B).unwrap();
    let setup = dead.claim("LVM-c").unwrap();
    dead.at().entries[setup.entry()].word.store(setup.word(SETUP), SeqCst);
    let busy = dead.claim("LVM-d").unwrap();
    dead.at().entries[busy.entry()].word.store(busy.word(BUSY), SeqCst);
    let taken = dead.claim("LVM-e").unwrap();
    dead.at().entries[taken.entry()].word.store(taken.word(TAKEN), SeqCst);
    drop(dead);
    let node = file.node();
    // An entry a dead helper was acting on is the helper's to end first: the start is refused until it has.
    assert_eq!(node.forget(|uuid| uuid == B).unwrap_err().kind(), io::ErrorKind::ResourceBusy);
    let states: Vec<_> = [held, suspended, setup, busy, taken].map(|c| state(&node, c)).into();
    assert_eq!(states, [FREE, HELD, FREE, BUSY, FREE]);
    let mut seen = look(&helper, boot_ms() + LATER);
    seen.sort();
    assert_eq!(seen, [B, "LVM-d"]);
    node.forget(|uuid| uuid == B).unwrap();
    assert_eq!([suspended, busy].map(|c| state(&node, c)), [TAKEN, FREE]);
}

#[test]
fn a_table_is_one_groups_and_a_node_trusts_only_its_fresh_helper() {
    let file = File::new();
    let node = file.node();
    assert!(!node.is_served());
    let helper = file.helper();
    assert!(!node.is_served());
    helper.beat(boot_ms());
    assert!(node.is_served());
    helper.beat(boot_ms() - FRESH_MS - 10);
    assert!(!node.is_served());
    // A node or a helper of another group is refused before it reads or changes anything.
    let claim = node.claim(A).unwrap();
    for group in ["other", "v", "vg-x", "vgx"] {
        assert!(Table::open(&file.0, group).is_err(), "{group}");
    }
    drop(helper);
    assert!(Table::serve(&file.0, "other").is_err());
    assert_eq!(state(&node, claim), HELD);
    for group in ["", "a\0b"] {
        assert_eq!(Table::open(&File::new().0, group).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
    }
    // The first to come binds a new table, also names that end at a word, names that go on after it, and names of one
    // length that differ in the first or the second word.
    let other = File::new();
    Table::serve(&other.0, "vg-x").unwrap();
    assert!(Table::open(&other.0, "vg").is_err() && Table::open(&other.0, "vg-x").is_ok());
    for (first, second) in [("captest", "captest-x"), ("captest-x", "captest"), ("abcdefg", "abcdefgh"), ("abcdefg_", "abcdefg"), ("vg", "ab"), ("captest_a", "captest_b")] {
        let file = File::new();
        Table::open(&file.0, first).unwrap();
        assert!(Table::open(&file.0, second).is_err(), "{first} {second}");
        Table::open(&file.0, first).unwrap();
    }
}

/// A node that starts waits for the helper to be done with an entry before it frees it.
#[test]
fn a_node_that_starts_waits_for_the_helper() {
    let file = File::new();
    let (dead, helper) = (file.node(), file.helper());
    let claim = dead.claim(A).unwrap();
    let node = file.node();
    std::thread::scope(|s| {
        helper.look(boot_ms() + LATER, |_, _| {
            s.spawn(|| node.forget(|_| false).unwrap());
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert_eq!(state(&dead, claim), BUSY);
            Ok(())
        });
    });
    assert_eq!(state(&dead, claim), FREE);
}


/// Before the node gives a disk to LVM, and before a cut: what earlier cuts of it left goes, and the helper's work on
/// it is waited for, at most 100 ms.
#[test]
fn retiring_a_disk_frees_its_entries_once_the_helper_is_done() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    let (a, b) = (node.claim(A).unwrap(), node.claim(B).unwrap());
    assert_eq!(look(&helper, boot_ms() + LATER).len(), 2);
    helper.look(boot_ms(), |uuid, _| {
        if uuid == A {
            let began = std::time::Instant::now();
            assert_eq!(node.retire(A).unwrap_err().kind(), io::ErrorKind::ResourceBusy);
            assert!(began.elapsed() >= std::time::Duration::from_millis(PATIENCE_MS));
        }
        Ok(())
    });
    node.retire(A).unwrap();
    assert_eq!((state(&node, a), state(&node, b)), (FREE, TAKEN));
}

/// A device that is gone has nothing to resume: its entry is freed, and the pass is complete.
#[test]
fn a_device_that_is_gone_frees_its_entry() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    let claim = node.claim(A).unwrap();
    assert!(helper.look(boot_ms() + LATER, |_, _| Err(io::Error::from_raw_os_error(libc::ENXIO))));
    assert_eq!(state(&node, claim), FREE);
    assert!(!node.keep(claim));
}

#[test]
fn a_uuid_that_is_empty_or_has_a_zero_is_refused() {
    let file = File::new();
    let node = file.node();
    for uuid in ["", "LVM-a\0b"] {
        assert_eq!(node.claim(uuid).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(node.retire(uuid).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn a_full_table_refuses_a_cut() {
    let file = File::new();
    let node = file.node();
    let claims: Vec<_> = (0..ENTRIES).map(|i| node.claim(&format!("LVM-{i}")).unwrap()).collect();
    assert_eq!(node.claim(A).unwrap_err().kind(), io::ErrorKind::ResourceBusy);
    node.free(claims[7]);
    node.claim(A).unwrap();
}

/// Cuts as fast as they go on four devices beside a helper that looks all the time: it never takes a hold that is
/// not a second old, though entries are used again with a `since` of an earlier cut.
#[test]
fn short_holds_are_never_taken_over() {
    let file = File::new();
    let helper = file.helper();
    let over = Arc::new(AtomicBool::new(false));
    let mut nodes = Vec::new();
    for device in 0..4 {
        let node = file.node();
        let over = over.clone();
        nodes.push(std::thread::spawn(move || {
            let uuid = format!("LVM-{device}");
            let mut cuts = 0;
            while !over.load(SeqCst) {
                let claim = node.claim(&uuid).unwrap();
                assert!(node.keep(claim));
                node.free(claim);
                cuts += 1;
            }
            cuts
        }));
    }
    let (began, mut acted) = (std::time::Instant::now(), 0);
    while began.elapsed() < std::time::Duration::from_secs(2) {
        helper.look(boot_ms(), |_, _| {
            acted += 1;
            Ok(())
        });
    }
    over.store(true, SeqCst);
    let cuts: u64 = nodes.into_iter().map(|n| n.join().unwrap()).sum();
    assert!(cuts > 10_000, "{cuts}");
    assert_eq!(acted, 0);
}

/// An entry in a state this build does not know (one a helper or node of another build wrote) is touched by nothing:
/// the helper's pass is incomplete, so its clock stays still and no cut is made; a node's start and a retire are
/// refused, naming it; the device stays held.
#[test]
fn an_entry_in_a_state_this_build_does_not_know_stops_everything_and_changes_nothing() {
    let file = File::new();
    let (node, helper) = (file.node(), file.helper());
    let claim = node.claim(A).unwrap();
    let odd = claim.word(6);
    node.at().entries[claim.entry()].word.store(odd, SeqCst);
    assert_eq!(helper.unknown(), Some(6));
    let mut acted = false;
    assert!(!helper.look(boot_ms() + LATER, |_, _| {
        acted = true;
        Ok(())
    }));
    assert!(!acted);
    assert_eq!(node.at().entries[claim.entry()].word.load(SeqCst), odd);

    // Beside it, a hold a dead node left of B, and one a dead helper was acting on: a node's start, a retire and a
    // claim are refused, and none of them changes either.
    let file = File::new();
    let node = file.node();
    // The unknown entry last: nothing before it is changed either.
    let (left, busy, claim) = (node.claim(B).unwrap(), node.claim("LVM-c").unwrap(), node.claim(A).unwrap());
    node.at().entries[busy.entry()].word.store(busy.word(BUSY), SeqCst);
    let odd = claim.word(6);
    node.at().entries[claim.entry()].word.store(odd, SeqCst);
    assert_eq!(node.forget(|_| false).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(node.retire(A).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(node.retire(B).unwrap_err().kind(), io::ErrorKind::InvalidData, "whatever device the entry names");
    assert_eq!(node.claim("LVM-d").unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!([left, busy].map(|c| state(&node, c)), [HELD, BUSY]);
    node.free(claim);
    assert_eq!(node.at().entries[claim.entry()].word.load(SeqCst), odd, "nothing changed it");
    assert!(node.holds(A) && node.holds("LVM-e") && node.holds_any(), "it may hold any device");
    // The helper still ends the holds beside it, and leaves it alone; its pass stays incomplete.
    let helper = file.helper();
    let mut acted = Vec::new();
    assert!(!helper.look(boot_ms() + LATER, |uuid, _| {
        acted.push(uuid.to_owned());
        Ok(())
    }));
    acted.sort();
    assert_eq!(acted, [B, "LVM-c"]);
    assert_eq!(node.at().entries[claim.entry()].word.load(SeqCst), odd);
}
