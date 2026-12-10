//! Compaction. Saves build on each other, so a pack stays referenced while one of its chunks is
//! in use. A save therefore also stores some unchanged slots again, which releases the packs
//! that held them: a bounded number per save, so that a large disk is never uploaded at once.

use crate::manifest::{MAX_PACKS, RootManifest};
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::ops::Range;

/// Packs may hold this many times the bytes the disk uses of them.
const MAX_STORED_PER_LIVE_BYTE: u64 = 2;
/// What a save that changed little may still move when there is too much dead data.
const MIN_MOVED_SLOTS: usize = 64;
/// From this many packs on, every save folds some small ones into its own.
const FOLD_FROM: usize = 192;
const FOLDED_PACKS: usize = 8;
/// The most slots a save folds. A fold is only worth what it stores if it is finished, so it is
/// kept to what a slow link carries in seconds.
const FOLDED_SLOTS: usize = 256;

/// The slots a save stores, each once. Who saves decides them, once, before any is stored.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone, PartialEq, Eq))]
pub struct SavePlan {
    /// What changed.
    changed: BTreeSet<u32>,
    /// Unchanged slots of the packs the save folds, which it must store as well.
    moved: BTreeSet<u32>,
    /// Unchanged slots it stores if there is time, any number of the first of them. One that
    /// was marked since counts as changed alone.
    optional: Vec<u32>,
}

impl SavePlan {
    /// A save of `changed` that builds on `prev`, or on the base image. Made once there is a
    /// changed slot: what compaction moves depends on them.
    pub fn of(prev: Option<&RootManifest>, changed: &[u32]) -> Self {
        let changed = changed.iter().copied().collect();
        match prev {
            Some(prev) => moves(prev, changed),
            None => Self { changed, moved: BTreeSet::new(), optional: Vec::new() },
        }
    }

    /// The disk was written to after the plan was made: the slot has changed, whatever it was.
    /// Panics if nothing had changed when the plan was made.
    pub fn mark_changed(&mut self, slot: u32) {
        assert!(!self.changed.is_empty(), "a plan that was made before anything had changed");
        self.changed.insert(slot);
        self.moved.remove(&slot);
    }

    /// Leaves out all but the first `most` optional slots: the uploader reads every slot the plan
    /// names.
    pub fn keep_optional(&mut self, most: usize) {
        let changed = &self.changed;
        self.optional.retain(|slot| !changed.contains(slot));
        self.optional.truncate(most);
    }

    /// What the save must store.
    pub fn required(&self) -> BTreeSet<u32> {
        &self.changed | &self.moved
    }

    pub fn optional(&self) -> impl Iterator<Item = u32> + '_ {
        self.optional.iter().copied().filter(|slot| !self.changed.contains(slot))
    }
}

/// The plan of a save that builds on `prev` and found `changed`.
///
/// *Packs.* When there are many, the save folds up to [`FOLDED_PACKS`] packs of similar size, the
/// smallest there are, into its own: at most [`FOLDED_SLOTS`] slots. So a chunk is folded again
/// only into a pack that is larger in proportion, and the packs above that size are left alone.
/// At [`MAX_PACKS`], should nothing small be left, it folds the smallest pack whatever its size.
///
/// *Dead bytes.* While the packs hold more than twice the bytes in use, the packs that release
/// the most dead bytes per slot moved are emptied, no more than as many slots as changed,
/// or [`MIN_MOVED_SLOTS`]. This is optional; a pack that is emptied in part is the first to be
/// emptied further. A save makes at most one slot of dead bytes per changed slot, so as long as
/// a pack releases that much per slot moved, the dead bytes shrink: what can stay is a slot of
/// dead bytes per slot in use.
fn moves(prev: &RootManifest, changed: BTreeSet<u32>) -> SavePlan {
    #[derive(Clone, Default)]
    struct Use {
        live_bytes: u64,
        slots: Vec<u32>,
    }
    let (mut moved, mut optional) = (BTreeSet::new(), Vec::new());
    if changed.is_empty() {
        // It adds no pack and moves nothing.
        return SavePlan { changed, moved, optional };
    }
    let mut budget = changed.len().max(MIN_MOVED_SLOTS);
    let mut packs = vec![Use::default(); prev.packs.len()];
    for (slot, chunk) in prev.chunks() {
        let pack = &mut packs[chunk.pack as usize];
        // What this save replaces anyway is dead after it.
        if !changed.contains(&slot) {
            pack.live_bytes += u64::from(chunk.length);
            pack.slots.push(slot);
        }
    }
    // A pack nothing uses after this save is released by it.
    let mut kept: Vec<usize> = (0..packs.len()).filter(|&p| !packs[p].slots.is_empty()).collect();
    if kept.len() >= FOLD_FROM {
        kept.sort_by_key(|&p| packs[p].slots.len());
        let sizes: Vec<usize> = kept.iter().map(|&p| packs[p].slots.len()).collect();
        let smallest = (kept.len() >= MAX_PACKS).then_some(0..1);
        if let Some(folded) = packs_to_fold(&sizes).or(smallest) {
            moved.extend(kept.drain(folded).flat_map(|p| &packs[p].slots));
        }
    }

    let stored_bytes = |p: usize| prev.packs[p].stored_bytes;
    let dead_bytes = |p: usize| stored_bytes(p) - packs[p].live_bytes;
    let live: u64 = kept.iter().map(|&p| packs[p].live_bytes).sum();
    let mut stored: u64 = kept.iter().map(|&p| stored_bytes(p)).sum();
    kept.sort_by_key(|&p| Reverse(dead_bytes(p) / packs[p].slots.len() as u64));
    for p in kept {
        // What is moved stays live: it is stored once more and used once.
        if stored <= MAX_STORED_PER_LIVE_BYTE * live || budget == 0 {
            break;
        }
        let count = packs[p].slots.len().min(budget);
        budget -= count;
        optional.extend(&packs[p].slots[..count]);
        if count == packs[p].slots.len() {
            stored -= dead_bytes(p);
        }
    }
    SavePlan { changed, moved, optional }
}

/// Which of the packs, given by their sizes in ascending order, a save folds: the first run of
/// two or more in which each is no larger than all before it in the run together.
fn packs_to_fold(sizes: &[usize]) -> Option<Range<usize>> {
    (0..sizes.len()).find_map(|first| {
        let mut slots = sizes[first];
        let mut end = first + 1;
        while end < sizes.len()
            && end - first < FOLDED_PACKS
            && sizes[end] <= slots
            && slots + sizes[end] <= FOLDED_SLOTS
        {
            slots += sizes[end];
            end += 1;
        }
        (end - first >= 2).then_some(first..end)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::{PackWriter, base};
    use crate::manifest::{MAX_SLOTS, ReadSlot, Slot};
    use rand::{Rng, SeedableRng, rngs::StdRng};

    /// One save as the uploader makes it, with time for everything: the manifest after it, and
    /// how many slots it stored beyond the touched ones.
    fn save(
        rng: &mut StdRng,
        prev: Option<&RootManifest>,
        slot_count: u32,
        touched: &[u32],
        zeroed: f64,
    ) -> (RootManifest, usize) {
        let slots = slots_of(&SavePlan::of(prev, touched));
        let distinct: BTreeSet<u32> = slots.iter().copied().collect();
        assert_eq!(distinct.len(), slots.len(), "a slot twice");
        assert!(touched.iter().all(|t| distinct.contains(t)));
        let mut pack = PackWriter::new(rng.r#gen());
        let read: Vec<ReadSlot> = slots
            .iter()
            .map(|&slot| {
                if touched.contains(&slot) && rng.gen_bool(zeroed) {
                    ReadSlot::Zero(slot)
                } else {
                    ReadSlot::Chunk(pack.chunk(rng, slot))
                }
            })
            .collect();
        let entry = (pack.stored > 0).then(|| pack.entry());
        let next = RootManifest::next(&base(), slot_count, prev, entry, &read).unwrap();
        (next, slots.len() - touched.len())
    }

    fn slots_of(plan: &SavePlan) -> Vec<u32> {
        plan.required().into_iter().chain(plan.optional()).collect()
    }

    fn plan(prev: &RootManifest, changed: &[u32]) -> SavePlan {
        SavePlan::of(Some(prev), changed)
    }

    fn planned(changed: &[u32], optional: &[u32]) -> SavePlan {
        SavePlan { optional: optional.to_vec(), ..SavePlan::of(None, changed) }
    }

    fn live_and_stored(manifest: &RootManifest) -> (u64, u64) {
        (
            manifest.chunks().map(|(_, c)| u64::from(c.length)).sum(),
            manifest.packs.iter().map(|p| p.stored_bytes).sum(),
        )
    }

    fn touch(rng: &mut StdRng, from: u32, below: u32, count: usize) -> Vec<u32> {
        let set: BTreeSet<u32> = (0..count).map(|_| rng.gen_range(from..below)).collect();
        set.into_iter().collect()
    }

    #[test]
    fn a_plan_that_is_cut_keeps_its_first_optional_slots_and_all_the_others() {
        let mut plan = SavePlan { moved: BTreeSet::from([7, 8]), ..planned(&[1, 2], &[9, 3, 11]) };
        for (most, optional) in [(4, &[9, 3, 11][..]), (3, &[9, 3, 11]), (2, &[9, 3]), (0, &[])] {
            plan.keep_optional(most);
            assert_eq!(plan.optional().collect::<Vec<_>>(), optional);
            assert_eq!(plan.required(), BTreeSet::from([1, 2, 7, 8]));
        }
        // Slots that changed since are no longer optional: the cut counts the others.
        let mut plan = planned(&[1, 2], &[10, 20, 30, 40]);
        plan.mark_changed(10);
        plan.mark_changed(20);
        plan.keep_optional(2);
        assert_eq!(plan.optional().collect::<Vec<_>>(), [30, 40]);
    }

    /// Whatever is marked after the plan was made: every changed slot must be stored, each slot is
    /// stored once, and none the plan had is left out.
    #[test]
    fn a_slot_marked_after_the_plan_was_made_must_be_stored() {
        let mut rng = StdRng::seed_from_u64(8);
        let all: Vec<u32> = (0..300).collect();
        let (mut now, _) = save(&mut rng, None, 2000, &all, 0.0);
        let (mut moved, mut optional) = (0, 0);
        for n in 0..400 {
            // Many small packs first, then much dead data.
            let changed = if n < 250 { touch(&mut rng, 300, 1000, 2) } else { touch(&mut rng, 0, 300, 10) };
            let before = plan(&now, &changed);
            (moved, optional) = (moved + before.moved.len(), optional + before.optional.len());
            let mut late = touch(&mut rng, 0, 1000, n % 4);
            late.extend(before.moved.iter().chain(&before.optional).step_by(3));
            let mut after = before.clone();
            late.iter().for_each(|&slot| after.mark_changed(slot));
            assert_eq!(after.changed, changed.iter().chain(&late).copied().collect());
            assert!(after.required().is_superset(&after.changed));
            let slots = slots_of(&after);
            let distinct: BTreeSet<u32> = slots.iter().copied().collect();
            assert_eq!(distinct.len(), slots.len(), "a slot twice");
            assert!(slots_of(&before).iter().all(|slot| distinct.contains(slot)), "a slot left out");
            let kept: Vec<u32> = before.optional.iter().copied().filter(|s| !late.contains(s)).collect();
            assert_eq!(after.optional().collect::<Vec<_>>(), kept);
            assert!(before.moved.iter().all(|s| late.contains(s) != after.moved.contains(s)));
            (now, _) = save(&mut rng, Some(&now), 2000, &changed, 0.1);
        }
        assert!(moved > 100 && optional > 10, "{moved} {optional}");
    }

    #[test]
    #[should_panic(expected = "before anything had changed")]
    fn a_plan_without_a_changed_slot_takes_no_mark() {
        let first = RootManifest::next(&base(), 10, None, None, &[]).unwrap();
        plan(&first, &[]).mark_changed(3);
    }

    #[test]
    fn a_save_with_little_dead_data_stores_only_what_was_touched() {
        let mut rng = StdRng::seed_from_u64(1);
        let all: Vec<u32> = (0..100).collect();
        let (first, _) = save(&mut rng, None, 200, &all, 0.0);
        assert_eq!(plan(&first, &[150, 151]), planned(&[150, 151], &[]));
    }

    #[test]
    fn a_pack_that_is_mostly_dead_is_emptied_within_the_budget() {
        let mut rng = StdRng::seed_from_u64(2);
        let all: Vec<u32> = (0..1000).collect();
        let (first, _) = save(&mut rng, None, 1000, &all, 0.0);
        // Nine tenths of it are freed: a hundred chunks remain of a thousand.
        let freed: Vec<u32> = (100..1000).collect();
        let zeroed: Vec<ReadSlot> = freed.iter().map(|&s| ReadSlot::Zero(s)).collect();
        let mostly_dead = RootManifest::next(&base(), 1000, Some(&first), None, &zeroed).unwrap();
        assert_eq!(mostly_dead.packs, first.packs);
        let mut now = mostly_dead.clone();
        let mut extra = Vec::new();
        while now.packs.iter().any(|p| p.id == first.packs[0].id) {
            let (next, rewritten) = save(&mut rng, Some(&now), 1000, &[990], 0.0);
            extra.push(rewritten);
            now = next;
        }
        assert_eq!(extra, [64, 36]);
        // A save that changes more may move more, and one that frees the data moves at once
        // what is left of it.
        let touched: Vec<u32> = (900..990).collect();
        assert_eq!(plan(&mostly_dead, &touched).optional.len(), 90);
        let left: Vec<u32> = (0..100).collect();
        assert_eq!(plan(&first, &freed), planned(&freed, &left));
        // A slot listed twice counts once.
        assert_eq!(plan(&mostly_dead, &[990; 500]).optional.len(), 64);
        // Nothing changed: nothing is moved either.
        assert_eq!(plan(&mostly_dead, &[]), planned(&[], &[]));
    }

    /// A pack with much dead data is emptied although every save leaves packs behind whose
    /// share of dead data is larger: what counts is what a moved slot releases.
    #[test]
    fn packs_that_are_dead_but_for_tiny_chunks_do_not_keep_a_large_one() {
        const FULL: u32 = 1_048_592;
        let chunk_of = |pack: &mut PackWriter, slot: u32| {
            // Slots below 64 are rewritten by every save, the next 64 hold next to nothing.
            ReadSlot::Chunk(pack.sized(slot, if (64..128).contains(&slot) { 20 } else { FULL }))
        };
        let write = |prev: Option<&RootManifest>, slots: &[u32], id| {
            let mut pack = PackWriter::new(id);
            let read: Vec<ReadSlot> = slots.iter().map(|&s| chunk_of(&mut pack, s)).collect();
            RootManifest::next(&base(), 1200, prev, Some(pack.entry()), &read).unwrap()
        };
        let all: Vec<u32> = (0..1200).collect();
        let large = write(None, &all, 1);
        let freed: Vec<ReadSlot> = (228..1200).map(ReadSlot::Zero).collect();
        let mut now = RootManifest::next(&base(), 1200, Some(&large), None, &freed).unwrap();
        let hot: Vec<u32> = (0..64).collect();
        for n in 2.. {
            assert!(n < 10, "the large pack is never emptied");
            now = write(Some(&now), &slots_of(&plan(&now, &hot)), n);
            if now.packs.iter().all(|p| p.id != large.packs[0].id) {
                break;
            }
        }
    }

    /// Saves that each write `per_save` slots never written before, so that no pack ever has a
    /// dead chunk: their number alone makes saves move anything. Returns the last manifest, the
    /// most packs there were, the most slots a save stored beyond its own, and all of those.
    fn append(saves: u32, per_save: u32) -> (RootManifest, usize, usize, usize) {
        let mut rng = StdRng::seed_from_u64(3);
        let slots = saves * per_save;
        let mut manifest = RootManifest::next(&base(), slots, None, None, &[]).unwrap();
        let (mut most_packs, mut most, mut all) = (0, 0, 0);
        for n in 0..saves {
            let touched: Vec<u32> = (n * per_save..(n + 1) * per_save).collect();
            let (next, extra) = save(&mut rng, Some(&manifest), slots, &touched, 0.0);
            (most, all) = (most.max(extra), all + extra);
            manifest = next;
            most_packs = most_packs.max(manifest.packs.len());
        }
        assert_eq!(manifest.chunks().count(), slots as usize);
        (manifest, most_packs, most, all)
    }

    #[test]
    fn small_packs_are_folded_with_packs_of_their_size() {
        // A slot per save: a chunk is folded a few times on its way into a pack of some size.
        let (_, packs, most, all) = append(6000, 1);
        assert!(packs <= FOLD_FROM + 1, "{packs} packs");
        assert!(most <= FOLDED_SLOTS, "{most}");
        assert!(all <= 6000 * 3, "{all} slots folded for 6,000 saved");
        // Saves that are no small packs themselves are not folded over and over either.
        let (_, packs, most, all) = append(600, 60);
        assert!(packs <= FOLD_FROM * 2, "{packs} packs");
        assert!(most <= FOLDED_SLOTS, "{most}");
        assert!(all <= 600 * 60 * 2, "{all} slots folded for 36,000 saved");
        assert_eq!(packs_to_fold(&[1, 300, 300, 300]), None);
        assert_eq!(packs_to_fold(&[1, 100, 100, 100]), Some(1..3));
        assert_eq!(packs_to_fold(&[1, 1, 1, 3, 100]), Some(0..4));
        assert_eq!(packs_to_fold(&[2; 20]), Some(0..8));
        assert_eq!(packs_to_fold(&[128, 128, 1000]), Some(0..2));
        assert_eq!(packs_to_fold(&[128, 129, 1000]), None);
    }

    #[test]
    fn at_the_limit_a_save_folds_the_smallest_pack_if_nothing_small_is_left() {
        let mut rng = StdRng::seed_from_u64(7);
        let slots = MAX_PACKS as u32 * 300;
        let mut manifest = RootManifest::next(&base(), slots, None, None, &[]).unwrap();
        for n in 0..MAX_PACKS as u32 {
            let touched: Vec<u32> = (n * 300..(n + 1) * 300).collect();
            manifest = save(&mut rng, Some(&manifest), slots, &touched, 0.0).0;
        }
        // Packs of 300 slots are too large to fold, so they filled the table.
        assert_eq!(manifest.packs.len(), MAX_PACKS);
        let (next, extra) = save(&mut rng, Some(&manifest), slots, &[5], 0.0);
        assert_eq!((next.packs.len(), extra), (MAX_PACKS, 299));
        // A save that leaves a pack without use needs no other place.
        let whole: Vec<u32> = (300..600).collect();
        let (next, extra) = save(&mut rng, Some(&manifest), slots, &whole, 0.0);
        assert_eq!((next.packs.len(), extra), (MAX_PACKS, 0));
    }

    /// Random use for a long time: the space stays within about twice what is in use, the packs
    /// within their number, and no save stores much more than it has to.
    #[test]
    fn dead_data_packs_and_the_work_of_a_save_stay_bounded_in_random_use() {
        for (seed, slots, hot, per_save) in [
            (10, 2000u32, 2000u32, 20usize),
            (11, 2000, 50, 20),
            (12, 4000, 400, 200),
            (13, 300, 300, 1),
            (14, 4000, 4000, 1),
        ] {
            let mut rng = StdRng::seed_from_u64(seed);
            let all: Vec<u32> = (0..slots).collect();
            let (mut manifest, _) = save(&mut rng, None, slots, &all, 0.1);
            let mut worst = 0f64;
            for n in 0..500 {
                let touched = if n % 150 == 149 {
                    touch(&mut rng, 0, slots, slots as usize / 2)
                } else {
                    touch(&mut rng, 0, hot, per_save)
                };
                let (next, extra) = save(&mut rng, Some(&manifest), slots, &touched, 0.1);
                let most = touched.len().max(MIN_MOVED_SLOTS) + FOLDED_SLOTS;
                assert!(extra <= most, "seed {seed}: {extra} slots");
                manifest = next;
                assert!(manifest.packs.len() <= FOLD_FROM * 2);
                let (live, stored) = live_and_stored(&manifest);
                worst = worst.max(stored as f64 / live.max(1) as f64);
            }
            let (live, stored) = live_and_stored(&manifest);
            assert!(stored as f64 <= 2.2 * live as f64, "seed {seed}: {stored} for {live}");
            assert!(worst < 3.0, "seed {seed}: {worst}");
        }
    }

    #[test]
    fn an_emptied_or_all_zero_disk_has_nothing_to_move() {
        let mut rng = StdRng::seed_from_u64(4);
        let zero = RootManifest {
            base: base(),
            packs: Vec::new(),
            slots: vec![Slot::Zero; MAX_SLOTS / 1024],
        };
        assert_eq!(plan(&zero, &[3]), planned(&[3], &[]));
        let all: Vec<u32> = (0..50).collect();
        let (first, _) = save(&mut rng, None, 50, &all, 0.0);
        assert_eq!(plan(&first, &all), planned(&all, &[]));
    }
}
