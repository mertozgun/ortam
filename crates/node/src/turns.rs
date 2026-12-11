//! One at a time, in the order asked for, those of the first class before the others: who reads a
//! whole disk to compare it (ADR 0025, point 7: "one such read at a time, a Stop's first").

use crate::save_clock::Moved;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

/// The queue.
#[derive(Clone, Default)]
pub struct Turns(Arc<Mutex<Queue>>);

/// Who asked for a turn, and what it moves once it has it.
type Asked = (oneshot::Sender<Turn>, Moved);

#[derive(Default)]
struct Queue {
    /// What the holder of the turn moves: a save that waits for the turn goes on while it does.
    holder: Option<Moved>,
    first: VecDeque<Asked>,
    others: VecDeque<Asked>,
}

/// Held for as long as the turn lasts.
pub struct Turn(Option<Turns>);

impl Turns {
    /// When the holder of the turn last moved (`save_clock::now_ms`); 0 while nobody has it.
    pub fn went_on(&self) -> u64 {
        self.0.lock().unwrap().holder.as_ref().map_or(0, Moved::last_ms)
    }

    /// The turn, for one who moves `moved` while it has it.
    pub async fn turn(&self, first: bool, moved: Moved) -> Turn {
        let waiting = {
            let mut queue = self.0.lock().unwrap();
            if queue.holder.is_none() {
                queue.holder = Some(moved);
                return Turn(Some(self.clone()));
            }
            let (give, take) = oneshot::channel();
            if first { queue.first.push_back((give, moved)) } else { queue.others.push_back((give, moved)) }
            take
        };
        waiting.await.expect("a turn is handed on, never dropped")
    }

    fn hand_on(&self) {
        let mut queue = self.0.lock().unwrap();
        loop {
            let Some((next, moved)) = queue.first.pop_front().or_else(|| queue.others.pop_front()) else {
                queue.holder = None;
                return;
            };
            queue.holder = Some(moved);
            // One who stopped waiting gives it back at once.
            match next.send(Turn(Some(self.clone()))) {
                Ok(()) => return,
                Err(mut unwanted) => unwanted.0 = None,
            }
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(turns) = self.0.take() {
            turns.hand_on();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn one_at_a_time_and_the_first_class_first() {
        let turns = Turns::default();
        let held = turns.turn(false, Moved::default()).await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        for (name, first) in [("other 1", false), ("gives up", true), ("first 1", true), ("other 2", false), ("first 2", true)] {
            let (turns, order) = (turns.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let turn = turns.turn(first, Moved::default()).await;
                order.lock().unwrap().push(name);
                tokio::time::sleep(Duration::from_millis(5)).await;
                drop(turn);
            }));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        waiting.remove(1).abort();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(order.lock().unwrap().is_empty());
        drop(held);
        for task in waiting {
            task.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), ["first 1", "first 2", "other 1", "other 2"]);
        // Free again.
        drop(turns.turn(false, Moved::default()).await);
    }

    /// Those who wait for the turn look at what its holder moves: the one who has it now, not one
    /// who had it before or waits for it.
    #[tokio::test]
    async fn the_turn_tells_when_its_holder_last_moved() {
        let turns = Turns::default();
        assert_eq!(turns.went_on(), 0, "nobody has it");
        let (first, second) = (Moved::default(), Moved::default());
        let held = turns.turn(false, first.clone()).await;
        std::thread::sleep(Duration::from_millis(5));
        first.add(1);
        assert_eq!(turns.went_on(), first.last_ms());
        let next = tokio::spawn({
            let (turns, second) = (turns.clone(), second.clone());
            async move { turns.turn(false, second).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        std::thread::sleep(Duration::from_millis(5));
        second.add(1);
        assert_eq!(turns.went_on(), first.last_ms(), "who waits for it does not count");
        drop(held);
        let next = next.await.unwrap();
        std::thread::sleep(Duration::from_millis(5));
        first.add(1);
        assert_eq!(turns.went_on(), second.last_ms(), "the turn was handed on");
        drop(next);
        assert_eq!(turns.went_on(), 0, "free again");
    }
}
