//! One at a time, in the order asked for, those of the first class before the others: who reads a
//! whole disk to compare it (ADR 0025, point 7: "one such read at a time, a Stop's first").

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

#[derive(Clone, Default)]
pub struct Turns(Arc<Mutex<Queue>>);

#[derive(Default)]
struct Queue {
    busy: bool,
    first: VecDeque<oneshot::Sender<Turn>>,
    others: VecDeque<oneshot::Sender<Turn>>,
}

/// Held for as long as the turn lasts.
pub struct Turn(Option<Turns>);

impl Turns {
    pub async fn turn(&self, first: bool) -> Turn {
        let waiting = {
            let mut queue = self.0.lock().unwrap();
            if !queue.busy {
                queue.busy = true;
                return Turn(Some(self.clone()));
            }
            let (give, take) = oneshot::channel();
            if first { queue.first.push_back(give) } else { queue.others.push_back(give) }
            take
        };
        waiting.await.expect("a turn is handed on, never dropped")
    }

    fn hand_on(&self) {
        let mut queue = self.0.lock().unwrap();
        loop {
            let Some(next) = queue.first.pop_front().or_else(|| queue.others.pop_front()) else {
                queue.busy = false;
                return;
            };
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
        let held = turns.turn(false).await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        for (name, first) in [("other 1", false), ("gives up", true), ("first 1", true), ("other 2", false), ("first 2", true)] {
            let (turns, order) = (turns.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let turn = turns.turn(first).await;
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
        drop(turns.turn(false).await);
    }
}
