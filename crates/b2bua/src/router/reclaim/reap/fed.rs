//! Work fed to a bounded number of slots: an item is started as a slot comes
//! free, so the items behind it cost nothing while they wait, whatever their
//! number. One that finds its start held by another task waits for it out of
//! the slots, polled with the others until it is let go: such items never keep
//! the next ones from a slot.

use std::collections::VecDeque;
use std::future::Future;

use futures_util::stream::{FuturesUnordered, StreamExt};

/// The items looked at between two polls of the work in hand.
const BATCH: usize = 16;

/// What an item comes to as it is started.
pub(super) enum Start<R, W> {
    /// It runs in the slot.
    Runs(R),
    /// It waits out of the slots, and is started again unless its wait ends it.
    Waits(W),
}

/// Run `items` to their end, at most `slots` at a time, each as `start` states.
pub(super) async fn run<T, R, W>(items: Vec<T>, slots: usize, start: impl Fn(T) -> Start<R, W>)
where
    R: Future<Output = ()>,
    W: Future<Output = Option<T>>,
{
    let mut left = VecDeque::from(items);
    let mut running = FuturesUnordered::new();
    let mut waiting = FuturesUnordered::new();
    loop {
        for _ in 0..BATCH {
            if running.len() >= slots {
                break;
            }
            let Some(item) = left.pop_front() else { break };
            match start(item) {
                Start::Runs(run) => running.push(run),
                Start::Waits(wait) => waiting.push(wait),
            }
        }
        let feeds = running.len() < slots && !left.is_empty();
        tokio::task::coop::consume_budget().await;
        tokio::select! {
            biased;
            Some(again) = waiting.next() => {
                if let Some(item) = again {
                    left.push_front(item);
                }
            }
            Some(()) = running.next() => {}
            () = shared_loop::yield_now(), if feeds => {}
            else => return,
        }
    }
}

#[cfg(test)]
mod tests;
