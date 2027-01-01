use std::cell::Cell;
use std::future::poll_fn;
use std::pin::pin;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::Mutex;

use super::*;

const SLOTS: usize = 16;

/// `work`, each of its polls counted on `polls`.
async fn counted<F: Future>(polls: Rc<Cell<usize>>, work: F) -> F::Output {
    let mut work = pin!(work);
    poll_fn(|cx| {
        polls.set(polls.get() + 1);
        work.as_mut().poll(cx)
    })
    .await
}

/// Work that waits as an ending does: for a lock, then for its time.
async fn an_ending(running: Rc<Cell<usize>>) {
    let lock = Mutex::new(());
    running.set(running.get() + 1);
    assert!(running.get() <= SLOTS, "{} at a time", running.get());
    for _ in 0..4 {
        drop(lock.lock().await);
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    running.set(running.get() - 1);
}

/// Run `free` items and `held` others, each behind a lock another task holds
/// for a second: the polls they all took. The free ones are done before any
/// held one is let go.
async fn polls_of(free: usize, held: usize) -> usize {
    let polls = Rc::new(Cell::new(0));
    let (running, done) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
    let locks: Vec<Mutex<()>> = (0..held).map(|_| Mutex::new(())).collect();
    let mut turns: Vec<_> = locks.iter().map(|lock| lock.try_lock().unwrap()).collect();
    let items: Vec<usize> = (0..held + free).collect();
    let work = run(items, SLOTS, |nth| match locks.get(nth).filter(|l| l.try_lock().is_err()) {
        Some(lock) => Start::Waits(counted(polls.clone(), async move {
            drop(lock.lock().await);
            Some(nth)
        })),
        _ => {
            let (running, done) = (running.clone(), done.clone());
            Start::Runs(counted(polls.clone(), async move {
                an_ending(running).await;
                done.set(done.get() + 1);
            }))
        }
    });
    let release = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(done.get(), free, "what waits keeps nothing from its slot");
        while let Some(turn) = turns.pop() {
            drop(turn);
        }
    };
    tokio::join!(work, release);
    assert_eq!(done.get(), free + held, "each runs once");
    polls.get()
}

#[tokio::test(start_paused = true)]
async fn the_polls_of_a_pass_are_in_proportion_to_its_items() {
    for (free, held) in [(500, 0), (5_000, 0), (500, 500), (500, 5_000)] {
        let polls = polls_of(free, held).await;
        let most = 5 * (free + held);
        assert!(polls <= most, "{polls} polls of {free} items and {held} held");
    }
}
