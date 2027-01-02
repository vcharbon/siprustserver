//! What a relay counted, read by sample ([`Sampled`]): a reading costs each media
//! owner one pass over its sessions, so a monitor reads the last one taken, and
//! its own rate costs the relay nothing.

use std::time::Duration;

use shared_loop::AbortOnDrop;
use tokio::sync::watch;

use crate::figures::Figures;
use crate::supervised::{Running, SupervisedRelay};

/// The last reading of a relay's figures, taken as long as this is held.
pub struct Sampled {
    last: watch::Receiver<Figures>,
    _sampling: AbortOnDrop,
}

impl Sampled {
    /// The last figures read.
    pub fn last(&self) -> watch::Ref<'_, Figures> {
        self.last.borrow()
    }
}

impl SupervisedRelay {
    /// The figures of this relay over its runs, `none` being those of one that served
    /// nothing: read at once, `every` so long and as a run ends. No counter falls: a
    /// run's go on from those of the runs before, as each left them
    /// ([`media_relay::LastCounts`]) or, where it left less or nothing, as last read.
    /// What is held is the run's that serves, and nothing while none does.
    pub fn sampled(&self, every: Duration, none: Figures) -> Sampled {
        let (samples, last) = watch::channel(none.clone());
        let sampling = tokio::spawn(shared_loop::run(sample(self.runs(), every, none, samples)));
        Sampled { last, _sampling: AbortOnDrop(sampling) }
    }
}

async fn sample(
    mut runs: Running,
    every: Duration,
    none: Figures,
    samples: watch::Sender<Figures>,
) {
    let mut over = none.clone();
    loop {
        let run = runs.borrow_and_update().clone();
        let Some(relay) = run else {
            if runs.changed().await.is_err() {
                return;
            }
            continue;
        };
        let mut read = none.clone();
        let supervised = loop {
            if let Some(figures) = Figures::read(&relay).await {
                samples.send_replace(over.then(&figures));
                read = figures;
            }
            tokio::select! {
                biased;
                changed = runs.changed() => break changed.is_ok(),
                () = tokio::time::sleep(every) => {}
            }
        };
        if let Some(last) = relay.last_counts() {
            read = read.no_lower(&last.clone().into());
        }
        over = over.then(&read).held_nothing();
        samples.send_replace(over.clone());
        if !supervised {
            return;
        }
    }
}
