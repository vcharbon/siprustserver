//! What a relay counted, read by sample ([`Sampled`]): a reading costs each media
//! owner one pass over its sessions, so a monitor reads the last one taken, and
//! its own rate costs the relay nothing.

use std::time::Duration;

use media_relay::{InterfaceStatus, RelayHandle, RelayStatus};
use media_relay_core::{RelayConfig, SideCounters};
use shared_loop::AbortOnDrop;
use tokio::sync::watch;

use crate::supervised::{Running, SupervisedRelay};

/// What a relay counted at one reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figures {
    pub status: RelayStatus,
    pub interfaces: Vec<InterfaceStatus>,
}

impl Figures {
    /// Those of a relay of `config` that served nothing yet.
    pub fn of(config: &RelayConfig) -> Self {
        let interfaces = config.interfaces().map(|interface| InterfaceStatus {
            name: interface.name().to_owned(),
            pairs: usize::from(interface.pairs()),
            free_pairs: usize::from(interface.pairs()),
            counters: SideCounters::default(),
        });
        Self { status: RelayStatus::default(), interfaces: interfaces.collect() }
    }

    /// Those of `relay` now; `None` once it ended.
    async fn read(relay: &RelayHandle) -> Option<Self> {
        let status = relay.status().await.ok()?;
        Some(Self { status, interfaces: relay.interfaces().await.ok()? })
    }
}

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
    /// The figures of whichever run of this relay serves, read at once and then
    /// `every` so long, `first` until the first reading. Those of a run that ended
    /// stay until the next is read.
    pub fn sampled(&self, every: Duration, first: Figures) -> Sampled {
        let (samples, last) = watch::channel(first);
        let sampling = tokio::spawn(shared_loop::run(sample(self.runs(), every, samples)));
        Sampled { last, _sampling: AbortOnDrop(sampling) }
    }
}

async fn sample(runs: Running, every: Duration, samples: watch::Sender<Figures>) {
    loop {
        let running = runs.borrow().clone();
        if let Some(relay) = running {
            if let Some(figures) = Figures::read(&relay).await {
                samples.send_replace(figures);
            }
        }
        tokio::time::sleep(every).await;
    }
}
