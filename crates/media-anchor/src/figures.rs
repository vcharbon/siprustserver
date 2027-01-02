//! What a relay counted ([`Figures`]), one run of it after another.

use media_relay::{InterfaceStatus, LastCounts, RelayHandle, RelayStatus};
use media_relay_core::{Flow, RelayConfig, RelayCounters, SideCounters, Unseals};

/// What a relay counted up to one reading, and what it held then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figures {
    pub status: RelayStatus,
    pub interfaces: Vec<InterfaceStatus>,
}

impl From<LastCounts> for Figures {
    fn from(LastCounts { status, interfaces }: LastCounts) -> Self {
        Self { status, interfaces }
    }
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
        Self { status: RelayStatus::default(), interfaces: interfaces.collect() }.held_nothing()
    }

    /// Those of `relay` now; `None` once it ended.
    pub(crate) async fn read(relay: &RelayHandle) -> Option<Self> {
        let status = relay.status().await.ok()?;
        Some(Self { status, interfaces: relay.interfaces().await.ok()? })
    }

    /// These of a relay that holds nothing any more.
    pub(crate) fn held_nothing(mut self) -> Self {
        self.interfaces.iter_mut().for_each(|on| on.free_pairs = on.pairs);
        let free_pairs = self.interfaces.iter().map(|on| on.pairs).sum();
        let counters = &mut self.status.counters;
        *counters = RelayCounters { sessions: 0, free_pairs, ..*counters };
        self
    }

    /// `next` counted after these, which are of runs over: what is held is `next`'s.
    pub(crate) fn then(&self, next: &Self) -> Self {
        self.each(next, u64::saturating_add)
    }

    /// The higher of each counter, here and in `later`, of one run: what is held is
    /// `later`'s.
    pub(crate) fn no_lower(&self, later: &Self) -> Self {
        self.each(later, u64::max)
    }

    fn each(&self, other: &Self, of: fn(u64, u64) -> u64) -> Self {
        let interfaces = self.interfaces.iter().zip(&other.interfaces);
        let interfaces = interfaces.map(|(ours, on)| InterfaceStatus {
            counters: side(&ours.counters, &on.counters, of),
            ..on.clone()
        });
        let status = status(&self.status, &other.status, of);
        Self { status, interfaces: interfaces.collect() }
    }
}

fn status(a: &RelayStatus, b: &RelayStatus, of: fn(u64, u64) -> u64) -> RelayStatus {
    let RelayCounters { dropped_unknown_port, sessions, free_pairs } = b.counters;
    let dropped_unknown_port = of(a.counters.dropped_unknown_port, dropped_unknown_port);
    RelayStatus {
        counters: RelayCounters { dropped_unknown_port, sessions, free_pairs },
        send_errors: of(a.send_errors, b.send_errors),
        stale_arrivals: of(a.stale_arrivals, b.stale_arrivals),
        overflowed: of(a.overflowed, b.overflowed),
        panics: of(a.panics, b.panics),
        notices_dropped: of(a.notices_dropped, b.notices_dropped),
        opened: of(a.opened, b.opened),
        released: of(a.released, b.released),
        gone: of(a.gone, b.gone),
    }
}

fn side(a: &SideCounters, b: &SideCounters, of: fn(u64, u64) -> u64) -> SideCounters {
    let flow =
        |a: Flow, b: Flow| Flow { packets: of(a.packets, b.packets), bytes: of(a.bytes, b.bytes) };
    SideCounters {
        received: flow(a.received, b.received),
        received_rtcp: flow(a.received_rtcp, b.received_rtcp),
        sent: flow(a.sent, b.sent),
        sent_rtcp: flow(a.sent_rtcp, b.sent_rtcp),
        dropped_strict_source: of(a.dropped_strict_source, b.dropped_strict_source),
        dropped_not_stated: of(a.dropped_not_stated, b.dropped_not_stated),
        dropped_no_destination: of(a.dropped_no_destination, b.dropped_no_destination),
        dropped_withheld: of(a.dropped_withheld, b.dropped_withheld),
        dropped_malformed: of(a.dropped_malformed, b.dropped_malformed),
        dropped_not_authentic: of(a.dropped_not_authentic, b.dropped_not_authentic),
        dropped_replayed: of(a.dropped_replayed, b.dropped_replayed),
        dropped_key_spent: of(a.dropped_key_spent, b.dropped_key_spent),
        unsealed: Unseals {
            withdrawn: of(a.unsealed.withdrawn, b.unsealed.withdrawn),
            malformed: of(a.unsealed.malformed, b.unsealed.malformed),
            repeated: of(a.unsealed.repeated, b.unsealed.repeated),
            unconfirmed: of(a.unsealed.unconfirmed, b.unsealed.unconfirmed),
            key_spent: of(a.unsealed.key_spent, b.unsealed.key_spent),
        },
    }
}

#[cfg(test)]
mod tests;
