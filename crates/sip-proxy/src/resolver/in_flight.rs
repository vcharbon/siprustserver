//! The name lookups running in a forwarder, each with the packets that wait on it and whom it
//! counts against until it returns, past its bound included. One call takes no more than its
//! share of them ([`ResolverConfig::max_per_call`]), nor of the wait on one name
//! ([`ResolverConfig::max_waiting_per_call`]).

use std::collections::HashMap;

use super::{Join, OnSent, ResolverConfig};

/// A call, as the hash of its name.
pub(super) type Call = u64;

/// Whom a running lookup counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Holder {
    /// The call whose packet opened it, for a name with no address yet, and the lookups new
    /// names are given ([`ResolverConfig::max_in_flight`]).
    NewName(Call),
    /// The one call that uses the name being refreshed.
    RefreshFor(Call),
    /// Nobody: the refresh of a name several calls use, or of a pinned one.
    Refresh,
}

impl Holder {
    fn call(self) -> Option<Call> {
        match self {
            Self::NewName(call) | Self::RefreshFor(call) => Some(call),
            Self::Refresh => None,
        }
    }
}

/// A packet of `call` to a name, told where it leaves for by `on_sent`.
#[derive(Clone, Copy)]
pub(super) struct Packet<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) call: Call,
    pub(super) on_sent: Option<&'a OnSent>,
}

/// A packet waiting on its name's resolve.
pub(super) struct Waiting {
    pub(super) bytes: Vec<u8>,
    pub(super) on_sent: Option<OnSent>,
    call: Call,
}

impl From<Packet<'_>> for Waiting {
    fn from(packet: Packet<'_>) -> Self {
        let Packet { bytes, call, on_sent } = packet;
        Self { bytes: bytes.to_vec(), on_sent: on_sent.cloned(), call }
    }
}

struct Lookup {
    holder: Holder,
    /// In arrival order; `None` once the lookup passed its bound, when no packet waits on it
    /// any more.
    waiting: Option<Vec<Waiting>>,
}

/// The running lookups by name, one per name, with how many count against the new names and
/// against each call: a call is known only while a lookup it holds runs.
#[derive(Default)]
pub(super) struct InFlight {
    lookups: HashMap<String, Lookup>,
    new_names: usize,
    by_call: HashMap<Call, usize>,
}

impl InFlight {
    pub(super) fn is_running(&self, name: &str) -> bool {
        self.lookups.contains_key(name)
    }

    /// `packet` waits on the lookup of `name`, or opens it, as `cfg` allows.
    pub(super) fn join(&mut self, name: &str, packet: Packet<'_>, cfg: &ResolverConfig) -> Join {
        let Some(running) = self.lookups.get_mut(name) else {
            let holder = Holder::NewName(packet.call);
            if self.is_past_share(holder, cfg) {
                return Join::PastShare;
            }
            if self.new_names >= cfg.max_in_flight {
                return Join::Refused;
            }
            self.claim(name, holder, vec![packet.into()]);
            return Join::Claimed;
        };
        let Some(waiting) = &mut running.waiting else { return Join::Refused };
        if waiting.iter().filter(|w| w.call == packet.call).count() >= cfg.max_waiting_per_call {
            return Join::PastShare;
        }
        if waiting.len() >= cfg.max_waiting_per_name {
            return Join::Refused;
        }
        waiting.push(packet.into());
        Join::Waiting
    }

    /// The refresh of `name` runs, counted against `holder`: `false` where a lookup of it runs
    /// already or the call it counts against holds its share.
    pub(super) fn refresh(&mut self, name: &str, holder: Holder, cfg: &ResolverConfig) -> bool {
        if self.is_running(name) || self.is_past_share(holder, cfg) {
            return false;
        }
        self.claim(name, holder, Vec::new());
        true
    }

    fn is_past_share(&self, holder: Holder, cfg: &ResolverConfig) -> bool {
        let held = holder.call().and_then(|call| self.by_call.get(&call));
        held.is_some_and(|held| *held >= cfg.max_per_call)
    }

    fn claim(&mut self, name: &str, holder: Holder, waiting: Vec<Waiting>) {
        if let Some(call) = holder.call() {
            let held = self.by_call.entry(call).or_default();
            *held = held.saturating_add(1);
        }
        if matches!(holder, Holder::NewName(_)) {
            self.new_names = self.new_names.saturating_add(1);
        }
        self.lookups.insert(name.to_string(), Lookup { holder, waiting: Some(waiting) });
    }

    /// The packets waiting on `name`, which go on their way; others may join meanwhile.
    pub(super) fn take_waiting(&mut self, name: &str) -> Vec<Waiting> {
        let running = self.lookups.get_mut(name);
        running.and_then(|lookup| lookup.waiting.as_mut()).map(std::mem::take).unwrap_or_default()
    }

    /// The packets waiting on `name`, whose lookup passed its bound: none joins them from now
    /// on.
    pub(super) fn close(&mut self, name: &str) -> Vec<Waiting> {
        let running = self.lookups.get_mut(name);
        running.and_then(|lookup| lookup.waiting.take()).unwrap_or_default()
    }

    /// The lookup of `name` returned: it counts against nobody any more. The packets that
    /// still wait on it, whom nothing else answers.
    pub(super) fn returned(&mut self, name: &str) -> Vec<Waiting> {
        let Some(Lookup { holder, waiting }) = self.lookups.remove(name) else {
            return Vec::new();
        };
        self.discharge(holder);
        waiting.unwrap_or_default()
    }

    fn discharge(&mut self, holder: Holder) {
        if matches!(holder, Holder::NewName(_)) {
            self.new_names = self.new_names.saturating_sub(1);
        }
        let Some(call) = holder.call() else { return };
        match self.by_call.get_mut(&call) {
            Some(held) if *held > 1 => *held -= 1,
            _ => drop(self.by_call.remove(&call)),
        }
    }
}
