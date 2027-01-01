//! A call's [`MuxNetwork`]: its construction over the shared [`MuxCore`],
//! what watches its endpoints (round trips, the tally, the wire and copy
//! taps) and its endpoints' open transactions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scenario_harness::SystemSides;

use super::super::retransmit::CallTxns;
use super::super::rtt::RttSink;
use super::super::tally::CallTally;
use super::super::taps::{CopyTap, WireTap};
use super::super::{routing, CallGate, CallRouting, MuxCore, TargetedDrop, RELEASE_HOLD};
use super::MuxNetwork;

/// How a call's binds were answered on its keys: granted on some socket (a
/// slot made with them), refused on some (cooling, or another call's).
#[derive(Default)]
pub(crate) struct KeyBind {
    pub(crate) granted: AtomicBool,
    pub(crate) refused: AtomicBool,
}

impl MuxNetwork {
    /// Release the call's keys, its token and each further key, as the call
    /// ends and before its endpoints drop: once they dropped, the keys are
    /// free to the next bind. `clean`: the call ended with no leg outstanding
    /// at the system (every leg's exchanges completed), so it cools none of
    /// them, and a cooling another release started on one of them lasts to
    /// its deadline. Otherwise each key cools for
    /// [`RELEASE_HOLD`] from now, under one deadline: a
    /// bind claiming one meanwhile is refused `HeldBack`, so a new leg the
    /// system dials late for this call reaches no later call. A call refused
    /// its keys and never granted them cools none: they are another call's.
    pub fn release_keys(&self, clean: bool) {
        if !clean {
            self.cool_keys(RELEASE_HOLD);
        }
    }

    /// [`release_keys`](Self::release_keys) of a call that ended with nothing
    /// outstanding but late copies, which its user awaits no longer than
    /// `hold`: each key cools for it.
    pub fn cool_keys(&self, hold: Duration) {
        let refused = self.key_bind.refused.load(Ordering::Relaxed);
        if refused && !self.key_bind.granted.load(Ordering::Relaxed) {
            return;
        }
        let keys = std::iter::once(&self.token).chain(&self.keys).map(String::as_str);
        self.core.cool(keys, hold);
    }

    /// Bind every endpoint at an address the mux defines none at on `others`
    /// instead of refusing it: a call whose called parties share the mux's
    /// sockets while its other endpoints (its callers, its media) hold
    /// sockets of their own. Such an endpoint is `others`' alone: the mux
    /// neither routes, registers nor answers for it.
    pub fn with_others(mut self, others: Arc<dyn sip_net::SignalingNetwork>) -> Self {
        self.others = Some(others);
        self
    }

    /// Duplicate and hold back the datagrams this network's endpoints send
    /// ([`NetFaults`](crate::NetFaults)).
    pub fn with_faults(mut self, faults: crate::NetFaults) -> Self {
        self.faults = faults;
        self
    }

    /// Lose the first copy of the message `loss` names, on its leg.
    pub fn with_named_loss(mut self, loss: Option<sip_net_testkit::NamedLoss>) -> Self {
        self.named_loss = loss;
        self
    }

    /// Measure the SIP round trips of every endpoint bound on this network
    /// into `sink`.
    pub fn with_rtt_sink(mut self, sink: RttSink) -> Self {
        self.rtt_sink = Some(sink);
        self
    }

    /// Tally every datagram this network's endpoints send, re-send or have
    /// delivered into `tally`.
    pub fn with_tally(mut self, tally: Arc<CallTally>) -> Self {
        self.tally = Some(tally);
        self
    }

    /// Hand every datagram this network's endpoints send or receive to `tap`.
    pub fn with_wire_tap(mut self, tap: WireTap) -> Self {
        self.wire_tap = Some(tap);
        self
    }

    /// Hand every copy this network's endpoints send or take to `tap`, with
    /// its fate ([`CopyTap`]).
    pub fn with_copy_tap(mut self, tap: Arc<dyn CopyTap>) -> Self {
        self.copy_tap = Some(tap);
        self
    }

    /// The parties bound so far that are echo peers
    /// ([`NetFaults::echo_rate`](crate::NetFaults)), by lane label: their
    /// repeats are their own deviation, never the SUT's.
    pub fn echo_parties(&self) -> Vec<String> {
        self.echo_parties.lock().unwrap().clone()
    }

    /// Whether an exchange of this call's endpoints still awaits the SUT: a
    /// client transaction its final, or a 2xx of theirs its ACK. Never
    /// without the engine.
    pub fn awaits_peer(&self) -> bool {
        self.engines.lock().unwrap().iter().any(|txns| txns.awaits_peer())
    }

    /// Park until every exchange of this call's endpoints awaiting the SUT
    /// has ended (a client transaction's final or Timer B/F, a 2xx's ACK or
    /// its give-up), retransmitting meanwhile:
    /// what a failed call waits for before its endpoints drop, so its
    /// teardown CANCEL or BYE survives a loss, and what a call whose in-dialog
    /// request awaits its final waits for. Immediate without the engine.
    pub async fn peer_settled(&self) {
        let engines: Vec<Arc<CallTxns>> = self.engines.lock().unwrap().clone();
        for txns in engines {
            txns.peer_settled().await;
        }
    }

    /// The next per-endpoint loss RNG seed (golden-ratio stride so alice/bob/
    /// charlie of the same call get well-separated, non-zero seeds).
    pub(super) fn next_drop_seed(&self) -> u64 {
        self.drop_seed
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
            .wrapping_add(0x9E37_79B9_7F4A_7C15)
    }
}

impl MuxCore {
    /// The RFC audit of its calls reads the system at the addresses `sides` gives.
    pub(crate) fn at_sides(&self, sides: SystemSides) {
        let _ = self.sides.set(sides);
    }

    /// Where the system takes SIP from each party on connections; `None` over UDP alone.
    pub fn sides(&self) -> Option<SystemSides> {
        self.sides.get().cloned()
    }

    /// Build a per-call [`SignalingNetwork`](sip_net::SignalingNetwork) view
    /// from a [`CallRouting`] (the single call token + each callee leg's
    /// label + any same-socket picker).
    /// No simulated packet loss and no auto-retransmit.
    pub fn network(self: &Arc<Self>, routing: CallRouting) -> MuxNetwork {
        self.network_tuned(routing, 0.0, false, 0, None)
    }

    /// [`network`](Self::network) with per-call robustness knobs:
    /// - `drop_rate` (0 = off): each datagram this call's endpoints send/receive is
    ///   independently dropped, so a scenario is exercised against a lossy fabric.
    /// - `retransmit`: when set, the mux runs a per-call SIP transaction engine
    ///   that retransmits lost signaling on real timers (Timer A/E for requests,
    ///   Timer G 2xx-until-ACK for answers) and absorbs the resulting duplicates,
    ///   so a rare drop is recovered instead of failing the call.
    ///
    /// An endpoint on connections loses, holds and copies nothing, and its engine sends
    /// nothing again hop by hop.
    ///
    /// `seed` seeds each endpoint's loss RNG (derive it from the per-call id seed
    /// for reproducibility).
    /// `drop_nth` optionally adds the DETERMINISTIC targeted drop
    /// ([`TargetedDrop`]) on top of the probabilistic rate.
    pub fn network_tuned(
        self: &Arc<Self>,
        routing: CallRouting,
        drop_rate: f64,
        retransmit: bool,
        seed: u64,
        drop_nth: Option<TargetedDrop>,
    ) -> MuxNetwork {
        let dispense = dispense(routing.binds);
        MuxNetwork {
            core: self.clone(),
            owner: self.call_seq.fetch_add(1, Ordering::Relaxed),
            token: routing.token,
            keys: routing.keys,
            pending_for: routing.pending_for,
            dispense,
            pickers: routing.pickers,
            cursor: Mutex::new(HashMap::new()),
            key_bind: KeyBind::default(),
            gate: Arc::new(CallGate {
                open_from_bind: routing.open_from_bind,
                ..Default::default()
            }),
            drop_rate,
            retransmit,
            drop_seed: AtomicU64::new(seed | 1),
            drop_nth,
            named_loss: None,
            faults: Default::default(),
            rtt_sink: None,
            tally: None,
            wire_tap: None,
            copy_tap: None,
            engines: Mutex::new(Vec::new()),
            echo_parties: Mutex::new(Vec::new()),
            others: None,
        }
    }
}

/// The per-addr bind-order dispense queue: each `bind_udp(addr)` takes the
/// next declared entry for that addr, so several receivers (and, on a
/// shared-vantage socket, the caller too) share a socket; the driver binds
/// the agents in declaration order.
fn dispense(
    binds: Vec<(SocketAddr, routing::BindDecl)>,
) -> HashMap<SocketAddr, Vec<routing::BindDecl>> {
    let mut dispense: HashMap<SocketAddr, Vec<routing::BindDecl>> = HashMap::new();
    for (addr, decl) in binds {
        dispense.entry(addr).or_default().push(decl);
    }
    dispense
}
