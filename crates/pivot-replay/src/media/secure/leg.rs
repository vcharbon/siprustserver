//! The SRTP of one leg: what its messages settle, what its party states and
//! the contexts all its sockets share.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pivot_interpreter::{Carrier, Dir};
use scenario_harness::{Describes, Turn};
use sip_clock::Clock;
use sip_message::sniff;
use sip_net_testkit::Beneath;
use srtp::MasterKey;

use super::contexts::{Contexts, Moved};
use super::description::covered;
use super::description::{secured, Cover};
use super::endpoint::SecureEndpoint;
use super::exchange::{Exchange, Told};
use super::served::Served;
use super::taken::{fault_of, of_answer, of_offer, Settled, Stated};
use super::writer::Writer;
use super::{KeyFault, LegSrtp, SrtpFigures};

/// The SRTP of a leg while the run goes on. It has no `Debug`: it holds keys.
pub(in crate::media) struct Secured {
    clock: Clock,
    state: Mutex<State>,
}

/// Where each side last said it takes the leg's RTP, its keys settled.
#[derive(Debug, Clone, Copy, Default)]
struct Addresses {
    far: Option<SocketAddr>,
    /// The party's; `None` in it for the unspecified address, one it may move
    /// to as to any other.
    own: Option<Option<SocketAddr>>,
}

struct State {
    writer: Writer,
    exchange: Exchange,
    contexts: Contexts,
    at: Addresses,
    /// `at` as the latest offer found it.
    at_before: Addresses,
    served: Served,
    faults: Vec<KeyFault>,
}

impl Secured {
    pub(in crate::media) fn new(leg: &str, srtp: LegSrtp, clock: Clock) -> Arc<Self> {
        let state = State {
            writer: Writer::new(leg, srtp),
            exchange: Exchange::default(),
            contexts: Contexts::default(),
            at: Addresses::default(),
            at_before: Addresses::default(),
            served: Served::default(),
            faults: Vec::new(),
        };
        Arc::new(Self { clock, state: Mutex::new(state) })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What stands beneath the record of each of the leg's sockets.
    pub(in crate::media) fn beneath(self: &Arc<Self>) -> Beneath {
        let leg = self.clone();
        Arc::new(move |socket| Box::new(SecureEndpoint::new(leg.clone(), socket)))
    }

    /// A message crosses the leg: the keys its exchange settles are in force.
    pub(in crate::media) fn crosses(&self, dir: Dir, wire: &[u8]) {
        let now_ms = self.now_ms();
        self.state().crosses(dir, wire, now_ms);
    }

    /// `own`, which the party sends in a `carrier`, with its keys.
    pub(in crate::media) fn described(&self, carrier: Carrier<'_>, own: &str) -> String {
        let mut state = self.state();
        let answered = state.exchange.answered_by(Dir::Out, carrier).map(<[u8]>::to_vec);
        let turn = answered.as_deref().map_or(Turn::Offer, Turn::Answer);
        state.keyed(own, turn)
    }

    pub(super) fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.state().contexts.protect(plain)
    }

    pub(super) fn unprotect(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let now_ms = self.now_ms();
        self.state().contexts.unprotect(wire, now_ms)
    }

    pub(in crate::media) fn figures(&self) -> SrtpFigures {
        let state = self.state();
        let counts = state.contexts.counts.clone();
        SrtpFigures {
            suite: state.contexts.suite().map(|suite| suite.name().to_string()),
            own_keys: counts.own_keys,
            far_keys: counts.far_keys,
            protected: counts.protected,
            unprotected: counts.unprotected,
            refused: counts.refused,
            refused_rtcp: counts.refused_rtcp,
            unsent: counts.unsent,
            faults: state.faults.clone(),
            plain: counts.plain,
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }
}

impl State {
    fn keyed(&mut self, own: &str, turn: Turn<'_>) -> String {
        match turn {
            Turn::Offer => self.writer.offer(own),
            Turn::Answer(offer) => {
                let moved = Stated::of(offer).is_some_and(|offer| self.moved(&offer));
                self.writer.answer(own, offer, moved)
            }
        }
    }

    /// Whether `far` takes the leg's RTP elsewhere than it did.
    fn moved(&self, far: &Stated) -> bool {
        matches!((self.at.far, far.rtp), (Some(before), Some(now)) if before != now)
    }

    fn crosses(&mut self, dir: Dir, wire: &[u8], now_ms: u64) {
        let told = self.exchange.crosses(dir, wire);
        let is_request = sniff::req_method(wire).is_some();
        let answers_late = is_request && matches!(told, Some(Told::Answered { .. }));
        self.settles(told, dir);
        if self.exchange.accepts(dir, wire) || answers_late {
            self.writer.accepted();
            self.contexts.accepted();
            self.at_before = self.at;
        }
        if !self.exchange.awaits_final() {
            self.contexts.gives_up(now_ms);
        }
    }

    /// The offer refused is undone, whatever an early answer settled (RFC 3264
    /// §8).
    fn undo(&mut self, nth: u64) {
        self.served.undo(nth);
        self.writer.refused();
        self.contexts.undo();
        self.at = self.at_before;
    }

    fn settles(&mut self, told: Option<Told>, dir: Dir) {
        if let Some(Told::Offered(_)) = &told {
            self.contexts.offered();
            self.at_before = self.at;
        }
        match (told, dir) {
            (Some(Told::Offered(offer)), Dir::In) => {
                let (writer, offer) = (&self.writer, Stated::of(&offer));
                let drew = |key: &MasterKey| writer.drew(key);
                self.fault(offer.and_then(|offer| fault_of(&offer, writer.suites(), drew)));
            }
            (Some(Told::Answered { nth, offer, answer }), Dir::In) => {
                let (Some(own), Some(far)) = (Stated::of(&offer), Stated::of(&answer)) else {
                    return;
                };
                match of_answer(&own, &far, |key| self.writer.drew(key)) {
                    Some(Ok(settled)) => self.follow(&settled, (nth, &own, &far)),
                    Some(Err(fault)) => self.fault(Some(fault)),
                    None => {}
                }
            }
            (Some(Told::Answered { nth, offer, answer }), Dir::Out) => {
                let (Some(far), Some(own)) = (Stated::of(&offer), Stated::of(&answer)) else {
                    return;
                };
                if let Some(settled) = of_offer(&far, &own, self.writer.suites()) {
                    self.follow(&settled, (nth, &own, &far));
                }
            }
            (Some(Told::Refused { nth }), _) => self.undo(nth),
            (Some(Told::Offered(_)), Dir::Out) | (None, _) => {}
        }
    }

    /// The leg's `nth` offer and its answer, the party's description `own` and
    /// the system's `far`, settled on `settled`.
    fn follow(&mut self, settled: &Settled, (nth, own, far): (u64, &Stated, &Stated)) {
        let moved = Moved {
            own: self.at.own.is_some_and(|before| before != own.rtp),
            far: self.moved(far),
        };
        if let Ok(key) = settled.far.key(settled.suite) {
            if moved.far && self.served.had(nth, far.rtp, &key) {
                let detail = "the system takes its audio elsewhere under a key it had before";
                self.fault(Some(KeyFault::of("key-kept-on-move", detail)));
            }
            self.served.add(nth, far.rtp, key);
        }
        self.at = Addresses { far: far.rtp.or(self.at.far), own: Some(own.rtp) };
        if let Err(why) = self.contexts.follow(settled, moved) {
            self.fault(Some(KeyFault::of("unreadable-key", why.to_string())));
        }
    }

    fn fault(&mut self, fault: Option<KeyFault>) {
        self.faults.extend(fault.filter(|fault| !self.faults.contains(fault)));
    }
}

impl Describes for Secured {
    fn profiled(&self, own: &str) -> String {
        covered(own, |_, transport| {
            let transport = secured(transport)?.to_string();
            Some(Cover { transport, cryptos: Vec::new(), refused: false })
        })
    }

    fn keyed(&self, own: &str, turn: Turn<'_>) -> String {
        self.state().keyed(own, turn)
    }
}
