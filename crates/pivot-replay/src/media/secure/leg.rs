//! The SRTP of one leg: what its messages settle, what its party states and
//! the contexts all its sockets share.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pivot_interpreter::{Carrier, Dir};
use scenario_harness::{Describes, Turn};
use sip_clock::Clock;
use sip_net_testkit::Beneath;
use srtp::sdes::SdesError;
use srtp::MasterKey;

use super::contexts::Contexts;
use super::description::{covered, secured, Cover};
use super::dialogs::{Dialogs, Session};
use super::endpoint::SecureEndpoint;
use super::exchange::{negotiates, Answering, Asks, Crossed, DialogId, Exchange, Told};
use super::frames::Frames;
use super::in_force::{InForce, Served};
use super::taken::{fault_of, of_answer, of_offer, Settled, Stated};
use super::writer::{Held, Offer, Writer};
use super::{KeyFault, LegSrtp, SrtpFigures};

/// The SRTP of a leg while the run goes on. It has no `Debug`: it holds keys.
pub(in crate::media) struct Secured {
    clock: Clock,
    state: Mutex<State>,
}

struct State {
    writer: Writer,
    exchange: Exchange,
    dialogs: Dialogs<InForce>,
    contexts: Contexts,
    faults: Vec<KeyFault>,
}

impl Secured {
    pub(in crate::media) fn new(leg: &str, srtp: LegSrtp, clock: Clock) -> Arc<Self> {
        let state = State {
            writer: Writer::new(leg, srtp),
            exchange: Exchange::default(),
            dialogs: Dialogs::default(),
            contexts: Contexts::default(),
            faults: Vec::new(),
        };
        Arc::new(Self { clock, state: Mutex::new(state) })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What stands beneath the record of each of the leg's sockets, whose
    /// player sends a packet each `ptime_ms`.
    pub(in crate::media) fn beneath(self: &Arc<Self>, ptime_ms: u16) -> Beneath {
        self.state().contexts.plays(Frames::of(ptime_ms));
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
        self.state().described(carrier, own)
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
    fn described(&mut self, carrier: Carrier<'_>, own: &str) -> String {
        let Self { writer, exchange, dialogs, contexts, .. } = self;
        if let Some(answering) = exchange.answering(Dir::Out, carrier) {
            return answered(writer, &answering, own, (dialogs, exchange, contexts));
        }
        let repeated = exchange.repeated_by(Dir::Out, carrier);
        let session = repeated.and_then(|late| dialogs.answered_in(late.dialog, late.of));
        match session.and_then(Session::in_force) {
            Some(in_force) => writer.restated(own, in_force),
            None => self.keyed(own, Turn::Offer),
        }
    }

    fn keyed(&mut self, own: &str, turn: Turn<'_>) -> String {
        let Self { writer, exchange, dialogs, contexts, .. } = self;
        match turn {
            Turn::Offer => writer.offer(own, &held(dialogs.in_use(), dialogs, exchange, contexts)),
            Turn::Answer(offer) => match exchange.of_offer(Dir::Out, offer) {
                Some(answering) => answered(writer, &answering, own, (dialogs, exchange, contexts)),
                None => {
                    let held = held(dialogs.in_use(), dialogs, exchange, contexts);
                    let moved = has_moved(held.session, offer);
                    writer.answer(own, Offer { of: None, text: offer, moved }, &held)
                }
            },
        }
    }

    fn crosses(&mut self, dir: Dir, wire: &[u8], now_ms: u64) {
        let crossed = negotiates(wire).then(|| self.exchange.crosses(dir, wire)).flatten();
        let Some(crossed) = crossed else { return };
        let Crossed { dialog, told, asks, made_by } = crossed;
        match told {
            Some(Told::Offered { offer, .. }) if dir == Dir::In => self.takes(&offer),
            Some(Told::Answered { of, by, offer, answer }) => {
                self.settles(&dialog, ((of, by), made_by), (&offer, &answer), dir);
            }
            Some(Told::Offered { .. }) | None => {}
        }
        match asks {
            Some(Asks::Accepted(place)) => {
                self.dialogs.accepted(place, &dialog, made_by.is_some());
            }
            Some(Asks::Refused(place)) => self.dialogs.refused(place),
            None => {}
        }
        if let Some(used) = self.dialogs.in_use().and_then(Session::in_force) {
            self.contexts.serve(used, self.dialogs.heard(&self.exchange), now_ms);
        }
    }

    /// The system's `offer` is charged with what is wrong in it.
    fn takes(&mut self, offer: &[u8]) {
        let (writer, offer) = (&self.writer, Stated::of(offer));
        let drew = |key: &MasterKey| writer.drew(key);
        let fault = offer.and_then(|offer| fault_of(&offer, writer.suites(), drew));
        self.fault(fault);
    }

    /// The `answer`, sent in `dir`, to the `offer` at `of`, of the request at
    /// `by`, is what `dialog` has in force, but where the session is past it.
    fn settles(
        &mut self,
        dialog: &DialogId,
        ((of, by), made_by): ((u64, u64), Option<u64>),
        (offer, answer): (&[u8], &[u8]),
        dir: Dir,
    ) {
        let Some(session) = self.dialogs.answered(dialog, (of, by), made_by) else { return };
        let (Some(offer), Some(answer)) = (Stated::of(offer), Stated::of(answer)) else { return };
        let drew = |key: &MasterKey| self.writer.drew(key);
        let (settled, own, far) = match dir {
            Dir::In => (of_answer(&offer, &answer, drew), &offer, &answer),
            Dir::Out => (of_offer(&offer, &answer, self.writer.suites()).map(Ok), &answer, &offer),
        };
        let followed = match settled {
            Some(Ok(settled)) => {
                follow(&mut self.contexts, &self.writer, session, of, (settled, own.rtp, far.rtp))
            }
            Some(Err(fault)) => Err(fault),
            None => return,
        };
        match followed {
            Ok((in_force, fault)) => {
                self.dialogs.settles(dialog, in_force);
                self.fault(fault);
            }
            Err(fault) => self.fault(Some(fault)),
        }
    }

    fn fault(&mut self, fault: Option<KeyFault>) {
        self.faults.extend(fault.filter(|fault| !self.faults.contains(fault)));
    }
}

/// What the leg holds as a description is written in `session`.
fn held<'h>(
    session: Option<&'h Session<InForce>>,
    dialogs: &'h Dialogs<InForce>,
    exchange: &'h Exchange,
    contexts: &'h Contexts,
) -> Held<'h> {
    let in_force = dialogs.heard(exchange).map(|held| held.own.params.as_str()).collect();
    Held { session, in_force, contexts }
}

/// `own` as the party's answer to the offer `answering` is of.
fn answered(
    writer: &mut Writer,
    answering: &Answering<'_>,
    own: &str,
    (dialogs, exchange, contexts): (&Dialogs<InForce>, &Exchange, &Contexts),
) -> String {
    let Answering { of, dialog, offer } = *answering;
    let held = held(dialogs.answered_in(dialog, of), dialogs, exchange, contexts);
    let moved = has_moved(held.session, offer);
    writer.answer(own, Offer { of: Some(of), text: offer, moved }, &held)
}

/// Whether the system takes its RTP elsewhere in its `offer` than in
/// `session`.
fn has_moved(session: Option<&Session<InForce>>, offer: &[u8]) -> bool {
    let before = session.and_then(Session::in_force).and_then(|held| held.far_at);
    let now = Stated::of(offer).and_then(|offer| offer.rtp);
    before.zip(now).is_some_and(|(before, now)| before != now)
}

/// What `session` has in force once the offer at `of` settled on `settled`,
/// each side's RTP taken at `own_at` and `far_at`, and the fault of a system
/// that moved under a key it had there. A side that moves starts its counters
/// anew, the party also where the system moves (RFC 4568 §7.1.4).
fn follow(
    contexts: &mut Contexts,
    writer: &Writer,
    session: &Session<InForce>,
    of: u64,
    (settled, own_at, far_at): (Settled, Option<SocketAddr>, Option<SocketAddr>),
) -> Result<(InForce, Option<KeyFault>), KeyFault> {
    let Settled { suite, own, far } = settled;
    let before = session.in_force();
    let own_moved = before.is_some_and(|before| before.own_at != own_at);
    let was_at = before.and_then(|before| before.far_at);
    let far_moved = was_at.zip(far_at).is_some_and(|(was, is)| was != is);
    let unreadable = |why: SdesError| KeyFault::of("unreadable-key", why.to_string());
    let from = before.filter(|_| !far_moved);
    let receiving = contexts.receiving((suite, &far), from.map(|before| before.receiving));
    let receiving = receiving.map_err(unreadable)?;
    let from = from.filter(|_| !own_moved).map(|before| before.sending);
    let sending = contexts.sending((suite, &own), from).map_err(unreadable)?;
    let detail = "the system takes its audio elsewhere under a key it had before";
    let far_at = far_at.or(was_at);
    let now = Served { of, at: far_at, receiving };
    let kept = before.filter(|before| far_moved && before.had(now));
    let fault = kept.map(|_| KeyFault::of("key-kept-on-move", detail));
    let written = writer.stating(&own, suite);
    let (text, draw) = written.map(|of| (of.text.clone(), of.draw)).unwrap_or_default();
    let served = before.map_or_else(|| vec![now], |before| before.served_with(now));
    let in_force =
        InForce { suite, own, far, text, draw, own_at, far_at, sending, receiving, served };
    Ok((in_force, fault))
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
