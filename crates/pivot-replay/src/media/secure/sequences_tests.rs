//! Every short sequence of what the parties of a leg may do to its session
//! (RFC 3261 §13.2.1, RFC 3311 §5, RFC 3264 §8), each against a system that
//! breaks no rule. After each event the system is charged with nothing, the
//! party sends under the key of the last settled exchange of the dialog in
//! use and spends no packet index twice, and 500 ms later no key given up is
//! heard.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use pivot_interpreter::Dir;
use scenario_harness::{Describes, Turn};
use sip_clock::Clock;
use srtp::{Protector, Suite, Unprotector};

use super::end_tests::*;
use super::{LegSrtp, Secured};
use crate::media::fold::tests::sdp;

/// The events of a sequence after its INVITE.
const EVENTS: usize = 3;
const SUITES: [Suite; 2] = [Suite::AeadAes128Gcm, Suite::AesCm128HmacSha1_80];
/// The party's numbering wraps in the first events.
const FIRST_SEQ: u16 = 65_533;

/// What an offer of the system's changes of its own side. Another key is of
/// the other suite than the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Far {
    Kept,
    Rekeyed,
    /// To another port, under another key (RFC 4568 §7.1.4).
    Moved,
    /// To the key it had before this one at the same address.
    Back,
}

/// What the party changes of its own description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Own {
    Kept,
    Reworded,
    Moved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// A provisional response answers the INVITE on a dialog.
    Early(usize),
    /// The 2xx of a dialog, with its answer to the INVITE or no description.
    Accepted { on: usize, described: bool },
    /// The INVITE is refused and made again.
    AskedAgain,
    /// The system offers on a dialog, by an UPDATE before the 2xx and a
    /// re-INVITE after, and the party answers; an INVITE refused was answered
    /// early.
    Offered { on: usize, far: Far, own: Own, accepted: bool },
    /// The party does, on the dialog in use.
    Offers { own: Own, accepted: bool },
    /// A re-INVITE with no offer, of the party or of the system.
    Unoffered { by_party: bool, then: Then },
}

/// What comes of a re-INVITE with no offer: an UPDATE of the other side is
/// settled while it is open, and it is refused, or its 2xx offers and the ACK
/// answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    /// The UPDATE was sent after it.
    Refused,
    /// The UPDATE was sent before it.
    OvertakenAndRefused,
    /// No UPDATE crossed it.
    Accepted,
    CrossedAndAccepted,
}

/// A description of either side: what tells its text, and its port.
type Text = (u16, u16);

/// A dialog as the RFCs leave it after each event.
#[derive(Debug, Clone)]
struct Dialog {
    /// The system's key in force and its port.
    far: (u8, u16),
    /// The key it had at this port before.
    before: Option<u8>,
    own: Text,
    /// What the INVITE's answer stated: the system's side where the party
    /// calls, and the party's.
    answer: ((u8, u16), Text),
}

/// The session as the RFCs leave it. It knows nothing of how the leg follows
/// it.
#[derive(Debug, Clone)]
struct Model {
    /// Whether the party is the caller, whose INVITE two callees may answer.
    calls: bool,
    dialogs: [Option<Dialog>; 2],
    used: usize,
    accepted: bool,
    /// The INVITEs made so far: each has dialogs of its own.
    asked: u16,
    /// The number of the last key, text or port stated.
    last: u8,
}

impl Model {
    fn of(calls: bool) -> Self {
        let dialogs = [None, None];
        Self { calls, dialogs, used: 0, accepted: false, asked: 1, last: 1 }
    }

    fn new_number(&mut self) -> u8 {
        self.last += 1;
        self.last
    }

    /// The number of a key of the other suite than the key `before`.
    fn key_after(&mut self, before: u8) -> u8 {
        let new = self.new_number();
        if suite_of(new) == suite_of(before) {
            return self.new_number();
        }
        new
    }

    /// What may come next. Of two callees the first is the one that answers
    /// first.
    fn may_follow(&self) -> Vec<Event> {
        let forks = if self.calls && self.dialogs[0].is_some() { 2 } else { 1 };
        let mut events = Vec::new();
        for on in 0..forks {
            let answered = self.dialogs[on].is_some();
            if !self.accepted {
                events.extend((!answered).then_some(Event::Early(on)));
                events.push(Event::Accepted { on, described: true });
                events.extend(answered.then_some(Event::Accepted { on, described: false }));
            }
            let Some(dialog) = self.dialogs[on].as_ref() else { continue };
            if self.accepted && on != self.used {
                continue;
            }
            let back = dialog.before.map(|_| (Far::Back, Own::Kept, true));
            let offers = [
                (Far::Kept, Own::Kept, true),
                (Far::Rekeyed, Own::Kept, true),
                (Far::Rekeyed, Own::Reworded, true),
                (Far::Rekeyed, Own::Kept, false),
                (Far::Moved, Own::Kept, true),
                (Far::Moved, Own::Kept, false),
            ];
            let offers = offers.into_iter().chain(back);
            events.extend(offers.map(|(far, own, accepted)| Event::Offered {
                on,
                far,
                own,
                accepted,
            }));
        }
        if self.dialogs[self.used].is_some() {
            events.extend([
                Event::Offers { own: Own::Kept, accepted: true },
                Event::Offers { own: Own::Reworded, accepted: true },
                Event::Offers { own: Own::Moved, accepted: true },
                Event::Offers { own: Own::Moved, accepted: false },
            ]);
        }
        if self.accepted {
            let refused = [Then::Refused, Then::OvertakenAndRefused];
            let accepted = [Then::Accepted, Then::CrossedAndAccepted];
            let then = || refused.into_iter().chain(accepted);
            let of = |by_party| then().map(move |then| Event::Unoffered { by_party, then });
            events.extend([true, false].into_iter().flat_map(of));
        }
        events.extend((!self.accepted).then_some(Event::AskedAgain));
        events
    }

    /// What the party states once it changes `text` by `own`.
    fn text(&mut self, text: Text, own: Own) -> Text {
        match own {
            Own::Kept => text,
            Own::Reworded => (self.new_number().into(), text.1),
            Own::Moved => (text.0, 40_000 + 2 * u16::from(self.new_number())),
        }
    }

    fn far(&mut self, dialog: &Dialog, far: Far) -> (u8, u16) {
        let ((key, port), before) = (dialog.far, dialog.before);
        match far {
            Far::Kept => (key, port),
            Far::Back => (before.expect("a key before"), port),
            Far::Rekeyed | Far::Moved => {
                let new = self.key_after(key);
                let to = if far == Far::Moved { 30_000 + 2 * u16::from(new) } else { port };
                (new, to)
            }
        }
    }

    /// The dialog `on` once the INVITE is answered there, as it was before
    /// where it is already.
    fn answer(&mut self, on: usize) -> Dialog {
        if let Some(dialog) = &self.dialogs[on] {
            return dialog.clone();
        }
        let far = match self.calls {
            true => {
                let key = self.new_number();
                (key, 30_000 + 2 * u16::from(key))
            }
            false => (1, 30_000),
        };
        let own = (0, 40_000);
        let dialog = Dialog { far, before: None, own, answer: (far, own) };
        self.dialogs[on] = Some(dialog.clone());
        dialog
    }
}

/// A leg, and the system at its other side: each of its keys has one context
/// for the whole call, and so has each of the party's.
struct Call {
    leg: Arc<Secured>,
    model: Model,
    /// The offer of the latest INVITE.
    offer: String,
    /// The latest request number of either side.
    cseq: u32,
    invite: u32,
    /// A re-INVITE with no offer on its way, its way and number: it crosses
    /// the leg after the next request.
    overtaken: Option<(Dir, u32)>,
    sending: BTreeMap<u8, Protector>,
    receiving: BTreeMap<String, Unprotector>,
    /// The party's key in force on each dialog.
    ours: [Option<String>; 2],
    /// Each key of the party's that served, and the text it was stated in.
    served: BTreeMap<String, u16>,
    /// The latest packet number of either side.
    said: u16,
    heard: u16,
}

fn suite_of(key: u8) -> Suite {
    SUITES[usize::from(key % 2)]
}

fn of_system((key_byte, port): (u8, u16)) -> String {
    let line = crypto("1", &key(suite_of(key_byte), key_byte));
    stated(&line).replace("30000", &port.to_string())
}

fn of_party((text, port): Text) -> String {
    let extra = if text == 0 { String::new() } else { format!("a=label:{text}\r\n") };
    sdp(&format!("192.0.2.10:{port}"), "0", &extra)
}

impl Call {
    fn of(model: Model) -> Self {
        let srtp = LegSrtp { suites: SUITES.to_vec(), nonce: "cell-1".into() };
        let mut call = Self {
            leg: Secured::new("A", srtp, Clock::test_at(0)),
            model,
            offer: String::new(),
            cseq: 0,
            invite: 0,
            overtaken: None,
            sending: BTreeMap::new(),
            receiving: BTreeMap::new(),
            ours: [None, None],
            served: BTreeMap::new(),
            said: FIRST_SEQ,
            heard: 0,
        };
        call.asks();
        call
    }

    /// `first` and its rows cross the leg on the dialog `on`; the INVITE has
    /// none.
    fn crosses(&self, dir: Dir, first: &str, cseq: (u32, &str), on: Option<usize>, body: &str) {
        let party = "party";
        let system = on.map(|on| format!("system-{}-{on}", self.model.asked));
        let by_party = (dir == Dir::Out) != first.starts_with("SIP/2.0");
        let (from, to) = match (by_party, &system) {
            (true, Some(system)) => (party.to_string(), format!(";tag={system}")),
            (true, None) => (party.to_string(), String::new()),
            (false, Some(system)) => (system.clone(), format!(";tag={party}")),
            (false, None) => (format!("system-{}-0", self.model.asked), String::new()),
        };
        let wire = format!(
            "{first}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{n}\r\nFrom: \
             <sip:a@example.com>;tag={from}\r\nTo: <sip:b@example.com>{to}\r\nCall-ID: \
             c1@192.0.2.10\r\nCSeq: {n} {method}\r\nContent-Type: application/sdp\r\n\
             Content-Length: {len}\r\n\r\n{body}",
            n = cseq.0,
            method = cseq.1,
            len = body.len()
        );
        self.leg.crosses(dir, wire.as_bytes());
    }

    fn next_cseq(&mut self) -> u32 {
        self.cseq += 1;
        self.cseq
    }

    fn asks(&mut self) {
        self.invite = self.next_cseq();
        let (dir, offer) = match self.model.calls {
            true => (Dir::Out, self.leg.keyed(&of_party((0, 40_000)), Turn::Offer)),
            false => (Dir::In, of_system((1, 30_000))),
        };
        self.offer = offer;
        if self.model.calls {
            self.states_no_key_that_served(None, &self.offer);
        }
        let first = "INVITE sip:b@example.com SIP/2.0";
        self.crosses(dir, first, (self.invite, "INVITE"), None, &self.offer);
    }

    /// A key the party states on `on` is the one in force there, or is new.
    fn states_no_key_that_served(&self, on: Option<usize>, description: &str) {
        let in_force = on.and_then(|on| self.ours[on].as_ref());
        for (_, _, params) in read(description).1 {
            let is_new = !self.served.contains_key(&params);
            assert!(is_new || in_force == Some(&params), "a key that served is stated anew");
        }
    }

    /// Whether the key in force on `on` is the one key that served the text
    /// `text`: the same description then states it again.
    fn is_only_one_of(&self, on: usize, text: u16) -> bool {
        let in_force = self.ours[on].as_ref();
        self.served.iter().all(|(params, of)| *of != text || in_force == Some(params))
    }

    /// The system's description of `far`, answering `offer` of the party's
    /// under the tag of its suite, and the party's key it takes.
    fn answering(far: (u8, u16), offer: &str) -> (String, String) {
        let lines = read(offer).1;
        let name = suite_of(far.0).name();
        let (tag, _, params) = lines.into_iter().find(|line| line.1 == name).expect("its suite");
        (of_system(far).replace("a=crypto:1 ", &format!("a=crypto:{tag} ")), params)
    }

    /// The party's key on the dialog `on` is `params`, stated in `text`.
    fn has(&mut self, on: usize, params: String, text: u16) {
        self.served.insert(params.clone(), text);
        self.ours[on] = Some(params);
    }

    /// The INVITE's response `status` on the dialog `on`, which answers it as
    /// it first did.
    fn answers(&mut self, status: u16, on: usize, described: bool) {
        let is_new = self.model.dialogs[on].is_none();
        let dialog = self.model.answer(on);
        let (far, own) = dialog.answer;
        let first = format!("SIP/2.0 {status} Reason");
        let invite = (self.invite, "INVITE");
        if self.model.calls {
            let (answer, params) = Self::answering(far, &self.offer);
            let body = if described { answer.as_str() } else { "" };
            self.crosses(Dir::In, &first, invite, Some(on), body);
            if is_new {
                self.has(on, params, own.0);
            }
        } else {
            let turn = Turn::Answer(self.offer.as_bytes());
            let answer =
                if described { self.leg.keyed(&of_party(own), turn) } else { String::new() };
            self.crosses(Dir::Out, &first, invite, Some(on), &answer);
            if described {
                let params = read(&answer).1.remove(0).2;
                if is_new {
                    self.has(on, params.clone(), own.0);
                }
                let in_force = self.ours[on].as_ref();
                assert!(in_force == Some(&params), "the 2xx states a key that is not in force");
            }
        }
        self.model.used = on;
    }

    /// The system's offer on `on` and the party's answer.
    fn offered(&mut self, on: usize, (far, own): (Far, Own), by: (&str, bool), accepted: bool) {
        let mut dialog = self.model.dialogs[on].clone().expect("a dialog");
        let before = dialog.far;
        dialog.far = self.model.far(&dialog, far);
        dialog.own = self.model.text(dialog.own, own);
        let (offer, cseq) = (of_system(dialog.far), self.next_cseq());
        let (method, is_early) = by;
        let request = format!("{method} sip:a@192.0.2.10 SIP/2.0");
        self.crosses(Dir::In, &request, (cseq, method), Some(on), &offer);
        self.overtakes(on);
        let (answer, params) = self.answer_to(on, far, dialog.own, &offer);
        if is_early {
            self.crosses(Dir::Out, "SIP/2.0 183 Reason", (cseq, method), Some(on), &answer);
        }
        if !accepted {
            self.crosses(Dir::Out, "SIP/2.0 488 Reason", (cseq, method), Some(on), "");
            if is_early {
                self.served.insert(params, dialog.own.0);
            }
            self.sending.entry(dialog.far.0).or_insert_with(|| sender(dialog.far.0));
            return;
        }
        self.crosses(Dir::Out, "SIP/2.0 200 OK", (cseq, method), Some(on), &answer);
        self.has(on, params, dialog.own.0);
        self.settles(on, dialog, before);
    }

    /// The party's answer of the text `own` to `offer`, which changes the
    /// system's side by `far`, and the key in it.
    fn answer_to(&self, on: usize, far: Far, own: Text, offer: &str) -> (String, String) {
        let answer = self.leg.keyed(&of_party(own), Turn::Answer(offer.as_bytes()));
        self.states_no_key_that_served(Some(on), &answer);
        let params = read(&answer).1.remove(0).2;
        let is_same = self.ours[on].as_ref() == Some(&params);
        match far {
            Far::Kept => assert!(is_same, "a session refreshed keeps its key"),
            Far::Moved => assert!(!is_same, "the system moved and the party's key is the same"),
            Far::Rekeyed | Far::Back => {}
        }
        (answer, params)
    }

    /// The party's offer on `on`, its side of `dialog` changed by `own`; the
    /// system's answer, and the party's key it takes.
    fn offer_of(&self, on: usize, dialog: &Dialog, own: Own) -> (String, String, String) {
        let offer = self.leg.keyed(&of_party(dialog.own), Turn::Offer);
        self.states_no_key_that_served(Some(on), &offer);
        let (answer, params) = Self::answering(dialog.far, &offer);
        let is_same = self.ours[on].as_ref() == Some(&params);
        if own != Own::Kept || self.is_only_one_of(on, dialog.own.0) {
            assert_eq!(is_same, own == Own::Kept, "{own:?}: one description, one key");
        }
        (offer, answer, params)
    }

    /// The party's offer on the dialog in use and the system's answer.
    fn offers(&mut self, own: Own, (method, is_early): (&str, bool), accepted: bool) {
        let on = self.model.used;
        let mut dialog = self.model.dialogs[on].clone().expect("a dialog");
        dialog.own = self.model.text(dialog.own, own);
        let (offer, answer, params) = self.offer_of(on, &dialog, own);
        let cseq = self.next_cseq();
        let request = format!("{method} sip:b@192.0.2.1 SIP/2.0");
        self.crosses(Dir::Out, &request, (cseq, method), Some(on), &offer);
        self.overtakes(on);
        if is_early {
            self.crosses(Dir::In, "SIP/2.0 183 Reason", (cseq, method), Some(on), &answer);
        }
        if !accepted {
            self.crosses(Dir::In, "SIP/2.0 488 Reason", (cseq, method), Some(on), "");
            if is_early {
                self.served.insert(params, dialog.own.0);
            }
            return;
        }
        self.crosses(Dir::In, "SIP/2.0 200 OK", (cseq, method), Some(on), &answer);
        self.has(on, params, dialog.own.0);
        let before = dialog.far;
        self.settles(on, dialog, before);
    }

    /// The re-INVITE with no offer that was on its way crosses the leg.
    fn overtakes(&mut self, on: usize) {
        if let Some((dir, cseq)) = self.overtaken.take() {
            let first = "INVITE sip:c@example.com SIP/2.0";
            self.crosses(dir, first, (cseq, "INVITE"), Some(on), "");
        }
    }

    /// A re-INVITE with no offer on the dialog in use, and what comes of it:
    /// the system's offers change its key or its port, the party's its text
    /// or its port.
    fn unoffered(&mut self, by_party: bool, then: Then) {
        let (on, cseq) = (self.model.used, self.next_cseq());
        let (asks, answers) = if by_party { (Dir::Out, Dir::In) } else { (Dir::In, Dir::Out) };
        let invite = (cseq, "INVITE");
        self.overtaken = Some((asks, cseq));
        if then != Then::OvertakenAndRefused {
            self.overtakes(on);
        }
        if then != Then::Accepted {
            let update = ("UPDATE", false);
            match by_party {
                true => self.offered(on, (Far::Moved, Own::Kept), update, true),
                false => self.offers(Own::Reworded, update, true),
            }
        }
        if matches!(then, Then::Refused | Then::OvertakenAndRefused) {
            self.crosses(answers, "SIP/2.0 491 Reason", invite, Some(on), "");
            return;
        }
        let mut dialog = self.model.dialogs[on].clone().expect("a dialog");
        let before = dialog.far;
        let accepts = "SIP/2.0 200 OK";
        let (answer, params) = if by_party {
            dialog.far = self.model.far(&dialog, Far::Rekeyed);
            let offer = of_system(dialog.far);
            self.crosses(answers, accepts, invite, Some(on), &offer);
            self.answer_to(on, Far::Rekeyed, dialog.own, &offer)
        } else {
            dialog.own = self.model.text(dialog.own, Own::Moved);
            let (offer, answer, params) = self.offer_of(on, &dialog, Own::Moved);
            self.crosses(answers, accepts, invite, Some(on), &offer);
            (answer, params)
        };
        self.crosses(asks, "ACK sip:c@example.com SIP/2.0", (cseq, "ACK"), Some(on), &answer);
        self.has(on, params, dialog.own.0);
        self.settles(on, dialog, before);
    }

    /// The method of an offer now, and whether it is answered early.
    fn offering(&self) -> (&'static str, bool) {
        if self.model.accepted {
            ("INVITE", true)
        } else {
            ("UPDATE", false)
        }
    }

    fn settles(&mut self, on: usize, mut dialog: Dialog, before: (u8, u16)) {
        if dialog.far.1 != before.1 {
            dialog.before = None;
        } else if dialog.far.0 != before.0 {
            dialog.before = Some(before.0);
        }
        self.model.dialogs[on] = Some(dialog);
        self.model.used = on;
    }

    /// `event` comes to pass; what it says is checked in it.
    fn meets(&mut self, event: Event) {
        match event {
            Event::Early(on) => self.answers(183, on, true),
            Event::Accepted { on, described } => {
                self.answers(200, on, described);
                self.model.accepted = true;
            }
            Event::AskedAgain => {
                let dir = if self.model.calls { Dir::In } else { Dir::Out };
                let invite = (self.invite, "INVITE");
                self.crosses(dir, "SIP/2.0 480 Reason", invite, Some(0), "");
                self.ours = [None, None];
                self.model.dialogs = [None, None];
                self.model.used = 0;
                self.model.asked += 1;
                self.asks();
            }
            Event::Offered { on, far, own, accepted } => {
                self.offered(on, (far, own), self.offering(), accepted);
            }
            Event::Offers { own, accepted } => self.offers(own, self.offering(), accepted),
            Event::Unoffered { by_party, then } => self.unoffered(by_party, then),
        }
    }

    /// Whether the party hears an RTP and an RTCP packet of the system's under
    /// its key `of`.
    fn hears(&mut self, of: u8) -> bool {
        self.heard += 1;
        let by = self.sending.entry(of).or_insert_with(|| sender(of));
        let rtp = protected(by, &packet(0xB, self.heard));
        let rtcp = reported(by, 0xB);
        let heard = [rtp, rtcp].map(|wire| self.leg.unprotect(&wire).is_some());
        assert_eq!(heard[0], heard[1], "RTP and RTCP of one key");
        heard[0]
    }

    /// The party says an RTP and an RTCP packet, and the system opens both
    /// under the key in force: a packet index spent twice is refused here.
    fn says(&mut self) {
        let Some(ours) = self.ours[self.model.used].clone() else { return };
        let line = (String::new(), suite_of_params(&ours).name().to_string(), ours.clone());
        let by =
            self.receiving.entry(ours).or_insert_with(|| Unprotector::new(key_of(&line), places()));
        self.said = self.said.wrapping_add(1);
        let rtp = self.leg.protect(&packet(0xA, self.said)).expect("it has a key");
        by.unprotect_rtp(&mut rtp.clone()).expect("RTP under the key in force");
        let rtcp = self.leg.protect(&report(0xA)).expect("it has a key");
        by.unprotect_rtcp(&mut rtcp.clone()).expect("RTCP under the key in force");
    }

    /// The system's keys in force: that of the dialog in use, and of each
    /// other one until the INVITE's final answer.
    fn in_force(&self) -> BTreeSet<u8> {
        let of = |(on, dialog): (usize, &Option<Dialog>)| {
            let is_heard = on == self.model.used || !self.model.accepted;
            dialog.as_ref().filter(|_| is_heard).map(|dialog| dialog.far.0)
        };
        self.model.dialogs.iter().enumerate().filter_map(of).collect()
    }

    /// What holds after each event; `before`, the keys in force until it, are
    /// heard a moment more. Nothing is asked of the keys of an INVITE refused
    /// until another is answered.
    async fn holds(&mut self, before: &BTreeSet<u8>) {
        assert_eq!(self.leg.figures().faults, [], "a system that breaks no rule");
        self.says();
        let in_force = self.in_force();
        for of in in_force.union(before) {
            assert!(self.hears(*of), "the key {of} in force or just given up");
        }
        tokio::time::advance(Duration::from_millis(501)).await;
        for of in self.sending.keys().copied().collect::<Vec<_>>() {
            let heard = self.hears(of);
            let is_over = in_force.is_empty();
            assert!(is_over || heard == in_force.contains(&of), "the key {of} 501 ms later");
        }
        self.says();
    }
}

fn sender(of: u8) -> Protector {
    Protector::new(key(suite_of(of), of), places())
}

fn suite_of_params(params: &str) -> Suite {
    let reads = |suite: &Suite| srtp::sdes::read(*suite, params).is_ok();
    SUITES.into_iter().find(reads).expect("a key of the lane's")
}

/// A receiver report with no block (RFC 3550 §6.4.2).
fn report(ssrc: u32) -> Vec<u8> {
    [&[0x80, 201, 0, 1][..], &ssrc.to_be_bytes()].concat()
}

fn reported(by: &mut Protector, ssrc: u32) -> Vec<u8> {
    let plain = report(ssrc);
    let mut buffer = vec![0; plain.len() + by.rtcp_overhead()];
    buffer[..plain.len()].copy_from_slice(&plain);
    by.protect_rtcp(&mut buffer, plain.len()).expect("protected").to_vec()
}

/// The events so far, said where one fails.
struct Told(Vec<Event>);

impl Drop for Told {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("after the INVITE and {:?}", self.0);
        }
    }
}

/// `events` after an INVITE, each checked; what may follow them.
async fn followed(calls: bool, events: &[Event]) -> Vec<Event> {
    let mut call = Call::of(Model::of(calls));
    let mut told = Told(Vec::new());
    for event in events {
        told.0.push(*event);
        let before = call.in_force();
        call.meets(*event);
        call.holds(&before).await;
    }
    call.model.may_follow()
}

/// How many sequences of [`EVENTS`] events hold.
async fn all_hold(calls: bool) -> usize {
    let (mut told, mut whole) = (vec![Vec::new()], 0);
    while let Some(events) = told.pop() {
        let next = followed(calls, &events).await;
        if events.len() == EVENTS {
            whole += 1;
            continue;
        }
        told.extend(next.into_iter().map(|event| [&events[..], &[event]].concat()));
    }
    whole
}

#[tokio::test(start_paused = true)]
async fn a_calling_party_follows_every_short_sequence() {
    let whole = all_hold(true).await;
    assert!(whole >= 594, "{whole} sequences");
}

#[tokio::test(start_paused = true)]
async fn a_called_party_follows_every_short_sequence() {
    let whole = all_hold(false).await;
    assert!(whole >= 533, "{whole} sequences");
}
