//! The offers and answers of one leg (RFC 3264, RFC 6337 §2), followed by
//! the messages that carry them: which offer a description answers, of which
//! request and on which dialog. Pure.

use pivot_interpreter::{Carrier, Dir};
use sip_message::sniff;

/// A dialog of the leg by its two tags, in an order that is the same for the
/// requests of either side. The one an initial INVITE names has none of its
/// callee.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::media) struct DialogId([String; 2]);

impl DialogId {
    fn of(wire: &[u8]) -> Self {
        let mut tags = [sniff::from_tag(wire), sniff::to_tag(wire)];
        tags.sort();
        Self(tags)
    }

    /// Whether it is the one of an INVITE that makes dialogs.
    pub(super) fn is_open(&self) -> bool {
        self.0.iter().any(String::is_empty)
    }
}

/// A request, its description, and whether that is an offer.
struct Asked {
    /// Its place among the requests and the late offers of the leg.
    place: u64,
    dir: Dir,
    dialog: DialogId,
    method: String,
    cseq: Option<u32>,
    stated: Option<Vec<u8>>,
    offers: bool,
    /// Whether it had a final response, or is an ACK, which has none.
    ended: bool,
}

impl Asked {
    fn offer(&self) -> Option<&[u8]> {
        self.stated.as_deref().filter(|_| self.offers)
    }

    fn answering(&self) -> Option<Answering<'_>> {
        let dialog = Some(&self.dialog).filter(|dialog| !dialog.is_open());
        Some(Answering { of: self.place, dialog, offer: self.offer()? })
    }
}

/// The offer a response to an INVITE with none made (RFC 3261 §13.2.1).
struct Late {
    /// Its own place, later than that of an exchange the INVITE crossed.
    place: u64,
    /// The place of the INVITE.
    invite: u64,
    made_by: Option<u64>,
    dir: Dir,
    dialog: DialogId,
    offer: Vec<u8>,
    answered: bool,
}

impl Late {
    fn answering(&self) -> Answering<'_> {
        Answering { of: self.place, dialog: Some(&self.dialog), offer: &self.offer }
    }
}

/// An offer a description may answer: its place, and its dialog, `None` where the answer is what makes one.
pub(super) struct Answering<'e> {
    pub(super) of: u64,
    pub(super) dialog: Option<&'e DialogId>,
    pub(super) offer: &'e [u8],
}

/// What a message that crossed the leg did in its exchanges.
pub(in crate::media) enum Told {
    /// Its description is the offer at the place `of`, which a refusal of the
    /// request at the place `by` takes back.
    Offered { of: u64, by: u64, offer: Vec<u8> },
    /// Its description answers this offer, at the place `of`, which a refusal
    /// of the request at the place `by` undoes.
    Answered { of: u64, by: u64, offer: Vec<u8>, answer: Vec<u8> },
}

/// What it did to the request at a place, one that may change the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::media) enum Asks {
    /// It accepts it.
    Accepted(u64),
    /// It refuses it, the first final response to it.
    Refused(u64),
}

/// A message that crossed the leg.
pub(in crate::media) struct Crossed {
    pub(in crate::media) dialog: DialogId,
    pub(in crate::media) told: Option<Told>,
    pub(in crate::media) asks: Option<Asks>,
    /// The place of the INVITE that makes the dialog, where the message
    /// answers it or the offer of a response to it.
    pub(in crate::media) made_by: Option<u64>,
}

/// Whether the description of `wire` may be an offer or an answer: in any
/// other method it states a capability (RFC 3261 §11.2, §13.2.1, RFC 3262 §5,
/// RFC 3311 §5).
pub(in crate::media) fn negotiates(wire: &[u8]) -> bool {
    let method = sniff::cseq_method_token(wire);
    matches!(method.as_deref(), Some("INVITE" | "ACK" | "PRACK" | "UPDATE"))
}

/// The exchanges of a leg so far. It has no `Debug`: descriptions hold keys.
#[derive(Default)]
pub(in crate::media) struct Exchange {
    /// The places taken so far, by a request or a late offer.
    places: u64,
    /// The latest last: of each method one way of a dialog those that await
    /// their final response, and the latest.
    asked: Vec<Asked>,
    /// Those of the latest INVITE.
    late: Vec<Late>,
    /// The place of each INVITE before it whose late offer was answered, and
    /// the dialog that was on.
    past: Vec<(u64, DialogId)>,
}

impl Exchange {
    /// The offer a description sent in `dir` in a `carrier` answers; `None`
    /// where it is an offer itself.
    pub(super) fn answered_by(&self, dir: Dir, carrier: Carrier<'_>) -> Option<&[u8]> {
        self.answering(dir, carrier).map(|answering| answering.offer)
    }

    /// [`answered_by`](Self::answered_by), and what the offer belongs to: the
    /// latest the carrier may answer, whichever dialog it is of, one that
    /// awaits its final response first.
    pub(super) fn answering(&self, dir: Dir, carrier: Carrier<'_>) -> Option<Answering<'_>> {
        let late = self.late.last().filter(|late| late.dir != dir);
        match carrier {
            Carrier::Request("ACK") => late.map(Late::answering),
            Carrier::Request("PRACK") => late.filter(|late| !late.answered).map(Late::answering),
            Carrier::Request(_) => None,
            Carrier::Response(method) => {
                let of = |a: &&Asked| a.dir != dir && a.method == method;
                let asked = || self.asked.iter().rev().filter(of);
                let open = asked().find(|asked| asked.offers && !asked.ended);
                open.or_else(|| asked().next())?.answering()
            }
        }
    }

    /// What `offer`, made to the side that sends in `dir`, belongs to: of two
    /// of one text the one that still awaits its final response, else the
    /// latest.
    pub(super) fn of_offer(&self, dir: Dir, offer: &[u8]) -> Option<Answering<'_>> {
        let is_it = |asked: &&Asked| asked.dir != dir && asked.offer() == Some(offer);
        let asked = || self.asked.iter().rev().filter(is_it);
        let asked = asked().find(|asked| !asked.ended).or_else(|| asked().next());
        let late = self.late.iter().rev().find(|late| late.dir != dir && late.offer == offer);
        asked.and_then(Asked::answering).or_else(|| late.map(Late::answering))
    }

    /// The late offer the side that sends in `dir` made in a response to an
    /// INVITE, answered: another response to it repeats the session (RFC 3261
    /// §13.2.1).
    pub(super) fn repeated_by(&self, dir: Dir, carrier: Carrier<'_>) -> Option<Answering<'_>> {
        let late = self.late.last().filter(|late| late.dir == dir && late.answered);
        late.filter(|_| carrier == Carrier::Response("INVITE")).map(Late::answering)
    }

    /// What `wire`, crossing the leg in `dir`, does. Nothing is told of a
    /// request sent again, of a response to no request held, nor of the
    /// description in a refusal or in an ACK that answers nothing.
    pub(in crate::media) fn crosses(&mut self, dir: Dir, wire: &[u8]) -> Option<Crossed> {
        let stated = sniff::session_description(wire).map(<[u8]>::to_vec);
        let (method, cseq) = (sniff::cseq_method_token(wire)?, sniff::cseq_number(wire));
        let dialog = DialogId::of(wire);
        let Some(status) = sniff::resp_status(wire) else {
            return self.request(dir, dialog, (method, cseq), stated);
        };
        let of = |a: &&mut Asked| {
            let is_its = a.dialog == dialog || a.dialog.is_open();
            is_its && a.dir != dir && a.method == method && a.cseq == cseq
        };
        let asked = self.asked.iter_mut().rev().find(of)?;
        let (place, changes) = (asked.place, asked.offers || asked.method == "INVITE");
        let is_first = status >= 200 && !std::mem::replace(&mut asked.ended, status >= 200);
        let asks = match status {
            200..300 => Some(Asks::Accepted(place)),
            300.. if is_first => Some(Asks::Refused(place)),
            _ => None,
        };
        let made_by = asked.dialog.is_open().then_some(place);
        let offer = asked.offer().map(<[u8]>::to_vec);
        let told = stated.filter(|_| status < 300).and_then(|stated| match offer {
            Some(offer) => Some(Told::Answered { of: place, offer, answer: stated, by: place }),
            None => self.offers_late(dir, &dialog, (place, made_by), stated),
        });
        Some(Crossed { dialog, told, asks: asks.filter(|_| changes), made_by })
    }

    /// Whether the INVITE at `place` awaits its final response.
    pub(super) fn is_pending(&self, place: u64) -> bool {
        self.asked.iter().any(|asked| asked.place == place && !asked.ended)
    }

    fn request(
        &mut self,
        dir: Dir,
        dialog: DialogId,
        (method, cseq): (String, Option<u32>),
        stated: Option<Vec<u8>>,
    ) -> Option<Crossed> {
        let of = |a: &Asked| a.dir == dir && a.method == method && a.dialog == dialog;
        let is_again = |a: &Asked| of(a) && a.cseq == cseq && a.stated == stated;
        if self.asked.iter().any(is_again) {
            return None;
        }
        let place = self.next_place();
        let (told, made_by) = match stated.clone() {
            Some(stated) => self.states(dir, &dialog, (&method, place), stated),
            None => (None, None),
        };
        if method == "INVITE" {
            let answered = self.late.drain(..).filter(|late| late.answered);
            self.past.extend(answered.map(|late| (late.invite, late.dialog)));
        }
        self.asked.retain(|asked| !(of(asked) && asked.ended));
        let ended = method == "ACK";
        let offers = matches!(told, Some(Told::Offered { .. }));
        let asked =
            Asked { place, dir, dialog: dialog.clone(), method, cseq, stated, offers, ended };
        self.asked.push(asked);
        Some(Crossed { dialog, told, asks: None, made_by })
    }

    fn next_place(&mut self) -> u64 {
        self.places += 1;
        self.places
    }

    /// The request of `method` at `place` states `stated`: the answer to the
    /// dialog's late offer, with the INVITE that makes the dialog, or an offer,
    /// which an ACK makes none of.
    fn states(
        &mut self,
        dir: Dir,
        dialog: &DialogId,
        (method, place): (&str, u64),
        stated: Vec<u8>,
    ) -> (Option<Told>, Option<u64>) {
        let may_answer = |late: &&mut Late| match method {
            "ACK" => true,
            "PRACK" => !late.answered,
            _ => false,
        };
        let its = |late: &&mut Late| late.dir != dir && late.dialog == *dialog;
        match self.late.iter_mut().filter(its).find(may_answer) {
            Some(late) => {
                late.answered = true;
                let offer = late.offer.clone();
                let told =
                    Told::Answered { of: late.place, by: late.invite, offer, answer: stated };
                (Some(told), late.made_by)
            }
            None if method == "ACK" => (None, None),
            None => (Some(Told::Offered { of: place, by: place, offer: stated }), None),
        }
    }

    /// The response to the INVITE at `invite`, which made no offer, states
    /// `stated`: an offer, but where one was answered, which it repeats
    /// whatever crossed since (RFC 3261 §13.2.1). One not answered that it
    /// repeats is made as late as this response: only a reliable one makes it.
    fn offers_late(
        &mut self,
        dir: Dir,
        dialog: &DialogId,
        (invite, made_by): (u64, Option<u64>),
        stated: Vec<u8>,
    ) -> Option<Told> {
        if self.past.iter().any(|(at, on)| *at == invite && on == dialog) {
            return None;
        }
        let place = self.next_place();
        let at = self.late.iter().position(|late| late.dir == dir && late.dialog == *dialog);
        if let Some(late) = at.and_then(|at| self.late.get_mut(at)) {
            if late.answered {
                return None;
            }
            if late.offer == stated {
                late.place = place;
                return None;
            }
        }
        if let Some(at) = at {
            self.late.remove(at);
        }
        let (dialog, offer) = (dialog.clone(), stated.clone());
        self.late.push(Late { place, invite, made_by, dir, dialog, offer, answered: false });
        Some(Told::Offered { of: place, by: invite, offer: stated })
    }
}
