//! The offers and answers of one leg (RFC 3264, RFC 6337 §2), followed by
//! the messages that carry them: which offer a description answers. Pure.

use pivot_interpreter::{Carrier, Dir};
use sip_message::sniff;

/// The latest request of a method one way of the leg, its description, and
/// whether that is an offer.
struct Asked {
    dir: Dir,
    method: String,
    cseq: Option<u32>,
    stated: Option<Vec<u8>>,
    offers: bool,
    /// Whether a final response settled its offer: another is that one again.
    settled: bool,
}

impl Asked {
    fn offer(&self) -> Option<&[u8]> {
        self.stated.as_deref().filter(|_| self.offers)
    }
}

/// The offer a response to an INVITE with none made (RFC 3261 §13.2.1).
struct Late {
    dir: Dir,
    offer: Vec<u8>,
    answered: bool,
}

/// What a message that crossed the leg did in its exchanges.
pub(super) enum Told {
    /// It made this offer.
    Offered(Vec<u8>),
    /// Its description answers this offer.
    Answered { offer: Vec<u8>, answer: Vec<u8> },
    /// It refuses the offer made in its direction's opposite (RFC 3261
    /// §14.1): the session stays as it was.
    Refused,
}

/// The exchanges of a leg so far. It has no `Debug`: descriptions hold keys.
#[derive(Default)]
pub(super) struct Exchange {
    asked: Vec<Asked>,
    late: Option<Late>,
}

impl Exchange {
    /// The offer a description sent in `dir` in a `carrier` answers; `None`
    /// where it is an offer itself.
    pub(super) fn answered_by(&self, dir: Dir, carrier: Carrier<'_>) -> Option<&[u8]> {
        let late = self.late.as_ref().filter(|late| late.dir != dir);
        match carrier {
            Carrier::Request("ACK") => late.map(|late| late.offer.as_slice()),
            Carrier::Request("PRACK") => {
                late.filter(|late| !late.answered).map(|late| late.offer.as_slice())
            }
            Carrier::Request(_) => None,
            Carrier::Response(method) => {
                self.asked.iter().find(|a| a.dir != dir && a.method == method)?.offer()
            }
        }
    }

    /// What `wire`, crossing the leg in `dir`, does; `None` for a message
    /// with no description, a request sent again and a response to no request
    /// of the leg's latest. A refusal's own description does nothing.
    pub(super) fn crosses(&mut self, dir: Dir, wire: &[u8]) -> Option<Told> {
        let stated = sniff::session_description(wire).map(<[u8]>::to_vec);
        let (method, cseq) = (sniff::cseq_method_token(wire)?, sniff::cseq_number(wire));
        match sniff::resp_status(wire) {
            None => self.request(dir, method, cseq, stated),
            Some(status) if status < 300 => self.response(dir, &method, cseq, stated?),
            Some(_) => self.settled_by(dir, &method, cseq).then_some(Told::Refused),
        }
    }

    /// Whether `wire`, crossing the leg in `dir`, is the 2xx that accepts the
    /// offer of the leg's latest request of its method, a description in it or
    /// none.
    pub(super) fn accepts(&mut self, dir: Dir, wire: &[u8]) -> bool {
        let accepted = sniff::resp_status(wire).is_some_and(|status| (200..300).contains(&status));
        let method = sniff::cseq_method_token(wire).filter(|_| accepted);
        method.is_some_and(|method| self.settled_by(dir, &method, sniff::cseq_number(wire)))
    }

    /// Whether the final response to `method` of number `cseq`, sent in `dir`,
    /// is the first to an offer.
    fn settled_by(&mut self, dir: Dir, method: &str, cseq: Option<u32>) -> bool {
        let of = |a: &&mut Asked| a.dir != dir && a.method == method && a.cseq == cseq;
        let asked = self.asked.iter_mut().find(of).filter(|a| a.offer().is_some() && !a.settled);
        asked.map(|asked| asked.settled = true).is_some()
    }

    /// The latest request the response to `method` of number `cseq`, sent in
    /// `dir`, answers.
    fn request_of(&self, dir: Dir, method: &str, cseq: Option<u32>) -> Option<&Asked> {
        self.asked.iter().find(|a| a.dir != dir && a.method == method && a.cseq == cseq)
    }

    fn request(
        &mut self,
        dir: Dir,
        method: String,
        cseq: Option<u32>,
        stated: Option<Vec<u8>>,
    ) -> Option<Told> {
        let latest = self.asked.iter().position(|a| a.dir == dir && a.method == method);
        let again = |at| {
            let asked: &Asked = &self.asked[at];
            asked.cseq == cseq && asked.stated == stated
        };
        if latest.is_some_and(again) {
            return None;
        }
        let answers = self.answered_by(dir, Carrier::Request(&method)).map(<[u8]>::to_vec);
        let told = stated.clone().map(|stated| match answers {
            Some(offer) => Told::Answered { offer, answer: stated },
            None => Told::Offered(stated),
        });
        if method == "INVITE" {
            self.late = None;
        }
        if let (Some(Told::Answered { .. }), Some(late)) = (&told, &mut self.late) {
            late.answered = true;
        }
        let offers = matches!(told, Some(Told::Offered(_)));
        if let Some(at) = latest {
            self.asked.swap_remove(at);
        }
        self.asked.push(Asked { dir, method, cseq, stated, offers, settled: false });
        told
    }

    fn response(
        &mut self,
        dir: Dir,
        method: &str,
        cseq: Option<u32>,
        stated: Vec<u8>,
    ) -> Option<Told> {
        if let Some(offer) = self.request_of(dir, method, cseq)?.offer() {
            return Some(Told::Answered { offer: offer.to_vec(), answer: stated });
        }
        if self.late.as_ref().is_some_and(|late| late.dir == dir && late.offer == stated) {
            return None;
        }
        self.late = Some(Late { dir, offer: stated.clone(), answered: false });
        Some(Told::Offered(stated))
    }
}
