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
    /// The place of its offer among the leg's.
    nth: u64,
    /// Whether a final response settled its offer: another is that one again.
    settled: bool,
    /// Whether it had a final response.
    ended: bool,
}

impl Asked {
    fn offer(&self) -> Option<&[u8]> {
        self.stated.as_deref().filter(|_| self.offers)
    }
}

/// The offer a response to an INVITE with none made (RFC 3261 §13.2.1).
struct Late {
    dir: Dir,
    nth: u64,
    offer: Vec<u8>,
    answered: bool,
}

/// What a message that crossed the leg did in its exchanges.
pub(super) enum Told {
    /// It made this offer.
    Offered(Vec<u8>),
    /// Its description answers this offer, the leg's `nth`.
    Answered { nth: u64, offer: Vec<u8>, answer: Vec<u8> },
    /// It refuses the offer made in its direction's opposite (RFC 3261
    /// §14.1), the leg's `nth`: the session stays as it was.
    Refused { nth: u64 },
}

/// The exchanges of a leg so far. It has no `Debug`: descriptions hold keys.
#[derive(Default)]
pub(super) struct Exchange {
    /// The offers made so far.
    offers: u64,
    asked: Vec<Asked>,
    late: Option<Late>,
}

impl Exchange {
    /// The offer a description sent in `dir` in a `carrier` answers; `None`
    /// where it is an offer itself.
    pub(super) fn answered_by(&self, dir: Dir, carrier: Carrier<'_>) -> Option<&[u8]> {
        self.answered(dir, carrier).map(|(_, offer)| offer)
    }

    /// [`answered_by`](Self::answered_by), the offer's place with it.
    fn answered(&self, dir: Dir, carrier: Carrier<'_>) -> Option<(u64, &[u8])> {
        let late = self.late.as_ref().filter(|late| late.dir != dir);
        match carrier {
            Carrier::Request("ACK") => late.map(|late| (late.nth, late.offer.as_slice())),
            Carrier::Request("PRACK") => {
                let late = late.filter(|late| !late.answered);
                late.map(|late| (late.nth, late.offer.as_slice()))
            }
            Carrier::Request(_) => None,
            Carrier::Response(method) => {
                let asked = self.asked.iter().find(|a| a.dir != dir && a.method == method)?;
                Some((asked.nth, asked.offer()?))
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
            Some(status) if status < 300 => {
                if status >= 200 {
                    self.ends(dir, &method, cseq);
                }
                self.response(dir, &method, cseq, stated?)
            }
            Some(_) => {
                self.ends(dir, &method, cseq);
                self.settled_by(dir, &method, cseq).map(|nth| Told::Refused { nth })
            }
        }
    }

    /// Whether an INVITE of either side awaits its final response.
    pub(super) fn awaits_final(&self) -> bool {
        self.asked.iter().any(|asked| asked.method == "INVITE" && !asked.ended)
    }

    /// The request of `method` and number `cseq` a final response sent in `dir`
    /// answers has had one.
    fn ends(&mut self, dir: Dir, method: &str, cseq: Option<u32>) {
        let of = |a: &&mut Asked| a.dir != dir && a.method == method && a.cseq == cseq;
        self.asked.iter_mut().filter(of).for_each(|asked| asked.ended = true);
    }

    /// Whether `wire`, crossing the leg in `dir`, is the 2xx that accepts the
    /// offer of the leg's latest request of its method, a description in it or
    /// none.
    pub(super) fn accepts(&mut self, dir: Dir, wire: &[u8]) -> bool {
        let accepted = sniff::resp_status(wire).is_some_and(|status| (200..300).contains(&status));
        let method = sniff::cseq_method_token(wire).filter(|_| accepted);
        let cseq = sniff::cseq_number(wire);
        method.is_some_and(|method| self.settled_by(dir, &method, cseq).is_some())
    }

    /// The place of the offer the final response to `method` of number `cseq`,
    /// sent in `dir`, is the first to.
    fn settled_by(&mut self, dir: Dir, method: &str, cseq: Option<u32>) -> Option<u64> {
        let of = |a: &&mut Asked| a.dir != dir && a.method == method && a.cseq == cseq;
        let asked = self.asked.iter_mut().find(of).filter(|a| a.offer().is_some() && !a.settled);
        asked.map(|asked| {
            asked.settled = true;
            asked.nth
        })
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
        let answers = self.answered(dir, Carrier::Request(&method));
        let answers = answers.map(|(nth, offer)| (nth, offer.to_vec()));
        let told = stated.clone().map(|stated| match answers {
            Some((nth, offer)) => Told::Answered { nth, offer, answer: stated },
            None => Told::Offered(stated),
        });
        if method == "INVITE" {
            self.late = None;
        }
        if let (Some(Told::Answered { .. }), Some(late)) = (&told, &mut self.late) {
            late.answered = true;
        }
        let offers = matches!(told, Some(Told::Offered(_)));
        self.offers += u64::from(offers);
        if let Some(at) = latest {
            self.asked.swap_remove(at);
        }
        let (nth, settled, ended) = (self.offers, false, false);
        self.asked.push(Asked { dir, method, cseq, stated, offers, nth, settled, ended });
        told
    }

    fn response(
        &mut self,
        dir: Dir,
        method: &str,
        cseq: Option<u32>,
        stated: Vec<u8>,
    ) -> Option<Told> {
        let asked = self.request_of(dir, method, cseq)?;
        if let Some(offer) = asked.offer() {
            let (nth, offer) = (asked.nth, offer.to_vec());
            return Some(Told::Answered { nth, offer, answer: stated });
        }
        if self.late.as_ref().is_some_and(|late| late.dir == dir && late.offer == stated) {
            return None;
        }
        self.offers += 1;
        self.late = Some(Late { dir, nth: self.offers, offer: stated.clone(), answered: false });
        Some(Told::Offered(stated))
    }
}
