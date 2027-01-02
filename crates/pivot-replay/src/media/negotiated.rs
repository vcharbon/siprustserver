//! What a leg's two sides negotiated of their audio: the descriptions its
//! media obeys, by the dialog and the exchange each belongs to
//! ([`super::secure::exchange`], [`super::secure::dialogs`]), so that RTP goes
//! where the keys of SRTP would be in force. Pure.
//!
//! - In force are the descriptions of the last exchange that the dialog in use
//!   settled. An answer stands until its dialog settles a later offer, or until
//!   the first 2xx to the INVITE is past: a description after that, in another
//!   response to the INVITE, is a repeat, whatever it says (RFC 3261 §13.2.1,
//!   RFC 3311 §5.1). A first 2xx that states another description than an early
//!   response did is the answer, with no exchange between the two.
//! - An offer counts for the side that makes it from when it crosses; its
//!   refusal takes it back (RFC 3261 §14.1).
//! - A description with no audio stream leaves its side as it was.

use pivot_interpreter::Dir;
use sip_message::sdp_stream::{first_audio_stream, StatedStream};
use sip_message::sniff;

use super::declined::{Declined, Own};
use super::secure::dialogs::{Dialogs, Session};
use super::secure::exchange::{negotiates, Asks, Crossed, Exchange, Told};

/// The party's description and the system's, `None` for a side with none.
#[derive(Clone, Default)]
pub(super) struct Described {
    pub(super) own: Option<Own>,
    pub(super) far: Option<StatedStream>,
}

impl Described {
    /// What `description`, sent in `dir`, states of its side.
    fn sent(dir: Dir, description: &[u8], declined: &Declined) -> Self {
        match dir {
            Dir::Out => Self { own: declined.own(description), far: None },
            Dir::In => Self { own: None, far: first_audio_stream(description) },
        }
    }

    /// Each side as it is here, or else as it is in `before`.
    fn over(self, before: Self) -> Self {
        Self { own: self.own.or(before.own), far: self.far.or(before.far) }
    }
}

/// An offer no exchange settled: its place and that of its request, which are
/// apart where a response makes it.
struct Offer {
    of: u64,
    by: u64,
    dir: Dir,
    stated: Described,
    /// Whether its answer is still to come: not past the final response to
    /// its request, or past the ACK where a response made it.
    is_open: bool,
}

/// What a leg negotiated so far.
#[derive(Default)]
pub(super) struct Negotiated {
    exchange: Exchange,
    dialogs: Dialogs<Described>,
    /// One of each side at most.
    offers: Vec<Offer>,
}

impl Negotiated {
    /// The descriptions in force.
    pub(super) fn in_force(&self) -> Described {
        let settled = self.dialogs.in_use().and_then(Session::in_force).cloned();
        let offered = self.offers.iter().map(|offer| offer.stated.clone());
        offered.fold(settled.unwrap_or_default(), |before, stated| stated.over(before))
    }

    /// Whether an offer waits for its answer.
    pub(super) fn is_open(&self) -> bool {
        self.offers.iter().any(|offer| offer.is_open)
    }

    /// `wire` crosses the leg in `dir`, `declined` telling what the party
    /// refuses.
    pub(super) fn crosses(&mut self, dir: Dir, wire: &[u8], declined: &Declined) {
        if !negotiates(wire) {
            return;
        }
        if sniff::req_method(wire).as_deref() == Some("ACK") {
            self.closes(|offer| offer.dir != dir && offer.of != offer.by);
        }
        let Some(crossed) = self.exchange.crosses(dir, wire) else { return };
        let Crossed { dialog, told, asks, made_by } = crossed;
        match told {
            Some(Told::Offered { of, by, offer }) => {
                let stated = Described::sent(dir, &offer, declined);
                self.offers.retain(|offer| offer.dir != dir);
                self.offers.push(Offer { of, by, dir, stated, is_open: true });
            }
            Some(Told::Answered { of, by, offer, answer }) => {
                if let Some(session) = self.dialogs.answered(&dialog, (of, by), made_by) {
                    let before = session.in_force().cloned().unwrap_or_default();
                    let offered = Described::sent(back(dir), &offer, declined);
                    let settled = Described::sent(dir, &answer, declined).over(offered);
                    self.dialogs.settles(&dialog, settled.over(before));
                    self.offers.retain(|offer| offer.is_open && offer.by != by);
                }
            }
            None => {}
        }
        match asks {
            Some(Asks::Accepted(place)) => {
                self.dialogs.accepted(place, &dialog, made_by.is_some());
                self.closes(|offer| offer.of == place);
            }
            Some(Asks::Refused(place)) => {
                self.dialogs.refused(place);
                self.offers.retain(|offer| offer.by != place);
            }
            None => {}
        }
    }

    /// The offers that are `its` have had all the answer they get.
    fn closes(&mut self, its: impl Fn(&Offer) -> bool) {
        self.offers.iter_mut().filter(|offer| its(offer)).for_each(|offer| offer.is_open = false);
    }
}

fn back(dir: Dir) -> Dir {
    match dir {
        Dir::In => Dir::Out,
        Dir::Out => Dir::In,
    }
}
