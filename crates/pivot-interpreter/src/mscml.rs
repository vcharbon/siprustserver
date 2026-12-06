//! A replayed media resource's MSCML id echo (RFC 5022 §4.1, §10.2).
//!
//! The client stamps a request's command element with an `id` of its own
//! choosing, live, so a recorded `<response>` can never carry it. Each leg
//! keeps the requests it RECEIVED, each with its id or none, and, once a step
//! took the request that carried it, the recorded request it stands for. A
//! `<response>` the leg SENDS answers the live request standing for the
//! recorded one its capture counterpart answered ([`pairing`]): it takes that
//! request's id, and names its command where the live client played the clip
//! with the other clip command.
//!
//! A response the capture pairs with no live request (its request was
//! absorbed by a background policy, or no step took it) answers the oldest
//! unanswered request of its type, else, for a clip command, of the other
//! one. Any other response rides as recorded. The MSCML reading and writing
//! is `sip_message::mscml`'s; this module binds it to run state.

pub(crate) mod pairing;

pub use pairing::{Counterparts, RecordedRequest};

use crate::gate::Inbound;

/// One MSCML request a leg received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Received {
    command: String,
    /// The client-defined id, `None` where the request carried none.
    id: Option<String>,
    /// The CSeq number and method of the SIP request that carried it: what a
    /// step taking that request binds it by.
    cseq: (u32, String),
    /// The recorded request it stands for, once a step took it.
    recorded: Option<RecordedRequest>,
    answered: bool,
}

/// What one leg has received, in arrival order, and which of it a response
/// has answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MscmlRequests(Vec<Received>);

impl MscmlRequests {
    /// Record every MSCML request `inbound` carries. A response, or a request
    /// with no MSCML body, leaves the record as it was.
    pub fn remember(&mut self, inbound: &Inbound) {
        if inbound.method.is_none() {
            return;
        }
        for request in
            sip_message::mscml::requests_in(inbound.content_type.as_deref(), &inbound.body)
        {
            self.0.push(Received {
                command: request.command,
                id: request.id,
                cseq: (inbound.cseq, inbound.cseq_method.clone()),
                recorded: None,
                answered: false,
            });
        }
    }

    /// `step` took `inbound`: the MSCML requests it carried stand, in order,
    /// for the ones the step recorded.
    pub fn bind(&mut self, inbound: &Inbound, step: &str) {
        if inbound.method.is_none() {
            return;
        }
        let carried = self.0.iter_mut().filter(|request| {
            request.recorded.is_none()
                && request.cseq.0 == inbound.cseq
                && request.cseq.1 == inbound.cseq_method
        });
        for (nth, request) in carried.enumerate() {
            request.recorded = Some(RecordedRequest { step: step.to_string(), nth });
        }
    }

    /// Answer the requests `answered` names by their place in the record:
    /// what a composed message's responses consumed ([`Echo`]).
    pub fn answer(&mut self, answered: &[usize]) {
        for &index in answered {
            if let Some(request) = self.0.get_mut(index) {
                request.answered = true;
            }
        }
    }

    /// The unanswered request standing for `recorded`.
    fn standing_for(&self, recorded: &RecordedRequest) -> Option<usize> {
        self.0.iter().position(|r| !r.answered && r.recorded.as_ref() == Some(recorded))
    }

    /// The oldest unanswered request of `command` that `open` admits.
    fn oldest(&self, command: &str, open: impl Fn(usize) -> bool) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .find(|(index, r)| !r.answered && r.command == command && open(*index))
            .map(|(index, _)| index)
    }
}

/// The clip commands: `play` (RFC 5022 §6.3) and `playcollect` (§6.4), a
/// prompt played without and with digit collection. A recorded response to
/// one answers a live request of the other.
const CLIP_COMMANDS: [&str; 2] = ["play", "playcollect"];

/// Whether a response recorded as answering `recorded` may answer a live
/// `command` request: the same command, or both clip commands.
fn answers(recorded: &str, command: &str) -> bool {
    recorded == command || (CLIP_COMMANDS.contains(&recorded) && CLIP_COMMANDS.contains(&command))
}

/// One message's echo pass: each MSCML `<response>` body it emits answers one
/// live request, never one another response of the message answered. The
/// record is read, never written: the pass names what it answered, and the
/// caller hands that to [`MscmlRequests::answer`] once the message is composed.
pub struct Echo<'a> {
    requests: &'a MscmlRequests,
    /// The recorded request each response of the message answered in the
    /// capture, in body order.
    counterparts: &'a [Option<RecordedRequest>],
    responses: usize,
    answered: Vec<usize>,
}

impl<'a> Echo<'a> {
    pub fn new(requests: &'a MscmlRequests, counterparts: &'a [Option<RecordedRequest>]) -> Self {
        Echo { requests, counterparts, responses: 0, answered: Vec::new() }
    }

    /// `payload` as a send emits it under `content_type`: an MSCML `<response>`
    /// takes the id of the live request it answers, and that request's command
    /// where it is the other clip command. Every other payload, and a response
    /// with no request to answer, rides byte for byte.
    pub fn body(&mut self, payload: Vec<u8>, content_type: &str) -> Vec<u8> {
        if !sip_message::mscml::is_mscml(content_type) {
            return payload;
        }
        let Ok(text) = std::str::from_utf8(&payload) else { return payload };
        let Some(recorded) = sip_message::mscml::response_request(text) else { return payload };
        let counterpart = self.counterparts.get(self.responses).and_then(Option::as_ref);
        self.responses += 1;
        let Some(index) = self.answering(recorded, counterpart) else { return payload };
        let live = &self.requests.0[index];
        let named = if live.command == recorded {
            text.to_string()
        } else {
            sip_message::mscml::with_response_request(text, &live.command)
        };
        let echoed = sip_message::mscml::with_response_id(&named, live.id.as_deref()).into_bytes();
        self.answered.push(index);
        echoed
    }

    /// The live request a response recorded as answering `recorded` answers:
    /// the one standing for its capture `counterpart`, else the oldest
    /// unanswered `recorded` request, else, for a clip command, the oldest
    /// unanswered request of the other one.
    fn answering(&self, recorded: &str, counterpart: Option<&RecordedRequest>) -> Option<usize> {
        let open = |index: usize| !self.answered.contains(&index);
        counterpart
            .and_then(|at| self.requests.standing_for(at))
            .filter(|&index| open(index) && answers(recorded, &self.requests.0[index].command))
            .or_else(|| self.requests.oldest(recorded, open))
            .or_else(|| {
                CLIP_COMMANDS
                    .contains(&recorded)
                    .then(|| CLIP_COMMANDS.into_iter().find(|c| *c != recorded))
                    .flatten()
                    .and_then(|other| self.requests.oldest(other, open))
            })
    }

    /// The places in the record of the requests this pass answered.
    pub fn answered(self) -> Vec<usize> {
        self.answered
    }
}
