//! A scripted party's descriptions: its answer to an offer, built from its own
//! description (RFC 3264 §6), and its offer, its own description; each under
//! the `o=` that continues its previous description on the call (§8), the
//! rules an actor's descriptions follow.

use sip_message::parse_sdp_body;

use super::Agent;
use crate::actor::session::{answer, origin};

impl Agent {
    /// This UA's answer on `call_id` to `offer`, out of `own`, its own
    /// description, continuing the latest description it sent on that call
    /// ([`answer_to`]): what a compliant party answers, to state in any
    /// message that carries it. Panics where `offer` is no description, or
    /// where the answer would reject a stream offered live: `own` lacks the
    /// offered codec.
    #[track_caller]
    pub fn answer_on(&self, call_id: &str, own: &str, offer: &[u8]) -> String {
        let answer = answer_to(own, offer, self.latest_session(call_id).as_deref());
        assert_answers_every_live_stream(own, offer, &answer);
        answer
    }

    /// `own`, this UA's description, as its offer on `call_id` (RFC 3264
    /// §4), under the `o=` that continues the latest description it sent on
    /// that call: the offer in a response to a request that carried none, or
    /// in a re-offer. One up where `own` differs from it apart from `o=`.
    pub fn offer_on(&self, call_id: &str, own: &str) -> String {
        origin::continuing(own.to_string(), self.latest_session(call_id).as_deref())
    }

    /// The latest description this UA sent on `call_id`, where it records them.
    fn latest_session(&self, call_id: &str) -> Option<String> {
        self.sessions.as_ref().and_then(|s| s.latest(call_id))
    }
}

/// The answer to `offer` out of `own`, the party's description, under the
/// `sess-version` that continues `previous`, the party's previous description
/// on the call: one up where the answer differs from it apart from `o=`.
///
/// A stream is accepted where `own` has a section of its media type and
/// transport sharing a codec with it: `own`'s section listing the common
/// formats under the offer's numbers, its direction answering the offered one.
/// Every other stream is rejected at port 0. Where the offer lists every
/// format of an accepted section under the same number and asks no other
/// direction, the section is `own`'s unchanged. `own`, so continued, where
/// `offer` does not read as a description.
pub fn answer_to(own: &str, offer: &[u8], previous: Option<&str>) -> String {
    let text = answer::answer(own, offer).unwrap_or_else(|| own.to_string());
    origin::continuing(text, previous)
}

/// Panics unless `offer` reads as a description and `answer` keeps every
/// stream `offer` offers at a port other than 0 live: a scripted answer that
/// rejects a live stream is a party whose description lacks the offered codec.
#[track_caller]
pub(crate) fn assert_answers_every_live_stream(own: &str, offer: &[u8], answer: &str) {
    let Some(offered) = parse_sdp_body(offer) else {
        panic!(
            "answering an offer the request does not carry: {:?}",
            String::from_utf8_lossy(offer)
        )
    };
    let answered = parse_sdp_body(answer.as_bytes()).expect("an answer reads as a description");
    for (i, (o, a)) in offered.media.iter().zip(&answered.media).enumerate() {
        assert!(
            o.port == Some(0) || a.port != Some(0),
            "stream {i} offered live ({} {}) has nothing in common with the party's own \
             description, so its answer rejects it (RFC 3264 §6): {own:?}",
            o.r#type,
            o.formats.join(" "),
        );
    }
}

#[cfg(test)]
mod tests;
