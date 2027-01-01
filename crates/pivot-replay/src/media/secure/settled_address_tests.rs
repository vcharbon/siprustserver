//! Where a party's audio goes: to the address its dialog settled on. The
//! description that answers the INVITE again, in a later response, is no
//! answer once the dialog settled another offer (RFC 3261 §13.2.1, RFC 3311
//! §5.1), and each early dialog has the address its own callee stated. With
//! RTP as with SRTP.

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::Suite;

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite, message, sdp};

const SUITE: Suite = Suite::AeadAes128Gcm;
const MOVED: &str = "192.0.2.1:30020";

/// A party that calls, its media RTP or SRTP.
struct Caller {
    end: End,
    is_secured: bool,
}

impl Caller {
    async fn of(is_secured: bool) -> Self {
        Self::offering(is_secured, true).await
    }

    /// Its INVITE, with an offer where it `offers`.
    async fn offering(is_secured: bool, offers: bool) -> Self {
        let end = if is_secured { End::under(&[SUITE]).await } else { End::of(None).await };
        let caller = Self { end, is_secured };
        let offer = if offers { caller.own(Turn::Offer) } else { String::new() };
        caller.end.crosses(Dir::Out, &invite(1, false, &offer));
        caller
    }

    fn own(&self, turn: Turn<'_>) -> String {
        if self.is_secured {
            self.end.writes("", turn)
        } else {
            sdp(PARTY, "0", "")
        }
    }

    /// The system's description with its audio at `at`, under the key all
    /// `byte` where it has one.
    fn stated(&self, byte: u8, at: &str) -> String {
        if self.is_secured {
            stated(&crypto("1", &key(SUITE, byte))).replace("30000", at.split(':').nth(1).unwrap())
        } else {
            sdp(at, "0", "")
        }
    }

    /// The system's UPDATE of its audio to `at`, and the party's `status` to
    /// it.
    fn updated(&self, byte: u8, at: &str, status: u16) {
        let offer = self.stated(byte, at);
        let update = message("UPDATE sip:x@192.0.2.10 SIP/2.0", "1 UPDATE", true, &offer);
        self.end.crosses(Dir::In, &update);
        let own = match status {
            200 => self.own(Turn::Answer(offer.as_bytes())),
            _ => String::new(),
        };
        self.end.crosses(Dir::Out, &answer(status, "1 UPDATE", &own));
    }

    /// Of the packets the party says from now, how many go to the system's
    /// first address, and how many to [`MOVED`].
    async fn says(self) -> (usize, usize) {
        self.end.talks();
        let (_, trace) = self.end.ended().await;
        (recorded_to(&trace, SYSTEM), recorded_to(&trace, MOVED))
    }
}

/// `wire` on the dialog of another callee.
fn of_another(wire: Vec<u8>) -> Vec<u8> {
    String::from_utf8(wire).expect("text").replace("tag=b1", "tag=b2").into_bytes()
}

/// The system's UPDATE before the 2xx moves its audio, and the 2xx repeats the
/// description that answered the INVITE first.
#[tokio::test(start_paused = true)]
async fn a_2xx_that_repeats_the_first_answer_leaves_the_audio_where_it_moved() {
    for is_secured in [false, true] {
        let caller = Caller::of(is_secured).await;
        let first = caller.stated(7, SYSTEM);
        caller.end.crosses(Dir::In, &answer(183, "1 INVITE", &first));
        caller.updated(8, MOVED, 200);
        caller.end.answered(1, &first);
        assert_eq!(caller.says().await, (0, 30), "SRTP: {is_secured}");
    }
}

/// Two callees answer early, the second last; the first accepts, its answer
/// given already.
#[tokio::test(start_paused = true)]
async fn a_2xx_with_no_description_takes_the_audio_to_its_own_callee() {
    for is_secured in [false, true] {
        let caller = Caller::of(is_secured).await;
        caller.end.crosses(Dir::In, &answer(183, "1 INVITE", &caller.stated(7, SYSTEM)));
        let second = answer(183, "1 INVITE", &caller.stated(8, MOVED));
        caller.end.crosses(Dir::In, &of_another(second));
        caller.end.answered(1, "");
        assert_eq!(caller.says().await, (30, 0), "SRTP: {is_secured}");
    }
}

/// With no exchange since, the first 2xx is the answer, whatever an early
/// response stated before it.
#[tokio::test(start_paused = true)]
async fn a_2xx_with_another_description_than_the_early_one_is_the_answer() {
    for is_secured in [false, true] {
        let caller = Caller::of(is_secured).await;
        caller.end.crosses(Dir::In, &answer(183, "1 INVITE", &caller.stated(7, SYSTEM)));
        caller.end.answered(1, &caller.stated(8, MOVED));
        assert_eq!(caller.says().await, (0, 30), "SRTP: {is_secured}");
    }
}

/// An UPDATE the party refuses moves nothing, and the 2xx repeats the answer
/// in force.
#[tokio::test(start_paused = true)]
async fn an_update_refused_before_the_2xx_moves_nothing() {
    for is_secured in [false, true] {
        let caller = Caller::of(is_secured).await;
        let first = caller.stated(7, SYSTEM);
        caller.end.crosses(Dir::In, &answer(183, "1 INVITE", &first));
        caller.updated(8, MOVED, 488);
        caller.end.answered(1, &first);
        assert_eq!(caller.says().await, (30, 0), "SRTP: {is_secured}");
    }
}

/// A party's `method` on the dialog, its number `cseq`, with `body`.
fn request(method: &str, cseq: u32, body: &str) -> Vec<u8> {
    message(&format!("{method} sip:x@192.0.2.1 SIP/2.0"), &format!("{cseq} {method}"), true, body)
}

/// The party acknowledges the next reliable response before the system answers
/// the offer of its first PRACK (RFC 3262 §5).
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_prack_s_offer_moves_the_audio_past_the_next_prack() {
    for is_secured in [false, true] {
        let caller = Caller::of(is_secured).await;
        let end = &caller.end;
        end.crosses(Dir::In, &answer(183, "1 INVITE", &caller.stated(7, SYSTEM)));
        end.crosses(Dir::Out, &request("PRACK", 2, &caller.own(Turn::Offer)));
        end.crosses(Dir::In, &answer(180, "1 INVITE", ""));
        end.crosses(Dir::Out, &request("PRACK", 3, ""));
        end.crosses(Dir::In, &answer(200, "2 PRACK", &caller.stated(8, MOVED)));
        end.crosses(Dir::In, &answer(200, "3 PRACK", ""));
        assert_eq!(caller.says().await, (0, 30), "SRTP: {is_secured}");
    }
}

/// The 2xx that made the offer of an INVITE with none is sent again after the
/// party's re-INVITE moved the audio, and its ACK with it (RFC 3261 §13.2.1,
/// §13.3.1.4).
#[tokio::test(start_paused = true)]
async fn a_2xx_that_repeats_its_late_offer_leaves_the_audio_where_it_moved() {
    for is_secured in [false, true] {
        let caller = Caller::offering(is_secured, false).await;
        let (end, late) = (&caller.end, caller.stated(7, SYSTEM));
        end.answered(1, &late);
        let acked = request("ACK", 1, &caller.own(Turn::Answer(late.as_bytes())));
        end.crosses(Dir::Out, &acked);
        end.crosses(Dir::Out, &invite(2, true, &caller.own(Turn::Offer)));
        end.answered(2, &caller.stated(8, MOVED));
        end.crosses(Dir::Out, &request("ACK", 2, ""));
        end.answered(1, &late);
        end.crosses(Dir::Out, &acked);
        assert_eq!(caller.says().await, (0, 30), "SRTP: {is_secured}");
    }
}
