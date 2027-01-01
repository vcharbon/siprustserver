//! The description in the answer to an OPTIONS inside a call states what its
//! author can do (RFC 3261 §11.2): it is no offer and no answer, and the
//! session stays as it was. With RTP as with SRTP.

use pivot_interpreter::Dir;
use srtp::Suite;

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite, message, sdp};

const SUITE: Suite = Suite::AeadAes128Gcm;
const ELSEWHERE: &str = "192.0.2.1:30020";

/// An answered call, the party's media RTP or SRTP.
async fn answered_call(is_secured: bool) -> End {
    if is_secured {
        let end = End::under(&[SUITE]).await;
        end.offers();
        end.answered(1, &stated(&crypto("1", &key(SUITE, 7))));
        return end;
    }
    let end = End::of(None).await;
    end.crosses(Dir::Out, &invite(1, false, &sdp(PARTY, "0", "")));
    end.answered(1, &sdp(SYSTEM, "0", ""));
    end
}

/// An OPTIONS sent in `dir`, its 200 stating `described`.
fn asked(end: &End, dir: Dir, described: &str) {
    let back = if dir == Dir::Out { Dir::In } else { Dir::Out };
    end.crosses(dir, &message("OPTIONS sip:x@192.0.2.1 SIP/2.0", "2 OPTIONS", true, ""));
    end.crosses(back, &answer(200, "2 OPTIONS", described));
}

/// Of the packets the party says from now, how many go to the system's
/// address, and how many elsewhere.
async fn says(end: End) -> (usize, usize) {
    end.talks();
    let (_, trace) = end.ended().await;
    (recorded_to(&trace, SYSTEM), recorded_to(&trace, ELSEWHERE))
}

#[tokio::test(start_paused = true)]
async fn what_the_system_answers_an_options_with_moves_no_audio() {
    for is_secured in [false, true] {
        let end = answered_call(is_secured).await;
        asked(&end, Dir::Out, &sdp(ELSEWHERE, "0", ""));
        assert_eq!(says(end).await, (30, 0), "SRTP: {is_secured}");
    }
}

#[tokio::test(start_paused = true)]
async fn what_the_party_answers_an_options_with_withholds_no_audio() {
    for is_secured in [false, true] {
        let end = answered_call(is_secured).await;
        asked(&end, Dir::In, &sdp(PARTY, "0", "a=inactive\r\n"));
        assert_eq!(says(end).await, (30, 0), "SRTP: {is_secured}");
    }
}
