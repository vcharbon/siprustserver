//! A party that answers a stream at port 0 sends nothing on it (RFC 3264
//! §6). Where the description its case stores refuses the stream, that is
//! the call as it was; where the offer is not one its lane takes, it fails
//! the cell and says why.

use pivot_interpreter::{Carrier, Dir};
use pivot_schema::bundle::Failure;
use srtp::Suite;

use super::end_tests::*;
use super::LegSrtp;
use crate::media::director::LegRun;
use crate::media::fold::tests::{answer, invite, sdp};

/// The party, its media SRTP or not.
async fn party(secured: bool) -> End {
    let suites = vec![Suite::AeadAes128Gcm];
    End::of(secured.then(|| LegSrtp { suites, nonce: "cell-1".into() })).await
}

/// The party offered `offer` answers with `own`, the description its case
/// stores, and is to talk from then on: its answer, and what
/// [`after_talking`] finds.
async fn answering(end: End, offer: &str, own: &str) -> (String, usize, Vec<Failure>) {
    end.crosses(Dir::In, &invite(1, false, offer));
    let own = end.carried(Carrier::Response("INVITE"), own);
    end.crosses(Dir::Out, &answer(200, "1 INVITE", &own));
    let (taken, failures) = after_talking(end).await;
    (own, taken, failures)
}

/// How many packets the system took once the party was to talk, and what
/// fails where the other party of the call listens.
async fn after_talking(end: End) -> (usize, Vec<Failure>) {
    end.talks();
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    let taken = end.taken().len();
    let (run, trace) = end.ended().await;
    let mut other = LegRun { starts: Vec::new(), ..run.clone() };
    other.plan.leg = "B".into();
    other.plan.plays.clear();
    (other.srtp, other.declined) = (None, Vec::new());
    (taken, failures_among(&[run, other], &trace))
}

/// A case whose own description refuses the stream is played as it was: the
/// party says nothing and owes nothing.
#[tokio::test(start_paused = true)]
async fn a_stream_the_case_refuses_is_neither_sent_nor_owed() {
    let refused = sdp(PARTY, "0", "").replace("m=audio 40000", "m=audio 0");
    for secured in [false, true] {
        let offer = if secured {
            stated(&crypto("1", &key(Suite::AeadAes128Gcm, 7)))
        } else {
            sdp(SYSTEM, "0", "")
        };
        let (own, taken, failures) = answering(party(secured).await, &offer, &refused).await;
        assert!(own.contains("m=audio 0 "), "{own}");
        assert_eq!((taken, failures), (0, Vec::new()), "secured: {secured}");
    }
}

/// So is one whose description no line of is the lane's to write.
#[tokio::test(start_paused = true)]
async fn a_stream_the_case_refuses_as_stored_is_neither_sent_nor_owed() {
    let refused = sdp(PARTY, "0", "").replace("m=audio 40000", "m=audio 0");
    let end = party(false).await;
    end.stores(&refused);
    end.crosses(Dir::In, &invite(1, false, &sdp(SYSTEM, "0", "")));
    end.crosses(Dir::Out, &answer(200, "1 INVITE", &refused));
    assert_eq!(after_talking(end).await, (0, Vec::new()));
}

/// An offer that is not what the lane states for the party, each in turn:
/// SRTP to a party of RTP, RTP to a party of SRTP, and no audio where its own
/// description has one. It sends nothing, and the cell fails for what its
/// listener misses and for the reason.
#[tokio::test(start_paused = true)]
async fn a_stream_the_party_refuses_against_its_case_fails_the_cell() {
    let secure_offer = stated(&crypto("1", &key(Suite::AeadAes128Gcm, 7)));
    let video = sdp(SYSTEM, "0", "").replace("m=audio", "m=video");
    for (secured, offer, reason) in [
        (false, secure_offer, "secured-profile"),
        (true, sdp(SYSTEM, "0", ""), "plain-profile"),
        (true, video.clone(), "no-stream"),
        (true, sdp(SYSTEM, "0", "").replace("m=audio 30000", "m=audio 0"), "no-stream"),
    ] {
        let end = party(secured).await;
        let (own, taken, failures) = answering(end, &offer, &sdp(PARTY, "0", "")).await;
        assert!(own.contains("m=audio 0 "), "{reason}: {own}");
        assert_eq!(taken, 0, "{reason}: sent on a stream it refused");
        let said = |failure: &Failure| match failure {
            Failure::MediaKeyRefused { fault, .. } => Some(fault.clone()),
            _ => None,
        };
        let faults: Vec<String> = failures.iter().filter_map(said).collect();
        assert_eq!(faults, [reason], "{failures:?}");
        let lost = failures.iter().any(|failure| matches!(failure, Failure::MediaLost { .. }));
        assert!(lost, "{reason}: {failures:?}");
    }
}
