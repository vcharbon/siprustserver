//! Where the keys of a leg come from and when they change: the offers and
//! answers outside an INVITE and its 200, the offers a secured party takes
//! nothing of, and a system that moves.

use pivot_interpreter::{Carrier, Dir};
use pivot_schema::bundle::Failure;
use scenario_harness::Turn;
use srtp::{Protector, Suite, Unprotector};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite, message, sdp};

const SUITE: Suite = Suite::AeadAes128Gcm;

/// The system's 30 packets under the key all `byte`, heard by the party;
/// what the party took of them.
async fn heard_under(end: End, byte: u8) -> u64 {
    let mut protector = Protector::new(key(SUITE, byte), places());
    end.sent((1..=30).map(|seq| protected(&mut protector, &packet(0xB, seq)))).await;
    let (run, _) = end.ended().await;
    srtp_of(&run).unprotected
}

/// The faults the run of `end` ends with.
async fn faults_of(end: End) -> Vec<String> {
    let (run, trace) = end.ended().await;
    let kind = |failure: Failure| match failure {
        Failure::MediaKeyRefused { fault, .. } => Some(fault),
        _ => None,
    };
    failures(&run, &trace).into_iter().filter_map(kind).collect()
}

/// An INVITE with no offer: the 200 offers and the ACK answers, or the
/// reliable 183 offers and its PRACK answers (RFC 3264 §5, RFC 3262 §5).
#[tokio::test(start_paused = true)]
async fn a_late_offer_is_answered_by_the_ack_or_the_prack() {
    for (status, method) in [(200, "ACK"), (183, "PRACK")] {
        let end = End::under(&[SUITE]).await;
        end.crosses(Dir::Out, &invite(1, false, ""));
        let offer = stated(&crypto("3", &key(SUITE, 7)));
        end.crosses(Dir::In, &answer(status, "1 INVITE", &offer));
        let carrier = Carrier::Request(method);
        let own = end.carried(carrier, &sdp(PARTY, "0", ""));
        let lines = read(&own).1;
        assert_eq!((lines.len(), lines[0].0.as_str()), (1, "3"), "{method} answers: {own}");
        let first = format!("{method} sip:bob@example.com SIP/2.0");
        end.crosses(Dir::Out, &message(&first, &format!("2 {method}"), true, &own));
        assert_eq!(heard_under(end, 7).await, 30, "{method}");
    }
}

/// What a system offers that no key may be taken of is refused at port 0,
/// under its own profile, and said.
#[tokio::test(start_paused = true)]
async fn an_offer_no_key_may_be_taken_of_is_refused() {
    let other = stated(&crypto("1", &key(Suite::AeadAes256Gcm, 7)));
    let plain = sdp(SYSTEM, "0", "");
    for (offer, profile, kind) in
        [(other, "RTP/SAVP", "no-suite"), (plain, "RTP/AVP", "plain-profile")]
    {
        let end = End::under(&[SUITE]).await;
        end.crosses(Dir::In, &invite(1, false, &offer));
        let own = end.writes("", Turn::Answer(offer.as_bytes()));
        assert!(own.contains(&format!("m=audio 0 {profile} 0")), "{own}");
        assert!(!own.contains("a=crypto"), "{own}");
        end.crosses(Dir::Out, &answer(200, "1 INVITE", &own));
        assert_eq!(faults_of(end).await, [kind]);
    }
}

/// A system that answers with the party's own key secures nothing.
#[tokio::test(start_paused = true)]
async fn the_party_s_own_key_given_back_is_refused() {
    let end = End::under(&[SUITE]).await;
    let lines = read(&end.offers()).1;
    end.answered(1, &stated(&crypto("1", &key_of(&lines[0]))));
    assert_eq!(faults_of(end).await, ["own-key"]);
}

/// A system that moves to another address, its key with it, is answered
/// under a new one though the party's text is the same: the peer there never
/// held its counters (RFC 4568 §7.1.4).
#[tokio::test(start_paused = true)]
async fn a_system_that_moved_is_answered_under_a_new_key() {
    let end = End::under(&[SUITE]).await;
    let first = read(&end.offers()).1;
    end.answered(1, &stated(&crypto("1", &key(SUITE, 7))));
    let offer = stated(&crypto("1", &key(SUITE, 8))).replace("30000", "30020");
    end.crosses(Dir::In, &invite(2, true, &offer));
    let own = end.writes("", Turn::Answer(offer.as_bytes()));
    assert_ne!(read(&own).1[0].2, first[0].2, "a new draw");
    end.crosses(Dir::Out, &answer(200, "2 INVITE", &own));
    assert_eq!(heard_under(end, 8).await, 30);
}

/// The streams of one description are each offered a key of their own (RFC
/// 4568 §6.1).
#[tokio::test(start_paused = true)]
async fn no_two_streams_are_offered_one_key() {
    let end = End::under(&[SUITE]).await;
    let video = "m=video 40002 RTP/AVP 31\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:stored\r\n";
    let offer = end.writes(video, Turn::Offer);
    let params: Vec<&str> = offer.lines().filter(|line| line.starts_with("a=crypto:")).collect();
    assert_eq!(params.len(), 2, "one a stream: {offer}");
    assert_ne!(params[0], params[1]);
    assert!(!offer.contains("stored") && !offer.contains("RTP/AVP"), "{offer}");
    let again = end.writes(video, Turn::Offer);
    assert_eq!(again, offer, "the same description states the same keys");
}

/// A stream keyed by DTLS is no SDES stream: it rides as written.
#[tokio::test(start_paused = true)]
async fn a_stream_keyed_otherwise_rides_as_written() {
    let end = End::under(&[SUITE]).await;
    let own = sdp(PARTY, "0", "a=fingerprint:sha-1 00\r\n").replace("RTP/AVP", "UDP/TLS/RTP/SAVP");
    assert_eq!(end.carried(Carrier::Request("INVITE"), &own), own);
}

/// The 200 that repeats the answer of a 183 leaves each key and its counters
/// as they are.
#[tokio::test(start_paused = true)]
async fn a_repeated_answer_changes_no_key() {
    let end = End::under(&[SUITE]).await;
    let lines = read(&end.offers()).1;
    let answering = stated(&crypto("1", &key(SUITE, 7)));
    end.crosses(Dir::In, &answer(183, "1 INVITE", &answering));
    end.talks();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    end.answered(1, &answering);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let mut unprotector = Unprotector::new(key_of(&lines[0]), places());
    let mut said = end.taken();
    assert_eq!(said.len(), 30);
    assert!(said.iter_mut().all(|wire| unprotector.unprotect_rtp(wire).is_ok()));
    let (run, _) = end.ended().await;
    assert_eq!((srtp_of(&run).own_keys, srtp_of(&run).far_keys), (1, 1));
}

/// Before the 2xx the party moves, and the system refreshes its session with
/// the very offer of its INVITE: the 2xx answers the INVITE still, and states
/// the key in force.
#[tokio::test(start_paused = true)]
async fn an_offer_made_again_by_an_update_leaves_the_invite_s_answer_its_own() {
    let end = End::under(&[SUITE]).await;
    let offer = stated(&crypto("1", &key(SUITE, 7)));
    let update = |cseq: u32, body: &str| {
        message("UPDATE sip:x@192.0.2.10 SIP/2.0", &format!("{cseq} UPDATE"), true, body)
    };
    end.crosses(Dir::In, &invite(1, false, &offer));
    let early = end.writes("", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(183, "1 INVITE", &early));
    let moved = "192.0.2.10:40010";
    let own = end.writes_at(moved, "", Turn::Offer);
    end.crosses(Dir::Out, &update(1, &own));
    end.crosses(Dir::In, &answer(200, "1 UPDATE", &offer));
    end.crosses(Dir::In, &update(2, &offer));
    let again = end.writes_at(moved, "", Turn::Answer(offer.as_bytes()));
    end.crosses(Dir::Out, &answer(200, "2 UPDATE", &again));
    let last = end.writes("", Turn::Answer(offer.as_bytes()));
    assert!(read(&last).1[0].2 == read(&again).1[0].2, "the 2xx states another key");
}

/// Of a reliable 183 that offers, its PRACK answered, and a later exchange:
/// the party's 2xx states the key in force (RFC 3261 §13.2.1).
#[tokio::test(start_paused = true)]
async fn a_2xx_after_a_late_offer_was_answered_states_the_key_in_force() {
    let end = End::under(&[SUITE]).await;
    end.crosses(Dir::In, &invite(1, false, ""));
    let response = Carrier::Response("INVITE");
    let own = sdp(PARTY, "0", "");
    let early = end.carried(response, &own);
    end.crosses(Dir::Out, &answer(183, "1 INVITE", &early));
    let prack = message(
        "PRACK sip:x@192.0.2.10 SIP/2.0",
        "2 PRACK",
        true,
        &stated(&crypto("1", &key(SUITE, 7))),
    );
    end.crosses(Dir::In, &prack);
    let offer = stated(&crypto("1", &key(SUITE, 8))).replace("30000", "30020");
    let update = message("UPDATE sip:x@192.0.2.10 SIP/2.0", "3 UPDATE", true, &offer);
    end.crosses(Dir::In, &update);
    let second = end.carried(Carrier::Response("UPDATE"), &own);
    end.crosses(Dir::Out, &answer(200, "3 UPDATE", &second));
    let last = end.carried(response, &sdp(PARTY, "0", "a=ptime:20\r\n"));
    end.crosses(Dir::Out, &answer(200, "1 INVITE", &last));
    let key_in = |description: &str| read(description).1.remove(0).2;
    assert!(key_in(&second) != key_in(&early), "the system moved");
    assert!(key_in(&last) == key_in(&second), "the 2xx states another key");
    assert_eq!(heard_under(end, 8).await, 30);
}
