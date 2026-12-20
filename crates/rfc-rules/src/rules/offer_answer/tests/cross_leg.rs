//! A relay's two legs at rest against each other.

use super::*;
use crate::verdict::RelayedPlan;

const RELAY: &str = "10.0.0.9:5060";
const CAROL: &str = "10.0.0.3:5080";

/// The relay's own answer rejecting the one stream.
const RELAY_REJECTS_ALL: &str =
    "v=0\r\no=relay 2 2 IN IP4 10.0.0.9\r\ns=-\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n";

/// One audio stream, PCMU alone.
const ANSWER_PCMU: &str = "v=0\r\n\
o=bob 2 2 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0\r\n\
a=sendrecv\r\n";

/// Audio kept, video rejected.
const ANSWER_VIDEO_REJECTED: &str = "v=0\r\n\
o=bob 2 2 IN IP4 10.0.0.2\r\n\
s=-\r\n\
t=0 0\r\n\
m=audio 50000 RTP/AVP 0\r\n\
a=sendrecv\r\n\
m=video 0 RTP/AVP 96\r\n";

/// `m` moved onto `call`, From tag `from`, To tag `to`.
fn on(m: Msg, call: &str, from: &str, to: Option<&str>) -> Msg {
    Msg {
        call_id: call.to_string(),
        from_tag: Some(from.to_string()),
        to_tag: to.map(str::to_string),
        ..m
    }
}

/// Alice calls the relay on `a`, the relay calls Bob on `b`: Alice's offer,
/// the offer the relay sends Bob, Bob's answer, the answer the relay sends
/// Alice; then each side ACKs and Alice hangs up through the relay.
fn relayed(alice_offer: &str, bob_offer: &str, bob_answer: &str, alice_answer: &str) -> Vec<Msg> {
    vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, Some(alice_offer)), "a", "at", None),
        on(req(2, RELAY, BOB, "INVITE", 1, None, Some(bob_offer)), "b", "rt", None),
        on(resp(3, BOB, RELAY, 200, 1, "INVITE", Some(bob_answer)), "b", "rt", Some("bt")),
        on(req(4, RELAY, BOB, "ACK", 1, Some("bt"), None), "b", "rt", Some("bt")),
        on(resp(5, RELAY, ALICE, 200, 1, "INVITE", Some(alice_answer)), "a", "at", Some("ra")),
        on(req(6, ALICE, RELAY, "ACK", 1, Some("ra"), None), "a", "at", Some("ra")),
        on(req(7, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(8, RELAY, BOB, "BYE", 2, Some("bt"), None), "b", "rt", Some("bt")),
    ]
}

fn differences(msgs: &[Msg]) -> Vec<String> {
    let f = violations(&RelayedSessionPlanAgrees, msgs);
    assert!(f.len() <= 1, "{f:?}");
    match f.first().map(|f| &f.decision) {
        Some(Decision::Violated(Evidence::RelayedPlanDiverged(RelayedPlan {
            plan_differences,
            ..
        }))) => plan_differences.clone(),
        Some(other) => panic!("{other:?}"),
        None => Vec::new(),
    }
}

#[test]
fn a_relay_passing_each_description_through_is_clean() {
    let msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_1AUDIO, ANSWER_1AUDIO);
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert_eq!(all.len(), 1, "one rest judged: {all:?}");
    assert!(matches!(all[0].decision, Decision::Compliant), "{all:?}");
    assert_eq!((all[0].emitter.as_str(), all[0].anchor), (RELAY, 4), "the relay's 200 to Alice");
}

#[test]
fn a_stream_the_relay_dropped_toward_the_called_party_is_flagged() {
    let msgs = relayed(OFFER_2MEDIA, OFFER_1AUDIO, ANSWER_PCMU, ANSWER_2MEDIA);
    let d = differences(&msgs);
    assert!(
        d.iter().any(|l| l.contains("stream 1: live on the calling leg, absent from the other")),
        "{d:?}"
    );
}

#[test]
fn a_stream_rejected_on_one_leg_and_live_on_the_other_is_flagged() {
    let msgs = relayed(OFFER_2MEDIA, OFFER_2MEDIA, ANSWER_VIDEO_REJECTED, ANSWER_2MEDIA);
    let d = differences(&msgs);
    assert!(d.iter().any(|l| l.contains("stream 1: rejected on the called leg only")), "{d:?}");
}

#[test]
fn a_format_the_called_party_never_stated_is_flagged() {
    let msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_PCMU, ANSWER_1AUDIO);
    let d = differences(&msgs);
    assert_eq!(d, ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]);
}

#[test]
fn a_format_only_the_called_leg_agreed_is_flagged() {
    let msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_1AUDIO, ANSWER_PCMU);
    assert_eq!(
        differences(&msgs),
        ["stream 0: opus/48000/2 agreed on the called leg, not on the calling leg"]
    );
}

/// With a second outbound leg live the wire does not say which one Alice's
/// session follows: no verdict.
#[test]
fn two_live_outbound_legs_decide_nothing() {
    let mut msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_PCMU, ANSWER_1AUDIO);
    let bye = msgs.split_off(6);
    msgs.extend([
        on(req(10, RELAY, CAROL, "INVITE", 1, None, Some(OFFER_1AUDIO)), "c", "rc", None),
        on(resp(11, CAROL, RELAY, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "c", "rc", Some("ct")),
        on(req(12, RELAY, CAROL, "ACK", 1, Some("ct"), None), "c", "rc", Some("ct")),
    ]);
    msgs.extend(bye);
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert_eq!(all.len(), 1, "only the rest before Carol answered: {all:?}");
    assert!(all[0].anchor == 4);
}

const MEDIA: &str = "10.0.0.4:5090";

/// Bob hangs up while the relay rings Carol and a media resource. Carol
/// answers a plan Alice's leg does not hold, the media resource answers in
/// the same instant and the relay releases it, then the relay re-offers
/// Carol's plan to Alice. Alice hangs up.
fn handed_over_to_a_new_leg() -> Vec<Msg> {
    let mut msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_1AUDIO, ANSWER_1AUDIO);
    msgs.truncate(6);
    msgs.extend([
        on(req(10, RELAY, CAROL, "INVITE", 1, None, Some(OFFER_1AUDIO)), "c", "rc", None),
        on(req(20, BOB, RELAY, "BYE", 1, Some("rt"), None), "b", "bt", Some("rt")),
        on(resp(21, RELAY, BOB, 200, 1, "BYE", None), "b", "bt", Some("rt")),
        on(req(22, RELAY, MEDIA, "INVITE", 1, None, Some(OFFER_1AUDIO)), "m", "rm", None),
        on(resp(30, CAROL, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "c", "rc", Some("ct")),
        on(resp(31, MEDIA, RELAY, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "m", "rm", Some("mt")),
        on(req(32, RELAY, CAROL, "ACK", 1, Some("ct"), None), "c", "rc", Some("ct")),
        on(req(33, RELAY, MEDIA, "ACK", 1, Some("mt"), None), "m", "rm", Some("mt")),
        on(req(34, RELAY, MEDIA, "BYE", 2, Some("mt"), None), "m", "rm", Some("mt")),
        on(
            req(200_000, RELAY, ALICE, "INVITE", 1, Some("at"), Some(ANSWER_PCMU)),
            "a",
            "ra",
            Some("at"),
        ),
        on(resp(200_100, ALICE, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "a", "ra", Some("at")),
        on(req(200_200, RELAY, ALICE, "ACK", 1, Some("at"), None), "a", "ra", Some("at")),
        on(req(2_000_000, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(2_000_100, RELAY, CAROL, "BYE", 2, Some("ct"), None), "c", "rc", Some("ct")),
    ]);
    msgs
}

/// The rest Carol's answer begins ends as the media resource's leg, placed
/// before she answered, confirms: a hand-over, not a settled rest, so it is
/// not judged. The rest after the
/// re-offer is, and agrees.
#[test]
fn a_rest_a_new_legs_confirmation_ends_is_not_judged() {
    let msgs = handed_over_to_a_new_leg();
    assert_eq!(differences(&msgs), Vec::<String>::new());
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert!(all.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{all:?}");
}

/// Bob hangs up beside Carol's leg. The relay's bodyless re-INVITE to Carol is
/// refused, the relay ACKs the refusal and gives Carol up with its BYE
/// `after_us` after it; Alice hangs up later.
fn refused_then_given_up(after_us: u64) -> Vec<Msg> {
    let mut msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_1AUDIO, ANSWER_1AUDIO);
    msgs.truncate(6);
    msgs.extend([
        on(req(10, RELAY, CAROL, "INVITE", 1, None, Some(OFFER_1AUDIO)), "c", "rc", None),
        on(resp(11, CAROL, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "c", "rc", Some("ct")),
        on(req(12, RELAY, CAROL, "ACK", 1, Some("ct"), None), "c", "rc", Some("ct")),
        on(req(50_000, BOB, RELAY, "BYE", 1, Some("rt"), None), "b", "bt", Some("rt")),
        on(resp(50_001, RELAY, BOB, 200, 1, "BYE", None), "b", "bt", Some("rt")),
        on(req(250_000, RELAY, CAROL, "INVITE", 2, Some("ct"), None), "c", "rc", Some("ct")),
        on(resp(800_000, CAROL, RELAY, 488, 2, "INVITE", None), "c", "rc", Some("ct")),
        on(req(800_001, RELAY, CAROL, "ACK", 2, Some("ct"), None), "c", "rc", Some("ct")),
        on(
            req(800_000 + after_us, RELAY, CAROL, "BYE", 3, Some("ct"), None),
            "c",
            "rc",
            Some("ct"),
        ),
        on(req(5_000_000, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
    ]);
    msgs
}

/// The refusal begins a rest the relay's own BYE ends within T1: the relay
/// gave that leg up at once, and the rest is no occasion. Kept past T1, the
/// rest is the relay's to carry, and it is judged.
#[test]
fn a_rest_the_relay_ends_with_the_called_leg_is_no_occasion() {
    assert_eq!(differences(&refused_then_given_up(100_000)), Vec::<String>::new());
    assert_eq!(
        differences(&refused_then_given_up(500_001)),
        ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]
    );
}

/// The relay answers Alice before it realigns her: the rest its own re-offer
/// ends is not judged, the realigned one is.
#[test]
fn a_rest_the_relay_ends_with_its_own_offer_is_not_judged() {
    let mut msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_PCMU, ANSWER_1AUDIO);
    let bye = msgs.split_off(6);
    msgs.extend([
        on(req(9, RELAY, ALICE, "INVITE", 1, Some("at"), Some(ANSWER_PCMU)), "a", "ra", Some("at")),
        on(resp(10, ALICE, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "a", "ra", Some("at")),
        on(req(11, RELAY, ALICE, "ACK", 1, Some("at"), None), "a", "ra", Some("at")),
    ]);
    msgs.extend(bye);
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert_eq!(all.len(), 1, "{all:?}");
    assert!(matches!(all[0].decision, Decision::Compliant), "{all:?}");
    assert_eq!(all[0].anchor, 6, "the relay's re-offer to Alice");
}

/// The same re-offer refused (488) and never retried, the call going on: the
/// rest the refusal leaves is judged, and the legs still differ.
#[test]
fn a_rest_after_the_relays_refused_realignment_is_judged() {
    let mut msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_PCMU, ANSWER_1AUDIO);
    let bye = msgs.split_off(6);
    msgs.extend([
        on(req(9, RELAY, ALICE, "INVITE", 1, Some("at"), Some(ANSWER_PCMU)), "a", "ra", Some("at")),
        on(resp(10, ALICE, RELAY, 488, 1, "INVITE", None), "a", "ra", Some("at")),
        on(req(11, RELAY, ALICE, "ACK", 1, Some("at"), None), "a", "ra", Some("at")),
    ]);
    msgs.extend(bye);
    assert_eq!(
        differences(&msgs),
        ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]
    );
}

/// A slot the other leg never had, kept rejected (RFC 3264 §8), agrees.
#[test]
fn a_rejected_slot_the_other_leg_never_had_agrees() {
    let msgs = relayed(OFFER_2MEDIA, OFFER_1AUDIO, ANSWER_PCMU, ANSWER_VIDEO_REJECTED);
    assert!(differences(&msgs).is_empty());
}

/// A description by `who` at `addr`, one `m=` line per entry of `streams`.
fn described(who: &str, addr: &str, streams: &[&str]) -> String {
    let media: String = streams.iter().map(|m| format!("m={m}\r\n")).collect();
    format!("v=0\r\no={who} 1 1 IN IP4 {addr}\r\ns=-\r\nt=0 0\r\n{media}")
}

/// Bob answers the one offered stream with a second `m=` line of his own
/// (RFC 3264 §6 forbids it), which the relay leaves out toward Alice: a line
/// past its offer answers no stream, so it is no part of Bob's plan.
#[test]
fn an_answer_line_past_its_offer_is_no_part_of_the_plan() {
    let offer = described("alice", "10.0.0.1", &["audio 49170 RTP/AVP 0"]);
    let bobs = described("bob", "10.0.0.2", &["audio 50000 RTP/AVP 0", "video 50002 RTP/AVP 96"]);
    let alices = described("bob", "10.0.0.2", &["audio 50000 RTP/AVP 0"]);
    assert!(differences(&relayed(&offer, &offer, &bobs, &alices)).is_empty());
}

/// Alice's offer keeps a rejected slot her session had before (RFC 3264 §8)
/// above two new video streams; the offer the relay places has no such slot.
fn alice_with_a_rejected_slot_above_two_videos(alices: &[&str]) -> Vec<Msg> {
    let alice_offer = described(
        "alice",
        "10.0.0.1",
        &[
            "audio 49170 RTP/AVP 0",
            "video 0 RTP/AVP 96",
            "video 49174 RTP/AVP 96",
            "video 49176 RTP/AVP 96",
        ],
    );
    let bob_offer = described(
        "relay",
        "10.0.0.1",
        &["audio 49170 RTP/AVP 0", "video 49174 RTP/AVP 96", "video 49176 RTP/AVP 96"],
    );
    let bob_answer = described(
        "bob",
        "10.0.0.2",
        &["audio 50000 RTP/AVP 0", "video 0 RTP/AVP 96", "video 50004 RTP/AVP 96"],
    );
    relayed(&alice_offer, &bob_offer, &bob_answer, &described("bob", "10.0.0.2", alices))
}

/// Bob rejects the first new video and takes the second: Alice's answer
/// states each stream's fate at the position of the stream it answers, past
/// her rejected slot. A slot offered at port 0 carries no stream, so the
/// legs agree.
#[test]
fn streams_agree_past_a_rejected_slot_one_leg_alone_keeps() {
    let msgs = alice_with_a_rejected_slot_above_two_videos(&[
        "audio 50000 RTP/AVP 0",
        "video 0 RTP/AVP 96",
        "video 0 RTP/AVP 96",
        "video 50004 RTP/AVP 96",
    ]);
    assert!(differences(&msgs).is_empty());
}

/// The same answer reaching Alice by position on Bob's table: her first new
/// video live, her second rejected, the reverse of what Bob agreed.
#[test]
fn a_stream_fate_laid_on_the_wrong_stream_is_flagged() {
    let msgs = alice_with_a_rejected_slot_above_two_videos(&[
        "audio 50000 RTP/AVP 0",
        "video 0 RTP/AVP 96",
        "video 50004 RTP/AVP 96",
        "video 0 RTP/AVP 96",
    ]);
    assert_eq!(
        differences(&msgs),
        [
            "stream 2 (the called leg's 1): rejected on the called leg only",
            "stream 3 (the called leg's 2): rejected on the calling leg only",
        ]
    );
}

/// A `bundle-only` line is offered at port 0 yet puts a stream up (RFC 8843
/// §6): Bob taking the video the relay offered him bundle-only while the
/// relay tells Alice it is rejected is flagged.
#[test]
fn a_bundle_only_stream_is_part_of_the_plan() {
    let alice_offer =
        described("alice", "10.0.0.1", &["audio 49170 RTP/AVP 0", "video 49172 RTP/AVP 96"]);
    let bob_offer = format!(
        "{}a=bundle-only\r\n",
        described("relay", "10.0.0.9", &["audio 49170 RTP/AVP 0", "video 0 RTP/AVP 96"])
    );
    let bob_answer =
        described("bob", "10.0.0.2", &["audio 50000 RTP/AVP 0", "video 50002 RTP/AVP 96"]);
    let alice_answer =
        described("bob", "10.0.0.2", &["audio 50000 RTP/AVP 0", "video 0 RTP/AVP 96"]);
    let msgs = relayed(&alice_offer, &bob_offer, &bob_answer, &alice_answer);
    assert_eq!(differences(&msgs), ["stream 1: rejected on the calling leg only"]);
}

/// Bob rejects the only stream while the relay tells Alice it is live: the
/// legs disagree, whoever authored the rejection.
#[test]
fn a_stream_rejected_by_the_called_party_and_live_toward_the_caller_is_flagged() {
    const REJECT_ALL: &str =
        "v=0\r\no=bob 2 2 IN IP4 10.0.0.2\r\ns=-\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n";
    let msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, REJECT_ALL, ANSWER_1AUDIO);
    assert_eq!(differences(&msgs), ["stream 0: rejected on the called leg only"]);
}

/// A relay giving its callee's leg up (a delayed offer answered rejecting
/// every stream in its ACK, then its BYE) passes through a rest that is no
/// occasion.
#[test]
fn a_relay_giving_a_leg_up_is_no_occasion() {
    let msgs = vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, Some(OFFER_1AUDIO)), "a", "at", None),
        on(resp(2, RELAY, ALICE, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "a", "at", Some("ra")),
        on(req(3, ALICE, RELAY, "ACK", 1, Some("ra"), None), "a", "at", Some("ra")),
        on(req(4, RELAY, BOB, "INVITE", 1, None, None), "b", "rt", None),
        on(resp(5, BOB, RELAY, 200, 1, "INVITE", Some(OFFER_1AUDIO)), "b", "rt", Some("bt")),
        on(
            req(6, RELAY, BOB, "ACK", 1, Some("bt"), Some(RELAY_REJECTS_ALL)),
            "b",
            "rt",
            Some("bt"),
        ),
        on(req(7, RELAY, BOB, "BYE", 2, Some("bt"), None), "b", "rt", Some("bt")),
        on(req(8, RELAY, ALICE, "BYE", 2, Some("at"), None), "a", "ra", Some("at")),
    ];
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert!(all.is_empty(), "{all:?}");
}

/// The same refusal while Alice's session was there to answer with, the call
/// going on past T1 and ending later: the relay dropped a session it could
/// have carried.
#[test]
fn a_relay_refusing_a_session_it_could_carry_is_flagged() {
    let msgs = vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, Some(OFFER_1AUDIO)), "a", "at", None),
        on(resp(2, RELAY, ALICE, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "a", "at", Some("ra")),
        on(req(3, ALICE, RELAY, "ACK", 1, Some("ra"), None), "a", "at", Some("ra")),
        on(req(4, RELAY, BOB, "INVITE", 1, None, None), "b", "rt", None),
        on(resp(5, BOB, RELAY, 200, 1, "INVITE", Some(OFFER_1AUDIO)), "b", "rt", Some("bt")),
        on(
            req(6, RELAY, BOB, "ACK", 1, Some("bt"), Some(RELAY_REJECTS_ALL)),
            "b",
            "rt",
            Some("bt"),
        ),
        on(req(2_000_007, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(2_000_008, RELAY, BOB, "BYE", 2, Some("bt"), None), "b", "rt", Some("bt")),
    ];
    assert_eq!(differences(&msgs), ["stream 0: rejected on the called leg only"]);
}

/// A relay answering an offer before the other leg agreed any session (no
/// description to answer with) rejects every stream: no occasion.
#[test]
fn a_relay_refusing_an_offer_with_nothing_to_answer_is_no_occasion() {
    let msgs = vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, None), "a", "at", None),
        on(req(2, RELAY, BOB, "INVITE", 1, None, None), "b", "rt", None),
        on(resp(3, BOB, RELAY, 200, 1, "INVITE", Some(OFFER_1AUDIO)), "b", "rt", Some("bt")),
        on(
            req(4, RELAY, BOB, "ACK", 1, Some("bt"), Some(RELAY_REJECTS_ALL)),
            "b",
            "rt",
            Some("bt"),
        ),
        on(resp(5, RELAY, ALICE, 200, 1, "INVITE", Some(OFFER_1AUDIO)), "a", "at", Some("ra")),
        on(req(6, ALICE, RELAY, "ACK", 1, Some("ra"), Some(ANSWER_1AUDIO)), "a", "at", Some("ra")),
        on(req(7, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(8, RELAY, BOB, "BYE", 2, Some("bt"), None), "b", "rt", Some("bt")),
    ];
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert!(all.is_empty(), "{all:?}");
}

/// `m` with `extra` header lines: a reliable provisional's `Require` and
/// `RSeq`, a PRACK's `RAck`.
fn with(m: Msg, extra: &str) -> Msg {
    let head = String::from_utf8_lossy(m.head.as_ref().unwrap()).to_string();
    let start = head.lines().next().unwrap().to_string();
    let body = String::from_utf8_lossy(m.body.as_ref().unwrap()).to_string();
    let body = (!body.is_empty()).then_some(body.as_str());
    Msg { head: Some(super::head(&start, extra, body)), ..m }
}

/// Neither INVITE carries an offer: Bob offers in a reliable 183 on two forks,
/// the relay mirrors each to Alice, Alice answers each in her PRACK
/// (`alice_answer`) and the relay answers Bob's in its PRACK (`bob_answer`);
/// fork `fk1` answers, then Bob hangs up.
fn forked_early_offer(alice_answer: &str, bob_answer: &str) -> Vec<Msg> {
    let rel = "Require: 100rel\r\nRSeq: 1\r\n";
    let (rack_a, rack_b) = ("RAck: 1 1001 INVITE\r\n", "RAck: 1 1 INVITE\r\n");
    let offer = |at, src, dst, cseq| resp(at, src, dst, 183, cseq, "INVITE", Some(OFFER_1AUDIO));
    let prack =
        |at, src, dst, cseq, tag, body| req(at, src, dst, "PRACK", cseq, Some(tag), Some(body));
    vec![
        on(req(1, ALICE, RELAY, "INVITE", 1001, None, None), "a", "at", None),
        on(req(2, RELAY, BOB, "INVITE", 1, None, None), "b", "rt", None),
        on(with(offer(3, BOB, RELAY, 1), rel), "b", "rt", Some("fk1")),
        on(with(offer(4, BOB, RELAY, 1), rel), "b", "rt", Some("fk2")),
        on(with(offer(5, RELAY, ALICE, 1001), rel), "a", "at", Some("r1")),
        on(with(offer(6, RELAY, ALICE, 1001), rel), "a", "at", Some("r2")),
        on(with(prack(7, ALICE, RELAY, 1002, "r1", alice_answer), rack_a), "a", "at", Some("r1")),
        on(with(prack(8, ALICE, RELAY, 1002, "r2", alice_answer), rack_a), "a", "at", Some("r2")),
        on(with(prack(9, RELAY, BOB, 2, "fk1", bob_answer), rack_b), "b", "rt", Some("fk1")),
        on(with(prack(10, RELAY, BOB, 2, "fk2", bob_answer), rack_b), "b", "rt", Some("fk2")),
        on(resp(11, BOB, RELAY, 200, 2, "PRACK", None), "b", "rt", Some("fk1")),
        on(resp(12, BOB, RELAY, 200, 2, "PRACK", None), "b", "rt", Some("fk2")),
        on(resp(13, RELAY, ALICE, 200, 1002, "PRACK", None), "a", "at", Some("r1")),
        on(resp(14, RELAY, ALICE, 200, 1002, "PRACK", None), "a", "at", Some("r2")),
        on(resp(15, BOB, RELAY, 200, 1, "INVITE", None), "b", "rt", Some("fk1")),
        on(resp(16, RELAY, ALICE, 200, 1001, "INVITE", None), "a", "at", Some("r1")),
        on(req(17, ALICE, RELAY, "ACK", 1001, Some("r1"), None), "a", "at", Some("r1")),
        on(req(18, RELAY, BOB, "ACK", 1, Some("fk1"), None), "b", "rt", Some("fk1")),
        on(req(19, BOB, RELAY, "BYE", 2001, Some("rt"), None), "b", "fk1", Some("rt")),
        on(req(20, RELAY, ALICE, "BYE", 2, Some("at"), None), "a", "r1", Some("at")),
    ]
}

/// An offer in a reliable provisional answered in the PRACK (RFC 3262 §5) is
/// the round each leg agreed: the rest after the answer is judged once.
#[test]
fn an_early_offer_answered_in_the_prack_is_judged() {
    let all = run(&RelayedSessionPlanAgrees, &forked_early_offer(ANSWER_1AUDIO, ANSWER_1AUDIO));
    assert_eq!(all.len(), 1, "{all:?}");
    assert!(matches!(all[0].decision, Decision::Compliant), "{all:?}");
}

#[test]
fn an_early_offer_answered_differently_on_the_two_legs_is_flagged() {
    let d = differences(&forked_early_offer(ANSWER_1AUDIO, ANSWER_PCMU));
    assert_eq!(d, ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]);
}

/// An offer in the 2xx answered in the ACK (§13.2.1) is the round each leg
/// agreed.
#[test]
fn a_delayed_offer_answered_in_the_ack_is_judged() {
    let msgs = vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, None), "a", "at", None),
        on(req(2, RELAY, BOB, "INVITE", 1, None, None), "b", "rt", None),
        on(resp(3, BOB, RELAY, 200, 1, "INVITE", Some(OFFER_1AUDIO)), "b", "rt", Some("bt")),
        on(resp(4, RELAY, ALICE, 200, 1, "INVITE", Some(OFFER_1AUDIO)), "a", "at", Some("ra")),
        on(req(5, ALICE, RELAY, "ACK", 1, Some("ra"), Some(ANSWER_1AUDIO)), "a", "at", Some("ra")),
        on(req(6, RELAY, BOB, "ACK", 1, Some("bt"), Some(ANSWER_PCMU)), "b", "rt", Some("bt")),
        on(req(7, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(8, RELAY, BOB, "BYE", 2, Some("bt"), None), "b", "rt", Some("bt")),
    ];
    assert_eq!(
        differences(&msgs),
        ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]
    );
}

/// A media resource the relay answered Alice beside is released once Bob
/// answered: the rest with Bob alone is judged from that release.
#[test]
fn a_rest_beginning_as_a_second_leg_ends_is_judged() {
    let msgs = vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, Some(OFFER_1AUDIO)), "a", "at", None),
        on(req(2, RELAY, CAROL, "INVITE", 1, None, Some(OFFER_1AUDIO)), "c", "rc", None),
        on(resp(3, CAROL, RELAY, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "c", "rc", Some("ct")),
        on(req(4, RELAY, CAROL, "ACK", 1, Some("ct"), None), "c", "rc", Some("ct")),
        on(req(5, RELAY, BOB, "INVITE", 1, None, Some(OFFER_1AUDIO)), "b", "rt", None),
        on(resp(6, BOB, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "b", "rt", Some("bt")),
        on(req(7, RELAY, BOB, "ACK", 1, Some("bt"), None), "b", "rt", Some("bt")),
        on(resp(8, RELAY, ALICE, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "a", "at", Some("ra")),
        on(req(9, ALICE, RELAY, "ACK", 1, Some("ra"), None), "a", "at", Some("ra")),
        on(req(10, RELAY, CAROL, "BYE", 2, Some("ct"), None), "c", "rc", Some("ct")),
        on(req(11, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(12, RELAY, BOB, "BYE", 2, Some("bt"), None), "b", "rt", Some("bt")),
    ];
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0].anchor, 7, "the relay's 200 to Alice");
    assert_eq!(
        differences(&msgs),
        ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]
    );
}

/// The relay bridged Alice to Bob, the party Carol had it reach (RFC 3515),
/// while Carol's leg stays up; Bob hangs up, and the relay's BYE gives Alice
/// up `after_us` later. Alice agreed Bob's plan, Carol another one.
fn hung_up_beside_a_held_leg(after_us: u64) -> Vec<Msg> {
    vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, Some(OFFER_1AUDIO)), "a", "at", None),
        on(req(2, RELAY, CAROL, "INVITE", 1, None, Some(OFFER_1AUDIO)), "c", "rc", None),
        on(resp(3, CAROL, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "c", "rc", Some("ct")),
        on(req(4, RELAY, CAROL, "ACK", 1, Some("ct"), None), "c", "rc", Some("ct")),
        on(req(5, RELAY, BOB, "INVITE", 1, None, Some(OFFER_1AUDIO)), "b", "rt", None),
        on(resp(6, BOB, RELAY, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "b", "rt", Some("bt")),
        on(req(7, RELAY, BOB, "ACK", 1, Some("bt"), None), "b", "rt", Some("bt")),
        on(resp(8, RELAY, ALICE, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "a", "at", Some("ra")),
        on(req(9, ALICE, RELAY, "ACK", 1, Some("ra"), None), "a", "at", Some("ra")),
        on(req(10, BOB, RELAY, "BYE", 1, Some("rt"), None), "b", "bt", Some("rt")),
        on(req(10 + after_us, RELAY, ALICE, "BYE", 1, Some("at"), None), "a", "ra", Some("at")),
        on(req(11 + after_us, RELAY, CAROL, "BYE", 2, Some("ct"), None), "c", "rc", Some("ct")),
    ]
}

/// RFC 3261 §15: the far end's BYE ends the leg Alice's plan mirrors, and the
/// relay gives Alice up within T1: the rest beside Carol's leg is no occasion.
/// Kept past T1, Alice is the relay's to carry, and the rest is judged.
#[test]
fn a_rest_the_relay_ends_with_the_callers_leg_is_no_occasion() {
    assert_eq!(differences(&hung_up_beside_a_held_leg(100_000)), Vec::<String>::new());
    assert_eq!(
        differences(&hung_up_beside_a_held_leg(500_001)),
        ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]
    );
}

/// The same release while the relay's bodyless re-INVITE realigning Bob is
/// in flight: no rest holds until the round it opened closes, and the plan it
/// closes on agrees.
#[test]
fn a_rest_the_relays_realignment_holds_open_is_not_judged() {
    let msgs = vec![
        on(req(1, ALICE, RELAY, "INVITE", 1, None, Some(OFFER_1AUDIO)), "a", "at", None),
        on(req(2, RELAY, CAROL, "INVITE", 1, None, Some(OFFER_1AUDIO)), "c", "rc", None),
        on(resp(3, CAROL, RELAY, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "c", "rc", Some("ct")),
        on(req(4, RELAY, CAROL, "ACK", 1, Some("ct"), None), "c", "rc", Some("ct")),
        on(req(5, RELAY, BOB, "INVITE", 1, None, Some(OFFER_1AUDIO)), "b", "rt", None),
        on(resp(6, BOB, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "b", "rt", Some("bt")),
        on(req(7, RELAY, BOB, "ACK", 1, Some("bt"), None), "b", "rt", Some("bt")),
        on(resp(8, RELAY, ALICE, 200, 1, "INVITE", Some(ANSWER_1AUDIO)), "a", "at", Some("ra")),
        on(req(9, ALICE, RELAY, "ACK", 1, Some("ra"), None), "a", "at", Some("ra")),
        on(req(10, RELAY, BOB, "INVITE", 2, Some("bt"), None), "b", "rt", Some("bt")),
        on(req(11, RELAY, CAROL, "BYE", 2, Some("ct"), None), "c", "rc", Some("ct")),
        on(resp(12, BOB, RELAY, 200, 2, "INVITE", Some(OFFER_1AUDIO)), "b", "rt", Some("bt")),
        on(req(13, RELAY, BOB, "ACK", 2, Some("bt"), Some(ANSWER_1AUDIO)), "b", "rt", Some("bt")),
        on(req(14, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(15, RELAY, BOB, "BYE", 3, Some("bt"), None), "b", "rt", Some("bt")),
    ];
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert_eq!(all.len(), 1, "only the rest after the realignment: {all:?}");
    assert!(differences(&msgs).is_empty());
}

const THREE_STREAMS: [&str; 3] =
    ["audio 49170 RTP/AVP 0", "video 49172 RTP/AVP 96", "video 49174 RTP/AVP 96"];
const FIRST_VIDEO_REJECTED: [&str; 3] =
    ["audio 50000 RTP/AVP 0", "video 0 RTP/AVP 96", "video 50004 RTP/AVP 96"];

/// The relay declines Alice's first video toward Bob by offering it at port 0
/// in its place (RFC 3264 §8.2), passes the second, and answers Alice with
/// the first rejected and the second live as Bob agreed.
#[test]
fn a_stream_the_relay_declined_at_port_0_agrees() {
    let alice_offer = described("alice", "10.0.0.1", &THREE_STREAMS);
    let bob_offer = described(
        "relay",
        "10.0.0.9",
        &["audio 49170 RTP/AVP 0", "video 0 RTP/AVP 96", "video 49174 RTP/AVP 96"],
    );
    let answer = described("bob", "10.0.0.2", &FIRST_VIDEO_REJECTED);
    let d = differences(&relayed(&alice_offer, &bob_offer, &answer, &answer));
    assert!(d.is_empty(), "{d:?}");
}

/// Bob refreshes the session with a re-INVITE keeping the first video he
/// rejected at port 0 (RFC 3264 §8); the relay answers it itself, unchanged,
/// and leaves Alice's leg as it was.
#[test]
fn a_refresh_the_relay_answers_itself_agrees() {
    let alice_offer = described("alice", "10.0.0.1", &THREE_STREAMS);
    let answer = described("bob", "10.0.0.2", &FIRST_VIDEO_REJECTED);
    let relay_answer = described(
        "relay",
        "10.0.0.9",
        &["audio 49170 RTP/AVP 0", "video 0 RTP/AVP 96", "video 49174 RTP/AVP 96"],
    );
    let mut msgs = relayed(&alice_offer, &alice_offer, &answer, &answer);
    let bye = msgs.split_off(6);
    msgs.extend([
        on(req(9, BOB, RELAY, "INVITE", 7, Some("rt"), Some(&answer)), "b", "bt", Some("rt")),
        on(resp(10, RELAY, BOB, 200, 7, "INVITE", Some(&relay_answer)), "b", "bt", Some("rt")),
        on(req(11, BOB, RELAY, "ACK", 7, Some("rt"), None), "b", "bt", Some("rt")),
    ]);
    msgs.extend(bye);
    let d = differences(&msgs);
    assert!(d.is_empty(), "{d:?}");
}

/// The relay offers Bob only the second of Alice's two videos (it declines
/// the first) and answers Alice with the first rejected, the second live as
/// Bob agreed: the legs agree on every stream.
#[test]
fn a_stream_the_relay_declined_mid_table_agrees() {
    let alice_offer = described("alice", "10.0.0.1", &THREE_STREAMS);
    let bob_offer =
        described("relay", "10.0.0.9", &["audio 49170 RTP/AVP 0", "video 49174 RTP/AVP 96"]);
    let bob_answer =
        described("bob", "10.0.0.2", &["audio 50000 RTP/AVP 0", "video 50004 RTP/AVP 96"]);
    let alice_answer = described("bob", "10.0.0.2", &FIRST_VIDEO_REJECTED);
    let d = differences(&relayed(&alice_offer, &bob_offer, &bob_answer, &alice_answer));
    assert!(d.is_empty(), "{d:?}");
}

/// Bob agrees the second video while the relay tells Alice both are rejected:
/// whichever of her videos the relay declined toward Bob, the other one
/// disagrees.
#[test]
fn a_stream_live_behind_a_slot_the_relay_offered_at_port_0_is_flagged() {
    let alice_offer = described("alice", "10.0.0.1", &THREE_STREAMS);
    let bob_offer = described(
        "relay",
        "10.0.0.9",
        &["audio 49170 RTP/AVP 0", "video 0 RTP/AVP 96", "video 49174 RTP/AVP 96"],
    );
    let bob_answer = described("bob", "10.0.0.2", &FIRST_VIDEO_REJECTED);
    let alice_answer = described(
        "bob",
        "10.0.0.2",
        &["audio 50000 RTP/AVP 0", "video 0 RTP/AVP 96", "video 0 RTP/AVP 96"],
    );
    assert_eq!(
        differences(&relayed(&alice_offer, &bob_offer, &bob_answer, &alice_answer)),
        ["stream 1 (the called leg's 2): rejected on the calling leg only"]
    );
}

/// Alice's offer is declared but does not read (a blank line before `v=`):
/// her plan is unknown, so the rest decides nothing.
#[test]
fn an_offer_that_does_not_read_decides_nothing() {
    let alice_offer = format!("\r\n{}", described("alice", "10.0.0.1", &THREE_STREAMS));
    let bob_offer =
        described("relay", "10.0.0.9", &["audio 49170 RTP/AVP 0", "video 49174 RTP/AVP 96"]);
    let bob_answer =
        described("bob", "10.0.0.2", &["audio 50000 RTP/AVP 0", "video 50004 RTP/AVP 96"]);
    let alice_answer = described("bob", "10.0.0.2", &FIRST_VIDEO_REJECTED);
    let all = run(
        &RelayedSessionPlanAgrees,
        &relayed(&alice_offer, &bob_offer, &bob_answer, &alice_answer),
    );
    assert!(
        matches!(all.as_slice(), [f] if matches!(f.decision, Decision::Undecidable(_))),
        "{all:?}"
    );
}

/// Bob offers `[audio, video at port 0, video]` in a reliable 183 to an
/// offerless INVITE; the relay mirrors `[audio, video]` to Alice, who answers
/// in her PRACK, and the relay answers Bob in its PRACK `relay_answer`.
fn early_offer_answered_by_the_relay(relay_answer: &str) -> Vec<Msg> {
    let rel = "Require: 100rel\r\nRSeq: 1\r\n";
    let (rack_a, rack_b) = ("RAck: 1 1001 INVITE\r\n", "RAck: 1 1 INVITE\r\n");
    let bob_offer = described(
        "bob",
        "10.0.0.2",
        &["audio 50000 RTP/AVP 0", "video 0 RTP/AVP 96", "video 50004 RTP/AVP 96"],
    );
    let alice_offer =
        described("relay", "10.0.0.9", &["audio 50000 RTP/AVP 0", "video 50004 RTP/AVP 96"]);
    let alice_answer =
        described("alice", "10.0.0.1", &["audio 49170 RTP/AVP 0", "video 49174 RTP/AVP 96"]);
    let offering = |m: Msg| with(m, rel);
    vec![
        on(req(1, ALICE, RELAY, "INVITE", 1001, None, None), "a", "at", None),
        on(req(2, RELAY, BOB, "INVITE", 1, None, None), "b", "rt", None),
        on(
            offering(resp(3, BOB, RELAY, 183, 1, "INVITE", Some(&bob_offer))),
            "b",
            "rt",
            Some("bt"),
        ),
        on(
            offering(resp(4, RELAY, ALICE, 183, 1001, "INVITE", Some(&alice_offer))),
            "a",
            "at",
            Some("ra"),
        ),
        on(
            with(req(5, ALICE, RELAY, "PRACK", 1002, Some("ra"), Some(&alice_answer)), rack_a),
            "a",
            "at",
            Some("ra"),
        ),
        on(
            with(req(6, RELAY, BOB, "PRACK", 2, Some("bt"), Some(relay_answer)), rack_b),
            "b",
            "rt",
            Some("bt"),
        ),
        on(resp(7, BOB, RELAY, 200, 2, "PRACK", None), "b", "rt", Some("bt")),
        on(resp(8, RELAY, ALICE, 200, 1002, "PRACK", None), "a", "at", Some("ra")),
        on(resp(9, BOB, RELAY, 200, 1, "INVITE", None), "b", "rt", Some("bt")),
        on(resp(10, RELAY, ALICE, 200, 1001, "INVITE", None), "a", "at", Some("ra")),
        on(req(11, ALICE, RELAY, "ACK", 1001, Some("ra"), None), "a", "at", Some("ra")),
        on(req(12, RELAY, BOB, "ACK", 1, Some("bt"), None), "b", "rt", Some("bt")),
        on(req(13, ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(14, RELAY, BOB, "BYE", 3, Some("bt"), None), "b", "rt", Some("bt")),
    ]
}

/// The relay answers Bob's offer as Alice agreed it: Bob's slot at port 0
/// stays rejected, and the legs agree.
#[test]
fn a_relays_answer_keeping_a_slot_at_port_0_agrees() {
    let answer = described(
        "relay",
        "10.0.0.9",
        &["audio 49170 RTP/AVP 0", "video 0 RTP/AVP 96", "video 49174 RTP/AVP 96"],
    );
    assert!(differences(&early_offer_answered_by_the_relay(&answer)).is_empty());
}

/// The relay's own answer makes Bob's slot at port 0 live (RFC 3264 §8.2
/// forbids it): that stream is in Bob's plan, and Alice's leg has none for it.
#[test]
fn a_slot_at_port_0_the_relays_answer_makes_live_is_flagged() {
    let answer = described("relay", "10.0.0.9", &THREE_STREAMS);
    assert_eq!(
        differences(&early_offer_answered_by_the_relay(&answer)),
        ["the called leg's stream 2: live on the called leg, absent from the other"]
    );
}

/// The relay's own answer adds a live line past Bob's offer (RFC 3264 §6
/// forbids it): that stream is in Bob's plan, and Alice's leg has none for it.
#[test]
fn a_live_line_past_the_offer_in_the_relays_answer_is_flagged() {
    let answer = described(
        "relay",
        "10.0.0.9",
        &[
            "audio 49170 RTP/AVP 0",
            "video 0 RTP/AVP 96",
            "video 49174 RTP/AVP 96",
            "video 49176 RTP/AVP 96",
        ],
    );
    assert_eq!(
        differences(&early_offer_answered_by_the_relay(&answer)),
        ["the called leg's stream 3: live on the called leg, absent from the other"]
    );
}
