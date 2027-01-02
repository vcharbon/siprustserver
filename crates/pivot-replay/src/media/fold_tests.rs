use super::*;

use media_harness::player::Codec;

use crate::media::figures::tests::document;

const RELAY_A: &str = "192.0.2.1:30000";
const RELAY_A_LATER: &str = "192.0.2.1:30010";

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A description stating `rtp` for its audio, offering `formats`, with
/// `extra` attribute lines.
pub(crate) fn sdp(rtp: &str, formats: &str, extra: &str) -> String {
    let rtp = addr(rtp);
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP \
         {formats}\r\n{extra}",
        ip = rtp.ip(),
        port = rtp.port()
    )
}

/// The message of `first` line at CSeq `cseq`, a To tag where `tagged`,
/// with `body`.
pub(crate) fn message(first: &str, cseq: &str, tagged: bool, body: &str) -> Vec<u8> {
    let tag = if tagged { ";tag=b1" } else { "" };
    let content =
        if body.is_empty() { String::new() } else { "Content-Type: application/sdp\r\n".into() };
    format!(
        "{first}\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{n}\r\nFrom: \
         <sip:alice@example.com>;tag=a1\r\nTo: <sip:bob@example.com>{tag}\r\nCall-ID: \
         c1@192.0.2.10\r\nCSeq: {cseq}\r\n{content}Content-Length: {len}\r\n\r\n{body}",
        n = cseq.replace(' ', ""),
        len = body.len()
    )
    .into_bytes()
}

pub(crate) fn invite(cseq: u32, tagged: bool, body: &str) -> Vec<u8> {
    message("INVITE sip:bob@example.com SIP/2.0", &format!("{cseq} INVITE"), tagged, body)
}

pub(crate) fn answer(status: u16, cseq: &str, body: &str) -> Vec<u8> {
    message(&format!("SIP/2.0 {status} Reason"), cseq, true, body)
}

pub(crate) fn bye() -> Vec<u8> {
    message("BYE sip:alice@192.0.2.10 SIP/2.0", "9 BYE", true, "")
}

/// Leg A of the alice-calls-bob fixture, playing its stream 0 from its
/// step `s5`, `after_ms` past it, 600 ms long.
pub(crate) fn fold(after_ms: i64) -> LegFold {
    let mut stream = document().media.unwrap().streams.remove(0);
    stream.start.step = "s5".into();
    stream.start.after_us = after_ms * 1000;
    stream.span_us = 600_000;
    let played = Played { index: 0, stream, codec: Codec::Pcmu, ptime_ms: 20 };
    LegFold::new(LegPlan {
        leg: "A".into(),
        plays: vec![played],
        unplayed: Vec::new(),
        reference: Default::default(),
        sockets: Vec::new(),
        clean_numbering: false,
        path: Default::default(),
        opening: None,
        seed: None,
        srtp: None,
    })
}

/// `fold` told each of `events` in turn: a datagram, a step, or a stream
/// falling due; what it answered, in order.
pub(crate) enum Event {
    Out(u64, Vec<u8>),
    In(u64, Vec<u8>),
    Step(u64, &'static str),
}

pub(crate) fn told(fold: &mut LegFold, events: Vec<Event>) -> Vec<Act> {
    let mut acts = Vec::new();
    let mut due: Vec<(usize, u64)> = Vec::new();
    for event in events {
        let at = match &event {
            Event::Out(at, _) | Event::In(at, _) | Event::Step(at, _) => *at,
        };
        due.sort_by_key(|(_, due_ms)| *due_ms);
        while let Some(&(index, due_ms)) = due.first().filter(|(_, due_ms)| *due_ms <= at) {
            due.remove(0);
            acts.extend(fold.due(index, due_ms, due_ms));
        }
        match event {
            Event::Out(at, wire) => acts.extend(fold.datagram(Dir::Out, &wire, at)),
            Event::In(at, wire) => acts.extend(fold.datagram(Dir::In, &wire, at)),
            Event::Step(at, step) => due.extend(fold.step(step, at)),
        }
    }
    acts
}

#[test]
fn a_stream_due_before_any_address_waits_for_the_answer_and_plays_to_it() {
    let mut fold = fold(0);
    let acts = told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp("192.0.2.10:40000", "0", ""))),
            Event::Step(5, "s5"),
            Event::In(300, answer(200, "1 INVITE", &sdp(RELAY_A, "0", ""))),
        ],
    );
    assert_eq!(acts, [Act::Play { index: 0, to: addr(RELAY_A), restart: false }]);
    assert_eq!(
        fold.starts(),
        [Start::Played {
            index: 0,
            due_ms: 5,
            waited_ms: 295,
            replaced: None,
            ssrc: None,
            withheld: 0
        }]
    );
}

#[test]
fn a_new_address_retargets_the_play_and_a_bye_silences_it() {
    let mut fold = fold(10);
    let acts = told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::Step(110, "s5"),
            Event::In(300, invite(2, true, &sdp(RELAY_A_LATER, "0", ""))),
            Event::In(400, bye()),
        ],
    );
    assert_eq!(
        acts,
        [
            Act::Play { index: 0, to: addr(RELAY_A), restart: false },
            Act::Retarget(addr(RELAY_A_LATER)),
            Act::Silence(addr(RELAY_A_LATER)),
        ]
    );
    assert_eq!(fold.finish(900), 400, "the media ended at the BYE");
}

const OFFER: &str = "192.0.2.10:40000";

fn ack(cseq: u32) -> Vec<u8> {
    message("ACK sip:bob@example.com SIP/2.0", &format!("{cseq} ACK"), true, "")
}

fn cancel() -> Vec<u8> {
    message("CANCEL sip:bob@example.com SIP/2.0", "1 CANCEL", false, "")
}

/// Leg A's endpoint offering, refused at once by `status` and asked again
/// with a new INVITE that the system answers; the stream due at the answer,
/// the call ended by a BYE at 3000 ms. Where `repeated`, the refusal
/// arrives once more after the second INVITE left, as a repeat does.
fn refused_then_answered(status: u16, repeated: bool) -> (LegFold, Vec<Act>) {
    let mut fold = fold(10);
    let mut events = vec![
        Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
        Event::In(40, answer(status, "1 INVITE", "")),
        Event::Out(41, ack(1)),
        Event::Out(50, invite(2, false, &sdp(OFFER, "0", ""))),
    ];
    if repeated {
        events.push(Event::In(60, answer(status, "1 INVITE", "")));
    }
    events.extend([
        Event::In(300, answer(200, "2 INVITE", &sdp(RELAY_A, "0", ""))),
        Event::Step(300, "s5"),
        Event::Out(301, ack(2)),
        Event::In(3000, bye()),
    ]);
    let acts = told(&mut fold, events);
    (fold, acts)
}

#[test]
fn a_challenge_then_the_invite_again_answered_ends_nothing_the_bye_ends_the_media() {
    for repeated in [false, true] {
        let (mut fold, acts) = refused_then_answered(407, repeated);
        assert_eq!(
            acts,
            [
                Act::Play { index: 0, to: addr(RELAY_A), restart: false },
                Act::Silence(addr(RELAY_A))
            ],
            "a repeated 407: {repeated}"
        );
        assert_eq!(fold.finish(5000), 3000, "a repeated 407: {repeated}");
    }
}

#[test]
fn a_session_interval_too_small_then_the_retry_answered_ends_nothing() {
    let (mut fold, acts) = refused_then_answered(422, false);
    assert!(matches!(acts.first(), Some(Act::Play { index: 0, .. })), "{acts:?}");
    assert_eq!(fold.finish(5000), 3000);
}

#[test]
fn a_refused_re_invite_in_a_confirmed_dialog_ends_nothing() {
    let mut fold = fold(10);
    let acts = told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::Step(100, "s5"),
            Event::Out(101, ack(1)),
            Event::Out(400, invite(2, true, &sdp(OFFER, "0", ""))),
            Event::In(420, answer(491, "2 INVITE", "")),
            Event::Out(421, ack(2)),
            Event::Out(600, invite(3, true, &sdp(OFFER, "0", ""))),
            Event::In(620, answer(488, "3 INVITE", "")),
            Event::Out(621, ack(3)),
            Event::In(3000, bye()),
        ],
    );
    assert_eq!(
        acts,
        [Act::Play { index: 0, to: addr(RELAY_A), restart: false }, Act::Silence(addr(RELAY_A))]
    );
    assert_eq!(fold.finish(5000), 3000);
}

#[test]
fn a_cancel_ends_the_media_at_its_487_and_not_where_the_answer_crossed_it() {
    let early = |fold: &mut LegFold, then: Vec<Event>| {
        let mut events = vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(183, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::Step(100, "s5"),
            Event::Out(500, cancel()),
            Event::In(510, answer(200, "1 CANCEL", "")),
        ];
        events.extend(then);
        told(fold, events)
    };
    let mut cancelled = fold(10);
    early(
        &mut cancelled,
        vec![Event::In(520, answer(487, "1 INVITE", "")), Event::Out(521, ack(1))],
    );
    assert_eq!(cancelled.finish(5000), 520, "the 487 ends it");
    let mut raced = fold(10);
    early(
        &mut raced,
        vec![
            Event::In(505, answer(200, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::In(3000, bye()),
        ],
    );
    assert_eq!(raced.finish(5000), 3000, "the answer crossed the CANCEL: the BYE ends it");
}

#[test]
fn a_failure_final_to_the_initial_invite_no_invite_follows_ends_the_media_at_it() {
    let mut fold = fold(10);
    told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(183, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::Step(100, "s5"),
            Event::In(400, answer(486, "1 INVITE", "")),
            Event::Out(401, ack(1)),
        ],
    );
    assert_eq!(fold.finish(5000), 400);
}

#[test]
fn a_refusal_after_an_early_answer_lets_the_far_party_go_and_the_answer_again_names_it() {
    let mut fold = fold(10);
    let acts = told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(183, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::Step(100, "s5"),
            Event::In(400, answer(407, "1 INVITE", "")),
            Event::Out(401, ack(1)),
            Event::Out(500, invite(2, false, &sdp(OFFER, "0", ""))),
            Event::In(600, answer(200, "2 INVITE", &sdp(RELAY_A, "0", ""))),
        ],
    );
    assert_eq!(
        acts,
        [
            Act::Play { index: 0, to: addr(RELAY_A), restart: false },
            Act::Release,
            Act::Retarget(addr(RELAY_A)),
        ]
    );
    assert_eq!(fold.stated().len(), 1, "the address stated again is the one stated before");
}

#[test]
fn a_stream_whose_step_was_never_met_is_not_played_and_says_why() {
    let mut fold = fold(10);
    told(&mut fold, vec![Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "0", "")))]);
    fold.finish(900);
    let [outcome] = fold.starts() else { panic!("one outcome: {:?}", fold.starts()) };
    assert!(format!("{outcome:?}").contains("s5"), "{outcome:?}");
}

/// [`fold`] playing G.729 (payload type 18) in place of PCMU.
fn on_g729(after_ms: i64) -> LegFold {
    let mut fold = fold(after_ms);
    let mut plan = fold.plan().clone();
    plan.plays[0].codec = Codec::G729Opaque;
    fold = LegFold::new(plan);
    fold
}

#[test]
fn a_stream_of_a_payload_type_the_answer_did_not_keep_is_not_played_and_says_why() {
    let mut fold = on_g729(10);
    let acts = told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "18 101", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "8 101", ""))),
            Event::Step(100, "s5"),
            Event::In(3000, bye()),
        ],
    );
    assert_eq!(acts, [], "RFC 3264 §5.1: the offerer sends a format the answer lists");
    fold.finish(5000);
    let said = format!("{:?}", fold.starts());
    assert!(said.contains("Unplayed") && said.contains("not negotiated"), "{said}");
}

#[test]
fn a_stream_of_a_payload_type_both_descriptions_list_plays() {
    let mut fold = on_g729(10);
    let acts = told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0 18 101", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "18 101", ""))),
            Event::Step(100, "s5"),
            Event::Out(200, ack(1)),
        ],
    );
    assert_eq!(acts, [Act::Play { index: 0, to: addr(RELAY_A), restart: false }]);
}

/// A call answered, its stream playing, put on hold by an UPDATE whose
/// offer and answer are `inactive`, then taken off it by one whose answer
/// is `sendrecv` (RFC 3264 §8.4, RFC 3311): what the fold answered at each.
fn held_and_resumed() -> (LegFold, Vec<Vec<Act>>) {
    let mut fold = fold(0);
    let update = |cseq: u32, body: &str| {
        message("UPDATE sip:bob@example.com SIP/2.0", &format!("{cseq} UPDATE"), true, body)
    };
    let mut at = |events| told(&mut fold, events);
    let acts = vec![
        at(vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0 101", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "0 101", "a=sendrecv\r\n"))),
            Event::Step(100, "s5"),
            Event::Out(101, ack(1)),
        ]),
        at(vec![Event::Out(300, update(2, &sdp(OFFER, "0 101", "a=inactive\r\n")))]),
        at(vec![Event::In(320, answer(200, "2 UPDATE", &sdp(RELAY_A, "0 101", "a=inactive\r\n")))]),
        at(vec![Event::Out(400, update(3, &sdp(OFFER, "0 101", "")))]),
        at(vec![Event::In(420, answer(200, "3 UPDATE", &sdp(RELAY_A, "0 101", "a=sendrecv\r\n")))]),
    ];
    (fold, acts)
}

#[test]
fn packets_due_while_the_negotiated_direction_is_closed_are_withheld_until_it_opens() {
    let (_, acts) = held_and_resumed();
    assert!(matches!(acts[0].as_slice(), [Act::Play { .. }]), "{acts:?}");
    assert_eq!(acts[1], [Act::Withhold(true)], "its own offer closes it");
    assert_eq!(acts[2], [], "the answer keeps it closed");
    assert_eq!(acts[3], [], "its own offer sends, the system's answer is still inactive");
    assert_eq!(acts[4], [Act::Withhold(false)], "the answer opens it");
}

/// While an offer is unanswered the description in force answers another: a
/// direction closed then is no one's word alone.
#[test]
fn the_wait_for_the_answer_to_a_resume_is_not_the_system_s() {
    let (fold, _) = held_and_resumed();
    assert_eq!(fold.shut(), [], "held and resumed by its own party");
}

/// The system's word closes the direction once it answered: in an early
/// answer as in a final one.
#[test]
fn an_answer_that_closes_an_open_offer_is_the_system_s_word() {
    for status in [183, 200] {
        let mut fold = fold(0);
        let inactive = sdp(RELAY_A, "0 101", "a=inactive\r\n");
        told(
            &mut fold,
            vec![
                Event::Out(0, invite(1, false, &sdp(OFFER, "0 101", ""))),
                Event::In(100, answer(status, "1 INVITE", &inactive)),
            ],
        );
        assert_eq!(fold.shut(), [(100, None)], "{status}");
    }
}

/// An INVITE that offers nothing has its offer in its answer and the
/// answer to it in its ACK, or in the PRACK before it (RFC 3262 §5): that
/// one is no offer to wait on. Until it comes, the description in force is
/// of the session before.
#[test]
fn the_answer_to_a_late_offer_settles_it() {
    let inactive = sdp(RELAY_A, "0 101", "a=inactive\r\n");
    for (method, status) in [("ACK", 200), ("PRACK", 183)] {
        let mut fold = fold(0);
        let first = format!("{method} sip:bob@example.com SIP/2.0");
        let cseq = if method == "ACK" { "1 ACK" } else { "2 PRACK" };
        let offer = answer(status, "1 INVITE", &sdp(OFFER, "0 101", ""));
        told(
            &mut fold,
            vec![
                Event::In(0, invite(1, false, "")),
                Event::Out(100, offer.clone()),
                Event::In(120, message(&first, cseq, true, &inactive)),
                Event::Out(130, offer),
            ],
        );
        assert_eq!(fold.shut(), [(120, None)], "{method}");
    }
}

/// A party resuming by the offer of its 200: the system's description in
/// force until the ACK is the hold's.
#[test]
fn the_wait_for_the_ack_that_answers_a_late_offer_is_not_the_system_s() {
    let mut fold = fold(0);
    let hold = |direction: &str| sdp(RELAY_A, "0 101", direction);
    told(
        &mut fold,
        vec![
            Event::In(0, invite(1, false, &hold(""))),
            Event::Out(50, answer(200, "1 INVITE", &sdp(OFFER, "0 101", ""))),
            Event::In(60, ack(1)),
            Event::Out(100, invite(7, true, &sdp(OFFER, "0 101", "a=inactive\r\n"))),
            Event::In(150, answer(200, "7 INVITE", &hold("a=inactive\r\n"))),
            Event::Out(160, ack(7)),
            Event::In(300, invite(2, true, "")),
            Event::Out(350, answer(200, "2 INVITE", &sdp(OFFER, "0 101", ""))),
            Event::In(900, message("ACK sip:bob@example.com SIP/2.0", "2 ACK", true, &hold(""))),
        ],
    );
    assert_eq!(fold.shut(), []);
}

#[test]
fn a_repeat_of_the_refused_invite_lifts_no_refusal() {
    let mut fold = fold(10);
    told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(40, answer(486, "1 INVITE", "")),
            Event::Out(41, ack(1)),
            Event::Out(500, invite(1, false, &sdp(OFFER, "0", ""))),
        ],
    );
    assert_eq!(fold.finish(5000), 40, "the repeat of INVITE 1 is no new INVITE");
}

/// A call answered, its stream playing, then an offer to hold it
/// (`inactive`) that its answerer refuses with 488: from the endpoint
/// (`ours`) or from the system; what the fold answered at the offer and at
/// the refusal.
fn hold_refused(ours: bool) -> (Vec<Act>, Vec<Act>) {
    let mut fold = fold(0);
    told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "0", "a=sendrecv\r\n"))),
            Event::Step(100, "s5"),
            Event::Out(101, ack(1)),
        ],
    );
    let held =
        |tagged| invite(2, tagged, &sdp(if ours { OFFER } else { RELAY_A }, "0", "a=inactive\r\n"));
    let refused = message("SIP/2.0 488 Not Acceptable Here", "2 INVITE", true, "");
    if ours {
        (
            told(&mut fold, vec![Event::Out(300, held(true))]),
            told(&mut fold, vec![Event::In(320, refused)]),
        )
    } else {
        (
            told(&mut fold, vec![Event::In(300, held(true))]),
            told(&mut fold, vec![Event::Out(320, refused)]),
        )
    }
}

#[test]
fn a_refused_offer_leaves_the_session_as_it_was_and_the_direction_open_again() {
    for ours in [true, false] {
        let (offered, refused) = hold_refused(ours);
        assert_eq!(offered, [Act::Withhold(true)], "the hold offered, ours: {ours}");
        assert_eq!(refused, [Act::Withhold(false)], "RFC 3261 §14.1, ours: {ours}");
    }
}

#[test]
fn an_answerer_withholds_what_falls_due_before_it_sends_its_answer() {
    let mut fold = fold(0);
    let acts = told(
        &mut fold,
        vec![
            Event::In(0, invite(1, false, &sdp(RELAY_A, "0", ""))),
            Event::Step(5, "s5"),
            Event::Out(120, answer(200, "1 INVITE", &sdp(OFFER, "0", ""))),
        ],
    );
    assert_eq!(
        acts,
        [
            Act::Withhold(true),
            Act::Play { index: 0, to: addr(RELAY_A), restart: false },
            Act::Withhold(false)
        ],
        "RFC 3264 §6: the answerer sends once it sent its answer"
    );
}

#[test]
fn an_offerer_in_its_answer_withholds_nothing_and_waits_for_the_ack_s_address() {
    let mut fold = fold(0);
    let acts = told(
        &mut fold,
        vec![
            Event::In(0, invite(1, false, "")),
            Event::Step(5, "s5"),
            Event::Out(120, answer(200, "1 INVITE", &sdp(OFFER, "0", ""))),
            Event::In(
                200,
                message("ACK sip:alice@example.com SIP/2.0", "1 ACK", true, &sdp(RELAY_A, "0", "")),
            ),
        ],
    );
    assert_eq!(acts, [Act::Play { index: 0, to: addr(RELAY_A), restart: false }]);
}

#[test]
fn a_stream_waiting_through_a_refused_initial_invite_plays_to_the_address_the_next_one_negotiates()
{
    let mut fold = fold(600);
    let early = message("SIP/2.0 183 Session Progress", "1 INVITE", true, &sdp(RELAY_A, "0", ""));
    let acts = told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(50, early),
            Event::Step(60, "s5"),
            Event::In(100, answer(486, "1 INVITE", "")),
            Event::Out(101, ack(1)),
            Event::Out(700, invite(2, false, &sdp(OFFER, "0", ""))),
            Event::In(800, answer(200, "2 INVITE", &sdp(RELAY_A_LATER, "0", ""))),
        ],
    );
    assert_eq!(acts, [Act::Play { index: 0, to: addr(RELAY_A_LATER), restart: false }]);
    assert_eq!(
        fold.starts(),
        [Start::Played {
            index: 0,
            due_ms: 660,
            waited_ms: 140,
            replaced: None,
            ssrc: None,
            withheld: 0
        }],
        "the refusal took the early address back; the second INVITE's answer states the next"
    );
}

/// A call answered, its stream playing to [`RELAY_A`]; what the fold
/// answered at each further event in turn.
fn playing_then(events: Vec<Event>) -> Vec<Vec<Act>> {
    let mut fold = fold(0);
    told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "0", "a=sendrecv\r\n"))),
            Event::Step(100, "s5"),
            Event::Out(101, ack(1)),
        ],
    );
    events.into_iter().map(|event| told(&mut fold, vec![event])).collect()
}

#[test]
fn a_retransmitted_offer_keeps_what_its_refusal_restores() {
    let held = || {
        let body = sdp(RELAY_A, "0", "a=inactive\r\n");
        message("UPDATE sip:alice@example.com SIP/2.0", "7 UPDATE", true, &body)
    };
    let refused = message("SIP/2.0 488 Not Acceptable Here", "7 UPDATE", true, "");
    let acts = playing_then(vec![
        Event::In(300, held()),
        Event::In(310, held()),
        Event::Out(320, refused),
    ]);
    assert_eq!(acts, [vec![Act::Withhold(true)], vec![], vec![Act::Withhold(false)]]);
}

#[test]
fn a_refused_re_offer_puts_the_system_s_address_back() {
    let moved = invite(2, true, &sdp(RELAY_A_LATER, "0", ""));
    let refused = message("SIP/2.0 488 Not Acceptable Here", "2 INVITE", true, "");
    let acts = playing_then(vec![Event::In(300, moved), Event::Out(320, refused)]);
    assert_eq!(
        acts,
        [vec![Act::Retarget(addr(RELAY_A_LATER))], vec![Act::Retarget(addr(RELAY_A))]],
        "RFC 3261 §14.1: the session stays as it was"
    );
}

#[test]
fn a_description_beside_another_part_states_where_the_media_goes() {
    let parts = format!(
        "--b1\r\nContent-Type: application/isup\r\n\r\n\u{1}\u{0}\r\n--b1\r\nContent-Type: \
         application/sdp\r\n\r\n{}\r\n--b1--\r\n",
        sdp(RELAY_A_LATER, "0", "")
    );
    let plain = String::from_utf8(invite(2, true, &parts)).unwrap();
    let mixed = plain.replace(
        "application/sdp\r\nContent-Length",
        "multipart/mixed;boundary=b1\r\nContent-Length",
    );
    let acts = playing_then(vec![Event::In(300, mixed.into_bytes())]);
    assert_eq!(acts, [vec![Act::Retarget(addr(RELAY_A_LATER))]], "RFC 5621 §3.1");
}

/// A party that answers an offered stream at port 0 refused it: it sends
/// nothing on it (RFC 3264 §6), whoever goes on offering it.
#[test]
fn a_party_sends_nothing_on_a_stream_it_refused() {
    let refused = sdp(OFFER, "0", "").replace("m=audio 40000", "m=audio 0");
    let mut fold = fold(0);
    let acts = told(
        &mut fold,
        vec![
            Event::In(0, invite(1, false, &sdp(RELAY_A, "0", ""))),
            Event::Out(100, answer(200, "1 INVITE", &refused)),
            Event::Step(110, "s5"),
            Event::In(200, bye()),
        ],
    );
    let last = acts.iter().rev().find(|act| matches!(act, Act::Withhold(_)));
    assert_eq!(last, Some(&Act::Withhold(true)), "{acts:?}");
}

/// Each side's hold crosses the other's and both are refused 491 (RFC 3261
/// §14.1), under one CSeq number: the session is as it was.
#[test]
fn two_offers_that_cross_and_are_refused_leave_the_session_as_it_was() {
    let held = |at| invite(2, true, &sdp(at, "0", "a=inactive\r\n"));
    let acts = playing_then(vec![
        Event::Out(300, held(OFFER)),
        Event::In(305, held(RELAY_A_LATER)),
        Event::In(310, answer(491, "2 INVITE", "")),
        Event::Out(311, ack(2)),
        Event::Out(315, answer(491, "2 INVITE", "")),
    ]);
    let moved = vec![Act::Retarget(addr(RELAY_A_LATER))];
    let back = vec![Act::Retarget(addr(RELAY_A)), Act::Withhold(false)];
    assert_eq!(acts, [vec![Act::Withhold(true)], moved, vec![], vec![], back]);
}

/// The ACK to an INVITE that offered answers nothing (RFC 3261 §13.2.1).
#[test]
fn a_description_in_an_ack_that_answers_no_offer_changes_nothing() {
    let first = "ACK sip:alice@example.com SIP/2.0";
    let acts = playing_then(vec![
        Event::In(300, invite(2, true, &sdp(RELAY_A_LATER, "0", ""))),
        Event::Out(310, answer(200, "2 INVITE", &sdp(OFFER, "0", ""))),
        Event::In(320, message(first, "2 ACK", true, &sdp(RELAY_A, "0", "a=inactive\r\n"))),
    ]);
    assert_eq!(acts, [vec![Act::Retarget(addr(RELAY_A_LATER))], vec![], vec![]]);
}

/// A system that answers the party's resume with no description keeps its
/// hold: it is its word from its 2xx on, or from its ACK where the party's 2xx
/// made the offer.
#[test]
fn a_resume_the_system_leaves_unanswered_is_held_by_its_word() {
    let inactive = |at| sdp(at, "0", "a=inactive\r\n");
    for is_late in [false, true] {
        let mut fold = fold(0);
        let mut events = vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::Out(101, ack(1)),
            Event::Out(200, invite(2, true, &inactive(OFFER))),
            Event::In(210, answer(200, "2 INVITE", &inactive(RELAY_A))),
            Event::Out(211, ack(2)),
        ];
        if is_late {
            events.extend([
                Event::In(290, invite(7, true, "")),
                Event::Out(295, answer(200, "7 INVITE", &sdp(OFFER, "0", ""))),
                Event::In(300, ack(7)),
            ]);
        } else {
            events.extend([
                Event::Out(290, invite(3, true, &sdp(OFFER, "0", ""))),
                Event::In(300, answer(200, "3 INVITE", "")),
                Event::Out(301, ack(3)),
            ]);
        }
        told(&mut fold, events);
        assert_eq!(fold.shut(), [(300, None)], "by the party's 2xx: {is_late}");
    }
}

/// An offer the party's PRACK makes is settled by its answer past the next
/// PRACK (RFC 3262 §5), and a hold later on is the system's word.
#[test]
fn a_hold_past_two_pracks_open_at_once_is_the_system_s() {
    let prack = |cseq: u32, body: &str| {
        message("PRACK sip:x@192.0.2.1 SIP/2.0", &format!("{cseq} PRACK"), true, body)
    };
    let mut fold = fold(0);
    told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp(OFFER, "0", ""))),
            Event::In(50, answer(183, "1 INVITE", &sdp(RELAY_A, "0", ""))),
            Event::Out(51, prack(2, &sdp(OFFER, "0", "a=sendrecv\r\n"))),
            Event::In(60, answer(180, "1 INVITE", "")),
            Event::Out(61, prack(3, "")),
            Event::In(70, answer(200, "2 PRACK", &sdp(RELAY_A_LATER, "0", ""))),
            Event::In(71, answer(200, "3 PRACK", "")),
            Event::In(100, answer(200, "1 INVITE", "")),
            Event::Out(101, ack(1)),
            Event::In(300, invite(7, true, &sdp(RELAY_A_LATER, "0", "a=inactive\r\n"))),
            Event::Out(310, answer(200, "7 INVITE", &sdp(OFFER, "0", ""))),
            Event::In(311, ack(7)),
        ],
    );
    assert_eq!(fold.shut(), [(310, None)]);
}

/// The offer a response to the party's bare re-INVITE made goes with the
/// refusal of that INVITE (RFC 3261 §14.1).
#[test]
fn the_refusal_of_a_re_invite_takes_back_the_offer_its_response_made() {
    let acts = playing_then(vec![
        Event::Out(300, invite(2, true, "")),
        Event::In(310, answer(183, "2 INVITE", &sdp(RELAY_A_LATER, "0", ""))),
        Event::In(320, answer(488, "2 INVITE", "")),
    ]);
    let (moved, back) = (Act::Retarget(addr(RELAY_A_LATER)), Act::Retarget(addr(RELAY_A)));
    assert_eq!(acts, [vec![], vec![moved], vec![back]]);
}
