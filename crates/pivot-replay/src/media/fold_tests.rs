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
    assert_eq!(fold.starts(), [Start::Played { index: 0, waited_ms: 295, replaced: None }]);
}

#[test]
fn a_new_address_retargets_the_play_and_a_bye_silences_it() {
    let mut fold = fold(10);
    let acts = told(
        &mut fold,
        vec![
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
