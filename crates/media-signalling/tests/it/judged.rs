//! A call's SIP read into its signalling, and its packets judged against it
//! by the media rules: alice's leg with a relay's side A, and the relay's
//! leg from its side B to the callee, which forks it into early dialogs
//! (RFC 3261 §13.2.1). Before the 2xx one early dialog at most is in force
//! for side B: the relay owes the forwarding of its party's packets alone,
//! where the answer in force lets them cross, from the instant that answer
//! is known. A fork not in force speaks under its own answer (RFC 3264 §6),
//! charged only what that answer closes.

use std::net::SocketAddr;

use media_signalling::{Message, Reading};
use rtp_rules::{check, Elements, Formats, Instants, Kind, Options, Report, Signalling};
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

pub(crate) const ALICE: &str = "192.0.2.10:49170";
pub(crate) const SIDE_A: &str = "203.0.113.1:30000";
pub(crate) const SIDE_B: &str = "203.0.113.1:30002";
pub(crate) const FORK_A: &str = "198.51.100.20:5004";
pub(crate) const FORK_B: &str = "198.51.100.30:5006";
const BOB: &str = "198.51.100.40:5008";

pub(crate) fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A description received at `at`, PCMU, `sendrecv`.
pub(crate) fn sdp(at: &str) -> String {
    sdp_of(at, "0")
}

/// A description received at `at`, of the payload types `formats`,
/// `sendrecv`.
fn sdp_of(at: &str, formats: &str) -> String {
    let at = addr(at);
    let (ip, port) = (at.ip(), at.port());
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP {formats}\r\n"
    )
}

/// A description received at `at`, PCMU, `sendonly`: its author sends and
/// receives nothing.
fn sdp_sendonly(at: &str) -> String {
    format!("{}a=sendonly\r\n", sdp(at))
}

/// One leg's messages: its Call-ID and its caller's From value.
#[derive(Clone, Copy)]
pub(crate) struct Leg {
    call_id: &'static str,
    caller: &'static str,
}

/// Alice's leg, toward the relay's side A.
pub(crate) const ALICE_LEG: Leg = Leg { call_id: "leg-a", caller: "<sip:a@example.com>;tag=alice" };

/// The relay's leg from its side B, toward the callee.
pub(crate) const RELAY_LEG: Leg =
    Leg { call_id: "leg-b", caller: "<sip:a@example.com>;tag=relay-b" };

impl Leg {
    /// A message: `start` its start line, `to` its To value, `lines` its
    /// other header lines, a description received at `described` where
    /// given.
    fn message(self, start: &str, to: &str, lines: &[&str], described: Option<&str>) -> Vec<u8> {
        self.carrying(start, to, lines, described.map(sdp).unwrap_or_default())
    }

    /// A message as [`Leg::message`] writes it, carrying `body`.
    pub(crate) fn carrying(self, start: &str, to: &str, lines: &[&str], body: String) -> Vec<u8> {
        self.numbered(1, start, to, lines, body)
    }

    /// A message as [`Leg::carrying`] writes it, of the INVITE numbered
    /// `cseq`.
    pub(crate) fn numbered(
        self,
        cseq: u32,
        start: &str,
        to: &str,
        lines: &[&str],
        body: String,
    ) -> Vec<u8> {
        let content_type = if body.is_empty() {
            String::new()
        } else {
            "Content-Type: application/sdp\r\n".into()
        };
        let lines: String = lines.iter().map(|l| format!("{l}\r\n")).collect();
        format!(
            "{start}\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\nFrom: {}\r\n\
             To: {to}\r\nCall-ID: {}\r\nCSeq: {cseq} INVITE\r\n{lines}{content_type}\
             Content-Length: {}\r\n\r\n{body}",
            self.caller,
            self.call_id,
            body.len()
        )
        .into_bytes()
    }

    /// The initial INVITE, offering a stream received at `offer`.
    pub(crate) fn invite(self, offer: &str) -> Vec<u8> {
        self.message("INVITE sip:b@example.com SIP/2.0", "<sip:b@example.com>", &[], Some(offer))
    }

    /// The initial INVITE retried (RFC 3261 §8.1.3.5), numbered 2, offering
    /// a stream received at `offer`.
    pub(crate) fn retry(self, offer: &str) -> Vec<u8> {
        let (start, to) = ("INVITE sip:b@example.com SIP/2.0", "<sip:b@example.com>");
        self.numbered(2, start, to, &[], sdp(offer))
    }

    /// The response `status` of the dialog `tag` to the INVITE, with
    /// `lines`, answering with a stream received at `answer` where given.
    pub(crate) fn response(
        self,
        status: &str,
        tag: &str,
        lines: &[&str],
        answer: Option<&str>,
    ) -> Vec<u8> {
        let to = format!("<sip:b@example.com>;tag={tag}");
        self.message(&format!("SIP/2.0 {status}"), &to, lines, answer)
    }
}

/// The session alice's leg is read into.
pub(crate) const ALICE_SESSION: u8 = 0;

/// The session the relay's leg is read into.
pub(crate) const RELAY_SESSION: u8 = 1;

/// The signalling of `messages`, each read into the session its key names,
/// sent at its instant and delivered 100 ms later.
pub(crate) fn signalling(messages: &[(u8, Vec<u8>, u64)]) -> Signalling {
    let delivered = |sent_ms: u64| Instants { sent_ms, delivered_ms: Some(sent_ms + 100) };
    let at: Vec<(u8, Vec<u8>, Instants)> = messages
        .iter()
        .map(|(session, raw, sent_ms)| (*session, raw.clone(), delivered(*sent_ms)))
        .collect();
    signalling_at(&at)
}

/// The signalling of `messages`, each read into the session its key names,
/// at its instants.
fn signalling_at(messages: &[(u8, Vec<u8>, Instants)]) -> Signalling {
    let mut reading: Reading<u8> = Reading::new();
    for (session, raw, at) in messages {
        reading.feed(*session, &Message { raw, at: *at });
    }
    reading.finish().unwrap().0
}

/// One packet on the wire.
#[derive(Debug, Clone)]
pub(crate) struct Sent {
    pub(crate) at_ms: u64,
    from: SocketAddr,
    to: SocketAddr,
    bytes: Vec<u8>,
}

/// `from`'s PCMU packets to `to`, of `ssrc`, every 20 ms from `start_ms`
/// before `until_ms`, the first marked.
pub(crate) fn spurt(
    from: &str,
    to: &str,
    ssrc: u32,
    (start_ms, until_ms): (u64, u64),
) -> Vec<Sent> {
    (start_ms..until_ms)
        .step_by(20)
        .enumerate()
        .map(|(i, at_ms)| {
            let header = RtpHeader {
                marker: i == 0,
                payload_type: PayloadType::new(0).unwrap(),
                seq: Seq::new(1000 + u16::try_from(i).unwrap()),
                timestamp: Timestamp::new(8000 + 8 * u32::try_from(at_ms).unwrap()),
                ssrc: Ssrc::new(ssrc),
                csrcs: &[],
                extension: None,
                padding: 0,
            };
            let mut buf = [0u8; 1500];
            let len = header.write(&[0xd5; 160], &mut buf).unwrap();
            Sent { at_ms, from: addr(from), to: addr(to), bytes: buf[..len].to_vec() }
        })
        .collect()
}

/// The relay's copy of each of `sent` out of `port` toward `to`, a
/// millisecond after its send.
pub(crate) fn relayed(sent: &[Sent], port: &str, to: &str) -> Vec<Sent> {
    let copy = |s: &Sent| Sent { at_ms: s.at_ms + 1, from: addr(port), to: addr(to), ..s.clone() };
    sent.iter().map(copy).collect()
}

/// `sent` judged against `signalling` on the paused clock, through the
/// relay's two sides paired from the start when `through_relay`.
pub(crate) fn judged(mut sent: Vec<Sent>, signalling: Signalling, through_relay: bool) -> Report {
    sent.sort_by_key(|s| s.at_ms);
    let records = sent.iter().enumerate().map(|(i, s)| {
        let stamp = 2 * u64::try_from(i).unwrap();
        MediaRecord {
            stamp,
            at_ms: s.at_ms,
            from: s.from,
            to: s.to,
            seen: Seen::read(&s.bytes).unwrap(),
            fate: Fate::Delivered { stamp: stamp + 1, at_ms: s.at_ms + 1 },
        }
    });
    let elements = match through_relay {
        true => Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0),
        false => Elements::none(),
    };
    let options = Options {
        formats: Formats::rfc3551(),
        signalling: Some(signalling),
        elements,
        ..Options::assert_exact()
    };
    check(&MediaTrace::new(records.collect()), options)
}

/// The gating findings of `report`: kind and the address charged, sorted.
pub(crate) fn failing(report: &Report) -> Vec<(Kind, SocketAddr)> {
    let mut failing: Vec<(Kind, SocketAddr)> =
        report.failing().map(|f| (f.kind, f.charged())).collect();
    failing.sort();
    failing
}

/// What the relay kept of the packets that reached it: kind, source and
/// count.
pub(crate) fn kept(report: &Report) -> Vec<(Kind, SocketAddr, u64)> {
    let kept =
        |kind: &Kind| matches!(kind, Kind::PassThroughNotForwarded | Kind::PassThroughDropped);
    report.findings().iter().filter(|f| kept(&f.kind)).map(|f| (f.kind, f.from, f.count)).collect()
}

/// The relay's leg offered at 0 and forked: fork A's 183 claims early media
/// at 100, fork B's answers at 200 with `fork_b_lines` and claims nothing,
/// so fork A's stays in force.
pub(crate) fn fork_a_in_force(fork_b_lines: &[&str]) -> Vec<(u8, Vec<u8>, u64)> {
    let claims = ["P-Early-Media: sendrecv"];
    vec![
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 0),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &claims, Some(FORK_A)), 100),
        (
            RELAY_SESSION,
            RELAY_LEG.response("183 Progress", "fork-b", fork_b_lines, Some(FORK_B)),
            200,
        ),
    ]
}

/// Fork B, never in force, sends early media under its own answer: it is
/// charged nothing, and side B is still held to fork A's, the one in force.
#[test]
fn a_fork_not_in_force_is_charged_nothing_for_speaking_under_its_own_answer() {
    let sent = [
        spurt(FORK_B, SIDE_B, 0xb, (400, 500)),
        spurt(FORK_A, SIDE_B, 0xa, (400, 500)),
        spurt(SIDE_B, FORK_A, 0xc, (400, 500)),
    ]
    .concat();
    let report = judged(sent, signalling(&fork_a_in_force(&[])), false);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
}

/// `sent` carrying payload type `pt`, each its marker kept.
fn of_payload_type(sent: Vec<Sent>, pt: u8) -> Vec<Sent> {
    let retyped = |mut s: Sent| {
        s.bytes[1] = (s.bytes[1] & 0x80) | pt;
        s
    };
    sent.into_iter().map(retyped).collect()
}

/// The relay offers PCMU and PCMA; fork A claims early media and fork B
/// answers PCMU, then restates its answer at 300 with PCMA alone, at the
/// same address: fork A's stays in force, and fork B's PCMA is a payload
/// type its taker's description, the relay's offer, lists, so fork B is
/// charged nothing.
#[test]
fn a_fork_not_in_force_speaks_the_payload_type_its_latest_answer_states() {
    let mut messages = fork_a_in_force(&[]);
    let offer = sdp_of(SIDE_B, "0 8");
    let to = "<sip:b@example.com>";
    let invite = RELAY_LEG.carrying("INVITE sip:b@example.com SIP/2.0", to, &[], offer);
    messages[0] = (RELAY_SESSION, invite, 0);
    let to = "<sip:b@example.com>;tag=fork-b";
    let pcma = RELAY_LEG.carrying("SIP/2.0 183 Progress", to, &[], sdp_of(FORK_B, "8"));
    messages.push((RELAY_SESSION, pcma, 300));
    let sent = [
        of_payload_type(spurt(FORK_B, SIDE_B, 0xb, (500, 600)), 8),
        spurt(FORK_A, SIDE_B, 0xa, (500, 600)),
    ]
    .concat();
    let report = judged(sent, signalling(&messages), false);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
}

/// Fork B's own `P-Early-Media: recvonly` closes its sending: what it
/// sends is charged to it, as to any party.
#[test]
fn a_fork_not_in_force_is_charged_what_its_own_answer_closes() {
    let sent = spurt(FORK_B, SIDE_B, 0xb, (400, 500));
    let messages = fork_a_in_force(&["P-Early-Media: recvonly"]);
    let report = judged(sent, signalling(&messages), false);
    assert_eq!(failing(&report), [(Kind::DirectionClosed, addr(FORK_B))]);
}

/// Fork B sends under its own answer from 400 to 500, then claims early
/// media at 600 and comes in force: what it sent before is charged
/// nothing.
#[test]
fn a_fork_that_speaks_before_it_comes_in_force_is_charged_nothing() {
    let claims = ["P-Early-Media: sendrecv"];
    let mut messages = fork_a_in_force(&[]);
    messages.push((RELAY_SESSION, RELAY_LEG.response("180 Ringing", "fork-b", &claims, None), 600));
    let sent = spurt(FORK_B, SIDE_B, 0xb, (400, 500));
    let report = judged(sent, signalling(&messages), false);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
}

/// Fork A's early media is in force for side B from 200; fork B answers
/// at 600, aside, which changes nothing the relay was told. The relay
/// drops fork A's media from 600 to 700: it owed it, fork B's answer
/// opening no exchange under way for side B.
#[test]
fn a_fork_answering_aside_leaves_what_the_relay_owes_unchanged() {
    let claims = ["P-Early-Media: sendrecv"];
    let signalling = signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &claims, Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 210),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &[], Some(FORK_B)), 600),
    ]);
    let fork_a = spurt(FORK_A, SIDE_B, 0xa, (600, 700));
    let report = judged(fork_a, signalling, true);
    assert_eq!(failing(&report), [(Kind::PassThroughNotForwarded, addr(SIDE_B))]);
}

/// Fork B, never in force, ends its early dialog with a 199 at 300 (RFC
/// 6228) and still sends at 600: it speaks after its dialog ended.
#[test]
fn a_fork_aside_that_a_199_ended_is_charged_for_speaking_after_it() {
    let mut messages = fork_a_in_force(&[]);
    let ended = RELAY_LEG.response("199 Early Dialog Terminated", "fork-b", &[], None);
    messages.push((RELAY_SESSION, ended, 300));
    let sent = spurt(FORK_B, SIDE_B, 0xb, (600, 700));
    let report = judged(sent, signalling(&messages), false);
    assert_eq!(failing(&report), [(Kind::AfterEnd, addr(FORK_B))], "{:#?}", report.findings());
}

/// Fork A's claim puts it in force at 100, fork B's later claim displaces
/// it at 200, and fork A's 199 at 300 ends its dialog: what fork A sends at
/// 600 is sent after its dialog ended.
#[test]
fn a_displaced_fork_that_a_199_ended_is_charged_for_speaking_after_it() {
    let claims = ["P-Early-Media: sendrecv"];
    let messages = [
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 0),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &claims, Some(FORK_A)), 100),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &claims, Some(FORK_B)), 200),
        (
            RELAY_SESSION,
            RELAY_LEG.response("199 Early Dialog Terminated", "fork-a", &[], None),
            300,
        ),
    ];
    let sent = spurt(FORK_A, SIDE_B, 0xa, (600, 700));
    let report = judged(sent, signalling(&messages), false);
    assert_eq!(failing(&report), [(Kind::AfterEnd, addr(FORK_A))], "{:#?}", report.findings());
}

/// Fork A in force, fork B aside: fork A's 199 at 300 ends its dialog and
/// puts fork B's in force; fork A still sends at 600, after its dialog
/// ended, and fork B, in force, is charged nothing.
#[test]
fn the_fork_in_force_that_a_199_ended_is_charged_for_speaking_after_it() {
    let mut messages = fork_a_in_force(&[]);
    let ended = RELAY_LEG.response("199 Early Dialog Terminated", "fork-a", &[], None);
    messages.push((RELAY_SESSION, ended, 300));
    let sent = [spurt(FORK_A, SIDE_B, 0xa, (600, 700)), spurt(FORK_B, SIDE_B, 0xb, (600, 700))];
    let report = judged(sent.concat(), signalling(&messages), false);
    assert_eq!(failing(&report), [(Kind::AfterEnd, addr(FORK_A))], "{:#?}", report.findings());
}

/// Fork A answers the relay's INVITE early at 100, then fails it with a 401
/// at 200, which ends its early dialog (RFC 3261 §12.3); the relay retries
/// at 300 with a new INVITE of the same Call-ID (§8.1.3.5), so the session
/// lives on. What fork A sends at 600 is sent after its dialog ended.
#[test]
fn a_fork_whose_early_dialog_a_failure_final_ended_is_charged_for_speaking_after_it() {
    let messages = [
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 0),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (RELAY_SESSION, RELAY_LEG.response("401 Unauthorized", "fork-a", &[], None), 200),
        (RELAY_SESSION, RELAY_LEG.retry(SIDE_B), 300),
    ];
    let sent = spurt(FORK_A, SIDE_B, 0xa, (600, 700));
    let report = judged(sent, signalling(&messages), false);
    assert_eq!(failing(&report), [(Kind::AfterEnd, addr(FORK_A))], "{:#?}", report.findings());
}

/// Alice's leg: her INVITE at 0 and the relay's 183 of its early dialog
/// relay-a1 at 100, stating side A with `relay_a1_lines`, then each of
/// `later`.
fn toward_alice(relay_a1_lines: &[&str], later: &[(Vec<u8>, u64)]) -> Signalling {
    let relay_a1 = ALICE_LEG.response("183 Progress", "relay-a1", relay_a1_lines, Some(SIDE_A));
    let mut messages =
        vec![(ALICE_SESSION, ALICE_LEG.invite(ALICE), 0), (ALICE_SESSION, relay_a1, 100)];
    messages.extend(later.iter().map(|(raw, at)| (ALICE_SESSION, raw.clone(), *at)));
    signalling(&messages)
}

/// The relay's 183 of its early dialog relay-a2 toward alice, stating side
/// A with `P-Early-Media: inactive`.
pub(crate) fn relay_a2_inactive() -> Vec<u8> {
    ALICE_LEG.response("183 Progress", "relay-a2", &["P-Early-Media: inactive"], Some(SIDE_A))
}

/// How many of `from`'s packets `report` charges `media-direction`.
fn closed(report: &Report, from: &str) -> u64 {
    let charged = |f: &&rtp_rules::Finding| f.kind == Kind::DirectionClosed && f.from == addr(from);
    report.findings().iter().filter(charged).map(|f| f.count).sum()
}

/// Alice holds two early dialogs of the relay, each stating side A:
/// relay-a1's answer at 100 lets her send, relay-a2's at 200, `inactive`,
/// comes in force by its rank. Which one the relay attached she cannot
/// see: what she sends at 600 a live dialog lets, so she is charged
/// nothing.
#[test]
fn the_caller_sending_where_one_live_early_dialog_lets_her_is_charged_nothing() {
    let signalling = toward_alice(&[], &[(relay_a2_inactive(), 200)]);
    let report = judged(spurt(ALICE, SIDE_A, 0xa, (600, 700)), signalling, false);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
}

/// Relay-a1's `P-Early-Media: sendonly` and relay-a2's `inactive` each
/// close alice's way: what she sends at 600 no live dialog lets.
#[test]
fn the_caller_sending_where_every_live_early_dialog_closes_her_way_is_charged() {
    let signalling = toward_alice(&["P-Early-Media: sendonly"], &[(relay_a2_inactive(), 200)]);
    let report = judged(spurt(ALICE, SIDE_A, 0xa, (600, 700)), signalling, false);
    assert_eq!(failing(&report), [(Kind::DirectionClosed, addr(ALICE))]);
}

/// Relay-a1's 199 at 300 ends the one dialog that let alice send: what she
/// sends at 600 relay-a2's `inactive`, in force, closes.
#[test]
fn an_early_dialog_a_199_ended_no_longer_lets_the_caller_send() {
    let ended = ALICE_LEG.response("199 Early Dialog Terminated", "relay-a1", &[], None);
    let signalling = toward_alice(&[], &[(relay_a2_inactive(), 200), (ended, 300)]);
    let report = judged(spurt(ALICE, SIDE_A, 0xa, (600, 700)), signalling, false);
    assert_eq!(failing(&report), [(Kind::DirectionClosed, addr(ALICE))]);
}

/// Relay-a2's 183 at 200 answers `sendonly` and comes in force by its rank,
/// relay-a1's still letting alice send; relay-a2's 200 at 1000 repeats its
/// answer. Before the 2xx what alice sends relay-a1 lets; from the 2xx's
/// delivery at 1100 the answering dialog alone holds her, and it closes
/// her way.
#[test]
fn from_the_answer_on_the_answering_dialog_alone_lets_the_caller_send() {
    let to = "<sip:b@example.com>;tag=relay-a2";
    let early = ALICE_LEG.carrying("SIP/2.0 183 Progress", to, &[], sdp_sendonly(SIDE_A));
    let answer = ALICE_LEG.carrying("SIP/2.0 200 OK", to, &[], sdp_sendonly(SIDE_A));
    let signalling = toward_alice(&[], &[(early, 200), (answer, 1000)]);
    let sent = [spurt(ALICE, SIDE_A, 0xa, (600, 700)), spurt(ALICE, SIDE_A, 0xa, (1200, 1300))];
    let report = judged(sent.concat(), signalling, false);
    assert_eq!(closed(&report, ALICE), 5, "{:#?}", report.findings());
}

/// Alice's leg answered by the relay's 183 at 210; the relay's leg forked:
/// fork B answers first at 100, then fork A claims early media at 200 and
/// comes in force for side B, known there at 300.
fn fork_b_displaced() -> Signalling {
    let claims = ["P-Early-Media: sendrecv"];
    signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &[], Some(FORK_B)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 210),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &claims, Some(FORK_A)), 200),
    ])
}

/// Fork B, displaced, still sends; the relay forwards fork A's media alone
/// and drops fork B's. The relay owed it nothing: a note.
#[test]
fn a_fork_not_in_force_that_the_relay_drops_charges_the_relay_nothing() {
    let fork_a = spurt(FORK_A, SIDE_B, 0xa, (600, 700));
    let to_alice = relayed(&fork_a, SIDE_A, ALICE);
    let fork_b = spurt(FORK_B, SIDE_B, 0xb, (600, 700));
    let report = judged([fork_a, to_alice, fork_b].concat(), fork_b_displaced(), true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(FORK_B), 5)]);
}

/// Fork B, displaced, still sends, and the relay forwards it to alice in
/// place of fork A, silent: an element's copies are judged by their
/// addresses (ADR-0079 §7), and side A toward alice is in force, so no one
/// is charged.
#[test]
fn a_fork_not_in_force_that_the_relay_forwards_charges_no_one() {
    let fork_b = spurt(FORK_B, SIDE_B, 0xb, (600, 700));
    let to_alice = relayed(&fork_b, SIDE_A, ALICE);
    let report = judged([fork_b, to_alice].concat(), fork_b_displaced(), true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), []);
}

/// Fork B, never in force, sends while fork A's early media is in force
/// and silent, and the relay forwards it to alice: no one is charged, as
/// for a fork displaced.
#[test]
fn a_fork_never_in_force_that_the_relay_forwards_charges_no_one() {
    let mut messages = vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a", &[], Some(SIDE_A)), 210),
    ];
    messages.extend(fork_a_in_force(&[]));
    let fork_b = spurt(FORK_B, SIDE_B, 0xb, (600, 700));
    let to_alice = relayed(&fork_b, SIDE_A, ALICE);
    let report = judged([fork_b, to_alice].concat(), signalling(&messages), true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
}

/// Fork A, in force, and fork B, displaced, both send, and the relay
/// forwards both to alice: its copies interleave two sources on her path,
/// which gates, charged to the relay's side A.
#[test]
fn a_fork_not_in_force_forwarded_beside_the_fork_in_force_interleaves_on_the_callers_path() {
    let fork_a = spurt(FORK_A, SIDE_B, 0xa, (600, 700));
    let a_to_alice = relayed(&fork_a, SIDE_A, ALICE);
    let fork_b = spurt(FORK_B, SIDE_B, 0xb, (600, 700));
    let b_to_alice = relayed(&fork_b, SIDE_A, ALICE);
    let sent = [fork_a, a_to_alice, fork_b, b_to_alice].concat();
    let report = judged(sent, fork_b_displaced(), true);
    let interleaved = (Kind::SsrcInterleaved, addr(SIDE_A));
    assert_eq!(failing(&report), [interleaved, interleaved], "{:#?}", report.findings());
}

/// Fork A claims early media at 100 and comes in force for side B, fork B
/// answers `inactive` at 150, aside; toward alice the relay's dialog
/// relay-a1 states fork A's claim at 210 and, where `aside_tag`, relay-a2
/// fork B's `inactive` at 260, aside. Fork A's 180 at 1000 narrows it to
/// `sendonly`, which relay-a1's 180 states toward alice at 1110. Fork A
/// sends from 600 to 1400; the relay keeps what fork A sends while its 180
/// is under way, from 1000 to its delivery at 1100, and forwards the rest
/// to alice.
fn kept_while_fork_a_narrows(aside_tag: bool) -> Report {
    let claims = ["P-Early-Media: sendrecv"];
    let sendonly = ["P-Early-Media: sendonly"];
    let inactive = ["P-Early-Media: inactive"];
    let mut messages = vec![
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &claims, Some(FORK_A)), 100),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &inactive, Some(FORK_B)), 150),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a1", &claims, Some(SIDE_A)), 210),
        (RELAY_SESSION, RELAY_LEG.response("180 Ringing", "fork-a", &sendonly, None), 1000),
        (ALICE_SESSION, ALICE_LEG.response("180 Ringing", "relay-a1", &sendonly, None), 1110),
    ];
    if aside_tag {
        let relay_a2 = ALICE_LEG.response("183 Progress", "relay-a2", &inactive, Some(SIDE_A));
        messages.push((ALICE_SESSION, relay_a2, 260));
    }
    messages.sort_by_key(|m| m.2);
    let fork_a = spurt(FORK_A, SIDE_B, 0xa, (600, 1400));
    let forwarded: Vec<Sent> =
        fork_a.iter().filter(|s| !(1000..1100).contains(&s.at_ms)).cloned().collect();
    let to_alice = relayed(&forwarded, SIDE_A, ALICE);
    judged([fork_a, to_alice].concat(), signalling(&messages), true)
}

/// What the relay withholds toward alice follows the dialog attached on
/// her leg, relay-a1, which lets fork A's media cross: the gap in its
/// copies is charged to side A, whether or not fork B's `inactive` stands
/// aside on her leg as relay-a2.
#[test]
fn a_dialog_aside_on_the_callers_leg_withholds_nothing_for_the_relay() {
    let gap = [(Kind::SequenceGap, addr(SIDE_A))];
    for aside_tag in [false, true] {
        let report = kept_while_fork_a_narrows(aside_tag);
        assert_eq!(failing(&report), gap, "aside {aside_tag}: {:#?}", report.findings());
    }
}

/// Fork A alone answers the relay's leg, in force for side B from 100.
/// Alice's leg, read on its own, holds two of the relay's dialogs at side
/// A: relay-a1 at 210, then relay-a2 at 260, `P-Early-Media: recvonly`,
/// in force by its rank, which closes side A's way toward alice. The relay
/// drops fork A's media from 600: it owed none, relay-a1's answer being
/// displaced.
#[test]
fn a_displaced_dialog_on_the_callers_leg_owes_nothing_of_the_relay() {
    let recvonly = ["P-Early-Media: recvonly"];
    let signalling = signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a1", &[], Some(SIDE_A)), 210),
        (
            ALICE_SESSION,
            ALICE_LEG.response("183 Progress", "relay-a2", &recvonly, Some(SIDE_A)),
            260,
        ),
    ]);
    let report = judged(spurt(FORK_A, SIDE_B, 0xa, (600, 700)), signalling, true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(FORK_A), 5)]);
}

/// Fork A alone answers the relay's leg, in force for side B from 100.
/// Alice's leg holds two of the relay's dialogs stating side A alike:
/// relay-a1 at 210, then relay-a2 at 260, attached by its rank. The relay
/// drops fork A's media from 600: it owed it, by relay-a2's answer, which
/// lets it cross.
#[test]
fn the_dialog_attached_on_the_callers_leg_holds_the_relay_to_the_answer_it_repeats() {
    let signalling = signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a1", &[], Some(SIDE_A)), 210),
        (ALICE_SESSION, ALICE_LEG.response("183 Progress", "relay-a2", &[], Some(SIDE_A)), 260),
    ]);
    let report = judged(spurt(FORK_A, SIDE_B, 0xa, (600, 700)), signalling, true);
    assert_eq!(failing(&report), [(Kind::PassThroughNotForwarded, addr(SIDE_B))]);
}

/// Fork A answers the relay's leg at 100 and is in force for side B; the
/// relay's 183 of relay-a1 toward alice at 210 lets fork A's media cross.
/// At 400 a last message changes the dialog attached: on the relay's leg
/// fork B's 183 claims early media at its own address; on alice's leg,
/// where `callers_leg`, the relay's 183 of relay-a2 repeats side A's
/// stream. The exchange that change opens is under way from that message's
/// send to its delivery at `delivered_ms`, else its send, plus the grace,
/// 0 here. The newly attached dialog's party (fork B, or fork A still)
/// sends from 400, that message's own millisecond, to 700, and the relay
/// keeps all of it.
fn attached_changes_and_is_kept(callers_leg: bool, delivered_ms: Option<u64>) -> Report {
    let at = |sent_ms: u64| Instants { sent_ms, delivered_ms: Some(sent_ms + 100) };
    let (session, change, sender) = match callers_leg {
        false => {
            let claims = ["P-Early-Media: sendrecv"];
            let fork_b = RELAY_LEG.response("183 Progress", "fork-b", &claims, Some(FORK_B));
            (RELAY_SESSION, fork_b, FORK_B)
        }
        true => {
            let relay_a2 = ALICE_LEG.response("183 Progress", "relay-a2", &[], Some(SIDE_A));
            (ALICE_SESSION, relay_a2, FORK_A)
        }
    };
    let relay_a1 = ALICE_LEG.response("183 Progress", "relay-a1", &[], Some(SIDE_A));
    let signalling = signalling_at(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), at(0)),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), at(1)),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), at(100)),
        (ALICE_SESSION, relay_a1, at(210)),
        (session, change, Instants { sent_ms: 400, delivered_ms }),
    ]);
    judged(spurt(sender, SIDE_B, 0xb, (400, 700)), signalling, true)
}

/// The exchange a change of the dialog attached opens closes at its own
/// message's delivery, or at its send where none was seen, with no later
/// message, on either leg: what of its party's reaches the relay inside
/// that window (each packet a millisecond after its send) the relay owed
/// nothing, a note; what reaches it after, the relay owed. Delivered at
/// 500, the five sent from 400 to 480 are inside. Never delivered, the
/// window closes at 400 and none is: the one sent at 400 reaches the relay
/// at 401, past it.
#[test]
fn a_change_of_the_dialog_attached_is_under_way_until_its_message_is_known() {
    let legs = [false, true];
    let cases = legs.into_iter().flat_map(|leg| [(leg, Some(500), 5, 10), (leg, None, 0, 15)]);
    for (callers_leg, delivered_ms, inside, after) in cases {
        let report = attached_changes_and_is_kept(callers_leg, delivered_ms);
        let what = format!("{callers_leg} {delivered_ms:?}: {:#?}", report.findings());
        assert_eq!(failing(&report), [(Kind::PassThroughNotForwarded, addr(SIDE_B))], "{what}");
        let mut kept = kept(&report);
        kept.sort();
        let sender = addr(if callers_leg { FORK_A } else { FORK_B });
        let expected: Vec<(Kind, SocketAddr, u64)> = [
            (Kind::PassThroughNotForwarded, sender, after),
            (Kind::PassThroughDropped, sender, inside),
        ]
        .into_iter()
        .filter(|k| k.2 > 0)
        .collect();
        assert_eq!(kept, expected, "{what}");
    }
}

/// Fork A's media address once its unreliable 183 moves it.
const FORK_A_MOVED: &str = "198.51.100.22:5010";

/// Fork A answers at 100 and fork B at 300, `P-Early-Media: inactive`,
/// which puts fork B in force for side B by its rank; fork A's unreliable
/// 183 at 600 restates its answer at a new address, which puts fork A in
/// force again. Toward alice each relayed 183 states side A: relay-a1's at
/// 210 and again at 710, relay-a2's `inactive` at 410, which her leg,
/// read on its own, keeps in force.
fn fork_a_moved_in_force() -> Signalling {
    let inactive = ["P-Early-Media: inactive"];
    let relay_a1 = || ALICE_LEG.response("183 Progress", "relay-a1", &[], Some(SIDE_A));
    signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A)), 100),
        (ALICE_SESSION, relay_a1(), 210),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-b", &inactive, Some(FORK_B)), 300),
        (
            ALICE_SESSION,
            ALICE_LEG.response("183 Progress", "relay-a2", &inactive, Some(SIDE_A)),
            410,
        ),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "fork-a", &[], Some(FORK_A_MOVED)), 600),
        (ALICE_SESSION, relay_a1(), 710),
    ])
}

/// Fork A, in force for side B again, sends from 1000; the relay keeps all
/// of it. The dialog attached toward alice is read from her leg alone,
/// where relay-a2's `inactive` stays in force: the relay is charged
/// nothing (ADR-0079's appendix, Limits).
#[test]
fn on_the_callers_side_the_dialog_attached_is_read_from_that_leg_alone() {
    let report =
        judged(spurt(FORK_A_MOVED, SIDE_B, 0xa, (1000, 1200)), fork_a_moved_in_force(), true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), [(Kind::PassThroughDropped, addr(FORK_A_MOVED), 10)]);
}

/// Fork A, in force for side B again, sends from 1000 and the relay
/// forwards all of it to alice: no one is charged.
#[test]
fn a_fork_moved_in_force_that_the_relay_forwards_to_the_caller_charges_no_one() {
    let fork_a = spurt(FORK_A_MOVED, SIDE_B, 0xa, (1000, 1200));
    let to_alice = relayed(&fork_a, SIDE_A, ALICE);
    let report = judged([fork_a, to_alice].concat(), fork_a_moved_in_force(), true);
    assert_eq!(failing(&report), [], "{:#?}", report.findings());
    assert_eq!(kept(&report), []);
}

/// Bob's 183 at 302 states `P-Early-Media: recvonly`, which the relay's 183
/// to alice repeats at 403, once it received his, and his 200 at 2802
/// answers `sendrecv`, which the relay's 200 to alice repeats at 2903. From
/// the relay's 183's delivery to alice at 503 her media toward bob is owed:
/// the relay that drops it at 602 is charged `not-forwarded` on side A.
/// Bob's own media toward alice the header closes: bob is charged for
/// sending it, and the relay owed it nothing.
#[test]
fn early_media_the_answer_in_force_lets_cross_is_owed_before_a_2xx_that_answers_otherwise() {
    let recvonly = ["P-Early-Media: recvonly"];
    let signalling = signalling(&[
        (ALICE_SESSION, ALICE_LEG.invite(ALICE), 0),
        (RELAY_SESSION, RELAY_LEG.invite(SIDE_B), 1),
        (RELAY_SESSION, RELAY_LEG.response("183 Progress", "bob", &recvonly, Some(BOB)), 302),
        (
            ALICE_SESSION,
            ALICE_LEG.response("183 Progress", "relay-a", &recvonly, Some(SIDE_A)),
            403,
        ),
        (RELAY_SESSION, RELAY_LEG.response("200 OK", "bob", &[], Some(BOB)), 2802),
        (ALICE_SESSION, ALICE_LEG.response("200 OK", "relay-a", &[], Some(SIDE_A)), 2903),
    ]);
    let alice = spurt(ALICE, SIDE_A, 0xa, (602, 702));
    let bob = spurt(BOB, SIDE_B, 0xb, (602, 702));
    let report = judged([alice, bob].concat(), signalling, true);
    let charged =
        [(Kind::DirectionClosed, addr(BOB)), (Kind::PassThroughNotForwarded, addr(SIDE_A))];
    assert_eq!(failing(&report), charged, "{:#?}", report.findings());
    let kept_bob = (Kind::PassThroughDropped, addr(BOB), 5);
    assert_eq!(kept(&report), [(Kind::PassThroughNotForwarded, addr(ALICE), 5), kept_bob]);
}
