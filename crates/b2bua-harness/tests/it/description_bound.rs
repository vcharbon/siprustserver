//! The bound on a session description a peer states (`DescriptionBound`): its
//! media sections, its lines and the length of a line. An offer past it in an
//! INVITE or an UPDATE is refused 488 (RFC 3261 §21.4.26) with a `Warning`
//! naming the bound: a new INVITE before anyone is dialled, a re-INVITE or an
//! UPDATE with the dialog, its session and the call unchanged. A description
//! past it in a provisional, a 2xx, an ACK or a PRACK cannot be refused: the
//! call ends on the wire, a 2xx to an INVITE still ACKed (§13.2.2.4). No
//! party is sent a description past the bound as its author stated it; one
//! restated in a session of more media sections closes each of the others with
//! an `m=` line and at most a `c=` line (RFC 3264 §8), and may pass the lines
//! of the bound by those. A body that takes part in no offer/answer exchange
//! is left alone.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene};
use call::TerminationCause;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipResponse;

/// The most media sections a description may hold.
const MEDIA: usize = 64;
/// The most lines.
const LINES: usize = 1024;
/// The longest line, its line end left out.
const LINE_BYTES: usize = 2048;

/// Past a message's two hops through the stack and short of its first
/// retransmission (RFC 3261 §17.1.1.2, T1).
const RELAY_WINDOW: Duration = Duration::from_millis(300);

/// What a description past the bound states too much of.
#[derive(Clone, Copy, Debug)]
enum Past {
    Media,
    Lines,
    LineBytes,
}

impl Past {
    const ALL: [Past; 3] = [Past::Media, Past::Lines, Past::LineBytes];
    /// The bounds an answer can pass, its media sections being its offer's in
    /// number (RFC 3264 §6).
    const OF_AN_ANSWER: [Past; 2] = [Past::Lines, Past::LineBytes];

    /// The metric label of the bound.
    fn label(self) -> &'static str {
        match self {
            Past::Media => "media",
            Past::Lines => "lines",
            Past::LineBytes => "line_bytes",
        }
    }

    /// `party`'s description at `version`, one past the bound.
    fn description(self, party: &str, version: u32) -> String {
        match self {
            Past::Media => wide(party, version, MEDIA + 1),
            Past::Lines => tall(party, version, LINES + 1),
            Past::LineBytes => long(party, version, LINE_BYTES + 1),
        }
    }
}

/// `party`'s session at `version`, up to its first media section.
fn session(party: &str, version: u32) -> String {
    format!(
        "v=0\r\no={party} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
    )
}

/// A description of `media` audio sections.
fn wide(party: &str, version: u32, media: usize) -> String {
    let sections = (0..media).map(|i| format!("m=audio {} RTP/AVP 0\r\n", 20_000 + 2 * i));
    session(party, version) + &sections.collect::<String>()
}

/// A description of one audio section and `lines` lines in all.
fn tall(party: &str, version: u32, lines: usize) -> String {
    let head = wide(party, version, 1);
    let more = lines - head.lines().count();
    head + &"a=x\r\n".repeat(more)
}

/// A description of one audio section, its last line `bytes` long.
fn long(party: &str, version: u32, bytes: usize) -> String {
    wide(party, version, 1) + "a=" + &"x".repeat(bytes - 2) + "\r\n"
}

/// The descriptions refused or ended on, by the bound they pass.
fn counted(s: &B2buaScene, past: Past) -> bool {
    let line = format!("b2bua_descriptions_past_bound_total{{bound=\"{}\"}} 1\n", past.label());
    s.b2bua.metrics().prometheus_text().contains(&line)
}

/// `resp` is the refusal of an offer past the bound.
fn assert_refusal(resp: &SipResponse) {
    assert_eq!(resp.status(), 488);
    let warning = resp.raw(HeaderName::Warning).next().unwrap_or_default();
    assert!(warning.starts_with("399 ") && warning.contains("session description"), "{warning}");
}

/// The call ended with one CDR naming the bound, and is reaped.
async fn assert_ended(s: &B2buaScene, past: Past) {
    settle_until(|| s.b2bua.is_reaped()).await;
    let cdrs = s.b2bua.cdr_records();
    assert_eq!(cdrs.len(), 1, "one CDR: {cdrs:?}");
    let reasons: Vec<_> = cdrs[0].events.iter().filter_map(|e| e.reason.as_deref()).collect();
    assert!(reasons.contains(&"description-past-bound"), "the CDR says why: {reasons:?}");
    assert!(counted(s, past), "{past:?} is counted");
}

/// A confirmed call, with each party's own dialog.
struct Confirmed {
    s: B2buaScene,
    alice: Dialog,
    bob: Dialog,
}

impl Confirmed {
    async fn new(name: &str) -> Self {
        let s = B2buaScene::new(name).await;
        let mut call =
            s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
        let mut uas = s.bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let alice = call.ack().await;
        s.bob.receive("ACK").await;
        let bob = uas.dialog();
        Self { s, alice, bob }
    }
}

/// `agent` is BYEd and answers.
async fn byed(agent: &Agent) {
    agent.receive("BYE").await.respond(200, "OK").await;
}

#[tokio::test(start_paused = true)]
async fn a_new_invite_offering_past_a_bound_is_refused_before_anyone_is_dialled() {
    for past in Past::ALL {
        let s = B2buaScene::new("description-bound-invite").await;
        let offer = past.description("alice", 1);
        let mut call = s.alice.invite(&s.bob).with_sdp(&offer).through(s.b2bua.addr).send().await;
        s.h.advance(RELAY_WINDOW).await;
        assert!(s.bob.take_queued().await.is_none(), "{past:?}: nobody is dialled");
        assert_refusal(&call.expect(488).await);
        settle_until(|| s.b2bua.cdr_records().len() == 1).await;
        let cdr = &s.b2bua.cdr_records()[0];
        assert!(cdr.b_legs.is_empty(), "no b-leg: {cdr:?}");
        assert_eq!(cdr.termination.as_ref().map(|t| t.cause), Some(TerminationCause::Admission));
        assert!(counted(&s, past), "{past:?} is counted");
        let _ = s.finish().await;
    }
}

/// The offer is one part of a `multipart/mixed` body: the bound reads the
/// description the stack reads.
#[tokio::test(start_paused = true)]
async fn an_offer_past_a_bound_inside_a_multipart_body_is_refused() {
    let s = B2buaScene::new("description-bound-multipart").await;
    let offer = Past::Media.description("alice", 1);
    let body = format!(
        "--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b\r\nContent-Type: application/sdp\r\n\r\n{offer}\r\n--b--\r\n"
    );
    let invite = s.alice.invite(&s.bob);
    let invite = invite.with_body("multipart/mixed;boundary=b", body.into_bytes());
    let mut call = invite.through(s.b2bua.addr).send().await;
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.bob.take_queued().await.is_none(), "nobody is dialled");
    assert_refusal(&call.expect(488).await);
    let _ = s.finish().await;
}

/// A description at every bound at once, or nearly: 64 media sections and a
/// line of 2 048 bytes, then 1 024 lines. Both cross the stack.
#[tokio::test(start_paused = true)]
async fn an_offer_and_an_answer_at_the_bounds_cross() {
    let s = B2buaScene::new("description-at-bound").await;
    let at = |party: &str| {
        let long_line = format!("a={}\r\n", "x".repeat(LINE_BYTES - 2));
        wide(party, 1, MEDIA) + &long_line + &"a=x\r\n".repeat(LINES - MEDIA - 6)
    };
    let (offer, answer) = (at("alice"), at("bob"));
    assert_eq!(offer.lines().count(), LINES);
    let mut call = s.alice.invite(&s.bob).with_sdp(&offer).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(uas.request().sdp(), Some(offer.as_bytes()));
    uas.respond(200, "OK").with_sdp(&answer).await;
    assert_eq!(call.expect(200).await.sdp(), Some(answer.as_bytes()));
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    let _ = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_offer_past_a_bound_inside_the_dialog_is_refused_and_the_call_goes_on() {
    for method in [InDialogMethod::Invite, InDialogMethod::Update] {
        let mut c = Confirmed::new("description-bound-in-dialog").await;
        for (past, from_alice) in [(Past::Media, true), (Past::Lines, false)] {
            let (dialog, party, peer) = match from_alice {
                true => (&mut c.alice, "alice", &c.s.bob),
                false => (&mut c.bob, "bob", &c.s.alice),
            };
            let mut txn =
                dialog.send_request(method).with_sdp(&past.description(party, 2)).send().await;
            c.s.h.advance(RELAY_WINDOW).await;
            assert!(peer.take_queued().await.is_none(), "{past:?}: nothing is relayed");
            assert_refusal(&txn.expect(488).await);
            assert!(counted(&c.s, past), "{past:?} is counted");
        }
        let mut txn = c.alice.send_request(method).with_sdp(&wide("alice", 3, 1)).send().await;
        let mut at_bob = c.s.bob.receive(method.as_str()).await;
        let shown = String::from_utf8_lossy(at_bob.request().sdp().expect("her offer")).to_string();
        assert_eq!(shown, wide("alice", 2, 1), "one version past the one bob holds");
        at_bob.respond(200, "OK").with_sdp(&wide("bob", 3, 1)).await;
        txn.expect(200).await;
        if matches!(method, InDialogMethod::Invite) {
            c.alice.ack(None).await;
            c.s.bob.receive("ACK").await;
        }
        c.s.hangup(&mut c.alice).await;
        settle_until(|| c.s.b2bua.cdr_records().len() == 1).await;
        let _ = c.s.finish().await;
    }
}

/// bob's answer cannot be used: his dialog is ACKed and BYEd, alice is
/// answered the bare 503.
#[tokio::test(start_paused = true)]
async fn a_2xx_answering_past_a_bound_ends_the_call() {
    for past in Past::OF_AN_ANSWER {
        let s = B2buaScene::new("description-bound-2xx").await;
        let mut call =
            s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
        let mut uas = s.bob.receive("INVITE").await;
        let answer = past.description("bob", 1);
        uas.respond(200, "OK").with_sdp(&answer).await;
        s.h.advance(Duration::from_millis(500)).await;
        uas.respond(200, "OK").with_sdp(&answer).await;
        s.bob.receive("ACK").await;
        byed(&s.bob).await;
        call.expect(503).await;
        assert_ended(&s, past).await;
        let _ = s.finish().await;
    }
}

/// The offer of a 2xx to an INVITE that made none is answered in its ACK, each
/// stream rejected (RFC 3264 §6), then the dialog is BYEd.
#[tokio::test(start_paused = true)]
async fn a_2xx_offering_past_a_bound_is_answered_in_its_ack_and_the_call_ends() {
    let s = B2buaScene::new("description-bound-2xx-offer").await;
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let offer = Past::Media.description("bob", 1);
    uas.respond(200, "OK").with_sdp(&offer).await;
    s.h.advance(Duration::from_millis(500)).await;
    uas.respond(200, "OK").with_sdp(&offer).await;
    let ack = s.bob.receive("ACK").await;
    let answer = String::from_utf8(ack.request().sdp().expect("an answer").to_vec()).unwrap();
    assert_eq!(answer.matches("m=audio 0 ").count(), MEDIA + 1, "every stream rejected");
    byed(&s.bob).await;
    call.expect(503).await;
    assert_ended(&s, Past::Media).await;
    let _ = s.finish().await;
}

/// alice's re-INVITE is answered and both parties are BYEd; bob's 2xx, which
/// he repeats until it is ACKed (§13.3.1.4), is ACKed as it comes back.
#[tokio::test(start_paused = true)]
async fn a_2xx_to_a_reinvite_past_a_bound_is_acked_and_the_call_ends() {
    let mut c = Confirmed::new("description-bound-reinvite-2xx").await;
    let mut txn = c.alice.request(InDialogMethod::Invite, Some(&wide("alice", 2, 1))).await;
    let mut at_bob = c.s.bob.receive("INVITE").await;
    let answer = Past::Lines.description("bob", 2);
    at_bob.respond(200, "OK").with_sdp(&answer).await;
    let mut bob_bye = c.s.bob.receive("BYE").await;
    at_bob.respond(200, "OK").with_sdp(&answer).await;
    c.s.bob.receive("ACK").await;
    bob_bye.respond(200, "OK").await;
    txn.expect(487).await;
    byed(&c.s.alice).await;
    assert_ended(&c.s, Past::Lines).await;
    let _ = c.s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_ack_answering_past_a_bound_ends_the_call() {
    let s = B2buaScene::new("description-bound-ack").await;
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&wide("bob", 1, 1)).await;
    call.expect(200).await;
    let _alice = call.ack_with(Some(&Past::Lines.description("alice", 1))).await;
    s.bob.receive("ACK").await;
    byed(&s.bob).await;
    byed(&s.alice).await;
    assert_ended(&s, Past::Lines).await;
    let _ = s.finish().await;
}

/// bob's provisional describes a session past the bound, unreliable or
/// reliable, PRACKed then: his INVITE is CANCELled and alice is answered the bare 503.
#[tokio::test(start_paused = true)]
async fn a_provisional_past_a_bound_ends_the_setup() {
    for reliable in [false, true] {
        let s = B2buaScene::new("description-bound-18x").await;
        let invite = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).with_header("Supported", "100rel");
        let mut call = invite.through(s.b2bua.addr).send().await;
        let mut uas = s.bob.receive("INVITE").await;
        let progress = uas.respond(183, "Session Progress");
        let progress = progress.with_sdp(&Past::Lines.description("bob", 1));
        match reliable {
            true => progress.with_header("Require", "100rel").with_header("RSeq", "7").await,
            false => progress.await,
        }
        if reliable {
            s.bob.receive("PRACK").await.respond(200, "OK").await;
        }
        s.bob.receive("CANCEL").await.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").await;
        s.bob.receive("ACK").await;
        call.expect(503).await;
        assert_ended(&s, Past::Lines).await;
        let _ = s.finish().await;
    }
}

/// alice's PRACK answers the offer of bob's reliable provisional past the
/// bound: it acknowledges the provisional all the same, 200 (RFC 3262 §3), and
/// the setup ends, bob's provisional PRACKed ahead of the CANCEL.
#[tokio::test(start_paused = true)]
async fn a_prack_answering_past_a_bound_ends_the_setup() {
    let s = B2buaScene::new("description-bound-prack").await;
    let invite = s.alice.invite(&s.bob).with_header("Supported", "100rel");
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let progress = uas.respond(183, "Session Progress").with_sdp(&wide("bob", 1, 1));
    progress.with_header("Require", "100rel").with_header("RSeq", "7").await;
    let offered = call.expect(183).await;
    let answer = Past::Lines.description("alice", 1).into_bytes();
    let body = Some(("application/sdp".to_string(), answer));
    let (mut prack, _) = call.try_prack_carrying(&offered, body).await.expect("a reliable 183");
    let ok = prack.expect(200).await;
    assert_eq!(ok.sdp(), None, "an answer is not answered");
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    call.expect(503).await;
    assert_ended(&s, Past::Lines).await;
    let _ = s.finish().await;
}

/// bob's reliable 183 answered alice's offer, and her PRACK offers past the
/// bound: it acknowledges the 183, and its 200 answers the offer (RFC 3262 §5)
/// rejecting every stream (RFC 3264 §6), in the session bob's answer opened
/// (§8). The setup ends.
#[tokio::test(start_paused = true)]
async fn a_prack_offering_past_a_bound_is_answered_in_its_200_and_the_setup_ends() {
    for past in Past::ALL {
        let s = B2buaScene::new("description-bound-prack-offer").await;
        let invite = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).with_header("Supported", "100rel");
        let mut call = invite.through(s.b2bua.addr).send().await;
        let mut uas = s.bob.receive("INVITE").await;
        let progress = uas.respond(183, "Session Progress").with_sdp(ANSWER_SDP);
        progress.with_header("Require", "100rel").with_header("RSeq", "7").await;
        let answered = call.expect(183).await;
        let offer = past.description("alice", 2);
        let body = Some(("application/sdp".to_string(), offer.clone().into_bytes()));
        let (mut prack, _) = call.try_prack_carrying(&answered, body).await.expect("a 183");
        let ok = prack.expect(200).await;
        let rejecting = ok.sdp().map(|sdp| String::from_utf8_lossy(sdp).into_owned());
        let rejecting = rejecting.unwrap_or_else(|| panic!("{past:?}: the 200 answers the offer"));
        let ports = |sdp: &str| -> Vec<String> {
            let lines = sdp.lines().filter_map(|l| l.strip_prefix("m="));
            lines.filter_map(|m| m.split(' ').nth(1).map(str::to_string)).collect()
        };
        assert_eq!(ports(&rejecting), vec!["0"; ports(&offer).len()], "{past:?}: each rejected");
        let origin = |sdp: &[u8]| sip_message::parse_origin(sdp).expect("an origin");
        let opened = origin(answered.sdp().expect("bob's answer"));
        let stated = origin(rejecting.as_bytes());
        assert_eq!(stated.session_id, opened.session_id, "{past:?}: the session it opened");
        assert_eq!(
            stated.session_version,
            opened.session_version + 1,
            "{past:?}: its next version"
        );

        s.bob.receive("PRACK").await.respond(200, "OK").await;
        s.bob.receive("CANCEL").await.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").await;
        s.bob.receive("ACK").await;
        call.expect(503).await;
        assert_ended(&s, past).await;
        let _ = s.finish().await;
    }
}

/// A second fork answers behind the one that won the call, past the bound,
/// under a tag that rang or a new one: its dialog is ACKed and BYEd as any
/// losing fork's (§13.2.2.4), and the call goes on.
#[tokio::test(start_paused = true)]
async fn a_losing_forks_2xx_past_a_bound_leaves_the_call_up() {
    for rang in [true, false] {
        let s = B2buaScene::new("description-bound-fork").await;
        let mut call =
            s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
        let mut uas = s.bob.receive("INVITE").await;
        uas.respond(180, "Ringing").with_to_tag("won").await;
        call.expect(180).await;
        if rang {
            uas.respond(180, "Ringing").with_to_tag("lost").await;
            call.expect(180).await;
        }
        uas.adopt_to_tag("won");
        uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let mut alice = call.ack().await;
        s.bob.receive("ACK").await;
        let answer = Past::Lines.description("bob", 1);
        uas.respond(200, "OK").with_to_tag("lost").with_sdp(&answer).await;
        s.bob.receive("ACK").await;
        let mut bye = s.bob.receive("BYE").await;
        assert_eq!(bye.request().to().tag(), Some("lost"));
        bye.respond(200, "OK").await;
        s.hangup(&mut alice).await;
        let _ = s.finish().await;
    }
}

/// A body that is no offer and no answer is relayed as it came: the
/// capabilities a 488 states (§21.4.26), a description in an INFO.
#[tokio::test(start_paused = true)]
async fn a_description_outside_any_exchange_is_not_held_to_the_bound() {
    let mut c = Confirmed::new("description-bound-outside").await;
    let mut txn = c.alice.request(InDialogMethod::Invite, Some(&wide("alice", 2, 1))).await;
    let capabilities = Past::Media.description("bob", 2);
    let mut at_bob = c.s.bob.receive("INVITE").await;
    at_bob.respond(488, "Not Acceptable Here").with_sdp(&capabilities).await;
    c.s.bob.receive("ACK").await;
    let refusal = txn.expect(488).await;
    assert_eq!(refusal.body().as_ref(), capabilities.as_bytes());
    let mut info = c.alice.send_request(InDialogMethod::Info).with_sdp(&capabilities).send().await;
    let mut at_bob = c.s.bob.receive("INFO").await;
    assert_eq!(at_bob.request().body().as_ref(), capabilities.as_bytes());
    at_bob.respond(200, "OK").await;
    info.expect(200).await;
    c.s.hangup(&mut c.alice).await;
    let _ = c.s.finish().await;
}
