//! **An UPDATE offer waits for the re-INVITE whose answer its sender's peer
//! was not shown reliably.** The answerer of a re-INVITE that answered in a
//! reliable provisional, acknowledged, may offer in an UPDATE before its final
//! (RFC 3311 §5.1). Where this stack acknowledged that provisional itself and
//! the offerer, who offered no `100rel`, saw an ordinary one, her offer is
//! still open (RFC 3262 §5): relayed, the UPDATE would put a second offer on
//! her dialog. It draws 500 with a `Retry-After` (§5.2), and is served once
//! the re-INVITE is over:
//!
//! ```text
//!   offerer                    stack                       answerer
//!   INVITE(offer) ───────────▶ INVITE(offer, 100rel) ────▶
//!   ◀──────── 183(answer) ──── ◀─── 183(answer, reliable) ─
//!                              PRACK ────────────────────▶
//!                              ◀─────────── UPDATE(offer) ─
//!                              500 + Retry-After ────────▶
//!   ◀──────── 200(answer) ──── ◀──────────────────── 200 ─
//!   ACK ─────────────────────▶ ACK ──────────────────────▶
//!   ◀─────── UPDATE(offer) ─── ◀─────────── UPDATE(offer) ─
//! ```
//!
//! An offerer who acknowledged the answer herself holds it: the UPDATE offer
//! is relayed to her at once.

use std::time::Duration;

use b2bua_harness::stated_by_response;
use scenario_harness::{Agent, Dialog};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;

use crate::reliable_answer_in_the_2xx::{answers_reliably, body_of, established, scene, sdp};

/// Past the trip of a message across the stack, 100 ms a hop.
const SETTLED: Duration = Duration::from_millis(300);

/// One party of an established call.
struct Party<'a> {
    user: &'a str,
    agent: &'a Agent,
    dialog: &'a mut Dialog,
    /// The media port of its first description.
    port: u16,
}

impl Party<'_> {
    /// Its description number `version`, each on a port of its own.
    fn sdp(&self, version: u32) -> String {
        sdp(self.user, version, self.port + 2 * (version as u16 - 1))
    }

    /// The UPDATEs it was sent.
    async fn updates_received(&self) -> usize {
        self.agent.sight_queued().await;
        self.agent.wire_view().iter().filter(|e| e.start_line().starts_with("UPDATE ")).count()
    }
}

/// `offerer` re-INVITEs stating no `100rel`, `answerer` answers in a reliable
/// 183 then offers in an UPDATE: refused, and never relayed. The re-INVITE
/// over, the offer sent again after the stated wait is served.
async fn waits_for_the_reinvite(
    offerer: Party<'_>,
    answerer: Party<'_>,
    advance: impl AsyncFn(Duration),
) {
    let offer = offerer.sdp(2);
    let reoffer = offerer.dialog.send_request(InDialogMethod::Invite).with_sdp(&offer);
    let mut reinvite = reoffer.send().await;
    let mut at = answerer.agent.receive("INVITE").await;
    answers_reliably(&mut at, answerer.agent, 2, &answerer.sdp(2)).await;
    reinvite.expect(183).await;

    let overtaking = answerer.sdp(3);
    let mut early = answerer.dialog.request(InDialogMethod::Update, Some(&overtaking)).await;
    advance(SETTLED).await;
    assert_eq!(offerer.updates_received().await, 0, "an offer over the offerer's own open one");
    let refused = early.expect(500).await;
    let wait = stated_by_response(&refused, "Retry-After").expect("the 500 states Retry-After");
    let wait: u64 = wait.parse().expect("delta-seconds");

    at.respond(200, "OK").await;
    let ok = reinvite.expect(200).await;
    assert_eq!(body_of(&ok), answerer.sdp(2), "the answer to the re-INVITE");
    offerer.dialog.ack_for(ok.cseq().seq(), None).await;
    answerer.agent.receive("ACK").await;

    advance(Duration::from_secs(wait)).await;
    let again = answerer.sdp(4);
    let mut update = answerer.dialog.request(InDialogMethod::Update, Some(&again)).await;
    let mut relayed = offerer.agent.receive("UPDATE").await;
    let offered = relayed.request().sdp().expect("the offer").to_vec();
    assert!(
        String::from_utf8_lossy(&offered).contains(&format!("m=audio {} ", answerer.port + 6)),
        "the answerer's new description",
    );
    let answer = offerer.sdp(3);
    relayed.respond(200, "OK").with_sdp(&answer).await;
    assert_eq!(body_of(&update.expect(200).await), answer, "the offer is answered end to end");
}

#[tokio::test(start_paused = true)]
async fn the_callees_offer_waits_for_the_callers_reinvite() {
    let s = scene("update-over-unshown-answer-callee", None).await;
    let (mut hers, mut his) = established(&s).await;
    let alice = Party { user: "alice", agent: &s.alice, dialog: &mut hers, port: 10000 };
    let bob = Party { user: "bob", agent: &s.bob, dialog: &mut his, port: 20000 };
    waits_for_the_reinvite(alice, bob, async |d| s.h.advance(d).await).await;
    s.hangup(&mut hers).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_callers_offer_waits_for_the_callees_reinvite() {
    let s = scene("update-over-unshown-answer-caller", None).await;
    let (mut hers, mut his) = established(&s).await;
    let alice = Party { user: "alice", agent: &s.alice, dialog: &mut hers, port: 10000 };
    let bob = Party { user: "bob", agent: &s.bob, dialog: &mut his, port: 20000 };
    waits_for_the_reinvite(bob, alice, async |d| s.h.advance(d).await).await;
    s.hangup(&mut hers).await;
    s.finish().await;
}

/// alice offers `100rel` on her re-INVITE and acknowledges bob's answer
/// herself: his UPDATE offer is relayed while her re-INVITE is pending.
#[tokio::test(start_paused = true)]
async fn the_callees_offer_is_relayed_where_she_acknowledged_the_answer() {
    let s = scene("update-over-acknowledged-answer", None).await;
    let (mut hers, mut his) = established(&s).await;
    let reoffer = hers.send_request(InDialogMethod::Invite).with_header("Supported", "100rel");
    let mut reinvite = reoffer.with_sdp(&sdp("alice", 2, 10002)).send().await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let progress = at_bob.respond(183, "Session Progress").reliable(2);
    progress.with_sdp(&sdp("bob", 2, 20002)).await;
    let shown = reinvite.expect(183).await;
    let rseq = shown.header::<RSeq>().expect("a reliable 183").expect("a readable RSeq").value();
    let cseq = shown.cseq().seq();
    let prack = hers.send_request(InDialogMethod::Prack);
    let mut prack = prack.with_rack(&format!("{rseq} {cseq} INVITE")).send().await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    let mut update = his.request(InDialogMethod::Update, Some(&sdp("bob", 3, 20004))).await;
    let answer = sdp("alice", 3, 10002);
    s.alice.receive("UPDATE").await.respond(200, "OK").with_sdp(&answer).await;
    assert_eq!(body_of(&update.expect(200).await), answer, "answered end to end");

    at_bob.respond(200, "OK").await;
    assert_eq!(body_of(&reinvite.expect(200).await), "", "she holds the answer");
    hers.ack_for(cseq, None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut hers).await;
    s.finish().await;
}
