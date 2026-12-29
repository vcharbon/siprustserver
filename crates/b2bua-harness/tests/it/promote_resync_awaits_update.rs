//! The resync of an early-media promotion while an UPDATE offer relayed to the
//! caller A has no final (RFC 3311 §5.2). B's INVITE forks (RFC 3261 §12.1.2):
//! the first fork's reliable 183 is promoted to A's 200 and PRACKed, that fork
//! offers in an UPDATE, then the second fork answers with a session of its own.
//! The re-INVITE offering it to A waits for her final to the UPDATE offer (RFC
//! 3264 §4), and for her ACK of the promoted 200 where that is due as well (RFC
//! 3261 §14.1): it leaves in the turn of the later of the two. While it waits,
//! an offer of the second fork's draws the 491 it draws once the re-INVITE is at
//! A (RFC 3261 §14.2, RFC 3311 §5.2); he offers again once she has answered it.
//!
//! A second fork answering with the promoted media calls for no resync. His offer
//! draws the same 491 while the first fork's is open at A, and is served after her
//! final to that one.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::callflow::hangup;
use scenario_harness::{Agent, ClientInvite, Dialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
/// The first fork's answer in its 183, promoted, then its offer in the UPDATE.
const FIRST_EARLY: &str = "v=0\r\no=first 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
const FIRST_SECOND: &str = "v=0\r\no=first 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
/// The second fork's answer in its 200, which the resync offers A.
const SECOND_FINAL: &str = "v=0\r\no=second 5 1 IN IP4 192.0.2.21\r\ns=-\r\nc=IN IP4 192.0.2.21\r\nt=0 0\r\nm=audio 21000 RTP/AVP 8\r\n";
/// The second fork's answer where it carries the promoted media.
const SECOND_SAME_MEDIA: &str = "v=0\r\no=second 5 1 IN IP4 192.0.2.21\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// The second fork's own offer, made once his 200 is ACKed.
const SECOND_MOVED: &str = "v=0\r\no=second 5 2 IN IP4 192.0.2.21\r\ns=-\r\nc=IN IP4 192.0.2.21\r\nt=0 0\r\nm=audio 21002 RTP/AVP 8\r\n";
/// A's later descriptions, her stream moved in each: her answers to the UPDATE
/// offer and to the resync, then what she tells the second fork.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";
const ALICE_FOURTH: &str = "v=0\r\no=alice 1 4 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10006 RTP/AVP 8\r\n";
const ALICE_FIFTH: &str = "v=0\r\no=alice 1 5 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10008 RTP/AVP 8\r\n";

const FIRST: &str = "fork-first";
const SECOND: &str = "fork-second";

/// Past every round trip on the harness's 1 ms hops, short of the first repeat
/// of an UPDATE or of a 2xx (T1).
const SETTLED: Duration = Duration::from_millis(50);

/// The parties once the second fork answered, the first's UPDATE offer at A.
struct Resynced {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    /// A's INVITE, answered by the promoted 200.
    call: ClientInvite,
    /// Her dialog, once she ACKed that 200.
    dialog: Option<Dialog>,
    /// The second fork's dialog.
    second: Dialog,
    /// The UPDATE at the first fork, and at A.
    asked: InDialogTxn,
    held: ServerTxn,
}

impl Resynced {
    /// A ACKs the promoted 200 at once where `she_acks`. Nothing leaves toward
    /// her as the second fork answers.
    async fn due(name: &str, she_acks: bool) -> Resynced {
        Resynced::answered_by_the_second(name, she_acks, SECOND_FINAL).await
    }

    /// [`Self::due`] with the second fork's 200 carrying `answer`.
    async fn answered_by_the_second(name: &str, she_acks: bool, answer: &str) -> Resynced {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let (host, port) = (bob.addr().ip().to_string(), bob.addr().port());
        let strategy = RelayFirst18xStrategy::PromotePemTo200;
        let b2bua = B2buaSut::route_all_to_with_18x(&host, port, strategy)
            .tune(|c| c.keepalive_interval_sec = 3_600)
            .start(&h, "b2bua", &h.next_addr().to_string())
            .await;

        let invite = alice.invite(&bob).with_sdp(OFFER).with_header("Supported", "100rel");
        let mut call = invite.through(b2bua.addr).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(183, "Session Progress")
            .with_to_tag(FIRST)
            .with_header("P-Early-Media", "sendrecv")
            .with_sdp(FIRST_EARLY)
            .reliable(1)
            .await;
        call.expect(200).await;
        let mut dialog = None;
        if she_acks {
            dialog = Some(call.ack().await);
        }
        bob.receive("PRACK").await.respond(200, "OK").await;
        uas.adopt_to_tag(FIRST);
        let asked = uas.dialog().request(InDialogMethod::Update, Some(FIRST_SECOND)).await;
        let held = alice.receive("UPDATE").await;

        uas.adopt_to_tag(SECOND);
        uas.respond(200, "OK").with_sdp(answer).await;
        bob.receive("ACK").await;
        let second = uas.dialog();
        let t = Resynced { h, b2bua, alice, bob, call, dialog, second, asked, held };
        t.still_waits("her final to the UPDATE offer").await;
        t
    }

    /// No INVITE left toward A while `awaited` is due.
    async fn still_waits(&self, awaited: &str) {
        self.h.advance(SETTLED).await;
        let left = self.invites_to_alice();
        assert!(left.is_empty(), "the resync waits for {awaited}: {left:?}");
    }

    /// When each INVITE the stack sent A left.
    fn invites_to_alice(&self) -> Vec<u64> {
        let (stack, alice): (SocketAddr, SocketAddr) = (self.b2bua.addr, self.alice.addr());
        let wire = self.h.wire_entries();
        let sent = wire.iter().filter(|e| e.from == stack && e.to == alice);
        sent.filter(|e| e.raw.starts_with(b"INVITE ")).map(|e| e.sent_ms).collect()
    }

    /// A answers the UPDATE offer with `answer`, and the first fork hears it.
    async fn she_answers(&mut self, answer: &str) {
        self.held.respond(200, "OK").with_sdp(answer).await;
        self.asked.expect(200).await;
    }

    /// [`Self::resync_answered_on`] `start`, and the two talk until she hangs up.
    async fn completes_on(mut self, start: &str) {
        self.resync_answered_on(start, ALICE_THIRD).await;
        self.ends().await;
    }

    /// The resync left as the stack took A's last message whose start line
    /// begins `start`, offering the second fork's session, and she gives `answer`.
    async fn resync_answered_on(&mut self, start: &str, answer: &str) {
        self.h.advance(SETTLED).await;
        let wire = self.h.wire_entries();
        let mut hers = wire.iter().filter(|e| e.from == self.alice.addr());
        let last = hers.rfind(|e| e.raw.starts_with(start.as_bytes()));
        let taken = last.and_then(|e| e.received_ms);
        assert!(taken.is_some(), "the stack took {start:?}");
        assert_eq!(self.invites_to_alice().first().copied(), taken, "in the turn of {start:?}");

        let mut resync = self.alice.receive("INVITE").await;
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(resync.request().body())),
            apart_from_origin(SECOND_FINAL),
            "the resync offers the second fork's session",
        );
        resync.respond(200, "OK").with_sdp(answer).await;
        self.alice.receive("ACK").await;
    }

    /// A hangs up on the second fork, and nothing of the call is left.
    async fn ends(mut self) {
        hangup(self.dialog.as_mut().expect("she ACKed her 200"), &self.bob).await;
        assert!(self.b2bua.take_model_violations().is_empty(), "no re-INVITE was refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }

    /// The descriptions the stack offered A in a request, oldest first.
    fn offers_to_alice(&self) -> Vec<String> {
        let (stack, alice): (SocketAddr, SocketAddr) = (self.b2bua.addr, self.alice.addr());
        let wire = self.h.wire_entries();
        let sent = wire.iter().filter(|e| e.from == stack && e.to == alice && e.reemit.is_none());
        let sent = sent.map(|e| String::from_utf8_lossy(&e.raw).into_owned());
        sent.filter(|m| (m.starts_with("INVITE ") || m.starts_with("UPDATE ")) && m.contains("m="))
            .collect()
    }

    /// The second fork offers in a `method` request while A's dialog holds the
    /// first fork's offer: it is refused 491 and she sees nothing of it.
    async fn the_fork_is_refused(&mut self, method: InDialogMethod) {
        let mut his = self.second.request(method, Some(SECOND_MOVED)).await;
        self.h.advance(SETTLED).await;
        assert_eq!(self.offers_to_alice().len(), 1, "A holds one offer at a time");
        his.expect(491).await;
    }

    /// The second fork offers again in a `method` request, which A answers with
    /// `answer`.
    async fn the_fork_moves(&mut self, method: InDialogMethod, answer: &str) {
        let mut his = self.second.request(method, Some(SECOND_MOVED)).await;
        let mut at_alice = self.alice.receive(method.as_str()).await;
        at_alice.respond(200, "OK").with_sdp(answer).await;
        his.expect(200).await;
        if method == InDialogMethod::Invite {
            let cseq = his.sent_invite().expect("his re-INVITE").cseq().seq();
            self.second.ack_for(cseq, None).await;
            self.alice.receive("ACK").await;
        }
        let last = self.offers_to_alice().pop().expect("an offer to A");
        assert!(last.contains("m=audio 21002 "), "A's last offer is his latest: {last}");
    }

    /// A re-INVITEs with `offer`, and the second fork answers.
    async fn she_reinvites(&mut self, offer: &str) {
        let dialog = self.dialog.as_mut().expect("she ACKed her 200");
        let mut hers = dialog.request(InDialogMethod::Invite, Some(offer)).await;
        self.bob.receive("INVITE").await.respond(200, "OK").with_sdp(SECOND_MOVED).await;
        hers.expect(200).await;
        let cseq = hers.sent_invite().expect("her re-INVITE").cseq().seq();
        dialog.ack_for(cseq, None).await;
        self.bob.receive("ACK").await;
    }

    /// The second fork offers in a `method` request while the resync waits, and
    /// again once A answered it; she then re-INVITEs and hangs up. The second
    /// fork, who holds the description she opened with, receives neither of her
    /// first two answers: the RFC audit holds what he does receive to one version
    /// up at each change (RFC 3264 §8).
    async fn the_fork_offers_twice(mut self, method: InDialogMethod) {
        self.the_fork_is_refused(method).await;
        self.she_answers(ALICE_SECOND).await;
        self.resync_answered_on("SIP/2.0 200 ", ALICE_THIRD).await;
        self.the_fork_moves(method, ALICE_FOURTH).await;
        self.she_reinvites(ALICE_FIFTH).await;
        self.ends().await;
    }

    /// No resync is due: the second fork answered with the promoted media. It
    /// offers in a `method` request over the first fork's open offer, and again
    /// once A answered that one; she then re-INVITEs and hangs up.
    async fn the_same_media_fork_offers_twice(name: &str, method: InDialogMethod) {
        let mut t = Resynced::answered_by_the_second(name, true, SECOND_SAME_MEDIA).await;
        t.the_fork_is_refused(method).await;
        t.she_answers(ALICE_SECOND).await;
        t.the_fork_moves(method, ALICE_THIRD).await;
        t.she_reinvites(ALICE_FOURTH).await;
        t.ends().await;
    }
}

/// A ACKed the promoted 200: her final to the UPDATE offer releases the resync.
#[tokio::test(start_paused = true)]
async fn the_resync_leaves_with_the_callers_final_to_the_update() {
    let mut t = Resynced::due("promote-resync-awaits-update", true).await;
    t.she_answers(ALICE_SECOND).await;
    t.completes_on("SIP/2.0 200 ").await;
}

/// Her ACK comes first: the UPDATE offer still open holds the resync.
#[tokio::test(start_paused = true)]
async fn the_ack_releases_no_resync_while_the_update_is_open() {
    let mut t = Resynced::due("promote-resync-ack-then-update-final", false).await;
    t.dialog = Some(t.call.ack().await);
    t.still_waits("her final to the UPDATE offer").await;
    t.she_answers(ALICE_SECOND).await;
    t.completes_on("SIP/2.0 200 ").await;
}

/// Her final to the UPDATE comes first: the ACK still due holds the resync.
#[tokio::test(start_paused = true)]
async fn the_update_final_releases_no_resync_while_the_ack_is_due() {
    let mut t = Resynced::due("promote-resync-update-final-then-ack", false).await;
    t.she_answers(ALICE_SECOND).await;
    t.still_waits("her ACK of the promoted 200").await;
    t.dialog = Some(t.call.ack().await);
    t.completes_on("ACK ").await;
}

/// The second fork re-INVITEs while the resync waits.
#[tokio::test(start_paused = true)]
async fn the_waiting_resync_refuses_the_forks_reinvite() {
    let t = Resynced::due("promote-resync-waits-fork-reinvite", true).await;
    t.the_fork_offers_twice(InDialogMethod::Invite).await;
}

/// The second fork offers in an UPDATE while the resync waits.
#[tokio::test(start_paused = true)]
async fn the_waiting_resync_refuses_the_forks_update_offer() {
    let t = Resynced::due("promote-resync-waits-fork-update", true).await;
    t.the_fork_offers_twice(InDialogMethod::Update).await;
}

/// The second fork re-INVITEs over the first fork's UPDATE offer.
#[tokio::test(start_paused = true)]
async fn a_forks_reinvite_over_the_other_forks_update_offer_draws_491() {
    Resynced::the_same_media_fork_offers_twice("fork-reinvite-over-update", InDialogMethod::Invite)
        .await;
}

/// The second fork offers in an UPDATE over the first fork's.
#[tokio::test(start_paused = true)]
async fn a_forks_update_offer_over_the_other_forks_draws_491() {
    Resynced::the_same_media_fork_offers_twice("fork-update-over-update", InDialogMethod::Update)
        .await;
}

/// A took the promoted 200, and her version 2 answers the UPDATE of the second
/// fork, still ringing. It wins while the first fork's UPDATE waits at A: the
/// first fork, who holds her version 1, receives her version 3 as her version 2
/// (RFC 3261 §12.1.2, RFC 3264 §8).
#[tokio::test(start_paused = true)]
async fn the_losing_fork_continues_the_version_it_holds() {
    let h = Harness::with_transit_delay("promote-losing-fork-version", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let (host, port) = (bob.addr().ip().to_string(), bob.addr().port());
    let b2bua =
        B2buaSut::route_all_to_with_18x(&host, port, RelayFirst18xStrategy::PromotePemTo200)
            .tune(|c| c.keepalive_interval_sec = 3_600)
            .start(&h, "b2bua", &h.next_addr().to_string())
            .await;
    let invite = alice.invite(&bob).with_sdp(OFFER).with_header("Supported", "100rel");
    let mut call = invite.through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_to_tag(FIRST)
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(FIRST_EARLY)
        .reliable(1)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    uas.respond(183, "Session Progress")
        .with_to_tag(SECOND)
        .with_sdp(SECOND_FINAL)
        .reliable(1)
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    uas.adopt_to_tag(SECOND);
    let mut moved = uas.dialog().request(InDialogMethod::Update, Some(SECOND_MOVED)).await;
    alice.receive("UPDATE").await.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    moved.expect(200).await;

    uas.adopt_to_tag(FIRST);
    let mut asked = uas.dialog().request(InDialogMethod::Update, Some(FIRST_SECOND)).await;
    let mut held = alice.receive("UPDATE").await;
    uas.adopt_to_tag(SECOND);
    uas.respond(200, "OK").await;
    bob.receive("ACK").await;
    held.respond(200, "OK").with_sdp(ALICE_THIRD).await;
    let heard = asked.expect(200).await;

    alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_THIRD).await;
    alice.receive("ACK").await;
    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
    let received = String::from_utf8_lossy(heard.body()).into_owned();
    assert_eq!(received, ALICE_THIRD.replace("o=alice 1 3 ", "o=alice 1 2 "));
}
