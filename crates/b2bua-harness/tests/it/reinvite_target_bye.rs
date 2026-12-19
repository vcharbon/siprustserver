//! The target of a relayed re-INVITE hangs up before it answers it (RFC 3261
//! §15.1.2): its BYE ends its leg, and the originator's re-INVITE draws
//! exactly one final, the stack's 487, as that leg ends, whether the call
//! ends with it or goes on. The target's own final, sent once its BYE is
//! answered, is ACKed hop by hop (§17.1.1.3) and reaches no one. Without that
//! 487 the originator's client transaction would run to Timer B and end her
//! dialog (§14.1).
//!
//! ```text
//!   a_provisional_target   bob 100s the relayed re-INVITE, then BYEs: alice
//!                          takes 487 and the call's BYE; bob takes the CANCEL
//!                          (§9.1) and answers 487
//!   a_silent_target        bob BYEs with nothing sent for the re-INVITE and
//!                          answers it 487 once his BYE is answered
//!   a_transferor           bob REFERs alice to charlie (RFC 3515), then BYEs
//!                          while charlie is realigned: his leg alone ends,
//!                          alice takes 487, then the re-INVITE moving her onto
//!                          charlie; bob's late final is a 487, or a 200 the
//!                          stack ACKs, and leaves no relay pending on the call
//!   a_trying_transferor    as a_transferor, bob having sent 100: he takes the
//!                          CANCEL of his re-INVITE (§9.1) and answers 487
//! ```

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, ClientReinvite, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::transfer::transferee_answers;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
/// Bob's answer to [`REOFFER`], his session one version up.
const BOB_REANSWER: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
/// Charlie's answer to the INVITE that dials him with alice's offer.
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
/// Charlie's offer in his 2xx to the offerless re-INVITE realigning him.
const CHARLIE_REALIGN_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n";
/// Alice's answer to the re-INVITE realigning her, her session one version
/// past [`REOFFER`].
const ALICE_REALIGN_ANSWER: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 0\r\n";

/// Past alice's ACK of the stack's 487 on the harness's hops.
const SETTLED: Duration = Duration::from_millis(100);

/// The Call-ID and From tag of alice's call, so the test reads its live copy.
const CALL_ID: &str = "reinvite-target-bye@192.0.2.10";
const FROM_TAG: &str = "alice-reinvite-target-bye";

/// A call alice → bob whose re-INVITE from alice bob received and has not
/// answered.
struct Pending {
    h: Harness,
    alice: Agent,
    bob: Agent,
    b2bua: B2buaSut,
    bob_dialog: Dialog,
    /// Alice's re-INVITE.
    hers: ClientReinvite,
    /// Its relayed copy, as bob received it.
    at_bob: ServerTxn,
}

/// [`Pending`] on a stack that routes every call to bob, letting him
/// transfer it where `transfers` says.
async fn pending(h: Harness, alice: Agent, bob: Agent, transfers: bool) -> Pending {
    let (host, port) = (bob.addr().ip().to_string(), bob.addr().port());
    let sut = if transfers {
        B2buaSut::route_all_with_refer(&host, port)
    } else {
        B2buaSut::route_all_to(&host, port)
    };
    let b2bua = sut.start(&h, "b2bua", &h.next_addr().to_string()).await;
    let mut call = alice
        .invite(&bob)
        .identity(CALL_ID, FROM_TAG)
        .with_sdp(OFFER)
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let hers = alice_dialog.reinvite(Some(REOFFER)).await;
    let at_bob = bob.receive("INVITE").await;
    assert_eq!(at_bob.request().body(), REOFFER.as_bytes(), "her re-offer reached bob");
    Pending { h, alice, bob, b2bua, bob_dialog: uas.dialog(), hers, at_bob }
}

/// [`pending`] with no transfer.
async fn pending_call(name: &str) -> Pending {
    let h = Harness::new(name);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    pending(h, alice, bob, false).await
}

impl Pending {
    /// Bob's BYE, answered 200, and alice's re-INVITE answered 487; the CSeq
    /// number of her re-INVITE.
    async fn bob_hangs_up(&mut self) -> u32 {
        self.bob_dialog.bye().await.expect(200).await;
        self.hers.expect(487).await.cseq().seq()
    }

    /// Bob answers his re-INVITE 487 and takes its hop ACK.
    async fn bob_answers_late(&mut self) {
        self.at_bob.respond(487, "Request Terminated").await;
        self.at_bob.expect_ack().await;
    }

    /// The live call, once the stack took bob's late final, holds no relayed
    /// INVITE awaiting a final on any dialog.
    async fn assert_no_relay_pending(&self) {
        self.h.advance(SETTLED).await;
        let call_ref = call::derive_call_ref("w0", CALL_ID, FROM_TAG);
        let live = self.b2bua.live_call(&call_ref).expect("the call goes on");
        let pending: Vec<(String, i64)> = std::iter::once(&live.a_leg)
            .chain(live.b_legs.iter())
            .flat_map(|leg| leg.dialogs.iter().map(move |d| (leg, d)))
            .filter_map(|(leg, d)| {
                call::helpers::invite_relay(d).map(|r| (leg.leg_id.clone(), r.outbound_cseq))
            })
            .collect();
        assert!(pending.is_empty(), "no relayed INVITE stays pending: {pending:?}");
    }

    /// The call reaps clean, alice holding one final, the 487, to her
    /// re-INVITE numbered `cseq`.
    async fn finish(self, cseq: u32) {
        settle_until(|| self.b2bua.is_reaped()).await;
        self.alice.sight_queued().await;
        let finals: Vec<String> = self
            .alice
            .wire_view()
            .iter()
            .filter(|e| !e.is_repeat() && e.start_line().starts_with("SIP/2.0 "))
            .filter(|e| !e.start_line().starts_with("SIP/2.0 1"))
            .filter(|e| sip_message::sniff::cseq_number(&e.raw) == Some(cseq))
            .filter(|e| sip_message::sniff::cseq_method_token(&e.raw).as_deref() == Some("INVITE"))
            .map(|e| e.start_line())
            .collect();
        assert_eq!(finals, ["SIP/2.0 487 Request Terminated"], "her re-INVITE holds one final");
        self.alice.drain().await;
        self.bob.drain().await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// Bob sends 100 for the relayed re-INVITE, then hangs up: alice takes 487
/// and the call's BYE, bob the CANCEL of his re-INVITE (§9.1).
#[tokio::test(start_paused = true)]
async fn a_provisional_targets_bye_draws_one_487_for_the_relayed_reinvite() {
    let mut p = pending_call("reinvite-target-bye-provisional").await;
    p.at_bob.respond(100, "Trying").await;
    let cseq = p.bob_hangs_up().await;
    p.alice.receive("BYE").await.respond(200, "OK").await;
    p.bob.receive("CANCEL").await.respond(200, "OK").await;
    p.bob_answers_late().await;
    p.finish(cseq).await;
}

/// Bob hangs up with nothing sent for the relayed re-INVITE, and answers it
/// 487 once his BYE is answered (§15.1.2): alice already holds the stack's.
#[tokio::test(start_paused = true)]
async fn a_silent_targets_bye_draws_one_487_for_the_relayed_reinvite() {
    let mut p = pending_call("reinvite-target-bye-silent").await;
    let cseq = p.bob_hangs_up().await;
    p.alice.receive("BYE").await.respond(200, "OK").await;
    p.bob_answers_late().await;
    p.finish(cseq).await;
}

/// How the transferor answers his re-INVITE once his BYE is answered.
#[derive(Clone, Copy)]
enum LateFinal {
    /// 487 (§15.1.2), ACKed hop by hop (§17.1.1.3).
    Terminated,
    /// 200 with his answer, ACKed by the stack (§13.2.2.4).
    Accepted,
}

/// Bob REFERs alice to charlie while her re-INVITE waits at him; charlie
/// answers, bob is told the transfer succeeded, and the stack re-INVITEs
/// charlie onto her session. Bob then hangs up: his leg alone ends and the
/// stack answers her re-INVITE 487, CANCELling his re-INVITE where he sent
/// `trying` 100 (§9.1). Charlie offers in his 2xx, and the re-INVITE carrying
/// that offer moves alice onto charlie. Bob's own final, `late`, reaches no
/// one and leaves no relay pending on the call.
async fn transferor_hangs_up(name: &str, trying: bool, late: LateFinal) {
    let h = Harness::new(name);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let charlie = h.agent_auto("charlie").await.transfer_target();
    let mut p = pending(h, alice, bob, true).await;
    if trying {
        p.at_bob.respond(100, "Trying").await;
    }

    let (host, port) = (charlie.addr().ip().to_string(), charlie.addr().port());
    let x_api_call = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{host}","port":{port}}}}}"#
    );
    let mut refer = p
        .bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@{host}:{port}>"))
        .with_header("X-Api-Call", &x_api_call)
        .send()
        .await;
    refer.expect(202).await;
    p.bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
    charlie.receive("ACK").await;
    let mut charlie_dialog = charlie_uas.dialog();
    let mut success = p.bob.receive("NOTIFY").await;
    let sipfrag = String::from_utf8_lossy(success.request().body()).into_owned();
    assert!(sipfrag.starts_with("SIP/2.0 200"), "bob is told the transfer succeeded: {sipfrag:?}");
    success.respond(200, "OK").await;
    let mut c_realign = charlie.receive("INVITE").await;

    let cseq = p.bob_hangs_up().await;
    if trying {
        p.bob.receive("CANCEL").await.respond(200, "OK").await;
    }
    p.h.advance(SETTLED).await;
    c_realign.respond(200, "OK").with_sdp(CHARLIE_REALIGN_OFFER).await;
    let mut a_realign = p.alice.receive("INVITE").await;
    transferee_answers(&mut a_realign, &p.alice, &charlie, ALICE_REALIGN_ANSWER).await;
    match late {
        LateFinal::Terminated => p.bob_answers_late().await,
        LateFinal::Accepted => {
            p.at_bob.respond(200, "OK").with_sdp(BOB_REANSWER).await;
            let ack = p.bob.receive("ACK").await;
            assert!(ack.request().body().is_empty(), "his 200 answered her offer: a bare ACK");
        }
    }
    p.assert_no_relay_pending().await;

    let mut charlie_bye = charlie_dialog.bye().await;
    p.alice.receive("BYE").await.respond(200, "OK").await;
    charlie_bye.expect(200).await;
    charlie.drain().await;
    p.finish(cseq).await;
}

#[tokio::test(start_paused = true)]
async fn a_transferors_bye_draws_one_487_for_the_relayed_reinvite_and_the_transfer_goes_on() {
    transferor_hangs_up("reinvite-target-bye-transferor", false, LateFinal::Terminated).await;
}

/// [`transferor_hangs_up`] where bob sent 100 for her re-INVITE: he takes its
/// CANCEL, and his late 487 reaches no one.
#[tokio::test(start_paused = true)]
async fn a_trying_transferors_bye_cancels_the_relayed_reinvite_toward_him() {
    transferor_hangs_up("reinvite-target-bye-trying-transferor", true, LateFinal::Terminated).await;
}

/// [`transferor_hangs_up`] where bob's late final is a 200: the stack ACKs
/// it, and alice still holds only the 487.
#[tokio::test(start_paused = true)]
async fn a_transferors_late_200_after_his_bye_is_acked_and_reaches_no_one() {
    transferor_hangs_up("reinvite-target-bye-transferor-200", false, LateFinal::Accepted).await;
}
