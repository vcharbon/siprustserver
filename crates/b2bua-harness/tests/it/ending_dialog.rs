//! A dialog this stack is ending still exists until its BYE takes a final
//! (RFC 3261 §15.1.2), so its peer's requests crossing that BYE are answered
//! in it: a BYE crossing ours takes 200; an INFO, MESSAGE or OPTIONS takes
//! 200 and goes no further, the other party's dialog being over; a NOTIFY
//! takes 200 on a subscription this stack holds there and 481 on any other
//! (RFC 6665 §4.1.3), and goes no further; a re-INVITE, UPDATE or REFER takes
//! 487 Request Terminated (§21.4.25). Once the BYE took its final the dialog
//! is over and a late BYE draws 481
//! (`dialog_gate::a_media_leg_request_no_rule_takes_is_refused_and_its_late_bye_481`).

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Dialog as PartyDialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendonly\r\n";

/// A bridged call alice → bob.
struct Bridged {
    h: Harness,
    alice: Agent,
    bob: Agent,
    b2bua: B2buaSut,
    /// Alice's side of her dialog with the B2BUA.
    dialog: PartyDialog,
    /// Bob's side of his dialog with the B2BUA.
    callee: PartyDialog,
}

async fn bridged(name: &str) -> Bridged {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let b2bua = B2buaSut::route_all_to(&bob.addr().ip().to_string(), bob.addr().port())
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive("ACK").await;
    let callee = uas.dialog();
    Bridged { h, alice, bob, b2bua, dialog, callee }
}

/// A refer NOTIFY stating `state` with the sipfrag `frag`, sent on `dialog`.
async fn refer_notify(dialog: &mut PartyDialog, state: &str, frag: &str) -> InDialogTxn {
    dialog
        .send_request(InDialogMethod::Notify)
        .with_header("Event", "refer")
        .with_header("Subscription-State", state)
        .with_body("message/sipfrag;version=2.0", frag.as_bytes().to_vec())
        .send()
        .await
}

impl Bridged {
    /// Bob REFERs; the B2BUA relays the REFER to alice, who accepts it and
    /// sends the subscription's first NOTIFY (RFC 3515 §2.4.4), relayed to
    /// bob: the B2BUA holds the implicit subscription on alice's dialog.
    async fn bob_refers(&mut self) {
        let refer_to = format!("<sip:carol@{}>", self.bob.addr());
        let mut refer = self
            .callee
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &refer_to)
            .send()
            .await;
        self.alice.receive("REFER").await.respond(202, "Accepted").await;
        refer.expect(202).await;
        let mut notify =
            refer_notify(&mut self.dialog, "active;expires=60", "SIP/2.0 100 Trying\r\n").await;
        self.bob.receive("NOTIFY").await.respond(200, "OK").await;
        notify.expect(200).await;
    }

    /// Bob hangs up: the B2BUA's BYE toward alice is on the wire, received
    /// and not yet answered — her dialog is ending.
    async fn bob_hangs_up(mut self) -> Ending {
        self.callee.bye().await.expect(200).await;
        let ours = self.alice.receive("BYE").await;
        let Bridged { h, alice, bob, b2bua, dialog, .. } = self;
        Ending { h, alice, bob, b2bua, dialog, ours }
    }
}

/// A bridged call alice → bob that bob hangs up: the B2BUA's BYE toward
/// alice is on the wire, received and not yet answered — her dialog is
/// ending.
struct Ending {
    h: Harness,
    alice: Agent,
    bob: Agent,
    b2bua: B2buaSut,
    /// Alice's side of her dialog with the B2BUA.
    dialog: PartyDialog,
    /// The B2BUA's BYE as alice received it.
    ours: ServerTxn,
}

async fn ending(name: &str) -> Ending {
    bridged(name).await.bob_hangs_up().await
}

impl Ending {
    /// Nothing alice sent reached bob, whose dialog is over.
    async fn assert_nothing_crossed(&self, method: &str) {
        self.h.advance(Duration::from_millis(100)).await;
        assert!(
            self.bob.try_receive_tolerating(method, &[]).await.is_none(),
            "no {method} reached bob"
        );
    }

    /// Alice answers the B2BUA's BYE; the call reaps clean.
    async fn finish(mut self) {
        self.ours.respond(200, "OK").await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.alice.drain().await;
        self.bob.drain().await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// An INFO, a MESSAGE and an OPTIONS crossing the B2BUA's BYE are answered
/// 200 in the dialog that BYE is ending, and none goes further; her own BYE
/// crossing it is answered 200 too.
#[tokio::test(start_paused = true)]
async fn an_ending_dialog_answers_info_message_and_options_200_and_relays_none() {
    let mut s = ending("ending-dialog-absorbs").await;
    for method in [InDialogMethod::Info, InDialogMethod::Message, InDialogMethod::Options] {
        let mut txn = s.dialog.send_request(method).send().await;
        let ok = txn.expect(200).await;
        assert_eq!(ok.to().tag(), Some(s.dialog.remote_tag()), "{method:?}: in her dialog");
        s.assert_nothing_crossed(method.as_str()).await;
    }
    s.dialog.bye().await.expect(200).await;
    s.finish().await;
}

/// A NOTIFY crossing the B2BUA's BYE on a dialog where the B2BUA holds no
/// subscription matches none (RFC 6665 §4.1.3): 481, and it goes no further.
#[tokio::test(start_paused = true)]
async fn an_ending_dialog_answers_a_notify_of_no_subscription_481_and_relays_none() {
    let mut s = ending("ending-dialog-notify-no-subscription").await;
    let mut notify = s
        .dialog
        .send_request(InDialogMethod::Notify)
        .with_header("Event", "dialog")
        .with_header("Subscription-State", "active;expires=60")
        .send()
        .await;
    let refused = notify.expect(481).await;
    assert_eq!(refused.to().tag(), Some(s.dialog.remote_tag()), "in her dialog");
    s.assert_nothing_crossed("NOTIFY").await;
    s.finish().await;
}

/// The B2BUA relayed bob's REFER to alice, so it holds the implicit
/// subscription on her dialog (RFC 3515 §2.4.4): her final NOTIFY crossing the
/// B2BUA's BYE is answered 200 in that dialog, and goes no further.
#[tokio::test(start_paused = true)]
async fn an_ending_dialog_answers_a_notify_of_its_relayed_refer_200_and_relays_none() {
    let mut bridged = bridged("ending-dialog-notify-relayed-refer").await;
    bridged.bob_refers().await;
    let mut s = bridged.bob_hangs_up().await;
    let state = "terminated;reason=noresource";
    let mut notify = refer_notify(&mut s.dialog, state, "SIP/2.0 200 OK\r\n").await;
    let ok = notify.expect(200).await;
    assert_eq!(ok.to().tag(), Some(s.dialog.remote_tag()), "in her dialog");
    s.assert_nothing_crossed("NOTIFY").await;
    s.finish().await;
}

/// A re-INVITE, an UPDATE and a REFER crossing the B2BUA's BYE ask the
/// ending dialog for what it will no longer do: 487 Request Terminated
/// (RFC 3261 §21.4.25), the re-INVITE's ACKed, and none goes further.
#[tokio::test(start_paused = true)]
async fn an_ending_dialog_answers_a_reinvite_an_update_and_a_refer_487() {
    let mut s = ending("ending-dialog-terminates").await;
    s.dialog.reinvite(Some(REOFFER)).await.expect(487).await;
    s.assert_nothing_crossed("INVITE").await;
    s.dialog.send_request(InDialogMethod::Update).with_sdp(REOFFER).send().await.expect(487).await;
    s.assert_nothing_crossed("UPDATE").await;
    let refer_to = format!("<sip:carol@{}>", s.bob.addr());
    s.dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to)
        .send()
        .await
        .expect(487)
        .await;
    s.assert_nothing_crossed("REFER").await;
    s.finish().await;
}
