//! Two stack nodes in series, alice ↔ B1 ↔ B2 ↔ bob: B1 routes alice's call to
//! B2, and B2 to bob, so B2's caller is B1's callee. The in-dialog requests a
//! route does not take cross both nodes end to end, each node numbering its
//! own requests on each dialog (RFC 3261 §12.2.1.1):
//!
//! 1. bob's REFER reaches alice; her 202 and her NOTIFYs reach bob, each
//!    NOTIFY naming bob's own REFER (RFC 3515 §2.4.6);
//! 2. bob's REFER is taken by B1's route, a transfer B1 runs: B1's NOTIFYs
//!    reach bob through B2, naming bob's REFER;
//! 3. INFO, each way, answered 200 end to end (RFC 6086 §4.2);
//! 4. alice's REFER reaches bob; his NOTIFYs reach alice, naming her REFER.
//!
//! In 1 and 4 every party states `Allow-Events`, and no message crosses with it.

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::agent::ServerTxn;
use scenario_harness::{Agent, Dialog, Harness};
use sip_message::generators::InDialogMethod;
use sip_message::header::{Event, HeaderName, SubscriptionState};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// The transfer target's answer to its INVITE.
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// The target's offer in its 2xx to the offerless realign re-INVITE.
const CHARLIE_REALIGN_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
/// alice's own description, which her answer to the target's offer states.
const ALICE_REALIGN: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

const SIPFRAG: &str = "message/sipfrag;version=2.0";
/// The event packages each party of a REFER exchange states; neither node
/// relays them, as it serves none (RFC 6665 §4.4.4).
const EVENTS: (&str, &str) = ("Allow-Events", "refer, presence");

/// B1's identifier seed, apart from B2's default: each node draws its own
/// tags and Call-IDs.
const B1_ID_SEED: u64 = 0xB2B1;

/// alice, bob and the two nodes: B1 routes every call to B2, B2 to bob.
struct Series {
    h: Harness,
    alice: Agent,
    bob: Agent,
    b1: B2buaSut,
    b2: B2buaSut,
}

impl Series {
    /// B1 built by `b1`, handed B2's port; B2 routes every call to bob.
    async fn new(name: &str, b1: impl FnOnce(u16) -> b2bua_harness::B2buaSutBuilder) -> Self {
        let h = Harness::new(name);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let b1_at = h.next_addr().to_string();
        let b2_at = h.next_addr();
        let b2 = B2buaSut::route_all_to("127.0.0.1", bob.addr().port())
            .start(&h, "b2", &b2_at.to_string())
            .await;
        let b1 = b1(b2_at.port()).id_seed(B1_ID_SEED).start(&h, "b1", &b1_at).await;
        Self { h, alice, bob, b1, b2 }
    }

    /// alice's call through B1 and B2, confirmed: alice's dialog, bob's.
    async fn establish(&self) -> (Dialog, Dialog) {
        let mut call =
            self.alice.invite(&self.bob).with_sdp(OFFER).through(self.b1.addr).send().await;
        let mut bob_uas = self.bob.receive("INVITE").await;
        bob_uas.respond(180, "Ringing").await;
        call.expect(180).await;
        bob_uas.respond(200, "OK").answering(ANSWER).await;
        call.expect(200).await;
        let alice_dialog = call.ack().await;
        self.bob.receive("ACK").await;
        (alice_dialog, bob_uas.dialog())
    }

    /// Both nodes reaped, then the RFC gate.
    async fn finish(self) {
        settle_until(|| self.b1.is_reaped() && self.b2.is_reaped()).await;
        self.b1.assert_fully_reaped();
        self.b2.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// The `id` of a refer NOTIFY's Event, if it states one.
fn refer_id(notify: &ServerTxn) -> Option<String> {
    let event = notify.request().header::<Event>().expect("an Event").expect("a readable Event");
    assert!(event.is("refer"), "Event: refer, got {:?}", event.token());
    event.param("id").and_then(|v| v.as_str()).map(str::to_string)
}

/// Assert `notify` names the REFER its receiver sent as `cseq`: by that `id`,
/// or by none when that REFER was the receiver's first on the dialog (RFC
/// 3515 §2.4.6), and states `state` and a sipfrag holding `frag`.
fn assert_names_refer(notify: &ServerTxn, cseq: u32, first: bool, state: &str, frag: &str) {
    match refer_id(notify) {
        Some(id) => assert_eq!(id, cseq.to_string(), "the id of the receiver's own REFER"),
        None => assert!(first, "an id-less NOTIFY names the dialog's first REFER only"),
    }
    let ss = notify
        .request()
        .header::<SubscriptionState>()
        .expect("a Subscription-State")
        .expect("a readable Subscription-State");
    assert!(ss.is(state), "Subscription-State {:?}, expected {state}", ss.token());
    let body = String::from_utf8_lossy(notify.request().body());
    assert!(body.contains(frag), "sipfrag {body:?} holds {frag:?}");
}

/// The REFER `referrer` sent on `referrer_dialog` reaches `referee`, who
/// answers it 202 and notifies its progress on `referee_dialog`, naming that
/// REFER by the CSeq it arrived with. The 202 and each NOTIFY reach
/// `referrer`, who answers the NOTIFY 200; each names the REFER it sent. Every
/// message states [`EVENTS`] and none arrives with it (RFC 6665 §4.4.4).
async fn refer_and_notify_back(
    referrer: &Agent,
    referrer_dialog: &mut Dialog,
    referee: &Agent,
    referee_dialog: &mut Dialog,
) {
    let mut refer = referrer_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", "<sip:charlie@example.com>")
        .with_header(EVENTS.0, EVENTS.1)
        .send()
        .await;
    let referrer_cseq = referrer_dialog.local_cseq();
    let mut taken = referee.receive("REFER").await;
    assert_no_events("the REFER", taken.request().raw(HeaderName::AllowEvents));
    let taken_cseq = taken.request().cseq().seq();
    assert_ne!(referrer_cseq, taken_cseq, "each dialog numbers its own requests");
    taken.respond(202, "Accepted").with_header(EVENTS.0, EVENTS.1).await;
    assert_no_events("the 202", refer.expect(202).await.raw(HeaderName::AllowEvents));
    for (state, frag) in [
        ("active;expires=60", "SIP/2.0 100 Trying\r\n"),
        ("terminated;reason=noresource", "SIP/2.0 200 OK\r\n"),
    ] {
        let mut notify = referee_dialog
            .send_request(InDialogMethod::Notify)
            .with_header("Event", &format!("refer;id={taken_cseq}"))
            .with_header("Subscription-State", state)
            .with_header(EVENTS.0, EVENTS.1)
            .with_body(SIPFRAG, frag.as_bytes().to_vec())
            .send()
            .await;
        let mut arrived = referrer.receive("NOTIFY").await;
        assert_names_refer(&arrived, referrer_cseq, false, state.split(';').next().unwrap(), frag);
        assert_no_events("the NOTIFY", arrived.request().raw(HeaderName::AllowEvents));
        arrived.respond(200, "OK").with_header(EVENTS.0, EVENTS.1).await;
        let answer = notify.expect(200).await;
        assert_no_events("the 200 to the NOTIFY", answer.raw(HeaderName::AllowEvents));
    }
}

/// `what` crossed both nodes with no `Allow-Events` line in `lines`.
fn assert_no_events<'a>(what: &str, lines: impl Iterator<Item = &'a str>) {
    let lines: Vec<&str> = lines.collect();
    assert!(lines.is_empty(), "{what} carries a relayed Allow-Events: {lines:?}");
}

/// bob's REFER crosses B2 and B1 to alice, who accepts it and notifies its
/// progress; her 202 and both NOTIFYs, the terminating one included, reach bob
/// naming the REFER he sent. The call then ends with alice's BYE.
#[tokio::test(start_paused = true)]
async fn a_refer_crosses_both_nodes_and_its_notifies_name_the_referrers_refer() {
    let s =
        Series::new("series-refer-from-callee", |b2| B2buaSut::route_all_to("127.0.0.1", b2)).await;
    let (mut alice_dialog, mut bob_dialog) = s.establish().await;

    refer_and_notify_back(&s.bob, &mut bob_dialog, &s.alice, &mut alice_dialog).await;

    let mut bye = alice_dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}

/// alice's REFER crosses B1 and B2 to bob, who accepts it and notifies its
/// progress; his NOTIFYs reach alice naming the REFER she sent. The call then
/// ends with bob's BYE.
#[tokio::test(start_paused = true)]
async fn a_callers_refer_crosses_both_nodes_and_its_notifies_name_her_refer() {
    let s =
        Series::new("series-refer-from-caller", |b2| B2buaSut::route_all_to("127.0.0.1", b2)).await;
    let (mut alice_dialog, mut bob_dialog) = s.establish().await;

    refer_and_notify_back(&s.alice, &mut alice_dialog, &s.bob, &mut bob_dialog).await;

    let mut bye = bob_dialog.bye().await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}

/// An INFO each way crosses both nodes and its 200 comes back (RFC 6086
/// §4.2), the call undisturbed.
#[tokio::test(start_paused = true)]
async fn an_info_each_way_crosses_both_nodes_and_is_answered_end_to_end() {
    let s = Series::new("series-info", |b2| B2buaSut::route_all_to("127.0.0.1", b2)).await;
    let (mut alice_dialog, mut bob_dialog) = s.establish().await;

    for (from, dialog, to) in
        [(&s.alice, &mut alice_dialog, &s.bob), (&s.bob, &mut bob_dialog, &s.alice)]
    {
        let body = format!("Signal=5\r\nDuration=160\r\nFrom={}\r\n", from.name());
        let mut info = dialog
            .send_request(InDialogMethod::Info)
            .with_body("application/dtmf-relay", body.clone().into_bytes())
            .send()
            .await;
        let mut taken = to.receive("INFO").await;
        assert_eq!(
            String::from_utf8_lossy(taken.request().body()),
            body,
            "the body crosses as sent"
        );
        taken.respond(200, "OK").await;
        info.expect(200).await;
    }

    let mut bye = alice_dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}

/// bob's REFER crosses B2, whose route does not take it, and is taken by B1,
/// whose route runs the transfer: B1 answers 202, dials the target and
/// notifies; its NOTIFYs reach bob through B2 naming the REFER bob sent. Once
/// the target answers, B1 re-aligns alice onto it and releases the transferor
/// side, whose BYE reaches bob through B2; alice's hangup then reaches the
/// target.
#[tokio::test(start_paused = true)]
async fn a_refer_the_far_node_takes_is_notified_to_the_referrer_through_the_near_node() {
    let h_name = "series-refer-taken-by-b1";
    let h = Harness::new(h_name);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let charlie = h.agent_auto("charlie").await.transfer_target();
    let b1_at = h.next_addr().to_string();
    let b2_at = h.next_addr();
    let b2 = B2buaSut::route_all_to("127.0.0.1", bob.addr().port())
        .start(&h, "b2", &b2_at.to_string())
        .await;
    let b1 = B2buaSut::route_all_with_refer("127.0.0.1", b2_at.port())
        .id_seed(B1_ID_SEED)
        .start(&h, "b1", &b1_at)
        .await;
    let s = Series { h, alice, bob, b1, b2 };
    let (mut alice_dialog, mut bob_dialog) = s.establish().await;

    let target = charlie.addr().port();
    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@127.0.0.1:{target}>"))
        .with_header(
            "X-Api-Call",
            &format!(
                r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{target}}}}}"#
            ),
        )
        .send()
        .await;
    let bob_refer = bob_dialog.local_cseq();
    refer.expect(202).await;

    let mut trying = s.bob.receive("NOTIFY").await;
    assert_names_refer(&trying, bob_refer, true, "active", "SIP/2.0 100 Trying");
    trying.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(200, "OK").answering(CHARLIE_ANSWER).await;
    charlie.receive("ACK").await;

    let mut done = s.bob.receive("NOTIFY").await;
    assert_names_refer(&done, bob_refer, true, "terminated", "SIP/2.0 200");
    done.respond(200, "OK").await;

    let mut c_realign = charlie.receive("INVITE").await;
    c_realign.respond(200, "OK").offering(CHARLIE_REALIGN_OFFER).await;
    let mut a_realign = s.alice.receive("INVITE").await;
    a_realign.respond(200, "OK").answering(ALICE_REALIGN).await;
    s.alice.receive("ACK").await;
    charlie.receive("ACK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;

    let mut bye = alice_dialog.bye().await;
    charlie.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    s.finish().await;
}
