//! RFC 6665 §4.4.4: an `Allow-Events` line lists the event packages its sender
//! processes SUBSCRIBE for. A back-to-back UA generates every message it sends
//! and refuses every SUBSCRIBE, so no message it relays carries a peer's
//! `Allow-Events`, in either direction, on a request or a response, and through
//! any number of such UAs in series. The in-dialog REFER and the NOTIFYs of its
//! implicit subscription need none (RFC 3515 §2.4.4) and cross end to end.
//!
//! Each party states `Allow-Events` (full or compact form) beside a vendor line
//! the relay carries, so the absence on the far side is the relay's choice and
//! not a message the relay never built.

use b2bua_harness::{settle_until, B2buaSut, DEFAULT_ID_SEED};
use scenario_harness::{Agent, Harness};
use sip_message::generators::InDialogMethod;
use sip_message::header::{Event, HeaderName};
use sip_message::types::SipHeader;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The event packages every party claims to serve.
const PACKAGES: &str = "presence, dialog, refer";
/// The vendor line stated beside each `Allow-Events`, which the relay carries.
const CARRIED: (&str, &str) = ("X-Vendor-Note", "carried");
const REFER_TO: &str = "<sip:carol@example.com>";

/// The lines a party states on each message: `Allow-Events` under `name` (its
/// full or compact form) and the carried vendor line.
fn stating(name: &'static str) -> [(&'static str, &'static str); 2] {
    [(name, PACKAGES), CARRIED]
}

/// `what` reached its receiver with no `Allow-Events` line, in either form.
fn assert_states_no_events(what: &str, headers: &[SipHeader]) {
    let advertised: Vec<&str> = headers
        .iter()
        .filter(|h| HeaderName::AllowEvents.matches(&h.name))
        .map(|h| h.value.as_str())
        .collect();
    assert!(advertised.is_empty(), "{what} carries a relayed Allow-Events: {advertised:?}");
}

/// `what` reached its receiver with no `Allow-Events` line, in either form,
/// and with the vendor line stated beside it.
fn assert_withheld(what: &str, headers: &[SipHeader]) {
    assert_states_no_events(what, headers);
    let carried = headers
        .iter()
        .any(|h| h.name.as_str().eq_ignore_ascii_case(CARRIED.0) && h.value.as_str() == CARRIED.1);
    assert!(carried, "{what} carries the vendor line stated beside it: {headers:?}");
}

/// Alice, Bob, and `hops` back-to-back UAs in series between them: Alice
/// sends to the first, each routes to the next, the last to Bob. Each relay
/// mints its ids from a seed of its own.
struct Chain {
    h: Harness,
    alice: Agent,
    bob: Agent,
    hops: Vec<B2buaSut>,
}

impl Chain {
    async fn new(name: &str, hops: u16) -> Self {
        let h = Harness::new(name);
        let alice = h.agent("alice", "127.0.0.1:5060").await;
        let bob = h.agent("bob", "127.0.0.1:5070").await;
        let mut next = 5070;
        let mut suts = Vec::new();
        for n in (0..hops).rev() {
            let port = 5080 + n;
            let sut = B2buaSut::route_all_to("127.0.0.1", next)
                .id_seed(DEFAULT_ID_SEED + u64::from(n))
                .start(&h, &format!("b2bua-{n}"), &format!("127.0.0.1:{port}"))
                .await;
            suts.insert(0, sut);
            next = port;
        }
        Self { h, alice, bob, hops: suts }
    }

    async fn finish(self) {
        let _ = self.h.finish().await;
        for hop in &self.hops {
            settle_until(|| hop.is_reaped()).await;
            hop.assert_fully_reaped();
        }
    }
}

/// A full call across `hops` relays: the dialled INVITE, a 180 and the 200,
/// the ACK, an in-dialog OPTIONS and its 200, a REFER from Bob, its 202 and the
/// two NOTIFYs of its subscription with their 200s, and Alice's BYE. Every
/// message states `Allow-Events`; none arrives with it, nor the 200 the relay
/// answers the BYE with on its own account.
async fn a_call_relays_no_allow_events(name: &str, hops: u16) {
    let c = Chain::new(name, hops).await;
    let (alice, bob) = (&c.alice, &c.bob);
    let [ae, carried] = stating("Allow-Events");
    let [compact, _] = stating("u");

    let mut call = alice
        .invite(bob)
        .with_sdp(OFFER)
        .with_header(ae.0, ae.1)
        .with_header(carried.0, carried.1)
        .through(c.hops[0].addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    assert_withheld("the dialled INVITE", uas.request().headers());

    uas.respond(180, "Ringing")
        .with_header(compact.0, compact.1)
        .with_header(carried.0, carried.1)
        .await;
    assert_withheld("the relayed 180", call.expect(180).await.headers());
    uas.respond(200, "OK")
        .with_sdp(ANSWER)
        .with_header(ae.0, ae.1)
        .with_header(carried.0, carried.1)
        .await;
    assert_withheld("the relayed 200 to the INVITE", call.expect(200).await.headers());

    let mut alice_dialog = call.ack_stating(&stating("Allow-Events")).await;
    assert_withheld("the relayed ACK", bob.receive("ACK").await.request().headers());
    let mut bob_dialog = uas.dialog();

    let mut options = bob_dialog
        .send_request(InDialogMethod::Options)
        .with_header(compact.0, compact.1)
        .with_header(carried.0, carried.1)
        .send()
        .await;
    let mut asked = alice.receive("OPTIONS").await;
    assert_withheld("the relayed OPTIONS", asked.request().headers());
    asked.respond(200, "OK").with_header(ae.0, ae.1).with_header(carried.0, carried.1).await;
    assert_withheld("the relayed 200 to the OPTIONS", options.expect(200).await.headers());

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", REFER_TO)
        .with_header(ae.0, ae.1)
        .with_header(carried.0, carried.1)
        .send()
        .await;
    let mut referred = alice.receive("REFER").await;
    assert_withheld("the relayed REFER", referred.request().headers());
    assert_eq!(referred.request().raw(HeaderName::ReferTo).next(), Some(REFER_TO));
    referred
        .respond(202, "Accepted")
        .with_header(compact.0, compact.1)
        .with_header(carried.0, carried.1)
        .await;
    assert_withheld("the relayed 202 to the REFER", refer.expect(202).await.headers());

    for (state, frag) in [
        ("active;expires=60", "SIP/2.0 100 Trying\r\n"),
        ("terminated;reason=noresource", "SIP/2.0 200 OK\r\n"),
    ] {
        let mut notify = alice_dialog
            .send_request(InDialogMethod::Notify)
            .with_header("Event", "refer")
            .with_header("Subscription-State", state)
            .with_header("Content-Type", "message/sipfrag;version=2.0")
            .with_header(ae.0, ae.1)
            .with_header(carried.0, carried.1)
            .with_sdp(frag)
            .send()
            .await;
        let mut notified = bob.receive("NOTIFY").await;
        let req = notified.request();
        assert_withheld("the relayed NOTIFY", req.headers());
        let event = req.header::<Event>().expect("an Event").expect("a readable Event");
        assert!(event.is("refer"), "Event: refer, got {:?}", event.token());
        assert_eq!(
            req.raw(HeaderName::SubscriptionState).collect::<Vec<_>>(),
            [state],
            "the subscription state rides whole"
        );
        assert_eq!(req.body(), frag.as_bytes(), "the sipfrag rides whole");
        notified
            .respond(200, "OK")
            .with_header(compact.0, compact.1)
            .with_header(carried.0, carried.1)
            .await;
        assert_withheld("the relayed 200 to the NOTIFY", notify.expect(200).await.headers());
    }

    let mut bye = alice_dialog
        .send_request(InDialogMethod::Bye)
        .with_header(ae.0, ae.1)
        .with_header(carried.0, carried.1)
        .send()
        .await;
    let mut released = bob.receive("BYE").await;
    assert_withheld("the relayed BYE", released.request().headers());
    released
        .respond(200, "OK")
        .with_header(compact.0, compact.1)
        .with_header(carried.0, carried.1)
        .await;
    assert_states_no_events("the 200 to the BYE", bye.expect(200).await.headers());

    c.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_relayed_call_carries_no_allow_events() {
    a_call_relays_no_allow_events("allow-events-withheld", 1).await;
}

#[tokio::test(start_paused = true)]
async fn two_relays_in_series_carry_no_allow_events_and_the_refer_crosses_both() {
    a_call_relays_no_allow_events("allow-events-withheld-in-series", 2).await;
}

/// A failure final relayed across two relays in series carries none either.
#[tokio::test(start_paused = true)]
async fn a_relayed_failure_final_carries_no_allow_events() {
    let c = Chain::new("allow-events-withheld-failure-final", 2).await;
    let [ae, carried] = stating("Allow-Events");
    let mut call = c.alice.invite(&c.bob).with_sdp(OFFER).through(c.hops[0].addr).send().await;
    let mut uas = c.bob.receive("INVITE").await;
    uas.respond(486, "Busy Here").with_header(ae.0, ae.1).with_header(carried.0, carried.1).await;
    assert_withheld("the relayed 486", call.expect(486).await.headers());
    c.finish().await;
}
