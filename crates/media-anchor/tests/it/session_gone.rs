//! An anchored call whose relay session goes in mid-call, let go by the
//! relay or released by another hand than the call's. The relay's notice of
//! a session gone carries the session's name and the B2BUA's notice address.
//! The far address the call states next is answered not held, and the call
//! ends: a BYE on each confirmed leg, sent behind the ACK of the leg's own
//! 2xx (RFC 3261 §15), a CANCEL on a ringing leg (§9.1), and a 503 to a
//! caller not yet answered (ADR-0022). The call's own release then finds
//! nothing held.

use std::sync::Arc;

use b2bua::anchor::{session_gone, AnchorPort, GoneOutcome, GoneSource};
use b2bua_harness::settle_until;
use call::{CdrEventType, TerminationCause};
use media_relay::RelayNotice;
use media_relay_core::Notice;
use scenario_harness::{callflow, Dialog};

use crate::scene::{Anchored, ANSWER, HOP, OFFER};

/// Alice's re-offer: her session's next version, received at a new port.
const REOFFER: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                       c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

/// Alice's re-offer received at the relay's own address, which the relay
/// refuses as a far address.
const REOFFER_AT_THE_RELAY: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\n\
                                    s=-\r\nc=IN IP4 203.0.113.1\r\nt=0 0\r\n\
                                    m=audio 40000 RTP/AVP 0\r\n";

/// The reason the record of a call whose relay session is gone closes on.
const GONE: &str = "relay-session-gone";

/// The relay lets the call's session go on its own: its notice names the
/// session and the notice address the B2BUA stated with its far addresses.
/// The call goes on until its BYE, whose release finds nothing held.
#[tokio::test(start_paused = true)]
async fn the_notice_of_a_session_gone_names_it_and_the_nodes_notice_address() {
    let anchored = Anchored::new("anchored-session-expired", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());
    let gone = RelayNotice {
        notice: Notice::Gone { session: anchored.session() },
        name: Some(Arc::from(anchored.session_name())),
        to: Some(Arc::from(scene.b2bua.addr.to_string())),
    };
    assert_eq!(anchored.notice(), Some(gone));
    assert_eq!(anchored.sessions().await, 0);

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    let probe = anchored.anchor.probe().await.unwrap();
    assert!(probe.held.is_empty(), "{probe:?}");
    assert_eq!((probe.granted, probe.released), (1, 1), "the relay counts it released");
    anchored.finish().await;
}

/// The session goes behind an answered call; alice's re-offer, once bob
/// answers it, states her new address, answered not held. The B2BUA ends the
/// call: each party gets a BYE and answers it, and the record closes on the
/// stack's own end, its reason naming the session gone.
#[tokio::test(start_paused = true)]
async fn a_far_address_answered_not_held_ends_the_answered_call_with_a_bye_to_each_party() {
    let anchored = Anchored::new("anchored-session-gone-answered", 8).await;
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    anchored.relay.release(anchored.session()).await.unwrap();
    assert_eq!(anchored.sessions().await, 0, "the relay let the call's session go");

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "a far address creates no session");
    assert_eq!(anchored.anchor.not_held(), 1, "alice's new address, answered not held");

    assert_ended(&anchored, TerminationCause::Supervisor);
    assert_counted(&anchored, GoneOutcome::Ended);
    anchored.finish_with_not_held(1).await;
}

/// The session goes while bob rings. His 200 states his address, answered
/// not held while alice's ACK is on its way: the B2BUA ACKs bob's 2xx and
/// BYEs him before her ACK arrives, and alice's BYE leaves once it has (RFC
/// 3261 §15). The answer lands on the call's queue right behind the turn that
/// relays the 200, one hop before alice's ACK reaches the B2BUA.
#[tokio::test(start_paused = true)]
async fn not_held_between_the_callers_2xx_and_her_ack_ends_the_call_after_the_ack() {
    let anchored = Anchored::new("anchored-session-gone-before-ack", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    scene.h.advance(HOP).await;
    anchored.relay.release(anchored.session()).await.unwrap();

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.anchor.not_held(), 1, "bob's address, answered not held");

    let entries = scene.h.wire_entries();
    let b2bua = scene.b2bua.addr;
    let first = |from, to, start: &str| {
        let line = |raw: &[u8]| String::from_utf8_lossy(raw).starts_with(start);
        let entry = entries.iter().find(|e| e.from == from && e.to == to && line(&e.raw));
        entry.unwrap_or_else(|| panic!("{start} from {from} to {to}")).clone()
    };
    let acked = first(scene.alice.addr(), b2bua, "ACK ").received_ms.expect("alice's ACK arrived");
    assert!(first(b2bua, scene.bob.addr(), "BYE ").sent_ms < acked, "bob's BYE before her ACK");
    assert!(first(b2bua, scene.alice.addr(), "BYE ").sent_ms >= acked, "hers behind her ACK");

    assert_ended(&anchored, TerminationCause::Supervisor);
    assert_counted(&anchored, GoneOutcome::Ended);
    anchored.finish_with_not_held(1).await;
}

/// The session goes while bob rings. His 183 states his address, answered
/// not held: the B2BUA CANCELs him, his INVITE ends 487, and alice, never
/// answered, gets a 503.
#[tokio::test(start_paused = true)]
async fn not_held_while_the_callee_rings_cancels_him_and_answers_the_caller_503() {
    let anchored = Anchored::new("anchored-session-gone-ringing", 8).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    scene.h.advance(HOP).await;
    anchored.relay.release(anchored.session()).await.unwrap();

    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    call.expect(183).await;
    scene.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    scene.bob.receive("ACK").await;
    call.expect(503).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.anchor.not_held(), 1, "bob's early address, answered not held");

    assert_ended(&anchored, TerminationCause::Admission);
    assert_counted(&anchored, GoneOutcome::Ended);
    anchored.finish_with_not_held(1).await;
}

/// A session gone that names another incarnation of the call's `call_ref`,
/// already in flight when it lands: the live call is not that one, so it
/// takes nothing, nothing leaves the B2BUA, and the drop is counted. The
/// call goes on to its own BYE.
#[tokio::test(start_paused = true)]
async fn a_session_gone_naming_another_incarnation_of_the_call_is_dropped_and_counted() {
    let anchored = Anchored::new("anchored-session-gone-other-incarnation", 8).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    scene.h.advance(HOP).await;
    let name = anchored.session_name();
    let (call_ref, _mark) = name.rsplit_once('#').expect("an incarnation");
    let mark = scene.h.wire_entries().len();
    scene.b2bua.post_event(gone(&format!("{call_ref}#other")));
    scene.h.advance(HOP).await;
    assert_eq!(sent_since(&anchored, mark), Vec::<String>::new(), "nothing sent");
    assert_counted(&anchored, GoneOutcome::OtherIncarnation);

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    anchored.finish().await;
}

/// A session gone that lands once its call ended reaches no call: nothing
/// leaves the B2BUA, the drop is counted, and the per-call queue its
/// dispatch made is released, so the B2BUA is reaped.
#[tokio::test(start_paused = true)]
async fn a_session_gone_after_its_call_ended_reaches_no_call_and_is_counted() {
    let anchored = Anchored::new("anchored-session-gone-no-call", 8).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    let name = anchored.session_name();
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    settle_until(|| scene.b2bua.is_reaped()).await;

    let mark = scene.h.wire_entries().len();
    scene.b2bua.post_event(gone(&name));
    scene.h.advance(HOP).await;
    assert_eq!(sent_since(&anchored, mark), Vec::<String>::new(), "nothing sent");
    assert_counted(&anchored, GoneOutcome::NoCall);
    anchored.finish().await;
}

/// A session gone that lands while its call already ends: the teardown goes
/// on as it was, nothing more leaves the B2BUA, and the drop is counted.
#[tokio::test(start_paused = true)]
async fn a_session_gone_reaching_an_ending_call_is_dropped_and_counted() {
    let anchored = Anchored::new("anchored-session-gone-ending", 8).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    scene.h.advance(HOP).await;
    let mut bye = dialog.bye().await;
    let mut relayed = scene.bob.receive("BYE").await;
    let mark = scene.h.wire_entries().len();
    scene.b2bua.post_event(gone(&anchored.session_name()));
    scene.h.advance(HOP).await;
    assert_eq!(sent_since(&anchored, mark), Vec::<String>::new(), "nothing more sent");
    relayed.respond(200, "OK").await;
    bye.expect(200).await;
    scene.h.advance(HOP).await;

    assert_counted(&anchored, GoneOutcome::Ending);
    anchored.finish().await;
}

/// Alice's re-offer names the relay's own address, which the relay refuses
/// as a far address: the call goes on, the refusal counted, nothing found
/// gone; it ends with its own BYE.
#[tokio::test(start_paused = true)]
async fn a_far_address_the_relay_refuses_is_counted_and_the_call_goes_on() {
    let anchored = Anchored::new("anchored-far-address-refused", 8).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    scene.h.advance(HOP).await;

    let mut reinvite = dialog.reinvite(Some(REOFFER_AT_THE_RELAY)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!(counts.statements_refused, 1, "alice's address, refused");
    assert!(counts.sessions_gone.rows().all(|(_, _, n)| n == 0), "{counts:?}");

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    anchored.finish_refusing(1).await;
}

/// The scene's call, answered, alice at [`OFFER`]'s address and bob at
/// [`ANSWER`]'s.
pub(crate) async fn established(anchored: &Anchored) -> Dialog {
    let scene = &anchored.scene;
    let call = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr);
    call.offer(OFFER).answer(ANSWER).establish().await
}

/// The session-gone event of `session`, as the queue posts it.
fn gone(session: &str) -> b2bua::CallEvent {
    session_gone(session, GoneSource::NotHeld).expect("an incarnation")
}

/// The first lines the B2BUA sent from the `mark`-th recorded datagram on.
fn sent_since(anchored: &Anchored, mark: usize) -> Vec<String> {
    let scene = &anchored.scene;
    let entries = scene.h.wire_entries().into_iter().skip(mark);
    let sent = entries.filter(|e| e.from == scene.b2bua.addr);
    sent.map(|e| String::from_utf8_lossy(&e.raw).lines().next().unwrap_or_default().to_string())
        .collect()
}

/// The worker counted one session gone, answered not held, and it came to
/// `outcome`; no other.
fn assert_counted(anchored: &Anchored, outcome: GoneOutcome) {
    let counts = anchored.scene.b2bua.relay_counts().expect("the worker is given the relay");
    let gone = counts.sessions_gone;
    for (source, counted, n) in gone.rows() {
        let expected = u64::from(source == GoneSource::NotHeld && counted == outcome);
        assert_eq!(n, expected, "{} {}: {gone:?}", source.label(), counted.label());
    }
}

/// The one record of the scene's call closes on `cause`, one of its events
/// the BYE whose reason names the session gone.
pub(crate) fn assert_ended(anchored: &Anchored, cause: TerminationCause) {
    let records = anchored.scene.b2bua.cdr_records();
    let [record] = records.as_slice() else { panic!("one record: {records:#?}") };
    assert_eq!(record.termination.as_ref().map(|t| t.cause), Some(cause));
    let ended = record
        .events
        .iter()
        .any(|e| e.event_type == CdrEventType::Bye && e.reason.as_deref() == Some(GONE));
    assert!(ended, "the record names the session gone: {:#?}", record.events);
}
