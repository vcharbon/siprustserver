//! The seam itself: a point that edits nothing leaves every datagram as an
//! engine with no point sends it; the point is handed the configuration of
//! the generation the call pinned, not the node's current one; its notes,
//! and the engine's note of a discarded edit, reach the embedder's sink, and
//! a message whose edits the stack refuses leaves as it was built.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use b2bua::config::GenerationValues;
use b2bua::config_generation::ConfigGenerationId;
use b2bua::generation_source::ConfigGenerationSource;
use b2bua::rewrite::{Edit, Noted, Outbound, OutboundRewrite, Rewrite, DISCARDED, PANICKED};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use b2bua_sdk::ServiceParams;
use call::message_kind::Face;
use sip_message::generators::InDialogMethod;

use super::{mark_of, sent, ALICE_REOFFER, BOB_REANSWER, MARK};

/// A point that edits nothing and notes nothing.
fn untouched(_: &Outbound<'_>) -> Rewrite {
    Rewrite::default()
}

/// Every datagram the SUT sent in a call re-INVITEd, carrying an INFO and
/// ended by the caller, with `point` its rewrite point: where it went and
/// its bytes.
async fn wire_of(name: &str, point: Option<OutboundRewrite>) -> Vec<(SocketAddr, Vec<u8>)> {
    let s = B2buaScene::with_b2bua(name, move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).tune(move |c| c.outbound_rewrite = point)
    })
    .await;
    let mut dialog = s.establish().await;
    let mut reinvite = dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    s.bob.receive("ACK").await;
    let mut info = dialog
        .send_request(InDialogMethod::Info)
        .with_body("application/x-info", b"a".to_vec())
        .send()
        .await;
    s.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    s.hangup(&mut dialog).await;
    let b2bua = s.b2bua.addr;
    let report = s.finish().await;
    report.entries().iter().filter(|e| e.from == b2bua).map(|e| (e.to, e.raw.clone())).collect()
}

#[tokio::test(start_paused = true)]
async fn a_point_that_edits_nothing_leaves_the_wire_byte_for_byte() {
    let without = wire_of("rewrite-point-none", None).await;
    let with = wire_of("rewrite-point-untouched", Some(untouched)).await;
    assert!(!without.is_empty(), "the SUT sent the call");
    assert_eq!(with.len(), without.len(), "as many datagrams");
    for (n, (with, without)) in with.iter().zip(&without).enumerate() {
        assert_eq!(with, without, "datagram {n} leaves as an engine with no point sends it");
    }
}

/// The value of one generation's marker.
#[derive(Debug)]
struct Marker(&'static str);

/// The header the generation point writes.
const GENERATION: &str = "X-Generation";

/// `X-Generation` on every message: the marker of the configuration the
/// point is handed, `node` where it holds none.
fn generation_marking(out: &Outbound<'_>) -> Rewrite {
    let marker = out.config.service_params.get::<Marker>().map_or("node", |m| m.0);
    Rewrite { edits: vec![Edit::set(GENERATION, vec![marker.to_string()])], notes: Vec::new() }
}

/// A source holding two generations, each with its marker, whose current
/// one the test switches.
struct Held {
    current: AtomicU64,
}

impl ConfigGenerationSource for Held {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(self.current.load(Ordering::Relaxed))
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        let marker = match generation.0 {
            1 => Marker("one"),
            2 => Marker("two"),
            _ => return None,
        };
        let mut service_params = ServiceParams::default();
        service_params.insert(marker);
        Some(Arc::new(GenerationValues { service_params, ..GenerationValues::default() }))
    }
}

/// A call created under generation 1 is handed generation 1's configuration
/// once generation 2 is current, and a call created then generation 2's: the
/// BYE each sends and the answer to it carry its own.
#[tokio::test(start_paused = true)]
async fn the_point_is_handed_the_configuration_its_call_pinned() {
    let source = Arc::new(Held { current: AtomicU64::new(1) });
    let given = source.clone();
    let s = B2buaScene::with_b2bua("rewrite-point-pinned", move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .generations(given)
            .tune(|c| c.outbound_rewrite = Some(generation_marking))
    })
    .await;
    let mut under_one = s.establish().await;
    source.current.store(2, Ordering::Relaxed);
    let mut under_two = s.establish().await;

    for (dialog, marker) in [(&mut under_one, "one"), (&mut under_two, "two")] {
        let mut bye = dialog.bye().await;
        let mut at_bob = s.bob.receive("BYE").await;
        let carried: Vec<String> =
            at_bob.request().raw(GENERATION.into()).map(str::to_string).collect();
        assert_eq!(carried, [marker], "the BYE toward the callee");
        at_bob.respond(200, "OK").await;
        let answer = bye.expect(200).await;
        let carried: Vec<String> = answer.raw(GENERATION.into()).map(str::to_string).collect();
        assert_eq!(carried, [marker], "the answer to the caller's BYE");
    }
    s.finish().await;
}

/// The router's own answer outside a turn is handed the configuration its
/// call pinned too: the dialog gate's `481` to a BYE under a To-tag naming
/// no dialog (RFC 3261 §12.2.2), on a call created under generation 1 once
/// generation 2 is current.
#[tokio::test(start_paused = true)]
async fn the_routers_own_answer_is_handed_the_configuration_its_call_pinned() {
    let source = Arc::new(Held { current: AtomicU64::new(1) });
    let given = source.clone();
    let s = B2buaScene::with_b2bua("rewrite-point-pinned-side-path", move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .generations(given)
            .tune(|c| c.outbound_rewrite = Some(generation_marking))
    })
    .await;
    let mut dialog = s.establish().await;
    source.current.store(2, Ordering::Relaxed);
    s.h.allow_violation(
        "mid-dialog-tags",
        "the BYE under a foreign To-tag is the deviation under test (RFC 3261 §12.2.2)",
    );
    let cseq_before = dialog.local_cseq();
    let mut foreign =
        dialog.send_request(InDialogMethod::Bye).with_to_tag("no-dialog-here").send().await;
    dialog.set_local_cseq(cseq_before);
    let refused = foreign.expect(481).await;
    let carried: Vec<String> = refused.raw(GENERATION.into()).map(str::to_string).collect();
    assert_eq!(carried, ["one"], "the 481 is handed generation 1's configuration");
    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// The note every message is handed with.
const HANDED: &str = "handed";

/// [`super::marking`], noting [`HANDED`] on each message, and on the BYE
/// toward the callee an edit of `Via` beside the mark: a header the stack
/// binds, which no message takes from outside.
fn noting(out: &Outbound<'_>) -> Rewrite {
    let mut edits = vec![Edit::set(MARK, vec![mark_of(out)])];
    let bye = out.sent.method == "BYE" && out.sent.status.is_none();
    if bye && out.face == Face::Originated {
        edits.push(Edit::set("Via", vec!["SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKedit".into()]));
    }
    Rewrite { edits, notes: vec![HANDED] }
}

/// Every note reaches the sink, once per message the point was handed; the
/// BYE whose edits the stack refuses leaves with none of them, the mark
/// included, and is noted discarded once, on the face it went to.
#[tokio::test(start_paused = true)]
async fn the_notes_reach_the_sink_and_a_refused_edit_leaves_the_message_as_built() {
    let noted: Arc<Mutex<Vec<Noted>>> = Arc::default();
    let sink = noted.clone();
    let s = B2buaScene::with_b2bua("rewrite-point-notes", move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .rewrite_notes(Arc::new(move |n| sink.lock().unwrap().push(n)))
            .tune(|c| c.outbound_rewrite = Some(noting))
    })
    .await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    let to_bob = sent(&report, b2bua, bob);

    let bye = to_bob.iter().find(|m| m.start.starts_with("BYE ")).expect("the BYE toward bob");
    assert!(bye.mark().is_empty(), "the refused edits left the BYE as built: {:?}", bye.mark());
    let marked =
        |messages: &[super::Sent]| messages.iter().filter(|m| !m.mark().is_empty()).count();
    let noted = noted.lock().unwrap();
    let count =
        |face: Face, note: &str| noted.iter().filter(|n| n.face == face && n.note == note).count();
    assert_eq!(count(Face::Originated, DISCARDED), 1, "the BYE's edits discarded, once");
    assert_eq!(count(Face::Originator, DISCARDED), 0);
    assert_eq!(count(Face::Originator, HANDED), marked(&to_alice), "toward the caller");
    assert_eq!(count(Face::Originated, HANDED), marked(&to_bob) + 1, "toward the callee");
}

/// [`super::marking`], panicking on the BYE toward the callee.
fn panicking_on_the_callees_bye(out: &Outbound<'_>) -> Rewrite {
    let bye = out.sent.method == "BYE" && out.sent.status.is_none();
    if bye && out.face == Face::Originated {
        panic!("the embedder's point panics on the BYE toward the callee");
    }
    super::marking(out)
}

/// A point that panics on a message is a discard (ADR-0075): the BYE leaves
/// as built, noted, and the call ends as it would, both parties told.
#[tokio::test(start_paused = true)]
async fn a_point_that_panics_leaves_the_message_as_built_and_the_call_goes_on() {
    let noted: Arc<Mutex<Vec<Noted>>> = Arc::default();
    let sink = noted.clone();
    let s = B2buaScene::with_b2bua("rewrite-point-panics", move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .rewrite_notes(Arc::new(move |n| sink.lock().unwrap().push(n)))
            .tune(|c| c.outbound_rewrite = Some(panicking_on_the_callees_bye))
    })
    .await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    let (b2bua, bob) = (s.b2bua.addr, s.bob.addr());
    let report = s.finish().await;
    let to_bob = sent(&report, b2bua, bob);
    let bye = to_bob.iter().find(|m| m.start.starts_with("BYE ")).expect("the BYE toward bob");
    assert!(bye.mark().is_empty(), "the BYE leaves as built: {:?}", bye.mark());
    let noted = noted.lock().unwrap();
    let panicked = noted.iter().filter(|n| n.note == PANICKED).collect::<Vec<_>>();
    assert_eq!(panicked.len(), 1, "one panic noted: {noted:?}");
    assert_eq!(panicked[0].face, Face::Originated);
}
