//! A call pinned to a config generation its node does not hold is ended
//! cleanly by the turn that meets it, under the cause `admission` while it
//! is being set up and `supervisor` once established, a CDR event of it
//! naming the missing generation, and counted once (ADR-0073 §6).
//!
//!   alice ──▶ b2bua (w0) ──▶ bob
//!
//! The source retires generation 1 once generation 2 is current; a call
//! created under 2 makes the node resolve it, and drop 1. The next turn of a
//! call created under 1 then meets a generation the node does not hold.

mod failure_in_flight;
mod two_xx_in_hand;

use std::sync::{Arc, Mutex};

use b2bua::admission::Class;
use b2bua::cdr::CdrRecord;
use b2bua::config::GenerationValues;
use b2bua::config_generation::ConfigGenerationId;
use b2bua::generation_source::ConfigGenerationSource;
use b2bua::new_calls::Refusal;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::{CdrEventType, TerminationCause};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::Dialog;
use sip_message::generators::InDialogMethod;

/// A source whose current generation the test changes, retiring the one it
/// replaces, that counts how often it is asked the values of each.
struct Retiring {
    held: Mutex<(u64, Vec<u64>)>,
    asked: Mutex<Vec<u64>>,
}

impl Retiring {
    fn holding(current: u64) -> Arc<Self> {
        Arc::new(Self { held: Mutex::new((current, vec![current])), asked: Mutex::default() })
    }

    /// `next` becomes current, and the generation it replaces is no more.
    fn replace_with(&self, next: u64) {
        *self.held.lock().unwrap() = (next, vec![next]);
    }

    /// How often the source was asked the values of `generation`.
    fn asked_of(&self, generation: u64) -> usize {
        self.asked.lock().unwrap().iter().filter(|asked| **asked == generation).count()
    }
}

impl ConfigGenerationSource for Retiring {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(self.held.lock().unwrap().0)
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        self.asked.lock().unwrap().push(generation.0);
        let held = self.held.lock().unwrap().1.contains(&generation.0);
        held.then(|| Arc::new(GenerationValues::default()))
    }
}

/// A source that names current a generation it does not hold.
struct Inconsistent;

impl ConfigGenerationSource for Inconsistent {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(9)
    }

    fn values(&self, _: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        None
    }
}

async fn scene(name: &str, source: Arc<dyn ConfigGenerationSource>) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob| B2buaSut::route_all_to("127.0.0.1", bob).generations(source))
        .await
}

/// Generation 1 is retired for 2, and a call created under 2 makes the node
/// resolve it, dropping 1; the call is established.
async fn retire_the_first_generation(s: &B2buaScene, source: &Retiring) -> Dialog {
    source.replace_with(2);
    s.establish().await
}

/// The CDR reason of a call ended for its missing generation.
const MISSING: &str = "generation-missing";

/// The cause each of the SUT's records closed under, in the order they
/// closed, once every call is reaped, and whether an event of the record
/// names the missing generation.
async fn endings(s: &B2buaScene) -> Vec<(Option<TerminationCause>, bool)> {
    settle_until(|| s.b2bua.is_reaped()).await;
    let records = s.b2bua.cdr_records();
    let names_missing =
        |r: &CdrRecord| r.events.iter().any(|e| e.reason.as_deref() == Some(MISSING));
    records.iter().map(|r| (r.termination.as_ref().map(|t| t.cause), names_missing(r))).collect()
}

/// The endings of a call ended for its missing generation under `cause`,
/// then of a call hung up by alice.
fn ended_missing_then_hung_up(cause: TerminationCause) -> [(Option<TerminationCause>, bool); 2] {
    [(Some(cause), true), (Some(TerminationCause::RemoteBye), false)]
}

/// An established call whose generation the node no longer holds: alice's
/// INFO draws the bare 500, both legs are BYEd, and the call closes under
/// `supervisor`, its last event naming the missing generation, counted once.
/// The source is asked of the missing generation once, by the turn that
/// finds it missing: neither the ending nor its later turns ask again. The
/// call created under the current generation is served to its end.
#[tokio::test(start_paused = true)]
async fn an_established_call_whose_generation_is_gone_is_byed_on_both_legs() {
    let source = Retiring::holding(1);
    let s = scene("generation-missing-established", source.clone()).await;
    let mut created_under_one = s.establish().await;
    let mut created_under_two = retire_the_first_generation(&s, &source).await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 0);
    let asked_before = source.asked_of(1);

    let mut info = created_under_one.request(InDialogMethod::Info, None).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    info.expect(500).await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    assert_eq!(source.asked_of(1) - asked_before, 1, "asked once, by the turn that met it");

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Supervisor));
    let records = s.b2bua.cdr_records();
    let ended = records[0].events.last().map(|e| (e.event_type, e.reason.as_deref()));
    assert_eq!(ended, Some((CdrEventType::Bye, Some(MISSING))));
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1, "counted once");
    let _report = s.finish().await;
}

/// The peer's BYE on such a call is answered 200 and its dialog ends; the
/// other leg is BYEd, and the call closes under `supervisor`.
#[tokio::test(start_paused = true)]
async fn a_peers_bye_on_a_call_whose_generation_is_gone_ends_it_for_its_missing_generation() {
    let source = Retiring::holding(1);
    let s = scene("generation-missing-peer-bye", source.clone()).await;
    let mut created_under_one = s.establish().await;
    let mut created_under_two = retire_the_first_generation(&s, &source).await;

    let mut bye = created_under_one.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Supervisor));
    let _report = s.finish().await;
}

/// A call being set up whose generation is gone: bob's next provisional
/// ends it, bob CANCELled and alice answered the bare 503, under
/// `admission`.
#[tokio::test(start_paused = true)]
async fn a_ringing_call_whose_generation_is_gone_is_cancelled_and_refused() {
    let source = Retiring::holding(1);
    let s = scene("generation-missing-ringing", source.clone()).await;
    let mut ringing = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    ringing.expect(180).await;
    let mut created_under_two = retire_the_first_generation(&s, &source).await;

    uas.respond(183, "Session Progress").with_sdp(ANSWER_SDP).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    let refused = ringing.expect(503).await;
    assert_eq!(refused.reason(), "Service Unavailable");
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Admission));
    let _report = s.finish().await;
}

/// Alice's CANCEL is the turn that finds the ringing call's generation gone:
/// her INVITE takes the 487 her CANCEL drew, bob is CANCELled, and the call,
/// never answered, closes under `admission`.
#[tokio::test(start_paused = true)]
async fn a_callers_cancel_meeting_a_missing_generation_ends_the_setup() {
    let source = Retiring::holding(1);
    let s = scene("generation-missing-caller-cancel", source.clone()).await;
    let mut ringing = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    ringing.expect(180).await;
    let mut created_under_two = retire_the_first_generation(&s, &source).await;

    let mut cancel = ringing.cancel().await;
    cancel.expect(200).await;
    ringing.expect(487).await;
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);

    s.hangup(&mut created_under_two).await;
    assert_eq!(endings(&s).await, ended_missing_then_hung_up(TerminationCause::Admission));
    let _report = s.finish().await;
}

/// A source that does not hold the generation it names current: the INVITE
/// is refused the bare 503 before any decision, no one is dialled, and the
/// refusal is counted once among the new calls and once as a missing
/// generation, under `admission`, its reject naming the missing generation.
#[tokio::test(start_paused = true)]
async fn a_call_created_under_a_generation_its_source_lacks_is_refused() {
    let s = scene("generation-missing-at-creation", Arc::new(Inconsistent)).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let refused = call.expect(503).await;
    assert_eq!(refused.reason(), "Service Unavailable");

    assert_eq!(endings(&s).await, [(Some(TerminationCause::Admission), true)]);
    let records = s.b2bua.cdr_records();
    let rejected = records[0].events.iter().find(|e| e.event_type == CdrEventType::Reject);
    assert_eq!(
        rejected.map(|e| (e.status_code, e.reason.as_deref())),
        Some((Some(503), Some(MISSING)))
    );
    let counts = s.b2bua.new_calls();
    assert_eq!(counts.rejected(Refusal::GenerationMissing, Class::Normal), 1);
    assert_eq!(counts.accepted(Class::Normal), 0, "the call was refused, not accepted");
    assert_eq!(s.b2bua.metrics().config_generation_missing_total(), 1);
    let dialled =
        s.h.wire_entries()
            .into_iter()
            .filter(|e| e.from == s.b2bua.addr && e.raw.starts_with(b"INVITE "));
    assert_eq!(dialled.count(), 0, "no one is dialled");
    let _report = s.finish().await;
}
