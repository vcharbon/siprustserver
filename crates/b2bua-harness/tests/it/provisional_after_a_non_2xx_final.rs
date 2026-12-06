//! A 1xx to a dialled INVITE after that INVITE's non-2xx final. UDP reorders:
//! the fabric holds the callee's provisional back and the final it sent next
//! overtakes it. The final ended every early dialog of the INVITE (RFC 3261
//! §12.3, §13.2.2.3), and the INVITE client transaction in Completed hands no
//! 1xx up (§17.1.1.2), so the late 1xx reaches no rule: no early dialog on the
//! finished leg (the run's model gate holds `no-early-dialog-past-its-invite`),
//! no CDR event, no PRACK (RFC 3262 §3). Inside Timer D the 1xx matches the
//! Completed transaction; past it, none.
//!
//! bob1 rejects and the call reroutes to bob2, so bob1's finished leg stays in
//! the record while bob2 rings. The rule under watch is a service's that hides
//! every callee provisional from the caller and takes what it is owed
//! ([`b2bua_sdk::rules::absorbed_provisional_actions`]), whatever the leg's
//! state: a 1xx that reaches it shows as an early dialog and a CDR event.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallFailureResponse, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use call::CdrEventType;
use scenario_harness::{Agent, ClientInvite, Harness, ServerTxn, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::sniff;
use sip_net_testkit::SendDelay;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

const ALICE: &str = "127.0.0.1:6171";
const BOB1_PORT: u16 = 6172;
const BOB2_PORT: u16 = 6173;
const B2BUA: &str = "127.0.0.1:6174";

/// The To-tag bob1 rings under first.
const RING_TAG: &str = "ring-a";
/// The To-tag of a second early dialog bob1's INVITE forks to.
const FORK_TAG: &str = "fork-b";

/// How long the fabric holds a late provisional: past the 603 bob1 sends
/// after it, under T1.
const HELD: Duration = Duration::from_millis(300);
/// How long the fabric holds a provisional delivered past Timer D (32 s).
const HELD_PAST_TIMER_D: Duration = Duration::from_secs(33);

/// A service hiding every callee provisional from the caller.
mod hide_ringing {
    use b2bua::rules::{
        Match, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef, ServiceSeed,
        SERVICE_LAYER,
    };
    use b2bua_sdk::rules::absorbed_provisional_actions;
    use call::Direction;

    fn on_callee_provisional(ctx: &RuleContext) -> Option<RuleHandleResult> {
        Some(RuleHandleResult::new(absorbed_provisional_actions(ctx)))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "hide-callee-provisional",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::response().method("INVITE").status_class(1).direction(Direction::FromB),
            handle: on_callee_provisional,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn service_def() -> ServiceDef {
        ServiceDef { id: "hide-ringing", init, rules }
    }
}

fn bob1_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], BOB1_PORT))
}

/// The fabric holds bob1's provisionals above 100 under [`FORK_TAG`], and
/// those under [`RING_TAG`] past the first, back `held`.
fn hold_all_but_the_first_ring(held: Duration) -> SendDelay {
    let rings = AtomicUsize::new(0);
    Arc::new(move |src, _dst, raw| {
        let ringing = sniff::resp_status(raw).is_some_and(|s| (101..200).contains(&s));
        if src != bob1_addr() || !ringing {
            return None;
        }
        let late = match sniff::to_tag(raw).as_str() {
            FORK_TAG => true,
            RING_TAG => rings.fetch_add(1, Ordering::SeqCst) > 0,
            _ => false,
        };
        late.then_some(held)
    })
}

/// Routes the call to bob1 and, when that leg fails, once to bob2.
fn reroute_once() -> Arc<ScriptedDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| {
                let mut r = route_to("127.0.0.1", BOB1_PORT);
                r.callback_context = Some("reroute-once".into());
                NewCallResponse::Route(r)
            })
            .on_failure(move |req| {
                if req.failure.failed_leg_id.as_deref() == Some("b-1") {
                    let mut r = route_to("127.0.0.1", BOB2_PORT);
                    r.new_ruri = Some(format!("sip:5550100@127.0.0.1:{BOB2_PORT}"));
                    CallFailureResponse::Route(r)
                } else {
                    CallFailureResponse::Relay { label: None }
                }
            })
            .build(),
    )
}

/// alice, bob1, bob2 and the B2BUA running [`hide_ringing`], the fabric
/// holding bob1's late provisionals back `held`.
struct Scene {
    h: Harness,
    alice: Agent,
    bob1: Agent,
    bob2: Agent,
    b2bua: B2buaSut,
}

impl Scene {
    async fn new(name: &str, held: Duration) -> Scene {
        let h = Harness::with_transit_delay_and_send_delay(
            name,
            SIMULATED_TRANSIT_DELAY_MS,
            hold_all_but_the_first_ring(held),
        );
        let alice = h.agent("alice", ALICE).await;
        let bob1 = h.agent("bob1", &bob1_addr().to_string()).await;
        let bob2 = h.agent("bob2", &format!("127.0.0.1:{BOB2_PORT}")).await;
        let b2bua = B2buaSut::builder(reroute_once())
            .services(vec![hide_ringing::service_def()])
            .start(&h, "b2bua", B2BUA)
            .await;
        Scene { h, alice, bob1, bob2, b2bua }
    }

    /// alice's INVITE offering [`OFFER`], `extra` headers added, toward bob1.
    async fn dial(&self, extra: &[(&str, &str)]) -> ClientInvite {
        let mut invite = self.alice.invite(&self.bob1).with_sdp(OFFER).through(self.b2bua.addr);
        for (name, value) in extra {
            invite = invite.with_header(name, value);
        }
        invite.send().await
    }

    /// bob1 rings `uas1` under [`RING_TAG`], and the 180 lands before
    /// anything bob1 sends next.
    async fn bob1_rings_in_time(&self, uas1: &mut ServerTxn) {
        uas1.respond(180, "Ringing").with_to_tag(RING_TAG).await;
        self.h.advance(Duration::from_millis(SIMULATED_TRANSIT_DELAY_MS)).await;
    }

    /// bob1 rejects `uas1` 603 and the reroute rings bob2, whose INVITE is
    /// returned.
    async fn bob1_rejects_and_bob2_rings(&self, uas1: &mut ServerTxn) -> ServerTxn {
        uas1.respond(603, "Decline").with_to_tag(RING_TAG).await;
        self.bob1.receive("ACK").await;
        let mut uas2 = self.bob2.receive("INVITE").await;
        uas2.respond(180, "Ringing").await;
        uas2
    }

    /// bob2 answers the rerouted INVITE `uas2`, and alice hangs up.
    async fn bob2_answers_and_alice_hangs_up(&self, uas2: &mut ServerTxn, call: &mut ClientInvite) {
        uas2.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        self.bob2.receive("ACK").await;
        let mut bye = dialog.bye().await;
        self.bob2.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
    }

    /// The provisional events the call's one CDR holds for bob1's leg, once
    /// the call is over.
    async fn bob1_provisional_events(&self) -> usize {
        settle_until(|| !self.b2bua.cdr_records().is_empty()).await;
        let cdrs = self.b2bua.cdr_records();
        assert_eq!(cdrs.len(), 1, "one CDR for the call");
        cdrs[0]
            .events
            .iter()
            .filter(|e| e.event_type == CdrEventType::Provisional && e.leg_id == "b-1")
            .count()
    }

    /// The To-tags of the PRACKs the B2BUA sent bob1, first copies only.
    fn pracked_tags(&self) -> Vec<String> {
        self.h
            .wire_entries()
            .iter()
            .filter(|e| e.from == self.b2bua.addr && e.to == bob1_addr())
            .filter(|e| e.raw.starts_with(b"PRACK ") && e.reemit.is_none())
            .map(|e| sniff::to_tag(&e.raw))
            .collect()
    }

    async fn finish(self) {
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        self.h.finish().await;
    }
}

/// bob1 rings under one tag, then his INVITE forks to a second early dialog
/// whose 180 his 603 overtakes. The fork's 180 creates no dialog on the
/// finished leg and writes nothing.
#[tokio::test(start_paused = true)]
async fn a_180_under_a_new_tag_after_the_603_reaches_no_rule() {
    let s = Scene::new("fork-provisional-overtaken-by-603", HELD).await;
    let mut call = s.dial(&[]).await;
    let mut uas1 = s.bob1.receive("INVITE").await;
    s.bob1_rings_in_time(&mut uas1).await;
    uas1.respond(180, "Ringing").with_to_tag(FORK_TAG).await;
    let mut uas2 = s.bob1_rejects_and_bob2_rings(&mut uas1).await;
    s.h.advance(HELD).await;

    s.bob2_answers_and_alice_hangs_up(&mut uas2, &mut call).await;
    assert_eq!(s.bob1_provisional_events().await, 1, "bob1's CDR events: the ring in time");
    s.finish().await;
}

/// bob1 rings, then repeats his 180 under the same tag; his 603 overtakes the
/// repeat. The rejected early dialog stays ended and the repeat writes
/// nothing.
#[tokio::test(start_paused = true)]
async fn a_repeated_180_under_the_rejected_tag_reaches_no_rule() {
    let s = Scene::new("repeated-provisional-overtaken-by-603", HELD).await;
    let mut call = s.dial(&[]).await;
    let mut uas1 = s.bob1.receive("INVITE").await;
    s.bob1_rings_in_time(&mut uas1).await;
    uas1.respond(180, "Ringing").with_to_tag(RING_TAG).await;
    let mut uas2 = s.bob1_rejects_and_bob2_rings(&mut uas1).await;
    s.h.advance(HELD).await;

    s.bob2_answers_and_alice_hangs_up(&mut uas2, &mut call).await;
    assert_eq!(s.bob1_provisional_events().await, 1, "bob1's CDR events: the ring in time");
    s.finish().await;
}

/// bob1's reliable 183 is PRACKed; a reliable 180 his INVITE forked to is
/// overtaken by his 603. It owes no PRACK (RFC 3262 §3) and writes nothing:
/// bob1 sees one PRACK, the 183's.
#[tokio::test(start_paused = true)]
async fn a_reliable_180_overtaken_by_the_603_draws_no_prack() {
    let s = Scene::new("reliable-provisional-overtaken-by-603", HELD).await;
    let mut call = s.dial(&[("Supported", "100rel")]).await;
    let mut uas1 = s.bob1.receive("INVITE").await;
    uas1.respond(183, "Session Progress").with_to_tag(RING_TAG).reliable(1).await;
    s.bob1.receive("PRACK").await.respond(200, "OK").await;
    uas1.respond(180, "Ringing").with_to_tag(FORK_TAG).reliable(1).await;
    let mut uas2 = s.bob1_rejects_and_bob2_rings(&mut uas1).await;
    s.h.advance(HELD).await;

    assert!(
        s.bob1.try_receive_tolerating("PRACK", &[]).await.is_none(),
        "a reliable 1xx after its INVITE's final owes no PRACK (RFC 3262 §3)",
    );
    s.bob2_answers_and_alice_hangs_up(&mut uas2, &mut call).await;
    assert_eq!(s.pracked_tags(), vec![RING_TAG], "one PRACK, the 183's");
    assert_eq!(s.bob1_provisional_events().await, 1, "bob1's CDR events: the 183 in time");
    s.finish().await;
}

/// bob1 rings, his INVITE forks, and the fork's 180 is held past the B2BUA's
/// Timer D after bob1's 603: it matches no transaction. bob2 rings all the
/// while; the late 180 reaches no rule, and bob2 answers.
#[tokio::test(start_paused = true)]
async fn a_180_delivered_past_timer_d_after_the_603_reaches_no_rule() {
    let s = Scene::new("provisional-past-timer-d", HELD_PAST_TIMER_D).await;
    let mut call = s.dial(&[]).await;
    let mut uas1 = s.bob1.receive("INVITE").await;
    s.bob1_rings_in_time(&mut uas1).await;
    uas1.respond(180, "Ringing").with_to_tag(FORK_TAG).await;
    let mut uas2 = s.bob1_rejects_and_bob2_rings(&mut uas1).await;
    s.h.advance(Duration::from_millis(32_500)).await;
    s.h.advance(Duration::from_secs(1)).await;

    s.bob2_answers_and_alice_hangs_up(&mut uas2, &mut call).await;
    assert_eq!(s.bob1_provisional_events().await, 1, "bob1's CDR events: the ring in time");
    s.finish().await;
}
