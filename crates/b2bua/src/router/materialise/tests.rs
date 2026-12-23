//! One test per disposition of [`materialise`], driven directly over a fully
//! wired core (real router, store, timer driver and transaction layer on a
//! simulated fabric) so the post-materialise list runs for real. Each test
//! holds the per-call lock across the call, as every caller does.

use call::{Call, CallModelState, LegState, RequestOrigin, RequestRecord};
use call::{TimerEntry, TimerKey, TimerType};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::{materialise, Materialised, Origin, Reason};
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::repl::ReplicatingCallStore;
use crate::router::test_support::{
    answered, heard, invite, node, node_on, put_body, src, NODE_SIP_ADDR,
};
use crate::store::{CallStore, PartitionRole, PutOpts};

const PRI: PartitionRole = PartitionRole::Primary;
const BAK: PartitionRole = PartitionRole::Backup;

/// A call `pri` owns and `bak` backs up, in `state`, carrying one future-dated
/// keepalive so the timer re-arm does real work without firing.
fn call_in(pri: &str, bak: &str, cid: &str, state: CallModelState, clock: &Clock) -> Call {
    let config = B2buaConfig { self_ordinal: pri.into(), ..Default::default() };
    let mut call = build_initial_call(
        &invite(pri, bak, cid),
        src(),
        &config,
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    call.state = state;
    if state != CallModelState::Active {
        // A synthetic terminal states its cause as every live path does.
        call::helpers::record_termination(&mut call, 0, call::TerminationCause::Supervisor, None);
    }
    call.timers.push(TimerEntry {
        key: TimerKey::call(TimerType::Keepalive),
        generation: 1,
        fire_at: clock.now_ms() + 300_000,
    });
    call
}

/// Seed `call` into `(role, primary)` of the replicating store.
async fn put(store: &ReplicatingCallStore, role: PartitionRole, primary: &str, call: &Call) {
    let body = crate::store::envelope::placed_body(call).unwrap();
    let gen = crate::router::topology_cookie::placement(call).map_or(1, |t| t.gen);
    store
        .put_call(role, primary, &call.call_ref, body, &[], 60_000, gen, 0, &PutOpts::default())
        .await
        .unwrap();
}

/// The `Served` call of a disposition, or the disposition it was instead.
fn served(d: Materialised) -> Call {
    match d {
        Materialised::Served { call, .. } => call,
        other => panic!("expected Served, got {other:?}"),
    }
}

/// The `Resident` call of a disposition, or the disposition it was instead.
fn resident(d: Materialised) -> Call {
    match d {
        Materialised::Resident(c) => c,
        other => panic!("expected Resident, got {other:?}"),
    }
}

/// The value `e`'s `totals` field carries for `counter` (`0` when absent): the
/// field is the `name=n` run a `Tally` renders.
fn tallied(e: &observe_testkit::CapturedEvent, counter: &str) -> u64 {
    e.fields
        .iter()
        .find(|(n, _)| n == "totals")
        .map(|(_, v)| v.as_str())
        .unwrap_or_default()
        .split_whitespace()
        .find_map(|pair| pair.strip_prefix(counter)?.strip_prefix('=')?.parse().ok())
        .unwrap_or(0)
}

/// The rising edge of the one takeover episode the log carries, keyed by `peer`.
fn takeover_rising(
    log: &observe_testkit::TestLogHandle,
    peer: &str,
) -> observe_testkit::CapturedEvent {
    let events = log.matching("acting-backup takeover");
    let rising: Vec<_> = events
        .iter()
        .filter(|e| e.fields.iter().any(|(n, v)| n == "edge" && v == "rising"))
        .cloned()
        .collect();
    assert_eq!(rising.len(), 1, "one takeover episode opens: {:?}", log.lines());
    assert!(
        rising[0].fields.iter().any(|(n, v)| n == "peer" && v == peer),
        "the episode is keyed by the dead peer: {}",
        rising[0].line()
    );
    rising[0].clone()
}

// ---------------------------------------------------------------------------
// Takeover
// ---------------------------------------------------------------------------

/// A takeover serving a call whose record holds a CANCEL sent toward the
/// callee, its image unreadable, rebuilds it from the dialled INVITE and
/// counts it once.
#[tokio::test(start_paused = true)]
async fn a_takeover_counts_the_held_cancel_it_rebuilds() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let mut call = call_in("w0", "w1", "cid-cancel", CallModelState::Active, &n.clock);
    let mut leg = call::testkit::dialled_leg("b-1", "btag");
    let dialled = invite("w0", "w1", "cid-dialled");
    call::testkit::dial_with(
        &mut leg,
        call::SentRequest {
            branch: dialled.top_via().branch().unwrap_or_default().to_string(),
            image: dialled.image().to_vec(),
            destination: call::HostPort { host: "10.0.0.2".into(), port: 5070 },
        },
    );
    call::helpers::add_b_leg(&mut call, leg);
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(b"not a CANCEL".to_vec()));
    let r = call.call_ref.clone();
    put(&n.store, BAK, "w0", &call).await;

    let _guard = ctx.state.lock(&r).await;
    served(materialise(ctx, &r, Origin::Takeover).await);
    assert_eq!(n.metrics.held_cancels_rebuilt_total(), 1, "the rebuilt CANCEL is counted");
}

/// A `bak:` replica is served once — inserted, timers re-armed, marked,
/// counted and logged — and found resident on the next call, which re-arms
/// nothing.
#[tokio::test(start_paused = true)]
async fn takeover_serves_a_backup_replica_once_then_finds_it_resident() {
    let (_capture, log) = observe_testkit::test_buffer();
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let call = call_in("w0", "w1", "cid-served", CallModelState::Active, &n.clock);
    let r = call.call_ref.clone();
    put(&n.store, BAK, "w0", &call).await;

    let _guard = ctx.state.lock(&r).await;
    let live = served(materialise(ctx, &r, Origin::Takeover).await);
    assert_eq!(live.call_ref, r);
    assert!(ctx.state.is_takeover(&r), "the copy is marked for self-release");
    assert!(ctx.state.peek(&r).is_some(), "the copy is live");
    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 1);
    assert_eq!(n.metrics.repl_takeover_refused_terminated_total(), 0);
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.timer_queue_len(), 1, "the replicated keepalive is re-armed here");
    assert_eq!(tallied(&takeover_rising(&log, "w0"), "hydrated"), 1);

    let again = resident(materialise(ctx, &r, Origin::Takeover).await);
    assert_eq!(again.call_ref, r);
    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 1, "a resident copy is no hydration");
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.timer_queue_len(), 1, "a resident copy re-arms nothing");
}

/// A copy acting on a call another node created mints its legs from a
/// leg-id space of its own: while two copies act at once, as in a split,
/// they never mint one id for two legs (ADR-0055 §7). The creating node's
/// space is the call's from its birth.
#[tokio::test(start_paused = true)]
async fn a_takeover_copy_mints_leg_ids_the_creating_node_never_mints() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let call = call_in("w0", "w1", "cid-leg-space", CallModelState::Active, &n.clock);
    let r = call.call_ref.clone();
    put(&n.store, BAK, "w0", &call).await;

    let _guard = ctx.state.lock(&r).await;
    let copy = served(materialise(ctx, &r, Origin::Takeover).await);
    let (theirs, ours) = (call::helpers::next_b_leg_id(&call), call::helpers::next_b_leg_id(&copy));
    assert_eq!(theirs, "b-1", "the creating node's space");
    assert_ne!(ours, theirs, "the copy mints from a space of its own");
}

/// A `Terminated` replica — the image of a call that already ended — is
/// refused, counted, logged and left in place for its primary; a `Terminating`
/// one still owes the teardown's end and is served (D1).
#[tokio::test(start_paused = true)]
async fn takeover_refuses_a_terminated_replica_and_serves_a_terminating_one() {
    let (_capture, log) = observe_testkit::test_buffer();
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let ended = call_in("w0", "w1", "cid-ended", CallModelState::Terminated, &n.clock);
    let r_ended = ended.call_ref.clone();
    put(&n.store, BAK, "w0", &ended).await;

    let _guard = ctx.state.lock(&r_ended).await;
    assert!(matches!(
        materialise(ctx, &r_ended, Origin::Takeover).await,
        Materialised::Refused(Reason::Terminated)
    ));
    assert_eq!(n.metrics.repl_takeover_refused_terminated_total(), 1);
    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 0);
    assert!(ctx.state.peek(&r_ended).is_none(), "nothing went live");
    assert!(!ctx.state.is_takeover(&r_ended), "nothing was marked");
    assert!(
        n.store.get_call(BAK, "w0", &r_ended).await.unwrap().is_some(),
        "the replica stays for the primary to meet or reclaim"
    );
    assert_eq!(tallied(&takeover_rising(&log, "w0"), "refused_terminated"), 1);
    drop(_guard);

    let dying = call_in("w0", "w1", "cid-dying", CallModelState::Terminating, &n.clock);
    let r_dying = dying.call_ref.clone();
    put(&n.store, BAK, "w0", &dying).await;
    let _guard = ctx.state.lock(&r_dying).await;
    let live = served(materialise(ctx, &r_dying, Origin::Takeover).await);
    assert_eq!(live.state, CallModelState::Terminating);
    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 1);
    assert_eq!(n.metrics.repl_takeover_refused_terminated_total(), 1, "no second refusal");
}

/// Every takeover miss is typed: a ref this node is primary for, a ref with no
/// replica, a body that does not decode. None counts as anything.
#[tokio::test(start_paused = true)]
async fn takeover_misses_are_typed() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();

    let own = call_in("w1", "w0", "cid-own", CallModelState::Active, &n.clock);
    put(&n.store, PRI, "w1", &own).await;
    assert!(matches!(
        materialise(ctx, &own.call_ref, Origin::Takeover).await,
        Materialised::Refused(Reason::NotBackupRole)
    ));

    assert!(matches!(
        materialise(ctx, "w0|nobody|t", Origin::Takeover).await,
        Materialised::Refused(Reason::NoReplica)
    ));

    n.store
        .put_call(
            BAK,
            "w0",
            "w0|garbage|t",
            vec![0xAB, 0xCD],
            &[],
            60_000,
            1,
            0,
            &PutOpts::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        materialise(ctx, "w0|garbage|t", Origin::Takeover).await,
        Materialised::Refused(Reason::Decode)
    ));

    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 0);
    assert_eq!(n.metrics.repl_takeover_refused_terminated_total(), 0);
    assert_eq!(ctx.state.active_count(), 0);
}

// ---------------------------------------------------------------------------
// Reclaim
// ---------------------------------------------------------------------------

/// A `pri:` body is served once — inserted, timers re-armed, counted, its
/// straggler line written — with no takeover mark, and found resident next.
#[tokio::test(start_paused = true)]
async fn reclaim_serves_an_own_replica_once_then_finds_it_resident() {
    let (_capture, log) = observe_testkit::test_buffer();
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let call = call_in("w1", "w0", "cid-reclaim", CallModelState::Active, &n.clock);
    let r = call.call_ref.clone();
    put(&n.store, PRI, "w1", &call).await;

    let _guard = ctx.state.lock(&r).await;
    let live = served(materialise(ctx, &r, Origin::Reclaim).await);
    assert_eq!(live.call_ref, r);
    assert!(!ctx.state.is_takeover(&r), "an own call is no takeover copy");
    assert!(ctx.state.peek(&r).is_some(), "the call is live");
    assert_eq!(n.metrics.repl_reclaimed_total(), 1);
    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 0);
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.timer_queue_len(), 1, "the replicated keepalive is re-armed here");
    assert_eq!(log.matching("straggler reclaim").len(), 1, "{:?}", log.lines());

    let again = resident(materialise(ctx, &r, Origin::Reclaim).await);
    assert_eq!(again.call_ref, r);
    assert_eq!(n.metrics.repl_reclaimed_total(), 1, "a resident call is no reclaim");
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.timer_queue_len(), 1, "a resident call re-arms nothing");
}

/// A parking reclaim makes a `pri:` body resident with nothing armed, and a
/// second parking pass — another peer's bootstrap, or the same one completing
/// twice — leaves it parked; a message reaching it arms it (ADR-0055 §8).
#[tokio::test(start_paused = true)]
async fn a_parked_call_stays_unarmed_across_a_second_pass_and_a_message_arms_it() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let call = call_in("w1", "w0", "cid-parked", CallModelState::Active, &n.clock);
    let r = call.call_ref.clone();
    put(&n.store, PRI, "w1", &call).await;

    let _guard = ctx.state.lock(&r).await;
    let parked = materialise(ctx, &r, Origin::Park).await;
    assert!(matches!(parked, Materialised::Parked(_)), "parked: {parked:?}");
    let again = materialise(ctx, &r, Origin::Park).await;
    assert!(matches!(again, Materialised::Resident(_)), "a second pass: {again:?}");
    assert!(ctx.state.is_parked(&r), "still parked after a second pass");
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.timer_queue_len(), 0, "a parked call arms nothing");

    let armed = served(materialise(ctx, &r, Origin::Takeover).await);
    assert_eq!(armed.call_ref, r);
    assert!(!ctx.state.is_parked(&r), "a message's turn arms the parked call");
    sip_clock::testkit::settle().await;
    assert_eq!(n.metrics.timer_queue_len(), 1, "its keepalive is armed");
}

/// A terminal `pri:` body is a backup's deferred terminal (ADR-0020 X3): it is
/// discharged through the funnel — one CDR, the body gone from the live map —
/// never re-served. `Terminating` is forced terminal and discharged too.
#[tokio::test(start_paused = true)]
async fn reclaim_discharges_a_terminal_body_instead_of_serving_it() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let ended = call_in("w1", "w0", "cid-ended", CallModelState::Terminated, &n.clock);
    let r_ended = ended.call_ref.clone();
    put(&n.store, PRI, "w1", &ended).await;

    let _guard = ctx.state.lock(&r_ended).await;
    assert!(matches!(
        materialise(ctx, &r_ended, Origin::Reclaim).await,
        Materialised::Refused(Reason::Terminated)
    ));
    sip_clock::testkit::settle().await;
    assert!(ctx.state.peek(&r_ended).is_none(), "the discharged body is not live");
    assert_eq!(n.cdr.snapshot().len(), 1, "the deferred terminal's CDR is written here");
    assert_eq!(n.metrics.repl_reclaimed_total(), 0, "a discharge is no re-serve");
    drop(_guard);

    let dying = call_in("w1", "w0", "cid-dying", CallModelState::Terminating, &n.clock);
    let r_dying = dying.call_ref.clone();
    put(&n.store, PRI, "w1", &dying).await;
    let _guard = ctx.state.lock(&r_dying).await;
    assert!(matches!(
        materialise(ctx, &r_dying, Origin::Reclaim).await,
        Materialised::Refused(Reason::Terminated)
    ));
    sip_clock::testkit::settle().await;
    assert!(ctx.state.peek(&r_dying).is_none(), "the forced-terminal body is not live");
    assert_eq!(n.cdr.snapshot().len(), 2, "a Terminating deferral is completed and billed");
    assert_eq!(ctx.state.active_count(), 0);
}

/// A reclaimed ending body still owing answers — a request a service held on
/// the caller's dialog, a request relayed toward her — is discharged with
/// nothing on the wire: it sends only what this worker composed and may not have
/// sent (ADR-0022 X5), and no turn composed an answer to either.
#[tokio::test(start_paused = true)]
async fn a_reclaimed_ending_body_owing_answers_is_discharged_off_the_wire() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let ctx = n.core.router_ctx();
    let mut ending = call_in("w1", "w0", "cid-owing", CallModelState::Terminating, &n.clock);
    *ending.a_leg.invite_final_sent_mut() = Some(200);
    call::testkit::stage_leg(&mut ending.a_leg, LegState::Confirmed);
    let dialog = ending.a_leg.dialogs.confirmed().map(call::Dialog::id).expect("her dialog");
    ending.a_leg.own_tag = Some(dialog.our_tag.clone());
    // Each record rebuilds the answer its sender is owed, toward the caller.
    let received = RequestRecord {
        source_vias: vec![format!("SIP/2.0/UDP {};branch=z9hG4bK-owed", src())],
        source_call_id: ending.a_leg.call_id.clone(),
        source_from: "<sip:alice@example.com>;tag=alicetag".into(),
        source_to: format!("<sip:bob@example.com>;tag={}", dialog.our_tag),
        ..RequestRecord::relayed("INFO", 0, 2)
    };
    let held = RequestRecord { origin: RequestOrigin::Held, ..received.clone() };
    let relayed = RequestRecord { outbound_cseq: 3, inbound_cseq: 7, ..received };
    call::helpers::add_record(&mut ending, "a", &dialog, held);
    call::helpers::add_record(&mut ending, "a", &dialog, relayed);
    let r = ending.call_ref.clone();
    put(&n.store, PRI, "w1", &ending).await;

    let _guard = ctx.state.lock(&r).await;
    assert!(matches!(
        materialise(ctx, &r, Origin::Reclaim).await,
        Materialised::Refused(Reason::Terminated)
    ));
    let mut heard = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
    while let Ok(Some(p)) = tokio::time::timeout_at(deadline, caller.recv()).await {
        heard.push(String::from_utf8_lossy(&p.raw).lines().next().unwrap_or_default().to_string());
    }
    assert!(heard.is_empty(), "nothing on the wire: {heard:?}");
    assert!(ctx.state.peek(&r).is_none(), "the discharged body is not live");
    assert_eq!(n.cdr.snapshot().len(), 1, "the ending body is billed once");
}

/// A body whose record does not rebuild its caller's INVITE is unrecoverable
/// (ADR-0052 §11), as a takeover copy and as a reclaim: discharged — one CDR,
/// counted, nothing re-armed — and never served.
#[tokio::test(start_paused = true)]
async fn a_body_whose_caller_invite_does_not_rebuild_is_discharged_not_served() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();
    let unrebuildable = |mut call: Call| {
        call.a_leg_invite.headers.clear();
        call
    };
    let theirs = unrebuildable(call_in("w0", "w1", "cid-taken", CallModelState::Active, &n.clock));
    let ours =
        unrebuildable(call_in("w1", "w0", "cid-reclaimed", CallModelState::Active, &n.clock));
    put(&n.store, BAK, "w0", &theirs).await;
    put(&n.store, PRI, "w1", &ours).await;

    for (call, origin) in [(&theirs, Origin::Takeover), (&ours, Origin::Reclaim)] {
        let _guard = ctx.state.lock(&call.call_ref).await;
        let disposition = materialise(ctx, &call.call_ref, origin).await;
        assert!(
            matches!(disposition, Materialised::Refused(Reason::Unrecoverable)),
            "{origin:?}: {disposition:?}"
        );
        sip_clock::testkit::settle().await;
        assert!(ctx.state.peek(&call.call_ref).is_none(), "{origin:?}: the body is not live");
    }
    assert_eq!(n.cdr.snapshot().len(), 2, "each discharged call writes its CDR");
    assert_eq!(n.metrics.unrecoverable_calls_total(), 2);
    assert_eq!(n.metrics.repl_takeover_hydrated_total(), 0, "no copy is served");
    assert_eq!(n.metrics.repl_reclaimed_total(), 0, "no call is re-served");
    assert_eq!(n.metrics.timer_queue_len(), 0, "nothing is re-armed");
    assert_eq!(ctx.state.active_count(), 0);
}

/// A body holding a stored image that does not read is unrecoverable: a takeover
/// discharges it, one CDR and counted, and nothing reaches the parties, since
/// the record may be behind the wire. A body whose images all read is served.
#[tokio::test(start_paused = true)]
async fn a_body_holding_an_unreadable_image_is_discharged_with_nothing_sent() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let ctx = n.core.router_ctx();
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("the caller");
    let callee: std::net::SocketAddr = "192.0.2.77:5070".parse().expect("the callee");
    let callee = net.bind_udp(BindUdpOpts::new(callee, 64)).await.expect("the callee");

    let holding = |cid: &str, image: Vec<u8>| {
        let mut call = call_in("w0", "w1", cid, CallModelState::Active, &n.clock);
        let sent = call::SentRequest {
            branch: format!("z9hG4bK-{cid}"),
            image,
            destination: call::HostPort { host: "192.0.2.77".into(), port: 5070 },
        };
        let mut leg = call::testkit::dialled_leg("b-1", "own");
        leg.invite = Some(RequestRecord::dialled(1, Some(sent), call::OutboundInvite::new("t", 0)));
        call::helpers::add_b_leg(&mut call, leg);
        call
    };
    let damaged = holding("cid-damaged", b"\xffnot a message".to_vec());
    let readable = invite("w0", "w1", "cid-readable").image().to_vec();
    let sound = holding("cid-sound", readable);
    put(&n.store, BAK, "w0", &damaged).await;
    put(&n.store, BAK, "w0", &sound).await;

    let disposition = {
        let _guard = ctx.state.lock(&damaged.call_ref).await;
        materialise(ctx, &damaged.call_ref, Origin::Takeover).await
    };
    assert!(matches!(disposition, Materialised::Refused(Reason::Unrecoverable)), "{disposition:?}");
    sip_clock::testkit::settle().await;
    assert!(ctx.state.peek(&damaged.call_ref).is_none(), "the body is not live");
    assert_eq!(n.cdr.snapshot().len(), 1, "the discharge writes the call's CDR");
    assert_eq!(n.metrics.unrecoverable_calls_total(), 1);
    assert_eq!(n.metrics.timer_queue_len(), 0, "nothing is re-armed");
    tokio::time::advance(std::time::Duration::from_millis(50)).await;
    sip_clock::testkit::settle().await;
    assert!(caller.try_recv().is_none(), "nothing reaches the caller");
    assert!(callee.try_recv().is_none(), "nothing reaches the callee");

    let _guard = ctx.state.lock(&sound.call_ref).await;
    let live = served(materialise(ctx, &sound.call_ref, Origin::Takeover).await);
    assert_eq!(live.call_ref, sound.call_ref, "a body whose images read is served");
    assert_eq!(n.metrics.unrecoverable_calls_total(), 1);
}

/// `call` keeps `image`, its answer `status` to the caller's `method` request
/// on the branch `z9hG4bK-<method>`, until `until_ms`.
fn keeps(call: &mut Call, (method, status): (&str, u16), image: Vec<u8>, until_ms: i64) {
    let to = (src().ip().to_string(), src().port());
    let repeated = call::Repeated::response(method, status);
    call.answered.push(call::AnsweredRequest {
        method: method.into(),
        branch: format!("z9hG4bK-{method}"),
        response: Some(call::RetainedEmission::on_trigger(image, to, repeated)),
        until_ms,
    });
}

/// The answer `status` to the request numbered 2 of the caller of an
/// [`answered`] call, on the branch [`keeps`] names.
fn answer_of(call: &Call, (method, status): (&str, u16)) -> Vec<u8> {
    let image = format!(
        "SIP/2.0 {status} Kept\r\nVia: SIP/2.0/UDP {};branch=z9hG4bK-{method}\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\nTo: <sip:bob@example.com>;tag=b2b-tag\r\n\
         Call-ID: {}\r\nCSeq: 2 {method}\r\nContent-Length: 0\r\n\r\n",
        src(),
        call.a_leg.call_id
    );
    image.into_bytes()
}

/// The caller's re-INVITE numbered 2 on `call`'s dialog, on the branch
/// [`keeps`] names.
fn her_reinvite(call: &Call) -> String {
    format!(
        "INVITE sip:b2bua@127.0.0.2:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {};branch=z9hG4bK-INVITE\r\nMax-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\nTo: <sip:bob@example.com>;tag=b2b-tag\r\n\
         Call-ID: {}\r\nCSeq: 2 INVITE\r\nContact: <sip:alice@10.0.0.9:5060>\r\n\
         Content-Length: 0\r\n\r\n",
        src(),
        call.a_leg.call_id
    )
}

/// The caller's dialog awaits the ACK of the refusal of her INVITE numbered 2.
fn awaits_her_ack(call: &mut Call, timer_h_at_ms: i64) {
    let dialog = call.a_leg.dialogs.confirmed_mut().expect("the caller's dialog");
    dialog.refused_invite = Some(call::model::RefusedInvite { cseq: 2, timer_h_at_ms });
}

/// An image no seed reads costs a live call nothing: a final whose Completed
/// state ended holds no seed, and a re-INVITE's refusal that does not read
/// back names none, its ACK awaited or not, so a takeover serves the call.
#[tokio::test(start_paused = true)]
async fn an_unreadable_image_no_seed_names_does_not_discharge_the_call() {
    for awaited in [false, true] {
        let n = node("w1").await;
        let ctx = n.core.router_ctx();
        let mut call = answered("w0", "w1", "cid-stale");
        let now_ms = n.clock.now_ms();
        keeps(&mut call, ("INFO", 200), b"\xffnot a message".to_vec(), now_ms - 1);
        keeps(&mut call, ("INVITE", 488), b"\xffnot a message".to_vec(), now_ms + 10_000);
        if awaited {
            awaits_her_ack(&mut call, now_ms + 10_000);
        }
        put(&n.store, BAK, "w0", &call).await;

        let _guard = ctx.state.lock(&call.call_ref).await;
        served(materialise(ctx, &call.call_ref, Origin::Takeover).await);
        assert_eq!(n.metrics.unrecoverable_calls_total(), 0, "awaited: {awaited}");
    }
}

/// A takeover sends the final its record keeps of a non-INVITE request, and
/// the one it keeps of a refused re-INVITE only while the record awaits its
/// ACK (RFC 3261 §17.2.1): past that ACK only a copy of the re-INVITE draws it.
#[tokio::test(start_paused = true)]
async fn a_takeover_sends_a_reinvites_refusal_while_its_ack_is_awaited() {
    for awaited in [false, true] {
        let net = SimulatedSignalingNetwork::new(1);
        let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
        let ctx = n.core.router_ctx();
        let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("the caller");
        let mut call = answered("w0", "w1", "cid-kept");
        let until_ms = n.clock.now_ms() + 32_000;
        for kept in [("INVITE", 488), ("INFO", 200)] {
            let image = answer_of(&call, kept);
            keeps(&mut call, kept, image, until_ms);
        }
        if awaited {
            awaits_her_ack(&mut call, until_ms);
        }
        put(&n.store, BAK, "w0", &call).await;

        let guard = ctx.state.lock(&call.call_ref).await;
        served(materialise(ctx, &call.call_ref, Origin::Takeover).await);
        drop(guard);
        let mut finals = heard(&*caller, std::time::Duration::from_secs(5)).await;
        finals.sort();
        finals.dedup();
        let info = "SIP/2.0 200 Kept".to_string();
        let owed = awaited.then(|| "SIP/2.0 488 Kept".to_string());
        assert_eq!(finals, std::iter::once(info).chain(owed).collect::<Vec<_>>());
    }
}

/// `call` keeps `status`, its refusal of the re-INVITE numbered `cseq` that
/// `to` sent on the dialog of tags (`ours`, `peers`), until `until_ms`.
fn keeps_refusal(
    call: &mut Call,
    (ours, peers): (&str, &str),
    (cseq, status): (u32, u16),
    to: std::net::SocketAddr,
    until_ms: i64,
) {
    let branch = format!("z9hG4bK-{peers}-{cseq}");
    let image = format!(
        "SIP/2.0 {status} Kept\r\nVia: SIP/2.0/UDP {to};branch={branch}\r\n\
         From: <sip:peer@example.com>;tag={peers}\r\nTo: <sip:b2bua@example.com>;tag={ours}\r\n\
         Call-ID: {peers}@example.com\r\nCSeq: {cseq} INVITE\r\nContent-Length: 0\r\n\r\n",
    );
    let repeated = call::Repeated::response("INVITE", status);
    let to = (to.ip().to_string(), to.port());
    let response = call::RetainedEmission::on_trigger(image.into_bytes(), to, repeated);
    call.answered.push(call::AnsweredRequest {
        method: "INVITE".into(),
        branch,
        response: Some(response),
        until_ms,
    });
}

/// Of two refusals to one party's re-INVITEs, a takeover sends the one whose
/// ACK its dialog awaits, by its CSeq number (RFC 3261 §17.2.1).
#[tokio::test(start_paused = true)]
async fn a_takeover_sends_the_refusal_of_the_number_whose_ack_is_awaited() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let ctx = n.core.router_ctx();
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("the caller");
    let mut call = answered("w0", "w1", "cid-two-rounds");
    let until_ms = n.clock.now_ms() + 32_000;
    for refusal in [(2, 488), (3, 486)] {
        keeps_refusal(&mut call, ("b2b-tag", "alicetag"), refusal, src(), until_ms);
    }
    let dialog = call.a_leg.dialogs.confirmed_mut().expect("the caller's dialog");
    dialog.refused_invite = Some(call::model::RefusedInvite { cseq: 3, timer_h_at_ms: until_ms });
    put(&n.store, BAK, "w0", &call).await;

    let guard = ctx.state.lock(&call.call_ref).await;
    served(materialise(ctx, &call.call_ref, Origin::Takeover).await);
    drop(guard);
    let mut finals = heard(&*caller, std::time::Duration::from_secs(5)).await;
    finals.dedup();
    assert_eq!(finals, ["SIP/2.0 486 Kept"]);
}

/// Of two refusals at one CSeq number, one on each party's dialog, a takeover
/// sends the one whose ACK its own dialog awaits, by its tags.
#[tokio::test(start_paused = true)]
async fn a_takeover_sends_the_refusal_of_the_dialog_whose_ack_is_awaited() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let ctx = n.core.router_ctx();
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("the caller");
    let at: std::net::SocketAddr = "192.0.2.77:5070".parse().expect("the callee");
    let callee = net.bind_udp(BindUdpOpts::new(at, 64)).await.expect("the callee");
    let mut call = answered("w0", "w1", "cid-two-dialogs");
    let until_ms = n.clock.now_ms() + 32_000;
    keeps_refusal(&mut call, ("b2b-tag", "alicetag"), (2, 488), src(), until_ms);
    keeps_refusal(&mut call, ("own", "bobtag"), (2, 486), at, until_ms);
    let mut leg = call::testkit::dialled_leg("b-1", "own");
    call::testkit::stage_leg(&mut leg, LegState::Confirmed);
    let dialog = leg.dialogs.confirmed_mut().expect("the callee's dialog");
    (dialog.our_tag, dialog.peer_tag) = ("own".into(), "bobtag".into());
    dialog.refused_invite = Some(call::model::RefusedInvite { cseq: 2, timer_h_at_ms: until_ms });
    call::helpers::add_b_leg(&mut call, leg);
    put(&n.store, BAK, "w0", &call).await;

    let guard = ctx.state.lock(&call.call_ref).await;
    served(materialise(ctx, &call.call_ref, Origin::Takeover).await);
    drop(guard);
    let mut finals = heard(&*callee, std::time::Duration::from_secs(5)).await;
    finals.dedup();
    assert_eq!(finals, ["SIP/2.0 486 Kept"]);
    assert!(caller.try_recv().is_none(), "the caller ACKed hers");
}

/// A copy of a refused re-INVITE whose refusal does not read back is left
/// unanswered and relayed to no one, and the call goes on: her Timer B ends
/// the re-INVITE alone (RFC 3261 §17.1.1.2).
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_reinvite_whose_refusal_does_not_read_back_draws_nothing() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("the caller");
    let mut call = answered("w0", "w1", "cid-unread");
    keeps(&mut call, ("INVITE", 488), b"\xffnot a message".to_vec(), n.clock.now_ms() + 32_000);
    put_body(&n.store, BAK, "w0", &call).await;

    let copy = her_reinvite(&call);
    for _ in 0..2 {
        caller.send_to(copy.as_bytes(), NODE_SIP_ADDR.into()).await.expect("the copy leaves");
        let drawn = heard(&*caller, std::time::Duration::from_secs(2)).await;
        assert_eq!(drawn, Vec::<String>::new());
    }
    assert!(n.metrics.repl_takeover_hydrated_total() > 0, "the copy reached the call");
    let kept = n.store.get_call(BAK, "w0", &call.call_ref).await.expect("the store answers");
    assert!(kept.is_some(), "the call goes on");
}

/// A copy of a re-INVITE the record holds accepted, its 2xx still un-ACKed,
/// draws that 2xx (RFC 6026 §7.1) and leaves its transaction standing, so this
/// node keeps the call and repeats the 2xx when it is due (RFC 3261 §13.3.1.4).
#[tokio::test(start_paused = true)]
async fn a_copy_of_an_accepted_reinvite_draws_its_unacked_2xx() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w1", |_| {}, Vec::new()).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.expect("the caller");
    let mut call = answered("w0", "w1", "cid-accepted");
    let (now_ms, accepted) = (n.clock.now_ms(), answer_of(&call, ("INVITE", 200)));
    call.answered.push(call::AnsweredRequest::new("INVITE", "z9hG4bK-INVITE", None, now_ms));
    let (emission, _) = call::RetainedEmission::paced(
        accepted,
        (src().ip().to_string(), src().port()),
        sip_retransmit::Class::Final2xx,
        call::Repeated::response("INVITE", 200),
    );
    let dialog = call.a_leg.dialogs.confirmed_mut().expect("the caller's dialog");
    dialog.peer_cseq = Some(2);
    let unacked = call::Unacked2xx { dialog_tag: "b2b-tag".into(), cseq: 2, emission };
    call::helpers::hold_answered_2xx(dialog, 2, unacked);
    let owed =
        call::Obligation::AckOf2xx { leg: "a".into(), dialog_tag: "b2b-tag".into(), cseq: 2 };
    for (timer, due_ms) in [(call::TimerType::Rung, 3_000), (call::TimerType::RepeatGiveUp, 32_000)]
    {
        let key = call::TimerKey::obligation(timer, owed.clone());
        call::helpers::arm_timer(&mut call, key, now_ms + due_ms);
    }
    put_body(&n.store, BAK, "w0", &call).await;

    caller.send_to(her_reinvite(&call).as_bytes(), NODE_SIP_ADDR.into()).await.expect("it leaves");
    for drawn_by in ["the copy", "the repeat due"] {
        let drawn = heard(&*caller, std::time::Duration::from_secs(2)).await;
        assert_eq!(drawn, ["SIP/2.0 200 Kept"], "{drawn_by}");
    }
}

/// Every reclaim miss is typed: a ref this node backs up, a ref with no body.
#[tokio::test(start_paused = true)]
async fn reclaim_misses_are_typed() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx();

    let theirs = call_in("w0", "w1", "cid-theirs", CallModelState::Active, &n.clock);
    put(&n.store, BAK, "w0", &theirs).await;
    assert!(matches!(
        materialise(ctx, &theirs.call_ref, Origin::Reclaim).await,
        Materialised::Refused(Reason::NotPrimaryRole)
    ));

    assert!(matches!(
        materialise(ctx, "w1|nobody|t", Origin::Reclaim).await,
        Materialised::Refused(Reason::NoReplica)
    ));

    assert_eq!(n.metrics.repl_reclaimed_total(), 0);
    assert_eq!(ctx.state.active_count(), 0);
}
