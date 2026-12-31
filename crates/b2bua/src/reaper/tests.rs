use super::*;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::router::test_support;
use sip_ids::TurnIds;

/// The outcomes of the verdicts sent so far.
fn outcomes(rx: &mut mpsc::UnboundedReceiver<CallEvent>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(CallEvent::InternalEvent { outcome, .. }) = rx.try_recv() {
        out.push(outcome);
    }
    out
}

/// A call flooded past its dispatch overflow is condemned once however
/// many refusals report it, then swept every pass on its own ladder — the
/// in-flight body aborted, then the discharge — while it stays resident
/// and Active.
#[tokio::test]
async fn an_overflowing_call_is_condemned_once_and_swept_until_gone() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let metrics = B2buaMetrics::new();
    let reaper = Reaper::new(true, 1, 3_600_000, tx, metrics.clone());
    let state = CallState::new("w0", metrics.clone());
    let src = "10.0.0.9:5060".parse().unwrap();
    let invite = test_support::invite("w0", "w1", "flood");
    let call_ref = state.create_placed(build_initial_call(
        &invite,
        src,
        &B2buaConfig::default(),
        &mut sip_ids::TurnIds::fixed(1),
        0,
    ));
    let in_flight = InFlight::default();

    reaper.on_overflow_ceiling(&call_ref);
    reaper.on_overflow_ceiling(&call_ref);
    assert_eq!(outcomes(&mut rx), vec![OUTCOME_OVERFLOW], "one verdict per condemned call");

    for _ in 0..5 {
        reaper.maybe_sweep(&state, &in_flight, 0);
    }
    assert_eq!(
        outcomes(&mut rx),
        vec![
            OUTCOME_OVERFLOW,
            OUTCOME_OVERFLOW,
            OUTCOME_OVERFLOW,
            OUTCOME_OVERFLOW,
            OUTCOME_DISCHARGE
        ]
    );

    state.remove(&call_ref);
    reaper.maybe_sweep(&state, &in_flight, 0);
    assert!(outcomes(&mut rx).is_empty(), "a gone call is no longer swept");
    reaper.on_overflow_ceiling(&call_ref);
    assert_eq!(outcomes(&mut rx), vec![OUTCOME_OVERFLOW], "its condemnation was pruned");
}

#[test]
fn verdict_confirm_matrix() {
    // Stale verdict: applies only on an exact stamp match.
    assert!(verdict_confirmed(OUTCOME_STALE, Some(5), Some(5)));
    assert!(!verdict_confirmed(OUTCOME_STALE, Some(5), Some(9)), "touched since the sweep");
    assert!(!verdict_confirmed(OUTCOME_STALE, Some(5), None), "released — never resurrect");
    assert!(!verdict_confirmed(OUTCOME_STALE, None, Some(5)), "malformed verdict");
    // Failure-hook verdicts: apply iff the call is still resident.
    assert!(verdict_confirmed(OUTCOME_FATAL, None, Some(5)));
    assert!(!verdict_confirmed(OUTCOME_FATAL, None, None));
    assert!(verdict_confirmed(OUTCOME_DISCHARGE, None, Some(5)));
    assert!(!verdict_confirmed(OUTCOME_DISCHARGE, None, None));
}

fn condemned_rig(
    calls: usize,
) -> (Reaper, mpsc::UnboundedReceiver<CallEvent>, CallState, Vec<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let metrics = B2buaMetrics::new();
    let reaper = Reaper::new(true, 1, 60_000, tx, metrics.clone());
    let state = CallState::new("w0", metrics);
    let src = "10.0.0.9:5060".parse().unwrap();
    let refs = (0..calls)
        .map(|n| {
            let invite = test_support::invite("w0", "w1", &format!("flood{n}"));
            state.create_placed(build_initial_call(
                &invite,
                src,
                &B2buaConfig::default(),
                &mut TurnIds::fixed(1),
                0,
            ))
        })
        .collect();
    (reaper, rx, state, refs)
}

/// A sweep sends at most `MAX_VERDICTS_PER_SWEEP` verdicts, condemned
/// calls included.
#[tokio::test]
async fn the_condemned_loop_shares_the_sweep_budget() {
    let (reaper, mut rx, state, refs) = condemned_rig(MAX_VERDICTS_PER_SWEEP + 6);
    for r in &refs {
        reaper.on_overflow_ceiling(r);
    }
    let _ = outcomes(&mut rx);
    let in_flight = InFlight::default();
    reaper.maybe_sweep(&state, &in_flight, 0);
    assert_eq!(outcomes(&mut rx).len(), MAX_VERDICTS_PER_SWEEP);
}

/// A call both stale and condemned climbs each ladder one rung per sweep:
/// three sweeps reach neither discharge.
#[tokio::test]
async fn stale_and_overflow_verdicts_keep_their_own_ladders() {
    let (reaper, mut rx, state, refs) = condemned_rig(1);
    reaper.on_overflow_ceiling(&refs[0]);
    let _ = outcomes(&mut rx);
    let in_flight = InFlight::default();
    let far = i64::MAX / 2;
    for _ in 0..3 {
        reaper.maybe_sweep(&state, &in_flight, far);
    }
    let sent = outcomes(&mut rx);
    assert_eq!(sent.len(), 6, "{sent:?}");
    assert!(!sent.iter().any(|o| o == OUTCOME_DISCHARGE), "{sent:?}");
}

/// A condemned call whose teardown has begun gets no further verdict.
#[tokio::test]
async fn a_condemned_call_that_left_active_is_not_swept() {
    let (reaper, mut rx, state, refs) = condemned_rig(1);
    reaper.on_overflow_ceiling(&refs[0]);
    let _ = outcomes(&mut rx);
    let mut call = state.peek(&refs[0]).unwrap();
    call.state = CallModelState::Terminating;
    state.update(&state.held(&call.call_ref), call);
    let in_flight = InFlight::default();
    reaper.maybe_sweep(&state, &in_flight, 0);
    assert!(outcomes(&mut rx).is_empty());
}

/// The overflow ladder's own abort of a hung body is no handler failure:
/// it strikes nothing, so no `fatal-error` verdict forces the legs the
/// queued overflow teardown is about to end on the wire.
#[tokio::test]
async fn the_overflow_ladders_abort_strikes_nothing() {
    let (reaper, mut rx, state, refs) = condemned_rig(1);
    let call_ref = refs[0].clone();
    let dispatcher = crate::dispatch::PerCallDispatcher::new(1, 1, 8, B2buaMetrics::new())
        .with_failure_hook(reaper.failure_hook());
    let hung: crate::dispatch::DispatchBody = Box::pin(std::future::pending());
    let _ = dispatcher.offer(&call_ref, hung, crate::dispatch::DispatchClass::Internal);
    let in_flight = dispatcher.in_flight();
    tokio::task::yield_now().await;
    reaper.on_overflow_ceiling(&call_ref);
    for _ in 0..ESCALATE_ABORT_AFTER + 1 {
        reaper.maybe_sweep(&state, &in_flight, 0);
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let sent = outcomes(&mut rx);
    assert!(sent.len() > ESCALATE_ABORT_AFTER as usize, "the ladder reached its abort: {sent:?}");
    assert!(!sent.iter().any(|o| o == OUTCOME_FATAL), "{sent:?}");
}

/// A takeover copy is its self-release's (ADR-0020 X3): condemned or not,
/// the sweep sends it nothing.
#[tokio::test]
async fn a_condemned_takeover_copy_is_not_swept() {
    let (reaper, mut rx, state, refs) = condemned_rig(1);
    reaper.on_overflow_ceiling(&refs[0]);
    let _ = outcomes(&mut rx);
    state.mark_takeover(&refs[0]);
    let in_flight = InFlight::default();
    reaper.maybe_sweep(&state, &in_flight, 0);
    assert!(outcomes(&mut rx).is_empty());
}

/// A call inserted without its stamp (an insert a panic cut short) is found
/// by the next sweep, stamped at the sweep's instant and counted; the pass
/// after it finds the store whole.
#[tokio::test]
async fn a_call_inserted_without_its_stamp_is_stamped_by_the_next_sweep() {
    let (reaper, _rx, state, refs) = condemned_rig(2);
    state.cut_stamp(&refs[0]);
    let in_flight = InFlight::default();
    reaper.maybe_sweep(&state, &in_flight, 77);
    assert_eq!(state.last_touched(&refs[0]), Some(77));
    assert_eq!(reaper.metrics.store_reconciled_missing_stamps_total(), 1);
    reaper.maybe_sweep(&state, &in_flight, 78);
    assert_eq!(reaper.metrics.store_reconciled_missing_stamps_total(), 1, "counted once");
}

/// The stamp and the index entries of a call gone from the call map (a
/// removal a panic cut short) are dropped by the next sweep and counted.
#[tokio::test]
async fn the_orphan_entries_of_a_gone_call_are_dropped_by_the_next_sweep() {
    let (reaper, _rx, state, refs) = condemned_rig(2);
    state.cut_call(&refs[0]);
    assert!(state.indexes(&refs[0]));
    let in_flight = InFlight::default();
    reaper.maybe_sweep(&state, &in_flight, 5);
    assert!(!state.indexes(&refs[0]), "no index entry names the gone call");
    assert_eq!(state.last_touched(&refs[0]), None);
    assert_eq!(state.touched_count(), 1);
    assert_eq!(reaper.metrics.store_reconciled_orphan_stamps_total(), 1);
    assert!(reaper.metrics.store_reconciled_orphan_index_total() >= 1);
    assert!(state.indexes(&refs[1]), "the live call keeps its keys");
}

/// A wave of stale calls filling the sweep budget does not starve a
/// condemned call.
#[tokio::test]
async fn stale_calls_leave_condemned_calls_their_share_of_the_sweep() {
    let (reaper, mut rx, state, refs) = condemned_rig(MAX_VERDICTS_PER_SWEEP + 6);
    reaper.on_overflow_ceiling(&refs[0]);
    let _ = outcomes(&mut rx);
    let in_flight = InFlight::default();
    reaper.maybe_sweep(&state, &in_flight, i64::MAX / 2);
    let sent = outcomes(&mut rx);
    assert_eq!(sent.len(), MAX_VERDICTS_PER_SWEEP);
    assert!(sent.iter().any(|o| o == OUTCOME_OVERFLOW), "the condemned call is swept");
}

/// A trip strikes a call not struck yet; a later turn's trip while its verdict
/// is queued strikes nothing; the verdict's own trip is the second strike. The
/// reaper acts with its sweep off, and forgets the call at its release
/// (ADR-0057 §4).
#[test]
fn trips_strike_once_until_the_verdict_s_own_turn_trips_and_release_forgets() {
    use b2bua_core::caps::Tripped;
    use b2bua_sdk::config::Cap;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let reaper = Reaper::new(false, 1, 3_600_000, tx, B2buaMetrics::new());
    let trip = |verdict| HandlerFailure::Tripped(Tripped { cap: Cap::Requests, verdict });

    reaper.report("c1", trip(false));
    assert_eq!(outcomes(&mut rx), vec![OUTCOME_FATAL], "the first trip strikes, sweep off");
    reaper.report("c1", trip(false));
    assert!(outcomes(&mut rx).is_empty(), "a trip behind the queued verdict strikes nothing");
    reaper.report("c1", trip(true));
    assert_eq!(outcomes(&mut rx), vec![OUTCOME_DISCHARGE], "the verdict's own trip");

    reaper.forget("c1");
    reaper.report("c1", trip(false));
    assert_eq!(outcomes(&mut rx), vec![OUTCOME_FATAL], "a released call's strikes are gone");
}

/// A prune waiting on the call map holds no ledger: a failure report or a
/// verdict reads the ledger meanwhile.
#[test]
fn a_prune_waiting_on_the_call_map_holds_no_ledger() {
    let (reaper, _rx, state, refs) = condemned_rig(1);
    reaper.report(&refs[0], HandlerFailure::Panicked);
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let state = state.clone();
        move || {
            state.holding_call_map(|| {
                let _ = held_tx.send(());
                let _ = release_rx.recv();
            })
        }
    });
    held_rx.recv().expect("the call map is held");
    let pruning = std::thread::spawn({
        let (reaper, state) = (reaper.clone(), state.clone());
        move || reaper.prune_released(&state, || ())
    });
    // The prune reaches its wait on the call map.
    std::thread::sleep(std::time::Duration::from_millis(200));
    let (read_tx, read_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn({
        let (reaper, call_ref) = (reaper.clone(), refs[0].clone());
        move || {
            let _ = read_tx.send(ledger(&reaper.strikes).contains(&call_ref));
        }
    });
    let read = read_rx.recv_timeout(std::time::Duration::from_secs(1));
    release_tx.send(()).expect("the holder waits for its release");
    for thread in [holder, pruning, reader] {
        thread.join().expect("the thread completes");
    }
    assert_eq!(read, Ok(true), "the strikes ledger answers while the prune waits");
}

/// The call `flood{n}` of [`condemned_rig`], created again on its callRef.
fn recreate(state: &CallState, n: usize) -> String {
    let invite = test_support::invite("w0", "w1", &format!("flood{n}"));
    let src = "10.0.0.9:5060".parse().unwrap();
    let config = B2buaConfig::default();
    state.create_placed(build_initial_call(&invite, src, &config, &mut TurnIds::fixed(1), 0))
}

/// A sweep prunes every ledger entry of a call released without the
/// reaper's `forget`, and keeps the entries of the calls still resident.
#[tokio::test]
async fn a_sweep_prunes_the_ledgers_of_a_released_call() {
    let (reaper, _rx, state, refs) = condemned_rig(2);
    for r in &refs {
        reaper.report(r, HandlerFailure::Panicked);
        reaper.on_lifetime_cap(r);
    }
    state.remove(&refs[0]);
    reaper.maybe_sweep(&state, &InFlight::default(), 0);
    assert!(!ledger(&reaper.strikes).contains(&refs[0]));
    assert!(!ledger(&reaper.capped).contains(&refs[0]));
    assert!(ledger(&reaper.strikes).contains(&refs[1]));
    assert!(ledger(&reaper.capped).contains(&refs[1]));
}

/// An entry written between a prune's listing and its removals stays: the
/// strike of a call re-created on a released callRef, counted on from the
/// released call's strike, so its first failure is a discharge. An entry
/// judged gone and not written since goes, even once its callRef is resident
/// again: it was the released call's.
#[tokio::test]
async fn a_prune_keeps_the_entries_written_while_it_judged() {
    let (reaper, mut rx, state, refs) = condemned_rig(2);
    for r in &refs {
        reaper.report(r, HandlerFailure::Panicked);
    }
    reaper.on_lifetime_cap(&refs[0]);
    state.remove(&refs[0]);
    state.remove(&refs[1]);
    let _ = outcomes(&mut rx);

    reaper.prune_released(&state, || {
        assert_eq!(recreate(&state, 0), refs[0], "the takeover's copy takes the callRef again");
        reaper.report(&refs[0], HandlerFailure::Panicked);
        assert_eq!(recreate(&state, 1), refs[1]);
    });

    assert_eq!(outcomes(&mut rx), vec![OUTCOME_DISCHARGE], "the copy's failure is strike 2");
    assert!(ledger(&reaper.strikes).contains(&refs[0]), "the fresh strike of the copy");
    assert!(!ledger(&reaper.strikes).contains(&refs[1]), "the released call's strike");
    assert!(!ledger(&reaper.capped).contains(&refs[0]), "the released call's mark");
    assert_eq!(ledger(&reaper.strikes).len(), 1);
}

/// A condemnation repeated between the listing and the removals keeps a
/// call that left Active condemned; one left as it was goes; a condemned
/// call still Active is swept.
#[tokio::test]
async fn a_condemnation_written_while_judged_stays() {
    let (reaper, mut rx, state, refs) = condemned_rig(3);
    for r in &refs {
        reaper.on_overflow_ceiling(r);
    }
    let _ = outcomes(&mut rx);
    for r in &refs[1..] {
        let mut call = state.peek(r).unwrap();
        call.state = CallModelState::Terminating;
        state.update(&state.held(&call.call_ref), call);
    }
    let swept = reaper.condemned_to_sweep(&state, || reaper.on_overflow_ceiling(&refs[1]));
    assert_eq!(swept, [refs[0].clone()]);
    assert!(outcomes(&mut rx).is_empty(), "a repeated condemnation sends nothing");
    assert!(ledger(&reaper.condemned).contains(&refs[0]));
    assert!(ledger(&reaper.condemned).contains(&refs[1]), "condemned again while judged");
    assert!(!ledger(&reaper.condemned).contains(&refs[2]), "its teardown is under way");
}

/// Each strike of a call sends the next verdict of the ladder, the third its
/// last: however often the call's verdicts fail past it, none is sent. The
/// call's release forgets them.
#[tokio::test]
async fn the_third_strike_sends_the_last_verdict() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let reaper = Reaper::new(false, 1, 3_600_000, tx, B2buaMetrics::new());
    for _ in 0..5 {
        reaper.report("c1", HandlerFailure::Panicked);
    }
    assert_eq!(outcomes(&mut rx), vec![OUTCOME_FATAL, OUTCOME_DISCHARGE, OUTCOME_RELEASE]);
    reaper.forget("c1");
    reaper.report("c1", HandlerFailure::Aborted);
    assert_eq!(outcomes(&mut rx), vec![OUTCOME_FATAL]);
}
