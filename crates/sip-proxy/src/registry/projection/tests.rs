use std::time::Duration;

use super::*;
use topology::SimulatedMembership;

fn ws(initial: &[(&str, &str)], port: u16) -> (WorkerSet, SimulatedMembership) {
    let sim = SimulatedMembership::with_clock(
        initial.iter().map(|(o, h)| Peer::new(*o, *h)).collect(),
        Clock::test_at(0),
    );
    let set = WorkerSet::new(Arc::new(sim.clone()), port, Clock::test_at(0));
    (set, sim)
}

#[test]
fn new_workers_start_unknown_with_default_port() {
    let (set, _sim) = ws(&[("w0", "10.0.0.1")], 5060);
    let w0 = set.resolve("w0").unwrap();
    assert_eq!(w0.health, WorkerHealth::Unknown);
    assert_eq!(w0.address, ProxyAddr::new("10.0.0.1", 5060));
}

#[test]
fn health_write_composes_and_survives_membership_recompose() {
    let (set, sim) = ws(&[("w0", "10.0.0.1")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Alive);
    sim.add(Peer::new("w1", "10.0.0.2"));
    set.recompose();
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Alive);
    assert_eq!(set.resolve("w1").unwrap().health, WorkerHealth::Unknown);
}

#[test]
fn a_worker_read_alive_out_of_a_view_reading_none_alive_forgets_the_others_dead_verdicts() {
    let (set, _sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2"), ("w2", "10.0.0.3")], 5060);
    set.set_health("w0", WorkerHealth::Dead);
    set.set_health("w1", WorkerHealth::Dead);
    set.set_health("w2", WorkerHealth::Dead);
    set.set_health("w1", WorkerHealth::Alive);
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Unknown);
    assert_eq!(set.resolve("w1").unwrap().health, WorkerHealth::Alive);
    assert_eq!(set.resolve("w2").unwrap().health, WorkerHealth::Unknown);
    set.set_health("w0", WorkerHealth::Dead);
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Dead, "the probe judges afresh");
}

#[test]
fn a_dead_verdict_taken_while_a_worker_read_alive_stands() {
    let (set, _sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2"), ("w2", "10.0.0.3")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w1", WorkerHealth::Dead);
    set.set_health("w2", WorkerHealth::Alive);
    assert_eq!(set.resolve("w1").unwrap().health, WorkerHealth::Dead);
}

#[test]
fn address_move_resets_health() {
    let (set, sim) = ws(&[("w0", "10.0.0.1")], 5060);
    set.set_health("w0", WorkerHealth::Dead);
    sim.change_address(Peer::new("w0", "10.0.0.2"));
    set.recompose();
    let w0 = set.resolve("w0").unwrap();
    assert_eq!(w0.address, ProxyAddr::new("10.0.0.2", 5060));
    assert_eq!(w0.health, WorkerHealth::Unknown, "a stale Dead must not survive a restart");
}

#[test]
fn departed_worker_pruned_on_recompose() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    sim.remove("w1");
    set.recompose();
    assert!(set.resolve("w1").is_none());
    assert!(set.resolve("w0").is_some());
}

#[tokio::test(start_paused = true)]
async fn a_departed_address_reads_dead_for_timer_h_then_nothing() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w1", WorkerHealth::Alive);
    let gone = ProxyAddr::new("10.0.0.2", 5060);
    sim.remove("w1");
    set.recompose();

    let dead = set.lookup_by_address(&gone).expect("the departed address still resolves");
    assert_eq!(dead.id, "w1");
    assert_eq!(dead.health, WorkerHealth::Dead);
    assert!(set.resolve("w1").is_none(), "the ordinal stays gone on the request path");

    tokio::time::advance(Duration::from_millis(DEPARTED_ADDRESS_TTL_MS - 1)).await;
    assert!(set.lookup_by_address(&gone).is_some(), "inside the window");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(set.lookup_by_address(&gone).is_none(), "the window closed at Timer H");
}

/// A host move tombstones the old address `Dead` and leaves the new one
/// `Unknown`. The tombstone is keyed by address, so the worker's later health
/// writes never reach it.
#[test]
fn a_host_move_tombstones_the_old_address_and_leaves_the_new_one_unknown() {
    let (set, sim) = ws(&[("w0", "10.0.0.1")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    sim.change_address(Peer::new("w0", "10.0.0.2"));
    set.recompose();

    let old = set
        .lookup_by_address(&ProxyAddr::new("10.0.0.1", 5060))
        .expect("the host it moved off is tombstoned");
    assert_eq!((old.id.as_str(), old.health), ("w0", WorkerHealth::Dead));
    let new = set.lookup_by_address(&ProxyAddr::new("10.0.0.2", 5060)).expect("the new host");
    assert_eq!(new.health, WorkerHealth::Unknown, "the fresh endpoint awaits its probe");
    assert_eq!(set.resolve("w0").unwrap().address, ProxyAddr::new("10.0.0.2", 5060));

    set.set_health("w0", WorkerHealth::Alive);
    assert_eq!(
        set.lookup_by_address(&ProxyAddr::new("10.0.0.1", 5060)).unwrap().health,
        WorkerHealth::Dead
    );
}

#[test]
fn a_join_at_a_tombstoned_address_clears_it() {
    let (set, sim) = ws(&[("w0", "10.0.0.1")], 5060);
    let addr = ProxyAddr::new("10.0.0.1", 5060);
    sim.remove("w0");
    set.recompose();
    assert_eq!(set.lookup_by_address(&addr).unwrap().health, WorkerHealth::Dead);

    sim.add(Peer::new("w9", "10.0.0.1"));
    set.recompose();
    let joined = set.lookup_by_address(&addr).expect("the new tenant of the address");
    assert_eq!((joined.id.as_str(), joined.health), ("w9", WorkerHealth::Unknown));
}

#[test]
fn a_member_no_longer_ready_departs_and_its_address_reads_dead() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w1", WorkerHealth::Alive);
    sim.set_conditions("w1", false, true);
    set.recompose();

    assert!(set.resolve("w1").is_none(), "a not-ready member is out of the projection");
    assert_eq!(set.snapshot().len(), 1);
    let gone = set
        .lookup_by_address(&ProxyAddr::new("10.0.0.2", 5060))
        .expect("the not-ready member's address is tombstoned");
    assert_eq!((gone.id.as_str(), gone.health), ("w1", WorkerHealth::Dead));
    assert!(sim.resolve("w1").is_some(), "membership still holds it — it is only unroutable");
}

/// Whether the projection places new calls on `id`.
fn placed(set: &WorkerSet, id: &str) -> bool {
    set.snapshot().iter().any(|w| w.id == id)
}

/// A member whose endpoint flips not ready, not terminating, while another
/// reads ready: no new call is placed on it, and its dialogs, its address and
/// its health stay as its probe reads them, through the flip and back.
#[test]
fn a_readiness_flip_places_no_call_and_keeps_the_health_and_the_address() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    sim.set_conditions("w0", false, false);
    set.recompose();
    let addr = ProxyAddr::new("10.0.0.1", 5060);
    assert!(!placed(&set, "w0"), "no new call on a not-ready member");
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Alive, "its dialogs stay");
    let read = set.lookup_by_address(&addr).unwrap();
    assert_eq!((read.id.as_str(), read.health), ("w0", WorkerHealth::Alive), "no tombstone");

    sim.set_conditions("w0", true, false);
    set.recompose();
    assert!(placed(&set, "w0"), "placed again");
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Alive, "answered all along");
}

/// A not-ready member never answered reads as its probe reads it for as long as
/// it is a member, past any departed window; once it leaves, its address
/// reads `Dead` for Timer H.
#[tokio::test(start_paused = true)]
async fn a_member_out_of_the_routing_reads_its_probe_health_for_as_long_as_it_is_a_member() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    let addr = ProxyAddr::new("10.0.0.2", 5060);
    sim.set_conditions("w1", false, false);
    set.recompose();
    tokio::time::advance(Duration::from_millis(DEPARTED_ADDRESS_TTL_MS + 1)).await;
    let read = set.lookup_by_address(&addr).expect("still a member past the window");
    assert_eq!((read.id.as_str(), read.health), ("w1", WorkerHealth::Unknown));

    sim.remove("w1");
    set.recompose();
    let gone = set.lookup_by_address(&addr).expect("tombstoned once it left");
    assert_eq!((gone.id.as_str(), gone.health), ("w1", WorkerHealth::Dead));
}

/// An answer while not ready reads the worker `Alive` for its dialogs and
/// places no new call on it while another reads ready.
#[test]
fn a_member_that_answered_while_not_ready_serves_its_dialogs_and_takes_no_new_call() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    sim.set_conditions("w0", false, false);
    set.recompose();
    set.set_health("w0", WorkerHealth::Alive);
    assert!(!placed(&set, "w0"), "an answer places no call while another reads ready");
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Alive);

    sim.set_conditions("w0", true, false);
    set.recompose();
    assert!(placed(&set, "w0"));
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Alive);
}

#[test]
fn the_probe_judges_every_member_present_and_not_terminating() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2"), ("w2", "10.0.0.3")], 5060);
    sim.set_conditions("w1", false, false);
    sim.set_conditions("w2", false, true);
    set.recompose();
    let probed: Vec<WorkerId> = set.probed().into_iter().map(|w| w.id).collect();
    assert_eq!(probed, ["w0", "w1"]);
    let routed: Vec<WorkerId> = set.snapshot().into_iter().map(|w| w.id).collect();
    assert_eq!(routed, ["w0"]);
    assert!(!set.routes_on_answers());
}

#[test]
fn no_member_ready_routes_every_member_present_on_its_health() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2"), ("w2", "10.0.0.3")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w2", WorkerHealth::Dead);
    let mut verdicts = set.read_dead();
    for w in ["w0", "w1", "w2"] {
        sim.set_conditions(w, false, false);
    }
    set.recompose();
    let healths: Vec<(WorkerId, WorkerHealth)> =
        set.snapshot().into_iter().map(|w| (w.id, w.health)).collect();
    assert_eq!(
        healths,
        [
            ("w0".to_string(), WorkerHealth::Alive),
            ("w1".to_string(), WorkerHealth::Unknown),
            ("w2".to_string(), WorkerHealth::Dead),
        ]
    );
    assert!(set.routes_on_answers());
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new(), "no worker stopped answering");
    assert_eq!(
        set.lookup_by_address(&ProxyAddr::new("10.0.0.1", 5060)).unwrap().health,
        WorkerHealth::Alive,
        "no tombstone for an address still served"
    );
    assert_eq!(set.read_dead_now(), ["w2"], "a verdict stands on the probe alone");
    assert!(set.away_ordinals().is_empty(), "every ordinal is routed");
}

/// The fleet flips one at a time: no flip is a verdict, each worker keeps
/// the health its probe reads, and the flip that empties the view places on
/// the answers again.
#[test]
fn the_fleet_flipping_one_at_a_time_tells_nothing_and_keeps_every_health() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2"), ("w2", "10.0.0.3")], 5060);
    for w in ["w0", "w1", "w2"] {
        set.set_health(w, WorkerHealth::Alive);
    }
    let mut verdicts = set.read_dead();
    sim.set_conditions("w0", false, false);
    set.recompose();
    sim.set_conditions("w1", false, false);
    set.recompose();
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new(), "a flip is no verdict");
    let placed_now: Vec<WorkerId> = set.snapshot().into_iter().map(|w| w.id).collect();
    assert_eq!(placed_now, ["w2"]);
    assert_eq!(set.resolve("w0").unwrap().health, WorkerHealth::Alive, "its dialogs stay");

    sim.set_conditions("w2", false, false);
    set.recompose();
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new(), "the last flip is no verdict");
    assert!(set.routes_on_answers());
    assert!(set.snapshot().iter().all(WorkerEntry::is_alive), "every worker placed on its answers");
}

#[test]
fn a_silent_worker_inside_the_view_is_a_verdict_only_if_it_answered() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    sim.set_conditions("w0", false, false);
    sim.set_conditions("w1", false, false);
    set.recompose();
    let mut verdicts = set.read_dead();
    set.set_health("w0", WorkerHealth::Dead);
    assert_eq!(told(&mut verdicts), ["w0"], "it answered, it stopped");
    assert!(!set.resolve("w0").unwrap().is_alive());
    set.set_health("w1", WorkerHealth::Dead);
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new(), "it never answered: a booting pod");
    assert!(set.snapshot().iter().all(|w| !w.is_alive()), "no worker to route to");
}

/// A flipped worker that its probe then reads dead is one verdict, the
/// probe's; read `Alive` and dead again, another.
#[test]
fn a_flipped_worker_its_probe_reads_dead_is_one_verdict() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    let mut verdicts = set.read_dead();
    sim.set_conditions("w0", false, false);
    set.recompose();
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new());
    set.set_health("w0", WorkerHealth::Dead);
    assert_eq!(told(&mut verdicts), ["w0"], "the probe's verdict");
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w0", WorkerHealth::Dead);
    assert_eq!(told(&mut verdicts), ["w0"], "it answered since: a death of its own");
}

#[test]
fn a_ready_member_never_read_alive_is_still_a_verdict_when_it_turns_dead() {
    let (set, _sim) = ws(&[("w0", "10.0.0.1")], 5060);
    let mut verdicts = set.read_dead();
    set.set_health("w0", WorkerHealth::Dead);
    assert_eq!(told(&mut verdicts), ["w0"]);
}

#[test]
fn one_member_ready_again_places_on_readiness_with_no_verdict_on_the_others() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w1", WorkerHealth::Alive);
    sim.set_conditions("w0", false, false);
    sim.set_conditions("w1", false, false);
    set.recompose();
    let mut verdicts = set.read_dead();

    sim.set_conditions("w0", true, false);
    set.recompose();
    assert!(!set.routes_on_answers());
    assert!(placed(&set, "w0") && !placed(&set, "w1"), "placed on readiness");
    assert_eq!(set.resolve("w1").unwrap().health, WorkerHealth::Alive, "its dialogs stay");
    assert_eq!(
        set.lookup_by_address(&ProxyAddr::new("10.0.0.2", 5060)).unwrap().health,
        WorkerHealth::Alive,
        "its address reads its probe's health"
    );
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new());

    sim.set_conditions("w0", false, false);
    set.recompose();
    assert!(set.routes_on_answers(), "the view empties again");
    assert_eq!(set.resolve("w1").unwrap().health, WorkerHealth::Alive, "answered all along");
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new());
}

#[test]
fn a_terminating_member_never_counts_in_a_view_with_none_ready() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w1", WorkerHealth::Alive);
    sim.set_conditions("w0", false, true);
    sim.set_conditions("w1", false, false);
    set.recompose();
    assert!(set.resolve("w0").is_none(), "terminating");
    assert!(set.probed().iter().all(|w| w.id != "w0"), "and no longer probed");
    assert_eq!(set.resolve("w1").unwrap().health, WorkerHealth::Alive);

    sim.set_conditions("w1", false, true);
    set.recompose();
    assert!(set.snapshot().is_empty(), "every member terminating: no worker");
    assert!(!set.routes_on_answers());
}

/// A view with no worker ready at the first listing: nothing to remember, the
/// first answers route.
#[test]
fn a_first_listing_with_none_ready_routes_on_the_first_answers() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    sim.set_conditions("w0", false, false);
    sim.set_conditions("w1", false, false);
    set.recompose();
    assert!(set.snapshot().iter().all(|w| !w.is_alive()), "booting: no worker yet");
    set.set_health("w1", WorkerHealth::Alive);
    let alive: Vec<WorkerId> =
        set.snapshot().into_iter().filter(|w| w.is_alive()).map(|w| w.id).collect();
    assert_eq!(alive, ["w1"]);
}

#[test]
fn a_terminating_flip_on_a_ready_member_changes_nothing() {
    let (set, sim) = ws(&[("w0", "10.0.0.1")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    let before = set.resolve("w0").unwrap();
    sim.set_conditions("w0", true, true);
    set.recompose();
    assert_eq!(set.resolve("w0").unwrap(), before, "health and acceptance kept");
    assert_eq!(
        set.lookup_by_address(&ProxyAddr::new("10.0.0.1", 5060)).unwrap().health,
        WorkerHealth::Alive,
        "no tombstone for an address still served"
    );
}

/// The verdicts a reader has been told so far.
fn told(rx: &mut broadcast::Receiver<WorkerId>) -> Vec<WorkerId> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

#[test]
fn a_worker_read_alive_flipping_not_ready_is_no_dead_verdict() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w1", WorkerHealth::Alive);
    let mut verdicts = set.read_dead();
    sim.set_conditions("w1", false, false);
    set.recompose();
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new(), "a flip is no verdict");
    assert_eq!(set.resolve("w1").unwrap().health, WorkerHealth::Alive);

    sim.set_conditions("w1", false, true);
    set.recompose();
    assert!(set.resolve("w1").is_none(), "terminating: out of the judged set");
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new(), "nor is a terminating one");
}

#[test]
fn a_flip_of_a_worker_not_read_alive_is_no_verdict() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2"), ("w2", "10.0.0.3")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w2", WorkerHealth::Dead);
    let mut verdicts = set.read_dead();
    sim.set_conditions("w1", false, false);
    sim.set_conditions("w2", false, false);
    set.recompose();
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new(), "unknown, and already read dead");
}

#[test]
fn a_terminating_flip_and_a_departure_are_no_verdict() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w1", WorkerHealth::Alive);
    let mut verdicts = set.read_dead();
    sim.set_conditions("w0", false, true);
    sim.remove("w1");
    set.recompose();
    assert!(set.snapshot().is_empty(), "both left the projection");
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new());
}

/// A host move tombstones the old address and is no verdict, whatever the
/// endpoint reads at the new host.
#[test]
fn a_host_move_is_no_verdict_and_tombstones_the_old_address() {
    let (set, sim) = ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    let mut verdicts = set.read_dead();
    sim.change_address(Peer::new("w0", "10.0.0.3"));
    sim.set_conditions("w0", false, false);
    set.recompose();
    assert_eq!(told(&mut verdicts), Vec::<WorkerId>::new());
    let old = set.lookup_by_address(&ProxyAddr::new("10.0.0.1", 5060)).expect("tombstoned");
    assert_eq!(old.health, WorkerHealth::Dead);
}

#[test]
fn read_dead_now_names_the_workers_read_dead_only() {
    let (set, sim) =
        ws(&[("w0", "10.0.0.1"), ("w1", "10.0.0.2"), ("w2", "10.0.0.3"), ("w3", "10.0.0.4")], 5060);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_health("w1", WorkerHealth::Dead);
    sim.set_conditions("w2", false, false);
    sim.set_conditions("w3", false, true);
    set.recompose();
    assert_eq!(set.read_dead_now(), ["w1"], "a flip stands on no verdict");
}

#[test]
fn preset_port_override_survives_recompose() {
    let (set, sim) = ws(&[], 5060);
    set.preset("w0", "10.0.0.1".to_string(), 5070, WorkerHealth::Alive, Acceptance::Refuse);
    sim.add(Peer::new("w0", "10.0.0.1"));
    set.recompose();
    let w0 = set.resolve("w0").unwrap();
    assert_eq!(w0.address, ProxyAddr::new("10.0.0.1", 5070), "per-worker port_override honoured");
    assert_eq!(w0.health, WorkerHealth::Alive, "preset health honoured");
    assert_eq!(w0.acceptance, Acceptance::Refuse, "preset acceptance honoured");
}

#[test]
fn acceptance_is_written_apart_from_health_and_survives_a_recompose() {
    let (set, _sim) = ws(&[("w0", "10.0.0.1")], 5060);
    assert_eq!(set.resolve("w0").unwrap().acceptance, Acceptance::Accept);
    set.set_health("w0", WorkerHealth::Alive);
    set.set_acceptance("w0", Acceptance::Refuse);
    set.recompose();
    let w0 = set.resolve("w0").unwrap();
    assert_eq!((w0.health, w0.acceptance), (WorkerHealth::Alive, Acceptance::Refuse));
}
