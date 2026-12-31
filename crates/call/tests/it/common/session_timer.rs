//! Any session timer of a leg, for the round-trip property.

use call::model::*;
use proptest::prelude::*;

use super::features::arb_session_timer;

fn arb_refresher() -> impl Strategy<Value = RefreshedBy> {
    prop_oneof![Just(RefreshedBy::Us), Just(RefreshedBy::Peer)]
}

fn arb_asked() -> impl Strategy<Value = AskedSessionTimer> {
    let seconds = || proptest::option::of(any::<u32>());
    (any::<i64>(), any::<bool>(), seconds(), seconds(), proptest::option::of(arb_refresher()))
        .prop_map(|(cseq, takes_part, interval_sec, min_se_sec, refresher)| AskedSessionTimer {
            cseq,
            takes_part,
            interval_sec,
            min_se_sec,
            refresher,
        })
}

pub(super) fn arb_leg_session_timer() -> impl Strategy<Value = LegSessionTimer> {
    let running = (any::<u32>(), arb_refresher())
        .prop_map(|(interval_sec, refresher)| RunningSessionTimer { interval_sec, refresher });
    (
        arb_session_timer(),
        proptest::option::of(running),
        any::<u32>(),
        any::<bool>(),
        proptest::collection::vec(arb_asked(), 0..=ASKED_TIMERS_PER_LEG),
        any::<u8>(),
    )
        .prop_map(|(wanted, running, min_se_seen, peer_takes_update, asked, refused)| {
            LegSessionTimer { wanted, running, min_se_seen, peer_takes_update, asked, refused }
        })
}
