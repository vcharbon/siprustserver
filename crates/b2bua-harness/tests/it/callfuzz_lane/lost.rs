//! Each message a call may lose by name, lost on each leg: the call ends as
//! it is owed, and every net passes it.

use callfuzz::out::Fault;
use callfuzz::Dim;
use sip_net_testkit::{Named, NamedLoss};

use super::faults::Faults;
use super::{fuzz_one, lane_config};

/// The calls drawn for one message, at most, before one that sends it.
const TRIES: usize = 40;

/// Of calls drawn to lose `lost` on a network that loses nothing else, the
/// first that sends it loses one datagram, and it passes, as each call before
/// it does; one whose draw says it sends none loses none.
fn a_call_recovers(lost: NamedLoss) {
    let config = lane_config(1).with(Dim::LostMessage, 100);
    let seeds = (0..).map(|n| config.seed_of(&format!("lost-{n}")));
    let drawing = seeds.filter(|seed| callfuzz::lost_message(*seed, &config) == Some(lost));
    for seed in drawing.take(TRIES) {
        let judged = fuzz_one(config, Faults::default(), 0, seed);
        assert!(judged.findings.is_empty(), "{lost:?}, {seed:#018x}: {:?}", judged.findings);
        let dropped =
            judged.call.datagrams.iter().filter(|d| d.fault == Some(Fault::Dropped)).count();
        if judged.draw.contains(":unsent)") {
            assert_eq!(dropped, 0, "{seed:#018x} sends one: {}", judged.draw);
        }
        if dropped > 0 {
            assert_eq!(dropped, 1, "{lost:?}, {seed:#018x}");
            return;
        }
    }
    panic!("none of {TRIES} calls sent it: {lost:?}");
}

#[test]
fn a_call_recovers_each_message_lost_on_the_caller_s_leg() {
    for message in Named::ALL {
        a_call_recovers(NamedLoss { message, leg: None });
    }
}

#[test]
fn a_call_recovers_each_message_lost_on_the_callee_s_leg() {
    for message in Named::ALL {
        a_call_recovers(NamedLoss { message, leg: Some("bob") });
    }
}
