//! A call seed names one wire: its replays send the same datagrams at the
//! same instants, whatever calls the process ran before.

use std::collections::BTreeSet;
use std::future::ready;

use b2bua_harness::B2BUA_PORT;
use callfuzz::out::{Datagram, Fault};
use sip_message::header::RSeq;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use super::faults::Faults;
use super::shape::Family;
use super::{fuzz_one, lane_config, runtime_of};

/// A call whose callee rings reliably on two forks.
const FORKED: u64 = 0x4541_98e0_28ec_d65b;

/// A network that loses one datagram of [`FORKED`] and holds one back.
const LOSSY: Faults = Faults { drop: 10, late: 10 };

/// The datagrams of the call [`FORKED`] on [`LOSSY`] in a run of `run_seed`,
/// every net passed.
fn wire(run_seed: u64) -> Vec<Datagram> {
    let judged = fuzz_one(Family::Cell, lane_config(run_seed), LOSSY, 0, FORKED);
    assert!(judged.findings.is_empty(), "{:?}", judged.findings);
    judged.call.datagrams
}

/// The To-tags of the reliable provisionals the callee sent in `wire`, one per
/// fork.
fn reliable_forks(wire: &[Datagram]) -> BTreeSet<String> {
    wire.iter()
        .filter(|d| d.dst.port() == B2BUA_PORT)
        .filter_map(|d| match CustomParser::new().parse(&d.raw) {
            Ok(SipMessage::Response(r)) if r.header::<RSeq>().is_some() => {
                r.to().tag().map(str::to_string)
            }
            _ => None,
        })
        .collect()
}

/// Run again under another run seed, as a replay is, the call finds the
/// process as its first run left it, as a batch's calls do.
#[test]
fn a_call_seed_replays_to_the_same_datagrams_at_the_same_instants() {
    let first = wire(44);
    let met = |fault| first.iter().any(|d| d.fault == Some(fault));
    assert!(met(Fault::Dropped) && met(Fault::Late), "both faults: {first:?}");
    assert_eq!(reliable_forks(&first).len(), 2, "two reliable forks: {first:?}");
    assert_eq!(first, wire(1));
}

/// Which of two ready branches each of 64 unbiased `select!`s takes on the
/// runtime of `seed`.
fn picks(seed: u64) -> Vec<bool> {
    runtime_of(seed).block_on(async {
        let mut picks = Vec::new();
        for _ in 0..64 {
            picks.push(tokio::select! {
                pick = ready(false) => pick,
                pick = ready(true) => pick,
            });
        }
        picks
    })
}

/// Two events due in one instant race alike on every replay of a seed, and
/// another seed orders them otherwise.
#[test]
fn the_seed_orders_the_events_of_one_instant() {
    assert_eq!(picks(1), picks(1));
    assert_ne!(picks(1), picks(2));
}
