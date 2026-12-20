use super::*;

use crate::media::figures::tests::{addr, runs, trace, ALICE, RELAY_A};

/// Alice's public port once her translator rebound, 40 ms into the trace.
const MOVED: &str = "127.0.0.2:40004";
const STRAY: &str = "198.51.100.9:9";

/// [`runs`], Alice behind a translator, filtering where `filtered`, that
/// moved her to [`MOVED`] at 40 ms.
fn behind(filtered: bool) -> Vec<LegRun> {
    let stated: CasePath = serde_json::from_value(serde_json::json!({
        "legs": ["A"],
        "hops": [{ "kind": "nat", "private": { "A": "10.0.0.10" }, "filtered": filtered }]
    }))
    .unwrap();
    let mut runs = runs(10_000);
    runs[0].plan.path = LegPath::of(&stated, "A");
    runs[0].rebound = vec![Rebound { at: addr(MOVED), from_ms: 40 }];
    runs
}

#[test]
fn a_translator_keeps_out_what_reaches_a_port_it_left_and_an_address_nothing_left_to() {
    let trace = trace(&[
        (RELAY_A, ALICE, 0xB, 0, 0),
        (ALICE, RELAY_A, 0xA, 0, 10),
        (RELAY_A, ALICE, 0xB, 1, 20),
        (STRAY, ALICE, 0xC, 0, 30),
        (MOVED, RELAY_A, 0xA, 1, 40),
        (RELAY_A, ALICE, 0xB, 2, 50),
        (RELAY_A, MOVED, 0xB, 3, 60),
    ]);
    let seqs = |trace: &MediaTrace| -> Vec<(u32, u16)> {
        let rtp = trace.records().iter().filter_map(|record| record.seen.rtp());
        rtp.map(|rtp| (rtp.ssrc.get(), rtp.seq.get())).collect()
    };
    let (heard, kept_out) = entered(&trace, &behind(true));
    assert_eq!(seqs(&heard), [(0xA, 0), (0xB, 1), (0xA, 1), (0xB, 3)]);
    assert_eq!(kept_out, [3, 0]);
    let (heard, kept_out) = entered(&trace, &behind(false));
    assert_eq!(seqs(&heard), [(0xB, 0), (0xA, 0), (0xB, 1), (0xC, 0), (0xA, 1), (0xB, 3)]);
    assert_eq!(kept_out, [1, 0]);
}

#[test]
fn a_translated_party_s_own_addresses_are_those_it_moved_to_and_the_private_one_it_states() {
    let runs = behind(false);
    let port = addr(ALICE).port();
    assert_eq!(runs[0].further_addresses(), [addr(MOVED), addr(&format!("10.0.0.10:{port}"))]);
    assert!(runs[1].further_addresses().is_empty(), "a party with one socket has one address");
}
