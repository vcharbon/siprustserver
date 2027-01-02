//! Drawn commands and datagrams against what a relay's core never breaks
//! (`case`). `RELAY_LANE_SEED` replays one case.

use crate::relay;

pub mod case;

use case::Tally;

const CASES: u64 = 3000;
const LEN: usize = 600;

/// The input of `seed`: a splitmix64 stream.
fn input(seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = Vec::with_capacity(LEN);
    while bytes.len() < LEN {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        bytes.extend((z ^ (z >> 31)).to_le_bytes());
    }
    bytes
}

/// A failing case names its seed on stderr. The totals say the draw reaches
/// each outcome the invariants are about.
#[test]
fn no_drawn_sequence_breaks_an_invariant_of_the_core() {
    let seed = std::env::var("RELAY_LANE_SEED").ok().map(|s| s.parse().unwrap());
    let seeds = seed.map_or(0..CASES, |one: u64| one..one + 1);
    let mut total = Tally::default();
    for seed in seeds {
        eprintln!("RELAY_LANE_SEED={seed}");
        total.add(case::case(&input(seed)));
    }
    let Tally { forwarded, dropped, unheld, notices, exhausted, reported } = total;
    let reached = [forwarded, dropped, unheld, notices, exhausted];
    let reached = reached.iter().all(|n| *n > 100) && reported > 10;
    assert!(seed.is_some() || reached, "{total:?}");
}
