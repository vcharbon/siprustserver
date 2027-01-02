//! Drawn streams through a drawn network, the counts against what the sender sent
//! and the network let through: the truth is theirs, and knows no rule of the
//! relay's. The sender numbers its packets on, and starts again at times, over the
//! numbers it just used or far from them; the network loses packets one by one and
//! in a row, doubles them, holds single ones and a burst back by up to 400 numbers.
//! Around a restart it is kinder: what was held back comes before, the 64 packets
//! after come in order, and no burst held back ends by the last number of the
//! numbering before, where it is one that source takes back.
//! `STATISTICS_PROPERTY_SEED` replays one case.

use std::collections::BTreeMap;

use media_relay_core::{Component, Numbers, Place, Side};

use crate::support::{addr, at_ms, call, ALICE, SESSION};

const CASES: u64 = 400;
/// The packets after a restart that come in order.
const SETTLED: i64 = 64;

/// A xorshift.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> i64 {
        (self.next() % n) as i64
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

/// The `nth` of `all` numberings, from `first`: its numbers as they arrive. One alone
/// has an outage too, and the last packet of one that another follows comes last.
/// `left` is the highest number of the one before.
fn numbering(draw: &mut Draw, first: i64, left: i64, (nth, all): (u64, u64)) -> Vec<i64> {
    let count = 200 + draw.below(1_500);
    let in_order = if nth == 0 { 1 } else { SETTLED };
    let end = if nth + 1 == all { i64::MAX } else { count - 1 };
    let loss = draw.below(12);
    let out = 3 + draw.below(1_000);
    let out = out..out + if all == 1 { draw.below(600) } else { 0 };
    let held = in_order + draw.below(1_000);
    let (held, by) = (held..held + draw.below(150), 150 + draw.below(250));
    let held = if (first + held.end - left).abs() < 64 { held.start..held.start } else { held };
    let mut arriving: Vec<(i64, i64)> = Vec::new();
    for n in 0..count {
        let is_lost = out.contains(&n) || draw.below(100) < loss;
        if is_lost && n > 2 && n != end {
            continue;
        }
        let late = match n {
            _ if n < in_order => 0,
            _ if held.contains(&n) => by,
            _ if draw.one_in(20) => draw.below(400),
            _ => 0,
        };
        arriving.push(((n + late).min(end), first + n));
        if n >= in_order && n != end && draw.one_in(30) {
            let copied = n + late + draw.below(400 - late as u64);
            arriving.push((copied.min(end), first + n));
        }
    }
    arriving.sort_by_key(|(place, _)| *place);
    arriving.into_iter().map(|(_, number)| number).collect()
}

/// What of `arrived`, one numbering, a receiver of every packet would count.
fn truth(arrived: &[i64]) -> Numbers {
    let mut times: BTreeMap<i64, u64> = BTreeMap::new();
    let (mut highest, mut out_of_order) = (i64::MIN, 0);
    for number in arrived {
        let taken = times.entry(*number).or_default();
        *taken += 1;
        out_of_order += u64::from(*taken == 1 && *number < highest);
        highest = highest.max(*number);
    }
    let expected = (highest - arrived[0] + 1) as u64;
    let taken = times.len() as u64;
    Numbers {
        expected,
        lost: expected - taken,
        duplicated: arrived.len() as u64 - taken,
        out_of_order,
        ..Numbers::default()
    }
}

/// Where the source starts again after `highest`: 100 to 2900 numbers behind, or
/// 3100 and more away.
fn again(draw: &mut Draw, highest: i64) -> i64 {
    if draw.one_in(2) {
        highest - 100 - draw.below(2_800)
    } else {
        highest + 3_100 + draw.below(59_000)
    }
}

fn run_case(seed: u64) {
    let mut draw = Draw(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let (mut relay, mut sum) = (call().0, Numbers::default());
    let (mut first, mut left) = (draw.below(65_536), i64::MIN / 2);
    let numberings = 1 + draw.below(3) as u64;
    let mut ms = 0;
    for nth in 0..numberings {
        let arrived = numbering(&mut draw, first, left, (nth, numberings));
        for number in &arrived {
            let mut packet = vec![0x80, 0];
            packet.extend((number.rem_euclid(65_536) as u16).to_be_bytes());
            packet.extend([0; 8]);
            let place = Place { session: SESSION, side: Side::A, component: Component::Rtp };
            relay.media.cross(place, addr(ALICE), &packet, &mut Vec::new(), at_ms(ms));
            ms += 1;
        }
        let of = truth(&arrived);
        sum = Numbers {
            expected: sum.expected + of.expected,
            lost: sum.lost + of.lost,
            duplicated: sum.duplicated + of.duplicated,
            out_of_order: sum.out_of_order + of.out_of_order,
            restarts: nth,
            gaps_forgiven: 0,
        };
        let counted = relay.query(SESSION).unwrap().side(Side::A).unwrap().statistics.rtp();
        assert_eq!(counted.numbers, sum, "STATISTICS_PROPERTY_SEED={seed}, numbering {nth}");
        left = arrived.iter().max().copied().unwrap();
        first = again(&mut draw, left);
    }
}

#[test]
fn the_numbers_are_what_was_sent_and_what_came() {
    match std::env::var("STATISTICS_PROPERTY_SEED") {
        Ok(seed) => run_case(seed.parse().unwrap()),
        Err(_) => (1..=CASES).for_each(run_case),
    }
}
