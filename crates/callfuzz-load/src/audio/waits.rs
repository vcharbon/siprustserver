//! How long a listener waited for each packet it was owed: from the instant the
//! packet left its sender to the first arrival of it, or of any sent after it
//! the same way. The time its sender said nothing is no part of it. Pure.

use super::drawn::PTIME_MS;

/// A packet sent one way of a call, in the order sent.
#[derive(Debug, Clone, Copy)]
pub(super) struct Packet {
    pub(super) sent_ms: u64,
    /// When it reached its listener where that hears, if it did.
    pub(super) heard_ms: Option<u64>,
    /// Whether the listener was to hear it, whichever way the change under way
    /// went.
    pub(super) owed: bool,
}

/// The wait for a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Wait {
    pub(super) ms: u64,
    /// Whether an arrival ended it, not the end of what was sent.
    pub(super) ended: bool,
    /// Whether it began then: not where an earlier packet was waited for
    /// already, whose wait is the longer.
    pub(super) begins: bool,
}

/// The arrival a wait ends at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct End {
    /// The packet that arrived; `None` for the end of what was sent.
    nth: Option<usize>,
    /// Its instant, on a clock that stands while the sender says nothing.
    at: u64,
}

/// The wait for each of `packets` that is owed, the way they were sent closed at
/// `closes_ms`.
pub(super) fn waits(packets: &[Packet], closes_ms: u64) -> Vec<Option<Wait>> {
    let Some(last) = packets.last() else { return Vec::new() };
    let left = left(packets);
    let closes = left.last().copied().unwrap_or(0) + spoken_ms(last.sent_ms, closes_ms);
    let mut end = End { nth: None, at: closes };
    let mut ends = Vec::with_capacity(packets.len());
    for (nth, (packet, left)) in packets.iter().zip(&left).enumerate().rev() {
        if let Some(heard_ms) = packet.heard_ms {
            let at = left + heard_ms.saturating_sub(packet.sent_ms);
            if end.nth.is_none() || at <= end.at {
                end = End { nth: Some(nth), at };
            }
        }
        ends.push(end);
    }
    let mut open: Option<(End, u64)> = None;
    let each = packets.iter().zip(&left).zip(ends.iter().rev()).enumerate();
    each.map(|(nth, ((packet, left), end))| {
        if !packet.owed {
            return None;
        }
        let ms = end.at.saturating_sub(*left);
        let goes_on = open.is_some_and(|(before, before_ms)| {
            let begun = *left < before.at && before.nth != Some(nth);
            begun && (before.nth == end.nth || ms < before_ms)
        });
        if !goes_on {
            open = Some((*end, ms));
        }
        Some(Wait { ms, ended: end.nth.is_some(), begins: !goes_on })
    })
    .collect()
}

/// When each of `packets` left, on a clock that stands while their sender says
/// nothing.
fn left(packets: &[Packet]) -> Vec<u64> {
    let mut left = Vec::with_capacity(packets.len());
    let mut before: Option<(u64, u64)> = None;
    for packet in packets {
        let now = before.map_or(0, |(sent_ms, at)| at + spoken_ms(sent_ms, packet.sent_ms));
        before = Some((packet.sent_ms, now));
        left.push(now);
    }
    left
}

/// How much of the time between two packets their sender talked: all of it, or
/// one packet's where another was due and none came.
fn spoken_ms(from_ms: u64, to_ms: u64) -> u64 {
    match to_ms.saturating_sub(from_ms) {
        apart_ms if apart_ms > 2 * PTIME_MS => PTIME_MS,
        apart_ms => apart_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The waits, `(ms, ended)`, that begin at a packet of `sent`, each `(when it
    /// left, when it was heard)`, by its place; the way closed at `closes_ms`.
    fn begun(sent: &[(u64, Option<u64>)], closes_ms: u64) -> Vec<(usize, u64, bool)> {
        let packet =
            |(sent_ms, heard_ms): &_| Packet { sent_ms: *sent_ms, heard_ms: *heard_ms, owed: true };
        let packets: Vec<_> = sent.iter().map(packet).collect();
        let waits = waits(&packets, closes_ms);
        let each = waits.into_iter().enumerate().filter_map(|(nth, wait)| Some((nth, wait?)));
        let begun = each.filter(|(_, wait)| wait.begins && wait.ms > 0);
        begun.map(|(nth, wait)| (nth, wait.ms, wait.ended)).collect()
    }

    /// Packets 20 ms apart, each heard as `heard` says of its place and instant.
    fn paced(count: u64, heard: impl Fn(u64, u64) -> Option<u64>) -> Vec<(u64, Option<u64>)> {
        (0..count).map(|nth| (nth * 20, heard(nth, nth * 20))).collect()
    }

    #[test]
    fn a_hole_is_one_wait_to_the_first_heard_past_it() {
        let sent = paced(30, |nth, at_ms| (!(5..20).contains(&nth)).then_some(at_ms));
        assert_eq!(begun(&sent, 600), [(5, 300, true)]);
    }

    /// Each packet the relay kept waited less than the one before it.
    #[test]
    fn what_a_relay_kept_and_sent_on_at_once_is_one_wait() {
        let sent = paced(30, |nth, at_ms| Some(if nth < 20 { 400 + nth / 10 } else { at_ms }));
        assert_eq!(begun(&sent, 600), [(0, 400, true)]);
    }

    #[test]
    fn a_relay_always_late_makes_each_packet_wait() {
        let sent = paced(10, |_, at_ms| Some(at_ms + 100));
        assert_eq!(begun(&sent, 300).len(), 10);
        assert!(begun(&sent, 300).iter().all(|(_, ms, ended)| (*ms, *ended) == (100, true)));
    }

    #[test]
    fn what_nothing_ends_lasts_until_the_way_closes() {
        let sent = paced(10, |nth, at_ms| (nth < 5).then_some(at_ms));
        assert_eq!(begun(&sent, 195), [(5, 95, false)]);
    }

    /// The second packet overtakes the first.
    #[test]
    fn a_wait_ends_at_the_first_arrival_of_any_sent_after() {
        assert_eq!(begun(&[(0, Some(100)), (20, Some(20))], 40), [(0, 20, true)]);
    }

    /// A packet lost 20 ms before its sender falls silent for 3 s.
    #[test]
    fn a_silence_of_the_sender_is_no_part_of_a_wait() {
        let sent = [(0, Some(0)), (20, None), (3020, Some(3021)), (3040, Some(3040))];
        assert_eq!(begun(&sent, 3060), [(1, 21, true), (2, 1, true)]);
    }

    /// Two packets swapped by their sender's path, each heard as it left.
    #[test]
    fn an_order_of_the_senders_own_costs_nothing() {
        assert_eq!(begun(&[(40, Some(40)), (41, Some(41)), (41, Some(41))], 60), []);
    }

    /// No wait begins at a packet no one is owed; its arrival ends one.
    #[test]
    fn a_packet_not_owed_ends_a_wait_and_begins_none() {
        let packet = |sent_ms, heard_ms, owed| Packet { sent_ms, heard_ms, owed };
        let packets = [packet(0, None, false), packet(20, None, true), packet(40, Some(45), false)];
        let wait = Wait { ms: 25, ended: true, begins: true };
        assert_eq!(waits(&packets, 60), [None, Some(wait), None]);
    }
}
