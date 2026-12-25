//! How much later than in the uncut run a cell's parties were delivered what
//! both runs delivered them.

use std::collections::HashMap;

use super::observed::{Observed, Seen};
use super::transcript::Transcript;

/// The latest of `cut`'s datagrams against `uncut`'s, as `(what, ms)`: each
/// run's instants are read from the first datagram it delivered to any party,
/// and a datagram sent again counts by its first delivery. A datagram one run
/// alone delivered is the comparison's to judge ([`super::differences`]), and
/// a keepalive's shift the keepalive rule's.
pub fn latest(uncut: &Observed, cut: &Observed) -> Option<(String, u64)> {
    let (from, cut_from) = (first_ms(uncut)?, first_ms(cut)?);
    let mut worst: Option<(String, u64)> = None;
    for (party, seen) in &uncut.parties {
        let due = first_deliveries(seen);
        let got = first_deliveries(cut.parties.get(party).map_or(&[][..], Vec::as_slice));
        for (what, ms) in got {
            let Some(due) = due.iter().find(|(d, _)| *d == what).map(|(_, ms)| *ms) else {
                continue;
            };
            let late = ms.saturating_sub(cut_from).saturating_sub(due.saturating_sub(from));
            if worst.as_ref().is_none_or(|(_, w)| late > *w) {
                worst = Some((format!("{party}: {}", what.1), late));
            }
        }
    }
    worst
}

fn first_ms(observed: &Observed) -> Option<u64> {
    observed.parties.values().flatten().map(|s| s.ms).min()
}

/// Each datagram of `seen`, by its sender's stream and the text the uncut
/// comparison gives it, with when it was first delivered.
fn first_deliveries(seen: &[Seen]) -> Vec<((usize, String), u64)> {
    let transcript = Transcript::of(seen);
    let mut first: HashMap<(usize, String), u64> = HashMap::new();
    for token in transcript.requests.iter().chain(&transcript.responses) {
        let ms = first.entry((token.stream, token.text())).or_insert(token.ms);
        *ms = token.ms.min(*ms);
    }
    let mut first: Vec<_> = first.into_iter().collect();
    first.sort_unstable();
    first
}

#[cfg(test)]
mod tests {
    use sip_net_testkit::Kind;

    use super::*;

    fn run(sent: &[(&str, u32, u64)]) -> Observed {
        let seen = |(method, cseq, ms): &(&str, u32, u64)| Seen {
            kind: Kind::Request((*method).into()),
            call_id: "c1".into(),
            cseq: *cseq,
            method: (*method).into(),
            from_tag: "a".into(),
            to_tag: "b".into(),
            reliable: false,
            ms: *ms,
        };
        let seen = sent.iter().map(seen).collect();
        Observed { parties: [("bob".to_string(), seen)].into(), ..Observed::default() }
    }

    /// The runs start at other instants: a datagram is late against its own
    /// run's first one.
    #[test]
    fn the_latest_datagram_is_told_with_its_lateness() {
        let uncut = run(&[("INVITE", 1, 10), ("INFO", 2, 1_000), ("BYE", 3, 2_000)]);
        let cut = run(&[("INVITE", 1, 110), ("INFO", 2, 1_100), ("BYE", 3, 5_600)]);
        let (what, late) = latest(&uncut, &cut).expect("both runs delivered");
        assert_eq!(late, 3_500, "{what}");
        assert!(what.contains("bob") && what.contains("BYE"), "{what}");
        assert_eq!(latest(&uncut, &uncut).map(|(_, late)| late), Some(0));
    }

    /// A request sent again counts once and moves no later one's pair.
    #[test]
    fn a_request_sent_again_hides_no_later_one() {
        let uncut = run(&[("INVITE", 1, 0), ("INFO", 2, 100), ("INFO", 3, 9_000)]);
        let cut = run(&[("INVITE", 1, 0), ("INFO", 2, 100), ("INFO", 2, 600), ("INFO", 3, 9_030)]);
        assert_eq!(latest(&uncut, &cut).map(|(_, late)| late), Some(30));
    }
}
