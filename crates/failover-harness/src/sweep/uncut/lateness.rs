//! How far from its instant in the uncut run a cell's parties were delivered
//! what both runs delivered them.

use std::collections::HashMap;

use super::observed::{Observed, Seen};
use super::transcript::Transcript;

/// How much later than in the uncut run a datagram was delivered, in ms:
/// below zero when it came early.
pub type Late = i64;

/// Each datagram both runs delivered, and how late `cut` was with it: each run's
/// instants are read from the first datagram it delivered to any party, and a
/// datagram sent again counts by its first delivery. A datagram one run alone
/// delivered is the comparison's to judge ([`super::differences`]), and a
/// keepalive's shift the keepalive rule's.
pub fn lateness(uncut: &Observed, cut: &Observed) -> Vec<(String, Late)> {
    let Some((from, cut_from)) = first_ms(uncut).zip(first_ms(cut)) else { return Vec::new() };
    let since = |ms: u64, from: u64| Late::try_from(ms - from).unwrap_or(Late::MAX);
    let mut found = Vec::new();
    for (party, seen) in &uncut.parties {
        let due = first_deliveries(seen);
        let got = first_deliveries(cut.parties.get(party).map_or(&[][..], Vec::as_slice));
        for (what, ms) in got {
            if let Some((_, due)) = due.iter().find(|(d, _)| *d == what) {
                let late = since(ms, cut_from) - since(*due, from);
                found.push((format!("{party}: {}", what.1), late));
            }
        }
    }
    found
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

    fn of(uncut: &Observed, cut: &Observed) -> Vec<Late> {
        lateness(uncut, cut).into_iter().map(|(_, late)| late).collect()
    }

    /// The runs start at other instants: a datagram is late against its own
    /// run's first one.
    #[test]
    fn each_datagram_is_told_with_its_lateness() {
        let uncut = run(&[("BYE", 3, 2_000), ("INFO", 2, 1_000), ("INVITE", 1, 10)]);
        let cut = run(&[("BYE", 3, 5_600), ("INFO", 2, 1_080), ("INVITE", 1, 110)]);
        let late = lateness(&uncut, &cut);
        let told = |method: &str| late.iter().find(|(w, _)| w.contains(method)).map(|(_, l)| *l);
        assert_eq!((told("INVITE"), told("INFO"), told("BYE")), (Some(0), Some(-20), Some(3_500)));
        assert!(late.iter().all(|(what, _)| what.starts_with("bob: ")));
    }

    /// A request sent again counts once and moves no later one's pair.
    #[test]
    fn a_request_sent_again_hides_no_later_one() {
        let uncut = run(&[("INVITE", 1, 0), ("INFO", 2, 100), ("INFO", 3, 9_000)]);
        let cut = run(&[("INVITE", 1, 0), ("INFO", 2, 100), ("INFO", 2, 600), ("INFO", 3, 9_030)]);
        assert_eq!(of(&uncut, &cut).iter().sum::<Late>(), 30);
    }
}
