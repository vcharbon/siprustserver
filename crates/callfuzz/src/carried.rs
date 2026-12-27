//! What a system under test recorded of the media of a call, one JSON line
//! per relay session it released, held to what the call's parties sent and
//! took. A packet more or less is no finding: one on its way as a session
//! opens or ends is counted at one end alone.

use scenario_harness::ListenerQuality;
use serde::{Deserialize, Serialize};

use crate::heard::MEDIA;
use crate::out::Finding;

/// The file of a run's records under its directory.
pub const RECORDS: &str = "media-records.jsonl";

/// The clause of a call whose record counts others than its parties do.
pub const MISCOUNTED: &str = "record-miscounted";

/// The clause of a call that talked and has no record with its counts.
pub const UNRECORDED: &str = "record-missing";

/// What a party sent toward the system and took from it, RTP and RTCP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    pub sent: u64,
    /// Those of `sent` the system may take or leave: from a port its party
    /// had left.
    pub optional: u64,
    pub taken: u64,
    /// The least time of audio one of its packets holds.
    pub ptime_ms: u64,
}

/// The counts of one side of a session, as the system's record states them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub struct Side {
    pub received: Tally,
    pub sent: Tally,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub struct Tally {
    pub packets: u64,
}

/// One session's record: the caller's side, then the called party's, `None`
/// where the system had no count.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Record {
    /// The session's name, which holds the caller's Call-ID between bars.
    pub incarnation: String,
    pub caller: Option<Side>,
    pub callee: Option<Side>,
}

impl Record {
    fn is_of(&self, call_id: &str) -> bool {
        self.incarnation.contains(&format!("|{call_id}|"))
    }

    fn sides(&self) -> Option<[Side; 2]> {
        Some([self.caller?, self.callee?])
    }
}

/// The findings of the call `call_id`, whose caller, then callee, carried
/// `parties`: what its `records` count together, against each, by more than
/// the listener's failing threshold of audio.
pub fn findings(call_id: &str, parties: &[Carried; 2], records: &[Record]) -> Vec<Finding> {
    let sessions: Vec<[Side; 2]> =
        records.iter().filter(|r| r.is_of(call_id)).filter_map(Record::sides).collect();
    let finding = |clause: &str, observed: Vec<String>| Finding {
        check: MEDIA.into(),
        clause: clause.into(),
        observed: Some(observed.join("; ")),
        ..Finding::default()
    };
    if sessions.is_empty() {
        return vec![finding(UNRECORDED, vec!["no record counts its media".into()])];
    }
    let mut wrong = Vec::new();
    for (nth, party) in ["caller", "callee"].into_iter().enumerate() {
        let counted = |of: fn(&Side) -> Tally| -> u64 {
            sessions.iter().map(|sides| of(&sides[nth]).packets).sum()
        };
        let Carried { sent, optional, taken, ptime_ms } = parties[nth];
        let owed = sent.saturating_sub(optional)..=sent;
        let far = parties[1 - nth].ptime_ms;
        for (what, counted, held, ptime_ms) in [
            ("received", counted(|side| side.received), owed, ptime_ms),
            ("sent", counted(|side| side.sent), taken..=taken, far),
        ] {
            let off = held.start().saturating_sub(counted).max(counted.saturating_sub(*held.end()));
            if u128::from(off * ptime_ms) > ListenerQuality::DEFAULT.fails_past.as_millis() {
                let end = if what == "sent" { "took" } else { "sent" };
                wrong.push(format!("{party} {what} {counted}, the party {end} {}", held.end()));
            }
        }
    }
    (!wrong.is_empty()).then(|| finding(MISCOUNTED, wrong)).into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARTIES: [Carried; 2] = [
        Carried { sent: 400, optional: 100, taken: 390, ptime_ms: 20 },
        Carried { sent: 395, optional: 0, taken: 300, ptime_ms: 20 },
    ];

    /// The record of a call's session: what each side received and sent.
    fn record(call_id: &str, [caller, callee]: [(u64, u64); 2]) -> Record {
        let side = |(received, sent)| {
            let tally = |packets| Tally { packets };
            Some(Side { received: tally(received), sent: tally(sent) })
        };
        let incarnation = format!("w0|{call_id}|tag#1");
        Record { incarnation, caller: side(caller), callee: side(callee) }
    }

    fn clauses(records: &[Record]) -> Vec<String> {
        findings("c1", &PARTIES, records).into_iter().map(|f| f.clause).collect()
    }

    #[test]
    fn a_record_within_half_a_second_of_audio_is_right() {
        for (received, sent) in [(300, 390), (400, 365), (275, 415), (425, 390)] {
            let own = record("c1", [(received, sent), (395, 300)]);
            assert!(clauses(&[own]).is_empty(), "{received} {sent}");
        }
    }

    #[test]
    fn a_count_off_by_more_is_a_finding_whichever_it_is() {
        for sides in [
            [(274, 390), (395, 300)],
            [(426, 390), (395, 300)],
            [(400, 364), (395, 300)],
            [(400, 390), (369, 300)],
            [(400, 390), (395, 326)],
        ] {
            assert_eq!(clauses(&[record("c1", sides)]), [MISCOUNTED], "{sides:?}");
        }
    }

    /// An opening released with zero counts adds none; another call's record
    /// and one without counts are no record of it.
    #[test]
    fn a_call_is_held_to_its_own_records_together() {
        let (own, none) = ([(400, 390), (395, 300)], [(0, 0); 2]);
        assert!(clauses(&[record("c1", none), record("c1", own), record("c11", own)]).is_empty());
        let uncounted = Record { caller: None, ..record("c1", own) };
        assert_eq!(clauses(&[record("c11", own), uncounted]), [UNRECORDED]);
    }
}
