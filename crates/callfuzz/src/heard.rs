//! What the parties of a run's calls heard, as JSON lines, `audio.jsonl`:
//! one line per call that carried audio, written as the call ends and read
//! back by a judge that has the run's directory alone.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::carried::Carried;
use crate::out::Finding;

/// The file's name under a run's directory.
pub const AUDIO: &str = "audio.jsonl";

/// The check a call's audio fails, each clause a kind of media failure.
pub const MEDIA: &str = "media";

/// The clause of a change that took longer than a run allows.
pub const SLOW_CHANGE: &str = "media-slow-change";

/// The kind of a change that closes a way of a call.
pub const CLOSING: &str = "closing";

/// What a change came to for the party that hears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// The other party was heard after it.
    Heard,
    /// Nothing was, from the first packet after it until the way closed or the
    /// call ended.
    NeverHeard,
    /// All it owed was waited for in a wait an earlier change began.
    InAnEarlierWait,
    /// It owed nothing before the next one.
    OwedNothing,
    /// It closed the way: nothing was to be heard.
    Closed,
}

/// One change of a call that talks, toward a party that hears the other: the
/// audio owed that party from the change to the next one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// The word of the dimension that changes what the other party says;
    /// `move`, `hold`, `resume` or `reoffer` for an offer accepted; `answer` for
    /// the answer; `exchange` for the time an offer waited for its answer;
    /// [`CLOSING`].
    pub kind: String,
    /// The leg that hears.
    pub to: String,
    /// How long after the answer the change held from: for an offer, when its
    /// offerer was delivered the 2xx.
    pub at_ms: u64,
    pub owed_ms: u64,
    /// The longest wait for a packet that began in it, whenever it ended. Of a way
    /// it closed, how long audio still came.
    pub wait_ms: u64,
    /// The same with nothing allowed for the times the generator did not run.
    pub read_ms: u64,
    /// What never arrived.
    pub missed_ms: u64,
    pub outcome: Outcome,
}

impl Change {
    /// Whether its listener waited longer than `within_ms`, or a way it closed
    /// still carried audio past that.
    pub fn outlasts(&self, within_ms: u64) -> bool {
        self.wait_ms > within_ms
    }

    /// Whether only what the generator read late holds it within `within_ms`: the
    /// system may have been as late, and nothing tells.
    pub fn is_unmeasured(&self, within_ms: u64) -> bool {
        !self.outlasts(within_ms) && self.read_ms > within_ms
    }
}

impl std::fmt::Display for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { kind, to, at_ms, owed_ms, wait_ms, missed_ms, outcome, .. } = self;
        write!(f, "{kind} toward {to} at {at_ms} ms: ")?;
        match outcome {
            Outcome::Closed => write!(f, "audio still came for {wait_ms} ms"),
            Outcome::NeverHeard => write!(f, "nothing heard for the {wait_ms} ms left"),
            _ => write!(f, "{wait_ms} ms without audio, {missed_ms} of {owed_ms} ms missed"),
        }
    }
}

/// What the changes of one kind cost the parties that heard them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cost {
    /// The longest wait of each whose listener heard the other party, or of each
    /// closed way how long audio still came, the least first.
    waits_ms: Vec<u64>,
    missed_ms: u64,
    never_heard: usize,
    in_an_earlier_wait: usize,
    owed_nothing: usize,
}

impl Cost {
    /// What `changes` cost, by kind.
    pub fn of<'c>(changes: impl IntoIterator<Item = &'c Change>) -> BTreeMap<String, Self> {
        let mut costs: BTreeMap<String, Self> = BTreeMap::new();
        for change in changes {
            let cost = costs.entry(change.kind.clone()).or_default();
            cost.missed_ms += change.missed_ms;
            match change.outcome {
                Outcome::Heard | Outcome::Closed => cost.waits_ms.push(change.wait_ms),
                Outcome::NeverHeard => cost.never_heard += 1,
                Outcome::InAnEarlierWait => cost.in_an_earlier_wait += 1,
                Outcome::OwedNothing => cost.owed_nothing += 1,
            }
        }
        costs.values_mut().for_each(|cost| cost.waits_ms.sort_unstable());
        costs
    }

    /// The least that `percent` of the waits do not exceed.
    fn percentile(&self, percent: usize) -> u64 {
        let nth = (self.waits_ms.len() * percent).div_ceil(100);
        self.waits_ms.get(nth.saturating_sub(1)).copied().unwrap_or(0)
    }
}

impl std::fmt::Display for Cost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { waits_ms, missed_ms, never_heard, in_an_earlier_wait, owed_nothing } = self;
        let [median, p99, worst] = [50, 99, 100].map(|percent| self.percentile(percent));
        write!(
            f,
            "{} waited median {median} ms, p99 {p99} ms, worst {worst} ms; {never_heard} never \
             heard, {in_an_earlier_wait} in an earlier wait, {owed_nothing} owed nothing; \
             {missed_ms} ms missed",
            waits_ms.len()
        )
    }
}

/// One call's audio.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub call_id: String,
    /// Whether the call was answered: its parties talked.
    pub talked: bool,
    /// Whether they talked no longer than a listener may miss, so that nothing
    /// missed can fail it.
    #[serde(default)]
    pub too_short: bool,
    /// The words of what its audio was drawn as that came to pass before its
    /// end, each once ([`crate::dims`]).
    pub held: Vec<String>,
    /// What its caller, then its callee, carried; `None` where they never
    /// talked.
    #[serde(default)]
    pub carried: Option<[Carried; 2]>,
    /// The packets the media rules charge to the system, by `<rule>/<kind>`,
    /// whether or not a finding is made of them.
    #[serde(default)]
    pub charged: BTreeMap<String, u64>,
    /// What each change of what its parties say, or of the session they signal,
    /// cost the party that hears it; none where it is not judged by its packets.
    #[serde(default)]
    pub changes: Vec<Change>,
    /// How long each offer waited for its answer, one way of the call each, while
    /// what was said that way was owed no one: it is in no change.
    #[serde(default)]
    pub unmeasured_ms: Vec<u64>,
    /// How long a listener might wait, where the run stated it.
    #[serde(default)]
    pub within_ms: Option<u64>,
    /// The longest the generator itself did not run while the call went on.
    #[serde(default)]
    pub generator_late_ms: u64,
    /// Why each stream its judge could not verify was not judged.
    pub unverified: Vec<String>,
    /// Its findings of the check [`MEDIA`], one per clause; the call's own
    /// facts are its record's.
    pub findings: Vec<Finding>,
}

impl Line {
    /// How many of its changes the call was held to a bound by and no one can tell
    /// whether they kept it ([`Change::is_unmeasured`]).
    pub fn untold(&self) -> usize {
        let Some(within_ms) = self.within_ms else { return 0 };
        self.changes.iter().filter(|change| change.is_unmeasured(within_ms)).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cost_is_the_spread_of_the_waits_that_ended_and_a_count_of_the_others() {
        let change = |kind: &str, wait_ms, outcome| Change {
            kind: kind.into(),
            to: "bob".into(),
            at_ms: 0,
            owed_ms: 400,
            wait_ms,
            read_ms: wait_ms,
            missed_ms: wait_ms,
            outcome,
        };
        let mut changes = vec![change("move", 1, Outcome::Heard); 196];
        changes.extend([90, 80, 21].map(|ms| change("move", ms, Outcome::Heard)));
        changes.extend([
            change("move", 400, Outcome::NeverHeard),
            change("move", 0, Outcome::InAnEarlierWait),
            change("move", 0, Outcome::OwedNothing),
            change("move", 0, Outcome::OwedNothing),
            change(CLOSING, 7, Outcome::Closed),
        ]);
        let costs = Cost::of(&changes);
        let said: Vec<_> = costs.iter().map(|(kind, cost)| format!("{kind}={cost}")).collect();
        assert_eq!(
            said,
            [
                "closing=1 waited median 7 ms, p99 7 ms, worst 7 ms; 0 never heard, \
                 0 in an earlier wait, 0 owed nothing; 7 ms missed",
                "move=199 waited median 1 ms, p99 80 ms, worst 90 ms; 1 never heard, \
                 1 in an earlier wait, 2 owed nothing; 787 ms missed",
            ]
        );
    }
}
