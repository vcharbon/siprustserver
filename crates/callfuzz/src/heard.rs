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

/// One change of a call that talks, toward a party that hears the other
/// through it: the audio owed that party from the change to the next one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// The word of the dimension that changes what the other party says, or
    /// `move`, `hold`, `resume` or `reoffer` for a signalled one.
    pub kind: String,
    /// The leg that hears.
    pub to: String,
    /// The recording's instant the change held from: for a signalled one, when
    /// its offerer was delivered the 2xx.
    pub at_ms: u64,
    pub owed_ms: u64,
    /// What was missed before the first heard: all that was owed, where none
    /// was.
    pub interrupted_ms: u64,
    /// What was missed in all.
    pub missed_ms: u64,
    pub never_heard: bool,
}

impl Change {
    /// Whether the audio was not back within `within_ms`; one never heard that
    /// owed no longer than that says nothing.
    pub fn outlasts(&self, within_ms: u64) -> bool {
        self.interrupted_ms > within_ms
    }
}

impl std::fmt::Display for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { kind, to, at_ms, owed_ms, interrupted_ms, never_heard, .. } = self;
        let back = if *never_heard { "none of it heard" } else { "missed before the first heard" };
        write!(f, "{kind} toward {to} at {at_ms} ms: {interrupted_ms} of {owed_ms} ms {back}")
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
    /// cost the party that hears it; a signalled one is measured by packets alone.
    #[serde(default)]
    pub changes: Vec<Change>,
    /// Why each stream its judge could not verify was not judged.
    pub unverified: Vec<String>,
    /// Its findings of the check [`MEDIA`], one per clause; the call's own
    /// facts are its record's.
    pub findings: Vec<Finding>,
}
