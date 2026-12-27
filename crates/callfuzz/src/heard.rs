//! What the parties of a run's calls heard, as JSON lines, `audio.jsonl`:
//! one line per call that carried audio, written as the call ends and read
//! back by a judge that has the run's directory alone.

use serde::{Deserialize, Serialize};

use crate::carried::Carried;
use crate::out::Finding;

/// The file's name under a run's directory.
pub const AUDIO: &str = "audio.jsonl";

/// The check a call's audio fails, each clause a kind of media failure.
pub const MEDIA: &str = "media";

/// One call's audio.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub call_id: String,
    /// Whether the call was answered: its parties talked.
    pub talked: bool,
    /// The words of what its audio was drawn as that came to pass before its
    /// end, each once ([`crate::dims`]).
    pub held: Vec<String>,
    /// What its caller, then its callee, carried; `None` where they never
    /// talked.
    #[serde(default)]
    pub carried: Option<[Carried; 2]>,
    /// Why each stream its judge could not verify was not judged.
    pub unverified: Vec<String>,
    /// Its findings of the check [`MEDIA`], one per clause; the call's own
    /// facts are its record's.
    pub findings: Vec<Finding>,
}
