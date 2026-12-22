//! A run directory's three data files, read back or written, and the
//! `TRIAGE.md` derived from them.

use std::path::Path;

use serde::de::DeserializeOwned;

use super::finding::{parse_seed, Finding};
use super::message::Message;
use super::verdict::Verdict;
use super::writer::jsonl;

pub const VERDICT: &str = "verdict.json";
pub const FINDINGS: &str = "findings.jsonl";
pub const MESSAGES: &str = "messages.jsonl";
pub const TRIAGE: &str = "TRIAGE.md";

/// A run's data files, in memory.
#[derive(Debug, Clone)]
pub struct RunFiles {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub messages: Vec<Message>,
}

impl RunFiles {
    /// The files under `dir`; an error names the file and line that failed.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let text = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .map_err(|e| format!("{}: {e}", dir.join(name).display()))
        };
        let verdict = serde_json::from_str(&text(VERDICT)?)
            .map_err(|e| format!("{}: {e}", dir.join(VERDICT).display()))?;
        Ok(RunFiles {
            verdict,
            findings: lines(&text(FINDINGS)?, FINDINGS)?,
            messages: lines(&text(MESSAGES)?, MESSAGES)?,
        })
    }

    /// Write the three files and `TRIAGE.md` under `dir`.
    pub fn write(&self, dir: &Path) -> std::io::Result<()> {
        let verdict = serde_json::to_string_pretty(&self.verdict).map_err(std::io::Error::other)?;
        std::fs::write(dir.join(VERDICT), verdict + "\n")?;
        std::fs::write(dir.join(FINDINGS), jsonl(&self.findings))?;
        std::fs::write(dir.join(MESSAGES), jsonl(&self.messages))?;
        std::fs::write(dir.join(TRIAGE), super::triage::render(self))
    }

    /// The messages of `call`, in file order: of the call of that Call-ID,
    /// else of the call(s) of the seed it spells ([`parse_seed`]).
    pub fn messages_of(&self, call: &str) -> Vec<&Message> {
        let by_id: Vec<&Message> = self.messages.iter().filter(|m| m.call_id == call).collect();
        match parse_seed(call) {
            Some(seed) if by_id.is_empty() => {
                let of_seed = |m: &&Message| m.seed.as_deref().and_then(parse_seed) == Some(seed);
                self.messages.iter().filter(of_seed).collect()
            }
            _ => by_id,
        }
    }
}

/// Each non-empty line of `text`, the file `name`'s, as a `T`.
pub(super) fn lines<T: DeserializeOwned>(text: &str, name: &str) -> Result<Vec<T>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| serde_json::from_str(l).map_err(|e| format!("{name}:{}: {e}", i + 1)))
        .collect()
}
