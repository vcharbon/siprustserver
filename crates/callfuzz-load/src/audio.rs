//! The audio of a fuzzed call: each party says a reference voice of its own
//! from the answer to the end of the call, and must hear the other's
//! (`section`). The media player, what it follows of the descriptions and
//! the judgement are the scenario replay's (`pivot_replay::media`); what
//! names the instants a voice starts at is read off the parties' own
//! messages (`steps`).
//!
//! A lane binds the [`Audio`] of a call on its media plane before it builds
//! the call, gives the call's environment its [`addresses`](Audio::addresses),
//! hands its [`Tap`] each datagram a party sends or is delivered, and takes
//! the [`Heard`] once the call ended.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use callfuzz::out::Finding;
use callshapes::generator::{Cell, Transferred};
use pivot_interpreter::{Dir, LegTap};
use pivot_replay::media::{director::Director, plan, plane::MediaPlane, report};
use pivot_replay::spec::{MediaJudging, MediaReplay};
use pivot_schema::bundle::Failure;
use pivot_schema::PivotV3;
use sip_clock::Clock;

mod section;
mod steps;

pub use section::{CALLEE, CALLER};
use steps::{Party, Read, Steps};

/// The check an [`Audio`]'s findings fail, each clause a kind of media
/// failure.
pub const CHECK: &str = "media";

/// Whether a call of `cell` carries audio: one between two parties to its
/// end, whichever early dialog answers.
pub fn carried_by(cell: &Cell) -> bool {
    cell.transfer == Transferred::None
}

/// The audio of one call.
pub struct Audio {
    director: Director,
    document: PivotV3,
    tap: Tap,
}

/// What became of a call's audio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    /// Whether the call was answered: the parties talked. One that was not
    /// owes no audio.
    pub talked: bool,
    /// Each kind of failure of the audio, once.
    pub findings: Vec<Finding>,
}

impl Audio {
    /// The audio of a call between a party on `caller` and one on `callee`,
    /// their media endpoints bound on `plane` at port pairs from `rtp_base`,
    /// under `clock`, the plane's own.
    pub async fn bind(
        plane: &dyn MediaPlane,
        (caller, callee): (IpAddr, IpAddr),
        rtp_base: u16,
        clock: Clock,
    ) -> Result<Self, String> {
        let document = section::document();
        let ips = BTreeMap::from([(CALLER.to_owned(), caller), (CALLEE.to_owned(), callee)]);
        let plans = plan::legs(&document);
        let director =
            Director::bind(plane, plans, &ips, rtp_base, &BTreeMap::new(), clock, false).await;
        let director = director.map_err(|refused| format!("{refused:?}"))?;
        let tap = Tap { legs: director.tap(), steps: Arc::default() };
        Ok(Self { director, document, tap })
    }

    /// Where each role takes its media, for
    /// [`CallEnv::media`](scenario_harness::realcall::CallEnv::media).
    pub fn addresses(&self) -> Vec<(&'static str, SocketAddr)> {
        let at = |role| Some((role, self.director.local(role)?));
        [CALLER, CALLEE].into_iter().filter_map(at).collect()
    }

    /// What follows the call's signalling.
    pub fn tap(&self) -> Tap {
        self.tap.clone()
    }

    /// The call ended: its endpoints gone from `plane`, and what its parties
    /// heard, by the packets that reached them.
    pub async fn finish(self, plane: &dyn MediaPlane) -> Heard {
        let runs = self.director.finish().await;
        if !self.tap.steps().answered() {
            return Heard { talked: false, findings: Vec::new() };
        }
        let judged = report::judge(
            MediaReplay::Shape,
            MediaJudging::default(),
            &plane.media_trace(),
            &runs,
            plane.negotiated_media(),
            &self.document,
        );
        Heard { talked: true, findings: findings(&judged.1) }
    }
}

/// What an [`Audio`] is told of its call.
#[derive(Clone)]
pub struct Tap {
    legs: Arc<dyn LegTap>,
    steps: Arc<Mutex<Steps>>,
}

impl Tap {
    /// The party `role` sent `wire`, or was delivered it where not `sent`. A
    /// datagram of another role, or beside the call's own dialog, is left
    /// aside.
    pub fn datagram(&self, role: &str, sent: bool, wire: &[u8]) {
        let party = match role {
            CALLER => Party::Caller,
            CALLEE => Party::Callee,
            _ => return,
        };
        let read = self.steps().datagram(party, sent, wire);
        if read != Read::Beside {
            self.legs.datagram(role, if sent { Dir::Out } else { Dir::In }, wire);
        }
        if let Read::Meets(step) = read {
            self.legs.step(role, step);
        }
    }

    fn steps(&self) -> std::sync::MutexGuard<'_, Steps> {
        self.steps.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One finding per kind among `failures`, stating each of that kind.
fn findings(failures: &[Failure]) -> Vec<Finding> {
    let mut by_kind: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for failure in failures {
        by_kind.entry(kind(failure)).or_default().push(failure.to_string());
    }
    let finding = |(clause, observed): (String, Vec<String>)| Finding {
        check: CHECK.into(),
        clause,
        observed: Some(observed.join("; ")),
        ..Finding::default()
    };
    by_kind.into_iter().map(finding).collect()
}

/// The name of `failure`'s kind, as a run's verdict spells it.
fn kind(failure: &Failure) -> String {
    let stated = serde_json::to_value(failure).unwrap_or_default();
    stated.get("failure").and_then(|kind| kind.as_str()).unwrap_or_default().to_owned()
}

#[cfg(test)]
#[path = "audio_tests.rs"]
mod tests;
