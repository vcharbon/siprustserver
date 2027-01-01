//! SRTP on a leg's endpoint, its keys in the descriptions of the leg (SDES,
//! RFC 4568).

use std::collections::BTreeMap;

use scenario_harness::{Describes, Turn};
use serde::{Deserialize, Serialize};
use srtp::Suite;

/// A leg whose party's media is SRTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegSrtp {
    /// The suites its offers state and its answers take, in order.
    pub suites: Vec<Suite>,
    /// What its keys are drawn from, with the leg and the draw's place: no
    /// other leg running meanwhile has both.
    pub nonce: String,
}

/// What a description of the system's states that no SRTP endpoint takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFault {
    /// Its kind, in kebab case.
    pub fault: String,
    /// What was stated, no key in it.
    pub detail: String,
}

/// What a leg's SRTP did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrtpFigures {
    /// The suite its party last sent under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
    /// The keys its party sent under, and those it followed of the system's.
    pub own_keys: u64,
    pub far_keys: u64,
    /// The packets protected and the packets unprotected, RTCP included.
    pub protected: u64,
    pub unprotected: u64,
    /// The RTP packets that did not unprotect, by reason: never heard.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub refused: BTreeMap<String, u64>,
    /// The RTCP packets that did not, by reason.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub refused_rtcp: BTreeMap<String, u64>,
    /// The packets its party could not protect, by reason: never sent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unsent: BTreeMap<String, u64>,
    /// What the system's descriptions stated that it took no key of.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub faults: Vec<KeyFault>,
}

/// Writes a description as its party states it.
pub(super) struct AsWritten;

impl Describes for AsWritten {
    fn profiled(&self, own: &str) -> String {
        own.to_string()
    }

    fn keyed(&self, own: &str, _turn: Turn<'_>) -> String {
        own.to_string()
    }
}

#[cfg(test)]
#[path = "end_tests.rs"]
mod end_tests;

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod exchange_tests;
