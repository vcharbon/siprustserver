//! SRTP on a leg's endpoint, its keys in the descriptions of the leg (SDES,
//! RFC 4568).
//!
//! What it does not tell apart:
//! - callees that answer under one To tag are one dialog, its keys the last one's;
//! - a second callee's 183 after the first one's 2xx takes over the keys and
//!   the audio;
//! - once a dialog settled a later offer, a 2xx that answers the INVITE
//!   otherwise than an unreliable 18x did is taken for a repeat: neither the
//!   keys nor the audio follow it;
//! - an offer the party makes before the 2xx is keyed for the early dialog that
//!   last settled an exchange;
//! - a hold at the unspecified address is no move: the system's key may stay;
//! - a party that answers early, then from another port, states another key in
//!   the 200: a system that holds to the first answer does not hear it.

use std::collections::BTreeMap;

use rtp_trace::Seen;
use serde::{Deserialize, Serialize};
use srtp::Suite;

mod contexts;
mod description;
pub(super) mod dialogs;
mod draw;
mod endpoint;
mod ends;
pub(super) mod exchange;
mod frames;
mod in_force;
mod judged;
mod leg;
mod plain;
mod taken;
mod writer;

pub(super) use description::is_secured;
pub(super) use ends::Ends;
pub(super) use judged::{failures, key_refused};
pub(super) use leg::Secured;
use plain::Plain;

/// A leg whose party's media is SRTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegSrtp {
    /// The suites its offers state and its answers take, in order.
    pub suites: Vec<Suite>,
    /// What its keys are drawn from, with the leg and the draw's place: no
    /// other leg running meanwhile has both.
    pub nonce: String,
}

/// What a description of the system's states against what an SRTP endpoint
/// takes of it, or may find in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFault {
    /// Its kind, in kebab case.
    pub fault: String,
    /// What was stated, no key in it.
    pub detail: String,
}

impl KeyFault {
    pub(super) fn of(fault: &str, detail: impl Into<String>) -> Self {
        Self { fault: fault.to_string(), detail: detail.into() }
    }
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
    /// The RTP packets that reached its party in clear, as a trace keeps one.
    #[serde(skip)]
    pub plain: Vec<Seen>,
}

#[cfg(test)]
#[path = "end_tests.rs"]
mod end_tests;

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod exchange_tests;

#[cfg(test)]
#[path = "refused_tests.rs"]
mod refused_tests;

#[cfg(test)]
#[path = "declined_tests.rs"]
mod declined_tests;

#[cfg(test)]
#[path = "moved_tests.rs"]
mod moved_tests;

#[cfg(test)]
#[path = "own_key_tests.rs"]
mod own_key_tests;

#[cfg(test)]
#[path = "clear_tests.rs"]
mod clear_tests;

#[cfg(test)]
#[path = "fork_tests.rs"]
mod fork_tests;

#[cfg(test)]
#[path = "restated_tests.rs"]
mod restated_tests;

#[cfg(test)]
#[path = "answered_again_tests.rs"]
mod answered_again_tests;

#[cfg(test)]
#[path = "settled_tests.rs"]
mod settled_tests;

#[cfg(test)]
#[path = "kept_key_tests.rs"]
mod kept_key_tests;

#[cfg(test)]
#[path = "frames_tests.rs"]
mod frames_tests;

#[cfg(test)]
#[path = "sequences_tests.rs"]
mod sequences_tests;

#[cfg(test)]
#[path = "capability_tests.rs"]
mod capability_tests;

#[cfg(test)]
#[path = "settled_address_tests.rs"]
mod settled_address_tests;
