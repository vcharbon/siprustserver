//! The network an authored case puts between a leg's party and the system,
//! apart from what the party says and from what must be heard: an
//! ordered chain of hops its media crosses. A new kind of hop is one more
//! variant of [`PathHop`].

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::media::StreamStart;

/// What the RTP and RTCP of each party of `legs` cross. Its signalling
/// crosses none of it. Loss, outage, delay and repeats act on what the party
/// sends, drawn from a seed of the leg and the socket, so every run of a case
/// loses the same packets; a stranger's socket stands on no path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CasePath {
    /// The legs whose parties share it, each on one path at most.
    pub legs: Vec<String>,
    /// The hops, from the party to the system.
    pub hops: Vec<PathHop>,
}

/// One hop of a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PathHop {
    /// An address translator, its ports preserved: a party's descriptions
    /// state its private address, and its media leaves from one public
    /// address, the same for every leg of the path.
    Nat {
        /// Each leg's private IP address.
        private: BTreeMap<String, String>,
        /// It lets in only what comes from an address and port the party
        /// sent to (RFC 4787 §5).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        filtered: bool,
        /// The instants it moves every socket to a new public port, no
        /// signalling telling of it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rebinds: Vec<StreamStart>,
    },
    /// `percent` of the packets lost, in runs of `burst`.
    Loss {
        /// The share of the packets lost, at most 100.
        percent: u8,
        /// How many packets in a row each loss takes; absent, one.
        #[serde(default = "one", skip_serializing_if = "is_one")]
        burst: u8,
    },
    /// Every packet lost for a while, wherever the hop stands.
    Outage {
        /// When it begins, against the signalling.
        start: StreamStart,
        /// How long it lasts, in microseconds.
        lasts_us: u64,
    },
    /// Each packet held for `by_us` and up to `jitter_us` more, so one may
    /// overtake another.
    Delay {
        /// How long each packet is held at least, in microseconds.
        by_us: u64,
        /// The most a packet is held beyond `by_us`, drawn per packet, in
        /// microseconds; absent, none.
        #[serde(default, skip_serializing_if = "is_zero")]
        jitter_us: u64,
    },
    /// `percent` of the packets sent twice.
    Duplicate {
        /// The share of the packets sent twice, at most 100.
        percent: u8,
    },
}

fn one() -> u8 {
    1
}

fn is_one(burst: &u8) -> bool {
    *burst == 1
}

fn is_zero(us: &u64) -> bool {
    *us == 0
}
