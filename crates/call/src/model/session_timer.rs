//! The session timer (RFC 4028) the stack runs with one leg's party on its own
//! account ([`LegSessionTimer`], ADR-0094). It holds no instant: the refresh
//! and the expiry are the leg's [`TimerType::SessionRefresh`] and
//! [`TimerType::SessionExpiry`] in the call's ledger.
//!
//! [`TimerType::SessionRefresh`]: super::timer::TimerType::SessionRefresh
//! [`TimerType::SessionExpiry`]: super::timer::TimerType::SessionExpiry

use serde::{Deserialize, Serialize};

use crate::features::SessionTimer;

/// The negotiation and the state of the stack's own session timer on a leg.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegSessionTimer {
    /// What the decision stated for the leg's side when the leg took it.
    pub wanted: SessionTimer,
    /// What the last 2xx to an INVITE or UPDATE settled; `None` before one.
    pub running: Option<RunningSessionTimer>,
    /// The largest `Min-SE` of the party's 422s and requests on the leg, in
    /// seconds; `0` before one.
    pub min_se_seen: u32,
    /// Whether the party takes an UPDATE: its last `Allow` lists it, until it
    /// refuses one as a method it does not serve.
    pub peer_takes_update: bool,
    /// What the party's open INVITE and UPDATE ask of the timer, for the 2xx
    /// this stack answers each with, at most [`ASKED_TIMERS_PER_LEG`]. Written
    /// by [`note_asked`](Self::note_asked).
    pub asked: Vec<AskedSessionTimer>,
    /// The refusals this stack's refreshes drew since the last 2xx.
    pub refused: u8,
}

/// How many requests [`LegSessionTimer::asked`] keeps: a re-INVITE, and the
/// UPDATE that may cross it (RFC 3311 §5.1).
pub const ASKED_TIMERS_PER_LEG: usize = 2;

/// A session timer a 2xx started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningSessionTimer {
    pub interval_sec: u32,
    pub refresher: RefreshedBy,
}

/// Who refreshes a leg's session, whichever side sends the next request: the
/// `uac` and `uas` of RFC 4028 name a side of one transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RefreshedBy {
    Us,
    Peer,
}

/// What one INVITE or UPDATE of the party asks of the timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedSessionTimer {
    /// The request's CSeq number.
    pub cseq: i64,
    /// Whether the request names `timer`, in `Supported` or `Require`.
    pub takes_part: bool,
    /// Its `Session-Expires`, in seconds.
    pub interval_sec: Option<u32>,
    /// Its `Min-SE`, in seconds.
    pub min_se_sec: Option<u32>,
    /// The refresher it names.
    pub refresher: Option<RefreshedBy>,
}

impl LegSessionTimer {
    /// The state of a leg that takes the timer `wanted`, nothing negotiated.
    pub fn new(wanted: SessionTimer) -> Self {
        Self {
            wanted,
            running: None,
            min_se_seen: 0,
            peer_takes_update: false,
            asked: Vec::new(),
            refused: 0,
        }
    }

    /// Keeps what a request asks. A copy of a request kept replaces it; past
    /// [`ASKED_TIMERS_PER_LEG`] the oldest goes.
    pub fn note_asked(&mut self, asked: AskedSessionTimer) {
        self.asked.retain(|a| a.cseq != asked.cseq);
        let past = self.asked.len().saturating_add(1).saturating_sub(ASKED_TIMERS_PER_LEG);
        let kept = std::mem::take(&mut self.asked).into_iter().skip(past);
        self.asked = kept.chain([asked]).collect();
    }

    /// Takes what the request numbered `cseq` asked, its final written.
    pub fn take_asked(&mut self, cseq: i64) -> Option<AskedSessionTimer> {
        let taken = self.asked.iter().find(|a| a.cseq == cseq).copied();
        self.asked.retain(|a| a.cseq != cseq);
        taken
    }
}
