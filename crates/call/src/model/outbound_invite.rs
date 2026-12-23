//! The dialling facts of the dialog-creating INVITE a leg sent
//! ([`OutboundInvite`]): what each dialog a response to it creates starts from
//! (RFC 3261 §12.1.2), and how its client transaction ended. The INVITE's
//! number and image are its request record's
//! ([`RequestRecord`](super::RequestRecord)), which holds these facts.

use serde::{Deserialize, Serialize};
use sip_retransmit::timers::TIMER_B;

/// The INVITE this stack sent to open a leg. Every dialog its responses
/// create carries `our_tag`, its From-tag, and starts its own sequence at the
/// INVITE's CSeq (§12.1.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundInvite {
    pub our_tag: String,
    /// When the INVITE left, epoch ms: the start of its client transaction,
    /// whose bound every deadline of the leg's setup stays inside. Past an
    /// admission its turn awaited it is later than the turn's instant, which
    /// the turn's CDR events keep.
    pub sent_at_ms: i64,
    /// The final the INVITE took: the first final response's status, or 408
    /// for a transaction this stack gave up on (§8.1.3.1). `None` while it
    /// has none.
    pub final_received: Option<u16>,
    /// When the final a response brought arrived, epoch ms; `None` while it
    /// has none, and for a final this stack gave itself.
    #[serde(default)]
    pub final_at_ms: Option<i64>,
    /// The status of the last provisional response (101–199) the INVITE
    /// received before its final: how far the call it attempts got (RFC 3261
    /// §21.1). `None` while it received none.
    #[serde(default)]
    pub last_provisional: Option<u16>,
    /// This stack sent a CANCEL of the INVITE (§9.1).
    pub cancel_sent: bool,
    /// That CANCEL as it left, byte for byte, so a node serving the call from
    /// its record sends it again as it left (RFC 3261 §17.1.2.2); `None`
    /// where no CANCEL left or none could be built. A record written before
    /// this field does not decode.
    #[serde(with = "serde_bytes")]
    pub cancel_image: Option<Vec<u8>>,
    /// Its client transaction reported that nothing answered it, not even a
    /// 100 (RFC 3261 §17.1.1.2, a dead hop), and no response reached the call
    /// since: what the hop may still send is the transaction layer's to close
    /// (§9.1, ADR-0034), not the call's.
    pub hop_dead: bool,
}

impl OutboundInvite {
    /// How long an INVITE that nothing answered is retransmitted: Timer B,
    /// 64·T1 (RFC 3261 §17.1.1.2).
    #[expect(clippy::cast_possible_wrap, reason = "Timer B is the constant 32 s")]
    pub const TIMER_B_MS: i64 = TIMER_B as i64;

    /// When Timer B ends the transaction of an INVITE whose hop is dead,
    /// epoch ms: past it nothing of the INVITE is in flight. `None` while the
    /// hop is not known dead: a 100, which the record does not hold, takes the
    /// transaction out of Timer B.
    pub fn timer_b_at_ms(&self) -> Option<i64> {
        self.hop_dead.then(|| self.sent_at_ms.saturating_add(Self::TIMER_B_MS))
    }

    /// The INVITE `our_tag` names, sent at `sent_at_ms`, with no response and
    /// no CANCEL yet.
    pub fn new(our_tag: impl Into<String>, sent_at_ms: i64) -> Self {
        OutboundInvite {
            our_tag: our_tag.into(),
            sent_at_ms,
            final_received: None,
            final_at_ms: None,
            last_provisional: None,
            cancel_sent: false,
            cancel_image: None,
            hop_dead: false,
        }
    }

    /// Record the provisional `status` the INVITE received as its last, while
    /// it has no final; a `100`, hop-by-hop (§21.1.1), tells nothing of the
    /// call and is not recorded.
    pub fn record_provisional(&mut self, status: u16) {
        if self.final_received.is_none() && (101..=199).contains(&status) {
            self.last_provisional = Some(status);
        }
    }

    /// Record `status` as the INVITE's final; the first final stands
    /// (§17.1.1.2: the transaction takes one).
    pub fn record_final(&mut self, status: u16) {
        self.final_received.get_or_insert(status);
    }

    /// [`record_final`](Self::record_final) of a final a response brought at
    /// `at_ms`, the instant kept with the first final.
    pub fn record_final_at(&mut self, status: u16, at_ms: i64) {
        if self.final_received.is_none() {
            self.final_received = Some(status);
            self.final_at_ms = Some(at_ms);
        }
    }
}
