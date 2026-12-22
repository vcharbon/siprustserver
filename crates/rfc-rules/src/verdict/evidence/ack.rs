//! The payloads of the evidence on the ACK a final draws: owed and never
//! sent, or sent with a CSeq, Require or Route its INVITE does not admit.
//!
//! Each is a newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The ACK whose CSeq number matches no INVITE its stream carried.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `ack_msg`/`invite_cseqs`, and it carries none of the required keys of
/// any other variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckCseqUnmatched {
    /// Index into the view's `msgs` of the ACK the taker took.
    pub ack_msg: usize,
    pub ack_hop: usize,
    pub ack_ts_us: u64,
    /// The CSeq number the ACK carried.
    pub ack_cseq: u32,
    /// The INVITE CSeq numbers the stream had carried when the ACK arrived
    /// — one of which §13.2.2.4 has the ACK reuse.
    pub invite_cseqs: Vec<u32>,
    /// The From tag naming the request stream the ACK rides.
    pub from_tag: String,
}

/// The ACK requiring an option tag its own INVITE never did.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `ack_require_msg`/`extra_tags`, and it carries none of the required keys
/// of any other variant — every other variant naming an `invite_msg` also
/// requires a `cancel_msg` or an `ack_route_msg` this one lacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckRequireNotSubset {
    /// Index into the view's `msgs` of the ACK the emitter sent.
    pub ack_require_msg: usize,
    pub ack_require_hop: usize,
    pub ack_require_ts_us: u64,
    /// Index into the view's `msgs` of the INVITE it acknowledges — the
    /// offer whose option tags bound it.
    pub invite_msg: usize,
    /// The option tags each message required, in wire order.
    pub ack_tags: Vec<String>,
    pub invite_tags: Vec<String>,
    /// Those the ACK required that its INVITE did not — never empty on a
    /// hit.
    pub extra_tags: Vec<String>,
    /// The top-Via branch the ACK shares with its INVITE (§17.1.1.3).
    pub branch: String,
}

/// The non-2xx ACK whose Route values did not state its INVITE's path.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `ack_route_msg`/`ack_routes`, and it carries none of the required keys
/// of any other variant — `CancelRouteDiverged` requires
/// `cancel_msg`/`cancel_routes`, which this one has not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckRouteDiverged {
    /// Index into the view's `msgs` of the ACK the emitter sent.
    pub ack_route_msg: usize,
    pub ack_route_hop: usize,
    pub ack_route_ts_us: u64,
    /// Index into the view's `msgs` of the INVITE it should have echoed.
    pub invite_msg: usize,
    pub invite_hop: usize,
    pub invite_ts_us: u64,
    /// The Route values each message carried, in wire order.
    pub ack_routes: Vec<String>,
    pub invite_routes: Vec<String>,
    /// The top-Via branch the ACK shares with its INVITE (§17.1.1.3).
    pub branch: String,
}

/// The non-2xx INVITE final whose ACK never reached its INVITE's address.
/// Untagged, unambiguous: the only variant carrying `reject_msg`; any other
/// naming an `invite_msg` requires `cancel_msg`, `ack_require_msg` or `ack_route_msg`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnackedReject {
    /// Index into the view's `msgs` of the non-2xx final the emitter sent.
    pub reject_msg: usize,
    pub reject_hop: usize,
    pub reject_ts_us: u64,
    pub status: u16,
    /// Index into the view's `msgs` of the INVITE it answers — the
    /// transaction whose ACK never came.
    pub invite_msg: usize,
    /// The top-Via branch the final shares with that INVITE and with the
    /// ACK §17.1.1.3 owes (all three ride one transaction).
    pub branch: String,
    /// How long the observation kept running after the final,
    /// microseconds. At least the rule's window, or there is no hit.
    pub window_us: u64,
    /// Where the UAC's ACK on the branch went, if not to the INVITE's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_sent_to: Option<String>,
}

/// The dialog-creating 2xx the UAC took and never ACKed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoAck {
    /// Index into the view's `msgs` of the 2xx the emitter took.
    pub final_msg: usize,
    pub final_hop: usize,
    pub final_ts_us: u64,
    /// The dialog the 2xx confirms: the To tag half of the key the missing
    /// ACK would have carried (RFC 3261 §13.2.2.4).
    pub to_tag: String,
    pub status: u16,
    /// Deliveries of that same 2xx to the emitter AFTER the first — the
    /// UAS running its §13.3.1.4 ladder into an ACK that never comes.
    pub retransmits: u32,
    /// How long the OBSERVATION kept running after the 2xx arrived,
    /// microseconds. At least the rule's window, or (in an open
    /// observation) there is no hit: a shorter capture proves truncation.
    pub window_us: u64,
    /// How long the observation kept carrying the CHARGED endpoint's own
    /// traffic after the 2xx. Zero means it never showed that endpoint
    /// again — evidence about the vantage, and never a gate.
    pub emitter_window_us: u64,
    /// Capture-time distance from the 2xx to the first BYE on that dialog.
    /// §13.3.1.4 has an un-ACKed UAS give up after 64*T1 and BYE, so a BYE
    /// here is the dialog going on to die un-confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bye_after_us: Option<u64>,
    /// Who sent that BYE, `ip:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bye_by: Option<String>,
}

/// The 2xx the UAS emitted and then neither saw ACKed nor cleared.
///
/// Untagged: its keys are [`NoAck`]'s less `retransmits` and
/// `emitter_window_us`, so the earlier variant never absorbs it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Uncleared {
    /// Index into the view's `msgs` of the 2xx the emitter sent.
    pub final_msg: usize,
    pub final_hop: usize,
    pub final_ts_us: u64,
    /// The dialog that 2xx confirmed — the To tag the emitter minted.
    pub to_tag: String,
    pub status: u16,
    /// How long the observation kept running after the 2xx, microseconds.
    pub window_us: u64,
}
