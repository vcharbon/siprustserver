//! What an INVITE's request record holds beyond any request's
//! ([`InviteExchange`], ADR-0055 §2): the 2xx a sent INVITE took and the ACK
//! that 2xx owes (RFC 3261 §13.2.2.4), the 2xx this side sent on a received
//! INVITE and the ACK it awaits (§13.3.1.4), and a leg's dialog-creating
//! INVITE's outcome.

use serde::{Deserialize, Serialize};

use super::emission::RetainedEmission;
use super::outbound_invite::OutboundInvite;
use super::request_record::{RequestOrigin, RequestRecord};

/// A 2xx to an INVITE this side received that still awaits the ACK for it
/// (RFC 3261 §13.3.1.4): the retained emission its ladder repeats, with the
/// two wire facts the discharging ACK carries — so the ACK is matched on what
/// the 2xx said, not on what the dialog records. While held, the INVITE's
/// server transaction is in the RFC 6026 *Accepted* state, so a new INVITE on
/// either face is glare (§14.1) and gets 491. The ladder is always armed
/// (ADR-0032 X5), so the 2xx is held exactly as long as its give-up: the
/// discharging ACK, the give-up, or the call's end lets it go.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unacked2xx {
    /// The To-tag the 2xx carried — the discharging ACK's To-tag.
    pub dialog_tag: String,
    /// The CSeq of the INVITE the 2xx answers — the discharging ACK's CSeq.
    /// Only an ACK echoing this number discharges the obligation, so a
    /// retransmitted *initial* ACK cannot discharge a re-INVITE's.
    pub cseq: i64,
    /// The 2xx as it left, on the §13.3.1.4 ladder ([`super::Repeat::Paced`]).
    pub emission: RetainedEmission,
}

/// A copy of a taken 2xx owed its re-ACK (RFC 3261 §13.2.2.4): its number
/// among the copies counted ([`InviteExchange::copies_received`]) and the
/// instant it arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReAckedCopy {
    /// The copy's number, counting from 1.
    pub copy: u32,
    /// When the copy arrived, in ms on the turn clock.
    pub at_ms: i64,
}

/// The earlier ACKs one dialog keeps ([`InviteExchange::earlier_acks`]).
pub const EARLIER_ACKS_PER_DIALOG: usize = 4;

/// The earlier ACKs one call keeps over its dialogs, beyond each dialog's
/// newest, which the dialog caps bound (ADR-0057 §10).
pub const EARLIER_ACKS_PER_CALL: usize = 16;

/// The ACK the 2xx to an INVITE a dialog sent before its last drew, as it
/// left (§13.2.2.4), with the copies of that 2xx counted on that exchange
/// (ADR-0057 §10): a copy arriving once a later INVITE left is answered by
/// this ACK alone, under the same bound, for as long as the dialog keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlierAck {
    /// The ACK, as the exact datagram that left.
    pub ack: RetainedEmission,
    /// The CSeq of the INVITE whose 2xx the ACK acknowledges, which the ACK
    /// echoes.
    pub invite_cseq: i64,
    /// The Via branch of the ACK's client transaction.
    pub ack_branch: String,
    /// The copies of the 2xx it acknowledges received since that 2xx
    /// (§13.3.1.4), those counted before a later INVITE left included.
    #[serde(default)]
    pub copies_received: u32,
    /// The last of those copies owed its re-ACK.
    #[serde(default)]
    pub re_acked_copy: Option<ReAckedCopy>,
}

impl EarlierAck {
    /// The ACK `record`'s 2xx drew, with its copies' count, once a later
    /// INVITE replaces `record`. `None` when this stack sent no ACK for a 2xx
    /// to it.
    pub fn of(record: &RequestRecord) -> Option<Self> {
        let x = record.invite.as_ref()?;
        Some(EarlierAck {
            ack: x.emitted_ack.clone()?,
            invite_cseq: record.outbound_cseq,
            ack_branch: x.ack_branch.clone()?,
            copies_received: x.copies_received,
            re_acked_copy: x.re_acked_copy,
        })
    }

    /// The record of the INVITE this ACK acknowledges, as it stood once its
    /// ACK left: its CSeq, the ACK and its client transaction, the copies'
    /// count, and `older`, the earlier ACKs it carried. A round the record
    /// holds no image of, as [`crate::helpers::retain_emitted_ack`] opens one.
    pub fn restored(self, older: Vec<EarlierAck>) -> RequestRecord {
        RequestRecord {
            origin: RequestOrigin::Own,
            invite: Some(InviteExchange {
                ack_branch: Some(self.ack_branch),
                emitted_ack: Some(self.ack),
                earlier_acks: older,
                copies_received: self.copies_received,
                re_acked_copy: self.re_acked_copy,
                ..InviteExchange::default()
            }),
            ..RequestRecord::relayed("INVITE", self.invite_cseq, 0)
        }
    }
}

/// An INVITE's exchange beyond its final. A sent INVITE's 2xx is *taken* once
/// its ACK is owed or has left; until then a final still settles the record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteExchange {
    /// Sent: the Via branch of the ACK the INVITE's 2xx drew, which every
    /// repeat of that 2xx is re-ACKed on (§13.2.2.4); the first write stands.
    pub ack_branch: Option<String>,
    /// Sent: the ACK the INVITE's 2xx drew, as the exact datagram a repeated
    /// 2xx re-sends (§13.2.2.4): on a delayed offer it carries the answer only
    /// that ACK supplied (RFC 3264 §4). For a round the record never held,
    /// the ACK of its non-2xx too, which no transaction here re-sends
    /// (ADR-0047).
    pub emitted_ack: Option<RetainedEmission>,
    /// Sent: when the turn that composed [`Self::emitted_ack`] ran, in ms on
    /// the turn clock, written with it: that ACK is sent again only within
    /// 64·T1 of it (RFC 3261 §13.3.1.4), but for a copy of its 2xx. `None` on
    /// an ACK an earlier INVITE restored, which only such a copy draws again.
    #[serde(default)]
    pub emitted_ack_at_ms: Option<i64>,
    /// Sent: the ACKs the 2xx to the INVITEs the dialog sent before this one
    /// drew, newest first, at most [`EARLIER_ACKS_PER_DIALOG`]; a copy of one
    /// of those 2xx is re-ACKed with its own (ADR-0057 §10). A node re-sending
    /// this INVITE from the record sends the newest first: the peer sees no
    /// new INVITE while the one before is unacknowledged (RFC 3261 §14.1, RFC
    /// 6026 §7.1), and a repeated ACK is absorbed (§13.2.2.4).
    #[serde(default)]
    pub earlier_acks: Vec<EarlierAck>,
    /// Sent: the copies of the 2xx the INVITE took received since
    /// (§13.3.1.4), each counted before the rules read it. A copy past the
    /// re-sends a compliant answerer makes draws a re-ACK only T1 after the
    /// last one (ADR-0057 §10).
    #[serde(default)]
    pub copies_received: u32,
    /// Sent: the last copy of that 2xx owed its re-ACK (§13.2.2.4).
    #[serde(default)]
    pub re_acked_copy: Option<ReAckedCopy>,
    /// Sent: the CSeq, in the acknowledging peer's own sequence, of the ACK
    /// the INVITE's 2xx awaits from that peer: armed when the 2xx is taken,
    /// discharged by the ACK leaving — the peer's relayed, or one this stack
    /// composed. While armed the dialog is in RFC 6026 *Accepted*.
    pub awaited_ack_cseq: Option<i64>,
    /// Received: the 2xx this side answered the INVITE with, awaiting its ACK.
    pub answered_2xx: Option<Unacked2xx>,
    /// Sent, on a leg's dialling INVITE: what each dialog it creates starts
    /// from and how the INVITE ended (§12.1.2, §9.1).
    pub dialled: Option<OutboundInvite>,
    /// Received, on a leg's dialog-creating INVITE: the status of the final
    /// this stack sent; `None` while unanswered. Every TU final records itself
    /// here and so does the transaction layer's autonomous 487 to a CANCEL; a
    /// leg carrying one is never sent a second final (§17.2.1).
    pub final_sent: Option<u16>,
    /// Received, on a leg's dialog-creating INVITE: the non-2xx final this
    /// stack sent, as it left. A node serving the call from the record sends
    /// it again until her ACK (RFC 3261 §17.2.1): the record may be ahead of
    /// the wire.
    pub rejection: Option<RetainedEmission>,
    /// Received, on a leg's dialog-creating INVITE without a final: the
    /// latest provisional this stack sent on it, as it left, when that one is
    /// not reliable. A node serving the call from the record sends it again
    /// once (RFC 3261 §13.3.1.1): the record may be ahead of the wire. A
    /// reliable one is repeated by its own ladder (RFC 3262 §3).
    #[serde(default)]
    pub provisional: Option<RetainedEmission>,
    /// Received, on a leg's dialog-creating INVITE: the 2xx this stack
    /// recorded that the transaction layer's autonomous 487 (its answer to the
    /// caller's CANCEL) pre-empted before it reached the wire (§9.2).
    pub answer_preempted: Option<u16>,
    /// Sent, on an INVITE this stack originated on a dialog: its client
    /// transaction ended at Timer B with no response (§17.1.1.2), or the
    /// INVITE could not be sent and its transaction ended the same way. The
    /// INVITE is no longer in progress (§14.1); the record keeps it, so a 2xx
    /// to it arriving later is known owed nothing and dropped unread, no ACK
    /// drawn (RFC 6026 §7.2).
    #[serde(default)]
    pub ended_at_timer_b: bool,
    /// Sent, on a re-INVITE this stack originated: the times it is sent again
    /// where its target refuses it for now, 491 or 500 with a `Retry-After`
    /// (RFC 3261 §14.1, §20.33); 0: such a refusal is its answer.
    #[serde(default)]
    pub retries_left: u8,
    /// Sent, on an INVITE this stack sends again after a refusal, a re-INVITE
    /// refused for now or a dialling one refused for its session interval: the
    /// CSeq the first of its line left under.
    #[serde(default)]
    pub retry_of: Option<i64>,
    /// Sent, on a re-INVITE this stack originated and keeps on its dialog to
    /// wait before its first send ([`crate::Dialog::retry_waits`]): its image
    /// never left, so the send that takes it from the wait is its first.
    #[serde(default)]
    pub kept_unsent: bool,
    /// Sent, on a re-INVITE this stack keeps on its dialog to leave
    /// ([`crate::Dialog::retry_waits`]): its own wait is over, or it had none,
    /// and it waits for the ACK of this side's refusal of the peer's INVITE
    /// ([`crate::Dialog::refused_invite`]) alone.
    #[serde(default)]
    pub due: bool,
    /// Sent, on a relayed INVITE: when the turn that sent its first copy ran,
    /// in ms on the turn clock ([`Self::past_timer_b`]).
    #[serde(default)]
    pub sent_at_ms: Option<i64>,
}

impl InviteExchange {
    /// Whether a 2xx was taken on the sent INVITE: its ACK is owed or left.
    pub fn taken(&self) -> bool {
        self.ack_branch.is_some() || self.awaited_ack_cseq.is_some()
    }

    /// Whether 64·T1 passed by `now_ms` since the relayed INVITE's first copy
    /// left: no copy of it leaves any more (RFC 3261 §17.1.1.2). Its target may
    /// have rung, which the record does not hold: his transaction then outlives
    /// Timer B. An undated one reads past it.
    pub fn past_timer_b(&self, now_ms: i64) -> bool {
        self.sent_at_ms.is_none_or(|at| at.saturating_add(OutboundInvite::TIMER_B_MS) <= now_ms)
    }
}
