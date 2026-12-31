//! A request the call takes part in ([`RequestRecord`], ADR-0055 §2): relayed
//! from the peer leg, this stack's own, received and held for a later answer,
//! or received and answered with a 2xx that awaits its ACK. A record has a
//! sent half (the request this side put on the dialog: its CSeq, branch, image
//! and destination) and a received half (the request this side received and
//! owes a final: the originator's for a relay, the request itself for a held
//! record). An INVITE's record carries its exchange beyond the final
//! ([`InviteExchange`]). A record lives where its transaction does — a leg's
//! dialog-creating INVITE on the leg, any other on the dialog holding it —
//! until that transaction settles, through the dialog's retirement, so a
//! restored record rebuilds each transaction from it.

use serde::{Deserialize, Serialize};
use sip_retransmit::timers::{T2, TIMER_F};

use super::dialog::{Dialog, DialogId};
use super::invite_exchange::InviteExchange;
use super::leg::Leg;
use super::outbound_invite::OutboundInvite;
use super::relay_owner::RelayOwner;
use super::sdp_session::PeerDescribed;

/// Host/port destination a request left toward.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPort {
    pub host: String,
    pub port: u16,
}

/// Where a request record comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RequestOrigin {
    /// Relayed from the peer leg: this side sent it on the dialog holding the
    /// record for the originator's request its received half names.
    #[default]
    Relayed,
    /// This stack's own request, sent on the dialog holding the record.
    Own,
    /// Received on the dialog holding the record and owed a final a service
    /// gives on a later turn; nothing was sent for it.
    Held,
    /// Received and answered by this stack: a leg's dialog-creating INVITE,
    /// or an INVITE whose 2xx awaits its ACK on the dialog holding the record
    /// (RFC 3261 §13.3.1.4). Nothing was sent for it.
    Received,
}

/// The dialog usage a request belongs to (RFC 5057 §3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DialogUsage {
    /// The INVITE usage: the session the dialog carries.
    #[default]
    Session,
    /// A subscription, by its event package and `id` (RFC 6665 §4.5): the
    /// implicit one a REFER opens (RFC 3515 §2.4.4), the one a NOTIFY reports.
    Subscription { event: String, id: Option<String> },
}

/// The [`RequestRecord::author`] of the keepalive OPTIONS: the id of the rule
/// that sends it.
pub const KEEPALIVE_AUTHOR: &str = "keepalive";

/// The [`RequestRecord::author`] of the UPDATE or re-INVITE that refreshes a
/// session on this stack's own account (ADR-0094): the id of the rule that
/// sends it.
pub const SESSION_REFRESH_AUTHOR: &str = "session-refresh";

/// The transaction this side put on the wire for a record: what a client
/// transaction rebuilt from the record retransmits under the same branch
/// (RFC 3261 §17.1.2.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentRequest {
    /// The top-Via branch the request left with: its client transaction.
    pub branch: String,
    /// The request as it left, byte for byte.
    #[serde(with = "serde_bytes")]
    pub image: Vec<u8>,
    /// The wire destination it was sent to.
    pub destination: HostPort,
}

/// One request of the call still open.
///
/// The received half (`inbound_cseq` and the `source_*` lines) holds the
/// originator's own bytes as text, so a response to it echoes them unaltered
/// (RFC 3261 §8.2.6.2); an own record has none. The dialling INVITE's record
/// on a dialog it created holds no [`SentRequest`]: the leg's record of that
/// INVITE holds its one image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRecord {
    pub method: String,
    pub origin: RequestOrigin,
    /// The usage the request belongs to.
    pub usage: DialogUsage,
    /// The CSeq number this side sent the request with on the dialog holding
    /// the record; 0 for a received record, which sent nothing.
    pub outbound_cseq: i64,
    /// The transaction this side sent; `None` for a received record, for the
    /// dialling INVITE on a dialog it created, and for an INVITE whose
    /// transaction the record never held.
    pub sent: Option<SentRequest>,
    /// When the record's transaction ends with no final: the sent request's
    /// Timer F, the sent INVITE's bound, run from its first copy, or the
    /// instant its Timer B ended it
    /// ([`InviteExchange::ended_at_timer_b`](super::InviteExchange)), or the held
    /// request's answer deadline ([`RequestRecord::HELD_ANSWER_MS`]). `None` for
    /// a received INVITE and for an INVITE whose transaction the record never
    /// held; a dialog's record of the dialling INVITE reads the leg's
    /// ([`invite_deadline`](crate::helpers::invite_deadline)).
    pub deadline_ms: Option<i64>,
    /// The CSeq number of the received request this side owes a final to; 0
    /// for an own record.
    pub inbound_cseq: i64,
    pub source_vias: Vec<String>,
    pub source_call_id: String,
    pub source_from: String,
    /// The dialog of `source_call_id` the originator sent the request on, by
    /// the tags of its To and From ([`Self::sent_on`]). `None` where the
    /// record names no such request.
    pub source_dialog: Option<Box<DialogId>>,
    pub source_to: String,
    /// This relayed (re-)INVITE's originator holds this stack's final (the
    /// call's teardown 487, §15.1.2, or a service's reject) and the request
    /// toward the target is CANCELled (RFC 3261 §9.1): the target's final
    /// resolves locally, never relayed; a crossing 2xx is ACKed and absorbed.
    pub cancelled: bool,
    /// The originator CANCELled this relayed re-INVITE and the CANCEL went on
    /// toward its target, while the originator holds no final yet: the
    /// target's final, a 487 or a 2xx that crossed the CANCEL, is relayed to
    /// her as any relayed final (ADR-0065).
    pub cancel_relayed: bool,
    /// That relayed CANCEL as it left, byte for byte, so a node serving the
    /// call from its record sends it again as it left (RFC 3261 §17.1.2.2);
    /// `None` where none was relayed. A record written before this field
    /// does not decode.
    #[serde(with = "serde_bytes")]
    pub cancel_image: Option<Vec<u8>>,
    /// The originator's request offered reliable provisionals — `100rel` in its
    /// own `Require` or `Supported` (RFC 3262 §3). The request this stack built
    /// toward the target may offer it where the originator did not (a declared
    /// advertisement), so the originator's licence is recorded here: a
    /// reliable provisional relays reliably only under it; without it the
    /// provisional relays unreliably and this stack acknowledges the responder
    /// itself.
    pub offered_100rel: bool,
    /// The request carried a description (RFC 3264): for a relay, the
    /// originator's; for an own record, this stack's re-INVITE or UPDATE. An
    /// offer on an INVITE or an UPDATE, or on a PRACK whose provisional carried
    /// no offer of its own (RFC 3262 §5). An offerless INVITE has its offer
    /// made by the answerer; a PRACK answering its provisional's offer is
    /// `false`. On a relay of another method it records a body only, never
    /// read as an offer (RFC 3264 §4).
    pub offered: bool,
    /// The originator's offer this request carried, as it left on the target
    /// leg: the description the relayed answer is laid on (RFC 3264 §6).
    /// `None` where it carried no offer, or one this stack could not read.
    #[serde(default)]
    pub offer_crossed: Option<Box<PeerDescribed>>,
    /// The originator's request's `Timestamp` value, which the response
    /// relayed back to it echoes (RFC 3261 §8.2.6.1); `None` where it stated
    /// none.
    pub source_timestamp: Option<String>,
    /// The worker that sent the request, by ordinal and worker identity: its
    /// client transaction carries it, and the final returns there (RFC 3261
    /// §18.2.2). The default names no worker.
    pub relayed_by: RelayOwner,
    /// The rule whose action sent this stack's own request, by its id: what a
    /// service reads to know a request, and its timeout, for its own. `None`
    /// for a request no rule's action sent (a relay, a held request, the
    /// engine's own PRACK).
    pub author: Option<String>,
    /// This stack's own request, of a method a 500 may have sent again, that a
    /// 500 answers for good (ADR-0073): it is itself the resend of one a 500
    /// refused behind a later request of its dialog (RFC 3261 §12.2.2), or a
    /// later own request of its method and usage left on that dialog after it.
    pub resend_barred: bool,
    /// An INVITE's exchange beyond its final; `None` on any other method.
    pub invite: Option<InviteExchange>,
}

impl RequestRecord {
    /// How long a sent non-INVITE request awaits its final: Timer F, 64·T1
    /// (RFC 3261 §17.1.2.2).
    #[expect(clippy::cast_possible_wrap, reason = "Timer F is the constant 32 s")]
    pub const TIMER_F_MS: i64 = TIMER_F as i64;

    /// How long a held non-INVITE request waits for the service's final
    /// before the platform answers it: the originator's Timer F less T2, the
    /// interval its last retransmissions are paced at, so the final reaches
    /// it before its transaction gives up (RFC 4320 §4.2).
    #[expect(clippy::cast_possible_wrap, reason = "Timer F and T2 are constants")]
    pub const HELD_ANSWER_MS: i64 = (TIMER_F - T2) as i64;

    /// A relay of `method` sent at `outbound_cseq` for the originator's
    /// request at `inbound_cseq`; nothing else is known of it yet.
    pub fn relayed(method: &str, outbound_cseq: i64, inbound_cseq: i64) -> Self {
        RequestRecord {
            method: method.into(),
            origin: RequestOrigin::Relayed,
            usage: DialogUsage::Session,
            outbound_cseq,
            sent: None,
            deadline_ms: None,
            inbound_cseq,
            source_vias: Vec::new(),
            source_call_id: String::new(),
            source_from: String::new(),
            source_dialog: None,
            source_to: String::new(),
            cancelled: false,
            cancel_relayed: false,
            cancel_image: None,
            offered_100rel: false,
            offered: false,
            offer_crossed: None,
            source_timestamp: None,
            relayed_by: RelayOwner::default(),
            author: None,
            resend_barred: false,
            invite: (method == "INVITE").then(InviteExchange::default),
        }
    }

    /// Whether this relayed request was sent by the peer of `dialog`, one of
    /// `leg`'s, on that dialog, whatever dialog the relay is on.
    pub fn sent_on(&self, leg: &Leg, dialog: &Dialog) -> bool {
        self.is_relay()
            && self.source_call_id == leg.call_id
            && self
                .source_dialog
                .as_ref()
                .is_some_and(|id| id.our_tag == dialog.our_tag && id.peer_tag == dialog.peer_tag)
    }

    /// This stack's own `method` sent as `sent` at `outbound_cseq`, awaiting
    /// its final until `deadline_ms`.
    pub fn own(
        method: &str,
        outbound_cseq: i64,
        sent: SentRequest,
        deadline_ms: i64,
        usage: DialogUsage,
    ) -> Self {
        RequestRecord {
            origin: RequestOrigin::Own,
            usage,
            sent: Some(sent),
            deadline_ms: Some(deadline_ms),
            ..RequestRecord::relayed(method, outbound_cseq, 0)
        }
    }

    /// The dialling INVITE of a leg, numbered `cseq` and sent as `sent`
    /// (`None` where its image is not kept), with its dialling facts.
    pub fn dialled(cseq: i64, sent: Option<SentRequest>, dialled: OutboundInvite) -> Self {
        RequestRecord {
            origin: RequestOrigin::Own,
            sent,
            invite: Some(InviteExchange { dialled: Some(dialled), ..InviteExchange::default() }),
            ..RequestRecord::relayed("INVITE", cseq, 0)
        }
    }

    /// The dialling INVITE numbered `cseq` on a dialog it created: its image
    /// and dialling facts are the leg's record's.
    pub fn dialled_on_dialog(cseq: i64) -> Self {
        RequestRecord { origin: RequestOrigin::Own, ..RequestRecord::relayed("INVITE", cseq, 0) }
    }

    /// An INVITE this stack received numbered `cseq` and answers itself.
    pub fn received_invite(cseq: i64) -> Self {
        RequestRecord {
            origin: RequestOrigin::Received,
            ..RequestRecord::relayed("INVITE", 0, cseq)
        }
    }

    /// Whether this side sent the request: a relayed or own record.
    pub fn is_sent(&self) -> bool {
        matches!(self.origin, RequestOrigin::Relayed | RequestOrigin::Own)
    }

    /// Whether the record is a relay.
    pub fn is_relay(&self) -> bool {
        self.origin == RequestOrigin::Relayed
    }

    /// Whether the record is this stack's own request.
    pub fn is_own(&self) -> bool {
        self.origin == RequestOrigin::Own
    }

    /// Whether the record is a received request held for a later answer.
    pub fn is_held(&self) -> bool {
        self.origin == RequestOrigin::Held
    }

    /// Whether the record is a keepalive probe: the in-dialog OPTIONS the
    /// keepalive rule sends ([`KEEPALIVE_AUTHOR`]), not one a service sends
    /// on its own.
    pub fn is_keepalive(&self) -> bool {
        self.is_own()
            && self.method == "OPTIONS"
            && self.author.as_deref() == Some(KEEPALIVE_AUTHOR)
    }

    /// Whether the record is this stack's own refresh of a session
    /// ([`SESSION_REFRESH_AUTHOR`]), an UPDATE or a re-INVITE.
    pub fn is_session_refresh(&self) -> bool {
        self.is_own() && self.author.as_deref() == Some(SESSION_REFRESH_AUTHOR)
    }

    /// The branch the sent request left with; `None` where the record holds
    /// no sent transaction.
    pub fn branch(&self) -> Option<&str> {
        self.sent.as_ref().map(|s| s.branch.as_str())
    }

    /// Whether the record is an INVITE's.
    pub fn is_invite(&self) -> bool {
        self.invite.is_some()
    }

    /// The CSeq the record's request first left under: its own, or for a
    /// re-INVITE sent again after a refusal for now, that of the first of its
    /// line ([`InviteExchange::retry_of`]).
    pub fn first_cseq(&self) -> i64 {
        self.invite.as_ref().and_then(|x| x.retry_of).unwrap_or(self.outbound_cseq)
    }

    /// Whether a final this side receives still settles the record: a sent
    /// non-INVITE until its final; a relayed INVITE until a 2xx is taken for
    /// it. An INVITE this stack sent on its own account settles through its
    /// dialog's INVITE exchange, not as an answered record.
    pub fn awaits_final(&self) -> bool {
        match &self.invite {
            None => self.is_sent(),
            Some(exchange) => self.is_relay() && !exchange.taken(),
        }
    }

    /// Whether the record's sent half is the request a final numbered `cseq`
    /// for `method`, on the client transaction `branch`, answers: a record
    /// holding its sent transaction by that transaction's branch (RFC 3261
    /// §17.1.3), so a final to another request reusing the number answers
    /// nothing here; one holding none by its number. A branch compares
    /// ignoring case (§7.3.1).
    pub fn answered_by(&self, method: &str, cseq: i64, branch: Option<&str>) -> bool {
        let transaction = match &self.sent {
            Some(sent) => branch.is_some_and(|b| b.eq_ignore_ascii_case(&sent.branch)),
            None => true,
        };
        self.awaits_final() && transaction && self.outbound_cseq == cseq && self.method == method
    }
}
