//! The scopes one message belongs to, as keys borrowed from its header
//! values: its dialog (RFC 3261 §12), its transaction (§17.1.3, §17.2.3), the
//! exchange whose copies its sender re-sends until the peer reacts, and, for a
//! reliable provisional, the one a PRACK acknowledges (RFC 3262 §7.2). A
//! tag a message lacks reads as empty, and every comparison is exact.

#[cfg(feature = "sniff")]
use crate::sniff::Identity;

/// A dialog: its Call-ID and its two tags, taken unordered, so the requests
/// either party sends in it and the responses to them name it alike (RFC
/// 3261 §12, §12.2.1.1). Two forks of one request are two dialogs: their
/// responses carry two To tags (§12.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DialogId<'a> {
    call_id: &'a str,
    tags: [&'a str; 2],
}

impl<'a> DialogId<'a> {
    /// The dialog of a message carrying `call_id`, `from_tag` and `to_tag`.
    pub fn new(call_id: &'a str, from_tag: &'a str, to_tag: &'a str) -> Self {
        let tags = if from_tag <= to_tag { [from_tag, to_tag] } else { [to_tag, from_tag] };
        Self { call_id, tags }
    }

    /// The dialog's Call-ID.
    pub fn call_id(&self) -> &'a str {
        self.call_id
    }

    /// The dialog's two tags, the lesser first.
    pub fn tags(&self) -> [&'a str; 2] {
        self.tags
    }

    /// The dialog `id` names: `None` without a Call-ID.
    #[cfg(feature = "sniff")]
    pub fn of(id: &Identity<'a>) -> Option<Self> {
        let tag = |t: Option<&'a str>| t.unwrap_or_default();
        Some(Self::new(id.call_id?, tag(id.from_tag), tag(id.to_tag)))
    }
}

/// A transaction: the top Via branch and the CSeq method, an ACK's taken as
/// the INVITE's (RFC 3261 §17.1.3, §17.2.3). The Call-ID and CSeq number keep
/// apart the transactions of messages whose top Via carries no branch. A
/// CANCEL shares its INVITE's branch and is a transaction of its own (§9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TxnId<'a> {
    call_id: &'a str,
    cseq: u32,
    method: &'a str,
    branch: Option<&'a str>,
}

impl<'a> TxnId<'a> {
    /// The transaction of a message carrying `call_id`, CSeq `cseq`
    /// `cseq_method` and top Via branch `branch`.
    pub fn new(call_id: &'a str, cseq: u32, cseq_method: &'a str, branch: Option<&'a str>) -> Self {
        let method = if cseq_method == "ACK" { "INVITE" } else { cseq_method };
        Self { call_id, cseq, method, branch }
    }

    /// The transaction `id` names: `None` without a Call-ID or a CSeq.
    #[cfg(feature = "sniff")]
    pub fn of(id: &Identity<'a>) -> Option<Self> {
        Some(Self::new(id.call_id?, id.cseq?, id.cseq_method?, id.branch))
    }
}

/// What a sender re-sends until its peer reacts, each copy of one message
/// naming one: a transaction's request and every response to it but an
/// INVITE's final, or an INVITE's final, 2xx or not, with the ACK it draws.
/// The final goes again until its ACK arrives (RFC 3261 §13.3.1.4, §17.2.1),
/// one handshake per dialog its To tag names, whether the ACK is a
/// transaction of its own (a 2xx's, §13.2.2.4) or rides the INVITE's branch
/// (a non-2xx's, §17.1.1.3). A reliable provisional rides its INVITE's
/// transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ExchangeId<'a> {
    Transaction(TxnId<'a>),
    Handshake { dialog: DialogId<'a>, cseq: u32 },
}

impl<'a> ExchangeId<'a> {
    /// The exchange of a message of transaction `txn` and dialog `dialog`:
    /// `status` is a response's, `None` on a request, and `ack` says the
    /// request is an ACK.
    pub fn new(txn: TxnId<'a>, dialog: DialogId<'a>, status: Option<u16>, ack: bool) -> Self {
        let invite_final = txn.method == "INVITE" && status.is_some_and(|s| s >= 200);
        match invite_final || (ack && status.is_none()) {
            true => Self::Handshake { dialog, cseq: txn.cseq },
            false => Self::Transaction(txn),
        }
    }

    /// The exchange `id` names: `None` without a Call-ID or a CSeq.
    #[cfg(feature = "sniff")]
    pub fn of(id: &Identity<'a>) -> Option<Self> {
        let ack = id.method == Some("ACK");
        Some(Self::new(TxnId::of(id)?, DialogId::of(id)?, id.status, ack))
    }
}

/// A reliable provisional: its early dialog, its INVITE's CSeq number and its
/// RSeq, which a PRACK's RAck names (RFC 3262 §7.2). Its retransmissions keep
/// all three (§3); the next reliable provisional of the dialog takes the next
/// RSeq, each fork's dialog numbering its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProvisionalId<'a> {
    pub dialog: DialogId<'a>,
    pub cseq: u32,
    pub rseq: u64,
}

impl<'a> ProvisionalId<'a> {
    /// The reliable provisional `id` is: `None` on any other message.
    #[cfg(feature = "sniff")]
    pub fn of(id: &Identity<'a>) -> Option<Self> {
        let (dialog, cseq) = (DialogId::of(id)?, id.cseq?);
        id.reliable.then_some(Self { dialog, cseq, rseq: id.rseq? })
    }

    /// The reliable provisional the PRACK `id` acknowledges: `None` on any
    /// other message.
    #[cfg(feature = "sniff")]
    pub fn acked_by(id: &Identity<'a>) -> Option<Self> {
        let dialog = DialogId::of(id)?;
        Some(Self { dialog, cseq: id.rack_cseq?, rseq: id.rack_rseq? })
    }
}

#[cfg(test)]
mod tests;
