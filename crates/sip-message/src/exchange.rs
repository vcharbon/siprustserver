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
}

/// A dialog as one party's request and the responses to it name it: its
/// Call-ID, From tag and To tag, in that order. A final and its ACK name it
/// alike, as a reliable provisional and its PRACK do; the other party's
/// requests name it reversed, under CSeq numbers of their own (§12.2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DialogSide<'a> {
    call_id: &'a str,
    from_tag: &'a str,
    to_tag: &'a str,
}

impl<'a> DialogSide<'a> {
    /// The side a message carrying `call_id`, `from_tag` and `to_tag` names.
    pub fn new(call_id: &'a str, from_tag: &'a str, to_tag: &'a str) -> Self {
        Self { call_id, from_tag, to_tag }
    }

    /// The side `id` names: `None` without a Call-ID.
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
/// one handshake per dialog side and CSeq: a fork's To tag, or the other
/// party's INVITE under its own numbering, is another. The ACK is a
/// transaction of its own (a 2xx's, §13.2.2.4) or rides the INVITE's branch
/// (a non-2xx's, §17.1.1.3). A reliable provisional rides its INVITE's
/// transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ExchangeId<'a> {
    Transaction(TxnId<'a>),
    Handshake { side: DialogSide<'a>, cseq: u32 },
}

/// The most copies of one exchange a random fault model loses or holds at
/// one endpoint: each exchange completes within its first re-sends, 1.5 s
/// at T1 = 500 ms (RFC 3261 §17.1.1.2).
pub const EXCHANGE_FAULTS_MAX: u8 = 2;

impl<'a> ExchangeId<'a> {
    /// The exchange `id` names: `None` without a Call-ID or a CSeq.
    #[cfg(feature = "sniff")]
    pub fn of(id: &Identity<'a>) -> Option<Self> {
        let txn = TxnId::of(id)?;
        let invite_final = txn.method == "INVITE" && id.status.is_some_and(|s| s >= 200);
        let ack = id.method == Some("ACK");
        match invite_final || ack {
            true => Some(Self::Handshake { side: DialogSide::of(id)?, cseq: txn.cseq }),
            false => Some(Self::Transaction(txn)),
        }
    }
}

/// A reliable provisional: its early dialog's side, its INVITE's CSeq number
/// and its RSeq, which a PRACK's RAck names (RFC 3262 §7.2). Its
/// retransmissions keep all three (§3); the next reliable provisional of the
/// dialog takes the next RSeq, each fork's dialog numbering its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProvisionalId<'a> {
    pub side: DialogSide<'a>,
    pub cseq: u32,
    pub rseq: u64,
}

impl<'a> ProvisionalId<'a> {
    /// The reliable provisional `id` is: `None` on any other message.
    #[cfg(feature = "sniff")]
    pub fn of(id: &Identity<'a>) -> Option<Self> {
        let (side, cseq) = (DialogSide::of(id)?, id.cseq?);
        id.reliable.then_some(Self { side, cseq, rseq: id.rseq? })
    }

    /// The reliable provisional the PRACK `id` acknowledges: `None` on any
    /// other message.
    #[cfg(feature = "sniff")]
    pub fn acked_by(id: &Identity<'a>) -> Option<Self> {
        let side = DialogSide::of(id)?;
        Some(Self { side, cseq: id.rack_cseq?, rseq: id.rack_rseq? })
    }
}

#[cfg(test)]
mod tests;
