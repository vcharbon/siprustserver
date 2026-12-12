//! The early dialogs a caller ended by her own CANCEL, and the first BYE she
//! sent on each (RFC 3261 §9.1, §12.2.2, §12.3).

use std::collections::BTreeMap;

use crate::wire::{Kind, Msg};

use super::super::correlation::Parties;
use super::message_facts::local_tag_of;

/// One INVITE sent without a To tag, as its two user agents handled it.
struct Establishing<'m> {
    sender: &'m str,
    taker: &'m str,
    from_tag: &'m str,
    /// The To tags the taker sent on a 101-199 to this INVITE, each with the
    /// index of the first provisional that carried it.
    issued: Vec<(&'m str, usize)>,
    /// The sender's first CANCEL of this transaction.
    cancel: Option<usize>,
    /// The taker's first 2xx to that CANCEL.
    cancel_2xx: Option<usize>,
    /// The taker's fresh finals to this INVITE: index and status.
    finals: Vec<(usize, u16)>,
}

/// `(Call-ID, top-Via branch, CSeq number)`: one INVITE transaction and the
/// CANCEL that matches it (§9.1).
type TxnKey<'m> = (&'m str, &'m str, u32);

/// Every establishing INVITE of a view with what its caller and callee did
/// to it, the first 2xx to an INVITE per Call-ID, and the first fresh BYE each
/// user agent sent naming each To tag.
pub(super) struct CancelledEarly<'p, 'm> {
    msgs: &'m [Msg],
    parties: &'p Parties<'m>,
    invites: BTreeMap<TxnKey<'m>, Establishing<'m>>,
    first_invite_2xx: BTreeMap<&'m str, usize>,
    first_bye: BTreeMap<(&'m str, &'m str, &'m str), usize>,
}

impl<'p, 'm> CancelledEarly<'p, 'm> {
    /// The reading of `msgs`, a view's stream in observation order, its user
    /// agents named by `parties`.
    pub(super) fn of(msgs: &'m [Msg], parties: &'p Parties<'m>) -> Self {
        let mut seen = CancelledEarly {
            msgs,
            parties,
            invites: BTreeMap::new(),
            first_invite_2xx: BTreeMap::new(),
            first_bye: BTreeMap::new(),
        };
        for (mi, msg) in msgs.iter().enumerate().filter(|(_, m)| !m.repeat) {
            seen.note(mi, msg);
        }
        seen
    }

    fn note(&mut self, mi: usize, msg: &'m Msg) {
        let call = msg.call_id.as_str();
        let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) else { return };
        let to_tag = msg.to_tag.as_deref().unwrap_or_default();
        let key = (call, branch, msg.cseq);
        match &msg.kind {
            Kind::Request { method } if method.eq_ignore_ascii_case("INVITE") => {
                let from_tag = msg.from_tag.as_deref().unwrap_or_default();
                if to_tag.is_empty() && !from_tag.is_empty() && !call.is_empty() {
                    self.invites.entry(key).or_insert(Establishing {
                        sender: self.parties.sent_by(msg),
                        taker: self.parties.took(msg),
                        from_tag,
                        issued: Vec::new(),
                        cancel: None,
                        cancel_2xx: None,
                        finals: Vec::new(),
                    });
                }
            }
            Kind::Request { method } if method.eq_ignore_ascii_case("CANCEL") => {
                if let Some(invite) = self.invites.get_mut(&key) {
                    if self.parties.sent_by(msg) == invite.sender {
                        invite.cancel.get_or_insert(mi);
                    }
                }
            }
            Kind::Request { method } if method.eq_ignore_ascii_case("BYE") => {
                if !to_tag.is_empty() {
                    self.first_bye.entry((call, self.parties.sent_by(msg), to_tag)).or_insert(mi);
                }
            }
            Kind::Request { .. } => {}
            Kind::Response { status } => self.note_response(mi, msg, key, *status),
        }
    }

    fn note_response(&mut self, mi: usize, msg: &'m Msg, key: TxnKey<'m>, status: u16) {
        let invite_answer = msg.cseq_method.eq_ignore_ascii_case("INVITE");
        if invite_answer && (200..300).contains(&status) {
            self.first_invite_2xx.entry(key.0).or_insert(mi);
        }
        let Some(invite) = self.invites.get_mut(&key) else { return };
        if self.parties.sent_by(msg) != invite.taker {
            return;
        }
        if msg.cseq_method.eq_ignore_ascii_case("CANCEL") {
            if (200..300).contains(&status) && invite.cancel.is_some() {
                invite.cancel_2xx.get_or_insert(mi);
            }
        } else if invite_answer && (101..200).contains(&status) {
            let tag = local_tag_of(msg, true);
            if !tag.is_empty() && !invite.issued.iter().any(|(t, _)| *t == tag) {
                invite.issued.push((tag, mi));
            }
        } else if invite_answer && status >= 200 {
            invite.finals.push((mi, status));
        }
    }

    /// The index of the caller's own CANCEL when the request at `bye` is her
    /// first fresh BYE on an early dialog that CANCEL ended, `None` otherwise
    /// (any other method included). Every clause holds:
    ///   - its From tag is that of an INVITE it sent without a To tag, to the
    ///     user agent that took the BYE;
    ///   - its To tag is one that user agent sent on a 101-199 to that INVITE;
    ///   - the taker's 2xx to her CANCEL of that transaction precedes the
    ///     INVITE's first final, so the CANCEL reached the taker before it;
    ///   - every final to that INVITE is non-2xx and the first precedes the
    ///     BYE, and no 2xx to any INVITE on the Call-ID precedes the BYE;
    ///   - no fresh BYE of hers named that To tag before it.
    pub(super) fn own_cancel_of(&self, bye: usize) -> Option<usize> {
        let msg = &self.msgs[bye];
        let call = msg.call_id.as_str();
        let from_tag = msg.from_tag.as_deref()?;
        let to_tag = msg.to_tag.as_deref()?;
        let (sender, taker) = (self.parties.sent_by(msg), self.parties.took(msg));
        if self.first_bye.get(&(call, sender, to_tag)) != Some(&bye)
            || self.first_invite_2xx.get(call).is_some_and(|&at| at < bye)
        {
            return None;
        }
        self.invites
            .range((call, "", 0)..)
            .take_while(|((c, _, _), _)| *c == call)
            .map(|(_, invite)| invite)
            .filter(|i| (i.sender, i.taker, i.from_tag) == (sender, taker, from_tag))
            .filter(|i| i.issued.iter().any(|&(tag, at)| tag == to_tag && at < bye))
            .find_map(|i| i.ended_by_its_cancel_before(bye))
    }
}

impl Establishing<'_> {
    /// The CANCEL that ended this INVITE before `bye`: its 2xx precedes the
    /// first final, every final is non-2xx, and the first precedes `bye`.
    fn ended_by_its_cancel_before(&self, bye: usize) -> Option<usize> {
        let &(first_final, _) = self.finals.first()?;
        let answered = self.cancel_2xx?;
        let ended = answered < first_final
            && first_final < bye
            && self.finals.iter().all(|&(_, status)| status >= 300);
        ended.then_some(self.cancel?)
    }
}
