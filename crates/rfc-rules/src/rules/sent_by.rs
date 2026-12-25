//! The sent-by of a top Via: with the branch, what names the transaction a
//! request belongs to (RFC 3261 §17.2.3), since two clients may pick one
//! branch.

use std::collections::BTreeMap;

use sip_message::header::SentBy;
use sip_message::sniff;

use crate::rules::branch::BranchName;
use crate::wire::Msg;

/// A Via sent-by as a key: the host ignoring case, the port 5060 where the Via
/// omits it (RFC 3261 §18.1.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SentByKey {
    host: String,
    port: u16,
}

impl From<&SentBy> for SentByKey {
    fn from(sent_by: &SentBy) -> Self {
        let sent_by = sent_by.as_borrowed();
        SentByKey {
            host: sent_by.host().to_ascii_lowercase(),
            port: sent_by.port().unwrap_or(5060),
        }
    }
}

/// The sent-by naming the transaction each message of a view belongs to: its
/// own top Via's, which a response echoes (RFC 3261 §8.2.6.2). A message whose
/// Via does not read is named by the first that does on its call and branch,
/// so it pairs by those two alone.
#[derive(Debug, Default)]
pub(crate) struct SentBys<'m> {
    first: BTreeMap<(&'m str, BranchName<'m>), SentByKey>,
}

impl<'m> SentBys<'m> {
    /// The sent-bys of `msgs`, a view's stream in observation order.
    pub(crate) fn of(msgs: &'m [Msg]) -> Self {
        let mut first = BTreeMap::new();
        for msg in msgs {
            let (Some(branch), Some(own)) = (msg.via_branch.as_deref(), own_sent_by(msg)) else {
                continue;
            };
            first.entry((msg.call_id.as_str(), BranchName(branch))).or_insert(own);
        }
        SentBys { first }
    }

    /// The sent-by naming `msg`'s transaction on `branch`; `None` where the
    /// view reads none there.
    pub(crate) fn naming(&self, msg: &Msg, branch: &str) -> Option<SentByKey> {
        own_sent_by(msg)
            .or_else(|| self.first.get(&(msg.call_id.as_str(), BranchName(branch))).cloned())
    }
}

/// The sent-by of `msg`'s own top Via.
pub(crate) fn own_sent_by(msg: &Msg) -> Option<SentByKey> {
    let via = sniff::top_via(msg.head.as_deref()?)?;
    Some(SentByKey::from(&SentBy::of(&via)))
}
