//! Whether the endpoint that opened an INVITE in view is a hop: RFC 3262 §4
//! has the UAC PRACK, and a proxy that forwarded the INVITE from a wire the
//! view does not hold looks like the one that opened it. At the UAS's own
//! socket the question does not arise: a PRACK from anyone arrives there.

use crate::rules::authorship::{authorship, Authorship};
use crate::rules::correlation::Parties;
use crate::rules::sent_by::own_sent_by;
use crate::rules::via::sender_listens_at;
use crate::wire::{Kind, Msg};

/// Whether the sender of `invite` forwarded it to `uas`: its Via stands above
/// another's (RFC 3261 §16.6 step 8), or another user agent sends requests of
/// the INVITE's From tag inside the dialog straight to `uas`, past an element
/// that did not record-route.
pub(super) fn forwarded(msgs: &[Msg], parties: &Parties<'_>, invite: &Msg, uas: &str) -> bool {
    authorship(invite) == Authorship::Forwarded
        || msgs.iter().any(|m| {
            matches!(m.kind, Kind::Request { .. })
                && m.call_id == invite.call_id
                && m.from_tag == invite.from_tag
                && m.to_tag.as_deref().is_some_and(|t| !t.is_empty())
                && parties.same(&invite.call_id, &m.dst, uas)
                && !sent_by_the_opener(parties, invite, m)
        })
}

/// Whether `request` left a socket of the user agent that sent `invite`: one
/// its transactions tie to it, or one whose Via sends the answers to it, by an
/// address it holds or by the sent-by it wrote on an INVITE of its own.
fn sent_by_the_opener(parties: &Parties<'_>, invite: &Msg, request: &Msg) -> bool {
    let call = invite.call_id.as_str();
    let one_sent_by = || own_sent_by(request).is_some_and(|s| own_sent_by(invite) == Some(s));
    parties.same(call, &request.src, &invite.src)
        || parties.held_on(call, &invite.src).iter().any(|ep| sender_listens_at(request, ep))
        || (authorship(invite) == Authorship::Originated && one_sent_by())
}
