//! The From and To lines of the INVITE the B2BUA dials, held to the
//! first-ingress bound its next hop reads that new request under (ADR-0001):
//! the line as the mint writes it, angle brackets and, on the From, the tag
//! the B2BUA draws (RFC 3261 §8.1.1.3) included. A From or To that does not
//! fit, stated or relayed, dials no leg.

use sip_ids::TAG_BYTES;
use sip_message::header::{self, HeaderName, NameAddr};
use sip_message::write_check::{self, WriteRefusal};
use sip_message::{FirstIngressBound, SipStr};

use super::{PastBound, UnreadableAddress};

/// The From line the B2BUA mints of `identity` on the INVITE it dials, under
/// a tag of its own, refused where it passes `bound`.
pub fn dialled_from_line(
    identity: &NameAddr,
    bound: &FirstIngressBound,
) -> Result<(), WriteRefusal> {
    let tag = SipStr::owned(&"0".repeat(TAG_BYTES));
    let from = header::From::new(identity.clone()).with_tag(tag);
    write_check::new_request_line(HeaderName::From.as_wire_str(), &from.to_string(), bound)
}

/// The To line the B2BUA mints of `identity` on the INVITE it dials, which
/// carries no tag, refused where it passes `bound`.
pub fn dialled_to_line(identity: &NameAddr, bound: &FirstIngressBound) -> Result<(), WriteRefusal> {
    let to = header::To::new(identity.clone());
    write_check::new_request_line(HeaderName::To.as_wire_str(), &to.to_string(), bound)
}

/// The identity a leg is dialled with: `stated` where a decision stated one,
/// else `relayed`, where the line `line` holds it to fits. One whose line
/// does not fit dials no leg, refused under `field` (the decision's field
/// for a stated one) with none of its text: a stated identity is never
/// replaced by the relayed one.
pub(super) fn dialled_identity(
    stated: Option<NameAddr>,
    relayed: NameAddr,
    line: impl Fn(&NameAddr) -> Result<(), WriteRefusal>,
    (stated_field, relayed_field): (&'static str, &'static str),
) -> Result<NameAddr, UnreadableAddress> {
    let (identity, field) = match stated {
        Some(stated) => (stated, stated_field),
        None => (relayed, relayed_field),
    };
    match line(&identity) {
        Ok(()) => Ok(identity),
        Err(refusal) => {
            Err(UnreadableAddress::past_bound(field, PastBound::IdentityLine, refusal.reason))
        }
    }
}

/// The identity `text` a decision states for the From or To of the leg the
/// B2BUA dials, read as [`super::address::identity`] reads it: a text the
/// wire cannot carry as a header value dials no leg, refused under `field`
/// with none of its text.
pub(super) fn stated_identity(
    field: &'static str,
    text: Option<&str>,
) -> Result<Option<NameAddr>, UnreadableAddress> {
    let Some(text) = text else { return Ok(None) };
    if let Err(refusal) = write_check::header_value(text) {
        let reason = refusal.reason;
        return Err(UnreadableAddress { field, value: String::new(), reason, past: None });
    }
    super::address::identity(field, text).map(Some)
}
