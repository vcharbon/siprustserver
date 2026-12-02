//! The edits the rewrite point answers for one message, applied to a copy of
//! it and judged there by the checks the stack holds every message it writes
//! to: each edited header one a built message takes
//! ([`Restatement::Free`]), `Reason` only where the message takes it, each
//! line one the wire carries whole and the next hop reads at first ingress
//! where the message is a new request ([`write_check::header_lines`]), the
//! copy whole ([`freeze`](sip_message::draft::Draft::freeze)), a new
//! request's head within the bound its next hop reads it under, and the copy
//! within the largest UDP payload toward an IP literal where the message as
//! built was. The copy is committed whole or discarded whole: a discarded
//! one leaves the message as it was built.

use sip_message::datagram::max_udp_payload;
use sip_message::draft::{Draft, StartKind};
use sip_message::header::{HeaderName, Restatement};
use sip_message::ip_literal::ip_socket_addr;
use sip_message::parser::custom::scanner::header_block;
use sip_message::write_check;
use sip_message::{SipRequest, SipResponse};

use super::{Edit, Restating};
use crate::config::B2buaConfig;
use crate::rules::relay;

/// A copy some check refused: the message leaves as it was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Discarded;

/// `req` with `edits` applied, sent toward `destination`; `Ok(None)` where
/// they leave it as it is.
pub(super) fn request(
    req: &SipRequest,
    edits: &[Edit],
    config: &B2buaConfig,
    destination: &(String, u16),
) -> Result<Option<SipRequest>, Discarded> {
    if edits.is_empty() {
        return Ok(None);
    }
    let new_request = req.to().tag().is_none();
    let first_ingress = new_request.then_some(&config.parser_limits.first_ingress);
    taken(edits, true, first_ingress)?;
    let copy = edited(req.thaw(), edits).freeze().map_err(|_| Discarded)?;
    if new_request {
        relay::held_to_first_ingress(&copy, relay::head_bound(config)).map_err(|_| Discarded)?;
    }
    within_the_datagram(req.image(), copy.image(), destination)?;
    Ok((copy.image() != req.image()).then_some(copy))
}

/// `resp` with `edits` applied, sent toward `destination`, under what it
/// takes (`restating`); `Ok(None)` where they leave it as it is.
pub(super) fn response(
    resp: &SipResponse,
    edits: &[Edit],
    restating: Restating,
    destination: &(String, u16),
) -> Result<Option<SipResponse>, Discarded> {
    if edits.is_empty() {
        return Ok(None);
    }
    taken(edits, restating.reason_taken, None)?;
    let copy = edited(resp.thaw(), edits).freeze().map_err(|_| Discarded)?;
    within_the_datagram(resp.image(), copy.image(), destination)?;
    Ok((copy.image() != resp.image()).then_some(copy))
}

/// The head lines `req` may still gain under the bound its next hop reads it
/// under at first ingress: a new request (one with no To tag) sent with no
/// outbound proxy is held to one; any other message to none.
pub(super) fn lines_left(req: &SipRequest, config: &B2buaConfig) -> Option<usize> {
    let bound = relay::head_bound(config).filter(|_| req.to().tag().is_none())?;
    let lines = header_block(req.image()).ok()?.lines;
    Some(bound.header_lines.saturating_sub(lines))
}

/// Every edit names a header a built message takes, `Reason` only where
/// `reason_taken`, and states lines the wire carries whole, held to
/// `first_ingress` on a new request.
fn taken(
    edits: &[Edit],
    reason_taken: bool,
    first_ingress: Option<&sip_message::FirstIngressBound>,
) -> Result<(), Discarded> {
    for edit in edits {
        let free = HeaderName::restatement_of(&edit.name) == Restatement::Free;
        let reason = HeaderName::Reason.matches(&edit.name);
        if !free || (reason && !reason_taken) {
            return Err(Discarded);
        }
        write_check::header_lines(&edit.name, &edit.lines, first_ingress).map_err(|_| Discarded)?;
    }
    Ok(())
}

/// `draft` with each edit applied in order: the header's every line removed,
/// then the edit's lines appended.
fn edited<S: StartKind>(draft: Draft<S>, edits: &[Edit]) -> Draft<S> {
    edits.iter().fold(draft, |draft, edit| {
        let name = HeaderName::from(edit.name.as_str());
        let draft = draft.remove(&name);
        edit.lines.iter().fold(draft, |d, line| d.push_raw(name.clone(), line.clone()))
    })
}

/// The copy `now` stays within the largest UDP payload toward `destination`
/// wherever the message as built, `was`, did. A next hop named by no IP
/// literal is judged where it is sent.
fn within_the_datagram(
    was: &[u8],
    now: &[u8],
    destination: &(String, u16),
) -> Result<(), Discarded> {
    let Some(at) = ip_socket_addr(&destination.0, destination.1) else { return Ok(()) };
    let max = max_udp_payload(at);
    if now.len() > max && was.len() <= max {
        return Err(Discarded);
    }
    Ok(())
}
