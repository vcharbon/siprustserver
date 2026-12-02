//! The edits the rewrite point answers for one message, applied to a copy of
//! it and judged there by the checks the stack holds every message it writes
//! to. Before any is applied, the set is held to what a head may hold under
//! the node's parser limits, its edits and their lines counted, and each edit
//! to a header a built message takes ([`Restatement::Free`]), named by a
//! token, `Reason` only where the message takes it, each line one the wire
//! carries whole within the parser limits and the first-ingress bound where
//! the message is a new request ([`write_check::header_lines`]). An edit
//! stating a header's current lines is no edit. The copy is built in one pass
//! over the head, then held whole ([`freeze`](sip_message::draft::Draft::freeze)),
//! its head to the lines a receiving stack reads, a new request's to the bound
//! its next hop reads it under, and the copy within the largest UDP payload
//! toward an IP literal where the message as built was. The copy is committed
//! whole or discarded whole: a discarded one leaves the message as it was
//! built.

use sip_message::datagram::max_udp_payload;
use sip_message::draft::{Draft, StartKind};
use sip_message::header::{HeaderId, HeaderKey, HeaderName, Restatement};
use sip_message::ip_literal::ip_socket_addr;
use sip_message::parser::custom::scanner::header_block;
use sip_message::write_check;
use sip_message::{FirstIngressBound, SipHeader, SipParserLimits, SipRequest, SipResponse};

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
    let limits = &config.parser_limits;
    let new_request = req.to().tag().is_none();
    let first_ingress = new_request.then_some(&limits.first_ingress);
    let held = Held { reason_taken: true, first_ingress, limits };
    let Some(set) = EditSet::of(edits, req.headers(), held)? else { return Ok(None) };
    let copy = set.applied(req.thaw()).freeze().map_err(|_| Discarded)?;
    within_the_head(copy.image(), limits)?;
    if new_request {
        relay::held_to_first_ingress(&copy, relay::head_bound(config)).map_err(|_| Discarded)?;
    }
    within_the_datagram(req.image(), copy.image(), destination)?;
    Ok(Some(copy))
}

/// `resp` with `edits` applied, sent toward `destination`, under what it
/// takes (`restating`); `Ok(None)` where they leave it as it is.
pub(super) fn response(
    resp: &SipResponse,
    edits: &[Edit],
    restating: Restating,
    config: &B2buaConfig,
    destination: &(String, u16),
) -> Result<Option<SipResponse>, Discarded> {
    let limits = &config.parser_limits;
    let held = Held { reason_taken: restating.reason_taken, first_ingress: None, limits };
    let Some(set) = EditSet::of(edits, resp.headers(), held)? else { return Ok(None) };
    let copy = set.applied(resp.thaw()).freeze().map_err(|_| Discarded)?;
    within_the_head(copy.image(), limits)?;
    within_the_datagram(resp.image(), copy.image(), destination)?;
    Ok(Some(copy))
}

/// The head lines `req` may still gain under the bound its next hop reads it
/// under at first ingress: a new request (one with no To tag) sent with no
/// outbound proxy is held to one; any other message to none.
pub(super) fn lines_left(req: &SipRequest, config: &B2buaConfig) -> Option<usize> {
    let bound = relay::head_bound(config).filter(|_| req.to().tag().is_none())?;
    let lines = header_block(req.image()).ok()?.lines;
    Some(bound.header_lines.saturating_sub(lines))
}

/// What a message's edits are held to.
#[derive(Clone, Copy)]
struct Held<'a> {
    reason_taken: bool,
    first_ingress: Option<&'a FirstIngressBound>,
    limits: &'a SipParserLimits,
}

/// A header an edit names, compared as a lookup compares it: a known
/// header by its id, its compact form and casing alike, an extension header
/// by its name, casing alike.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    Known(HeaderId),
    Extension(String),
}

impl Named {
    fn of(name: &HeaderName) -> Self {
        match name.key() {
            HeaderKey::Known(id) => Named::Known(id),
            HeaderKey::Extension(text) => Named::Extension(text.to_ascii_lowercase()),
        }
    }
}

/// The edits that change a message, one a header, the last stated for a
/// header standing, each with what it names and where it was stated; sorted
/// by what they name.
struct EditSet<'e> {
    edits: Vec<(Named, usize, &'e Edit)>,
}

impl<'e> EditSet<'e> {
    /// The edits of `edits` that change a message carrying `lines`, held to
    /// `held`; `Ok(None)` where none does.
    fn of(
        edits: &'e [Edit],
        lines: &[SipHeader],
        held: Held<'_>,
    ) -> Result<Option<Self>, Discarded> {
        if edits.is_empty() {
            return Ok(None);
        }
        within_a_head(edits, held.limits)?;
        let mut named = Vec::with_capacity(edits.len());
        for (at, edit) in edits.iter().enumerate() {
            taken(edit, held)?;
            named.push((Named::of(&HeaderName::from(edit.name.as_str())), at));
        }
        named.sort();
        let mut last: Vec<(Named, usize)> = Vec::with_capacity(named.len());
        for (name, at) in named {
            match last.last_mut() {
                Some((previous, kept)) if *previous == name => *kept = at,
                _ => last.push((name, at)),
            }
        }
        let current = current_lines(&last, lines);
        let changing: Vec<(Named, usize, &'e Edit)> = last
            .into_iter()
            .zip(current)
            .filter_map(|((name, at), now)| {
                let edit = edits.get(at)?;
                (edit.lines != now).then_some((name, at, edit))
            })
            .collect();
        Ok((!changing.is_empty()).then_some(EditSet { edits: changing }))
    }

    fn names(&self, name: &HeaderName) -> bool {
        let named = Named::of(name);
        self.edits.binary_search_by(|(n, _, _)| n.cmp(&named)).is_ok()
    }

    /// `draft` with every line of each edited header removed, in one pass
    /// over its head, then each edit's lines appended in the order the
    /// edits were stated.
    fn applied<S: StartKind>(&self, draft: Draft<S>) -> Draft<S> {
        let mut in_order: Vec<(usize, &Edit)> =
            self.edits.iter().map(|(_, at, edit)| (*at, *edit)).collect();
        in_order.sort_by_key(|(at, _)| *at);
        let draft = draft.retain(|name| !self.names(name));
        in_order.into_iter().fold(draft, |draft, (_, edit)| {
            let name = HeaderName::from(edit.name.as_str());
            edit.lines.iter().fold(draft, |d, line| d.push_raw(name.clone(), line.clone()))
        })
    }
}

/// The lines `lines` carries of each header `named` names, in one pass.
fn current_lines(named: &[(Named, usize)], lines: &[SipHeader]) -> Vec<Vec<String>> {
    let mut current = vec![Vec::new(); named.len()];
    for line in lines {
        let name = Named::of(&HeaderName::from(line.name.as_str()));
        if let Ok(at) = named.binary_search_by(|(n, _)| n.cmp(&name)) {
            if let Some(slot) = current.get_mut(at) {
                slot.push(line.value.to_string());
            }
        }
    }
    current
}

/// The edit set states no more edits, and no more lines, than a head the
/// node's parser reads may hold.
fn within_a_head(edits: &[Edit], limits: &SipParserLimits) -> Result<(), Discarded> {
    let bound = limits.max_header_lines;
    if edits.len() > bound {
        return Err(Discarded);
    }
    let mut lines = 0usize;
    for edit in edits {
        lines = lines.saturating_add(edit.lines.len());
        if lines > bound {
            return Err(Discarded);
        }
    }
    Ok(())
}

/// `edit` names by a token a header a built message takes, `Reason` only
/// where the message takes it, and states lines the wire carries whole,
/// each within the node's parser limits and held to the first-ingress bound
/// on a new request.
fn taken(edit: &Edit, held: Held<'_>) -> Result<(), Discarded> {
    write_check::header_name(&edit.name).map_err(|_| Discarded)?;
    let free = HeaderName::restatement_of(&edit.name) == Restatement::Free;
    let reason = HeaderName::Reason.matches(&edit.name);
    if !free || (reason && !held.reason_taken) {
        return Err(Discarded);
    }
    write_check::header_lines(&edit.name, &edit.lines, held.first_ingress)
        .map_err(|_| Discarded)?;
    let longest = edit.lines.iter().map(String::len).max().unwrap_or(0);
    let line = edit.name.len().saturating_add(2).saturating_add(longest);
    if line > held.limits.max_header_length {
        return Err(Discarded);
    }
    Ok(())
}

/// The copy's head holds no more lines than a receiving stack's parser,
/// under the node's limits, reads.
fn within_the_head(image: &[u8], limits: &SipParserLimits) -> Result<(), Discarded> {
    let lines = header_block(image).map_err(|_| Discarded)?.lines;
    if lines > limits.max_header_lines {
        return Err(Discarded);
    }
    Ok(())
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
