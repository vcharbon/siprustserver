//! The edits the rewrite point answers for one message, applied to a copy of
//! it and judged there by the checks the stack holds every message it writes
//! to. A message is held to the bounds the parser reads a head under, how
//! many lines and how long a line (`name: value`, its value trimmed), or to
//! what the message as built already measures where that is more: an edit
//! set that leaves a message no worse is applied even where the stack built
//! it past a bound. A new request is held to the bounds its next hop reads it
//! under at first ingress besides.
//!
//! Before any edit is applied, cheap refusals: the set states no more edits,
//! and no more lines, than the head may hold; each edit names by a token a
//! header a built message takes ([`Restatement::Free`]), `Reason` only where
//! the message takes it, and states lines the wire carries
//! ([`write_check::header_lines`]), none longer as the edit names it than the
//! head may hold; the edits' own bytes fit the largest UDP payload toward an
//! IP literal where the message as built did. An edit stating a header's
//! current lines is no edit. These never accept alone: the copy, built in one
//! pass over the head and held whole
//! ([`freeze`](sip_message::draft::Draft::freeze)), is what is measured, every
//! line as it is written, and the copy within the largest UDP payload toward
//! an IP literal where the message as built was. The copy is committed whole
//! or discarded whole: a discarded one leaves the message as it was built.

use sip_message::datagram::max_udp_payload;
use sip_message::draft::{Draft, StartKind};
use sip_message::header::{HeaderId, HeaderKey, HeaderName, Restatement};
use sip_message::ip_literal::ip_socket_addr;
use sip_message::parser::custom::scanner::header_block;
use sip_message::write_check;
use sip_message::{SipHeader, SipRequest, SipResponse};

use super::{Edit, Restating};
use crate::config::B2buaConfig;
use crate::rules::relay;

/// A copy some check refused: the message leaves as it was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Discarded;

/// What a head measures, or may: its lines, and its longest line as the
/// parser measures one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Measure {
    lines: usize,
    longest: usize,
}

impl Measure {
    /// What the message whose bytes are `image` and lines `headers`
    /// measures.
    fn of(image: &[u8], headers: &[SipHeader]) -> Result<Self, Discarded> {
        let lines = header_block(image).map_err(|_| Discarded)?.lines;
        let longest = headers
            .iter()
            .map(|h| line_length(h.name.as_str(), h.value.as_str()))
            .max()
            .unwrap_or(0);
        Ok(Measure { lines, longest })
    }

    /// What a copy of a message measuring `self` may measure under
    /// `bounds`: each bound, or the message's own measure where it is more.
    fn allowed(self, bounds: Measure) -> Measure {
        Measure { lines: bounds.lines.max(self.lines), longest: bounds.longest.max(self.longest) }
    }

    /// Whether `self` is within `allowed`.
    fn within(self, allowed: Measure) -> bool {
        self.lines <= allowed.lines && self.longest <= allowed.longest
    }
}

/// A line's length as the parser measures it: the name, `": "`, the value
/// trimmed.
fn line_length(name: &str, value: &str) -> usize {
    name.len().saturating_add(2).saturating_add(value.trim().len())
}

/// `req` with `edits` applied, sent toward `destination`; `Ok(None)` where
/// they leave it as it is.
pub(super) fn request(
    req: &SipRequest,
    edits: &[Edit],
    config: &B2buaConfig,
    destination: &(String, u16),
) -> Result<Option<SipRequest>, Discarded> {
    let limits = &config.parser_limits;
    let mut bounds = Measure { lines: limits.max_header_lines, longest: limits.max_header_length };
    if req.to().tag().is_none() {
        let first_ingress = &limits.first_ingress;
        bounds.longest = bounds.longest.min(first_ingress.header_length);
        if let Some(head) = relay::head_bound(config) {
            bounds.lines = bounds.lines.min(head.header_lines);
        }
    }
    let allowed = Measure::of(req.image(), req.headers())?.allowed(bounds);
    let held = Held { reason_taken: true, allowed, was: req.image().len(), destination };
    let Some(set) = EditSet::of(edits, req.headers(), held)? else { return Ok(None) };
    let copy = set.applied(req.thaw()).freeze().map_err(|_| Discarded)?;
    held.judge(copy.image(), copy.headers())?;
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
    let bounds = Measure { lines: limits.max_header_lines, longest: limits.max_header_length };
    let allowed = Measure::of(resp.image(), resp.headers())?.allowed(bounds);
    let reason_taken = restating.reason_taken;
    let held = Held { reason_taken, allowed, was: resp.image().len(), destination };
    let Some(set) = EditSet::of(edits, resp.headers(), held)? else { return Ok(None) };
    let copy = set.applied(resp.thaw()).freeze().map_err(|_| Discarded)?;
    held.judge(copy.image(), copy.headers())?;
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

/// What a message's edits, and its copy, are held to.
#[derive(Clone, Copy)]
struct Held<'a> {
    reason_taken: bool,
    /// What the copy may measure.
    allowed: Measure,
    /// The length of the message as built.
    was: usize,
    destination: &'a (String, u16),
}

impl Held<'_> {
    /// The largest payload one UDP datagram toward the destination carries,
    /// where it is an IP literal and the message as built fits it; `None`
    /// where the copy is judged where it is sent.
    fn datagram(&self) -> Option<usize> {
        let at = ip_socket_addr(&self.destination.0, self.destination.1)?;
        let max = max_udp_payload(at);
        (self.was <= max).then_some(max)
    }

    /// The copy whose bytes are `image` and lines `headers` measures within
    /// what it may, and fits the datagram the message as built fitted.
    fn judge(&self, image: &[u8], headers: &[SipHeader]) -> Result<(), Discarded> {
        if !Measure::of(image, headers)?.within(self.allowed) {
            return Err(Discarded);
        }
        if self.datagram().is_some_and(|max| image.len() > max) {
            return Err(Discarded);
        }
        Ok(())
    }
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
        within_a_head(edits, held)?;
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

/// The edit set states no more edits, and no more lines, than the copy's
/// head may hold, and its own bytes fit the datagram the message as built
/// fitted.
fn within_a_head(edits: &[Edit], held: Held<'_>) -> Result<(), Discarded> {
    let bound = held.allowed.lines;
    if edits.len() > bound {
        return Err(Discarded);
    }
    let datagram = held.datagram();
    let (mut lines, mut bytes) = (0usize, 0usize);
    for edit in edits {
        lines = lines.saturating_add(edit.lines.len());
        for line in &edit.lines {
            let written = line_length(&edit.name, line).saturating_add(2);
            bytes = bytes.saturating_add(written);
        }
        if lines > bound || datagram.is_some_and(|max| bytes > max) {
            return Err(Discarded);
        }
    }
    Ok(())
}

/// `edit` names by a token a header a built message takes, `Reason` only
/// where the message takes it, and states lines the wire carries, none
/// longer, as the edit names it, than the copy's lines may be.
fn taken(edit: &Edit, held: Held<'_>) -> Result<(), Discarded> {
    write_check::header_name(&edit.name).map_err(|_| Discarded)?;
    let free = HeaderName::restatement_of(&edit.name) == Restatement::Free;
    let reason = HeaderName::Reason.matches(&edit.name);
    if !free || (reason && !held.reason_taken) {
        return Err(Discarded);
    }
    write_check::header_lines(&edit.name, &edit.lines, None).map_err(|_| Discarded)?;
    if edit.lines.iter().any(|line| line_length(&edit.name, line) > held.allowed.longest) {
        return Err(Discarded);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
