//! The edits the rewrite point answers for one message, applied to a copy of
//! it and judged there by the checks the stack holds every message it writes
//! to. A line is measured as the parser measures it
//! ([`sip_message::header_line_length`]), and the copy is held to the bounds
//! the parser reads a head under, a new request's to those its next hop reads
//! it under at first ingress too: no line past the line bound but a carried
//! one ([`Carried`]); no more head lines than the bound, or than the message
//! as built where that is more; toward an IP literal no more bytes than the
//! largest UDP payload, or than the message as built written under its long
//! names, as the copy writes every name, where that is more.
//!
//! An edit a later one of the same header replaces is no edit, nor is one
//! stating a header's current lines, in order, a removal of a header the
//! message does not carry among them: each is dropped before any check. Then
//! cheap refusals: the set states no more lines than the copy may hold, and
//! no more bytes toward an IP literal; each edit names by a token a header a
//! built message takes ([`Restatement::Free`]), `Reason` only where the
//! message takes it, and states lines the wire carries
//! ([`write_check::header_lines`]), each within the line bound or carried.
//! These never accept alone: the copy, built in one pass over the head and
//! held whole ([`freeze`](sip_message::draft::Draft::freeze)), is what is
//! judged, every line as it is written. The copy is committed whole or
//! discarded whole: a discarded one leaves the message as it was built.

use sip_message::datagram::max_udp_payload;
use sip_message::draft::{Draft, StartKind};
use sip_message::header::{HeaderId, HeaderKey, HeaderName, Restatement};
use sip_message::ip_literal::ip_socket_addr;
use sip_message::parser::custom::scanner::header_block;
use sip_message::write_check;
use sip_message::{header_line_length, SipHeader, SipRequest, SipResponse};

use super::{Edit, Restating};
use crate::config::B2buaConfig;
use crate::rules::relay;

/// A copy some check refused: the message leaves as it was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Discarded;

/// The bounds the parser reads a message's head under: its lines, and the
/// length of a line.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    lines: usize,
    line: usize,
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
    let mut bounds = Bounds { lines: limits.max_header_lines, line: limits.max_header_length };
    if req.to().tag().is_none() {
        bounds.line = bounds.line.min(limits.first_ingress.header_length);
        if let Some(head) = relay::head_bound(config) {
            bounds.lines = bounds.lines.min(head.header_lines);
        }
    }
    let held = Held::of(req.image(), req.headers(), bounds, true, destination)?;
    let Some(set) = EditSet::of(edits, req.headers(), &held)? else { return Ok(None) };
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
    let bounds = Bounds { lines: limits.max_header_lines, line: limits.max_header_length };
    let reason_taken = restating.reason_taken;
    let held = Held::of(resp.image(), resp.headers(), bounds, reason_taken, destination)?;
    let Some(set) = EditSet::of(edits, resp.headers(), &held)? else { return Ok(None) };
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
struct Held<'m> {
    reason_taken: bool,
    bounds: Bounds,
    /// The head lines the copy may hold.
    lines: usize,
    /// The message's own lines past the line bound, by header and value.
    carried: Vec<(Named, &'m str)>,
    /// The bytes the copy may hold, toward an IP literal.
    datagram: Option<usize>,
}

impl<'m> Held<'m> {
    /// What the copy of the message whose bytes are `image` and lines
    /// `headers`, read under `bounds` and sent toward `destination`, is
    /// held to.
    fn of(
        image: &[u8],
        headers: &'m [SipHeader],
        bounds: Bounds,
        reason_taken: bool,
        destination: &(String, u16),
    ) -> Result<Self, Discarded> {
        let built_lines = header_block(image).map_err(|_| Discarded)?.lines;
        let carried = headers
            .iter()
            .filter(|h| header_line_length(&h.name, &h.value) > bounds.line)
            .map(|h| (Named::of(&HeaderName::from(h.name.as_str())), h.value.as_str()))
            .collect();
        let datagram = ip_socket_addr(&destination.0, destination.1)
            .map(|at| max_udp_payload(at).max(rewritten_size(image, headers)));
        Ok(Held { reason_taken, bounds, lines: bounds.lines.max(built_lines), carried, datagram })
    }

    /// The copy whose bytes are `image` and lines `headers` holds no more
    /// head lines than it may, no line past the line bound but a carried one,
    /// and no more bytes than it may toward an IP literal.
    fn judge(&self, image: &[u8], headers: &[SipHeader]) -> Result<(), Discarded> {
        if header_block(image).map_err(|_| Discarded)?.lines > self.lines {
            return Err(Discarded);
        }
        if self.datagram.is_some_and(|max| image.len() > max) {
            return Err(Discarded);
        }
        let mut carried = Carried::of(self.carried.iter().map(|(named, value)| (named, *value)));
        let past = |h: &&SipHeader| header_line_length(&h.name, &h.value) > self.bounds.line;
        for line in headers.iter().filter(past) {
            let named = Named::of(&HeaderName::from(line.name.as_str()));
            if !carried.take(&named, &line.value) {
                return Err(Discarded);
            }
        }
        Ok(())
    }
}

/// The bytes of the message whose bytes are `image` and lines `headers` as a
/// copy writes it unedited: each name in its long form.
fn rewritten_size(image: &[u8], headers: &[SipHeader]) -> usize {
    headers.iter().fold(image.len(), |size, h| {
        let long = header_line_length(&h.name, "").saturating_sub(": ".len());
        size.saturating_add(long.saturating_sub(h.name.len()))
    })
}

/// The lines of the message as built a copy may carry past the line bound,
/// each by its header and value. A line of the copy is carried when it pairs
/// with one of them: the same header, whatever name form writes either, with
/// the same value; each pairs once.
struct Carried<'a> {
    lines: Vec<Option<(&'a Named, &'a str)>>,
}

impl<'a> Carried<'a> {
    fn of(lines: impl Iterator<Item = (&'a Named, &'a str)>) -> Self {
        Carried { lines: lines.map(Some).collect() }
    }

    /// Whether a line of the header `named`, valued `value`, pairs with a
    /// line not yet paired; that line is then paired.
    fn take(&mut self, named: &Named, value: &str) -> bool {
        let same = |line: &&mut Option<(&Named, &str)>| {
            line.is_some_and(|(n, v)| n == named && v == value)
        };
        match self.lines.iter_mut().find(same) {
            Some(slot) => {
                *slot = None;
                true
            }
            None => false,
        }
    }
}

/// A header an edit or a line names, compared as a lookup compares it: a
/// known header by its id, its compact form and casing alike, an extension
/// header by its long name, casing alike.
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
        held: &Held<'_>,
    ) -> Result<Option<Self>, Discarded> {
        if edits.is_empty() {
            return Ok(None);
        }
        let mut named: Vec<(Named, usize)> = edits
            .iter()
            .enumerate()
            .map(|(at, edit)| (Named::of(&HeaderName::from(edit.name.as_str())), at))
            .collect();
        named.sort();
        let mut last: Vec<(Named, usize)> = Vec::with_capacity(named.len());
        for (name, at) in named {
            match last.last_mut() {
                Some((previous, kept)) if *previous == name => *kept = at,
                _ => last.push((name, at)),
            }
        }
        let current = current_lines(&last, lines);
        let changing: Vec<(Named, usize, &'e Edit, Vec<String>)> = last
            .into_iter()
            .zip(current)
            .filter_map(|((name, at), now)| {
                let edit = edits.get(at)?;
                (edit.lines != now).then_some((name, at, edit, now))
            })
            .collect();
        within_a_head(changing.iter().map(|(_, _, edit, _)| *edit), held)?;
        for (named, _, edit, now) in &changing {
            taken(edit, named, now, held)?;
        }
        let changing: Vec<(Named, usize, &'e Edit)> =
            changing.into_iter().map(|(name, at, edit, _)| (name, at, edit)).collect();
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

/// The edits that stand state no more lines than the copy's head may hold,
/// and their own bytes no more than the copy may hold toward an IP literal.
fn within_a_head<'e>(
    edits: impl Iterator<Item = &'e Edit>,
    held: &Held<'_>,
) -> Result<(), Discarded> {
    let (mut lines, mut bytes) = (0usize, 0usize);
    for edit in edits {
        lines = lines.saturating_add(edit.lines.len());
        for line in &edit.lines {
            bytes = bytes.saturating_add(header_line_length(&edit.name, line).saturating_add(2));
        }
        if lines > held.lines || held.datagram.is_some_and(|max| bytes > max) {
            return Err(Discarded);
        }
    }
    Ok(())
}

/// `edit`, of the header `named` whose current lines are `now`, names by a
/// token a header a built message takes, `Reason` only where the message
/// takes it, and states lines the wire carries, each within the line bound
/// or carried from `now`.
fn taken(edit: &Edit, named: &Named, now: &[String], held: &Held<'_>) -> Result<(), Discarded> {
    write_check::header_name(&edit.name).map_err(|_| Discarded)?;
    let free = HeaderName::restatement_of(&edit.name) == Restatement::Free;
    let reason = HeaderName::Reason.matches(&edit.name);
    if !free || (reason && !held.reason_taken) {
        return Err(Discarded);
    }
    write_check::header_lines(&edit.name, &edit.lines, None).map_err(|_| Discarded)?;
    let mut carried = Carried::of(now.iter().map(|value| (named, value.as_str())));
    for line in &edit.lines {
        let past = header_line_length(&edit.name, line) > held.bounds.line;
        if past && !carried.take(named, line) {
            return Err(Discarded);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
