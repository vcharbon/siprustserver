//! Stated text a message the stack builds cannot carry whole (ADR-0053): a
//! header line with a name off `token` or a CR, LF or NUL in its value, a
//! single-valued header stated on more than one line (§7), a reason phrase
//! with a CR, LF or NUL, a To tag off `token`; and a statement of a header the
//! message the stack mints does not take from its author ([`admitted`],
//! [`authored_lines`]). Such text is left out — the line dropped, the phrase
//! giving way to the status's default — and each skip is reported
//! ([`BufferedObservabilityEffect::StatedTextSkipped`]), so the message still
//! leaves.

use b2bua_sdk::reason_phrase::default_reason;
use sip_message::header::{HeaderClass, HeaderName, Minted};
use sip_message::write_check::{self, WriteRefusal};
use sip_message::{FirstIngressBound, SipHeader as MsgHeader, SipStr};

use crate::effects::{BufferedObservabilityEffect, HandlerEffects};

/// Whether the wire carries `line` whole; a refusal is pushed onto `skipped`.
pub(crate) fn writable(line: &MsgHeader, skipped: &mut Vec<WriteRefusal>) -> bool {
    kept(write_check::header_line(&line.name, &line.value), skipped)
}

/// [`writable`] on a new request, which its next hop reads at first ingress
/// under `bound`.
pub(crate) fn writable_on_new_request(
    line: &MsgHeader,
    bound: &FirstIngressBound,
    skipped: &mut Vec<WriteRefusal>,
) -> bool {
    kept(write_check::new_request_line(&line.name, &line.value, bound), skipped)
}

fn kept(checked: Result<(), WriteRefusal>, skipped: &mut Vec<WriteRefusal>) -> bool {
    match checked {
        Ok(()) => true,
        Err(refusal) => {
            skipped.push(refusal);
            false
        }
    }
}

/// `lines` without those the wire cannot carry whole and without every line
/// of a single-valued header they state more than once
/// ([`write_check::one_line_each`]), each one left out reported on `fx` under
/// `what`.
pub(crate) fn writable_lines(
    what: &str,
    lines: Vec<MsgHeader>,
    fx: &mut HandlerEffects,
) -> Vec<MsgHeader> {
    let mut skipped = Vec::new();
    let kept = checked(lines, &mut skipped);
    fx.buffered.extend(BufferedObservabilityEffect::skipped(what, skipped));
    kept
}

/// [`writable_lines`] of the lines a service states on a request it authors
/// on a leg, less every line of a structural name, the stack's own
/// ([`HeaderName::stated_by_author`]): the generator writes those, and a
/// stated one would ride beside it. An `Allow-Events` is left out too: it
/// names packages the stack processes SUBSCRIBE for (RFC 6665 §4.4.4), and it
/// processes none.
pub(crate) fn authored_lines(
    what: &str,
    lines: Vec<MsgHeader>,
    fx: &mut HandlerEffects,
) -> Vec<MsgHeader> {
    let mut skipped = Vec::new();
    let lines = lines
        .into_iter()
        .filter(|line| {
            let authored = HeaderName::stated_by_author(&line.name);
            kept(authored.and_then(|()| no_event_packages(&line.name)), &mut skipped)
        })
        .collect();
    let kept = checked(lines, &mut skipped);
    fx.buffered.extend(BufferedObservabilityEffect::skipped(what, skipped));
    kept
}

/// Refused when `name` (any casing, compact or long form) is `Allow-Events`.
fn no_event_packages(name: &str) -> Result<(), WriteRefusal> {
    if !HeaderName::AllowEvents.matches(name) {
        return Ok(());
    }
    Err(WriteRefusal {
        position: write_check::Position::HeaderName,
        reason: format!("{name} names event packages this stack serves none of (RFC 6665 §4.4.4)"),
    })
}

/// `lines` the wire carries whole, one line each for a single-valued header;
/// each refusal pushed onto `skipped`.
fn checked(lines: Vec<MsgHeader>, skipped: &mut Vec<WriteRefusal>) -> Vec<MsgHeader> {
    let lines = write_check::one_line_each(lines, skipped);
    lines.into_iter().filter(|line| writable(line, skipped)).collect()
}

/// `updates` less every statement, set or removal, of a header `minted` does
/// not take from the decision or service stating it
/// ([`HeaderName::stated_at_mint`]): the stack's own, or one the transaction,
/// a negotiation, an authentication exchange, a dialog reference or the body
/// binds (RFC 3261 §16.6). Each such name's refusal is pushed onto `skipped`
/// once.
pub(crate) fn admitted(
    updates: &[(String, Option<String>)],
    minted: Minted,
    skipped: &mut Vec<WriteRefusal>,
) -> Vec<(String, Option<String>)> {
    let mut kept = Vec::new();
    for (name, value) in updates {
        match HeaderName::stated_at_mint(name, minted) {
            Ok(()) => kept.push((name.clone(), value.clone())),
            Err(refusal) if !skipped.contains(&refusal) => skipped.push(refusal),
            Err(_) => {}
        }
    }
    kept
}

/// The non-structural `header_updates` *sets*. Removals and structural keys
/// drop: the response generator owns the stack-owned set (ADR-0017 X2).
pub(crate) fn set_lines(header_updates: &[(String, Option<String>)]) -> Vec<MsgHeader> {
    header_updates
        .iter()
        .filter(|(name, _)| HeaderName::class_of(name) == HeaderClass::EndToEnd)
        .filter_map(|(name, val)| {
            let value = val.as_deref()?;
            Some(MsgHeader { name: SipStr::owned(name), value: SipStr::owned(value) })
        })
        .collect()
}

/// What a service's `header_updates` state on a response this stack authors:
/// the statements the response takes ([`admitted`]), the lines they set
/// ([`set_lines`]) less every line of a single-valued header set more than
/// once, which is as though never stated (ADR-0053 §7).
pub(crate) struct Statements {
    updates: Vec<(String, Option<String>)>,
    pub(crate) lines: Vec<MsgHeader>,
}

impl Statements {
    /// The statements of `updates` on the final of `status`, a skip reported
    /// on `fx` under `what`.
    pub(crate) fn of(
        what: &str,
        updates: &[(String, Option<String>)],
        status: u16,
        fx: &mut HandlerEffects,
    ) -> Self {
        let mut skipped = Vec::new();
        let updates = admitted(updates, Minted::Final(status), &mut skipped);
        let lines = write_check::one_line_each(set_lines(&updates), &mut skipped);
        fx.buffered.extend(BufferedObservabilityEffect::skipped(what, skipped));
        Self { updates, lines }
    }

    /// Whether the header `name` names is the service's: a line kept, or a
    /// removal the response takes.
    pub(crate) fn states(&self, name: &str) -> bool {
        let named = HeaderName::from(name);
        self.lines.iter().any(|h| named.matches(&h.name))
            || self.updates.iter().any(|(n, v)| v.is_none() && named.matches(n))
    }
}

/// `status` and `reason` when a message can carry that status, else this stack's
/// internal error, the rule's defect reported on `fx` under `what`: the party is
/// answered, not left to its timer.
pub(crate) fn writable_status<'a>(
    what: &str,
    status: u16,
    reason: &'a str,
    fx: &mut HandlerEffects,
) -> (u16, &'a str) {
    if sip_message::is_status_code(status) {
        return (status, reason);
    }
    fx.buffered.push(BufferedObservabilityEffect::StatedTextSkipped {
        detail: format!("{what}: {status} is no status code"),
    });
    (500, default_reason(500))
}

/// `tag` when the wire carries it as a To tag (RFC 3261 §19.3, a `token`),
/// else `None`, so the stack's own tag stands in its place, the refusal
/// reported on `fx` under `what`.
pub(crate) fn writable_tag<'a>(
    what: &str,
    tag: Option<&'a str>,
    fx: &mut HandlerEffects,
) -> Option<&'a str> {
    let stated = tag?;
    match write_check::tag(stated) {
        Ok(()) => Some(stated),
        Err(refusal) => {
            fx.buffered.extend(BufferedObservabilityEffect::skipped(what, vec![refusal]));
            None
        }
    }
}

/// `reason` when the wire carries it, else the default phrase of `status`,
/// the refusal reported on `fx` under `what`.
pub(crate) fn writable_reason(
    what: &str,
    status: u16,
    reason: &str,
    fx: &mut HandlerEffects,
) -> String {
    match write_check::reason_phrase(reason) {
        Ok(()) => reason.to_string(),
        Err(refusal) => {
            fx.buffered.extend(BufferedObservabilityEffect::skipped(what, vec![refusal]));
            default_reason(status).to_string()
        }
    }
}
