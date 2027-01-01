//! A send whose message the document states as it goes on the wire
//! (`stated-lines`, `raw-message`, `PCAP2TEST_PIVOT_V3.md` §11): its bytes,
//! and what its leg learns from them.
//!
//! The leg learns from the message read back off its own bytes, by the run's
//! reader. Bytes that reader refuses teach it nothing: no CSeq, no transaction,
//! no dialog.

use std::collections::BTreeSet;

use pivot_schema::as_sent::head_and_body;
use pivot_schema::bundle::Failure;
use pivot_schema::deviation::{Deviation, StatedLine, START_LINE};
use sip_message::{sniff, HeaderName, Method, SipMessage};

use super::Runner;
use crate::deviation::{AsSent, StepEffects};
use crate::gate::Inbound;
use crate::plan::{CompiledStep, Discriminator};
use crate::resolve::{ResolveError, Resolver, Sending};
use crate::state::StepOutcome;

/// The recording note of a datagram that taught its leg nothing.
pub(super) const UNREAD: &str =
    "sent as its deviation states it: no SIP message the run reads, so its leg learns nothing";

/// What the run keeps of the messages its deviations stated.
#[derive(Debug, Default)]
pub(super) struct Stated {
    any: bool,
    /// `(leg, Call-ID, CSeq)` of each INVITE one put on the wire.
    invites: BTreeSet<(String, String, u32)>,
}

impl Stated {
    /// Whether no deviation stated a message yet.
    pub fn is_empty(&self) -> bool {
        !self.any
    }

    /// Whether the INVITE `cseq` of `leg` under `call_id` is one.
    pub fn holds_invite(&self, leg: &str, call_id: &str, cseq: u32) -> bool {
        self.invites.contains(&(leg.to_string(), call_id.to_string(), cseq))
    }
}

/// One send, ready for the wire.
pub(super) struct Emission {
    pub wire: Vec<u8>,
    /// `wire` as the run reads it; `None` for bytes that are no message.
    pub message: Option<SipMessage>,
}

impl Emission {
    /// What the `${step:…}` namespace reads off it.
    pub fn outcome(&self) -> StepOutcome {
        match &self.message {
            Some(message) => super::completion::outcome_of(&Inbound::of(message)),
            None => StepOutcome { via_branch: sniff::via_branch(&self.wire), ..Default::default() },
        }
    }
}

impl<'a, 'p> Runner<'a, 'p> {
    /// The message `step` sends, its leg's books already holding it: the
    /// stack's own, or the one a deviation of the step states. A deviation
    /// that makes none leaves the books as they were.
    pub(super) fn emission(
        &mut self,
        step: &CompiledStep,
        effects: &StepEffects,
        answering: Option<(u32, Option<&str>)>,
    ) -> Result<Emission, Box<Failure>> {
        let Some((deviation, stated)) = &effects.as_sent else {
            let message = self.compose(step, effects, answering)?;
            return Ok(Emission { wire: sip_message::serialize(&message), message: Some(message) });
        };
        self.sync_leg_state(&step.leg);
        let before = self.stacks.get(&step.leg).cloned();
        let made = match stated {
            AsSent::Lines { lines, omit } => {
                self.compose(step, effects, answering).and_then(|message| {
                    let composed = sip_message::serialize(&message);
                    self.restated(step, deviation, &composed, lines, omit)
                })
            }
            AsSent::Raw { reference } => self.raw(step, deviation, reference),
        };
        let made = made.and_then(|wire| {
            let message = self.instance.recording().reader().parse(&wire).ok();
            if let Some(message) = &message {
                keeps_discriminator(step, deviation, &Inbound::of(message))?;
            }
            Ok(Emission { wire, message })
        });
        if let (Some(stack), Some(before)) = (self.stacks.get_mut(&step.leg), before) {
            stack.unlearn(before);
            if let Ok(Emission { message: Some(message), .. }) = &made {
                stack.learn_sent(message);
            }
        }
        let emission = made?;
        self.note_stated(&step.leg, &emission);
        Ok(emission)
    }

    /// Keep what `emission`, a deviation's, put under `leg`'s name.
    fn note_stated(&mut self, leg: &str, emission: &Emission) {
        self.stated.any = true;
        if let Some(SipMessage::Request(request)) = &emission.message {
            if *request.method() == Method::Invite {
                let (call_id, cseq) = (request.call_id().to_string(), request.cseq().seq());
                self.stated.invites.insert((leg.to_string(), call_id, cseq));
            }
        }
    }

    /// `composed` carrying the stated `lines` in place of its own, and without
    /// the headers `omit` names.
    fn restated(
        &self,
        step: &CompiledStep,
        deviation: &Deviation,
        composed: &[u8],
        lines: &[StatedLine],
        omit: &[String],
    ) -> Result<Vec<u8>, Box<Failure>> {
        let branch = sniff::via_branch(composed).unwrap_or_default();
        let resolver = self.resolver().while_sending(Sending {
            step: &step.id,
            via_branch: &branch,
            body_length: Some(sniff::body(composed).unwrap_or_default().len()),
            lane_headers: None,
        });
        let mut wire = composed.to_vec();
        let mut rows: Vec<(HeaderName, Vec<String>)> = Vec::new();
        for line in lines {
            let value = resolver.text(&line.value).map_err(|e| unresolved(step, deviation, &e))?;
            if line.name == START_LINE {
                wire = sniff::with_start_line(&wire, &value);
                continue;
            }
            let name = HeaderName::from(line.name.as_str());
            let row = format!("{}: {value}", line.name);
            match rows.iter_mut().find(|(stated, _)| stated.same_header(&name)) {
                Some((_, rows)) => rows.push(row),
                None => rows.push((name, vec![row])),
            }
        }
        for (name, rows) in &rows {
            wire = sniff::with_rows(&wire, name.as_wire_str(), rows);
        }
        for name in omit {
            if sniff::header_row_spans(&wire, name).is_empty() {
                return Err(refused(
                    step,
                    deviation,
                    format!("the stack writes no {name} on this message to leave out"),
                ));
            }
            wire = sniff::with_rows(&wire, name, &[]);
        }
        Ok(wire)
    }

    /// The datagram the resource `reference` holds, its accessors resolved: the
    /// body first, so that the header block may state its length.
    fn raw(
        &mut self,
        step: &CompiledStep,
        deviation: &Deviation,
        reference: &str,
    ) -> Result<Vec<u8>, Box<Failure>> {
        let path = self.lane.base_dir.join(reference);
        let stored = std::fs::read(&path)
            .map_err(|e| refused(step, deviation, format!("{}: {e}", path.display())))?;
        let branch = self.stacks.get_mut(&step.leg).map(|stack| stack.fresh_branch());
        let sending = Sending {
            step: &step.id,
            via_branch: &branch.unwrap_or_default(),
            body_length: None,
            lane_headers: None,
        };
        let (head, body) = head_and_body(&stored);
        let resolved = |sending: Sending<'_>, bytes: &[u8]| {
            let resolver = self.resolver().while_sending(sending);
            resolver.bytes(bytes).map_err(|e| unresolved(step, deviation, &e))
        };
        let body = resolved(sending, body)?;
        let with_rows = |rows: &str| {
            let length = Some(body.len());
            resolved(Sending { body_length: length, lane_headers: Some(rows), ..sending }, head)
        };
        let rows = self.lane_headers(step, &with_rows("")?);
        let mut wire = with_rows(&rows)?;
        wire.extend_from_slice(&body);
        Ok(wire)
    }

    /// The header rows the lane adds to `message`, a raw one `step` sends, each
    /// with its line end: those of the call it dials, then the run's of other
    /// names, as on a composed one ([`crate::render::render`]). Every INVITE of a
    /// caller leg that names no dialog dials that leg's call, one sent again
    /// after a challenge included (RFC 3261 §22.2).
    fn lane_headers(&self, step: &CompiledStep, message: &[u8]) -> String {
        let opens = sniff::req_method(message).as_deref() == Some("INVITE")
            && sniff::to_tag(message).is_empty();
        let plan = self.instance.plan();
        let mut calls = plan.document().calls.iter();
        let call = calls.find(|call| opens && call.caller_leg == step.leg);
        let dial = call.and_then(|call| plan.dial_of_call(&call.id));
        let of_call = self.call_headers(dial.unwrap_or(&step.id));
        let stated = |name: &String| of_call.keys().any(|of| of.eq_ignore_ascii_case(name));
        let of_run = self.instance.config().injected_headers.iter();
        let rows = of_call.iter().chain(of_run.filter(|(name, _)| !stated(name)));
        rows.map(|(name, value)| format!("{name}: {value}\r\n")).collect()
    }

    fn resolver(&self) -> Resolver<'_> {
        Resolver::new(self.instance.state(), &self.instance.config().identities)
    }
}

/// Refuse a datagram that reads as another message than the one `step` states:
/// the flow sequences on the step's method or status.
fn keeps_discriminator(
    step: &CompiledStep,
    deviation: &Deviation,
    sent: &Inbound,
) -> Result<(), Box<Failure>> {
    let named = |stated: &str, read: &str| Method::from_wire(stated) == Method::from_wire(read);
    let keeps = match &step.discriminator {
        Discriminator::Request { method } => {
            sent.method.as_deref().is_some_and(|read| named(method, read))
        }
        Discriminator::Response { status, cseq_method } => {
            sent.status == Some(*status)
                && cseq_method.as_deref().is_none_or(|method| named(method, &sent.cseq_method))
        }
    };
    if keeps {
        return Ok(());
    }
    let detail =
        format!("it reads as {} where the step states {}", sent.describe(), step.discriminator);
    Err(refused(step, deviation, detail))
}

fn unresolved(step: &CompiledStep, deviation: &Deviation, error: &ResolveError) -> Box<Failure> {
    refused(step, deviation, error.to_string())
}

/// The run's refusal to send `step` as `deviation` states it.
fn refused(step: &CompiledStep, deviation: &Deviation, reason: String) -> Box<Failure> {
    Box::new(Failure::DeviationUnimplemented {
        deviation: deviation.id.clone(),
        kind: deviation.kind.clone(),
        step: Some(step.id.clone()),
        reason,
    })
}
