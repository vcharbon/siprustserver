//! Which recorded MSCML request each recorded response answered, read off the
//! capture's own order on its leg (RFC 5022 §10.2).
//!
//! A `<response request="T">` a leg sent answers a T request the leg received
//! before it that no earlier response answered. A media server plays one clip
//! at a time, so a request it takes supersedes the one in progress, which
//! draws a `stopped` response or none at all (§6). Where several T requests
//! are open, a `stopped` response answers the oldest. The k responses other
//! than `stopped` the leg sent before its next T request answer the newest k
//! open T requests, oldest first; each closes the open T requests older than
//! the one it answers, and no later response answers those.

use std::collections::BTreeMap;
use std::path::Path;

use pivot_schema::body::Body;

use crate::plan::{CompiledStep, Plan};

/// A request as the capture recorded it: the expect step that received it,
/// and its place among the MSCML requests that step's body holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRequest {
    pub step: String,
    pub nth: usize,
}

/// One MSCML body a leg recorded, in the leg's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// A request the leg received: its command element's name.
    Request { at: RecordedRequest, command: String },
    /// A response the leg sent in `step`: the command type it names, and
    /// whether it reports that command `stopped`.
    Response { step: String, request: String, stopped: bool },
}

/// Per send step, the recorded request each MSCML response of its body
/// answered in the capture, in body order: `None` where the leg held no open
/// request of the response's type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counterparts(BTreeMap<String, Vec<Option<RecordedRequest>>>);

impl Counterparts {
    /// The pairing of every leg of `plan`, each step's bodies read from
    /// `base_dir`. A body that cannot be read pairs nothing; rendering it
    /// reports why.
    pub fn of_plan(plan: &Plan, base_dir: &Path) -> Self {
        let mut steps = plan.steps();
        steps.sort_by_key(|step| step.order);
        let mut legs: BTreeMap<&str, Vec<Recorded>> = BTreeMap::new();
        for step in steps {
            legs.entry(step.leg.as_str()).or_default().extend(recorded_in(step, base_dir));
        }
        let mut counterparts = Counterparts::default();
        for recorded in legs.into_values() {
            counterparts.0.extend(pair(recorded));
        }
        counterparts
    }

    /// What `step`'s responses answered in the capture, in body order.
    pub fn of_step(&self, step: &str) -> &[Option<RecordedRequest>] {
        self.0.get(step).map_or(&[], Vec::as_slice)
    }
}

/// The pairing of one leg's recorded MSCML bodies, in the leg's order.
pub fn pair(
    recorded: impl IntoIterator<Item = Recorded>,
) -> BTreeMap<String, Vec<Option<RecordedRequest>>> {
    let recorded: Vec<Recorded> = recorded.into_iter().collect();
    let mut paired: BTreeMap<String, Vec<Option<RecordedRequest>>> = BTreeMap::new();
    let mut open: Vec<(RecordedRequest, String)> = Vec::new();
    for (position, body) in recorded.iter().enumerate() {
        match body {
            Recorded::Request { at, command } => open.push((at.clone(), command.clone())),
            Recorded::Response { step, request, stopped } => {
                let of_type: Vec<usize> =
                    (0..open.len()).filter(|&i| open[i].1 == *request).collect();
                let answered = if *stopped {
                    of_type.first().copied()
                } else {
                    let run = reports_before_next_request(&recorded[position..], request);
                    of_type.get(of_type.len().saturating_sub(run)).copied()
                };
                let counterpart = answered.map(|index| open[index].0.clone());
                if let Some(index) = answered {
                    let closed: Vec<usize> = if *stopped {
                        vec![index]
                    } else {
                        of_type.into_iter().filter(|&i| i <= index).collect()
                    };
                    for i in closed.into_iter().rev() {
                        open.remove(i);
                    }
                }
                paired.entry(step.clone()).or_default().push(counterpart);
            }
        }
    }
    paired
}

/// How many reports other than `stopped` answering `request` the leg sent,
/// from the first of `rest` up to the next `request` it received.
fn reports_before_next_request(rest: &[Recorded], request: &str) -> usize {
    rest.iter()
        .take_while(|body| !matches!(body, Recorded::Request { command, .. } if command == request))
        .filter(|body| {
            matches!(body, Recorded::Response { request: r, stopped: false, .. } if r == request)
        })
        .count()
}

/// The MSCML bodies `step` recorded, in body order: the requests an expect
/// received, the responses a send emitted. Anything else records nothing.
fn recorded_in(step: &CompiledStep, base_dir: &Path) -> Vec<Recorded> {
    let Some(body) = &step.msg.body else { return Vec::new() };
    let texts = mscml_texts(body, base_dir);
    if step.is_expect() {
        requests_recorded(&step.id, &texts)
    } else {
        texts
            .iter()
            .filter_map(|text| sip_message::mscml::response(text))
            .filter_map(|response| {
                Some(Recorded::Response {
                    step: step.id.clone(),
                    stopped: response.reason.as_deref() == Some("stopped"),
                    request: response.request?,
                })
            })
            .collect()
    }
}

/// The requests expect `step` recorded in the MSCML `texts` of its body, in
/// part order: numbered as [`crate::mscml::MscmlRequests::bind`] numbers the
/// live requests the step takes.
pub fn requests_recorded(step: &str, texts: &[String]) -> Vec<Recorded> {
    texts
        .iter()
        .filter_map(|text| sip_message::mscml::request(text))
        .enumerate()
        .map(|(nth, request)| Recorded::Request {
            at: RecordedRequest { step: step.to_string(), nth },
            command: request.command,
        })
        .collect()
}

/// The text of every MSCML resource `body` stores, in part order. A part that
/// cannot be read, or is not UTF-8, is skipped.
fn mscml_texts(body: &Body, base_dir: &Path) -> Vec<String> {
    let resources: Vec<(&str, Option<&str>)> = match body {
        Body::Shape(_) => Vec::new(),
        Body::Resource(r) => vec![(r.reference.as_str(), r.content_type.as_deref())],
        Body::Multipart(m) => m
            .multipart
            .parts
            .iter()
            .map(|part| (part.reference.as_str(), Some(part.content_type.as_str())))
            .collect(),
    };
    resources
        .into_iter()
        .filter(|(_, content_type)| content_type.is_some_and(sip_message::mscml::is_mscml))
        .filter_map(|(reference, _)| std::fs::read(base_dir.join(reference)).ok())
        .filter_map(|bytes| String::from_utf8(bytes).ok())
        .collect()
}

#[cfg(test)]
mod tests;
