//! What a document's sent descriptions book, read before the run with the
//! rewrite rendering applies (§8.3): each leg's active `m=` lines whose port
//! the lane writes, so that a lane can hold a port for each before any
//! description leaves.

use std::collections::BTreeMap;
use std::path::Path;

use pivot_schema::body::Body;
use pivot_schema::document::PivotV3;
use pivot_schema::flow::Op;

use super::{read, Rewrite};

/// Each leg's booked streams: the i-th entry the port-pair count (RFC 4566
/// §5.14) of the leg's i-th active `m=` line whose port the lane writes, the
/// most any description the document sends on the leg states at that index.
/// A leg that books none is absent. A body that does not read books nothing
/// here; rendering it fails the run.
pub fn booked_streams(document: &PivotV3, base_dir: &Path) -> BTreeMap<String, Vec<u16>> {
    let mut booked: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    for step in document.steps().into_iter().filter(|step| step.op == Op::Send) {
        let Some(body) = &step.msg.body else { continue };
        let streams = streams_of(body, base_dir);
        if streams.is_empty() {
            continue;
        }
        let held = booked.entry(step.leg.clone()).or_default();
        for (index, pairs) in streams.into_iter().enumerate() {
            match held.get_mut(index) {
                Some(most) => *most = (*most).max(pairs),
                None => held.push(pairs),
            }
        }
    }
    booked
}

/// The port-pair count of each active `m=` line of `body` whose port is
/// rewritten, in the order rendering books them: one index across a
/// multipart body's parts.
fn streams_of(body: &Body, base_dir: &Path) -> Vec<u16> {
    let mut pairs = Vec::new();
    for (reference, tags) in references(body) {
        if !Rewrite::of(tags).port {
            continue;
        }
        let Ok(bytes) = read(base_dir, reference) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        sip_message::rewrite_connection_and_ports(&text, None, |count| {
            pairs.push(count);
            None
        });
    }
    pairs
}

/// The bodies each leg sends with no line written by the lane, octet for octet
/// as stored, parts of a multipart one included. One that does not read is
/// none here; rendering it fails the run.
pub fn sent_as_stored(document: &PivotV3, base_dir: &Path) -> BTreeMap<String, Vec<Vec<u8>>> {
    let mut stored: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for step in document.steps().into_iter().filter(|step| step.op == Op::Send) {
        let Some(body) = &step.msg.body else { continue };
        let as_stored = references(body).into_iter().filter(|(_, tags)| !Rewrite::of(tags).any());
        let bodies = as_stored.filter_map(|(reference, _)| read(base_dir, reference).ok());
        stored.entry(step.leg.clone()).or_default().extend(bodies);
    }
    stored
}

/// What `body` is stored as, and the lines of each the lane writes.
fn references(body: &Body) -> Vec<(&str, &[String])> {
    match body {
        Body::Shape(_) => Vec::new(),
        Body::Resource(r) => vec![(r.reference.as_str(), r.rewrite.as_slice())],
        Body::Multipart(m) => {
            m.multipart.parts.iter().map(|p| (p.reference.as_str(), p.rewrite.as_slice())).collect()
        }
    }
}
