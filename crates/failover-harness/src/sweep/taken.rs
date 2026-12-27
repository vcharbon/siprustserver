//! What a worker that outlives the incident owes a party promised nothing (ADR-0089 §4):
//! the final of each request it took. How the call goes on is not judged, only that
//! nothing is left behind (R3).

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured};

use super::parties;
use crate::cluster::Cluster;

/// The first request of a party that a worker of `cluster` took past `struck_ms` and
/// that drew no final, as the capture shows it.
pub(super) fn left_unanswered(cluster: &Cluster, struck_ms: u64) -> Option<String> {
    let capture = CaptureIndex::new(cluster.fh.sip_entries());
    let same = |one: &Captured, other: &Captured| {
        (&one.call_id, &one.from_tag, one.cseq, &one.cseq_method)
            == (&other.call_id, &other.from_tag, other.cseq, &other.cseq_method)
    };
    parties::addresses().into_iter().find_map(|(party, at)| {
        let mut asked = capture.iter().filter(|(_, e, m)| {
            e.from == at && m.method().is_some_and(|method| *method != Method::Ack)
        });
        let (_, _, left) = asked.find(|(_, _, request)| {
            let taken = capture.iter().any(|(_, e, m)| {
                let on_a_link = e.to_lane.as_deref().is_some_and(|lane| lane.contains('#'));
                on_a_link
                    && e.received_ms > Some(struck_ms)
                    && m.method().is_some()
                    && same(m, request)
            });
            let answered = capture.iter().any(|(_, e, m)| {
                e.to == at && m.status().is_some_and(|status| status >= 200) && same(m, request)
            });
            taken && !answered
        })?;
        Some(format!("R3: a worker took a {} of {party} and never answered it", left.cseq_method))
    })
}
