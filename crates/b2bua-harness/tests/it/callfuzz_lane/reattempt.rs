//! What a caller's re-attempt drew, read off the wire: the finals the B2BUA
//! answered her first INVITE and her re-attempt with, and how many calls
//! the B2BUA opened toward the callee. A tally under `CALLFUZZ_LOG_DRAWS`; it
//! judges nothing.

use std::net::SocketAddr;

use layer_harness::Stamped;
use scenario_harness::legpick::LegInfo;
use sip_message::sniff;
use sip_net_testkit::SignalingNetworkEvent;

/// One line naming the finals to each initial INVITE the caller sent the
/// B2BUA at `b2bua`, in order, and the calls the B2BUA opened toward
/// `callee`; `None` where she sent one INVITE alone.
pub(super) fn line(
    events: &[Stamped<SignalingNetworkEvent>],
    b2bua: SocketAddr,
    callee: SocketAddr,
) -> Option<String> {
    let mut branches: Vec<(String, Vec<u16>)> = Vec::new();
    let mut opened: Vec<(Option<String>, Option<String>)> = Vec::new();
    for e in events {
        let SignalingNetworkEvent::SendCalled { to, msg, .. } = &e.event else { continue };
        if LegInfo::new(msg).is_initial_invite() {
            if *to == b2bua {
                let branch = sniff::via_branch(msg).unwrap_or_default();
                if !branches.iter().any(|(b, _)| *b == branch) {
                    branches.push((branch, Vec::new()));
                }
            } else if *to == callee {
                let call = (sniff::call_id(msg), sniff::header_value(msg, "From"));
                if !opened.contains(&call) {
                    opened.push(call);
                }
            }
            continue;
        }
        let final_status = sniff::resp_status(msg).filter(|s| *s >= 200);
        let invite = sniff::cseq_method_token(msg).as_deref() == Some("INVITE");
        let (Some(status), true) = (final_status, invite) else { continue };
        let branch = sniff::via_branch(msg).unwrap_or_default();
        if let Some((_, finals)) = branches.iter_mut().find(|(b, _)| *b == branch) {
            if !finals.contains(&status) {
                finals.push(status);
            }
        }
    }
    if branches.len() < 2 {
        return None;
    }
    let finals = |f: &[u16]| match f {
        [] => "none".to_string(),
        _ => f.iter().map(u16::to_string).collect::<Vec<_>>().join(","),
    };
    let each: Vec<String> = branches.iter().map(|(_, f)| finals(f)).collect();
    Some(format!("reattempt finals={} callee-calls={}", each.join(" then "), opened.len()))
}
