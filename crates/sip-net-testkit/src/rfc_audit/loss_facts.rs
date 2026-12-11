//! The recording's loss facts: the recorded channel projected into the
//! `rfc-rules` loss-fact view (ADR-0006: from the channel alone). A copy is
//! what one record shows of one datagram: a send its lane's loss model
//! dropped, a re-send below the recording, an arrival the taker's loss model
//! dropped, or a copy of a message any of whose copies one of those is.

use std::collections::HashMap;
use std::net::SocketAddr;

use layer_harness::Stamped;
use rfc_rules::loss::{Datagram, Fate, Ident, LossFacts, Marks, Side};
use rfc_rules::Kind;
use sip_message::{sniff, SipMessage, SipParser};

use crate::contracts::SignalingNetworkEvent;
use crate::report::lost_in_their_call;
use crate::rfc_audit::msg_reads::{
    call_id, cseq_method, cseq_seq, from_tag, rack, rseq, status, to_tag, top_via_branch,
};
use crate::types::RecvDisposition;

/// One copy as the channel records it: the record it stands in, its two
/// ends, its bytes, its fate and its event `seq`.
struct Recorded<'e> {
    side: Side,
    src: String,
    dst: String,
    raw: &'e [u8],
    fate: Fate,
    seq: u64,
}

/// The loss facts of `events`: every copy of every message one record shows a
/// copy of lost, in event order, and apart every copy of each message one
/// record shows more than once and none lost. A send whose own call recorded its loss is one
/// lost copy; a `SendLost` no send claims is a lost re-send; a `ReEmit` a
/// delivered one.
pub(crate) fn of(events: &[Stamped<SignalingNetworkEvent>]) -> LossFacts {
    let (lost_sends, claimed) = lost_in_their_call(events);
    let copies = events.iter().filter_map(|s| {
        let sent = |bind_key: &str, to: &SocketAddr, raw, fate| Recorded {
            side: Side::Sender,
            src: bind_key.to_string(),
            dst: to.to_string(),
            raw,
            fate,
            seq: s.seq,
        };
        match &s.event {
            SignalingNetworkEvent::SendCalled { bind_key, to, msg } => {
                let fate = if lost_sends.contains(&s.seq) { Fate::Lost } else { Fate::Delivered };
                Some(sent(bind_key, to, msg.as_slice(), fate))
            }
            SignalingNetworkEvent::SendLost { bind_key, to, msg } if !claimed.contains(&s.seq) => {
                Some(sent(bind_key, to, msg.as_slice(), Fate::Lost))
            }
            SignalingNetworkEvent::ReEmit { bind_key, to, msg, .. } => {
                Some(sent(bind_key, to, msg.as_slice(), Fate::Delivered))
            }
            SignalingNetworkEvent::RecvItem { bind_key, packet, disposition, .. } => {
                let fate = match disposition {
                    RecvDisposition::LossModel => Fate::Lost,
                    d if d.audit_visible() => Fate::Delivered,
                    _ => return None,
                };
                Some(Recorded {
                    side: Side::Taker,
                    src: packet.src.to_string(),
                    dst: bind_key.clone(),
                    raw: &packet.raw,
                    fate,
                    seq: s.seq,
                })
            }
            _ => None,
        }
    });
    let mut chains: Vec<Vec<Recorded<'_>>> = Vec::new();
    let mut chain_of: HashMap<(Side, String, String, &[u8]), usize> = HashMap::new();
    for copy in copies {
        let key = (copy.side, copy.src.clone(), copy.dst.clone(), copy.raw);
        let at = *chain_of.entry(key).or_insert_with(|| {
            chains.push(Vec::new());
            chains.len() - 1
        });
        if let Some(chain) = chains.get_mut(at) {
            chain.push(copy);
        }
    }
    let (touched, repeated): (Vec<_>, Vec<_>) = chains
        .into_iter()
        .filter(|chain| chain.len() > 1 || chain.iter().any(|c| c.fate != Fate::Delivered))
        .partition(|chain| chain.iter().any(|c| c.fate != Fate::Delivered));
    LossFacts { datagrams: stated(touched), repeated: stated(repeated) }
}

/// Every copy of `chains`, each with its message's identity and marks, in
/// event order.
fn stated(chains: Vec<Vec<Recorded<'_>>>) -> Vec<Datagram> {
    let parser = crate::rfc_audit::lenient_parser();
    let mut datagrams: Vec<Datagram> = chains
        .into_iter()
        .filter_map(|chain| {
            let first = chain.first()?;
            let parsed = parser.parse(first.raw).ok()?;
            let (ident, marks) = (ident(first, &parsed), marks(first.raw, &parsed));
            Some(chain.into_iter().map(move |c| Datagram {
                ident: ident.clone(),
                marks: marks.clone(),
                fate: c.fate,
                side: c.side,
                at: c.seq,
            }))
        })
        .flatten()
        .collect();
    datagrams.sort_by_key(|d| d.at);
    datagrams
}

/// The identity of `copy`, read off its parsed bytes as the message view
/// reads a datagram.
fn ident(copy: &Recorded<'_>, m: &SipMessage) -> Ident {
    let kind = match m {
        SipMessage::Request(r) => Kind::Request { method: r.method().to_string() },
        SipMessage::Response(_) => Kind::Response { status: status(m) },
    };
    Ident {
        src: copy.src.clone(),
        dst: copy.dst.clone(),
        kind,
        call_id: call_id(m).to_string(),
        cseq: cseq_seq(m),
        cseq_method: cseq_method(m).to_string(),
        branch: top_via_branch(m),
        from_tag: from_tag(m).map(str::to_string),
        to_tag: to_tag(m).map(str::to_string),
        rseq: rseq(m).map(u64::from),
    }
}

/// The header and description facts the explanations read off one copy.
fn marks(raw: &[u8], m: &SipMessage) -> Marks {
    Marks {
        allow: !sniff::header_values(raw, "Allow").is_empty(),
        unsupported: !sniff::header_values(raw, "Unsupported").is_empty(),
        rack: rack(m).map(|(rseq, cseq)| (u64::from(rseq), cseq)),
        sess_version: Marks::sess_version_of(raw),
    }
}
