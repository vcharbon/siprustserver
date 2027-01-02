//! Wire-level trace projection — the SIP-specific half of the recording that
//! `layer-harness::scenario` deliberately leaves out (see the note at the top
//! of `layer-harness/src/scenario.rs`: "the SIP-specific projection
//! (`RecordedSipEntry`, the `to_sip_entries` derivation) lives in
//! `sip-net-testkit`, which reads its own typed channel snapshot directly").
//!
//! The recording decorator ([`crate::contracts`]) captures every call as a
//! [`SignalingNetworkEvent`]: a `SendCalled` at the sender and a `RecvItem` at
//! the receiver are the **two halves** of one message crossing the wire. This
//! module pairs them back into a [`RecordedSipEntry`] — one entry per message,
//! carrying the sender/receiver addresses, the raw bytes, and both the sent and
//! (when delivered) received timestamps. A send with no matching receive (lost
//! packet, unbound destination) becomes an entry with `delivered = false`.
//!
//! Arrival vs consumption: a `RecvItem` is the ARRIVAL
//! fact (recorded at delivery into the inbox); a `RecvConsumed` marker is the
//! CONSUMPTION fact (the endpoint's `recv` returned it). An arrival with no
//! matching consumption — or one the inbox/loss-model refused — carries a
//! [`RecvNote`] so renderers can distinguish "the peer sent this and the body
//! ignored it" from "the body expected and matched this".
//!
//! This is intentionally **byte-level**: it owns no SIP parser. A reporter that
//! wants method/status/Call-ID labels parses `raw` itself with `sip-message`.
//! Keeping the parser out is what lets this projection sit in the network layer.

mod claims;
mod pairings;

pub use pairings::take_pairings;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use layer_harness::Stamped;
use tokio::time::Instant;

use crate::contracts::SignalingNetworkEvent;
use crate::types::RecvDisposition;
use claims::Claims;

/// The socket address behind a lane/bind key. A key is either the bare
/// `ip:port` or the labelled `ip:port#<logical-endpoint>` form.
pub fn lane_addr(bind_key: &str) -> Option<SocketAddr> {
    bind_key.split('#').next()?.parse().ok()
}

/// The label of a bind key that carries one: binds of one label are the ends of links
/// that may give what one cannot take to another.
fn link_label(bind_key: &str) -> Option<&str> {
    bind_key.split_once('#').map(|(_, label)| label)
}

/// Why a received message deserves a distinct rendering. `None` on an entry
/// means the normal case: delivered and consumed by the scenario (or a pure
/// send with no receive half).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvNote {
    /// Delivered to the endpoint's inbox but the scenario body never read it.
    Unconsumed,
    /// Arrived but the bounded inbox was full — the app never saw it.
    InboxOverflow,
    /// Arrived after the endpoint closed its inbox.
    InboxClosed,
    /// Discarded by the simulated packet-loss model (loadgen `--drop-rate`, a
    /// simulated fabric's lost fate), on arrival or on send.
    LossModel,
    /// Correlated to the call but no live logical endpoint accepted it —
    /// rendered on the `ip:port#noendpoint` sub-lane.
    Unrouted,
    /// Absorbed as a duplicate by the retransmit engine (`--auto-retransmit`).
    AbsorbedRetransmit,
}

impl RecvNote {
    /// Short human tag for renderers (label suffix / badge text).
    pub fn tag(self) -> &'static str {
        match self {
            RecvNote::Unconsumed => "unconsumed",
            RecvNote::InboxOverflow => "inbox overflow",
            RecvNote::InboxClosed => "after close",
            RecvNote::LossModel => "dropped: loss model",
            RecvNote::Unrouted => "no endpoint to route to",
            RecvNote::AbsorbedRetransmit => "absorbed retransmit",
        }
    }
}

/// One message as it crossed (or tried to cross) the wire, reconstructed from a
/// `SendCalled`/`RecvItem` pair on the recording channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSipEntry {
    /// The sender's bound address (the `SendCalled` bind key).
    pub from: SocketAddr,
    /// The destination the sender addressed.
    pub to: SocketAddr,
    /// Exact bytes handed to `send_to` — what the reporter renders as wire text.
    pub raw: Vec<u8>,
    /// When the sender called `send_to` (capture-stamp ms).
    pub sent_ms: u64,
    /// When the receiver observed the datagram, if it was delivered.
    pub received_ms: Option<u64>,
    /// `true` when a matching `RecvItem` was found on the channel.
    pub delivered: bool,
    /// How the receive half fared beyond plain delivered-and-consumed
    /// (see [`RecvNote`]); `None` for the normal case.
    pub recv_note: Option<RecvNote>,
    /// Set when this entry is an OUTBOUND re-emission (retransmit / re-ACK /
    /// re-answer) the endpoint's retransmit engine put on the wire below the
    /// recording layer; `None` for an ordinary send, and for a re-send the
    /// loss model dropped there, whose kind the record does not state.
    /// Renderers tag it so recovery traffic is visible (see
    /// [`crate::types::ReEmitKind`]).
    pub reemit: Option<crate::types::ReEmitKind>,
    /// The sender's full lane key (`ip:port` or `ip:port#label`) when the send
    /// half is in the recording — lets the projector place the row on the
    /// logical sub-lane instead of the collapsed socket.
    pub from_lane: Option<String>,
    /// The receiver's full lane key, when a receive half was matched.
    pub to_lane: Option<String>,
    /// Capture-order tiebreaker from the originating `SendCalled`, `ReEmit`,
    /// lost re-send's `SendLost` or external arrival — the renderers sort on
    /// `(sent_ms, seq)`.
    pub seq: u64,
}

impl RecordedSipEntry {
    /// The message's start line, trimmed ([`sip_message::sniff::first_line`]).
    pub fn start_line(&self) -> String {
        sip_message::sniff::first_line(&self.raw)
    }

    /// Whether its start line begins with `prefix`.
    pub fn opens_with(&self, prefix: &str) -> bool {
        self.start_line().starts_with(prefix)
    }

    /// The method its CSeq names ([`sip_message::sniff::cseq_method_token`]).
    pub fn cseq_method(&self) -> Option<String> {
        sip_message::sniff::cseq_method_token(&self.raw)
    }
}

struct RecvHalf<'a> {
    seq: u64,
    receiver: SocketAddr,
    bind_key: &'a str,
    src: SocketAddr,
    raw: &'a [u8],
    arrived: Option<Instant>,
    at_ms: u64,
    disposition: RecvDisposition,
    /// A `RecvConsumed` marker claimed this arrival.
    read: bool,
    /// A `SendCalled` claimed this arrival (pairing state).
    paired: bool,
}

impl RecvHalf<'_> {
    fn note(&self) -> Option<RecvNote> {
        match self.disposition {
            RecvDisposition::Delivered if self.read => None,
            RecvDisposition::Delivered => Some(RecvNote::Unconsumed),
            RecvDisposition::InboxOverflow => Some(RecvNote::InboxOverflow),
            RecvDisposition::InboxClosed => Some(RecvNote::InboxClosed),
            RecvDisposition::LossModel => Some(RecvNote::LossModel),
            RecvDisposition::AbsorbedRetransmit => Some(RecvNote::AbsorbedRetransmit),
            RecvDisposition::Unrouted => Some(RecvNote::Unrouted),
        }
    }
}

/// The arrivals by the packet a `RecvConsumed` names: bind key, source,
/// arrival stamp and bytes.
type ReadKey<'a> = (&'a str, SocketAddr, Option<Instant>, &'a [u8]);

/// The arrivals by the send that delivers them: receiver, source and bytes.
type DeliveryKey<'a> = (SocketAddr, SocketAddr, &'a [u8]);

/// One entry per `SendLost` no send's own call recorded (`claimed` holds the
/// stamps of those it did): a re-send below the recording the loss model
/// dropped, undelivered, stamped where it was dropped.
fn lost_resends<'a>(
    events: &'a [Stamped<SignalingNetworkEvent>],
    claimed: &'a HashSet<u64>,
) -> impl Iterator<Item = RecordedSipEntry> + 'a {
    events.iter().filter(|s| !claimed.contains(&s.seq)).filter_map(|s| {
        let SignalingNetworkEvent::SendLost { bind_key, to, msg } = &s.event else { return None };
        Some(RecordedSipEntry {
            from: lane_addr(bind_key)?,
            to: *to,
            raw: msg.clone(),
            sent_ms: s.at_ms,
            received_ms: None,
            delivered: false,
            recv_note: Some(RecvNote::LossModel),
            reemit: None,
            from_lane: Some(bind_key.clone()),
            to_lane: None,
            seq: s.seq,
        })
    })
}

/// The `SendCalled` stamps whose own call recorded the `SendLost` of their
/// bytes (between that `SendCalled` and its lane's next `SendResult`), with
/// the stamps of those `SendLost`s: a send the loss model dropped as it was
/// handed over, whatever later copy of the same bytes is delivered.
pub fn lost_in_their_call(
    events: &[Stamped<SignalingNetworkEvent>],
) -> (HashSet<u64>, HashSet<u64>) {
    let mut open: HashMap<&str, (u64, SocketAddr, &[u8])> = HashMap::new();
    let (mut sends, mut losses) = (HashSet::new(), HashSet::new());
    for s in events {
        match &s.event {
            SignalingNetworkEvent::SendCalled { bind_key, to, msg } => {
                open.insert(bind_key, (s.seq, *to, msg));
            }
            SignalingNetworkEvent::SendResult { bind_key, .. } => {
                open.remove(bind_key.as_str());
            }
            SignalingNetworkEvent::SendLost { bind_key, to, msg } => {
                if let Some((send, ..)) =
                    open.get(bind_key.as_str()).filter(|(_, t, m)| t == to && *m == &msg[..])
                {
                    sends.insert(*send);
                    losses.insert(s.seq);
                }
            }
            _ => {}
        }
    }
    (sends, losses)
}

/// Pair every `SendCalled` on the channel with its delivering `RecvItem` and
/// return one [`RecordedSipEntry`] per send, in capture order. A send whose
/// own call recorded its `SendLost` ([`lost_in_their_call`]) is undelivered,
/// noted [`RecvNote::LossModel`]; any other `SendLost` is a re-send below the
/// recording, an undelivered entry of its own, so a lost re-send never marks
/// an earlier send of the same bytes lost.
///
/// A `RecvItem` matches a `SendCalled` when the receiver's bind key is the
/// send's destination, the packet's source is the sender, and the bytes are
/// identical. Each `RecvItem` is consumed by at most one send (so a duplicate
/// retransmission pairs with a distinct delivery), and the earliest matching
/// delivery after the send wins. Each half finds its other half through an
/// index built once, so the projection's work grows with the events, plus the
/// sort of its entries. A send on a link its destination never took is one to
/// the end of another link of the same label where that one took it.
///
/// **External peers** (a real SUT outside the recorded network — the kind
/// cluster behind the LB VIP): the recording only sees this process's binds, so
/// a message FROM the cluster has no `SendCalled` half and a message INTO the
/// cluster has no `RecvItem` half. Two adjustments keep the trace truthful:
///   - a `RecvItem` whose `packet.src` is not a recorded bind becomes its OWN
///     entry (`from` = the external sender, `delivered = true`) — without it,
///     everything the cluster sent us (the b-leg INVITE, the 200s) vanished
///     from the trace and every anchor on a received message failed;
///   - a send addressed to a non-recorded destination cannot be judged
///     undelivered (nobody on the recording could have observed the receive),
///     so it is NOT flagged lost. On the fully-recorded fabrics every
///     destination is a recorded bind and the strict semantics are unchanged.
pub fn to_sip_entries(events: &[Stamped<SignalingNetworkEvent>]) -> Vec<RecordedSipEntry> {
    paired_sip_entries(events).into_iter().map(|(e, _)| e).collect()
}

/// The 1-based wire-entry position (into [`to_sip_entries`] over the SAME
/// events) keyed by the stamp `seq` of EITHER half of the entry: the
/// `SendCalled`/`ReEmit` that created it AND the `RecvItem` that delivered it
/// (orphan external arrivals key on their `RecvItem` alone, a lost re-send on
/// its `SendLost`). This is what lets
/// an audit rule holding a stamped event — sent or received — name the wire
/// entry it is judging, in the same index space a scoped waiver attributes on.
pub fn wire_positions_by_stamp(
    events: &[Stamped<SignalingNetworkEvent>],
) -> std::collections::HashMap<u64, usize> {
    let mut map = std::collections::HashMap::new();
    for (i, (entry, recv_seq)) in paired_sip_entries(events).into_iter().enumerate() {
        map.entry(entry.seq).or_insert(i + 1);
        if let Some(r) = recv_seq {
            map.entry(r).or_insert(i + 1);
        }
    }
    map
}

/// [`to_sip_entries`] plus, per entry, the stamp `seq` of the `RecvItem` that
/// delivered it (`None` when unpaired, or when the entry IS the receive —
/// an orphan external arrival, whose `entry.seq` already is the recv stamp).
fn paired_sip_entries(
    events: &[Stamped<SignalingNetworkEvent>],
) -> Vec<(RecordedSipEntry, Option<u64>)> {
    pairings::note();
    // Every bind the recording observed (BindAcquire plus any event's bind key
    // as a backstop) — the boundary between in-trace and external peers.
    let mut recorded_binds: std::collections::HashSet<SocketAddr> =
        std::collections::HashSet::new();
    for s in events {
        if let Some(addr) = lane_addr(s.event.bind_key()) {
            recorded_binds.insert(addr);
        }
    }

    // Pre-index the arrivals so a send can claim the first unpaired match.
    let mut recvs: Vec<RecvHalf<'_>> = Vec::new();
    for s in events {
        if let SignalingNetworkEvent::RecvItem { bind_key, packet, disposition, .. } = &s.event {
            if let Some(receiver) = lane_addr(bind_key) {
                recvs.push(RecvHalf {
                    seq: s.seq,
                    receiver,
                    bind_key,
                    src: packet.src,
                    raw: &packet.raw,
                    arrived: packet.arrived,
                    at_ms: s.at_ms,
                    disposition: *disposition,
                    read: false,
                    paired: false,
                });
            }
        }
    }

    // Claim consumption: each `RecvConsumed` marks the first unread arrival of
    // the SAME packet on the same bind. (The packet clone carries the arrival
    // stamp, so equality is exact; byte-identical retransmits claim in FIFO
    // order, matching the queue's pop order.)
    let mut unread: Claims<ReadKey<'_>> = Claims::new(
        recvs.iter().enumerate().map(|(i, r)| ((r.bind_key, r.src, r.arrived, r.raw), r.seq, i)),
    );
    for s in events {
        let SignalingNetworkEvent::RecvConsumed { bind_key, packet } = &s.event else {
            continue;
        };
        let read = (bind_key.as_str(), packet.src, packet.arrived, &packet.raw[..]);
        if let Some(r) = unread.claim(&read, 0).and_then(|i| recvs.get_mut(i)) {
            r.read = true;
        }
    }

    let (lost_sends, claimed) = lost_in_their_call(events);
    let mut deliveries: Claims<DeliveryKey<'_>> =
        Claims::new(recvs.iter().enumerate().map(|(i, r)| ((r.receiver, r.src, r.raw), r.seq, i)));

    let mut out: Vec<_> = lost_resends(events, &claimed).map(|e| (e, None)).collect();
    for s in events {
        let SignalingNetworkEvent::SendCalled { bind_key, to, msg } = &s.event else {
            continue;
        };
        let Some(from) = lane_addr(bind_key) else {
            continue;
        };

        // Earliest unpaired delivery: receiver == `to`, packet.src == `from`,
        // same bytes, and observed at-or-after this send (seq order).
        let lost_in_call = lost_sends.contains(&s.seq);
        let delivery =
            if lost_in_call { None } else { deliveries.claim(&(*to, from, msg.as_slice()), s.seq) };
        let matched = delivery.and_then(|i| recvs.get_mut(i));

        let (received_ms, recv_note, to_lane, recv_seq, lost_on_send) = match matched {
            Some(r) => {
                r.paired = true;
                (Some(r.at_ms), r.note(), Some(r.bind_key.to_string()), Some(r.seq), false)
            }
            None if lost_in_call => (None, Some(RecvNote::LossModel), None, None, true),
            None => (None, None, None, None, false),
        };

        out.push((
            RecordedSipEntry {
                from,
                to: *to,
                raw: msg.clone(),
                sent_ms: s.at_ms,
                received_ms,
                // Unmatched + recorded destination ⇒ genuinely lost on the fabric;
                // unmatched + external destination ⇒ left the recording's horizon.
                delivered: received_ms.is_some() || !(lost_on_send || recorded_binds.contains(to)),
                recv_note,
                reemit: None,
                from_lane: Some(bind_key.clone()),
                to_lane,
                seq: s.seq,
            },
            recv_seq,
        ));
    }

    for (entry, recv_seq) in &mut out {
        let label = entry.from_lane.as_deref().and_then(link_label);
        if entry.delivered || entry.recv_note.is_some() || label.is_none() {
            continue;
        }
        let given = recvs.iter_mut().find(|r| {
            !r.paired
                && r.seq >= entry.seq
                && link_label(r.bind_key) == label
                && r.src == entry.from
                && *r.raw == *entry.raw
        });
        let Some(r) = given else { continue };
        r.paired = true;
        entry.to = r.receiver;
        entry.to_lane = Some(r.bind_key.to_string());
        entry.received_ms = Some(r.at_ms);
        entry.delivered = true;
        entry.recv_note = r.note();
        *recv_seq = Some(r.seq);
    }

    // Re-emissions (loadgen retransmit engine): each is an OUTBOUND frame the
    // engine put on the wire below the recording. Render as its own tagged entry
    // from the re-emitting bind. It may pair with a delivery on a recorded peer
    // (fully-recorded fabric) or leave the horizon toward an external SUT — same
    // delivered rule as an ordinary send.
    for s in events {
        let SignalingNetworkEvent::ReEmit { bind_key, to, msg, kind } = &s.event else {
            continue;
        };
        let Some(from) = lane_addr(bind_key) else {
            continue;
        };
        let matched =
            deliveries.claim(&(*to, from, msg.as_slice()), s.seq).and_then(|i| recvs.get_mut(i));
        let (received_ms, to_lane, recv_seq) = match matched {
            Some(r) => {
                r.paired = true;
                (Some(r.at_ms), Some(r.bind_key.to_string()), Some(r.seq))
            }
            None => (None, None, None),
        };
        out.push((
            RecordedSipEntry {
                from,
                to: *to,
                raw: msg.clone(),
                sent_ms: s.at_ms,
                received_ms,
                delivered: received_ms.is_some() || !recorded_binds.contains(to),
                recv_note: None,
                reemit: Some(*kind),
                from_lane: Some(bind_key.clone()),
                to_lane,
                seq: s.seq,
            },
            recv_seq,
        ));
    }

    // Orphan deliveries from EXTERNAL senders: one entry per packet, stamped at
    // its arrival. (An orphan whose src IS a recorded bind — e.g. a fake
    // fabric's pre-ingress synthetic reply — is not an
    // entry, so fully-recorded reports carry no duplicate.)
    for r in &recvs {
        let came_twice_on_a_link = link_label(r.bind_key).is_some();
        if r.paired || (recorded_binds.contains(&r.src) && !came_twice_on_a_link) {
            continue;
        }
        out.push((
            RecordedSipEntry {
                from: r.src,
                to: r.receiver,
                raw: r.raw.to_vec(),
                sent_ms: r.at_ms,
                received_ms: Some(r.at_ms),
                delivered: true,
                recv_note: r.note(),
                reemit: None,
                from_lane: None,
                to_lane: Some(r.bind_key.to_string()),
                seq: r.seq,
            },
            None,
        ));
    }

    out.sort_by(|a, b| a.0.sent_ms.cmp(&b.0.sent_ms).then(a.0.seq.cmp(&b.0.seq)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::UdpPacket;

    const A: &str = "127.0.0.1:5060";
    const B: &str = "127.0.0.1:5070";

    fn bind(key: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        Stamped {
            event: SignalingNetworkEvent::BindAcquire {
                bind_key: key.to_string(),
                summary: crate::types::BindSummary {
                    addr: lane_addr(key).unwrap(),
                    queue_max: 16,
                    reuse_port: false,
                    roles: Default::default(),
                    has_pre_ingress: false,
                },
            },
            seq,
            at_ms: seq,
        }
    }

    fn send(from: &str, to: &str, raw: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        Stamped {
            event: SignalingNetworkEvent::SendCalled {
                bind_key: from.to_string(),
                to: to.parse().unwrap(),
                msg: raw.as_bytes().to_vec(),
            },
            seq,
            at_ms: seq,
        }
    }

    fn arrive(at: &str, from: &str, raw: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        Stamped {
            event: SignalingNetworkEvent::RecvItem {
                bind_key: at.to_string(),
                disposition: RecvDisposition::Delivered,
                packet: UdpPacket::unparsed(raw.as_bytes().to_vec(), from.parse().unwrap(), None),
                wire: crate::contracts::WireStamp::of_bytes(raw.as_bytes()),
            },
            seq,
            at_ms: seq,
        }
    }

    /// A link that is lost gives what its end never took to another of its label, and to
    /// none of another; a message that comes twice on links shows twice.
    #[test]
    fn a_message_a_link_gave_to_another_end_went_there() {
        const SENDER: &str = "127.0.0.1:5080#one";
        const LOST: &str = "127.0.0.1:5091#one";
        let entry = |taker: &str| {
            let ok = "SIP/2.0 200 OK\r\n";
            let evs = vec![
                bind(SENDER, 0),
                bind(LOST, 1),
                bind(taker, 2),
                send(SENDER, "127.0.0.1:5091", ok, 3),
                arrive(taker, "127.0.0.1:5080", ok, 4),
            ];
            let shown = |evs: &[_]| -> Vec<_> {
                to_sip_entries(evs).iter().map(|e| (e.to.port(), e.delivered)).collect()
            };
            let once = shown(&evs);
            let again = arrive(LOST, "127.0.0.1:5080", ok, 5);
            (once, shown(&[evs, vec![again]].concat()).len())
        };
        assert_eq!(entry("127.0.0.1:5092#one"), (vec![(5092, true)], 2));
        assert_eq!(entry("127.0.0.1:5092#two"), (vec![(5091, false), (5092, true)], 2));
        assert_eq!(entry("127.0.0.1:5092"), (vec![(5091, false)], 1));
    }

    /// Both halves of one wire message — the send stamp and its paired arrival
    /// stamp — resolve to the SAME 1-based entry position, so a rule holding
    /// either half names the same wire entry a waiver scopes on.
    #[test]
    fn wire_positions_key_both_halves_to_one_entry() {
        let evs = vec![
            bind(A, 0),
            bind(B, 1),
            send(A, B, "INVITE sip:b SIP/2.0\r\n", 2),
            arrive(B, A, "INVITE sip:b SIP/2.0\r\n", 3),
            send(B, A, "SIP/2.0 200 OK\r\n", 4),
            arrive(A, B, "SIP/2.0 200 OK\r\n", 5),
        ];
        let entries = to_sip_entries(&evs);
        assert_eq!(entries.len(), 2);
        let pos = wire_positions_by_stamp(&evs);
        assert_eq!(pos.get(&2), Some(&1), "send stamp of the INVITE → entry 1");
        assert_eq!(pos.get(&3), Some(&1), "arrival stamp of the INVITE → entry 1");
        assert_eq!(pos.get(&4), Some(&2), "send stamp of the 200 → entry 2");
        assert_eq!(pos.get(&5), Some(&2), "arrival stamp of the 200 → entry 2");
        assert_eq!(pos.get(&0), None, "a bind stamp maps to no entry");
    }

    fn sent_ok(from: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        Stamped {
            event: SignalingNetworkEvent::SendResult {
                bind_key: from.to_string(),
                outcome: crate::contracts::SendOutcome::Ok,
            },
            seq,
            at_ms: seq,
        }
    }

    fn lost(from: &str, to: &str, raw: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        Stamped {
            event: SignalingNetworkEvent::SendLost {
                bind_key: from.to_string(),
                to: to.parse().unwrap(),
                msg: raw.as_bytes().to_vec(),
            },
            seq,
            at_ms: seq,
        }
    }

    /// A send toward a peer outside the recording left whole; its re-sends
    /// below the recording, lost after the send returned, are each an entry of
    /// their own, undelivered. A copy lost inside its own send is that send's.
    #[test]
    fn a_resend_lost_after_its_send_returned_is_its_own_entry() {
        let invite = "INVITE sip:b SIP/2.0\r\n";
        let bye = "BYE sip:b SIP/2.0\r\n";
        let evs = vec![
            bind(A, 0),
            send(A, B, invite, 1),
            sent_ok(A, 2),
            lost(A, B, invite, 3),
            lost(A, B, invite, 4),
            send(A, B, bye, 5),
            lost(A, B, bye, 6),
            sent_ok(A, 7),
        ];
        let lost = Some(RecvNote::LossModel);
        let entries = [
            ("ladder", to_sip_entries(&evs)),
            ("audit", crate::rfc_audit::audit_wire_entries(&evs)),
        ];
        for (view, entries) in entries {
            let seen: Vec<(u64, bool, Option<RecvNote>)> =
                entries.iter().map(|e| (e.seq, e.delivered, e.recv_note)).collect();
            assert_eq!(
                seen,
                vec![(1, true, None), (3, false, lost), (4, false, lost), (5, false, lost)],
                "{view}"
            );
        }
    }
}
