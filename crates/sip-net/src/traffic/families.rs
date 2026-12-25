//! The metric families of [`Traffic`]. A series appears with its first count, so a
//! peer costs the few it uses.

use metric_catalogue::{assert_exposition_order, label_values, Dim, Family, Labels};
use sip_message::Transport;

use super::row::{kinds, DialResult, Direction, OpenedBy, Row, TRANSPORTS};
use super::Traffic;
use crate::limit::Over;
use crate::stream::{CloseReason, Insecure};

assert_exposition_order!(OpenedBy: Peer, ThisSide);
assert_exposition_order!(Direction: In, Out);
assert_exposition_order!(Over: Refused, Spared, Closed, Fault);
assert_exposition_order!(CloseReason:
    PeerClosed, Broken, Framing, SlowMessage, InboundFull, NotReading, Idle, OverLimit, Released,
    PeerUnfit, RefusedByPeer, Fault);
assert_exposition_order!(Insecure:
    Crowded, Slow, Broken, Protocol, ServerName, NoCertificate, Untrusted, ChainTooLong, Dates,
    Revoked, RevocationUnknown, Unnamed, KeyNotProven, RefusedByPeer, Fault);

/// A peer's name or its group's: `_none` where nobody is authenticated, `_overflow`
/// for all past the bound.
const PEER: Dim = Dim::new("peer", &[]);
const TRANSPORT: Dim = Dim::new("transport", &["udp", "tcp", "tls"]);
const OPENED_BY_VALUES: [&str; 2] = label_values!(OpenedBy::ALL, OpenedBy::label);
const OPENED_BY: Dim = Dim::new("direction", &OPENED_BY_VALUES);
const WAY_VALUES: [&str; 2] = label_values!(Direction::ALL, Direction::label);
const WAY: Dim = Dim::new("direction", &WAY_VALUES);
const REASON_VALUES: [&str; 12] = label_values!(CloseReason::ALL, CloseReason::label);
const REASON: Dim = Dim::new("reason", &REASON_VALUES);
const KIND: Dim = Dim::new("kind", &super::row::KINDS);
const VERDICT_VALUES: [&str; 4] = label_values!(Over::ALL, Over::label);
const VERDICT: Dim = Dim::new("verdict", &VERDICT_VALUES);
/// A dial's outcome: `opened`, `not_connected`, or why it was not secured.
const RESULT: Dim = Dim::new("result", &[]);

const OPEN: Family = Family::gauge(
    "sip_net_connections_open",
    Labels::Product(&[PEER, TRANSPORT, OPENED_BY]),
    "Connections open now, by peer, transport and who opened them (in: the peer).",
)
.semi_open();

const OPENED: Family = Family::counter(
    "sip_net_connections_opened_total",
    Labels::Product(&[PEER, TRANSPORT, OPENED_BY]),
    "Connections opened, once secured where the listener secures them, by peer, transport and who opened them (in: the peer).",
)
.semi_open();

const CLOSED: Family = Family::counter(
    "sip_net_connections_closed_total",
    Labels::Product(&[PEER, TRANSPORT, OPENED_BY, REASON]),
    "Connections that ended, by peer, transport, who opened them and why.",
)
.semi_open();

const DIALS: Family = Family::counter(
    "sip_net_dials_total",
    Labels::Product(&[PEER, RESULT]),
    "Attempts to open a connection to a peer, each address tried counted, by result: opened, not_connected, or why it was not secured.",
)
.semi_open();

const MESSAGES: Family = Family::counter(
    "sip_net_messages_total",
    Labels::Product(&[PEER, TRANSPORT, WAY, KIND]),
    "SIP messages the transaction layer took or handed to a transport, copies included, by peer, transport, direction and kind: the method of a request, other for one this stack does not know, or the class of a response. A message no parser reads is not counted, nor is a datagram a pre-ingress hook ended.",
)
.semi_open();

const UNREACHED: Family = Family::counter(
    "sip_net_messages_unreached_total",
    Labels::Product(&[PEER]),
    "Messages for a peer that no connection took to it: none was open and none could be opened, the one they waited on did not open, or it had no room for them.",
)
.semi_open();

const STRAYS: Family = Family::counter(
    "sip_net_messages_stray_total",
    Labels::Product(&[PEER]),
    "Messages a peer sent for a call or a transaction that is another peer's, each refused to it: a sign of a box that forges, or of two boxes that share an identity.",
)
.semi_open();

const LIMITED: Family = Family::counter(
    "sip_net_message_limit_total",
    Labels::Product(&[PEER, VERDICT, KIND]),
    "Messages of a peer that the limit set on peers did not simply pass, by kind: refused, spared (past the limit and let through, because it ends or completes something or is an emergency call), closed with its connection, or fault (the limit failed, and the message passed).",
)
.semi_open();

/// The families of a [`Traffic`], in exposition order.
pub const FAMILIES: &[Family] =
    &[OPEN, OPENED, CLOSED, DIALS, MESSAGES, UNREACHED, STRAYS, LIMITED];

type Counts = Vec<(Vec<String>, u64)>;

/// Every transport a connection has, with each side that opens one.
fn carried() -> impl Iterator<Item = (Transport, OpenedBy)> {
    TRANSPORTS.into_iter().flat_map(|transport| OpenedBy::ALL.map(|by| (transport, by)))
}

fn labels<const N: usize>(peer: &str, others: [&str; N]) -> Vec<String> {
    std::iter::once(peer).chain(others).map(str::to_string).collect()
}

impl Traffic {
    /// The exposition of [`FAMILIES`].
    pub fn prometheus_text(&self) -> String {
        let rows = self.rows();
        let of_each = |counts: &dyn Fn(&str, &Row) -> Counts| -> Counts {
            rows.iter().flat_map(|(peer, row)| counts(peer, row)).collect()
        };
        let by_connection = |count: fn(&Row, (Transport, OpenedBy)) -> u64| {
            of_each(&|peer, row| {
                let met = carried().filter(|on| row.opened_so_far(*on) > 0);
                let named = |on: (Transport, OpenedBy)| {
                    (labels(peer, [name_of(on.0), on.1.label()]), count(row, on))
                };
                met.map(named).collect()
            })
        };
        let closed = of_each(&|peer, row| {
            let each = carried().flat_map(|on| CloseReason::ALL.map(|reason| (on, reason)));
            let named = each.map(|(on, reason)| {
                let labels = labels(peer, [name_of(on.0), on.1.label(), reason.label()]);
                (labels, row.closed_for(on, reason))
            });
            named.filter(|(_, count)| *count > 0).collect()
        });
        let dials = of_each(&|peer, row| {
            let named = DialResult::all().map(|r| (labels(peer, [r.label()]), row.dials(r)));
            named.filter(|(_, count)| *count > 0).collect()
        });
        let messages = of_each(&|peer, row| {
            let ways = TRANSPORTS.into_iter().flat_map(|on| Direction::ALL.map(|way| (on, way)));
            let each = ways.flat_map(|(on, way)| kinds().map(move |kind| (on, way, kind)));
            let named = each.map(|(on, way, kind)| {
                let labels = labels(peer, [name_of(on), way.label(), kind.label()]);
                (labels, row.messages(on, way, kind))
            });
            named.filter(|(_, count)| *count > 0).collect()
        });
        let by_peer = |count: fn(&Row) -> u64| {
            of_each(&|peer, row| {
                let met = Some(count(row)).filter(|count| *count > 0);
                met.map(|count| (labels(peer, []), count)).into_iter().collect()
            })
        };
        let limited = of_each(&|peer, row| {
            let each = Over::ALL.into_iter().flat_map(|over| kinds().map(move |kind| (over, kind)));
            let named = each.map(|(over, kind)| {
                (labels(peer, [over.label(), kind.label()]), row.over_limit(over, kind))
            });
            named.filter(|(_, count)| *count > 0).collect()
        });
        let mut text = String::new();
        OPEN.render_rows(&mut text, by_connection(Row::open_now));
        OPENED.render_rows(&mut text, by_connection(Row::opened_so_far));
        CLOSED.render_rows(&mut text, closed);
        DIALS.render_rows(&mut text, dials);
        MESSAGES.render_rows(&mut text, messages);
        UNREACHED.render_rows(&mut text, by_peer(Row::messages_unreached));
        STRAYS.render_rows(&mut text, by_peer(Row::strays));
        LIMITED.render_rows(&mut text, limited);
        text
    }
}

fn name_of(transport: Transport) -> &'static str {
    TRANSPORT.values.get(transport as usize).copied().unwrap_or_default()
}
