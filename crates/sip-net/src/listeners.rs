//! The families of a node's stream listeners, each told by the name its configuration
//! gives it. What a connection claimed before its peer was known is counted here, by
//! why it was refused, under no name or address of its own.

use std::sync::Arc;

use metric_catalogue::{Dim, Family, Labels};
use sip_message::Transport;

use crate::stream::{Insecure, StreamCounters, TurnedAway};
use crate::UdpEndpoint;

/// The listener's configured name: as many as it has.
const LISTENER: Dim = Dim::new("listener", &[]);

/// `secured`, or the label of an [`Insecure`].
const RESULT: Dim = Dim::new("result", &[]);

/// The label of a [`TurnedAway`].
const REASON: Dim = Dim::new("reason", &[]);

/// What a pre-ingress hook, the overload brake, made of a message.
const ACTIONS: [&str; 4] = ["dropped", "panicked", "replied", "reply_failed"];
const ACTION: Dim = Dim::new("action", &ACTIONS);

const BY_LISTENER: Labels = Labels::Product(&[LISTENER]);

const HANDSHAKES: Family = Family::counter(
    "sip_net_listener_handshakes_total",
    Labels::Product(&[LISTENER, RESULT]),
    "Connections peers opened to a listener that secures them, by result: secured, or why not. crowded: closed unread, too many being secured.",
)
.semi_open();

const TURNED_AWAY: Family = Family::counter(
    "sip_net_listener_turned_away_total",
    Labels::Product(&[LISTENER, REASON]),
    "Connections peers opened and the listener closed unread, by reason: too many in all (full), of one address or opened too fast by it, nobody having proved who is there (address_full, address_rate); too many of one authenticated peer or opened too fast by it (peer_full, peer_rate).",
)
.semi_open();

const PRE_INGRESS: Family = Family::counter(
    "sip_net_listener_pre_ingress_total",
    Labels::Product(&[LISTENER, ACTION]),
    "Messages the overload brake did not pass on: dropped, or answered by itself (replied; reply_failed: counted there too, no room for the answer). panicked: a defect of the brake, the message was passed on.",
)
.semi_open();

const fn gauge(name: &'static str, help: &'static str) -> Family {
    Family::gauge(name, BY_LISTENER, help).semi_open()
}

const fn counter(name: &'static str, help: &'static str) -> Family {
    Family::counter(name, BY_LISTENER, help).semi_open()
}

const INSIDE: Family = gauge(
    "sip_net_listener_connections",
    "Connections peers opened, those being secured included; at sip_net_listener_connections_max the next is closed.",
);
const INSIDE_MAX: Family =
    gauge("sip_net_listener_connections_max", "Connections peers may have open at once.");
const SECURING: Family = gauge(
    "sip_net_listener_securing",
    "Connections peers opened that are being secured now; at sip_net_listener_securing_max the next is refused.",
);
const SECURING_MAX: Family =
    gauge("sip_net_listener_securing_max", "Connections that may be secured at once.");
const CERTIFICATE_END: Family = gauge(
    "sip_net_listener_certificate_end_seconds",
    "When the first of the certificates this side shows ends, in seconds since 1970.",
);
const QUEUE_DEPTH: Family =
    gauge("sip_net_listener_queue_depth", "Messages received that wait to be taken.");
const QUEUE_MAX: Family = gauge(
    "sip_net_listener_queue_max",
    "Messages that may wait to be taken; past it connections are not read.",
);
const QUEUE_WAIT: Family = gauge(
    "sip_net_listener_queue_wait_ms",
    "How long the oldest message waiting to be taken has waited.",
);
const UNREAD: Family = gauge(
    "sip_net_listener_unread_connections",
    "Connections not read now, because what they sent is not taken.",
);
const UNREAD_MS: Family = counter(
    "sip_net_listener_unread_ms_total",
    "The time connections went unread, in milliseconds, all added.",
);
const TAIL_DROPPED: Family =
    counter("sip_net_listener_tail_dropped_total", "Messages received that no queue took.");
const UNWRITTEN: Family =
    gauge("sip_net_listener_unwritten_messages", "Messages that wait to be written to peers.");
const UNSENT: Family = counter(
    "sip_net_listener_unsent_total",
    "Messages a connection took and never wrote, their sender untold.",
);
const ACCEPT_ERRORS: Family =
    counter("sip_net_listener_accept_errors_total", "Connections the system failed to hand over.");

/// The families of the listeners, in exposition order.
pub const FAMILIES: &[Family] = &[
    HANDSHAKES,
    TURNED_AWAY,
    PRE_INGRESS,
    INSIDE,
    INSIDE_MAX,
    SECURING,
    SECURING_MAX,
    CERTIFICATE_END,
    QUEUE_DEPTH,
    QUEUE_MAX,
    QUEUE_WAIT,
    UNREAD,
    UNREAD_MS,
    TAIL_DROPPED,
    UNWRITTEN,
    UNSENT,
    ACCEPT_ERRORS,
];

/// A listener and the name its configuration gives it.
pub type Listener = (String, Arc<dyn UdpEndpoint>);

type Read<'a> = (&'a str, &'a dyn UdpEndpoint, StreamCounters);

fn handshakes((name, _, counted): &Read<'_>) -> Vec<(Vec<String>, u64)> {
    let refused = Insecure::ALL.map(|reason| (reason.label(), counted.insecure(reason)));
    let results = std::iter::once(("secured", counted.accepted)).chain(refused);
    results.map(|(result, count)| (vec![name.to_string(), result.to_string()], count)).collect()
}

fn turned_away((name, _, counted): &Read<'_>) -> Vec<(Vec<String>, u64)> {
    let count = |reason: TurnedAway| {
        (vec![name.to_string(), reason.label().to_string()], counted.turned_away(reason))
    };
    TurnedAway::ALL.map(count).into()
}

fn pre_ingress((name, listener, _): &Read<'_>) -> Vec<(Vec<String>, u64)> {
    let counted = listener.counters();
    let counts = [
        counted.pre_ingress_dropped,
        counted.pre_ingress_panics,
        counted.pre_ingress_replies,
        counted.pre_ingress_reply_failures,
    ];
    let actions = ACTIONS.into_iter().zip(counts);
    actions.map(|(action, count)| (vec![name.to_string(), action.to_string()], count)).collect()
}

/// The exposition of [`FAMILIES`] over `listeners`; an endpoint that carries datagrams
/// has no row.
pub fn prometheus_text(listeners: &[Listener]) -> String {
    let read: Vec<Read<'_>> = listeners
        .iter()
        .filter_map(|(name, listener)| Some((&**name, &**listener, listener.stream_counters()?)))
        .collect();
    let secured = || read.iter().filter(|(_, listener, _)| listener.transport() == Transport::Tls);
    let number = |of: usize| u64::try_from(of).unwrap_or(u64::MAX);
    let mut text = String::new();
    HANDSHAKES.render_rows(&mut text, secured().flat_map(handshakes).collect::<Vec<_>>());
    TURNED_AWAY.render_rows(&mut text, read.iter().flat_map(turned_away).collect::<Vec<_>>());
    PRE_INGRESS.render_rows(&mut text, read.iter().flat_map(pre_ingress).collect::<Vec<_>>());
    let mut of_each = |family: &Family,
                       is_of_tls: bool,
                       value: &dyn Fn(&Read<'_>) -> Option<u64>| {
        let rows = read.iter().filter(|(_, on, _)| !is_of_tls || on.transport() == Transport::Tls);
        let rows = rows.filter_map(|one| Some((vec![one.0.to_string()], value(one)?)));
        family.render_rows(&mut text, rows.collect::<Vec<_>>());
    };
    of_each(&INSIDE, false, &|(.., counted)| Some(counted.inside));
    of_each(&INSIDE_MAX, false, &|(.., counted)| Some(counted.max_inside));
    of_each(&SECURING, true, &|(.., counted)| Some(counted.securing));
    of_each(&SECURING_MAX, true, &|(.., counted)| Some(counted.max_securing));
    of_each(&CERTIFICATE_END, true, &|(.., counted)| counted.own_ends_at.map(|at| at.as_secs()));
    of_each(&QUEUE_DEPTH, false, &|(_, on, _)| Some(number(on.queue_depth())));
    of_each(&QUEUE_MAX, false, &|(_, on, _)| Some(number(on.queue_max())));
    of_each(&QUEUE_WAIT, false, &|(_, on, _)| {
        Some(u64::try_from(on.queue_wait().as_millis()).unwrap_or(u64::MAX))
    });
    of_each(&UNREAD, false, &|(.., counted)| Some(counted.unread));
    of_each(&UNREAD_MS, false, &|(.., counted)| Some(counted.unread_ms));
    of_each(&TAIL_DROPPED, false, &|(_, on, _)| Some(on.counters().tail_dropped));
    of_each(&UNWRITTEN, false, &|(.., counted)| Some(counted.unwritten));
    of_each(&UNSENT, false, &|(.., counted)| Some(counted.unsent));
    of_each(&ACCEPT_ERRORS, false, &|(.., counted)| Some(counted.accept_errors));
    text
}
