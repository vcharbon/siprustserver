//! The families of the wire messages that went nowhere: outbound ones that could
//! not leave and inbound ones or own events that named no call
//! (`crate::metrics::wire_drops`).

use metric_catalogue::{Dim, Family, Labels};

use super::worker::ANSWERED_METHOD;

/// What an unroutable message that drew no answer was: an ACK, or a
/// response by status class.
pub const UNROUTABLE_KIND: Dim =
    Dim::new("kind", &["ACK", "1xx", "2xx", "3xx", "4xx", "5xx", "6xx"]);

pub const OUTBOUND_UNSENT: Family = Family::counter(
    "b2bua_outbound_unsent_total",
    Labels::Union(&[
        &[
            Dim::new("reason", &["unaddressable"]),
            Dim::new("kind", &["request", "response", "datagram"]),
        ],
        &[Dim::new("reason", &["too_long"]), Dim::new("kind", &["request"])],
        &[
            Dim::new("reason", &["unserved_home"]),
            Dim::new("kind", &["request", "response", "datagram"]),
        ],
        &[
            Dim::new("reason", &["not_connected"]),
            Dim::new("kind", &["request", "response", "datagram"]),
        ],
    ]),
    "outbound SIP messages this worker did not hand to its socket, by reason and kind: unaddressable, the next hop is not an IP literal (the worker resolves no name); too_long, a request opening a client transaction is past the largest UDP payload; unserved_home, no home this worker serves is the message's (its leg lives on a home the worker does not serve, or on a worker of several homes its call holds no leg it names); not_connected, it is for an authenticated peer that holds no connection and listens on no known address. Such a request fails its call's attempt at once, as a dead hop's",
);

/// Why a leg was not dialled: the labels of `b2bua_core`'s `PastBound`.
pub const NOT_DIALLED_REASON: Dim = Dim::new("reason", &["head_lines", "identity_line"]);

pub const LEGS_NOT_DIALLED: Family = Family::counter(
    "b2bua_legs_not_dialled_total",
    Labels::Product(&[NOT_DIALLED_REASON]),
    "legs not dialled because their INVITE would pass a bound its next hop reads a new request under at first ingress (ADR-0001), by reason: head_lines, the head past its line bound (100, the start line included); identity_line, a From or To line, as the worker writes it, past the line bound. The call's caller is answered its final (500 on a first route); a caller's own text can reach either, so no line is logged per call",
);

/// The part of the bound on a session description one passes: the labels of
/// `sip_message`'s `PastDescription`.
pub const DESCRIPTION_BOUND: Dim = Dim::new("bound", &["media", "lines", "line_bytes"]);

pub const DESCRIPTIONS_PAST_BOUND: Family = Family::counter(
    "b2bua_descriptions_past_bound_total",
    Labels::Product(&[DESCRIPTION_BOUND]),
    "messages whose session description passes the bound on one (ADR-0001), by the part passed: media, over 64 media sections; lines, over 1024 lines; line_bytes, a line over 2048 bytes. An INVITE or UPDATE is answered 488; an ACK, a PRACK, a provisional or a 2xx ends its call. No party of a real session comes near: a count is a faulty or hostile peer",
);

pub const UNROUTABLE_DROPPED: Family = Family::counter(
    "b2bua_unroutable_dropped_total",
    Labels::Product(&[UNROUTABLE_KIND]),
    "wire messages that resolved to no call and drew no answer, by kind (ACK, or a response's status class); nothing a peer waits on. The ACK of a non-2xx a tagged INVITE naming no call drew statelessly counts here: no transaction absorbs it",
);

pub const UNROUTABLE_REFUSED: Family = Family::counter(
    "b2bua_unroutable_refused_total",
    Labels::Product(&[ANSWERED_METHOD, Dim::new("code", &["481"])]),
    "wire requests that resolved to no call, answered on no call's behalf (481 RFC 3261 §12.2.2/§15.1.2/§9.2, 405 §8.2.1) by method and code; the answer is stateless (RFC 3261 §8.2.7), so each copy of a request counts again",
).capped(&UNROUTABLE_REFUSED_OVERFLOW, &["method"]);

pub const UNROUTABLE_INTERNAL: Family = Family::counter(
    "b2bua_unroutable_internal_total",
    Labels::Union(&[
        &[Dim::new("event", &["timeout"]), ANSWERED_METHOD],
        &[
            Dim::new("event", &["timeout", "timer", "cancelled", "internal-event"]),
            Dim::new("method", &[""]),
        ],
    ]),
    "this node's own events that resolved to no call, by event and method (timeout: a client transaction released from its call reached Timer B/F); no wire message and no peer waiting",
).capped(&UNROUTABLE_INTERNAL_OVERFLOW, &["method"]);

pub const UNROUTABLE_REFUSED_OVERFLOW: Family = Family::counter(
    "b2bua_unroutable_refused_overflow_total",
    Labels::None,
    "observations of b2bua_unroutable_refused_total past its cap, each counted on its series whose method reads _overflow",
);

pub const UNROUTABLE_INTERNAL_OVERFLOW: Family = Family::counter(
    "b2bua_unroutable_internal_overflow_total",
    Labels::None,
    "observations of b2bua_unroutable_internal_total past its cap, each counted on its series whose method reads _overflow",
);
