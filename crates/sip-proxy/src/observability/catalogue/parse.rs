//! The families of the datagrams the SIP parser refused or panicked on, and
//! of those whose handling panicked, with the turns that panicked under the
//! proxy's own requests.

use metric_catalogue::{Family, Labels};

pub const PARSE_PANICS: Family = Family::counter(
    "sip_proxy_parse_panics_total",
    Labels::None,
    "Inbound datagrams the SIP parser panicked on, dropped at intake or by the recv shard; each one is a parser defect, expected 0.",
);

pub const HANDLING_PANICS: Family = Family::counter(
    "sip_proxy_handling_panics_total",
    Labels::None,
    "Panics of the recv shard while it routed, answered or relayed a message, or told the sender of one it panicked on, each message lost alone, the shard serving on; each one is a proxy defect, expected 0.",
);

pub const TXN_TURN_PANICS: Family = Family::counter(
    "sip_proxy_txn_turn_panics_total",
    Labels::None,
    "Turns of the transaction layers under the health probe and the dead notifier that panicked, each costing its own request alone; each one is a proxy defect, expected 0.",
);

pub const PARSE_ERRORS: Family = Family::counter(
    "sip_proxy_parse_errors_total",
    Labels::None,
    "Inbound datagrams the SIP parser refused, dropped unanswered at intake or by the recv shard (a response, an ACK, a request no response can echo, a limit): a malformed-traffic flood or a parser regression.",
);

pub const PARSE_REFUSALS_ANSWERED: Family = Family::counter(
    "sip_proxy_parse_refusals_answered_total",
    Labels::None,
    "Inbound requests the SIP parser refused and the proxy answered with a stateless 400, or a 415 for a body coding it does not decode, or a 505 for another SIP version (RFC 3261 sections 8.2.3, 16.3, 21.5.6).",
);

pub const PARSE_REFUSALS_CAPPED: Family = Family::counter(
    "sip_proxy_parse_refusals_capped_total",
    Labels::None,
    "Inbound requests the SIP parser refused that a 400, 415 or 505 could answer, dropped because the token bucket capping those answers was empty.",
);
