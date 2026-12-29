//! The families of an end of the links between a front proxy and its workers.

use std::net::IpAddr;

use metric_catalogue::{Dim, Family, Labels};

use super::end::LinkCounters;
use super::Outside;

/// The outside address, as the link states it, and where the links of the proxy that holds
/// it leave from: as many as the host sets.
const OUTSIDE: Dim = Dim::new("outside", &[]);
const PROXY: Dim = Dim::new("proxy", &[]);

const OPEN: Family = Family::gauge(
    "sip_net_link_open",
    Labels::None,
    "Links open now between the front proxy and its workers. On a proxy, under its workers: the others get no new call of a peer on a connection.",
);
const OPENED: Family = Family::counter(
    "sip_net_link_opened_total",
    Labels::None,
    "Links opened since the start: more than its workers restarted, a link breaks and is opened again.",
);
const UNOPENED: Family = Family::counter(
    "sip_net_link_unopened_total",
    Labels::None,
    "Tries of a proxy to open a link that failed. It climbs while a worker is out; with every worker up, the links leave from an address that reaches none.",
);
const MISREAD: Family = Family::counter(
    "sip_net_link_misread_total",
    Labels::None,
    "Messages of a link dropped alone, that state no or no sound origin, and links closed because what came no more split into messages. A defect, or two versions.",
);
const TURNED_AWAY: Family = Family::counter(
    "sip_net_link_turned_away_total",
    Labels::None,
    "Connections to a worker closed unread: from an address that is no front proxy's, or one too many.",
);
const UNSERVED: Family = Family::counter(
    "sip_net_link_unserved_total",
    Labels::None,
    "Messages for an outside address this end does not serve: the proxy and its workers are not set with the same ones, or another proxy holds it.",
);
const UNSENT: Family = Family::counter(
    "sip_net_link_unsent_total",
    Labels::None,
    "Messages no link took: none open, or no room on it. A request among them was refused.",
);

const RESUMED: Family = Family::counter(
    "sip_net_link_resumed_total",
    Labels::None,
    "Links that went on over a new connection when theirs broke, with what was waiting on them.",
);
const TO_THE_OTHER: Family = Family::counter(
    "sip_net_link_to_the_other_total",
    Labels::None,
    "Messages of a link that was lost, or had none, given to another. On a proxy: those of a peer, to the other worker that holds their call. On a worker: its own, to the other proxy.",
);

const HANDED: Family = Family::counter(
    "sip_net_link_handed_total",
    Labels::None,
    "Messages for a peer nobody answered at, given to the other proxy, which may hold the address. On a proxy: those it gave back. On a worker: those it passed on.",
);

const HOLDER: Family = Family::gauge(
    "sip_net_link_holder",
    Labels::Product(&[OUTSIDE, PROXY]),
    "1 for the proxy a worker writes to for each outside address: the one at which a peer last connected. On a worker alone.",
)
.semi_open();

const LEFT: Family = Family::counter(
    "sip_net_link_left_total",
    Labels::None,
    "Links whose worker, about to stop, asked its proxy for no more. On a proxy, one per planned stop of a worker.",
);

/// The families of the links, in exposition order.
pub const FAMILIES: &[Family] = &[
    OPEN,
    OPENED,
    UNOPENED,
    MISREAD,
    TURNED_AWAY,
    UNSERVED,
    UNSENT,
    RESUMED,
    TO_THE_OTHER,
    HANDED,
    LEFT,
    HOLDER,
];

/// The exposition of [`FAMILIES`], all zero where this side holds no link; `holders` are
/// those a worker heard of.
pub fn prometheus_text(counted: LinkCounters, holders: &[(Outside, IpAddr)]) -> String {
    let LinkCounters { open, opened, unopened, misread, turned_away, unserved, unsent, .. } =
        counted;
    let mut text = String::new();
    OPEN.render_value(&mut text, open);
    OPENED.render_value(&mut text, opened);
    UNOPENED.render_value(&mut text, unopened);
    MISREAD.render_value(&mut text, misread);
    TURNED_AWAY.render_value(&mut text, turned_away);
    UNSERVED.render_value(&mut text, unserved);
    UNSENT.render_value(&mut text, unsent);
    RESUMED.render_value(&mut text, counted.resumed);
    TO_THE_OTHER.render_value(&mut text, counted.to_the_other);
    HANDED.render_value(&mut text, counted.handed);
    LEFT.render_value(&mut text, counted.left);
    let held = |(outside, proxy): &(Outside, IpAddr)| {
        let on = outside.transport.in_via().to_ascii_lowercase();
        (vec![format!("{on}/{}", outside.address), proxy.to_string()], 1)
    };
    HOLDER.render_rows(&mut text, holders.iter().map(held).collect::<Vec<_>>());
    text
}
