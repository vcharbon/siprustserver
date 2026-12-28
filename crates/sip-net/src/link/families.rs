//! The families of an end of the links between a front proxy and its workers.

use metric_catalogue::{Family, Labels};

use super::end::LinkCounters;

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

const LEFT: Family = Family::counter(
    "sip_net_link_left_total",
    Labels::None,
    "Links whose worker, about to stop, asked its proxy for no more. On a proxy, one per planned stop of a worker.",
);

/// The families of the links, in exposition order.
pub const FAMILIES: &[Family] =
    &[OPEN, OPENED, UNOPENED, MISREAD, TURNED_AWAY, UNSERVED, UNSENT, RESUMED, TO_THE_OTHER, LEFT];

/// The exposition of [`FAMILIES`], all zero where this side holds no link.
pub fn prometheus_text(counted: LinkCounters) -> String {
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
    LEFT.render_value(&mut text, counted.left);
    text
}
