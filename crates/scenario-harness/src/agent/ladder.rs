//! The compact wire ladder of a run — one line per recorded message, sender →
//! receiver, relative timestamps — the first section of a failure dump.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use layer_harness::Recorder;
use sip_net_testkit::RecordedSipEntry;

use crate::report::wire::{facets, format_relative};

/// The registered name of each lane's address.
pub(super) struct Parties(BTreeMap<SocketAddr, String>);

impl Parties {
    /// The names the `recorder`'s lanes give.
    pub(super) fn of(recorder: &Recorder) -> Self {
        Self(
            recorder
                .snapshot()
                .lanes
                .into_iter()
                .map(|l| (l.addr, l.names.first().cloned().unwrap_or_default()))
                .collect(),
        )
    }

    /// `addr` with its party's name, when it has one.
    pub(super) fn label(&self, addr: &SocketAddr) -> String {
        match self.0.get(addr) {
            Some(n) if !n.is_empty() => format!("{n} ({addr})"),
            _ => addr.to_string(),
        }
    }
}

/// The ladder of `entries`, each party named from `parties`, stamped
/// relative to `base_ms`.
pub(super) fn render_ladder(
    entries: &[RecordedSipEntry],
    parties: &Parties,
    base_ms: i64,
) -> Vec<String> {
    if entries.is_empty() {
        return vec!["(no messages recorded)".to_string()];
    }
    entries
        .iter()
        .map(|e| {
            let sent = format_relative(e.sent_ms as i64 - base_ms);
            let ts = match e.received_ms {
                Some(r) if r != e.sent_ms => {
                    format!("{sent} → {}", format_relative(r as i64 - base_ms))
                }
                _ => sent,
            };
            let undelivered = undelivered_tag(e);
            format!(
                "[{ts}] {} → {}  {}{}",
                parties.label(&e.from),
                parties.label(&e.to),
                facets(&e.raw).label,
                undelivered
            )
        })
        .collect()
}

/// The tag of an entry that never reached its taker, naming why when the
/// recording knows (a datagram the network lost); empty for a delivered one.
fn undelivered_tag(e: &RecordedSipEntry) -> String {
    match (e.delivered, e.recv_note) {
        (true, _) => String::new(),
        (false, Some(note)) => format!("  [UNDELIVERED: {}]", note.tag()),
        (false, None) => "  [UNDELIVERED]".to_string(),
    }
}
