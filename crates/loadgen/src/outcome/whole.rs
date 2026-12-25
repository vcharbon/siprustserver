//! The message log's whole form (`--message-records-whole`): one JSON line
//! per copy of a datagram that left or reached a call's endpoints, or was
//! lost between, read off the call's copy tap. A line states `t_ms`,
//! `call_id` (the Call-ID of the caller's first INVITE on every leg's line,
//! the one the call's outcome record names), `leg` (`caller`, or the callee
//! leg's role), `src`, `dst`, `fault` and the exact bytes ([`Payload`]).
//!
//! `fault` is what the simulated network did: `dropped` for a copy lost
//! either way, `late` for a held copy and `dup` for a duplicate, each at the
//! instant it left, else null. A re-send of the retransmit engine and an
//! arrival the engine absorbs are lines of their own, which a reader tells by
//! their bytes (`callfuzz::out` marks them `repeat`). What the
//! mux answers for a call it no longer runs, and a datagram it matches to no
//! call, cross no call's tap and have no line.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use serde_json::json;
use sip_clock::Clock;
use sip_message::payload::Payload;

use super::MessageLog;
use crate::mux::{CopyTap, Datagram, Dir, Fate, Lane};

/// One call's copy tap, writing its lines to the run's log.
pub(super) struct CallCopies {
    log: Arc<MessageLog>,
    clock: Clock,
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    /// The Call-ID of the caller's first INVITE.
    call_id: Option<String>,
    /// The held copies not yet left, by their ends and bytes.
    held: Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
}

impl Seen {
    /// The Call-ID of `d`'s call: the caller's first INVITE's, `d`'s own
    /// before she sent it.
    fn call_id(&mut self, lane: &Lane, dir: Dir, d: &Datagram<'_>) -> String {
        let own = || d.id().call_id.map(str::to_string);
        let opens = lane.leg.is_none() && dir == Dir::Out && d.id().method == Some("INVITE");
        if self.call_id.is_none() && opens {
            self.call_id = own();
        }
        self.call_id.clone().or_else(own).unwrap_or_default()
    }

    /// Whether the copy `d` that leaves `src` for `dst` was held, forgotten
    /// once told.
    fn released(&mut self, src: SocketAddr, dst: SocketAddr, d: &Datagram<'_>) -> bool {
        let at = self.held.iter().position(|(s, t, raw)| (*s, *t) == (src, dst) && raw == d.raw());
        at.map(|i| self.held.swap_remove(i)).is_some()
    }
}

impl CallCopies {
    pub(super) fn new(log: Arc<MessageLog>, clock: Clock) -> Self {
        Self { log, clock, seen: Mutex::default() }
    }

    /// Log `d`, which `lane` sent to or took from `peer`, now.
    fn line(
        &self,
        lane: &Lane,
        (dir, peer): (Dir, SocketAddr),
        d: &Datagram<'_>,
        fault: Option<&str>,
    ) {
        let (src, dst) = match dir {
            Dir::Out => (lane.addr, peer),
            Dir::In => (peer, lane.addr),
        };
        let mut line = json!(Payload::of_datagram(d.raw()));
        line["t_ms"] = json!(self.clock.now_ms().max(0));
        line["call_id"] = json!(self.seen.lock().unwrap().call_id(lane, dir, d));
        line["leg"] = json!(lane.leg.as_deref().unwrap_or("caller"));
        line["src"] = json!(src);
        line["dst"] = json!(dst);
        line["fault"] = json!(fault);
        self.log.write(&line);
    }
}

impl CopyTap for CallCopies {
    fn sent(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) {
        match fate {
            Fate::Delivered => self.line(lane, (Dir::Out, peer), d, None),
            Fate::Lost => self.line(lane, (Dir::Out, peer), d, Some("dropped")),
            Fate::Held => {
                self.seen.lock().unwrap().held.push((lane.addr, peer, d.raw().to_vec()));
            }
        }
    }

    fn received(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) -> Option<u64> {
        if fate == Fate::Lost {
            self.line(lane, (Dir::In, peer), d, Some("dropped"));
        }
        None
    }

    fn departed(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr) {
        let held = self.seen.lock().unwrap().released(lane.addr, peer, d);
        self.line(lane, (Dir::Out, peer), d, Some(if held { "late" } else { "dup" }));
    }

    fn arrived(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr) {
        self.line(lane, (Dir::In, peer), d, None);
    }
}

#[cfg(test)]
#[path = "whole_tests.rs"]
mod tests;
